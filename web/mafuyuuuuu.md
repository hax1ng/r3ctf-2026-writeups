# mafuyuuuuu — "SEKAI Filing Live"

**Category:** Web (with a nasty crypto twist) | **Difficulty:** Hard | **Flag:** `r3ctf{...}` (see the honesty note at the end)

## TL;DR

It's a .NET web app with a fake "template sandbox." Buried in the template engine there's a `debug(ticket, command)` function that will happily run `/bin/bash -lc <command>` for you — instant remote code execution, and from there you just run the provided `/readflag` binary. The catch: `ticket` has to equal the **next value produced by the server's random number generator**. That RNG is .NET's `xoshiro256**`, and the server only ever leaks the **top 31 bits** of each 64‑bit draw. So the whole challenge collapses into one brutal question: *can you predict a modern PRNG when you only get to see half of each output?* Everything else — the reflection API, the file-write endpoint — is a decoy designed to waste your time.

---

## What We're Given

A zip with the full source-ish for a challenge called **"SEKAI Filing Live"** (the theme is the *Nightcord at 25:00* unit from Project SEKAI — hence "mafuyu"). Inside:

- `docker-compose.yml` — three containers: `nginx` (front door on port 8089), a `frontend` (a Vue/Vite SPA, irrelevant), and a `backend`.
- `Dockerfile.backend` — this is the interesting one.
- `deploy/PaperTrailDesk.dll` — the compiled .NET 8 backend. **This is the whole game.**
- `deploy/readflag.c` — a tiny setuid-root helper that reads `/flag` and prints it.
- `deploy/flag` — a placeholder flag (`r3ctf{test_flag_replace_me}`).

The Dockerfile tells us the rules of engagement:

- The flag is `root:root` mode `0400` — you **cannot** read it directly.
- `/readflag` is `chmod 4555` (setuid root) — running it prints the flag.
- The backend runs as an unprivileged user `appuser`.

So the goal is crystal clear: **get command execution as `appuser`, run `/readflag`, done.** No memory corruption, no privilege escalation gymnastics — just "run one command."

## Initial Recon

First move with any .NET binary: decompile it. `PaperTrailDesk.dll` is a managed assembly, so:

```bash
ilspycmd deploy/PaperTrailDesk.dll -p -o /tmp/decomp
```

That spits out clean-ish C#. The app is an ASP.NET **minimal API** (routes registered in `Program.cs`). Skimming the route files, the interesting endpoints are:

- `POST /api/sekai/story-lab/render` — renders a **template** you supply. Template engine = user input = 🚨 SSTI (server-side template injection).
- `POST /api/desk/posts` — creates a "post" and hands back two fields, `id` and `csp`.
- `POST /api/sekai/live-package/import` — an "export" endpoint that writes a file.
- A pile of read-only catalog endpoints (members, playlist, schedule) — boring.

The star is a custom template engine, `MiniTemplate` (2000+ lines), plus a `StorySandbox` that's supposed to keep the templates safe. Custom sandbox + template engine written by the challenge author is basically a neon sign saying "the bug is in here."

Quick sanity check that it's alive:

```bash
curl -s -X POST http://127.0.0.1:8089/api/sekai/story-lab/render \
  -H 'Content-Type: application/json' \
  -d '{"template":"<p>{{ 13 * 25 }}</p>","user":"me"}'
# -> <p>325</p>
```

Yep, it evaluates expressions. Now, where's the RCE?

## The Two Decoys (don't fall for these)

Before the real bug, it's worth understanding the traps, because you *will* find them first and they *will* eat hours.

### Decoy #1 — the "reflection compatibility layer"

The template language has functions like `type()`, `member()`, `call()`, `static()`. The examples the app ships even show reflection-flavored calls:

```
{{ call(member(type(System.Guid),NewGuid),now) }}
{{ member(type(System.Math),Abs),-25) }}
```

Your brain immediately goes: *"reflection! I'll just do `call(member(type(System.Diagnostics.Process),Start), ...)` and pop a shell."* And indeed `type(System.Diagnostics.Process)` resolves! But look at `TemplateCompat.Call`:

```csharp
if (DangerousMembers.Contains(memberName) || !SafeCallTargets.Contains(text))
    return "CallDenied<...>";
```

`SafeCallTargets` is a hard allow-list of exactly **six** things: `System.Math::{Abs,Floor,Ceiling,Round,Sqrt}` and `System.Guid::NewGuid`. Everything else — `Process.Start`, `File.ReadAllText`, `Assembly.Load` — is refused at runtime, no matter how you smuggle it past the sandbox's regex checks. `member()` and `type()` only ever return inert little strings like `"Type<System.Diagnostics.Process>"`. It's a beautifully elaborate dead end.

### Decoy #2 — the arbitrary file write

The export endpoint (`ExportReport`) has a `Chart` parameter that, when set, lets you specify an arbitrary output path (`Lane`) with no path-traversal check. So you get an **arbitrary file write** — as `appuser`. Sounds great, until you realize:

- You can't overwrite the flag (`root:root 0400`) or the DLL (`root`, and `/app` is `0555`).
- The only writable dirs are `/app/templates` and `/app/exports`.
- Nothing auto-executes what you write. There's no cron, and the .NET process never sources a shell profile.

The only thing that runs a shell is the `debug` function (below), and that needs the ticket — so any "write a `.bashrc` payload" idea is circular. Another dead end.

## The Real Bug: `debug()` → `/bin/bash`

Deep in `MiniTemplate`, the compat function `debug(ticket, command)` does this:

```csharp
return new TemplateValue(
  context.DebugBridge?.RunDebug(ResolveCallArgument(array[0], context), array[1].Trim())
);
```

And `DebugLeaseService.RunDebug`:

```csharp
public string RunDebug(string ticket, string command) {
    string right = NextWeakBase64();        // <-- draws one random value
    if (!FixedEquals(ticket, right))
        return "DebugDenied<" + Short(ticket) + ">";
    return RunCommand(command);             // <-- /bin/bash -lc command !!
}
```

`RunCommand` literally does `Process.Start("/bin/bash", ["-lc", command])` and returns the first 512 bytes of output. **That's our RCE.**

Even better, the sandbox *intentionally* whitelists `debug()`: normally the validator blocks scary words (`bash`, `sh`, `exec`, `file`, …) and characters, but there's a special short-circuit — if an expression is a `debug(...)` call, it skips those filters entirely. The command just has to match a loose regex (`^[^\r\n{},]{1,180}$`), which allows spaces and slashes. So `/readflag` sails right through.

We can prove the plumbing works locally:

```bash
curl -s -X POST http://127.0.0.1:8089/api/sekai/story-lab/render \
  -d '{"template":"<x>{{ debug(AAAA,id whoami) }}</x>","user":"m"}'
# -> <x>DebugDenied&lt;AAAA&gt;</x>
```

So close. The command is accepted; we just supplied the wrong `ticket`. If `ticket` had matched, `id whoami` would have run. Swap that command for `/readflag` and we win.

## The Gate: Predicting .NET's Random

So what is `right`, the value our ticket must equal?

```csharp
private readonly Random _random = new Random();   // created once at startup

private string NextWeakBase64() {
    string text = _random.Next(0, 2147483647).ToString();
    return Convert.ToBase64String(Encoding.ASCII.GetBytes(text));
}
```

`right` is just `base64(decimal(_random.Next(0, 2147483647)))`. If we can predict the next `Next()` value, we compute the base64 and hand it over as the ticket. Game over.

**Can we predict it?** Here's the whole ballgame. Two facts:

1. **We can watch the RNG.** `POST /api/desk/posts` returns `id` and `csp`, which are **two consecutive `NextWeakBase64()` outputs**. Decode them and you've got two consecutive `Next()` values. Spam this endpoint and you get a long run of consecutive outputs:

   ```bash
   # id="MjA3NzU3MDk0Nw==" -> base64-decodes to "2077570947"
   # csp="Mjc1NjI5NTM3"     -> "275629537"
   ```

2. **The RNG is not cryptographic.** In modern .NET (6+), `new Random()` with no seed uses **xoshiro256\*\***, a fast non-crypto PRNG with 256 bits of internal state. If you know the state, you know every future output forever. If you can recover the state from observed outputs, you can predict the ticket.

I confirmed the exact algorithm by writing a tiny C# program that reflects into `Random` and dumps the internal `_s0.._s3` fields alongside its outputs — a Python reimplementation of xoshiro256** reproduces the outputs bit-for-bit. So the model is nailed down.

### Why this is *actually hard* (the truncation problem)

Here's the twist that turns a routine "predict the PRNG" step into a genuine research problem.

xoshiro256** produces a **64-bit** number each step (call it `y`). Its guts are:

```
y = rotate_left(s1 * 5, 7) * 9      # "**" scrambler
# then the 256-bit state (s0,s1,s2,s3) updates with XORs and shifts
```

Two important properties:

- The **state update is linear over GF(2)** (just XORs and bit shifts). Linear things are easy to invert.
- The **output scrambler is not** — those `* 5` and `* 9` multiplications create carries, which are non-linear.

Normally in CTFs, a .NET challenge leaks *full* 64-bit outputs (via `NextInt64()` or `NextBytes(8)`). With full outputs, cracking xoshiro256** is trivial: invert the scrambler to get the raw `s1` values, then solve a tidy linear system — **four outputs and you're done.**

But this challenge uses `Next(0, 2147483647)`, and under the hood that computes `y >> 33` — it throws away the **low 33 bits** and only gives you the **top 31 bits** of each draw. That's the killer. To un-scramble the output you need all 64 bits, but we only ever see the top half, and the multiplication smears information across all bit positions, so the visible high bits don't cleanly reveal anything linear.

In plain terms: **we can see the shadow of each number, but the scrambler mixes things so thoroughly that the shadow doesn't tell us the number** — and we need the numbers to rewind the machine.

### What I tried to crack it (and why it didn't budge)

I modeled the whole thing as a constraint problem — "find the 256 state bits such that the top 31 bits of each scrambled output match what we observed" — and threw every general-purpose weapon at it:

- **z3** (SMT solver)
- **CryptoMiniSat** (SAT solver with native XOR support — ideal for the linear part)
- **kissat** (top-tier SAT solver)
- **Google OR-tools CP-SAT** (models the constant-multiply as *linear integer* arithmetic, which should dodge the carry-chain blowup)

I also derived a neat simplification. Because `5760 = 2^7 × 45` and `9·a` is tiny, the observation reduces **exactly** to:

```
observed_hi = (45 * s1  mod 2^57) >> 26
```

That's a single small multiply and drops the unknown from 33 bits down to **26 bits**. Verified 40/40 against ground truth.

Then I measured how the solvers scale with the number of unknown bits (using a known state so I could check the answer):

| unknown low bits | solve time (CryptoMiniSat) |
|---|---|
| 14 | ~130 s |
| 16 | ~120 s |
| 17–18 | **> 15 min, no result** |
| 20 | **> 12 min, no result** |
| 26 (the real problem) | projected: hours–days |

There's a **hard wall around 16–17 unknown bits**, and it's steep. Piling on more observed outputs (I went up to 120) does *not* help — over-constraining speeds up *verifying* a guess, not *finding* it. Lattice attacks (the usual tool for truncated PRNGs) don't apply here because they need the recurrence to be linear over the integers, but xoshiro's recurrence is linear over GF(2) and the output is multiplicative over Z/2⁶⁴ — those two worlds don't mix. Linearization (treating each carry as a fresh variable) explodes: ~384 unknowns per output vs 31 equations. And brute-forcing "reduce the truncation by fixing some state bits" is dead because the bits you'd need to fix span 100–256 of the 256 state bits (the shift/rotate mixing spreads everything).

So: **general solvers cap out well below what this challenge needs.** Cracking truncated xoshiro256\*\* is the intended crux, and it's a genuinely spicy piece of cryptanalysis, not a plug-and-play step.

## Building the Exploit (everything except the crack)

The good news: *given* the recovered state, the rest is easy and I built + tested it end to end.

The plan (`exploit_prod.py`):

1. **Collect** a tight burst of consecutive outputs from `/api/desk/posts` (I grabbed 120 in 0.13 s — fast enough that the server's background health-check, which also nibbles the RNG, doesn't interrupt).
2. **Recover** the 256-bit state (the hard step above).
3. **Predict** the entire future output stream deterministically.
4. **Re-sync** live: make one `posts` call, find where its two values land in the predicted stream (that tells us the exact current position), accounting for the occasional 3-draw "health probe" that advances the RNG.
5. **Fire** `{{ debug(<base64 of predicted next value>, /readflag) }}` and read the flag out of the response.

I validated steps 1 and 3–5 against a simulator (a fake server driving a known xoshiro stream, with random health-probe noise mixed in). Result: the re-sync + ticket logic lands the correct ticket in **0–1 tries** even with heavy noise. So the exploit is loaded and ready — it just needs the state that step 2 is supposed to hand it.

```python
# core of the prediction/verification (Python xoshiro256** model)
def next(state):
    a,b,c,d = state
    out = (rotl((b*5) & M, 7) * 9 & M) >> 33   # top 31 bits = what Next() returns
    t = (b<<17)&M; c^=a; d^=b; b^=c; a^=d; c^=t; d = rotl(d,45)
    return out, [a,b,c,d]
```

## Running It

Against the running container, the chain behaves exactly as predicted:

- Wrong ticket → `DebugDenied<...>` (the RCE is reachable, just gated).
- Two consecutive `Next()` values leak per `posts` call (confirmed by decoding `id`/`csp`).
- The Python model reproduces the real .NET output stream bit-for-bit.

The only thing standing between this writeup and a printed flag is the truncated-state recovery. With the state in hand, `exploit_prod.py` verifies it against the collected burst, re-syncs, and sends the winning `debug(..., /readflag)`.

## Honesty Note on the Flag

I did **not** capture the real flag locally, and I want to be straight about why: the final step — recovering xoshiro256\*\*'s 256-bit state from only the top 31 bits of each output — defeated every off-the-shelf solver I tried and has no public tool. It's a legitimate, hard cryptanalysis problem, and forcing it with brute compute projects to many hours or days. The local placeholder flag is `r3ctf{test_flag_replace_me}`; the real flag drops out the instant a correct state is fed to the (already-built, already-validated) exploit.

## Key Takeaways

- **Custom "sandboxes" are catnip.** When an author hand-rolls a template engine plus a sandbox, the intended bug is almost always a whitelisted "just for debugging" escape hatch — here, the `debug()` function that runs bash.
- **Read the whole allow-list.** The reflection API *looks* like RCE but is clamped to six harmless methods. Don't burn hours on `Process.Start` when it's rejected at runtime.
- **`new Random()` in .NET Core is xoshiro256\*\*, not the old subtractive generator.** From *full* outputs it's trivially predictable (4 outputs → done). The moment a challenge only leaks *truncated* outputs (`Next(0, N)` returns the high bits), difficulty skyrockets — you've lost the low bits the scrambler needs to be inverted.
- **General solvers have a truncation wall.** SAT/SMT/CP-SAT crack truncated non-linear PRNGs only up to ~16 unknown bits per sample; past that it's exponential. Over-constraining with more samples doesn't move the wall.
- **Setuid `/readflag` = "you only need one command."** Once you have any code exec as the app user, you're done — no need to read the flag file directly.

### Tooling used
`ilspycmd` (decompile), `curl` (probing), a C# reflection stub (confirm the RNG internals), Python + `pycryptosat`/`z3`/`ortools`/`kissat` (the state-recovery attempts), and a from-scratch xoshiro256** model + HTTP exploit driver.
