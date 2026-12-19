# rea-hunt — local REA-based vulnerability-hunting pipeline

A local pipeline that uses REA (Reverse Engineer Anything, `rea-agents` npm
package, MIT, official repo `github.com/morluto/rea`) to hunt for
vulnerabilities in JavaScript/Electron targets, writing every finding to an
evidence log where **each finding cites the exact REA semantic-graph node,
file, and source range** that backs it. No finding without cited evidence —
candidates that can't be tied to REA output are rejected and logged
separately. A clean zero is a valid result.

## Layout

- `hunt.py` — the JS/Electron pipeline (intake → analyze → detect → log)
- `hunt_native.py` — the native-binary pipeline: Ghidra headless import +
  auto-analysis, `DecompileTargetAll.java` decompiles every defined function
  and raw-scans `.rodata` for the string table; rules R11–R15 run over the
  decompiled C with the same fail-closed evidence gate (every cited line
  must literally occur in the saved decompile output)
- `node_modules/rea-agents` — stable local install of REA 6.7.0
  (also usable via `npx rea-agents`; local copy avoids npx-cache churn)
- `scripts/ghidra/DecompileTargetAll.java` — decompile-all + string-table
  dump used by `hunt_native.py` (prints C line-by-line: one println = one
  headless log record, so embedded newlines would otherwise lose the prefix)
- `targets/vulnlab/` — deliberately vulnerable test app **authored for
  validation** (8 planted issues across 3 files; owned, lawful target)
- `targets/cleanapp/` — clean control app (no planted issues; must yield zero)
- `targets/native-lab/vuln` (+ `vuln.c`) — deliberately vulnerable test ELF
  **authored for validation**: strcpy/strcat/sprintf into stack buffers,
  unbounded `%s` scanf, variable-length memcpy, strcmp auth compare
- `targets/native-clean/clean` (+ `clean.c`) — clean control ELF: strncpy +
  NUL-termination, strncat/snprintf/fgets with bounds, sizeof-bound memcpy
  (compiled `-fno-builtin-memcpy` so the call survives for the rule to skip),
  constant-time token compare; must yield zero
- `runs/<label>-<timestamp>/` — per-run outputs:
  - `rea-evidence.json` / `native-decompile.txt` — raw analysis output
  - `evidence-log.jsonl` — accepted findings, one JSON object per line
  - `rejected.jsonl` — candidates rejected for lack of citable evidence
  - `manifest.json` — provenance: tool versions, target sha256 manifest,
    evidence id, rule list, counts
  - `report.md` — human-readable report

## Usage

```bash
python3 hunt.py --target targets/vulnlab --label vulnlab-validation
python3 hunt_native.py --target targets/native-lab/vuln --label native-vuln
```

Safety: the target must live under `~/workspace` or the run refuses.
Everything stays on this machine — analyzed files are hashed, never uploaded.

## How detection works

1. `rea analyze-javascript-application` reconstructs the app into a semantic
   graph (functions, call-sites, expressions, bindings, literals,
   child-process nodes, plus data-flow relations like `spawns`).
2. Seven rules scan the graph + source:
   - R1 `eval()` dynamic code execution (high)
   - R2 `child_process` exec/spawn command-injection sink (high)
   - R3 hardcoded secrets — AWS keys, credential-like assignments (high)
   - R4 weak crypto — MD5/SHA1 hashing, AES-ECB (medium)
   - R5 string-concatenated SQL → SQL injection (high)
   - R6 filesystem/path.join with dynamic args → path traversal (medium)
   - R7 `new Function` / `vm.runInNewContext` (high)
   - R8 prototype pollution — recursive for-in merge / deep-merge lib calls (high)
   - R9 SSRF — outbound HTTP/fetch with non-literal URL arg (high)
   - R10 Electron insecure webPreferences — nodeIntegration:true /
     contextIsolation:false / sandbox:false (high; cites the enclosing
     `new BrowserWindow({...})` construct node whose source range covers
     the config line)
3. Evidence gate: a hit is accepted only if a REA node exists at the same
   file+line AND the cited source range, re-read from the target file,
   contains the claimed construct. Otherwise it goes to `rejected.jsonl`.
   (Native stage: every cited decompiled line must literally occur in the
   saved `native-decompile.txt`.)

## Native detection rules (hunt_native.py, over Ghidra decompiled C)

- R11 `strcpy`/`strcat`/`sprintf`/`vsprintf` call (high) — safe `strncpy`,
  `strncat`, `snprintf`, `vsnprintf` variants never match
- R12 stack-buffer overflow: an R11 sink whose destination resolves to a
  `char dst[N]` declaration in the same function (high; cites call + decl)
- R13 `scanf`-family (`scanf`, `__isoc99_scanf`, `fscanf`, `sscanf`) with an
  unbounded `%s` — the format arg is resolved through the `.rodata` string
  table, so `__isoc99_scanf(&DAT_…, buf)` is handled (high; cites call, decl,
  resolved format). Unresolvable formats are rejected, not claimed.
- R14 `memcpy(dst,src,n)` where `n` is neither a numeric constant (dec or
  hex) nor `sizeof`-bound, into a declared stack buffer (high). Known
  limitation: `min(len, sizeof)`-style clamping is safe in reality but not
  statically verifiable by this rule — it flags for human review.
- R15 `strcmp`/`memcmp` result tested `== 0` (or `!strcmp(...)`) inside a
  function whose name suggests credential checking (auth/passwd/login/
  verify/credential/token/secret) (medium). `strncmp` and `CRYPTO_memcmp`
  never match.

## Validation (2026-10-17/18)

Re-validated on REA 6.7.0 (upgraded 2026-10-18, released same day): JS/Electron
stage 11/11 accepted, 0 rejected on vulnlab with the identical rule
distribution (R1×1, R2×1, R3×1, R4×2, R5×1, R6×2, R8×1, R9×1, R10×1) and 0/0
on cleanapp; native stage 9/9 accepted, 0 rejected on the vuln ELF
(R11×3, R12×3, R13×1, R14×1, R15×1) and 0/0 on the clean ELF — no behavior
change from 6.5.0. Run labels `vulnlab-rea670-validation`,
`cleanapp-rea670-validation`, `native-vuln-rea670-validation`,
`native-clean-rea670-validation` under `runs/`.

JS/Electron stage:
- `targets/vulnlab`: **11 accepted / 0 rejected** — all 11 planted vulns found
  (eval, exec cmd-injection, hardcoded AWS key, MD5 password hashing,
  AES-ECB, SQLi, path traversal across two sink sites, prototype-pollution
  recursive merge, SSRF via `http.get` on a query-param URL, Electron
  `nodeIntegration:true` + `contextIsolation:false` + `sandbox:false`).
  The planted `JSON.parse` with an explicit `__proto__` guard was correctly
  *not* flagged.
- `targets/cleanapp`: **0 accepted / 0 rejected** — clean zero, no false
  positives (parameterized SQL, scrypt hashing, constant path.join, no
  fetch/merge/Electron patterns all correctly ignored).

Native stage (Ghidra 12.1.4, 14 functions decompiled per binary):
- `targets/native-lab/vuln`: **9 accepted / 0 rejected** — R11×3 + R12×3
  (strcpy/strcat/sprintf into 64/128/256-byte stack buffers), R13 (unbounded
  `%s` scanf resolved via `.rodata` at DAT_00102020 into 128-byte buffer),
  R14 (`memcpy` with `(ulong)len` into 32-byte buffer), R15 (`strcmp` auth
  compare in `check_auth`).
- `targets/native-clean/clean`: **0 accepted / 0 rejected** — clean zero
  with every safe construct genuinely present in the decompile (`strncpy`
  with bound, `snprintf(…,0x100,…)`, `fgets(…,0x80,…)`,
  `memcpy(dst,user,0x20)` skipped as hex-constant, constant-time
  `verify_token` with no strcmp).

## Backend status on this VM

Working now:
- JS/Electron static analysis (`analyze-javascript-application`), safe
  artifact extract/inspect, .NET static metadata (`rea-dotnet-static`),
  SQLite inspector.
- **Ghidra native-binary analysis — LIVE since 2026-10-18.** Ghidra 12.1.4
  (official `NationalSecurityAgency/ghidra` release, zip SHA-256 verified
  against the release page: `ddac49f9…387d2d4db`) at
  `~/workspace/tools/ghidra_12.1.4_PUBLIC`, driven by Temurin JDK 21
  (`~/workspace/tools/jdk-21.0.12.1+1`). Verified: headless import +
  auto-analysis of a 17 KB test ELF succeeds (~4 s); the decompiler
  reproduces `strcpy(buf,user)` into a 64-byte stack buffer and the
  `strcmp` auth compare in `scripts/ghidra/DecompileTarget.java` output;
  `rea doctor` reports all ghidra checks healthy (headless, native
  decompiler, JDK 21). Env needed: `GHIDRA_INSTALL_DIR`, `JAVA_HOME`
  (+ `$JAVA_HOME/bin` on `PATH`). Heap capped at 768 MB in
  `support/launch.properties` for this VM — raise `VMARGS=-Xmx…` for
  large binaries on a bigger host.
- `targets/native-lab/vuln` — authored test ELF (strcpy stack overflow,
  non-constant-time `strcmp` auth); lawful, owned target for native
  pipeline validation.

Not yet wired (all need caller-supplied tools; REA never downloads them):
- **jadx (APK)** — needs `REA_JADX_MCP_JAR` → jadx-headless-mcp 0.7.1 JAR
  (caller-supplied) + a JRE. JRE install attempted 2026-10-17: `apt-get
  install default-jre-headless` failed (package not found pre-update;
  `apt-get update` hung on network) — no Java on this VM. Retry on a
  better-connected host or install Temurin manually.
- **apktool** (`decode-android-resources`), **binwalk/unblob** (firmware),
  **IDA** (registration JSON), **Hopper** (`rea setup --install-hopper`).
- `identify-flutter-build` does pure APK parsing with no external deps —
  usable once a lawful APK target is chosen.

## What's needed next for real bounty hunting

1. ~~Native-binary detection rules over Ghidra/REA output~~ — DONE 2026-10-18
   (`hunt_native.py`, R11–R15, validated 9/9 planted classes found, 0 false
   positives on the clean control).
2. jadx + a lawful open-source APK corpus to extend rules to Java/Kotlin sinks.
3. Real bounty scope: pick programs (HackerOne/Bugcrowd), stay strictly
   in-scope, coordinate disclosure. No submissions happen from this pipeline —
   it only produces evidence logs for human review. The Copilot lane needs
   only the MSOBB-tagged Microsoft account; HackerOne/Bugcrowd need the
   registration email.
4. More rules: auth flaws (header-trust auth, JWT none-alg), SSRF variants,
   prototype-pollution gadget chains. Rules R8–R10 landed 2026-10-18
   (validated 11/11 on vulnlab, 0 false positives on cleanapp).

## Install and validate

```bash
npm install   # installs rea-agents (REA) locally; node_modules/ is not committed
./test.sh     # JS/Electron validation: vulnlab accepted=11 rejected=0, cleanapp 0/0
```

There is no unit-test suite; the planted labs under `targets/` are the
tests, and `test.sh` checks their exact accepted/rejected counts.

### Building the native labs

Compiled binaries are not committed. Build the planted native labs from
source, then run the native validation (which also needs Ghidra 12.1.4
and Temurin JDK 21 under `~/workspace/tools/` — see "Backend status"
above):

```bash
cc -O0 -fno-builtin-memcpy -o targets/native-lab/vuln   targets/native-lab/vuln.c
cc -O0 -fno-builtin-memcpy -o targets/native-clean/clean targets/native-clean/clean.c
./test.sh --native   # adds: native vuln accepted=9 rejected=0, native clean 0/0
```

Re-validated 2026-12-19: JS vulnlab 11/0, cleanapp 0/0, native vuln 9/0,
native clean 0/0.

## Scope and license

Defensive / research use on **lawful, in-scope targets only** — systems
you own or have explicit permission to test. The planted labs were
authored for validation. The pipeline stays local, hashes analyzed files
(never uploads them), and produces evidence logs for human review; it
makes no submissions.

This project's own code is MIT-licensed (see `LICENSE`). It builds on
REA (`rea-agents`, MIT) and drives Ghidra (Apache-2.0) as an external
tool; neither is vendored in this repo. See `CONTRIBUTING.md` to
contribute.
