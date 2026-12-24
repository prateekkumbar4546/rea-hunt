# rea-hunt: evidence-gated vulnerability hunting for JS/Electron and native binaries

Most scanners give you a list of maybes. rea-hunt gives you findings you can
audit: **no finding is reported unless it cites the exact evidence behind
it**, a node in [REA](https://github.com/morluto/rea)'s semantic graph
(file + source range, re-read and verified against the target source) for
JavaScript/Electron targets, or a decompiled line that literally occurs in
the saved [Ghidra](https://ghidra-sre.org/) output for native binaries.
Candidates that cannot be tied to evidence are rejected and logged
separately. A clean zero is a valid result, not a failure.

Everything runs locally. Analyzed files are hashed, never uploaded. The
pipeline produces evidence logs for human review and makes no submissions.

> **Scope:** defensive / research use on **lawful, in-scope targets only**,
> systems you own or have explicit permission to test.

## Quickstart (30 seconds)

Prerequisites: Python 3.10+, Node.js 22.19+ / 24.11+ (required by
`rea-agents`), npm.

```bash
git clone https://github.com/prateekkumbar4546/rea-hunt.git
cd rea-hunt
npm install        # installs rea-agents (REA) locally
./test.sh          # planted-lab validation: vulnlab 13/0, cleanapp 0/0
```

Then run the demo against the included deliberately-vulnerable lab:

```bash
python3 hunt.py --target targets/vulnlab --label demo
python3 hunt.py --target targets/cleanapp --label demo-clean
```

Real output from those commands:

```text
[1/4] intake: fingerprinting .../rea-hunt/targets/vulnlab
[2/4] analyze: running REA analyze-javascript-application
[3/4] detect: running rules against REA semantic graph
[4/4] log: writing evidence log
done: .../rea-hunt/runs/demo-20261219T220134Z
accepted=13 rejected=0
```

and for the clean control app: `accepted=0 rejected=0`. Each run writes
`runs/<label>-<timestamp>/` containing `report.md` (human-readable),
`evidence-log.jsonl` (accepted findings), `rejected.jsonl` (candidates
without citable evidence), `manifest.json` (tool versions, target file
hashes, counts), and the raw analysis output (`rea-evidence.json`, or
`native-decompile.txt` for the native stage).

An excerpt of the demo `report.md`, note every finding carries its
location, REA node, evidence id, and the verified source excerpt:

```markdown
### [R1] Dynamic code execution (eval) (high)

eval() invoked on data that may be attacker-controlled; arbitrary JS execution.

- Location: `main.js` L15:9
- REA node: `jsrg_node_1961c007c...` (expression: eval)
- REA evidence id: `ev_463c95cab3d7a...`
- Source excerpt: `return eval(expr);`
```

Expected demo result: **13 accepted / 0 rejected** on `targets/vulnlab`
(R1×1, R2×1, R3×1, R4×2, R5×1, R6×2, R7×1, R8×1, R9×1, R10×1, R16×1) and
**0 / 0** on `targets/cleanapp`. If your numbers differ, that is a bug,
please file it with your OS / Python / Node / REA versions.

## Analyzing your own target

Copy the app you own (or are authorized to test) under this repo,
`~/workspace`, or a directory listed in `REA_HUNT_ALLOWED_ROOT`
(colon-separated on Unix), then:

```bash
python3 hunt.py --target path/to/your-app --label my-app
```

The allowed-root check is a safety boundary: the pipeline refuses targets
outside those roots so it is never pointed at arbitrary system paths by
accident. It is not a substitute for authorization, only analyze code you
own or have explicit permission to test.

## Features

- **Fail-closed evidence gate.** A JS finding is accepted only if a REA
  semantic-graph node exists for it *and* the cited source range, re-read
  from the target file, contains the claimed construct. A native finding
  is accepted only if every cited decompiled line literally occurs in the
  saved decompile output. Everything else lands in `rejected.jsonl` with a
  reason.
- **16 rules, two stages.** R1-R10 and R16 cover JS/Electron sinks (eval,
  command injection, hardcoded secrets, weak crypto, SQL injection, path
  traversal, dynamic function construction, prototype pollution, SSRF,
  insecure Electron `webPreferences`, unsafe `innerHTML`); R11-R15 cover
  native memory-safety
  and credential-compare sinks over Ghidra decompiled C. Full catalogue:
  [docs/RULES.md](docs/RULES.md).
- **Planted labs as tests.** `targets/vulnlab` (13 planted JS issues),
  `targets/cleanapp` (clean control, must stay 0/0), and native
  equivalents. `./test.sh` asserts the exact accepted/rejected counts,
  there is no separate unit-test suite; the labs are the tests.
- **Provenance by default.** Every run records tool versions, SHA-256 of
  every target file, the REA evidence id, and the rules that ran.
- **Local and offline after install.** No uploads, no telemetry, no
  submissions.
- **SARIF 2.1.0 export.** Accepted findings export to SARIF for
  code-scanning UIs (see below); rejected candidates never appear.

### Severity rationale

`high` = a sink that plausibly leads directly to code execution, data
exfiltration, or memory corruption if attacker-controlled data reaches it
(eval, command injection, SQL injection, SSRF, unbounded copies into stack
buffers, …). `medium` = a real weakness that usually needs another
condition to exploit, or whose impact is bounded (weak hash/ECB, path
traversal sinks, non-constant-time credential compare). Severity describes
the sink, not proven exploitability, rea-hunt does not do taint tracking
(see Limitations), so a human still decides whether untrusted data can
actually reach the sink.

## SARIF export

Accepted findings can be exported as
[SARIF 2.1.0](https://sarifweb.azurewebsites.net/) for code-scanning
UIs such as GitHub code scanning. Either ask the pipeline to write
`findings.sarif` into the run directory:

```bash
python3 hunt.py --target targets/vulnlab --label demo --sarif
python3 hunt_native.py --target targets/native-lab/vuln --label native-demo --sarif
```

or convert an existing run's evidence log afterwards:

```bash
python3 sarif.py runs/<label>-<timestamp>/evidence-log.jsonl
# writes runs/<label>-<timestamp>/findings.sarif
python3 sarif.py runs/<label>-<timestamp>/evidence-log.jsonl -o out.sarif
```

Each result carries its rule id (R1-R16, with rule metadata in the tool
driver), a level mapped from severity (`high` to `error`, `medium` to
`warning`), the cited location (module path plus line/column and source
excerpt for JS findings; function name and cited decompiled lines for
native findings), a stable partial fingerprint for de-duplication
across runs, and the evidence ids in `properties`. A clean zero exports
as a valid SARIF log with an empty results list. Structure is covered
by `tests/test_sarif.py` (fixture in `tests/fixtures/findings.jsonl`),
which runs as part of `./test.sh`.

## Native stage (Ghidra)

Prerequisites: Ghidra 12.1.4 and JDK 21, supplied by you (nothing is
downloaded). Point the pipeline at them and build the planted labs
(compiled binaries are not committed):

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.1.4_PUBLIC
export JAVA_HOME=/path/to/jdk-21
cc -O0 -fno-builtin-memcpy -o targets/native-lab/vuln    targets/native-lab/vuln.c
cc -O0 -fno-builtin-memcpy -o targets/native-clean/clean  targets/native-clean/clean.c
./test.sh --native   # adds: native vuln accepted=9 rejected=0, native clean 0/0
python3 hunt_native.py --target targets/native-lab/vuln --label native-demo
```

Expected native demo result: **9 accepted / 0 rejected** (R11×3, R12×3,
R13×1, R14×1, R15×1) and **0 / 0** on the clean control, whose safe
constructs (`strncpy` with bound, `snprintf`, `fgets`, `sizeof`-bound
`memcpy`, constant-time compare) must not fire.

## How it works

1. **Intake**: validate the target is inside an allowed root; hash every
   file.
2. **Analyze**: JS stage runs REA `analyze-javascript-application` and
   saves the Evidence JSON (semantic graph: functions, call-sites,
   expressions, bindings, literals, child-process nodes, data-flow
   relations). Native stage runs Ghidra headless import + auto-analysis;
   `scripts/ghidra/DecompileTargetAll.java` decompiles every defined
   function and dumps the `.rodata` string table.
3. **Detect**: rules R1-R16 scan the graph/source (JS) or decompiled C +
   string table (native). See [docs/RULES.md](docs/RULES.md) for what each
   rule matches, what evidence it must cite, and its known blind spots.
4. **Log**: accepted findings, rejected candidates, manifest, and report
   under `runs/<label>-<timestamp>/`.

## Layout

- `hunt.py`, JS/Electron pipeline (intake → analyze → detect → log)
- `hunt_native.py`, native pipeline (Ghidra decompile → R11-R15)
- `sarif.py`, SARIF 2.1.0 export of accepted findings
- `tests/test_sarif.py`, SARIF structure checks over a fixture
- `scripts/ghidra/`, Ghidra headless decompile scripts
- `targets/`, planted vulnerable labs + clean controls (authored for
  validation; owned, lawful targets)
- `docs/RULES.md`, rule catalogue R1-R16
- `test.sh`, lab validation (`./test.sh`, `./test.sh --native`)

## Limitations (honest list)

- **No taint tracking.** Rules flag dangerous sinks with dynamic-looking
  arguments; they do not prove attacker data reaches the sink. Treat
  findings as audit leads with evidence, not confirmed vulnerabilities.
- **Line-oriented matching.** Several JS rules inspect one source line at a
  time (plus the REA node on that line). Multi-line call arguments,
  aliased imports (`const e = eval`), and minified/bundled code can evade
  or confuse them.
- **R10 counts per line.** Three insecure `webPreferences` flags on one
  line produce one finding; on separate lines, up to three.
- **R14 flags clamped lengths.** `memcpy(dst, src, min(len, sizeof dst))`
  is safe in reality but not statically verifiable by the rule, it flags
  for human review.
- **Native rules see decompiler output, not source.** Inlined functions,
  optimized-away calls, and stripped/renamed symbols (R15 needs an
  auth-like function name) reduce coverage. Ghidra/JDK versions other than
  12.1.4 / 21 are untested.
- **JS/TS only in stage one.** `.js/.mjs/.cjs/.ts` files are scanned;
  other languages and APK/firmware targets are not wired up.
- A clean zero means "no rule produced evidence-cited findings", not
  "this code is secure".

## Roadmap

- More JS rules with planted-lab + clean pairs (e.g. JWT `none`-alg
  acceptance, insecure deserialization).
- Multi-line call-argument handling to cut line-oriented blind spots.
- Native stage in more CI configurations; additional Ghidra versions.
- Optional taint hints (source → sink) as *extra* evidence, never as a
  replacement for the citation gate.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). The short version: lawful,
in-scope targets only; no finding without cited evidence; a new rule needs
a planted lab case, a clean-control counterpart, and exact expected
counts; `./test.sh` must stay green. Good first issues are labeled
`good first issue`.

## Citation

If you use this software, please cite it:

```bibtex
@software{reahunt2026,
  author = {Kumbar, Prateek Kumar},
  title = {rea-hunt: evidence-gated vulnerability hunting for JS/Electron and native binaries},
  version = {0.2.0},
  year = {2026},
  url = {https://github.com/prateekkumbar4546/rea-hunt}
}
```

## License

MIT (see `LICENSE`). Builds on REA (`rea-agents`, MIT) and drives Ghidra
(Apache-2.0) as an external tool; neither is vendored in this repo.
