# Contributing to rea-hunt

Thanks for helping. This is a defensive / research tool: **lawful,
in-scope targets only.** Do not point it at systems you do not own or do
not have explicit permission to test, and never include a real target,
real finding, credential, or live bug-bounty data in an issue or PR.
The planted labs under `targets/` were authored for validation.

## Quick start

```bash
npm install          # installs rea-agents (REA) locally
./test.sh            # JS/Electron validation: vulnlab 12/0, cleanapp 0/0
```

Native validation additionally needs Ghidra 12.1.4 and JDK 21
(set `GHIDRA_INSTALL_DIR` / `JAVA_HOME`; see README), then:

```bash
./test.sh --native   # also: native vuln 9/0, native clean 0/0
```

## Ground rules

- **No finding without cited evidence.** Every accepted finding must cite
  the exact REA node / file / source range (JS stage) or a decompiled line
  that literally occurs in the saved decompile output (native stage).
  Candidates that cannot be tied to evidence belong in `rejected.jsonl`,
  not in a report. Do not weaken the evidence gate to make a rule pass.
- **A clean zero is a valid result.** A new or changed rule must still
  yield 0 accepted / 0 rejected on `targets/cleanapp` and
  `targets/native-clean` (once built).
- **New rule = planted lab + expected count.** Add the vulnerable case to
  a planted lab (or a new lab), add the safe counterpart to a clean
  control, and state the exact accepted/rejected counts you expect.
- **Safety boundary stays.** Targets must live under this repo,
  `~/workspace`, or a root listed in `REA_HUNT_ALLOWED_ROOT`, or the run
  refuses; everything stays local; analyzed files are hashed, never
  uploaded; the pipeline produces evidence logs for human review and
  makes no submissions.
- Never commit secrets, `node_modules/`, `runs/`, or compiled binaries.
  Publish `.c` sources and build instructions instead.

## Good first issues

- Add a new detection rule (e.g. JWT `none`-alg) with a planted lab case,
  a clean-control counterpart, and expected counts.
- Improve `test.sh` output or add a small example report under `docs/`.
- Document a rule's known limitations with a concrete example.

## Pull requests

Keep PRs small and scoped, run `./test.sh` (and `./test.sh --native` for
native changes), and paste the accepted/rejected counts in the PR
description. Explain any count change; do not claim validation you did
not run.
