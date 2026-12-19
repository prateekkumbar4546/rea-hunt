## What this changes

<!-- One or two sentences. Link the issue it addresses, if any. -->

## Validation

<!-- Paste the counts you actually ran. Do not claim validation you did not run. -->

- [ ] `./test.sh` — vulnlab accepted=12 rejected=0, cleanapp 0/0
      (or the new expected counts, explained below)
- [ ] `./test.sh --native` — native vuln 9/0, native clean 0/0
      (required for native-stage changes; otherwise note "not run")

Count changes and why:

## Checklist

- [ ] Lawful, in-scope targets only; no real targets, findings, or
      credentials in this PR
- [ ] Every accepted finding still cites evidence (REA node + verified
      source range, or a literal decompiled line); the evidence gate was
      not weakened
- [ ] Clean controls still yield 0 accepted / 0 rejected
- [ ] New/changed rule: planted lab case + clean-control counterpart +
      exact expected counts, and `docs/RULES.md` updated
- [ ] No secrets, `node_modules/`, `runs/`, or compiled binaries committed
