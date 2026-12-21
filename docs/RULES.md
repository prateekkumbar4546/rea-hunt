# Rule catalogue: R1-R16

Every rule is fail-closed. A candidate becomes a finding only when its
evidence check passes; otherwise it is written to `rejected.jsonl` with a
reason. Severity describes the sink, not proven exploitability (there is
no taint tracking, see the README limitations). This catalogue describes
the code as implemented in `hunt.py` (R1-R10, R16) and `hunt_native.py`
(R11-R15), including blind spots.

## JS/Electron rules (`hunt.py`)

Common evidence requirement: a REA semantic-graph node for the hit, and the
cited source range, re-read from the target file, must contain the
claimed construct. Findings cite node id, kind, label, module path, source
range, and the REA evidence id.

### R1: Dynamic code execution (`eval`) · high

- **Detects:** a REA `expression`/`call-site` node labelled exactly `eval`.
- **Evidence:** cited range must contain `eval(`.
- **Lab:** `targets/vulnlab/main.js`, `return eval(expr);`
- **Blind spots:** aliased/indirect eval (`const e = eval; e(x)`) has no
  `eval`-labelled node at the call site.

### R2: OS command injection sink · high

- **Detects:** a REA `child-process` node (e.g. `child_process.exec` /
  `spawn`); the spawning call-site is attached as extra evidence via the
  graph's `spawns` relation when present.
- **Evidence:** cited range must contain the node label (e.g. `exec`).
- **Lab:** `targets/vulnlab/main.js`, `exec('ping -c 1 ' + userInput, …)`
- **Blind spots:** fires on the sink regardless of whether arguments are
  constant or sanitized; argument safety is a human call.

### R3: Hardcoded secret · high

- **Detects:** an AWS access-key-id shape (`AKIA` + 16 chars), an
  `aws_secret`/`AWS_SECRET` reference, or a credential-like assignment
  (`api_key`/`secret`/`password`/`private_key`/`auth_token`/… `=`/`:` a
  quoted string of 8+ chars) on one line. Re-export lines
  (`module.exports…`, `export …`) are skipped to avoid double-counting a
  declaration.
- **Evidence:** a REA node on that line (preferring
  binding/expression/literal/config-source); cited range must contain the
  start of the matched line.
- **Lab:** `targets/vulnlab/crypto-util.js`, hardcoded
  `AWS_SECRET_ACCESS_KEY` assignment (documented example value).
- **Blind spots:** secrets split across lines, built by concatenation, or
  under names outside the keyword list; test fixtures with realistic
  values will fire.

### R4: Weak cryptography · medium

- **Detects:** `createHash('md5'|'sha1')` or
  `createCipheriv(… 'aes-256-ecb' …)` on one line.
- **Evidence:** a REA `call-site` node on that line; cited range must
  contain the matched construct.
- **Lab:** `targets/vulnlab/crypto-util.js`, MD5 password hash and
  AES-256-ECB cookie encryption (2 findings). Clean control uses scrypt
  and does not fire.
- **Blind spots:** other ECB key sizes, `createCipher`, DES/RC4, and
  algorithm names held in variables are not covered.

### R5: SQL injection (string-built query) · high

- **Detects:** a quoted string containing `select`/`insert`/`update`/
  `delete` concatenated with `+` on the same line (either side).
- **Evidence:** a REA `call-site` node on that line; cited range must
  contain `SELECT` (case-insensitive).
- **Lab:** `targets/vulnlab/db.js`, `"SELECT * FROM users WHERE name = '" + username + "'"`.
  Clean control uses a parameterized `?` query and does not fire.
- **Blind spots:** template-literal interpolation, multi-line query
  building, and non-`SELECT` statements whose cited range contains no
  `SELECT` (rejected by the evidence check rather than claimed).

### R6: Path traversal sink · medium

- **Detects:** `readFileSync` / `writeFileSync` / `createReadStream` /
  `createWriteStream` / `path.join` / `path.resolve` called with a dynamic
  (non-literal) identifier argument on one line. String literals and
  `process.*` chains are stripped before deciding; `__dirname` /
  `__filename` count as safe constants.
- **Evidence:** a REA `call-site` node on that line; cited range must
  contain the sink name.
- **Lab:** `targets/vulnlab/main.js`, `path.join('/var/app/data', filename)`
  and the following `fs.readFileSync(p, 'utf8')` (2 findings).
- **Blind spots:** async `fs.readFile`, `fs.open`, and paths sanitized
  before the sink (still fires, human review); multi-line arguments.

### R7: Dangerous dynamic function construction · high

- **Detects:** `new Function(`, `runInNewContext(`, or
  `runInThisContext(` on one line.
- **Evidence:** a REA `call-site`/`expression` node on that line; cited
  range must contain the matched construct.
- **Lab:** `targets/vulnlab/api.js`, `new Function('return ' + tpl)`.
- **Blind spots:** `vm.runInContext`, `vm.Script`, and indirect references
  to `Function` are not covered.

### R8: Prototype pollution sink · high

- **Detects:** (A) a `for…in` loop with a bracketed assignment
  (`target[key] = …`) within the following 15 lines, or (B) a deep-merge
  call (`_.merge` / `_.set` / `_.defaultsDeep` / `_.extend` / `mergeDeep`
  / `deepMerge`) with a non-literal argument.
- **Evidence:** a REA node at the assignment/call line; cited range must
  contain the assignment or merge call.
- **Lab:** `targets/vulnlab/api.js`, recursive `merge()` over untrusted
  JSON. The guarded `JSON.parse` in `targets/vulnlab/db.js` (explicit
  `__proto__` check, no merge) correctly does not fire.
- **Blind spots:** merges guarded inside the loop still fire (human
  review); other merge helpers and `Object.assign` chains are not covered.

### R9: Server-side request forgery (SSRF) · high

- **Detects:** `fetch` / `axios.get|post|request` / `http.get` /
  `https.get` / `got` / `request` whose first argument (the URL) contains
  a non-literal identifier.
- **Evidence:** a REA `call-site` node on that line; cited range must
  contain the sink name.
- **Lab:** `targets/vulnlab/api.js`, `http.get(target, …)` where `target`
  comes from `req.query.url`.
- **Blind spots:** template-literal URLs are treated as literals even when
  interpolated; allow-listed dynamic URLs still fire (human review).

### R10: Electron insecure `webPreferences` · high

- **Detects:** `nodeIntegration: true`, `contextIsolation: false`, or
  `sandbox: false`, one finding per matching line.
- **Evidence:** a REA `call-site`/`expression` node whose source range
  covers the config line (typically the enclosing
  `new BrowserWindow({…})`), or a node exactly on the line; cited range
  must contain the flag.
- **Lab:** `targets/vulnlab/api.js`, all three flags on one line, so one
  finding citing the `BrowserWindow` construct.
- **Blind spots:** flags set via variables/spread config, or in a config
  object REA does not model as a covering node, are missed.

### R16: Unsafe HTML injection sink (`innerHTML`) · high

- **Detects:** an `innerHTML`/`outerHTML` assignment (`=` or `+=`), or an
  `insertAdjacentHTML(position, markup)` call, whose markup value on that
  line contains a non-literal identifier after string literals are
  stripped. Values wrapped in `DOMPurify.sanitize(…)` or
  `sanitizeHtml(…)` are not claimed.
- **Evidence:** a REA node on that line (preferring
  expression/call-site/binding); cited range must contain the sink name.
- **Lab:** `targets/vulnlab/api.js`, `el.innerHTML = req.query.comment;`.
  Clean control assigns constant markup and dynamic `textContent`, and
  does not fire.
- **Blind spots:** template-literal markup is treated as a literal even
  when interpolated; other sanitizers still fire (human review);
  multi-line assignments and aliased element references are missed.
  Numbered R16, after the native rules, to keep existing rule ids stable.

## Native rules (`hunt_native.py`, over Ghidra decompiled C)

Common evidence requirement: every cited decompiled line must literally
occur in the saved `native-decompile.txt`. Findings cite function name,
address, and the cited lines. Safe variants (`strncpy`, `strncat`,
`snprintf`, `vsnprintf`, `strncmp`, constant-time compares) never match.

### R11: Unbounded string-copy sink · high

- **Detects:** a `strcpy` / `strcat` / `sprintf` / `vsprintf` call in
  decompiled C, whatever the destination.
- **Evidence:** the call line, verbatim from the decompile output.
- **Lab:** `targets/native-lab/vuln.c`, `strcpy`, `strcat`, `sprintf`
  (3 findings).

### R12: Stack-buffer overflow · high

- **Detects:** an R11 sink whose destination resolves to a fixed-size
  stack-array declaration (`char dst[N]`, or `undefined1 dst[N]` when
  Ghidra cannot pin the element type) in the same function. Reported
  sizes come from the decompile and may include stack-canary padding.
- **Evidence:** the call line *and* the buffer declaration line.
- **Lab:** the same three lab sinks into 64/128/256-byte stack buffers
  (3 findings, in addition to R11).
- **Blind spots:** heap/global destinations and buffers declared in
  another function are R11-only.

### R13: Unbounded `scanf`-family read · high

- **Detects:** `scanf` / `fscanf` / `sscanf` (including glibc's
  `__isoc99_*` / `__isoc23_*` redirected symbols) whose
  format string resolves (inline literal, or via the `.rodata` string
  table for `&DAT_…`/hex references) and contains an unbounded `%s` (no
  field width), writing into a declared stack buffer. Unresolvable
  formats are not claimed.
- **Evidence:** call line, buffer declaration line, and the resolved
  format string.
- **Lab:** `targets/native-lab/vuln.c`, `scanf("%s", line)` into a
  128-byte buffer.
- **Blind spots:** the format is read from the first argument, so
  `fscanf(stream, fmt, …)` / `sscanf(src, fmt, …)` shapes generally do
  not resolve and are not claimed today.

### R14: `memcpy` with non-constant length into stack buffer · high

- **Detects:** `memcpy(dst, src, n)` where `dst` is a declared stack
  buffer and `n`, after stripping integer casts, is neither a numeric
  constant (decimal or hex) nor `sizeof`-bound.
- **Evidence:** call line and buffer declaration line.
- **Lab:** `targets/native-lab/vuln.c`, `memcpy(dst, user, len)` into a
  32-byte buffer. Clean control's `sizeof`-bound copy does not fire.
- **Blind spots:** `min(len, sizeof dst)`-style clamping is safe but not
  statically verifiable here, so it flags for human review.

### R15: Non-constant-time credential comparison · medium

- **Detects:** `strcmp` / `memcmp` in a function whose name suggests
  credential checking (`auth`/`passwd`/`password`/`login`/`verify`/
  `credential`/`token`/`secret`), with the result tested `== 0` or via
  `!strcmp(…)` somewhere in the function body. One finding per function.
- **Evidence:** the compare call line(s) and the `== 0` line(s), verbatim.
- **Lab:** `targets/native-lab/vuln.c`, `strcmp` in `check_auth`. Clean
  control's constant-time `verify_token` (no `strcmp`) does not fire.
- **Blind spots:** stripped/renamed functions lose the name signal;
  compares in generically-named helpers are missed by design (noise
  control), and the `== 0` test need not be on the compare expression
  itself.

## Validation summary

| Target | Expected | Rule distribution |
|---|---|---|
| `targets/vulnlab` | accepted=13 rejected=0 | R1, R2, R3, R4×2, R5, R6×2, R7, R8, R9, R10, R16 |
| `targets/cleanapp` | accepted=0 rejected=0 |, |
| `targets/native-lab/vuln` | accepted=9 rejected=0 | R11×3, R12×3, R13, R14, R15 |
| `targets/native-clean/clean` | accepted=0 rejected=0 |, |

Run `./test.sh` (JS) or `./test.sh --native` (JS + native) to verify.
