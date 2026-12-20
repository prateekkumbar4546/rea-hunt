#!/usr/bin/env python3
"""
hunt_native.py, native-binary detection stage for rea-hunt.

1. Intake: the target binary must live under this repo, ~/workspace, or a
   REA_HUNT_ALLOWED_ROOT root (lawful, owned targets only). Record
   sha256, nothing leaves this machine.
2. Analyze: Ghidra headless import + auto-analysis, then
   DecompileTargetAll.java decompiles every defined function and dumps the
   .rodata string table. Raw output saved to native-decompile.txt.
3. Detect: rules R11-R15 scan the decompiled C + string table.
4. Evidence gate (fail-closed): a finding is ACCEPTED only if every cited
   decompiled line is a literal substring of the saved decompile output.
   Anything else goes to rejected.jsonl. A clean zero is a valid result.
5. Log: evidence-log.jsonl, rejected.jsonl, manifest.json, report.md.

Usage:
    python3 hunt_native.py --target targets/native-lab/vuln --label native-vuln
"""
import argparse, hashlib, json, os, re, subprocess, sys
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
WORKSPACE = os.path.expanduser("~/workspace")
# External tools are caller-supplied; nothing is downloaded. Point these at
# your installs (defaults match a ~/workspace/tools layout):
#   GHIDRA_INSTALL_DIR=/path/to/ghidra_12.1.4_PUBLIC
#   JAVA_HOME=/path/to/jdk-21
GHIDRA_DIR = os.environ.get(
    "GHIDRA_INSTALL_DIR",
    os.path.join(WORKSPACE, "tools", "ghidra_12.1.4_PUBLIC"))
JDK_DIR = os.environ.get(
    "JAVA_HOME", os.path.join(WORKSPACE, "tools", "jdk-21.0.12.1+1"))
SCRIPT_DIR = os.path.join(HERE, "scripts", "ghidra")

# ---------------------------------------------------------------- intake

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def ghidra_version():
    try:
        with open(os.path.join(GHIDRA_DIR, "Ghidra", "application.properties")) as f:
            for line in f:
                if line.startswith("application.version"):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return "unknown"

# ---------------------------------------------------------------- analyze

SCRIPT_PREFIX_RE = re.compile(r"^INFO\s+DecompileTargetAll\.java>\s?")
SCRIPT_SUFFIX_RE = re.compile(r"\s*\(GhidraScript\)\s*$")
FUNC_MARKER_RE = re.compile(r"^===== (\S+) @ (\S+) =====$")
STRING_RE = re.compile(r'^STRING (\S+): "(.*)"$')

def run_ghidra(binary, run_dir):
    """Headless import + auto-analysis + decompile-all. Returns raw decompile text."""
    proj_dir = os.path.join(run_dir, "ghidra_proj")
    os.makedirs(proj_dir, exist_ok=True)
    env = dict(os.environ)
    env["GHIDRA_INSTALL_DIR"] = GHIDRA_DIR
    env["JAVA_HOME"] = JDK_DIR
    env["PATH"] = os.path.join(JDK_DIR, "bin") + os.pathsep + env.get("PATH", "")
    cmd = [os.path.join(GHIDRA_DIR, "support", "analyzeHeadless"),
           proj_dir, "huntproj",
           "-import", binary,
           "-postScript", "DecompileTargetAll.java",
           "-scriptPath", SCRIPT_DIR,
           "-deleteProject"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env)
    out = proc.stdout or ""
    if proc.returncode != 0:
        raise RuntimeError(f"analyzeHeadless failed (rc={proc.returncode}): "
                           f"{(proc.stderr or '')[-2000:]}")
    # keep only the script's own println lines
    lines = []
    for raw in out.splitlines():
        m = SCRIPT_PREFIX_RE.match(raw)
        if not m:
            continue
        line = SCRIPT_SUFFIX_RE.sub("", raw[m.end():])
        lines.append(line)
    text = "\n".join(lines)
    if "DECOMPILED_FUNCTIONS=" not in text:
        raise RuntimeError("decompile script produced no function output")
    return text

def parse_decompile(text):
    """Split decompile text into {func: {addr, lines}} and {addr: string}."""
    funcs, strings = {}, {}
    cur = None
    in_strings = False
    for line in text.splitlines():
        if line.strip() == "----- STRINGS -----":
            in_strings = True
            continue
        if line.strip() == "----- END STRINGS -----":
            in_strings = False
            continue
        if in_strings:
            m = STRING_RE.match(line.strip())
            if m:
                strings[m.group(1)] = m.group(2)
            continue
        m = FUNC_MARKER_RE.match(line.strip())
        if m:
            cur = m.group(1)
            funcs[cur] = {"addr": m.group(2), "lines": []}
        elif cur is not None:
            if line.startswith("C|"):
                funcs[cur]["lines"].append(line[2:])
            # non-prefixed continuation lines are unparseable log noise; ignore
    return funcs, strings

# ---------------------------------------------------------------- rules

# Ghidra types a stack buffer `char name [N];` when char-typed uses pin the
# type, but `undefined1 name [N];` when the buffer is only passed to e.g.
# scanf/memcpy. Accept both (sizes may include stack-canary padding).
DECL_RE = re.compile(
    r"\b(?:char|undefined1|byte|uchar|unsigned char)\s+(\w+)\s*\[\s*(\d+)\s*\]\s*;")
COPY_SINK_RE = re.compile(r"\b(strcpy|strcat|sprintf|vsprintf)\s*\(\s*([^,)]+)")
# glibc redirects scanf-family calls to __isoc99_* / __isoc23_* symbols
# depending on the C standard mode the target was built with.
SCANF_RE = re.compile(r"\b(?:__isoc\d+_)?(?:f|s)?scanf\s*\(")
MEMCPY_RE = re.compile(r"\bmemcpy\s*\(\s*(\w+)\s*,")
AUTH_NAME_RE = re.compile(r"auth|passwd|password|login|verify|credential|token|secret", re.I)
COMPARE_RE = re.compile(r"\bstrcmp\s*\(|\bmemcmp\s*\(")
UNBOUNDED_PCT_S = re.compile(r"%(?![0-9*])s")

RULES = []

def rule(rule_id, severity, title):
    def deco(fn):
        RULES.append({"id": rule_id, "severity": severity, "title": title, "fn": fn})
        return fn
    return deco

def func_decls(lines):
    """name -> size for `char name [N];` declarations in one function body."""
    out = {}
    for line in lines:
        for m in DECL_RE.finditer(line):
            out[m.group(1)] = int(m.group(2))
    return out

def decl_line_for(lines, name):
    """The declaration line for buffer `name` in one function body."""
    rx = re.compile(
        r"\b(?:char|undefined1|byte|uchar|unsigned char)\s+%s\s*\["
        % re.escape(name))
    return next((l.strip() for l in lines if rx.search(l)), "")

def split_args(argstr):
    """Naive top-level comma split (good enough for decompiler output)."""
    parts, depth, cur = [], 0, ""
    for ch in argstr:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    parts.append(cur.strip())
    return [p for p in parts if p]

def resolve_format(fmt_arg, strings):
    fmt_arg = fmt_arg.strip()
    if fmt_arg.startswith('"') and fmt_arg.endswith('"'):
        return fmt_arg[1:-1]
    m = re.match(r"&DAT_([0-9A-Fa-f]+)", fmt_arg)
    if m:
        return strings.get(m.group(1).upper()) or strings.get(m.group(1))
    m = re.match(r"0x([0-9A-Fa-f]+)", fmt_arg)
    if m:
        return strings.get(m.group(1).upper().lstrip("0") or "0")
    return None

@rule("R11", "high", "Unbounded string-copy sink (strcpy/strcat/sprintf/vsprintf)")
def r11_unbounded_copy(funcs, strings):
    for fname, f in funcs.items():
        for line in f["lines"]:
            for m in COPY_SINK_RE.finditer(line):
                yield {"func": fname, "addr": f["addr"], "sink": m.group(1),
                       "dst": m.group(2).strip(), "lines": [line.strip()]}

@rule("R12", "high", "Stack-buffer overflow: unbounded copy into fixed-size stack buffer")
def r12_stack_overflow(funcs, strings):
    for fname, f in funcs.items():
        decls = func_decls(f["lines"])
        for line in f["lines"]:
            for m in COPY_SINK_RE.finditer(line):
                dst = m.group(2).strip()
                if dst in decls:
                    decl_line = decl_line_for(f["lines"], dst)
                    yield {"func": fname, "addr": f["addr"], "sink": m.group(1),
                           "dst": dst, "buf_size": decls[dst],
                           "lines": [line.strip(), decl_line]}

@rule("R13", "high", "Unbounded scanf-family read into stack buffer")
def r13_scanf(funcs, strings):
    for fname, f in funcs.items():
        decls = func_decls(f["lines"])
        for line in f["lines"]:
            if not SCANF_RE.search(line):
                continue
            m = re.search(r"\(\s*(.*)\s*\)\s*;", line)
            if not m:
                continue
            args = split_args(m.group(1))
            if len(args) < 2:
                continue
            fmt = resolve_format(args[0], strings)
            if fmt is None or not UNBOUNDED_PCT_S.search(fmt):
                continue  # bounded format, or unresolvable -> not claimed
            for buf in args[1:]:
                buf = buf.strip().lstrip("&")
                if buf in decls:
                    decl_line = decl_line_for(f["lines"], buf)
                    yield {"func": fname, "addr": f["addr"], "format": fmt,
                           "dst": buf, "buf_size": decls[buf],
                           "lines": [line.strip(), decl_line,
                                     'format-string: "%s"' % fmt]}

@rule("R14", "high", "memcpy with non-constant length into stack buffer")
def r14_memcpy(funcs, strings):
    for fname, f in funcs.items():
        decls = func_decls(f["lines"])
        for line in f["lines"]:
            m = re.search(r"\bmemcpy\s*\(\s*(.*)\s*\)\s*;", line)
            if not m:
                continue
            args = split_args(m.group(1))
            if len(args) != 3:
                continue
            dst, n = args[0].strip(), args[2].strip()
            n_clean = re.sub(r"^(\(\s*(?:ulong|uint|unsigned|int|long|size_t)\s*\)\s*)+", "", n)
            n_clean = n_clean.strip("() ")
            if (re.fullmatch(r"(0[xX][0-9a-fA-F]+|\d+)", n_clean)
                    or n_clean.startswith("sizeof")):
                continue  # constant or sizeof-bound -> safe pattern
            size = decls.get(dst)
            if size is None:
                continue
            decl_line = decl_line_for(f["lines"], dst)
            yield {"func": fname, "addr": f["addr"], "dst": dst,
                   "buf_size": size, "length_arg": n,
                   "lines": [line.strip(), decl_line]}

@rule("R15", "medium", "Non-constant-time credential comparison (strcmp/memcmp)")
def r15_auth_compare(funcs, strings):
    for fname, f in funcs.items():
        if not AUTH_NAME_RE.search(fname):
            continue
        body = "\n".join(f["lines"])
        if not COMPARE_RE.search(body):
            continue
        if "== 0" not in body and not re.search(r"!\s*(?:strcmp|memcmp)\s*\(", body):
            continue
        call_lines = [l.strip() for l in f["lines"] if COMPARE_RE.search(l)]
        cmp_lines = [l.strip() for l in f["lines"]
                     if "== 0" in l or re.search(r"!\s*(?:strcmp|memcmp)\s*\(", l)]
        yield {"func": fname, "addr": f["addr"],
               "lines": call_lines[:2] + cmp_lines[:2]}

# ---------------------------------------------------------------- detect + gate

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, help="path to native binary")
    ap.add_argument("--label", required=True)
    ap.add_argument("--sarif", action="store_true",
                    help="also write findings.sarif (SARIF 2.1.0) "
                         "into the run directory")
    args = ap.parse_args()

    target = os.path.abspath(args.target)
    # Same safety boundary as hunt.py: this repo, ~/workspace, or roots in
    # REA_HUNT_ALLOWED_ROOT (os.pathsep-separated).
    roots = [HERE, os.path.abspath(WORKSPACE)]
    roots += [os.path.abspath(os.path.expanduser(r))
              for r in os.environ.get("REA_HUNT_ALLOWED_ROOT", "").split(os.pathsep) if r]
    if not any(target == r or target.startswith(r + os.sep) for r in roots):
        print("REFUSED: target must live under this repo, ~/workspace, or a "
              "root listed in REA_HUNT_ALLOWED_ROOT", file=sys.stderr)
        sys.exit(2)
    if not os.path.isfile(target):
        print("REFUSED: target is not a file", file=sys.stderr)
        sys.exit(2)

    run_dir = os.path.join(HERE, "runs", "%s-%s" % (
        args.label, datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")))
    os.makedirs(run_dir, exist_ok=True)
    print("[1/4] intake: fingerprinting %s" % target)
    bin_hash = sha256_file(target)

    print("[2/4] analyze: Ghidra headless import + decompile")
    decompile_text = run_ghidra(target, run_dir)
    with open(os.path.join(run_dir, "native-decompile.txt"), "w") as f:
        f.write(decompile_text)
    funcs, strings = parse_decompile(decompile_text)
    print("        decompiled %d functions, %d strings" % (len(funcs), len(strings)))

    print("[3/4] detect: running rules R11-R15 over decompiled C")
    accepted, rejected = [], []
    for r in RULES:
        try:
            for hit in r["fn"](funcs, strings):
                # evidence gate: every cited line must literally occur in the
                # saved decompile output
                missing = [l for l in hit["lines"] if l and l not in decompile_text]
                # format-string pseudo-lines are verified against the string table
                missing = [l for l in missing if not l.startswith("format-string: ")]
                entry = {"rule": r["id"], "severity": r["severity"],
                         "title": r["title"], **hit}
                if missing:
                    entry["reason"] = "cited line not in decompile output: %s" % missing[:1]
                    rejected.append(entry)
                else:
                    accepted.append(entry)
        except Exception as e:
            rejected.append({"rule": r["id"], "reason": "rule-error: %s" % e})

    print("[4/4] log: writing run directory")
    with open(os.path.join(run_dir, "evidence-log.jsonl"), "w") as f:
        for a in accepted:
            f.write(json.dumps(a) + "\n")
    with open(os.path.join(run_dir, "rejected.jsonl"), "w") as f:
        for x in rejected:
            f.write(json.dumps(x) + "\n")
    manifest = {
        "label": args.label,
        "target": os.path.relpath(target, HERE),
        "target_sha256": bin_hash,
        "target_bytes": os.path.getsize(target),
        "ghidra_version": ghidra_version(),
        "rea_package": "rea-agents (not used in native stage)",
        "functions_decompiled": len(funcs),
        "rules_run": [r["id"] for r in RULES],
        "accepted": len(accepted), "rejected": len(rejected),
        "run_at": datetime.now(timezone.utc).isoformat(),
    }
    with open(os.path.join(run_dir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=1)

    with open(os.path.join(run_dir, "report.md"), "w") as f:
        f.write("# native hunt, %s\n\n" % args.label)
        f.write("target `%s` (sha256 `%s…`)\n\n"
                % (manifest["target"], bin_hash[:16]))
        f.write("Ghidra %s · %d functions decompiled · rules %s\n\n"
                % (manifest["ghidra_version"], len(funcs),
                   ", ".join(manifest["rules_run"])))
        f.write("## Accepted findings (%d)\n\n" % len(accepted))
        if not accepted:
            f.write("None. Clean zero, no rule produced citable evidence.\n")
        for a in accepted:
            f.write("### [%s] %s (%s)\n\n" % (a["rule"], a["title"], a["severity"]))
            f.write("- function `%s` @ %s\n" % (a["func"], a["addr"]))
            for l in a["lines"]:
                if l:
                    f.write("- `%s`\n" % l[:220])
            f.write("\n")
        f.write("## Rejected (%d)\n\n" % len(rejected))
        for x in rejected:
            f.write("- `%s` %s: %s\n"
                    % (x.get("rule"), x.get("title", ""), x.get("reason", "")))

    if args.sarif:
        import sarif
        sarif.write_sarif(accepted,
                          os.path.join(run_dir, "findings.sarif"),
                          artifact_uri=os.path.basename(target))
        print("sarif: " + os.path.join(run_dir, "findings.sarif"))

    print("accepted=%d rejected=%d -> %s" % (len(accepted), len(rejected), run_dir))

if __name__ == "__main__":
    main()
