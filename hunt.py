#!/usr/bin/env python3
"""
rea-hunt: a local REA-based vulnerability-hunting pipeline.

What it does
------------
1. Intake: validates a target directory, records sha256 of every file
   (nothing leaves this machine).
2. Analyze: runs the REA CLI (local install, official morluto/rea package)
   `analyze-javascript-application` over the target and saves the raw
   Evidence JSON.
3. Detect: runs detection rules over REA's OWN semantic graph. A candidate
   finding is ACCEPTED only if REA's evidence cites it with a node_id +
   module_path + source_range AND the cited source range, re-read from the
   target file, actually contains the claimed construct. Candidates without
   cited REA evidence are REJECTED (fail-closed).
4. Log: writes evidence-log.jsonl (accepted findings), rejected.jsonl,
   manifest.json (provenance + hashes), and report.md.

Hard rules: no finding without cited evidence. No fabrication. A clean zero
is a valid result.

Usage:
    python3 hunt.py --target targets/vulnlab --label vulnlab-validation
"""
import argparse, hashlib, json, os, re, shutil, subprocess, sys, time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REA_BIN = os.path.join(HERE, "node_modules", ".bin", "rea")

# ---------------------------------------------------------------- intake

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def fingerprint_target(target):
    manifest = []
    for root, _dirs, files in os.walk(target):
        for name in sorted(files):
            p = os.path.join(root, name)
            rel = os.path.relpath(p, target)
            try:
                manifest.append({
                    "path": rel,
                    "sha256": sha256_file(p),
                    "bytes": os.path.getsize(p),
                })
            except OSError as e:
                manifest.append({"path": rel, "error": str(e)})
    return manifest

# ---------------------------------------------------------------- REA

def rea_version():
    out = subprocess.run([REA_BIN, "--help"], capture_output=True, text=True)
    first = (out.stdout or "").splitlines()
    return first[0].strip() if first else "unknown"

def run_rea_js_analysis(target, out_path):
    """Run REA analyze-javascript-application; stdout holds the Evidence JSON."""
    cmd = [REA_BIN, "analyze-javascript-application", target,
           "--artifact-format", "directory", "--format", "json"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        raise RuntimeError(f"REA analysis failed (rc={proc.returncode}): "
                           f"{proc.stderr[-2000:]}")
    text = (proc.stdout or "").strip()
    # stdout may carry progress records; the evidence object is the one with evidence_id
    evidence = None
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("evidence_id"):
            evidence = obj
    if evidence is None:
        # fall back: whole stdout is one JSON object
        obj = json.loads(text)
        if isinstance(obj, dict) and obj.get("evidence_id"):
            evidence = obj
    if evidence is None:
        raise RuntimeError("No REA evidence object found in analysis output")
    with open(out_path, "w") as f:
        json.dump(evidence, f, indent=1)
    return evidence

# ---------------------------------------------------------------- graph helpers

def index_graph(evidence):
    nr = evidence.get("normalized_result") or {}
    sg = nr.get("semantic_graph") or {}
    nodes = sg.get("nodes") or []
    relations = sg.get("relations") or []
    by_id = {n["node_id"]: n for n in nodes if n.get("node_id")}
    # per (module_path, line) -> nodes
    by_line = {}
    for n in nodes:
        ident = n.get("identity") or {}
        mp = ident.get("module_path")
        sr = ident.get("source_range") or {}
        start = sr.get("start") or {}
        if mp and start.get("line") is not None:
            by_line.setdefault((mp, start["line"]), []).append(n)
    return by_id, by_line, relations

def nodes_at(by_line, module, line):
    out = []
    for (mp, ln), ns in by_line.items():
        if mp == module and ln == line:
            out.extend(ns)
    return out

def cited_range_ok(target, module, source_range, must_contain):
    """Re-read the target file; confirm the cited range contains the construct."""
    path = os.path.join(target, module)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return False, "target file unreadable"
    start = (source_range or {}).get("start") or {}
    end = (source_range or {}).get("end") or {}
    sline = start.get("line"); eline = end.get("line")
    if not sline:
        return False, "no start line in cited range"
    seg = "".join(lines[sline - 1:(eline or sline)])
    if must_contain.lower() in seg.lower():
        return True, seg.strip()[:300]
    return False, f"cited range does not contain '{must_contain}': {seg.strip()[:120]}"

def cite(node, evidence):
    ident = node.get("identity") or {}
    ev = node.get("evidence") or {}
    return {
        "node_id": node.get("node_id"),
        "kind": node.get("kind"),
        "label": (node.get("label") or "")[:120],
        "module_path": ident.get("module_path"),
        "source_range": ident.get("source_range"),
        "evidence_context_id": (ev.get("context_id")
                                if isinstance(ev, dict) else None),
        "rea_evidence_id": evidence.get("evidence_id"),
    }

# ---------------------------------------------------------------- rules

SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key ID"),
    (re.compile(r"aws_secret|AWS_SECRET", re.I), "AWS secret reference"),
    (re.compile(r"""(?i)\b(api[_-]?key|apikey|secret|passwd|password|private[_-]?key|auth[_-]?token)\b\s*[:=]\s*['"][^'"]{8,}['"]"""),
     "hardcoded credential-like assignment"),
]

RULES = []

def rule(rule_id, severity, title, description):
    def deco(fn):
        RULES.append({"id": rule_id, "severity": severity, "title": title,
                      "description": description, "fn": fn})
        return fn
    return deco

@rule("R1", "high", "Dynamic code execution (eval)",
      "eval() invoked on data that may be attacker-controlled; arbitrary JS execution.")
def r_eval(target, lines_by_file, by_id, by_line, relations, evidence):
    out = []
    for (mp, ln), nodes in by_line.items():
        for n in nodes:
            if n.get("kind") in ("expression", "call-site") and (n.get("label") or "").strip() == "eval":
                ok, info = cited_range_ok(target, mp, (n.get("identity") or {}).get("source_range"), "eval(")
                out.append((n, ok, info))
    return out

@rule("R2", "high", "OS command injection sink",
      "child_process exec/spawn call-site; REA models it as a child-process node.")
def r_exec(target, lines_by_file, by_id, by_line, relations, evidence):
    out = []
    for nid, n in by_id.items():
        if n.get("kind") == "child-process":
            # find the spawning call-site via 'spawns' relation
            spawners = [r for r in relations
                        if r.get("relation") == "spawns" and r.get("target_node_id") == nid]
            ident = n.get("identity") or {}
            label = (n.get("label") or "").strip() or "exec"
            ok, info = cited_range_ok(target, ident.get("module_path"),
                                      ident.get("source_range"), label)
            spawn_cite = None
            if spawners:
                s = by_id.get(spawners[0]["source_node_id"])
                if s:
                    spawn_cite = cite(s, evidence)
            out.append((n, ok, info, spawn_cite))
    return out

@rule("R3", "high", "Hardcoded secret",
      "Credential-like string literal or binding committed in source.")
def r_secret(target, lines_by_file, by_id, by_line, relations, evidence):
    out = []
    for mp, lines in lines_by_file.items():
        for i, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("module.exports") or stripped.startswith("export "):
                continue  # re-export of a secret: noise, the declaration is the finding
            for rx, what in SECRET_PATTERNS:
                if rx.search(line):
                    nodes = nodes_at(by_line, mp, i)
                    # prefer a binding/expression node at that line
                    cited = None
                    for n in nodes:
                        if n.get("kind") in ("binding", "expression", "literal", "config-source"):
                            cited = n
                            break
                    if cited is None and nodes:
                        cited = nodes[0]
                    if cited is not None:
                        ok, info = cited_range_ok(target, mp,
                            (cited.get("identity") or {}).get("source_range"), line.strip()[:24])
                        out.append((cited, ok, what + ": " + info if ok else info))
    return out

@rule("R4", "medium", "Weak cryptography",
      "MD5/SHA1 for hashing or ECB mode cipher; unsuitable for security use.")
def r_weakcrypto(target, lines_by_file, by_id, by_line, relations, evidence):
    out = []
    rx = re.compile(r"""createHash\(\s*['"](md5|sha1)['"]|createCipheriv\([^)]*['"]aes-256-ecb['"]""", re.I)
    for mp, lines in lines_by_file.items():
        for i, line in enumerate(lines, start=1):
            m = rx.search(line)
            if m:
                nodes = [n for n in nodes_at(by_line, mp, i) if n.get("kind") == "call-site"]
                if nodes:
                    n = nodes[0]
                    ok, info = cited_range_ok(target, mp,
                        (n.get("identity") or {}).get("source_range"), m.group(0)[:20])
                    out.append((n, ok, info))
    return out

@rule("R5", "high", "SQL injection (string-built query)",
      "SQL text concatenated with '+', injectable if any part is user-controlled.")
def r_sqli(target, lines_by_file, by_id, by_line, relations, evidence):
    out = []
    rx = re.compile(r"""(?i)(["'])(?:(?!\1).)*\b(select|insert|update|delete)\b(?:(?!\1).)*\1\s*\+|\+\s*(["'])(?:(?!\3).)*\b(select|insert|update|delete)\b""")
    for mp, lines in lines_by_file.items():
        for i, line in enumerate(lines, start=1):
            if rx.search(line):
                nodes = [n for n in nodes_at(by_line, mp, i) if n.get("kind") == "call-site"]
                if nodes:
                    n = nodes[0]
                    ok, info = cited_range_ok(target, mp,
                        (n.get("identity") or {}).get("source_range"), "SELECT")
                    out.append((n, ok, info))
    return out

@rule("R6", "medium", "Path traversal sink",
      "Filesystem read/write or path.join with a dynamic (non-literal) path argument.")
def r_pathtraversal(target, lines_by_file, by_id, by_line, relations, evidence):
    out = []
    trigger = re.compile(r"""\b(readFileSync|writeFileSync|createReadStream|createWriteStream|path\.join|path\.resolve)\s*\(""")
    str_rx = re.compile(r"""('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|`(?:[^`\\]|\\.)*`)""")
    proc_rx = re.compile(r"""\bprocess\.[A-Za-z_$][A-Za-z0-9_$.]*""")
    ident_rx = re.compile(r"""\b([A-Za-z_$][A-Za-z0-9_$]*)\b""")
    SAFE = {"__dirname", "__filename", "path", "fs", "require"}
    for mp, lines in lines_by_file.items():
        for i, line in enumerate(lines, start=1):
            m = trigger.search(line)
            if not m:
                continue
            call_text = line[m.start():]
            try:
                inner = call_text[call_text.index("(") + 1:call_text.rindex(")")]
            except ValueError:
                continue
            inner = str_rx.sub("", inner)      # drop string literals
            inner = proc_rx.sub("", inner)     # drop process.env.* chains
            idents = [t for t in ident_rx.findall(inner) if t not in SAFE]
            if not idents:
                continue  # all-constant path: not a traversal sink
            nodes = [n for n in nodes_at(by_line, mp, i) if n.get("kind") == "call-site"]
            if nodes:
                n = nodes[0]
                ok, info = cited_range_ok(target, mp,
                    (n.get("identity") or {}).get("source_range"), m.group(1))
                out.append((n, ok, info))
    return out

@rule("R7", "high", "Dangerous dynamic function construction",
      "new Function() / vm.runInNewContext with dynamic code.")
def r_dynfunc(target, lines_by_file, by_id, by_line, relations, evidence):
    out = []
    rx = re.compile(r"""\bnew\s+Function\s*\(|runInNewContext\s*\(|runInThisContext\s*\(""")
    for mp, lines in lines_by_file.items():
        for i, line in enumerate(lines, start=1):
            m = rx.search(line)
            if m:
                nodes = [n for n in nodes_at(by_line, mp, i)
                         if n.get("kind") in ("call-site", "expression")]
                if nodes:
                    n = nodes[0]
                    ok, info = cited_range_ok(target, mp,
                        (n.get("identity") or {}).get("source_range"), m.group(0)[:20])
                    out.append((n, ok, info))
    return out

@rule("R8", "high", "Prototype pollution sink",
      "Recursive object merge (for-in + bracketed assignment) or deep-merge "
      "call with dynamic source; attacker-controlled keys can poison Object.prototype.")
def r_protopollution(target, lines_by_file, by_id, by_line, relations, evidence):
    out = []
    forin_rx = re.compile(r"""\bfor\s*\([^;()]*\bin\b""")
    assign_rx = re.compile(r"""\[[A-Za-z_$][\w$]*\]\s*=""")
    merge_call_rx = re.compile(r"""\b(?:_\.(?:merge|set|defaultsDeep|extend)|mergeDeep|deepMerge)\s*\(""")
    str_rx = re.compile(r"""('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|`(?:[^`\\]|\\.)*`)""")
    ident_rx = re.compile(r"""\b([A-Za-z_$][A-Za-z0-9_$]*)\b""")
    SAFE = {"true", "false", "null", "undefined", "this"}
    for mp, lines in lines_by_file.items():
        # pattern A: for-in loop with a bracketed assignment in its body
        for i, line in enumerate(lines, start=1):
            if forin_rx.search(line):
                for j in range(i, min(i + 15, len(lines) + 1)):
                    m2 = assign_rx.search(lines[j - 1])
                    if m2:
                        nodes = nodes_at(by_line, mp, j)
                        cited = None
                        for n in nodes:
                            if n.get("kind") in ("expression", "binding"):
                                cited = n
                                break
                        if cited is None and nodes:
                            cited = nodes[0]
                        if cited is not None:
                            ok, info = cited_range_ok(target, mp,
                                (cited.get("identity") or {}).get("source_range"),
                                m2.group(0)[:24])
                            out.append((cited, ok, info))
                        break
        # pattern B: deep-merge library call with a non-literal source arg
        for i, line in enumerate(lines, start=1):
            m = merge_call_rx.search(line)
            if m:
                call_text = line[m.start():]
                try:
                    inner = call_text[call_text.index("(") + 1:call_text.rindex(")")]
                except ValueError:
                    continue
                inner = str_rx.sub("", inner)
                idents = [t for t in ident_rx.findall(inner) if t not in SAFE]
                if not idents:
                    continue
                nodes = [n for n in nodes_at(by_line, mp, i)
                         if n.get("kind") == "call-site"]
                if nodes:
                    n = nodes[0]
                    ok, info = cited_range_ok(target, mp,
                        (n.get("identity") or {}).get("source_range"), m.group(0)[:20])
                    out.append((n, ok, info))
    return out

@rule("R9", "high", "Server-side request forgery (SSRF)",
      "Outbound HTTP/fetch call whose URL argument is not a string literal, "
      "attacker-influenced URLs can reach internal services.")
def r_ssrf(target, lines_by_file, by_id, by_line, relations, evidence):
    out = []
    trigger = re.compile(r"""\b(?:fetch|axios\.(?:get|post|request)|http\.get|https\.get|got|request)\s*\(""")
    str_rx = re.compile(r"""('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|`(?:[^`\\]|\\.)*`)""")
    ident_rx = re.compile(r"""\b([A-Za-z_$][A-Za-z0-9_$]*)\b""")
    SAFE = {"true", "false", "null", "undefined", "require", "module", "exports"}
    for mp, lines in lines_by_file.items():
        for i, line in enumerate(lines, start=1):
            m = trigger.search(line)
            if not m:
                continue
            call_text = line[m.start():]
            try:
                inner = call_text[call_text.index("(") + 1:call_text.rindex(")")]
            except ValueError:
                continue
            # only the URL (first argument) matters
            first_arg = inner.split(",")[0]
            first_arg = str_rx.sub("", first_arg)
            idents = [t for t in ident_rx.findall(first_arg) if t not in SAFE]
            if not idents:
                continue  # constant URL: not an SSRF sink
            nodes = [n for n in nodes_at(by_line, mp, i)
                     if n.get("kind") == "call-site"]
            if nodes:
                n = nodes[0]
                ok, info = cited_range_ok(target, mp,
                    (n.get("identity") or {}).get("source_range"), m.group(0)[:20])
                out.append((n, ok, info))
    return out

@rule("R10", "high", "Electron insecure webPreferences",
      "nodeIntegration:true / contextIsolation:false / sandbox:false lets "
      "renderer code reach Node, classic Electron RCE primitive.")
def r_electron_prefs(target, lines_by_file, by_id, by_line, relations, evidence):
    out = []
    rx = re.compile(r"""\bnodeIntegration\s*:\s*true\b|\bcontextIsolation\s*:\s*false\b|\bsandbox\s*:\s*false\b""")
    for mp, lines in lines_by_file.items():
        for i, line in enumerate(lines, start=1):
            m = rx.search(line)
            if not m:
                continue
            # REA may not emit a node on the bare object-literal line; accept a
            # node whose source range COVERS this line (e.g. the enclosing
            # `new BrowserWindow({...})` construct call-site).
            cited = None
            for (cmp, _ln), nodes in by_line.items():
                if cmp != mp:
                    continue
                for n in nodes:
                    sr = (n.get("identity") or {}).get("source_range") or {}
                    s = (sr.get("start") or {}).get("line")
                    e = (sr.get("end") or {}).get("line")
                    if s and e and s <= i <= e and s != e:
                        if n.get("kind") in ("call-site", "expression"):
                            cited = n
                            break
                if cited:
                    break
            if cited is None:
                # fall back to any node exactly on the line
                nodes = nodes_at(by_line, mp, i)
                if nodes:
                    cited = nodes[0]
            if cited is not None:
                ok, info = cited_range_ok(target, mp,
                    (cited.get("identity") or {}).get("source_range"),
                    m.group(0)[:24])
                out.append((cited, ok, info))
    return out

@rule("R16", "high", "Unsafe HTML injection sink (innerHTML)",
      "innerHTML/outerHTML assignment or insertAdjacentHTML with a "
      "non-literal value; unescaped markup from untrusted data is XSS, "
      "and in an Electron renderer it can reach Node.")
def r_innerhtml(target, lines_by_file, by_id, by_line, relations, evidence):
    out = []
    assign_rx = re.compile(r"""\.(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*(.+)$""")
    call_rx = re.compile(r"""\binsertAdjacentHTML\s*\(""")
    str_rx = re.compile(r"""('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|`(?:[^`\\]|\\.)*`)""")
    ident_rx = re.compile(r"""\b([A-Za-z_$][A-Za-z0-9_$]*)\b""")
    SAFE = {"true", "false", "null", "undefined"}
    for mp, lines in lines_by_file.items():
        for i, line in enumerate(lines, start=1):
            m = assign_rx.search(line)
            if m:
                rhs, construct = m.group(1), "innerHTML"
                if "outerHTML" in line[:m.end()]:
                    construct = "outerHTML"
            else:
                m = call_rx.search(line)
                if not m:
                    continue
                # second argument is the markup; take text after first comma
                rest = line[m.end():]
                rhs = rest.split(",", 1)[1] if "," in rest else ""
                construct = "insertAdjacentHTML"
            if "DOMPurify.sanitize" in rhs or "sanitizeHtml" in rhs:
                continue  # recognized sanitizer wrapper: not claimed
            dynamic = [t for t in ident_rx.findall(str_rx.sub("", rhs))
                       if t not in SAFE]
            if not dynamic:
                continue  # constant markup only: not an injection sink
            nodes = nodes_at(by_line, mp, i)
            cited = None
            for n in nodes:
                if n.get("kind") in ("expression", "call-site", "binding"):
                    cited = n
                    break
            if cited is None and nodes:
                cited = nodes[0]
            if cited is not None:
                ok, info = cited_range_ok(target, mp,
                    (cited.get("identity") or {}).get("source_range"),
                    construct)
                out.append((cited, ok, info))
    return out

# ---------------------------------------------------------------- main

def read_target_lines(target, manifest):
    lines_by_file = {}
    for m in manifest:
        if m.get("error") or not m["path"].endswith((".js", ".mjs", ".cjs", ".ts")):
            continue
        p = os.path.join(target, m["path"])
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                lines_by_file[m["path"]] = f.readlines()
        except OSError:
            pass
    return lines_by_file

def main():
    ap = argparse.ArgumentParser(description="rea-hunt pipeline")
    ap.add_argument("--target", required=True, help="Target app directory (JS/Electron)")
    ap.add_argument("--label", required=True, help="Run label")
    ap.add_argument("--sarif", action="store_true",
                    help="also write findings.sarif (SARIF 2.1.0) "
                         "into the run directory")
    args = ap.parse_args()

    target = os.path.abspath(args.target)
    if not os.path.isdir(target):
        print(f"ERROR: target not found: {target}", file=sys.stderr)
        sys.exit(2)
    # Safety boundary: only analyze code in an explicitly allowed root --
    # this repo, ~/workspace, or roots listed in REA_HUNT_ALLOWED_ROOT
    # (os.pathsep-separated). This keeps the pipeline pointed at code you
    # placed there deliberately (your own / in-scope targets), never at
    # arbitrary system paths.
    roots = [HERE, os.path.abspath(os.path.expanduser("~/workspace"))]
    roots += [os.path.abspath(os.path.expanduser(r))
              for r in os.environ.get("REA_HUNT_ALLOWED_ROOT", "").split(os.pathsep) if r]
    if not any(target == r or target.startswith(r + os.sep) for r in roots):
        print("ERROR: target must live under this repo, ~/workspace, or a root "
              "listed in REA_HUNT_ALLOWED_ROOT (safety boundary); got: " + target,
              file=sys.stderr)
        sys.exit(2)
    if not os.path.isfile(REA_BIN):
        print(f"ERROR: REA CLI not installed at {REA_BIN}", file=sys.stderr)
        sys.exit(2)

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = os.path.join(HERE, "runs", f"{args.label}-{run_id}")
    os.makedirs(run_dir, exist_ok=True)

    print(f"[1/4] intake: fingerprinting {target}")
    manifest = fingerprint_target(target)

    print("[2/4] analyze: running REA analyze-javascript-application")
    evidence_path = os.path.join(run_dir, "rea-evidence.json")
    evidence = run_rea_js_analysis(target, evidence_path)
    evidence_id = evidence.get("evidence_id")

    print("[3/4] detect: running rules against REA semantic graph")
    by_id, by_line, relations = index_graph(evidence)
    lines_by_file = read_target_lines(target, manifest)

    accepted, rejected = [], []
    for r in RULES:
        try:
            hits = r["fn"](target, lines_by_file, by_id, by_line, relations, evidence)
        except Exception as e:  # a broken rule must not invent findings
            rejected.append({"rule": r["id"], "reason": f"rule-error: {e}"})
            continue
        for hit in hits:
            node, ok, info = hit[0], hit[1], hit[2]
            extra = hit[3] if len(hit) > 3 else None
            entry = {
                "rule": r["id"], "severity": r["severity"], "title": r["title"],
                "description": r["description"],
                "evidence": cite(node, evidence),
                "extra_evidence": extra,
                "source_excerpt": info if ok else None,
            }
            if ok:
                accepted.append(entry)
            else:
                entry["reject_reason"] = info
                rejected.append(entry)

    print("[4/4] log: writing evidence log")
    manifest_doc = {
        "pipeline": "rea-hunt",
        "run_id": run_id,
        "label": args.label,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "rea": {
            "binary": REA_BIN,
            "version": rea_version(),
            "package": "rea-agents (npm)",
            "repository": "https://github.com/morluto/rea",
            "license": "MIT",
        },
        "target": {"path": target, "files": manifest},
        "rea_evidence_id": evidence_id,
        "graph_stats": {
            "nodes": len(by_id),
            "relations": len(relations),
        },
        "rules_run": [r["id"] for r in RULES],
        "findings_accepted": len(accepted),
        "findings_rejected": len(rejected),
    }
    with open(os.path.join(run_dir, "manifest.json"), "w") as f:
        json.dump(manifest_doc, f, indent=1)
    with open(os.path.join(run_dir, "evidence-log.jsonl"), "w") as f:
        for a in accepted:
            f.write(json.dumps(a) + "\n")
    with open(os.path.join(run_dir, "rejected.jsonl"), "w") as f:
        for x in rejected:
            f.write(json.dumps(x) + "\n")

    with open(os.path.join(run_dir, "report.md"), "w") as f:
        f.write(f"# rea-hunt report, {args.label}\n\n")
        f.write(f"Run: {run_id} UTC · REA {manifest_doc['rea']['version']} · "
                f"evidence {evidence_id[:16] if evidence_id else 'n/a'}…\n\n")
        f.write(f"Target files hashed: {len(manifest)} · "
                f"accepted findings: {len(accepted)} · rejected: {len(rejected)}\n\n")
        if accepted:
            f.write("## Accepted findings (each cites REA evidence)\n\n")
            for a in accepted:
                ev = a["evidence"]
                sr = ev.get("source_range") or {}
                s = (sr.get("start") or {})
                f.write(f"### [{a['rule']}] {a['title']} ({a['severity']})\n\n")
                f.write(f"{a['description']}\n\n")
                f.write(f"- Location: `{ev.get('module_path')}` "
                        f"L{s.get('line')}:{s.get('column')}\n")
                f.write(f"- REA node: `{ev.get('node_id')}` "
                        f"({ev.get('kind')}: {ev.get('label')})\n")
                f.write(f"- REA evidence id: `{ev.get('rea_evidence_id')}`\n")
                if a.get("extra_evidence"):
                    x = a["extra_evidence"]
                    f.write(f"- Related: `{x.get('node_id')}` "
                            f"({x.get('kind')}: {x.get('label')})\n")
                f.write(f"- Source excerpt: `{a.get('source_excerpt')}`\n\n")
        else:
            f.write("## Accepted findings\n\nNone. Clean zero, no rule produced "
                    "an evidence-cited finding.\n\n")
        if rejected:
            f.write("## Rejected candidates (no citable evidence)\n\n")
            for x in rejected:
                f.write(f"- `{x.get('rule')}` {x.get('title','')}: "
                        f"{x.get('reject_reason') or x.get('reason')}\n")

    if args.sarif:
        import sarif
        sarif.write_sarif(accepted,
                          os.path.join(run_dir, "findings.sarif"))
        print("sarif: " + os.path.join(run_dir, "findings.sarif"))

    print(f"done: {run_dir}")
    print(f"accepted={len(accepted)} rejected={len(rejected)}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
