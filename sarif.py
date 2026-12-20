#!/usr/bin/env python3
"""Export rea-hunt accepted findings as SARIF 2.1.0.

Reads an evidence-log.jsonl written by hunt.py (JS stage) or
hunt_native.py (native stage) and writes a SARIF log that code-scanning
UIs (for example GitHub code scanning) can ingest. Only accepted,
evidence-cited findings are exported; rejected candidates never appear.

Usage:
    python3 sarif.py runs/<label>-<timestamp>/evidence-log.jsonl
    python3 sarif.py runs/<label>-<timestamp>/evidence-log.jsonl -o findings.sarif

hunt.py and hunt_native.py also accept --sarif to write findings.sarif
into the run directory directly.
"""
import argparse
import hashlib
import json
import os
import sys

TOOL_NAME = "rea-hunt"
TOOL_VERSION = "0.2.0"
SARIF_SCHEMA = ("https://json.schemastore.org/sarif-2.1.0.json")

# rea-hunt severity -> SARIF result level. Severity describes the sink,
# not proven exploitability (see README), so nothing maps above error.
LEVELS = {"high": "error", "medium": "warning", "low": "note"}


def _fingerprint(*parts):
    h = hashlib.sha256("\x1f".join(str(p) for p in parts).encode())
    return h.hexdigest()


def _rule_metadata(findings):
    """One SARIF reportingDescriptor per distinct rule, sorted by id."""
    rules = {}
    for f in findings:
        rid = f.get("rule")
        if not rid or rid in rules:
            continue
        title = f.get("title") or rid
        desc = f.get("description") or title
        rules[rid] = {
            "id": rid,
            "name": "".join(w.capitalize() for w in
                            "".join(c if c.isalnum() else " "
                                    for c in title).split()) or rid,
            "shortDescription": {"text": title},
            "fullDescription": {"text": desc},
            "defaultConfiguration": {
                "level": LEVELS.get(f.get("severity"), "warning")},
            "properties": {"severity": f.get("severity"),
                           "tags": ["security"]},
        }
    def natural(rid):
        digits = "".join(c for c in rid if c.isdigit())
        return (rid.rstrip("0123456789"), int(digits) if digits else 0)

    return [rules[k] for k in sorted(rules, key=natural)]


def _js_location(finding):
    ev = finding.get("evidence") or {}
    sr = ev.get("source_range") or {}
    start = sr.get("start") or {}
    end = sr.get("end") or {}
    region = {}
    if start.get("line"):
        region["startLine"] = int(start["line"])
    if start.get("column"):
        region["startColumn"] = int(start["column"])
    if end.get("line") and end["line"] != start.get("line"):
        region["endLine"] = int(end["line"])
    if end.get("column"):
        region["endColumn"] = int(end["column"])
    if finding.get("source_excerpt"):
        region["snippet"] = {"text": finding["source_excerpt"]}
    loc = {"physicalLocation": {
        "artifactLocation": {"uri": ev.get("module_path") or "unknown"},
    }}
    if region:
        loc["physicalLocation"]["region"] = region
    return loc


def _native_location(finding, artifact_uri):
    lines = [l for l in (finding.get("lines") or []) if l]
    loc = {"physicalLocation": {
        "artifactLocation": {"uri": artifact_uri or "native-target"},
    }}
    if lines:
        loc["physicalLocation"]["region"] = {
            "snippet": {"text": "\n".join(lines)}}
    logical = []
    if finding.get("func"):
        logical.append({"name": finding["func"], "kind": "function"})
    if logical:
        loc["logicalLocations"] = logical
    return loc


def finding_to_result(finding, artifact_uri=None):
    rid = finding.get("rule") or "R?"
    title = finding.get("title") or rid
    desc = finding.get("description") or title
    if finding.get("evidence"):
        location = _js_location(finding)
        ev = finding["evidence"]
        props = {"node_id": ev.get("node_id"),
                 "rea_evidence_id": ev.get("rea_evidence_id"),
                 "severity": finding.get("severity")}
        fp_parts = (rid, ev.get("module_path"), ev.get("node_id"))
    else:
        location = _native_location(finding, artifact_uri)
        props = {"function": finding.get("func"),
                 "address": finding.get("addr"),
                 "severity": finding.get("severity")}
        fp_parts = (rid, finding.get("func"), finding.get("addr"),
                    "\n".join(finding.get("lines") or []))
    return {
        "ruleId": rid,
        "level": LEVELS.get(finding.get("severity"), "warning"),
        "message": {"text": "%s: %s" % (title, desc)},
        "locations": [location],
        "partialFingerprints": {
            "reaHuntFinding/v1": _fingerprint(*fp_parts)},
        "properties": {k: v for k, v in props.items() if v is not None},
    }


def findings_to_sarif(findings, artifact_uri=None):
    """Build a SARIF 2.1.0 log dict from accepted finding dicts."""
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME,
                "version": TOOL_VERSION,
                "rules": _rule_metadata(findings),
            }},
            "results": [finding_to_result(f, artifact_uri)
                        for f in findings],
        }],
    }


def load_findings(path):
    findings = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                findings.append(json.loads(line))
    return findings


def write_sarif(findings, out_path, artifact_uri=None):
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(findings_to_sarif(findings, artifact_uri), fh, indent=2)
        fh.write("\n")
    return out_path


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Export rea-hunt evidence-log.jsonl as SARIF 2.1.0")
    ap.add_argument("evidence_log", help="path to evidence-log.jsonl")
    ap.add_argument("-o", "--output",
                    help="output path (default: findings.sarif next to "
                         "the evidence log)")
    ap.add_argument("--artifact-uri",
                    help="artifact URI for native findings, which have "
                         "no source file (default: native-target)")
    args = ap.parse_args(argv)
    if not os.path.isfile(args.evidence_log):
        print("ERROR: not found: %s" % args.evidence_log, file=sys.stderr)
        return 2
    findings = load_findings(args.evidence_log)
    out = args.output or os.path.join(
        os.path.dirname(os.path.abspath(args.evidence_log)),
        "findings.sarif")
    write_sarif(findings, out, artifact_uri=args.artifact_uri)
    print("wrote %s (%d results)" % (out, len(findings)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
