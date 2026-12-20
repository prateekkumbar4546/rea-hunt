#!/usr/bin/env python3
"""SARIF export tests: structure checks against the SARIF 2.1.0 basics.

No third-party schema validator is required; these checks cover the
fields code-scanning UIs rely on: schema/version, one run, tool driver
with rule metadata, and per-result ruleId/level/message/locations.
Run: python3 tests/test_sarif.py
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import sarif  # noqa: E402

FIXTURE = os.path.join(HERE, "fixtures", "findings.jsonl")
CHECKS = []


def check(name, cond):
    CHECKS.append((name, bool(cond)))
    if not cond:
        print("FAIL: %s" % name)


def validate_sarif_basics(doc, expected_results):
    check("schema is SARIF 2.1.0",
          doc.get("$schema", "").endswith("sarif-2.1.0.json"))
    check("version is 2.1.0", doc.get("version") == "2.1.0")
    runs = doc.get("runs")
    check("exactly one run", isinstance(runs, list) and len(runs) == 1)
    driver = runs[0]["tool"]["driver"]
    check("driver name", driver.get("name") == "rea-hunt")
    check("driver version present", bool(driver.get("version")))
    rules = driver.get("rules")
    check("driver rules is a list", isinstance(rules, list))
    rule_ids = [r["id"] for r in rules]
    check("rule ids unique", len(rule_ids) == len(set(rule_ids)))
    for r in rules:
        check("rule %s has shortDescription" % r["id"],
              bool(r.get("shortDescription", {}).get("text")))
        check("rule %s default level valid" % r["id"],
              r.get("defaultConfiguration", {}).get("level")
              in ("error", "warning", "note", "none"))
    results = runs[0].get("results")
    check("result count", isinstance(results, list)
          and len(results) == expected_results)
    for res in results:
        check("result ruleId declared in driver",
              res.get("ruleId") in rule_ids)
        check("result level valid",
              res.get("level") in ("error", "warning", "note", "none"))
        check("result message text", bool(res.get("message", {})
                                          .get("text")))
        locs = res.get("locations")
        check("result has a location", isinstance(locs, list) and locs)
        phys = locs[0].get("physicalLocation", {})
        check("location has artifact uri",
              bool(phys.get("artifactLocation", {}).get("uri")))
        region = phys.get("region", {})
        if "startLine" in region:
            check("startLine >= 1", region["startLine"] >= 1)
        check("result has fingerprint",
              bool(res.get("partialFingerprints")))


def main():
    findings = sarif.load_findings(FIXTURE)
    check("fixture has 3 findings", len(findings) == 3)

    doc = sarif.findings_to_sarif(findings)
    # Must round-trip as plain JSON.
    doc = json.loads(json.dumps(doc))
    validate_sarif_basics(doc, expected_results=3)

    results = doc["runs"][0]["results"]
    by_rule = {r["ruleId"]: r for r in results}
    check("high maps to error", by_rule["R1"]["level"] == "error")
    check("medium maps to warning", by_rule["R4"]["level"] == "warning")
    r1 = by_rule["R1"]["locations"][0]["physicalLocation"]
    check("JS uri is module path",
          r1["artifactLocation"]["uri"] == "main.js")
    check("JS region line/column",
          r1["region"]["startLine"] == 15
          and r1["region"]["startColumn"] == 9)
    check("JS snippet carries excerpt",
          r1["region"]["snippet"]["text"] == "return eval(expr);")
    r11 = by_rule["R11"]["locations"][0]
    check("native logical location is the function",
          r11["logicalLocations"][0]["name"] == "handle_input")
    check("native snippet carries cited line",
          "strcpy" in r11["physicalLocation"]["region"]
          ["snippet"]["text"])

    # Fingerprints are stable across exports of the same findings.
    again = sarif.findings_to_sarif(findings)
    check("fingerprints stable",
          [r["partialFingerprints"] for r in results]
          == [r["partialFingerprints"]
              for r in again["runs"][0]["results"]])

    # A clean zero exports as a valid log with no results.
    empty = sarif.findings_to_sarif([])
    validate_sarif_basics(empty, expected_results=0)
    check("empty export has no rules",
          empty["runs"][0]["tool"]["driver"]["rules"] == [])

    # CLI end to end on the fixture.
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "findings.sarif")
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "sarif.py"), FIXTURE,
             "-o", out], capture_output=True, text=True)
        check("CLI exits 0", proc.returncode == 0)
        with open(out, encoding="utf-8") as fh:
            cli_doc = json.load(fh)
        check("CLI output matches library output", cli_doc == doc)

    failed = [n for n, ok in CHECKS if not ok]
    print("test_sarif: %d/%d checks passed"
          % (len(CHECKS) - len(failed), len(CHECKS)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
