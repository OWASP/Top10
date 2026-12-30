#!/usr/bin/env python3
"""Unit, security-hardening, and live smoke tests for analyze_sarif_coverage.py."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_sarif_coverage as asc  # noqa: E402


class SarifAnalyzerTests(unittest.TestCase):
    def test_multi_scanner_sarif_rule_vs_hit_and_drift(self) -> None:
        sarif_codeql = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "CodeQL",
                            "rules": [
                                {
                                    "id": "py/sql-injection",
                                    "properties": {"tags": ["security", "external/cwe/cwe-089"]},
                                },
                                {
                                    # Enabled rule with 0 hits -> tested_clean for A04!
                                    "id": "py/weak-hash",
                                    "properties": {"cwe": "CWE-327"},
                                },
                                {
                                    "id": "py/ssrf",
                                    "relationships": [
                                        {
                                            "target": {
                                                "id": "CWE-918",
                                                "toolComponent": {"name": "CWE"},
                                            }
                                        }
                                    ],
                                },
                            ],
                        }
                    },
                    "results": [
                        {"ruleId": "py/sql-injection", "level": "error"},
                        {"ruleId": "py/ssrf", "level": "error"},
                    ],
                }
            ],
        }
        sarif_semgrep = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Semgrep", "rules": []}},
                    "results": [
                        {
                            "ruleId": "custom.unmapped",
                            "level": "warning",
                            "taxa": [{"id": "CWE-99999", "toolComponent": {"name": "CWE"}}],
                        }
                    ],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "codeql.sarif"
            p2 = Path(td) / "semgrep.sarif"
            p1.write_text(json.dumps(sarif_codeql), encoding="utf-8")
            p2.write_text(json.dumps(sarif_semgrep), encoding="utf-8")

            report = asc.analyze_coverage(REPO_ROOT, [p1, p2])
            s = report["summary"]
            self.assertEqual(s["total_findings"], 3)
            self.assertEqual(s["mapped_findings_2025"], 2)
            self.assertEqual(s["unmapped_findings"], 1)
            self.assertEqual(s["unmapped_cwe_ids"], ["CWE-99999"])
            self.assertGreater(s["blind_spot_categories"], 0)

            cats = {c["code"]: c for c in report["categories"]}
            self.assertEqual(cats["A01"]["status"], "covered_with_hits")
            self.assertIn("CWE-918", cats["A01"]["hit_cwe_ids"])
            self.assertEqual(cats["A05"]["status"], "covered_with_hits")
            self.assertIn("CWE-89", cats["A05"]["hit_cwe_ids"])
            # CWE-327 has rule enabled, 0 hits -> tested_clean (not blind spot!)
            self.assertEqual(cats["A04"]["status"], "tested_clean")
            self.assertEqual(cats["A04"]["finding_hits"], 0)
            self.assertEqual(cats["A04"]["rule_covered_cwes"], 1)
            # A03 has neither rules nor findings -> blind_spot
            self.assertEqual(cats["A03"]["status"], "blind_spot")

            # Verify 2021 -> 2025 drift includes CWE-918 (A10 -> A01) and CWE-89 (A03 -> A05)
            drift = {d["cwe"]: d for d in report["reclassification_drift"]}
            self.assertEqual(drift["CWE-918"]["from_2021"], ["A10"])
            self.assertEqual(drift["CWE-918"]["to_2025"], ["A01"])
            self.assertEqual(drift["CWE-89"]["from_2021"], ["A03"])
            self.assertEqual(drift["CWE-89"]["to_2025"], ["A05"])

    def test_json_and_csv_inputs_and_fail_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pj = Path(td) / "manual.json"
            pc = Path(td) / "pentest.csv"
            pj.write_text(json.dumps({"cwes": ["CWE-200", "CWE-079"]}), encoding="utf-8")
            pc.write_text("cwe,severity,tool\nCWE-502;CWE-778,high,manual\n", encoding="utf-8")

            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc = asc.main(
                    [
                        "--repo-root",
                        str(REPO_ROOT),
                        "--input",
                        str(pj),
                        "--input",
                        str(pc),
                        "--format",
                        "json",
                        "--fail-on-uncovered-category",
                    ]
                )
            self.assertEqual(rc, 1)
            parsed = json.loads(out_buf.getvalue())
            cats = {c["code"]: c for c in parsed["categories"]}
            self.assertEqual(cats["A08"]["status"], "covered_with_hits")
            self.assertEqual(cats["A09"]["status"], "covered_with_hits")

    def test_live_2021_to_2025_diff_mode(self) -> None:
        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf):
            rc = asc.main(["--repo-root", str(REPO_ROOT), "--mode", "diff", "--format", "json"])
        self.assertEqual(rc, 0)
        report = json.loads(out_buf.getvalue())
        s = report["summary"]
        self.assertEqual(s["unique_cwes_2021"], 196)
        self.assertEqual(s["unique_cwes_2025"], 249)
        self.assertEqual(s["shared_cwes"], 164)
        # Includes the duplicate 2021 CWE mapped in both A02 and A07 consolidated into A07:2025
        self.assertEqual(s["reclassified_cwes"], 103)
        self.assertEqual(s["added_in_2025"], 85)
        self.assertEqual(s["dropped_after_2021"], 32)
        self.assertTrue(all(e["from_2021"] != e["to_2025"] for e in report["migration_edges"]))

    def test_security_hardening_cwe400_cwe1236_and_sanitization(self) -> None:
        # CWE-1236 CSV formula neutralization
        self.assertEqual(asc.csv_safe("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0")
        self.assertEqual(asc.csv_safe("+1+1"), "'+1+1")
        self.assertEqual(asc.csv_safe("-2+3"), "'-2+3")
        self.assertEqual(asc.csv_safe("@SUM(A1)"), "'@SUM(A1)")
        self.assertEqual(asc.csv_safe("safe"), "safe")

        # ANSI / control char stripping & Markdown pipe escaping
        dirty = "evil\x1b[31mred\x1b[0m\nline|pipe\x07"
        cleaned = asc.strip_control_chars(dirty)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x07", cleaned)
        self.assertNotIn("\n", cleaned)
        self.assertIn("\\|pipe", asc.md_escape(dirty))

        # CWE-400 max-input-bytes enforcement & non-regular file rejection
        with tempfile.TemporaryDirectory() as td:
            big = Path(td) / "big.json"
            big.write_text('{"cwes": ["CWE-89"]}', encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                rc_big = asc.main(
                    ["--repo-root", str(REPO_ROOT), "--input", str(big), "--max-input-bytes", "5"]
                )
            self.assertEqual(rc_big, 2)
            with contextlib.redirect_stderr(io.StringIO()):
                rc_dir = asc.main(["--repo-root", str(REPO_ROOT), "--input", td])
            self.assertEqual(rc_dir, 2)

    def test_all_output_formats_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inp = Path(td) / "scan.json"
            out = Path(td) / "report.csv"
            inp.write_text(json.dumps({"cwes": ["CWE-89"]}), encoding="utf-8-sig")
            rc = asc.main(
                [
                    "--repo-root",
                    str(REPO_ROOT),
                    "--input",
                    str(inp),
                    "--format",
                    "csv",
                    "--output",
                    str(out),
                ]
            )
            self.assertEqual(rc, 0)
            csv_text = out.read_text(encoding="utf-8")
            self.assertTrue(csv_text.startswith("category,title,status,"))
            self.assertIn("A05,Injection,covered_with_hits", csv_text)

            for fmt in ("text", "markdown", "csv", "json"):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    self.assertEqual(
                        asc.main(["--repo-root", str(REPO_ROOT), "--mode", "diff", "--format", fmt]),
                        0,
                    )
                self.assertTrue(buf.getvalue().strip())

    def test_invalid_inputs_exit_2(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(asc.main(["--repo-root", str(REPO_ROOT), "--mode", "map"]), 2)
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.sarif"
            bad.write_text("{not valid json", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    asc.main(["--repo-root", str(REPO_ROOT), "--input", str(bad)]), 2
                )
            bad_csv = Path(td) / "bad.csv"
            bad_csv.write_text("foo,bar\n1,2\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    asc.main(["--repo-root", str(REPO_ROOT), "--input", str(bad_csv)]), 2
                )


if __name__ == "__main__":
    unittest.main()
