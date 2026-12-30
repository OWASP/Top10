#!/usr/bin/env python3
"""Unit, edge-case, security, and read-only smoke tests for validate_top10.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import validate_top10 as vt  # noqa: E402

SAMPLE_HTML_SCORE = """\
<table>
  <tr>
    <td>CWEs Mapped</td><td>Max Incidence Rate</td><td>Avg Incidence Rate</td>
    <td>Max Coverage</td><td>Avg Coverage</td><td>Avg Weighted Exploit</td>
    <td>Avg Weighted Impact</td><td>Total Occurrences</td><td>Total CVEs</td>
  </tr>
  <tr>
    <td>{cwe_count}</td><td>{max_inc}</td><td>{avg_inc}</td>
    <td>100.00%</td><td>42.93%</td><td>7.04</td>
    <td>3.84</td><td>{occ}</td><td>{cves}</td>
  </tr>
</table>
"""

SAMPLE_PIPE_SCORE = """\
| CWEs | Max Inc | Avg Inc | Max Cov | Avg Cov | Exploit | Impact | Total Occ | Total CVEs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| {cwe_count} | {max_inc} | {avg_inc} | 100% | 42.93% | 7.04 | 3.84 | {occ} | {cves} |
"""


def _build_synthetic_repo(
    root: Path,
    extra_locales: dict[str, dict[str, str]] | None = None,
    mkdocs_yaml: str | None = None,
    intro_text: str | None = None,
    a01_en_override: str | None = None,
    x01_en_text: str | None = None,
    include_icon_asset: bool = True,
) -> Path:
    docs = root / "2025" / "docs"
    en = docs / "en"
    assets = docs / "assets"
    en.mkdir(parents=True, exist_ok=True)
    assets.mkdir(parents=True, exist_ok=True)
    if include_icon_asset:
        (assets / "a01.png").write_bytes(b"png")

    default_a01 = (
        "# A01:2025 Broken Access Control ![icon](../assets/a01.png)\n\n"
        "## Background.\n\n"
        "Average incidence rate at 3.74%. Key CWE: *CWE-200: Exposure of Sensitive Info*.\n\n"
        "## Score table.\n\n"
        + SAMPLE_HTML_SCORE.format(
            cwe_count="2", max_inc="20.15%", avg_inc="3.74%", occ="1,839,701", cves="32,654"
        )
        + "\n## References.\n\n"
        "* [OWASP](https://owasp.org)\n\n"
        "## List of Mapped CWEs\n\n"
        "* [CWE-200 Exposure of Sensitive Info](https://cwe.mitre.org/data/definitions/200.html)\n"
        "* [CWE-201 Insertion of Sensitive Info](https://cwe.mitre.org/data/definitions/201.html)\n"
    )
    (en / "A01_2025-Broken_Access_Control.md").write_text(
        a01_en_override if a01_en_override is not None else default_a01, encoding="utf-8"
    )
    (en / "index.md").write_text(
        "# Home\n\nSee [A01](A01_2025-Broken_Access_Control.md).\n", encoding="utf-8"
    )

    if intro_text is None:
        intro_text = (
            "# Introduction\n\n"
            "* **[A01:2025 - Broken Access Control](A01_2025-Broken_Access_Control.md)** "
            "on average, 3.74% of applications had one of the 2 CWEs.\n\n"
            "In this edition, there are 2 CWEs within the 10 categories.\n"
        )
    (en / "0x00_2025-Introduction.md").write_text(intro_text, encoding="utf-8")

    if x01_en_text is not None:
        (en / "X01_2025-Next_Steps.md").write_text(x01_en_text, encoding="utf-8")

    nav_extra = "  - Next Steps: 'en/X01_2025-Next_Steps.md'\n" if x01_en_text is not None else ""
    locale_entries = ["        - locale: en\n          default: true\n          build: true"]
    alt_entries = ["    - name: en\n      link: ./en/\n      lang: en"]

    if extra_locales:
        for loc, files in extra_locales.items():
            loc_dir = docs / loc
            loc_dir.mkdir(parents=True, exist_ok=True)
            for fname, content in files.items():
                (loc_dir / fname).write_text(content, encoding="utf-8")
            locale_entries.append(
                f"        - locale: {loc}\n          build: true\n"
                "          nav_translations:\n            Home: Home"
            )
            alt_entries.append(f"    - name: {loc}\n      link: ./{loc}/\n      lang: {loc}")

    if mkdocs_yaml is None:
        mkdocs_yaml = (
            "site_name: OWASP Top 10:2025\n"
            "docs_dir: docs\n"
            "nav:\n"
            "  - Home: 'en/index.md'\n"
            "  - Intro: 'en/0x00_2025-Introduction.md'\n"
            "  - A01: 'en/A01_2025-Broken_Access_Control.md'\n"
            + nav_extra
            + "plugins:\n"
            "  - search\n"
            "  - i18n:\n"
            "      languages:\n"
            + "\n".join(locale_entries)
            + "\nextra:\n  alternate:\n"
            + "\n".join(alt_entries)
            + "\n"
        )
    (root / "2025" / "mkdocs.yml").write_text(mkdocs_yaml, encoding="utf-8")
    return root


def _codes(report: dict) -> set[str]:
    return {f["code"] for f in report["findings"]}


class ValidatorUnitTests(unittest.TestCase):
    def test_clean_edition_passes_with_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _build_synthetic_repo(Path(td))
            report = vt.run_validation(root, "2025")
            self.assertEqual(report["schema_version"], "1.0")
            self.assertEqual(report["summary"]["errors"], 0)
            self.assertEqual(report["summary"]["warnings"], 0)
            self.assertEqual(report["findings"], [])

    def test_mkdocs_invalid_yaml_and_defects(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _build_synthetic_repo(Path(td), mkdocs_yaml="plugins: [unclosed\n")
            report = vt.run_validation(root, "2025", checks={"mkdocs"})
            self.assertIn("MKDOCS_YAML_INVALID", _codes(report))

        with tempfile.TemporaryDirectory() as td:
            bad_yaml = (
                "docs_dir: docs\n"
                "nav:\n"
                "  - Home: 'en/does_not_exist.md'\n"
                "plugins:\n"
                "  - i18n:\n"
                "      nav_translations:\n"
                "        SAMPLE:\n"
                "          Home: Start\n"
                "      languages:\n"
                "        - locale: en\n"
                "          default: true\n"
                "        - locale: ja\n"
                "extra:\n"
                "  alternate:\n"
                "    - name: bad\n"
                "      lang: 'cs  material_alternate'\n"
            )
            root = _build_synthetic_repo(
                Path(td),
                extra_locales={"de": {"index.md": "# Hallo\n"}},
                mkdocs_yaml=bad_yaml,
            )
            report = vt.run_validation(root, "2025", checks={"mkdocs"})
            codes = _codes(report)
            self.assertIn("MKDOCS_NAV_MISSING", codes)
            self.assertIn("MKDOCS_DEAD_SAMPLE_BLOCK", codes)
            self.assertIn("MKDOCS_MISSING_NAV_TRANSLATIONS", codes)
            self.assertIn("MKDOCS_MISSING_LOCALE_DIR", codes)
            self.assertIn("MKDOCS_UNREGISTERED_LOCALE", codes)
            self.assertIn("MKDOCS_INVALID_ALTERNATE_LANG", codes)

    def test_parity_missing_extra_file_and_missing_icon(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            a01_no_icon = (
                "# A01\n\n## Background\n\n## Score table\n\n"
                + SAMPLE_HTML_SCORE.format(
                    cwe_count="2", max_inc="20.15%", avg_inc="3.74%", occ="1,839,701", cves="32,654"
                )
                + "\n## CWEs\n\n"
                "* [CWE-200 X](https://cwe.mitre.org/data/definitions/200.html)\n"
                "* [CWE-201 Y](https://cwe.mitre.org/data/definitions/201.html)\n"
            )
            root = _build_synthetic_repo(
                Path(td),
                extra_locales={
                    "ko": {
                        "A01_2025-Broken_Access_Control.md": a01_no_icon,
                        "README-ko.md": "# Extra\n",
                    }
                },
            )
            report = vt.run_validation(root, "2025", checks={"parity"})
            codes = _codes(report)
            self.assertIn("MISSING_LOCALE_FILE", codes)
            self.assertIn("EXTRA_LOCALE_FILE", codes)
            self.assertIn("MISSING_CATEGORY_ICON", codes)

    def test_scores_locale_formats_and_pipe_tables(self) -> None:
        eu_a01 = (
            "# A01 ![icon](../assets/a01.png)\n\n## S\n\n"
            + SAMPLE_HTML_SCORE.format(
                cwe_count="2", max_inc="20,15%", avg_inc="3,74%", occ="1.839.701", cves="32654"
            )
            + "\n## List\n\n"
            "* [CWE-200 X](https://cwe.mitre.org/data/definitions/200.html)\n"
            "* [CWE-201 Y](https://cwe.mitre.org/data/definitions/201.html)\n"
        )
        fa_a01 = (
            "# A01 ![icon](../assets/a01.png)\n\n## جدول\n\n"
            + SAMPLE_PIPE_SCORE.format(
                cwe_count="2", max_inc="20.15%", avg_inc="3.74%", occ="1,839,701", cves="32,654"
            )
            + "\n## لیست\n\n"
            "* [CWE-200 X](https://cwe.mitre.org/data/definitions/200.html)\n"
            "* [CWE-201 Y](https://cwe.mitre.org/data/definitions/201.html)\n"
        )
        bad_a01 = (
            "# A01 ![icon](../assets/a01.png)\n\n## S\n\n"
            + SAMPLE_HTML_SCORE.format(
                cwe_count="2", max_inc="20.15%", avg_inc="9.99%", occ="1,839,701", cves="32,654"
            )
            + "\n## List\n\n"
            "* [CWE-200 X](https://cwe.mitre.org/data/definitions/200.html)\n"
            "* [CWE-201 Y](https://cwe.mitre.org/data/definitions/201.html)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = _build_synthetic_repo(
                Path(td),
                extra_locales={
                    "it": {"A01_2025-Broken_Access_Control.md": eu_a01},
                    "fa": {"A01_2025-Broken_Access_Control.md": fa_a01},
                    "es": {"A01_2025-Broken_Access_Control.md": bad_a01},
                },
            )
            report = vt.run_validation(root, "2025", checks={"scores"})
            # Only 'es' should mismatch; 'it' and 'fa' normalize cleanly!
            score_errs = [f for f in report["findings"] if f["code"] == "SCORE_TABLE_MISMATCH"]
            self.assertEqual([f["locale"] for f in score_errs], ["es"])

    def test_cwes_mismatch_duplicate_and_x01_copy_collision(self) -> None:
        bad_a01_en = (
            "# A01 ![icon](../assets/a01.png)\n\n## Background.\n\n"
            "## Score table.\n\n"
            + SAMPLE_HTML_SCORE.format(
                cwe_count="3", max_inc="20.15%", avg_inc="3.74%", occ="1,839,701", cves="32,654"
            )
            + "\n## List of Mapped CWEs\n\n"
            "* [CWE-477 Use of Obsolete Function](https://cwe.mitre.org/data/definitions/447.html)\n"
            "* [CWE-200 Info](https://cwe.mitre.org/data/definitions/200.html)\n"
            "* [CWE-200 Duplicate](https://cwe.mitre.org/data/definitions/200.html)\n"
        )
        x01_copy = (
            "# Next Steps\n\n"
            "## X01:2025 Lack of Application Resilience\n\n"
            "### Score table.\n\n"
            + SAMPLE_HTML_SCORE.format(
                cwe_count="5", max_inc="10.00%", avg_inc="1.00%", occ="100", cves="10"
            )
            + "\n### List of Mapped CWEs\n\n"
            "* [CWE-447 Obsolete](https://cwe.mitre.org/data/definitions/447.html)\n"
            "* [CWE-200 Info](https://cwe.mitre.org/data/definitions/200.html)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = _build_synthetic_repo(
                Path(td),
                a01_en_override=bad_a01_en,
                x01_en_text=x01_copy,
                extra_locales={
                    "it": {
                        "A01_2025-Broken_Access_Control.md": (
                            "# A01 ![icon](../assets/a01.png)\n\n## Bg\n\n## Score\n\n"
                            + SAMPLE_HTML_SCORE.format(
                                cwe_count="3", max_inc="20.15%", avg_inc="3.74%", occ="1,839,701", cves="32,654"
                            )
                            + "\n## Elenco CWE\n\n"
                            "* [CWE-200 Info](https://cwe.mitre.org/data/definitions/200.html)\n"
                        )
                    }
                },
            )
            report = vt.run_validation(root, "2025", checks={"cwes", "scores"})
            codes = _codes(report)
            self.assertIn("CWE_ID_URL_MISMATCH", codes)
            self.assertIn("CWE_DUPLICATE_IN_PAGE", codes)
            self.assertIn("CWE_SET_MISMATCH", codes)
            self.assertIn("CWE_LIST_COPY_COLLISION", codes)
            self.assertIn("SCORE_TABLE_CWE_COUNT_MISMATCH", codes)

    def test_intro_and_prose_discrepancies(self) -> None:
        bad_a01 = (
            "# A01 ![icon](../assets/a01.png)\n\n## Background.\n\n"
            "This has an average incidence rate at 5.19% and cites "
            "*CWE-477: Use of Obsolete Function*.\n\n"
            "## Score table.\n\n"
            + SAMPLE_HTML_SCORE.format(
                cwe_count="2", max_inc="20.15%", avg_inc="3.74%", occ="1,839,701", cves="32,654"
            )
            + "\n## List of Mapped CWEs\n\n"
            "* [CWE-447 Use of Obsolete Function](https://cwe.mitre.org/data/definitions/447.html)\n"
            "* [CWE-200 Info](https://cwe.mitre.org/data/definitions/200.html)\n"
        )
        bad_intro = (
            "# Introduction\n\n"
            "* **[A01:2025 - Broken Access Control](A01_2025-Broken_Access_Control.md)** "
            "on average, 3.73% of applications had one of the 5 CWEs.\n\n"
            "In this edition, there are 99 CWEs within the 10 categories.\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = _build_synthetic_repo(Path(td), a01_en_override=bad_a01, intro_text=bad_intro)
            report = vt.run_validation(root, "2025", checks={"intro"})
            codes = _codes(report)
            self.assertIn("INTRO_INCIDENCE_MISMATCH", codes)
            self.assertIn("INTRO_CWE_COUNT_MISMATCH", codes)
            self.assertIn("INTRO_TOTAL_CWE_MISMATCH", codes)
            self.assertIn("PROSE_INCIDENCE_MISMATCH", codes)
            self.assertIn("PROSE_CWE_MISMATCH", codes)

    def test_links_checks_code_fence_traversal_and_anchors(self) -> None:
        doc = (
            "# Heading {#custom-id}\n\n"
            "Valid explicit [ok](#custom-id), valid auto [h](#heading).\n"
            "Broken [bad](missing.md), broken anchor [anc](#nope).\n"
            "Malformed [m]((https://owasp.org/test).\n"
            "Traversal [esc](../../../../../../etc/passwd).\n"
            "Root relative [rr](/www-chapter-germany/).\n\n"
            "```markdown\n"
            "[ignored](does_not_exist.md) [ignored_anc](#ghost)\n"
            "```\n\n"
            "Inline code `[also_ignored](nope.md)`.\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = _build_synthetic_repo(Path(td), extra_locales={"de": {"index.md": doc}})
            report = vt.run_validation(root, "2025", requested_locales=["de"], checks={"links"})
            codes = _codes(report)
            self.assertIn("BROKEN_LOCAL_LINK", codes)
            self.assertIn("BROKEN_ANCHOR", codes)
            self.assertIn("MALFORMED_LINK_URL", codes)
            self.assertIn("PATH_TRAVERSAL_LINK", codes)
            self.assertIn("ROOT_RELATIVE_LINK", codes)
            # Ensure code-fence and inline-code examples did NOT trigger findings
            msgs = " ".join(f["message"] for f in report["findings"])
            self.assertNotIn("does_not_exist.md", msgs)
            self.assertNotIn("ghost", msgs)
            self.assertNotIn("nope.md", msgs)

    def test_cli_exit_codes_advisory_json_and_github_escaping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _build_synthetic_repo(
                Path(td),
                extra_locales={"de": {"index.md": "# Title\n\n[x](bad|pipe%20%0A.md)\n"}},
            )
            # Strict mode returns exit 1 on errors
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_strict = vt.main(["--repo-root", str(root), "--edition", "2025", "--format", "json"])
            self.assertEqual(rc_strict, 1)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["edition"], "2025")
            self.assertGreater(parsed["summary"]["errors"], 0)

            # Advisory mode always returns 0
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc_adv = vt.main(["--repo-root", str(root), "--edition", "2025", "--advisory"])
            self.assertEqual(rc_adv, 0)

            # GitHub annotation & markdown table escaping
            sample_report = {
                "schema_version": "1.0",
                "edition": "2025",
                "locales_checked": ["en"],
                "summary": {"errors": 1, "warnings": 0, "by_check": {"links": 1}},
                "findings": [
                    {
                        "severity": "error",
                        "check": "links",
                        "locale": "en",
                        "file": "a:b,c%d.md",
                        "line": 7,
                        "code": "TEST_ESC",
                        "message": "line1\n::error::inject\r100%|cell",
                    }
                ],
            }
            ann = vt.format_github_annotations(sample_report, advisory=True)
            self.assertTrue(ann.startswith("::warning "))
            self.assertIn("file=a%3Ab%2Cc%25d.md", ann)
            self.assertIn("line1%0A::error::inject%0D100%25|cell", ann)
            summary = vt.format_github_summary(sample_report, advisory=True)
            self.assertIn("100%\\|cell", summary)
            self.assertNotIn("\n::error::inject", summary)

            # GITHUB_STEP_SUMMARY write path
            summary_path = Path(td) / "summary.md"
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary_path)}):
                with contextlib.redirect_stdout(io.StringIO()):
                    rc_gh = vt.main(
                        ["--repo-root", str(root), "--edition", "2025", "--format", "github", "--advisory"]
                    )
            self.assertEqual(rc_gh, 0)
            self.assertTrue(summary_path.exists())
            self.assertIn("Validation Summary (Advisory)", summary_path.read_text(encoding="utf-8"))

    def test_invalid_cli_inputs_return_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with contextlib.redirect_stderr(io.StringIO()):
                rc_missing = vt.main(["--repo-root", td, "--edition", "2025"])
            self.assertEqual(rc_missing, 2)

            root = _build_synthetic_repo(Path(td) / "repo")
            with contextlib.redirect_stderr(io.StringIO()):
                rc_bad_loc = vt.main(["--repo-root", str(root), "--edition", "2025", "--locale", "zz"])
            self.assertEqual(rc_bad_loc, 2)
            with contextlib.redirect_stderr(io.StringIO()):
                rc_bad_chk = vt.main(["--repo-root", str(root), "--edition", "2025", "--checks", "bogus"])
            self.assertEqual(rc_bad_chk, 2)

    def test_multiline_cwe_link_and_unclosed_fence(self) -> None:
        wrapped_a01 = (
            "# A01 ![icon](../assets/a01.png)\n\n## Bg\n\n## Score\n\n"
            + SAMPLE_HTML_SCORE.format(
                cwe_count="2", max_inc="20.15%", avg_inc="3.74%", occ="1,839,701", cves="32,654"
            )
            + "\n## Lista de CWE\n\n"
            "* [CWE-200 Exposure of Sensitive\n Info](https://cwe.mitre.org/data/definitions/200.html)\n"
            "* [CWE-201 Insertion](https://cwe.mitre.org/data/definitions/201.html)\n"
        )
        unclosed = "# Broken\n\n```java\nint x = 1;\n\n## Hidden\n[bad](missing.md)\n"
        with tempfile.TemporaryDirectory() as td:
            root = _build_synthetic_repo(
                Path(td),
                extra_locales={
                    "es": {"A01_2025-Broken_Access_Control.md": wrapped_a01},
                    "fa": {"index.md": unclosed},
                },
            )
            report = vt.run_validation(root, "2025", checks={"cwes", "links"})
            self.assertNotIn("CWE_SET_MISMATCH", _codes(report))
            fence_errs = [f for f in report["findings"] if f["code"] == "UNCLOSED_CODE_FENCE"]
            self.assertEqual(len(fence_errs), 1)
            self.assertEqual(fence_errs[0]["locale"], "fa")
            self.assertEqual(fence_errs[0]["line"], 3)

    def test_locale_filter_skips_en_intro_checks(self) -> None:
        bad_intro = (
            "# Introduction\n\n"
            "* **[A01:2025 - Broken Access Control](A01_2025-Broken_Access_Control.md)** "
            "on average, 9.99% of applications had one of the 99 CWEs.\n"
        )
        clean_a01 = (
            "# A01 ![icon](../assets/a01.png)\n\n## Bg\n\n## Score\n\n"
            + SAMPLE_HTML_SCORE.format(
                cwe_count="2", max_inc="20.15%", avg_inc="3.74%", occ="1,839,701", cves="32,654"
            )
            + "\n## List\n\n"
            "* [CWE-200 X](https://cwe.mitre.org/data/definitions/200.html)\n"
            "* [CWE-201 Y](https://cwe.mitre.org/data/definitions/201.html)\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = _build_synthetic_repo(
                Path(td),
                intro_text=bad_intro,
                extra_locales={
                    "pt-BR": {
                        "A01_2025-Broken_Access_Control.md": clean_a01,
                        "0x00_2025-Introduction.md": "# Intro\n",
                        "index.md": "# Home\n",
                    }
                },
            )
            report = vt.run_validation(root, "2025", requested_locales=["pt-BR"])
            self.assertEqual(report["summary"]["errors"], 0)
            self.assertEqual(report["findings"], [])

    def test_live_2025_repository_smoke(self) -> None:
        """Read-only smoke test against the real OWASP/Top10 2025 tree."""
        report = vt.run_validation(REPO_ROOT, "2025")
        self.assertEqual(report["edition"], "2025")
        self.assertIn("en", report["locales_checked"])
        self.assertGreaterEqual(len(report["locales_checked"]), 10)
        codes = _codes(report)
        # Ensure known baseline checks execute cleanly without crashing
        for expected in (
            "MKDOCS_INVALID_ALTERNATE_LANG",
            "MISSING_LOCALE_FILE",
            "CWE_LIST_COPY_COLLISION",
            "SCORE_TABLE_CWE_COUNT_MISMATCH",
            "UNCLOSED_CODE_FENCE",
        ):
            self.assertIn(expected, codes)
        # Verify wrapped CWE-547 in es/A02 is no longer a false positive
        es_a02_cwe = [
            f
            for f in report["findings"]
            if f["code"] == "CWE_SET_MISMATCH" and "docs/es/A02_" in f["file"]
        ]
        self.assertEqual(es_a02_cwe, [])


if __name__ == "__main__":
    unittest.main()
