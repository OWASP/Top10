#!/usr/bin/env python3
"""Read-only consistency and i18n parity validator for OWASP Top 10 editions.

Validates MkDocs configuration, locale file/icon parity, score-table numerical
parity, mapped CWE sets, Introduction/prose consistency, and local/anchor links
without modifying repository files or making network calls.
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
import html
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Iterable
from urllib.parse import unquote

try:
    import yaml
except ImportError:  # pragma: no cover - exercised only when PyYAML absent
    yaml = None  # type: ignore[assignment]

SCHEMA_VERSION = "1.0"
SUPPORTED_EDITIONS = ("2025", "2021")
ALL_CHECKS = ("mkdocs", "parity", "scores", "cwes", "intro", "links")
SEVERITY_RANK = {"warning": 1, "error": 2}
MAX_GITHUB_ANNOTATIONS = 50
MAX_CWE_SAMPLE = 6

CATEGORY_FILE_RE = re.compile(r"^(A(?:0[1-9]|10))_\d{4}-.+\.md$")
FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
INLINE_CODE_RE = re.compile(r"(`+)(?:(?!\1).)+?\1")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
ATTR_ID_RE = re.compile(r"\{\s*#([^\s}]+)\s*\}")
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
IMAGE_RE = re.compile(r"!\[[^\]]*\]\(([^)#\s]+)(?:#[^)\s]*)?\)")
CWE_LINK_RE = re.compile(
    r"\[([^\]]*?\bCWE-(\d+)\b[^\]]*?)\]\(([^)\s]+)\)", re.IGNORECASE
)
CWE_URL_ID_RE = re.compile(
    r"^https?://cwe\.mitre\.org/data/definitions/(\d+)\.html$", re.IGNORECASE
)
CWE_CANONICAL_URL = "https://cwe.mitre.org/data/definitions/{cid}.html"
HTML_TABLE_RE = re.compile(r"<table\b[^>]*>(.*?)</table>", re.IGNORECASE | re.DOTALL)
HTML_ROW_RE = re.compile(r"<tr\b[^>]*>(.*?)</tr>", re.IGNORECASE | re.DOTALL)
HTML_CELL_RE = re.compile(r"<t[dh]\b[^>]*>(.*?)</t[dh]>", re.IGNORECASE | re.DOTALL)
HTML_TAG_RE = re.compile(r"<[^>]+>")
PIPE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?(?:\s*\|\s*:?-{2,}:?)+\s*\|?\s*$")
PROSE_CWE_RE = re.compile(r"\*?CWE-(\d+)\s*:\s*([^,\n*;()]+(?:\([^)]*\))?)", re.IGNORECASE)
EXTERNAL_SCHEME_RE = re.compile(r"^(?:https?|mailto|ftp|tel):", re.IGNORECASE)
X_SECTION_RE = re.compile(r"^##\s+(X\d\d:\d{4}.*)$", re.MULTILINE)


@dataclass(frozen=True)
class Finding:
    severity: str
    check: str
    locale: str
    file: str
    line: int | None
    code: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CweEntry:
    line: int
    text_id: str
    url_id: str | None
    url: str
    label: str


@dataclass(frozen=True)
class ScoreTable:
    line: int
    cells: list[str]
    kind: str  # "html" or "pipe"


class ConfigError(Exception):
    """Raised on invalid CLI arguments, missing edition, or missing PyYAML."""


def rel_posix(path: Path, repo_root: Path) -> str:
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def read_utf8(path: Path, repo_root: Path, locale: str, findings: list[Finding]) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        findings.append(
            Finding(
                severity="error",
                check="parity",
                locale=locale,
                file=rel_posix(path, repo_root),
                line=None,
                code="ENCODING_ERROR",
                message=f"File is not valid UTF-8: {exc}",
            )
        )
        return None
    except OSError as exc:
        findings.append(
            Finding(
                severity="error",
                check="parity",
                locale=locale,
                file=rel_posix(path, repo_root),
                line=None,
                code="READ_ERROR",
                message=f"Unable to read file: {exc}",
            )
        )
        return None


def strip_fenced_code_blocks(text: str) -> str:
    """Blank out fenced code block lines while preserving line numbering."""
    out: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    for line in text.splitlines():
        m = FENCE_RE.match(line)
        if fence_char is None:
            if m:
                marker = m.group(1)
                fence_char = marker[0]
                fence_len = len(marker)
                out.append("")
            else:
                out.append(line)
        else:
            if m and m.group(1)[0] == fence_char and len(m.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
            out.append("")
    return "\n".join(out)


def strip_inline_code(line: str) -> str:
    return INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), line)


def line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def extract_score_table(text: str) -> ScoreTable | None:
    """Parse first HTML <table> or Markdown pipe score table."""
    stripped = strip_fenced_code_blocks(text)

    html_match = HTML_TABLE_RE.search(stripped)
    if html_match:
        rows = HTML_ROW_RE.findall(html_match.group(1))
        if len(rows) >= 2:
            raw_cells = HTML_CELL_RE.findall(rows[1])
            cells = [
                re.sub(r"\s+", " ", html.unescape(HTML_TAG_RE.sub("", c))).strip()
                for c in raw_cells
            ]
            if cells:
                return ScoreTable(
                    line=line_number_at(stripped, html_match.start()),
                    cells=cells,
                    kind="html",
                )

    lines = stripped.splitlines()
    for idx in range(len(lines) - 2):
        if "|" in lines[idx] and PIPE_SEP_RE.match(lines[idx + 1]):
            data_line = lines[idx + 2]
            if "|" not in data_line:
                continue
            parts = [p.strip() for p in data_line.strip().strip("|").split("|")]
            if parts and any(re.search(r"\d", p) for p in parts):
                return ScoreTable(line=idx + 3, cells=parts, kind="pipe")

    return None


def normalize_metric_against_en(local_raw: str, en_raw: str) -> tuple[str, str]:
    """Normalize a localized score-table cell guided by the English cell shape."""
    en_clean = re.sub(r"[\s\u00a0\u202f]+", "", en_raw)
    lo_clean = re.sub(r"[\s\u00a0\u202f]+", "", local_raw)

    if en_clean.endswith("%"):
        en_num = _parse_decimal(en_clean[:-1])
        lo_num = _parse_decimal(lo_clean[:-1] if lo_clean.endswith("%") else lo_clean)
        if en_num is not None and lo_num is not None:
            return f"{lo_num:.2f}%", f"{en_num:.2f}%"
        return lo_clean, en_clean

    if re.fullmatch(r"\d+(?:[.,]\d{1,2})", en_clean):
        en_num = _parse_decimal(en_clean)
        lo_num = _parse_decimal(lo_clean)
        if en_num is not None and lo_num is not None:
            return f"{lo_num:.2f}", f"{en_num:.2f}"
        return lo_clean, en_clean

    en_int = _parse_int(en_clean)
    lo_int = _parse_int(lo_clean)
    if en_int is not None and lo_int is not None:
        return str(lo_int), str(en_int)
    return lo_clean, en_clean


def _parse_decimal(value: str) -> float | None:
    cleaned = value.strip()
    if not cleaned:
        return None
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        cleaned = cleaned.replace(",", ".")
    try:
        return float(cleaned)
    except ValueError:
        return None


def _parse_int(value: str) -> int | None:
    cleaned = re.sub(r"[.,_]", "", value.strip())
    if re.fullmatch(r"\d+", cleaned):
        return int(cleaned)
    return None


def split_sections_with_lines(text: str) -> list[tuple[str, int, str]]:
    """Split text into (heading, start_line_1idx, body) at ##/### boundaries."""
    stripped = strip_fenced_code_blocks(text)
    lines = stripped.splitlines()
    sections: list[tuple[str, int, list[str]]] = []
    cur_heading = ""
    cur_line = 1
    cur_body: list[str] = []

    for idx, line in enumerate(lines, start=1):
        if re.match(r"^#{2,3}\s+", line):
            sections.append((cur_heading, cur_line, cur_body))
            cur_heading = line
            cur_line = idx
            cur_body = []
        else:
            cur_body.append(line)
    sections.append((cur_heading, cur_line, cur_body))
    return [(h, ln, "\n".join(b)) for h, ln, b in sections]


def find_unclosed_fence_line(text: str) -> int | None:
    """Return 1-indexed line number of an unclosed code fence, or None."""
    open_line: int | None = None
    fence_char: str | None = None
    fence_len = 0
    for line_no, line in enumerate(text.splitlines(), start=1):
        m = FENCE_RE.match(line)
        if fence_char is None:
            if m:
                marker = m.group(1)
                fence_char = marker[0]
                fence_len = len(marker)
                open_line = line_no
        elif m and m.group(1)[0] == fence_char and len(m.group(1)) >= fence_len:
            fence_char = None
            fence_len = 0
            open_line = None
    return open_line


def parse_cwe_entries_from_section(section_body: str, start_line: int) -> list[CweEntry]:
    cleaned_body = "\n".join(strip_inline_code(line) for line in section_body.splitlines())
    entries: list[CweEntry] = []
    for m in CWE_LINK_RE.finditer(cleaned_body):
        raw_label = re.sub(r"\s+", " ", m.group(1)).strip()
        text_id = m.group(2)
        url = m.group(3).strip()
        url_match = CWE_URL_ID_RE.match(url)
        url_id = url_match.group(1) if url_match else None
        label_clean = re.sub(
            r"^.*?CWE-\d+\s*[:\-–]?\s*", "", raw_label, flags=re.IGNORECASE
        ).strip()
        entries.append(
            CweEntry(
                line=start_line + line_number_at(cleaned_body, m.start()) - 1,
                text_id=text_id,
                url_id=url_id,
                url=url,
                label=label_clean,
            )
        )
    return entries


def extract_mapped_cwe_entries(text: str) -> list[CweEntry]:
    """Extract mapped CWE list robustly across English and localized headings.

    Prefer an explicit 'List of Mapped CWEs' section when present; otherwise
    select the section after the first ## heading with the highest count of
    cwe.mitre.org links (avoids Background and References false matches).
    """
    sections = split_sections_with_lines(text)
    if not sections:
        return []

    for heading, start_line, body in sections:
        if re.search(r"list\s+of\s+mapped\s+cwes", heading, re.IGNORECASE):
            return parse_cwe_entries_from_section(body, start_line + 1)

    candidates = [
        (heading, start_line, body)
        for idx, (heading, start_line, body) in enumerate(sections)
        if idx > 0 and re.match(r"^#{2,3}\s+", heading)
    ]
    # Skip the Background section (typically the very first ## heading before score table)
    non_bg = candidates[1:] if len(candidates) > 1 else candidates
    best_entries: list[CweEntry] = []
    for _, start_line, body in non_bg:
        parsed = parse_cwe_entries_from_section(body, start_line + 1)
        if len(parsed) >= len(best_entries) and parsed:
            best_entries = parsed
    return best_entries


def extract_x_sections(text: str) -> list[tuple[str, int, str]]:
    """Split X01_2025-Next_Steps.md into (X0N code, start_line, section_body)."""
    stripped = strip_fenced_code_blocks(text)
    matches = list(X_SECTION_RE.finditer(stripped))
    out: list[tuple[str, int, str]] = []
    for idx, m in enumerate(matches):
        code = m.group(1).split(":", 1)[0].strip()
        start_offset = m.end()
        end_offset = matches[idx + 1].start() if idx + 1 < len(matches) else len(stripped)
        out.append((code, line_number_at(stripped, start_offset), stripped[start_offset:end_offset]))
    return out


def slugify_heading(raw_heading: str) -> str:
    cleaned = ATTR_ID_RE.sub("", raw_heading)
    cleaned = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", cleaned)
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", cleaned)
    cleaned = HTML_TAG_RE.sub("", cleaned)
    cleaned = cleaned.strip().lower()
    cleaned = re.sub(r"[^\w\s-]", "", cleaned, flags=re.UNICODE)
    cleaned = re.sub(r"\s+", "-", cleaned).strip("-")
    return cleaned


def collect_heading_slugs(text: str) -> set[str]:
    stripped = strip_fenced_code_blocks(text)
    slugs: set[str] = set()
    counts: Counter[str] = Counter()
    for line in stripped.splitlines():
        m = HEADING_RE.match(line)
        if not m:
            continue
        raw = m.group(2)
        explicit = ATTR_ID_RE.search(raw)
        if explicit:
            slugs.add(explicit.group(1).lower())
        base = slugify_heading(raw)
        if not base:
            continue
        if counts[base] == 0:
            slugs.add(base)
        else:
            slugs.add(f"{base}-{counts[base]}")
            slugs.add(f"{base}_{counts[base]}")
        counts[base] += 1
    return slugs


def walk_nav_paths(node: Any) -> Iterable[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, list):
        for item in node:
            yield from walk_nav_paths(item)
    elif isinstance(node, dict):
        for value in node.values():
            yield from walk_nav_paths(value)


def extract_i18n_config(cfg: dict[str, Any]) -> dict[str, Any] | None:
    plugins = cfg.get("plugins")
    if not isinstance(plugins, list):
        return None
    for entry in plugins:
        if isinstance(entry, dict) and isinstance(entry.get("i18n"), dict):
            return entry["i18n"]
    return None


def load_mkdocs_config(
    repo_root: Path, edition_dir: Path, findings: list[Finding]
) -> dict[str, Any] | None:
    cfg_path = edition_dir / "mkdocs.yml"
    if not cfg_path.exists():
        findings.append(
            Finding(
                severity="error",
                check="mkdocs",
                locale="config",
                file=rel_posix(cfg_path, repo_root),
                line=None,
                code="MKDOCS_MISSING",
                message="mkdocs.yml not found for edition.",
            )
        )
        return None
    raw = read_utf8(cfg_path, repo_root, "config", findings)
    if raw is None:
        return None
    try:
        loaded = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        line = None
        if hasattr(exc, "problem_mark") and exc.problem_mark is not None:
            line = exc.problem_mark.line + 1
        findings.append(
            Finding(
                severity="error",
                check="mkdocs",
                locale="config",
                file=rel_posix(cfg_path, repo_root),
                line=line,
                code="MKDOCS_YAML_INVALID",
                message=f"Invalid YAML syntax in mkdocs.yml: {exc}",
            )
        )
        return None
    if not isinstance(loaded, dict):
        findings.append(
            Finding(
                severity="error",
                check="mkdocs",
                locale="config",
                file=rel_posix(cfg_path, repo_root),
                line=None,
                code="MKDOCS_STRUCTURE_INVALID",
                message="mkdocs.yml top-level document must be a mapping.",
            )
        )
        return None
    return loaded


def check_mkdocs(
    repo_root: Path, edition_dir: Path, cfg: dict[str, Any] | None, findings: list[Finding]
) -> None:
    if cfg is None:
        return
    cfg_rel = rel_posix(edition_dir / "mkdocs.yml", repo_root)
    docs_dir = edition_dir / str(cfg.get("docs_dir", "docs"))

    for nav_path in walk_nav_paths(cfg.get("nav", [])):
        if EXTERNAL_SCHEME_RE.match(nav_path):
            continue
        target = (docs_dir / nav_path).resolve()
        if not _is_within(target, repo_root):
            findings.append(
                Finding(
                    severity="error",
                    check="mkdocs",
                    locale="config",
                    file=cfg_rel,
                    line=None,
                    code="MKDOCS_NAV_TRAVERSAL",
                    message=f"nav entry escapes repository root: {nav_path}",
                )
            )
        elif not target.exists():
            findings.append(
                Finding(
                    severity="error",
                    check="mkdocs",
                    locale="config",
                    file=cfg_rel,
                    line=None,
                    code="MKDOCS_NAV_MISSING",
                    message=f"nav target does not exist: {nav_path}",
                )
            )

    i18n = extract_i18n_config(cfg)
    registered_locales: set[str] = set()
    if i18n is None:
        return

    if isinstance(i18n.get("nav_translations"), dict) and "SAMPLE" in i18n["nav_translations"]:
        findings.append(
            Finding(
                severity="warning",
                check="mkdocs",
                locale="config",
                file=cfg_rel,
                line=None,
                code="MKDOCS_DEAD_SAMPLE_BLOCK",
                message="Unused plugins.i18n.nav_translations.SAMPLE boilerplate block present.",
            )
        )

    languages = i18n.get("languages", [])
    if isinstance(languages, list):
        for lang_entry in languages:
            if not isinstance(lang_entry, dict) or "locale" not in lang_entry:
                continue
            loc = str(lang_entry["locale"])
            registered_locales.add(loc)
            if not lang_entry.get("default") and not lang_entry.get("nav_translations"):
                findings.append(
                    Finding(
                        severity="warning",
                        check="mkdocs",
                        locale=loc,
                        file=cfg_rel,
                        line=None,
                        code="MKDOCS_MISSING_NAV_TRANSLATIONS",
                        message=f"Locale '{loc}' is missing nav_translations in mkdocs.yml.",
                    )
                )

    if docs_dir.is_dir():
        fs_locales = {
            p.name for p in docs_dir.iterdir() if p.is_dir() and p.name != "assets"
        }
        for loc in sorted(fs_locales - registered_locales):
            findings.append(
                Finding(
                    severity="error",
                    check="mkdocs",
                    locale=loc,
                    file=cfg_rel,
                    line=None,
                    code="MKDOCS_UNREGISTERED_LOCALE",
                    message=f"Directory '{loc}' exists under docs/ but is not registered in i18n.languages.",
                )
            )
        for loc in sorted(registered_locales - fs_locales):
            findings.append(
                Finding(
                    severity="error",
                    check="mkdocs",
                    locale=loc,
                    file=cfg_rel,
                    line=None,
                    code="MKDOCS_MISSING_LOCALE_DIR",
                    message=f"Locale '{loc}' is registered in i18n.languages but docs/{loc}/ does not exist.",
                )
            )

    extra = cfg.get("extra")
    if isinstance(extra, dict) and isinstance(extra.get("alternate"), list):
        for idx, alt in enumerate(extra["alternate"], start=1):
            if not isinstance(alt, dict):
                continue
            alt_lang = str(alt.get("lang", ""))
            if alt_lang not in registered_locales:
                findings.append(
                    Finding(
                        severity="error",
                        check="mkdocs",
                        locale=alt_lang or "config",
                        file=cfg_rel,
                        line=None,
                        code="MKDOCS_INVALID_ALTERNATE_LANG",
                        message=(
                            f"extra.alternate[{idx}] lang='{alt_lang}' does not match "
                            "any registered i18n locale."
                        ),
                    )
                )


def _is_within(candidate: Path, parent: Path) -> bool:
    try:
        candidate.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def check_parity(
    repo_root: Path,
    docs_dir: Path,
    en_files: dict[str, str],
    locales: list[str],
    findings: list[Finding],
) -> None:
    en_names = set(en_files.keys())
    en_icons: dict[str, list[str]] = {}
    for name, text in en_files.items():
        if CATEGORY_FILE_RE.match(name):
            stripped = strip_fenced_code_blocks(text)
            en_icons[name] = [
                img for img in IMAGE_RE.findall(stripped) if "/assets/" in img or img.startswith("../assets/")
            ]

    for loc in locales:
        if loc == "en":
            continue
        loc_dir = docs_dir / loc
        if not loc_dir.is_dir():
            continue
        loc_names = {p.name for p in loc_dir.glob("*.md")}
        for missing in sorted(en_names - loc_names):
            findings.append(
                Finding(
                    severity="error",
                    check="parity",
                    locale=loc,
                    file=rel_posix(loc_dir / missing, repo_root),
                    line=None,
                    code="MISSING_LOCALE_FILE",
                    message=f"Locale '{loc}' is missing file present in en/: {missing}",
                )
            )
        for extra in sorted(loc_names - en_names):
            findings.append(
                Finding(
                    severity="warning",
                    check="parity",
                    locale=loc,
                    file=rel_posix(loc_dir / extra, repo_root),
                    line=None,
                    code="EXTRA_LOCALE_FILE",
                    message=f"Locale '{loc}' contains extra file not in en/: {extra}",
                )
            )

        for cat_name, expected_icons in sorted(en_icons.items()):
            cat_path = loc_dir / cat_name
            if not cat_path.exists():
                continue
            text = read_utf8(cat_path, repo_root, loc, findings)
            if text is None:
                continue
            stripped = strip_fenced_code_blocks(text)
            actual_icons = [
                img for img in IMAGE_RE.findall(stripped) if "/assets/" in img or img.startswith("../assets/")
            ]
            if expected_icons and not actual_icons:
                findings.append(
                    Finding(
                        severity="warning",
                        check="parity",
                        locale=loc,
                        file=rel_posix(cat_path, repo_root),
                        line=1,
                        code="MISSING_CATEGORY_ICON",
                        message=f"Missing category icon asset(s): {', '.join(expected_icons)}",
                    )
                )
            elif expected_icons and actual_icons != expected_icons:
                findings.append(
                    Finding(
                        severity="warning",
                        check="parity",
                        locale=loc,
                        file=rel_posix(cat_path, repo_root),
                        line=1,
                        code="ICON_ASSET_MISMATCH",
                        message=f"Category icons {actual_icons} differ from en {expected_icons}",
                    )
                )


def check_scores(
    repo_root: Path,
    edition: str,
    docs_dir: Path,
    en_files: dict[str, str],
    locales: list[str],
    findings: list[Finding],
) -> None:
    en_tables: dict[str, ScoreTable] = {}
    for name in sorted(en_files):
        if not CATEGORY_FILE_RE.match(name):
            continue
        text = en_files[name]
        tbl = extract_score_table(text)
        en_path = docs_dir / "en" / name
        if tbl is None:
            if "en" in locales:
                findings.append(
                    Finding(
                        severity="error",
                        check="scores",
                        locale="en",
                        file=rel_posix(en_path, repo_root),
                        line=None,
                        code="SCORE_TABLE_MISSING",
                        message="No score table found in English category document.",
                    )
                )
            continue
        en_tables[name] = tbl
        if "en" in locales:
            listed = extract_mapped_cwe_entries(text)
            tbl_cnt = _parse_int(tbl.cells[0])
            if tbl_cnt is not None and tbl_cnt != len(listed):
                findings.append(
                    Finding(
                        severity="error",
                        check="scores",
                        locale="en",
                        file=rel_posix(en_path, repo_root),
                        line=tbl.line,
                        code="SCORE_TABLE_CWE_COUNT_MISMATCH",
                        message=(
                            f"Score table declares {tbl_cnt} mapped CWEs, "
                            f"but List of Mapped CWEs contains {len(listed)} entries."
                        ),
                    )
                )

    if edition == "2025" and "en" in locales:
        for name, text in sorted(en_files.items()):
            if not name.startswith("X01_"):
                continue
            x_path = docs_dir / "en" / name
            for code, start_line, body in extract_x_sections(text):
                tbl = extract_score_table(body)
                if tbl is None:
                    continue
                listed = parse_cwe_entries_from_section(body, start_line)
                tbl_cnt = _parse_int(tbl.cells[0])
                if tbl_cnt is not None and tbl_cnt != len(listed):
                    findings.append(
                        Finding(
                            severity="error",
                            check="scores",
                            locale="en",
                            file=rel_posix(x_path, repo_root),
                            line=start_line + tbl.line - 1,
                            code="SCORE_TABLE_CWE_COUNT_MISMATCH",
                            message=(
                                f"{code} score table declares {tbl_cnt} mapped CWEs, "
                                f"but its List of Mapped CWEs contains {len(listed)} entries."
                            ),
                        )
                    )

    for loc in locales:
        if loc == "en":
            continue
        loc_dir = docs_dir / loc
        for name, en_tbl in sorted(en_tables.items()):
            loc_path = loc_dir / name
            if not loc_path.exists():
                continue
            text = read_utf8(loc_path, repo_root, loc, findings)
            if text is None:
                continue
            loc_tbl = extract_score_table(text)
            if loc_tbl is None:
                findings.append(
                    Finding(
                        severity="error",
                        check="scores",
                        locale=loc,
                        file=rel_posix(loc_path, repo_root),
                        line=None,
                        code="SCORE_TABLE_MISSING",
                        message="No HTML or Markdown pipe score table found.",
                    )
                )
                continue
            if len(loc_tbl.cells) != len(en_tbl.cells):
                findings.append(
                    Finding(
                        severity="warning",
                        check="scores",
                        locale=loc,
                        file=rel_posix(loc_path, repo_root),
                        line=loc_tbl.line,
                        code="SCORE_TABLE_COLUMN_COUNT",
                        message=(
                            f"Score table has {len(loc_tbl.cells)} column(s), "
                            f"expected {len(en_tbl.cells)} matching en/."
                        ),
                    )
                )
            diffs: list[str] = []
            for idx, (loc_cell, en_cell) in enumerate(zip(loc_tbl.cells, en_tbl.cells), start=1):
                norm_loc, norm_en = normalize_metric_against_en(loc_cell, en_cell)
                if norm_loc != norm_en:
                    diffs.append(f"col{idx}: {loc_cell!r} vs en {en_cell!r}")
            if diffs:
                findings.append(
                    Finding(
                        severity="error",
                        check="scores",
                        locale=loc,
                        file=rel_posix(loc_path, repo_root),
                        line=loc_tbl.line,
                        code="SCORE_TABLE_MISMATCH",
                        message="Score table values differ from en/: " + "; ".join(diffs),
                    )
                )


def _format_id_sample(ids: set[str]) -> str:
    ordered = sorted(ids, key=lambda x: int(x) if x.isdigit() else 0)
    sample = ", ".join(ordered[:MAX_CWE_SAMPLE])
    if len(ordered) > MAX_CWE_SAMPLE:
        return f"{sample}, ... (+{len(ordered) - MAX_CWE_SAMPLE} more)"
    return sample


def _audit_cwe_entries(
    entries: list[CweEntry],
    path: Path,
    repo_root: Path,
    locale: str,
    findings: list[Finding],
) -> set[str]:
    seen_ids: dict[str, int] = {}
    id_set: set[str] = set()
    rel = rel_posix(path, repo_root)
    for entry in entries:
        effective_id = entry.url_id or entry.text_id
        if entry.url_id is not None and entry.text_id != entry.url_id:
            findings.append(
                Finding(
                    severity="error",
                    check="cwes",
                    locale=locale,
                    file=rel,
                    line=entry.line,
                    code="CWE_ID_URL_MISMATCH",
                    message=f"Link text says CWE-{entry.text_id} but URL targets CWE-{entry.url_id}.",
                )
            )
        expected_url = CWE_CANONICAL_URL.format(cid=entry.text_id)
        if entry.url_id is None:
            findings.append(
                Finding(
                    severity="warning",
                    check="cwes",
                    locale=locale,
                    file=rel,
                    line=entry.line,
                    code="CWE_URL_FORMAT",
                    message=f"Non-canonical CWE URL for CWE-{entry.text_id}: {entry.url}",
                )
            )
        elif entry.url != expected_url and entry.text_id == entry.url_id:
            findings.append(
                Finding(
                    severity="warning",
                    check="cwes",
                    locale=locale,
                    file=rel,
                    line=entry.line,
                    code="CWE_URL_FORMAT",
                    message=f"Expected canonical URL '{expected_url}', found '{entry.url}'.",
                )
            )
        if effective_id in seen_ids:
            findings.append(
                Finding(
                    severity="error",
                    check="cwes",
                    locale=locale,
                    file=rel,
                    line=entry.line,
                    code="CWE_DUPLICATE_IN_PAGE",
                    message=f"Duplicate CWE-{effective_id} (first listed at line {seen_ids[effective_id]}).",
                )
            )
        else:
            seen_ids[effective_id] = entry.line
        id_set.add(effective_id)
    return id_set


def check_cwes(
    repo_root: Path,
    edition: str,
    docs_dir: Path,
    en_files: dict[str, str],
    locales: list[str],
    findings: list[Finding],
) -> None:
    en_sets: dict[str, set[str]] = {}
    en_cat_owner: dict[str, list[str]] = {}

    for name in sorted(en_files):
        if not CATEGORY_FILE_RE.match(name):
            continue
        entries = extract_mapped_cwe_entries(en_files[name])
        en_path = docs_dir / "en" / name
        if "en" in locales:
            id_set = _audit_cwe_entries(entries, en_path, repo_root, "en", findings)
        else:
            id_set = {e.url_id or e.text_id for e in entries}
        en_sets[name] = id_set
        cat_code = name.split("_", 1)[0]
        for cid in id_set:
            en_cat_owner.setdefault(cid, []).append(cat_code)

    if "en" in locales:
        for cid, owners in sorted(en_cat_owner.items(), key=lambda kv: int(kv[0]) if kv[0].isdigit() else 0):
            if len(owners) > 1:
                findings.append(
                    Finding(
                        severity="warning",
                        check="cwes",
                        locale="en",
                        file=rel_posix(docs_dir / "en", repo_root),
                        line=None,
                        code="CWE_DUPLICATE_ACROSS_CATEGORIES",
                        message=f"CWE-{cid} is mapped in multiple categories: {', '.join(owners)}.",
                    )
                )

        if edition == "2025":
            for name, text in sorted(en_files.items()):
                if not name.startswith("X01_"):
                    continue
                x_path = docs_dir / "en" / name
                for code, start_line, body in extract_x_sections(text):
                    entries = parse_cwe_entries_from_section(body, start_line)
                    x_set = {e.url_id or e.text_id for e in entries}
                    if not x_set:
                        continue
                    for cat_name, cat_set in sorted(en_sets.items()):
                        if cat_set and x_set == cat_set:
                            cat_code = cat_name.split("_", 1)[0]
                            findings.append(
                                Finding(
                                    severity="error",
                                    check="cwes",
                                    locale="en",
                                    file=rel_posix(x_path, repo_root),
                                    line=start_line,
                                    code="CWE_LIST_COPY_COLLISION",
                                    message=(
                                        f"{code} mapped CWE list ({len(x_set)} IDs) is identical "
                                        f"to {cat_code} ({cat_name}); possible copy-paste error."
                                    ),
                                )
                            )

    for loc in locales:
        if loc == "en":
            continue
        loc_dir = docs_dir / loc
        for name, expected_set in sorted(en_sets.items()):
            loc_path = loc_dir / name
            if not loc_path.exists():
                continue
            text = read_utf8(loc_path, repo_root, loc, findings)
            if text is None:
                continue
            entries = extract_mapped_cwe_entries(text)
            actual_set = _audit_cwe_entries(entries, loc_path, repo_root, loc, findings)
            missing = expected_set - actual_set
            extra = actual_set - expected_set
            if missing or extra:
                parts: list[str] = []
                if missing:
                    parts.append(f"missing {len(missing)} ({_format_id_sample(missing)})")
                if extra:
                    parts.append(f"extra {len(extra)} ({_format_id_sample(extra)})")
                findings.append(
                    Finding(
                        severity="error",
                        check="cwes",
                        locale=loc,
                        file=rel_posix(loc_path, repo_root),
                        line=None,
                        code="CWE_SET_MISMATCH",
                        message=f"Mapped CWE set differs from en/: {'; '.join(parts)}.",
                    )
                )


def check_intro(
    repo_root: Path,
    edition: str,
    docs_dir: Path,
    en_files: dict[str, str],
    findings: list[Finding],
) -> None:
    if edition != "2025":
        return

    cat_stats: dict[str, tuple[int, str]] = {}
    total_mapped = 0
    for name in sorted(en_files):
        if not CATEGORY_FILE_RE.match(name):
            continue
        code = name.split("_", 1)[0]
        text = en_files[name]
        tbl = extract_score_table(text)
        entries = extract_mapped_cwe_entries(text)
        total_mapped += len(entries)
        if tbl and len(tbl.cells) >= 3:
            cnt = _parse_int(tbl.cells[0])
            avg_inc = tbl.cells[2].strip()
            if cnt is not None:
                cat_stats[code] = (cnt, avg_inc)

        # In-page prose vs table / mapped list checks (e.g., A03 5.19% vs 5.72%, CWE-477 vs CWE-447)
        sections = split_sections_with_lines(text)
        bg_body = ""
        bg_line = 1
        for heading, start_line, body in sections:
            if re.match(r"^##\s+Background", heading, re.IGNORECASE):
                bg_body = body
                bg_line = start_line + 1
                break
        if bg_body and tbl and len(tbl.cells) >= 3:
            m_inc = re.search(
                r"average\s+incidence\s+rate\s+(?:at|of)\s+(\d+(?:\.\d+)?%)",
                bg_body,
                re.IGNORECASE,
            )
            if m_inc:
                prose_inc, tbl_inc = normalize_metric_against_en(m_inc.group(1), tbl.cells[2])
                if prose_inc != tbl_inc:
                    ln = bg_line + bg_body[: m_inc.start()].count("\n")
                    findings.append(
                        Finding(
                            severity="error",
                            check="intro",
                            locale="en",
                            file=rel_posix(docs_dir / "en" / name, repo_root),
                            line=ln,
                            code="PROSE_INCIDENCE_MISMATCH",
                            message=(
                                f"{code} Background cites average incidence rate {m_inc.group(1)}, "
                                f"but score table reports {tbl.cells[2].strip()}."
                            ),
                        )
                    )
            listed_by_label = {
                _norm_label(e.label): (e.url_id or e.text_id)
                for e in entries
                if _norm_label(e.label)
            }
            for pm in PROSE_CWE_RE.finditer(bg_body):
                prose_id = pm.group(1)
                prose_lbl = _norm_label(pm.group(2))
                if prose_lbl in listed_by_label and listed_by_label[prose_lbl] != prose_id:
                    ln = bg_line + bg_body[: pm.start()].count("\n")
                    findings.append(
                        Finding(
                            severity="error",
                            check="intro",
                            locale="en",
                            file=rel_posix(docs_dir / "en" / name, repo_root),
                            line=ln,
                            code="PROSE_CWE_MISMATCH",
                            message=(
                                f"{code} Background cites CWE-{prose_id} ({pm.group(2).strip()}), "
                                f"but mapped list links CWE-{listed_by_label[prose_lbl]} with the same name."
                            ),
                        )
                    )

    intro_name = "0x00_2025-Introduction.md"
    if intro_name not in en_files:
        return
    intro_text = strip_fenced_code_blocks(en_files[intro_name])
    intro_rel = rel_posix(docs_dir / "en" / intro_name, repo_root)

    for line_no, line in enumerate(intro_text.splitlines(), start=1):
        m_cat = re.match(r"^\s*\*\s+\*\*\[(A(?:0[1-9]|10)):2025\b", line)
        if m_cat:
            code = m_cat.group(1)
            if code in cat_stats:
                tbl_cnt, tbl_inc = cat_stats[code]
                m_cnt = re.search(r"\b(\d+)\s+CWEs?\b", line)
                if m_cnt and int(m_cnt.group(1)) != tbl_cnt:
                    findings.append(
                        Finding(
                            severity="error",
                            check="intro",
                            locale="en",
                            file=intro_rel,
                            line=line_no,
                            code="INTRO_CWE_COUNT_MISMATCH",
                            message=(
                                f"Introduction cites {m_cnt.group(1)} CWEs for {code}, "
                                f"but score table reports {tbl_cnt}."
                            ),
                        )
                    )
                m_pct = re.search(r"\b(\d+(?:\.\d+)?%)", line)
                if m_pct:
                    intro_pct, norm_tbl_pct = normalize_metric_against_en(m_pct.group(1), tbl_inc)
                    if intro_pct != norm_tbl_pct:
                        findings.append(
                            Finding(
                                severity="error",
                                check="intro",
                                locale="en",
                                file=intro_rel,
                                line=line_no,
                                code="INTRO_INCIDENCE_MISMATCH",
                                message=(
                                    f"Introduction cites {m_pct.group(1)} incidence rate for {code}, "
                                    f"but score table reports {tbl_inc}."
                                ),
                            )
                        )

        m_total = re.search(r"\bthere\s+are\s+(\d+)\s+CWEs\s+within\s+the\s+10\s+categories\b", line, re.IGNORECASE)
        if m_total and int(m_total.group(1)) != total_mapped:
            findings.append(
                Finding(
                    severity="error",
                    check="intro",
                    locale="en",
                    file=intro_rel,
                    line=line_no,
                    code="INTRO_TOTAL_CWE_MISMATCH",
                    message=(
                        f"Introduction states {m_total.group(1)} total CWEs across the 10 categories, "
                        f"but A01-A10 mapped lists total {total_mapped}."
                    ),
                )
            )


def _norm_label(label: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", label.lower()).strip()


def check_links(
    repo_root: Path,
    docs_dir: Path,
    locales: list[str],
    findings: list[Finding],
) -> None:
    repo_resolved = repo_root.resolve()
    for loc in locales:
        loc_dir = docs_dir / loc
        if not loc_dir.is_dir():
            continue
        for md_path in sorted(loc_dir.glob("*.md")):
            text = read_utf8(md_path, repo_root, loc, findings)
            if text is None:
                continue
            rel = rel_posix(md_path, repo_root)
            unclosed_line = find_unclosed_fence_line(text)
            if unclosed_line is not None:
                findings.append(
                    Finding(
                        severity="error",
                        check="links",
                        locale=loc,
                        file=rel,
                        line=unclosed_line,
                        code="UNCLOSED_CODE_FENCE",
                        message="Unclosed fenced code block swallows subsequent headings and links.",
                    )
                )
            stripped = strip_fenced_code_blocks(text)
            slugs = collect_heading_slugs(text)
            for line_no, raw_line in enumerate(stripped.splitlines(), start=1):
                line = strip_inline_code(raw_line)
                for m in MD_LINK_RE.finditer(line):
                    raw_target = m.group(1).strip()
                    if not raw_target:
                        continue
                    # Handle optional Markdown link title: path "title"
                    target = raw_target.split()[0].strip("<>")
                    if target.startswith("(http://") or target.startswith("(https://"):
                        findings.append(
                            Finding(
                                severity="error",
                                check="links",
                                locale=loc,
                                file=rel,
                                line=line_no,
                                code="MALFORMED_LINK_URL",
                                message=f"Malformed URL starting with stray '(': {target}",
                            )
                        )
                        continue
                    if EXTERNAL_SCHEME_RE.match(target):
                        continue
                    if target.startswith("#"):
                        anchor = unquote(target[1:]).lower()
                        if anchor and anchor not in slugs:
                            findings.append(
                                Finding(
                                    severity="error",
                                    check="links",
                                    locale=loc,
                                    file=rel,
                                    line=line_no,
                                    code="BROKEN_ANCHOR",
                                    message=f"Internal anchor '#{anchor}' does not match any heading slug.",
                                )
                            )
                        continue
                    path_part = unquote(target.split("#", 1)[0].split("?", 1)[0])
                    if not path_part:
                        continue
                    if path_part.startswith("/"):
                        findings.append(
                            Finding(
                                severity="warning",
                                check="links",
                                locale=loc,
                                file=rel,
                                line=line_no,
                                code="ROOT_RELATIVE_LINK",
                                message=f"Root-relative link may break under subpath hosting: {path_part}",
                            )
                        )
                        continue
                    resolved = (md_path.parent / path_part).resolve()
                    if not _is_within(resolved, repo_resolved):
                        findings.append(
                            Finding(
                                severity="error",
                                check="links",
                                locale=loc,
                                file=rel,
                                line=line_no,
                                code="PATH_TRAVERSAL_LINK",
                                message=f"Relative link escapes repository root: {path_part}",
                            )
                        )
                        continue
                    if not resolved.exists():
                        findings.append(
                            Finding(
                                severity="error",
                                check="links",
                                locale=loc,
                                file=rel,
                                line=line_no,
                                code="BROKEN_LOCAL_LINK",
                                message=f"Relative link target does not exist: {path_part}",
                            )
                        )


def discover_locales(docs_dir: Path, requested: list[str] | None) -> list[str]:
    available = sorted(p.name for p in docs_dir.iterdir() if p.is_dir() and p.name != "assets")
    if not requested:
        return ["en"] + [loc for loc in available if loc != "en"]
    selected: list[str] = []
    for loc in requested:
        if loc not in available:
            raise ConfigError(f"Requested locale '{loc}' does not exist under {docs_dir}")
        if loc not in selected:
            selected.append(loc)
    return selected


def run_validation(
    repo_root: Path,
    edition: str,
    requested_locales: list[str] | None = None,
    checks: set[str] | None = None,
) -> dict[str, Any]:
    if yaml is None:
        raise ConfigError("PyYAML is required (install via `pip install PyYAML`).")
    edition_dir = repo_root / edition
    if not edition_dir.is_dir():
        raise ConfigError(f"Edition directory not found: {edition_dir}")

    active_checks = set(ALL_CHECKS) if not checks else checks
    unknown = active_checks - set(ALL_CHECKS)
    if unknown:
        raise ConfigError(f"Unknown check(s): {', '.join(sorted(unknown))}")

    findings: list[Finding] = []
    cfg = load_mkdocs_config(repo_root, edition_dir, findings) if "mkdocs" in active_checks else None
    docs_dir = edition_dir / (str(cfg.get("docs_dir", "docs")) if cfg else "docs")
    if not docs_dir.is_dir():
        raise ConfigError(f"docs directory not found: {docs_dir}")

    en_dir = docs_dir / "en"
    if not en_dir.is_dir():
        raise ConfigError(f"English baseline directory not found: {en_dir}")

    locales = discover_locales(docs_dir, requested_locales)
    en_files: dict[str, str] = {}
    for p in sorted(en_dir.glob("*.md")):
        txt = read_utf8(p, repo_root, "en", findings)
        if txt is not None:
            en_files[p.name] = txt

    if "mkdocs" in active_checks:
        check_mkdocs(repo_root, edition_dir, cfg, findings)
    if "parity" in active_checks:
        check_parity(repo_root, docs_dir, en_files, locales, findings)
    if "scores" in active_checks:
        check_scores(repo_root, edition, docs_dir, en_files, locales, findings)
    if "cwes" in active_checks:
        check_cwes(repo_root, edition, docs_dir, en_files, locales, findings)
    if "intro" in active_checks and "en" in locales:
        check_intro(repo_root, edition, docs_dir, en_files, findings)
    if "links" in active_checks:
        check_links(repo_root, docs_dir, locales, findings)

    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.check, f.locale, f.file, f.line or 0, f.code))
    by_check = dict(sorted(Counter(f.check for f in findings).items()))
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")

    return {
        "schema_version": SCHEMA_VERSION,
        "edition": edition,
        "locales_checked": locales,
        "summary": {
            "errors": errors,
            "warnings": warnings,
            "by_check": by_check,
        },
        "findings": [f.to_dict() for f in findings],
    }


def _gh_escape_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _gh_escape_prop(value: str) -> str:
    return _gh_escape_data(value).replace(":", "%3A").replace(",", "%2C")


def _md_escape_cell(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def format_text(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        f"OWASP Top 10:{report['edition']} Validation Report "
        f"(locales: {', '.join(report['locales_checked'])})",
        f"Summary: {s['errors']} error(s), {s['warnings']} warning(s)",
    ]
    if s["by_check"]:
        breakdown = ", ".join(f"{k}={v}" for k, v in s["by_check"].items())
        lines.append(f"By check: {breakdown}")
    if report["findings"]:
        lines.append("")
    for item in report["findings"]:
        loc = f":{item['line']}" if item["line"] is not None else ""
        lines.append(
            f"[{item['severity'].upper()}] {item['check']}/{item['code']} "
            f"{item['file']}{loc} - {item['message']}"
        )
    return "\n".join(lines)


def format_github_summary(report: dict[str, Any], advisory: bool = True) -> str:
    s = report["summary"]
    mode = "Advisory" if advisory else "Strict"
    lines = [
        f"## OWASP Top 10:{report['edition']} Validation Summary ({mode})",
        "",
        f"- **Locales checked:** {', '.join(report['locales_checked'])}",
        f"- **Errors:** {s['errors']}",
        f"- **Warnings:** {s['warnings']}",
        "",
    ]
    if not report["findings"]:
        lines.append("No issues found.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Severity | Check | File | Code | Message |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for item in report["findings"]:
        file_cell = f"{item['file']}:{item['line']}" if item["line"] is not None else item["file"]
        lines.append(
            "| "
            + " | ".join(
                [
                    _md_escape_cell(item["severity"]),
                    _md_escape_cell(item["check"]),
                    _md_escape_cell(file_cell),
                    _md_escape_cell(item["code"]),
                    _md_escape_cell(item["message"]),
                ]
            )
            + " |"
        )
    return "\n".join(lines) + "\n"


def format_github_annotations(report: dict[str, Any], advisory: bool) -> str:
    lines: list[str] = []
    findings = report["findings"]
    for item in findings[:MAX_GITHUB_ANNOTATIONS]:
        level = "warning" if advisory else ("error" if item["severity"] == "error" else "warning")
        props = [
            f"file={_gh_escape_prop(item['file'])}",
            f"title={_gh_escape_prop(item['check'] + '/' + item['code'])}",
        ]
        if item["line"] is not None:
            props.append(f"line={item['line']}")
        lines.append(f"::{level} {','.join(props)}::{_gh_escape_data(item['message'])}")
    if len(findings) > MAX_GITHUB_ANNOTATIONS:
        rem = len(findings) - MAX_GITHUB_ANNOTATIONS
        lines.append(
            f"::notice::{rem} additional finding(s) omitted from annotations; see summary table."
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    default_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Read-only consistency and i18n parity validator for OWASP Top 10."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=default_root,
        help="Path to the OWASP/Top10 repository root (default: auto-detected).",
    )
    parser.add_argument(
        "--edition",
        choices=SUPPORTED_EDITIONS,
        default="2025",
        help="Edition directory to validate (default: 2025).",
    )
    parser.add_argument(
        "--locale",
        action="append",
        dest="locales",
        default=None,
        help="Validate specific locale code (repeatable; default: all locales).",
    )
    parser.add_argument(
        "--checks",
        default="all",
        help=f"Comma-separated checks ({', '.join(ALL_CHECKS)}, or 'all').",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "github"),
        default="text",
        dest="output_format",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--advisory",
        action="store_true",
        help="Always exit 0 after emitting the report (report-only CI mode).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("error", "warning"),
        default="error",
        help="Severity threshold causing exit 1 when not in --advisory mode (default: error).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = build_parser()
    args = parser.parse_args(argv)
    checks = None if args.checks.strip().lower() == "all" else {
        c.strip().lower() for c in args.checks.split(",") if c.strip()
    }

    try:
        report = run_validation(
            repo_root=args.repo_root,
            edition=args.edition,
            requested_locales=args.locales,
            checks=checks,
        )
    except ConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.output_format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif args.output_format == "github":
        annotations = format_github_annotations(report, advisory=args.advisory)
        if annotations:
            print(annotations)
        summary_md = format_github_summary(report, advisory=args.advisory)
        summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_file:
            with Path(summary_file).open("a", encoding="utf-8") as fh:
                fh.write(summary_md)
        else:
            print()
            print(summary_md, end="")
    else:
        print(format_text(report))

    if args.advisory:
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    has_failure = any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in report["findings"])
    return 1 if has_failure else 0


if __name__ == "__main__":
    raise SystemExit(main())
