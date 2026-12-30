#!/usr/bin/env python3
"""Offline Purple-Team SARIF Coverage & 2021->2025 Reclassification Analyzer.

Reads canonical OWASP Top 10:2025 and 2021 category taxonomies directly from
the repository's English Markdown files (no hardcoded CWE lists, zero network
calls, zero third-party dependencies).

Modes:
  map  - Ingest authorized SARIF v2.1.0, JSON, or CSV tool outputs to measure
         rule coverage vs. finding hits, detect 2021->2025 category drift, and
         prioritize uncovered 2025 blind spots using empirical score metrics.
  diff - Emit the live 2021<->2025 category & CWE reclassification matrix.
"""

from __future__ import annotations

import argparse
from collections import Counter
import csv
from dataclasses import asdict, dataclass
import html
import io
import json
from pathlib import Path
import re
import stat
import sys
from typing import Any

SCHEMA_VERSION = "1.0"
DEFAULT_MAX_INPUT_BYTES = 25 * 1024 * 1024  # 25 MiB (CWE-400 guard)

CATEGORY_FILE_RE = re.compile(r"^(A(?:0[1-9]|10))_(\d{4})-(.+)\.md$")
CWE_ENTRY_RE = re.compile(
    r"\[([^\]]*?\bCWE-(\d+)\b[^\]]*?)\]\(https?://cwe\.mitre\.org/data/definitions/(\d+)\.html\)",
    re.IGNORECASE,
)
CWE_TOKEN_RE = re.compile(r"\bCWE[-_/\s]?0*(\d{1,5})\b", re.IGNORECASE)
CWE_NUM_ONLY_RE = re.compile(r"^\s*0*(\d{1,5})\s*$")
MD_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")
HTML_TABLE_RE = re.compile(r"<table\b[^>]*>(.*?)</table>", re.IGNORECASE | re.DOTALL)
HTML_ROW_RE = re.compile(r"<tr\b[^>]*>(.*?)</tr>", re.IGNORECASE | re.DOTALL)
HTML_CELL_RE = re.compile(r"<t[dh]\b[^>]*>(.*?)</t[dh]>", re.IGNORECASE | re.DOTALL)
HTML_TAG_RE = re.compile(r"<[^>]+>")
ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~])")
CTRL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


@dataclass(frozen=True)
class CategoryMetrics:
    cwes_mapped: int | None
    max_incidence_pct: float | None
    avg_incidence_pct: float | None
    max_coverage_pct: float | None
    avg_coverage_pct: float | None
    avg_weighted_exploit: float | None
    avg_weighted_impact: float | None
    total_occurrences: int | None
    total_cves: int | None
    priority_score: float | None


@dataclass(frozen=True)
class CategoryInfo:
    code: str
    edition: str
    title: str
    file: str
    cwes: dict[str, str]
    metrics: CategoryMetrics | None
    references: list[dict[str, str]]


@dataclass(frozen=True)
class NormalizedFinding:
    tool: str
    rule_id: str
    severity: str
    cwe_id: str
    source_file: str


class AnalyzerError(Exception):
    """Raised on invalid CLI arguments, oversized inputs, or malformed files."""


def strip_control_chars(value: str) -> str:
    """Strip ANSI escape sequences and control characters from untrusted text."""
    cleaned = ANSI_ESCAPE_RE.sub("", value)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ")
    return CTRL_CHAR_RE.sub("", cleaned)


def md_escape(value: str) -> str:
    return strip_control_chars(value).replace("|", "\\|")


def csv_safe(value: Any) -> str:
    """Neutralize CSV/spreadsheet formula injection (CWE-1236)."""
    text = strip_control_chars(str(value))
    if text.startswith(CSV_FORMULA_PREFIXES) or text.lstrip().startswith(CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def normalize_cwe_id(raw: str | int) -> str | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return str(raw) if raw > 0 else None
    text = str(raw).strip()
    m = CWE_NUM_ONLY_RE.match(text)
    if m:
        num = int(m.group(1))
        return str(num) if num > 0 else None
    m2 = CWE_TOKEN_RE.search(text)
    if m2:
        num = int(m2.group(1))
        return str(num) if num > 0 else None
    return None


def extract_cwe_ids_from_text(text: str) -> list[str]:
    seen: list[str] = []
    for m in CWE_TOKEN_RE.finditer(text):
        num = int(m.group(1))
        if num > 0:
            cid = str(num)
            if cid not in seen:
                seen.append(cid)
    return seen


def _parse_float(raw: str) -> float | None:
    cleaned = re.sub(r"[%\s,]", "", raw)
    try:
        return float(cleaned)
    except ValueError:
        return None


def _parse_int(raw: str) -> int | None:
    cleaned = re.sub(r"[\s,]", "", raw)
    return int(cleaned) if cleaned.isdigit() else None


def parse_score_metrics(text: str) -> CategoryMetrics | None:
    m = HTML_TABLE_RE.search(text)
    if not m:
        return None
    rows = HTML_ROW_RE.findall(m.group(1))
    if len(rows) < 2:
        return None
    raw_cells = [
        re.sub(r"\s+", " ", html.unescape(HTML_TAG_RE.sub("", c))).strip()
        for c in HTML_CELL_RE.findall(rows[1])
    ]
    if len(raw_cells) < 9:
        return None
    avg_inc = _parse_float(raw_cells[2])
    exploit = _parse_float(raw_cells[5])
    impact = _parse_float(raw_cells[6])
    priority = None
    if avg_inc is not None and exploit is not None and impact is not None:
        priority = round(avg_inc * (exploit + impact), 2)
    return CategoryMetrics(
        cwes_mapped=_parse_int(raw_cells[0]),
        max_incidence_pct=_parse_float(raw_cells[1]),
        avg_incidence_pct=avg_inc,
        max_coverage_pct=_parse_float(raw_cells[3]),
        avg_coverage_pct=_parse_float(raw_cells[4]),
        avg_weighted_exploit=exploit,
        avg_weighted_impact=impact,
        total_occurrences=_parse_int(raw_cells[7]),
        total_cves=_parse_int(raw_cells[8]),
        priority_score=priority,
    )


def _extract_section(text: str, heading_pattern: str) -> str:
    m = re.search(rf"^##\s+{heading_pattern}\b[^\n]*\n(.*?)(?=^##\s+|\Z)", text, re.S | re.M | re.I)
    return m.group(1) if m else ""


def load_edition_taxonomy(repo_root: Path, edition: str) -> dict[str, CategoryInfo]:
    """Load A01-A10 categories, CWE mappings, metrics, and references live."""
    en_dir = repo_root / edition / "docs" / "en"
    if not en_dir.is_dir():
        raise AnalyzerError(f"Taxonomy directory not found: {en_dir}")

    categories: dict[str, CategoryInfo] = {}
    for path in sorted(en_dir.glob(f"A*_{edition}-*.md")):
        m = CATEGORY_FILE_RE.match(path.name)
        if not m:
            continue
        code = m.group(1)
        slug_title = m.group(3).replace("_", " ")
        text = path.read_text(encoding="utf-8")

        cwe_section = _extract_section(text, r"List\s+of\s+Mapped\s+CWEs")
        cwes: dict[str, str] = {}
        for cm in CWE_ENTRY_RE.finditer(cwe_section):
            label = re.sub(r"\s+", " ", cm.group(1)).strip()
            cid = str(int(cm.group(3)))
            clean_name = re.sub(r"^.*?CWE-\d+\s*[:\-–]?\s*", "", label, flags=re.I).strip()
            cwes[cid] = clean_name

        ref_section = _extract_section(text, r"References")
        refs = [
            {"title": re.sub(r"\s+", " ", r_title).strip(), "url": r_url.strip()}
            for r_title, r_url in MD_LINK_RE.findall(ref_section)
        ]

        categories[code] = CategoryInfo(
            code=code,
            edition=edition,
            title=slug_title,
            file=path.resolve().relative_to(repo_root.resolve()).as_posix(),
            cwes=cwes,
            metrics=parse_score_metrics(text),
            references=refs,
        )

    if len(categories) != 10:
        raise AnalyzerError(
            f"Expected 10 categories (A01-A10) for edition {edition}, found {len(categories)}."
        )
    return categories


def build_cwe_index(categories: dict[str, CategoryInfo]) -> dict[str, list[str]]:
    index: dict[str, list[str]] = {}
    for code in sorted(categories):
        for cid in categories[code].cwes:
            owners = index.setdefault(cid, [])
            if code not in owners:
                owners.append(code)
    return index


def compute_taxonomy_diff(
    tax_2021: dict[str, CategoryInfo],
    tax_2025: dict[str, CategoryInfo],
) -> dict[str, Any]:
    idx21 = build_cwe_index(tax_2021)
    idx25 = build_cwe_index(tax_2025)
    all21, all25 = set(idx21), set(idx25)
    shared = all21 & all25

    reclassified: list[dict[str, Any]] = []
    edge_counts: Counter[tuple[str, str]] = Counter()
    for cid in sorted(shared, key=int):
        c21, c25 = idx21[cid], idx25[cid]
        if c21 != c25:
            name = tax_2025[c25[0]].cwes.get(cid, "")
            reclassified.append(
                {
                    "cwe": f"CWE-{cid}",
                    "name": name,
                    "from_2021": c21,
                    "to_2025": c25,
                }
            )
            for src in c21:
                for dst in c25:
                    if src != dst:
                        edge_counts[(src, dst)] += 1

    added = [
        {
            "cwe": f"CWE-{cid}",
            "name": tax_2025[idx25[cid][0]].cwes.get(cid, ""),
            "categories_2025": idx25[cid],
        }
        for cid in sorted(all25 - all21, key=int)
    ]
    dropped = [
        {
            "cwe": f"CWE-{cid}",
            "name": tax_2021[idx21[cid][0]].cwes.get(cid, ""),
            "categories_2021": idx21[cid],
        }
        for cid in sorted(all21 - all25, key=int)
    ]
    edges = [
        {"from_2021": src, "to_2025": dst, "count": count}
        for (src, dst), count in edge_counts.most_common()
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "diff",
        "summary": {
            "unique_cwes_2021": len(all21),
            "unique_cwes_2025": len(all25),
            "shared_cwes": len(shared),
            "reclassified_cwes": len(reclassified),
            "added_in_2025": len(added),
            "dropped_after_2021": len(dropped),
        },
        "migration_edges": edges,
        "reclassified": reclassified,
        "added_in_2025": added,
        "dropped_after_2021": dropped,
    }


def _read_bounded_utf8(path: Path, max_bytes: int) -> str:
    if max_bytes <= 0:
        raise AnalyzerError("--max-input-bytes must be a positive integer.")
    try:
        st = path.stat()
    except OSError as exc:
        raise AnalyzerError(f"Cannot access input file '{path}': {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise AnalyzerError(f"Input path is not a regular file: '{path}'")
    if st.st_size > max_bytes:
        raise AnalyzerError(
            f"Input file '{path}' exceeds max size limit ({st.st_size} > {max_bytes} bytes)."
        )
    with path.open("rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise AnalyzerError(f"Input file '{path}' grew past max size limit ({max_bytes} bytes).")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AnalyzerError(f"Input file '{path}' is not valid UTF-8: {exc}") from exc


def _extract_cwe_from_props(props: dict[str, Any]) -> set[str]:
    found: set[str] = set()
    for key in ("tags", "cwe", "cwes"):
        val = props.get(key)
        if isinstance(val, str):
            found.update(extract_cwe_ids_from_text(val))
            nid = normalize_cwe_id(val) if key != "tags" else None
            if nid:
                found.add(nid)
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, dict):
                    cid = normalize_cwe_id(item.get("id", ""))
                    if cid:
                        found.add(cid)
                else:
                    text = str(item)
                    if "cwe" in text.lower() or key != "tags":
                        found.update(extract_cwe_ids_from_text(text))
                        if key != "tags":
                            nid = normalize_cwe_id(text)
                            if nid:
                                found.add(nid)
        elif isinstance(val, int):
            cid = normalize_cwe_id(val)
            if cid:
                found.add(cid)
    return found


def _extract_cwe_from_rule(rule: dict[str, Any]) -> set[str]:
    cwes: set[str] = set()
    props = rule.get("properties")
    if isinstance(props, dict):
        cwes.update(_extract_cwe_from_props(props))
    rels = rule.get("relationships")
    if isinstance(rels, list):
        for rel in rels:
            if not isinstance(rel, dict):
                continue
            target = rel.get("target")
            if not isinstance(target, dict):
                continue
            tid = str(target.get("id", ""))
            comp_name = str((target.get("toolComponent") or {}).get("name", ""))
            if "cwe" in comp_name.lower() or "cwe" in tid.lower():
                cid = normalize_cwe_id(tid)
                if cid:
                    cwes.add(cid)
    for field in ("id", "name"):
        val = rule.get(field)
        if isinstance(val, str) and "cwe" in val.lower():
            cwes.update(extract_cwe_ids_from_text(val))
    short_desc = rule.get("shortDescription")
    if isinstance(short_desc, dict) and isinstance(short_desc.get("text"), str):
        if "cwe" in short_desc["text"].lower():
            cwes.update(extract_cwe_ids_from_text(short_desc["text"]))
    return cwes


def _extract_cwe_from_taxa(taxa_list: Any) -> set[str]:
    cwes: set[str] = set()
    if not isinstance(taxa_list, list):
        return cwes
    for taxon in taxa_list:
        if not isinstance(taxon, dict):
            continue
        tid = str(taxon.get("id", ""))
        comp_name = str((taxon.get("toolComponent") or {}).get("name", ""))
        if "cwe" in comp_name.lower() or "cwe" in tid.lower():
            cid = normalize_cwe_id(tid)
            if cid:
                cwes.add(cid)
    return cwes


def parse_sarif_document(
    data: dict[str, Any], source_file: str
) -> tuple[set[str], dict[str, set[str]], list[NormalizedFinding]]:
    enabled_cwes: set[str] = set()
    cwe_tools: dict[str, set[str]] = {}
    findings: list[NormalizedFinding] = []

    runs = data.get("runs")
    if not isinstance(runs, list):
        raise AnalyzerError(f"Invalid SARIF file '{source_file}': 'runs' must be a list.")

    for run in runs:
        if not isinstance(run, dict):
            continue
        tool_obj = run.get("tool") or {}
        driver = tool_obj.get("driver") or {}
        tool_name = str(driver.get("name") or "unknown")

        rule_cwes_by_id: dict[str, set[str]] = {}
        rule_cwes_by_index: dict[int, set[str]] = {}
        raw_rules = driver.get("rules") if isinstance(driver.get("rules"), list) else []
        for idx, rule in enumerate(raw_rules):
            if not isinstance(rule, dict):
                continue
            rcwes = _extract_cwe_from_rule(rule)
            rid = str(rule.get("id") or "")
            if rid:
                rule_cwes_by_id[rid] = rcwes
            rule_cwes_by_index[idx] = rcwes
            for cid in rcwes:
                enabled_cwes.add(cid)
                cwe_tools.setdefault(cid, set()).add(tool_name)

        extensions = tool_obj.get("extensions")
        if isinstance(extensions, list):
            for ext in extensions:
                if not isinstance(ext, dict) or not isinstance(ext.get("rules"), list):
                    continue
                for rule in ext["rules"]:
                    if not isinstance(rule, dict):
                        continue
                    rcwes = _extract_cwe_from_rule(rule)
                    rid = str(rule.get("id") or "")
                    if rid:
                        rule_cwes_by_id.setdefault(rid, set()).update(rcwes)
                    for cid in rcwes:
                        enabled_cwes.add(cid)
                        cwe_tools.setdefault(cid, set()).add(tool_name)

        results = run.get("results") if isinstance(run.get("results"), list) else []
        for res in results:
            if not isinstance(res, dict):
                continue
            rid = str(res.get("ruleId") or "")
            ridx = res.get("ruleIndex")
            severity = str(res.get("level") or "warning").lower()

            rcwes: set[str] = set()
            rcwes.update(_extract_cwe_from_taxa(res.get("taxa")))
            if isinstance(res.get("properties"), dict):
                rcwes.update(_extract_cwe_from_props(res["properties"]))
            if rid and rid in rule_cwes_by_id:
                rcwes.update(rule_cwes_by_id[rid])
            elif isinstance(ridx, int) and ridx in rule_cwes_by_index:
                rcwes.update(rule_cwes_by_index[ridx])
            if not rcwes and rid and "cwe" in rid.lower():
                rcwes.update(extract_cwe_ids_from_text(rid))

            for cid in sorted(rcwes, key=int):
                enabled_cwes.add(cid)
                cwe_tools.setdefault(cid, set()).add(tool_name)
                findings.append(
                    NormalizedFinding(
                        tool=tool_name,
                        rule_id=rid or f"CWE-{cid}",
                        severity=severity,
                        cwe_id=cid,
                        source_file=source_file,
                    )
                )

    return enabled_cwes, cwe_tools, findings


def parse_json_input(
    data: Any, source_file: str
) -> tuple[set[str], dict[str, set[str]], list[NormalizedFinding]]:
    if isinstance(data, dict) and "runs" in data:
        return parse_sarif_document(data, source_file)

    enabled_cwes: set[str] = set()
    cwe_tools: dict[str, set[str]] = {}
    findings: list[NormalizedFinding] = []
    tool_label = "json-input"

    if isinstance(data, list):
        for item in data:
            cid = normalize_cwe_id(item) if isinstance(item, (str, int)) else None
            if cid:
                enabled_cwes.add(cid)
                cwe_tools.setdefault(cid, set()).add(tool_label)
                findings.append(NormalizedFinding(tool_label, f"CWE-{cid}", "warning", cid, source_file))
        return enabled_cwes, cwe_tools, findings

    if isinstance(data, dict):
        if isinstance(data.get("enabled_cwes"), list):
            for item in data["enabled_cwes"]:
                cid = normalize_cwe_id(item)
                if cid:
                    enabled_cwes.add(cid)
                    cwe_tools.setdefault(cid, set()).add(tool_label)
        if isinstance(data.get("cwes"), list):
            for item in data["cwes"]:
                cid = normalize_cwe_id(item)
                if cid:
                    enabled_cwes.add(cid)
                    cwe_tools.setdefault(cid, set()).add(tool_label)
                    findings.append(
                        NormalizedFinding(tool_label, f"CWE-{cid}", "warning", cid, source_file)
                    )
        if isinstance(data.get("findings"), list):
            for item in data["findings"]:
                if not isinstance(item, dict):
                    continue
                cid = normalize_cwe_id(item.get("cwe", ""))
                if not cid:
                    continue
                tname = str(item.get("tool") or tool_label)
                sev = str(item.get("severity") or "warning").lower()
                rid = str(item.get("rule_id") or f"CWE-{cid}")
                enabled_cwes.add(cid)
                cwe_tools.setdefault(cid, set()).add(tname)
                findings.append(NormalizedFinding(tname, rid, sev, cid, source_file))
        return enabled_cwes, cwe_tools, findings

    raise AnalyzerError(f"Unsupported JSON input structure in '{source_file}'.")


def parse_csv_input(
    raw_text: str, source_file: str
) -> tuple[set[str], dict[str, set[str]], list[NormalizedFinding]]:
    reader = csv.DictReader(io.StringIO(raw_text))
    if not reader.fieldnames:
        raise AnalyzerError(f"CSV input '{source_file}' has no header row.")
    lower_map = {name.strip().lower(): name for name in reader.fieldnames if name}
    cwe_col = next((lower_map[k] for k in ("cwe", "cwe_id", "cwes") if k in lower_map), None)
    if cwe_col is None:
        raise AnalyzerError(
            f"CSV input '{source_file}' must contain a 'cwe', 'cwe_id', or 'cwes' column."
        )
    sev_col = lower_map.get("severity")
    tool_col = lower_map.get("tool")
    rule_col = lower_map.get("rule_id")

    enabled_cwes: set[str] = set()
    cwe_tools: dict[str, set[str]] = {}
    findings: list[NormalizedFinding] = []
    for row in reader:
        cell = row.get(cwe_col) or ""
        parts = [p.strip() for p in re.split(r"[;,|\s]+", cell) if p.strip()]
        tname = (row.get(tool_col) or "csv-input").strip() if tool_col else "csv-input"
        sev = (row.get(sev_col) or "warning").strip().lower() if sev_col else "warning"
        for part in parts:
            cid = normalize_cwe_id(part)
            if not cid:
                continue
            rid = (row.get(rule_col) or f"CWE-{cid}").strip() if rule_col else f"CWE-{cid}"
            enabled_cwes.add(cid)
            cwe_tools.setdefault(cid, set()).add(tname)
            findings.append(NormalizedFinding(tname, rid, sev, cid, source_file))
    return enabled_cwes, cwe_tools, findings


def load_input_file(
    path: Path, max_bytes: int
) -> tuple[set[str], dict[str, set[str]], list[NormalizedFinding]]:
    raw = _read_bounded_utf8(path, max_bytes)
    suffix = path.suffix.lower()
    label = path.name
    if suffix == ".csv":
        return parse_csv_input(raw, label)
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AnalyzerError(f"Malformed JSON/SARIF in '{path}': {exc}") from exc
    return parse_json_input(parsed, label)


def analyze_coverage(
    repo_root: Path,
    input_paths: list[Path],
    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES,
) -> dict[str, Any]:
    if not input_paths:
        raise AnalyzerError("--mode map requires at least one --input file.")

    tax_2025 = load_edition_taxonomy(repo_root, "2025")
    tax_2021 = load_edition_taxonomy(repo_root, "2021")
    idx25 = build_cwe_index(tax_2025)
    idx21 = build_cwe_index(tax_2021)

    all_enabled_cwes: set[str] = set()
    cwe_tools: dict[str, set[str]] = {}
    all_findings: list[NormalizedFinding] = []

    for ipath in input_paths:
        ec, ct, fds = load_input_file(ipath, max_input_bytes)
        all_enabled_cwes.update(ec)
        for cid, tools in ct.items():
            cwe_tools.setdefault(cid, set()).update(tools)
        all_findings.extend(fds)

    findings_by_cwe: Counter[str] = Counter(f.cwe_id for f in all_findings)
    sev_by_cat: dict[str, Counter[str]] = {code: Counter() for code in tax_2025}
    findings_by_cat: Counter[str] = Counter()
    unmapped_findings: Counter[str] = Counter()

    for f in all_findings:
        cats25 = idx25.get(f.cwe_id)
        if not cats25:
            unmapped_findings[f.cwe_id] += 1
            continue
        for cat in cats25:
            findings_by_cat[cat] += 1
            sev_by_cat[cat][f.severity] += 1

    categories_report: list[dict[str, Any]] = []
    blind_spots: list[dict[str, Any]] = []
    total_covered_cwes_2025 = 0

    for code in sorted(tax_2025):
        info = tax_2025[code]
        cat_cwes = set(info.cwes)
        rule_covered = sorted(cat_cwes & all_enabled_cwes, key=int)
        hit_cwes = sorted({cid for cid in cat_cwes if findings_by_cwe[cid] > 0}, key=int)
        uncovered = sorted(cat_cwes - all_enabled_cwes, key=int)
        total_covered_cwes_2025 += len(rule_covered)

        status = "covered_with_hits" if hit_cwes else ("tested_clean" if rule_covered else "blind_spot")
        pct = round((len(rule_covered) / len(cat_cwes)) * 100, 1) if cat_cwes else 0.0
        metrics_dict = asdict(info.metrics) if info.metrics else None

        categories_report.append(
            {
                "code": code,
                "title": info.title,
                "status": status,
                "total_cwes": len(cat_cwes),
                "rule_covered_cwes": len(rule_covered),
                "cwe_coverage_pct": pct,
                "finding_hits": findings_by_cat[code],
                "severities": dict(sorted(sev_by_cat[code].items())),
                "hit_cwe_ids": [f"CWE-{c}" for c in hit_cwes],
                "uncovered_cwe_count": len(uncovered),
                "uncovered_cwe_sample": [f"CWE-{c}" for c in uncovered[:8]],
                "metrics": metrics_dict,
                "references": info.references[:3],
            }
        )
        if status == "blind_spot":
            blind_spots.append(
                {
                    "code": code,
                    "title": info.title,
                    "priority_score": info.metrics.priority_score if info.metrics else None,
                    "avg_incidence_pct": info.metrics.avg_incidence_pct if info.metrics else None,
                    "avg_weighted_exploit": info.metrics.avg_weighted_exploit if info.metrics else None,
                    "avg_weighted_impact": info.metrics.avg_weighted_impact if info.metrics else None,
                    "uncovered_cwe_count": len(uncovered),
                    "references": info.references[:3],
                }
            )

    blind_spots.sort(key=lambda b: -(b["priority_score"] or 0.0))

    drift_items: list[dict[str, Any]] = []
    for cid in sorted(all_enabled_cwes, key=int):
        c21, c25 = idx21.get(cid, []), idx25.get(cid, [])
        if c21 and c25 and c21 != c25:
            drift_items.append(
                {
                    "cwe": f"CWE-{cid}",
                    "name": tax_2025[c25[0]].cwes.get(cid, ""),
                    "from_2021": c21,
                    "to_2025": c25,
                    "finding_hits": findings_by_cwe[cid],
                    "tools": sorted(cwe_tools.get(cid, set())),
                }
            )

    uncovered_cat_count = sum(1 for c in categories_report if c["status"] == "blind_spot")
    all_2025_count = len(idx25)
    overall_cwe_pct = round((total_covered_cwes_2025 / all_2025_count) * 100, 1) if all_2025_count else 0.0

    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "map",
        "inputs": [p.name for p in input_paths],
        "summary": {
            "total_findings": len(all_findings),
            "mapped_findings_2025": sum(findings_by_cat.values()),
            "unmapped_findings": sum(unmapped_findings.values()),
            "unmapped_cwe_ids": [f"CWE-{c}" for c in sorted(unmapped_findings, key=int)],
            "total_cwes_2025": all_2025_count,
            "covered_cwes_2025": total_covered_cwes_2025,
            "cwe_coverage_pct": overall_cwe_pct,
            "covered_categories": 10 - uncovered_cat_count,
            "blind_spot_categories": uncovered_cat_count,
            "reclassified_drift_count": len(drift_items),
        },
        "categories": categories_report,
        "prioritized_blind_spots": blind_spots,
        "reclassification_drift": drift_items,
    }


def format_diff_text(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "OWASP Top 10:2021 -> 2025 Taxonomy Reclassification Diff",
        f"Summary: 2021={s['unique_cwes_2021']} unique CWEs, 2025={s['unique_cwes_2025']} unique CWEs, "
        f"shared={s['shared_cwes']}, reclassified={s['reclassified_cwes']}, "
        f"added_2025={s['added_in_2025']}, dropped={s['dropped_after_2021']}",
        "",
        "Top Migration Edges (2021 -> 2025):",
    ]
    for e in report["migration_edges"]:
        lines.append(f"  {e['from_2021']} -> {e['to_2025']}: {e['count']} CWE(s)")
    return "\n".join(lines)


def format_diff_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "## OWASP Top 10:2021 -> 2025 Taxonomy Diff",
        "",
        f"- **2021 unique CWEs:** {s['unique_cwes_2021']}",
        f"- **2025 unique CWEs:** {s['unique_cwes_2025']}",
        f"- **Shared / Reclassified:** {s['shared_cwes']} / {s['reclassified_cwes']}",
        f"- **Added in 2025 / Dropped after 2021:** {s['added_in_2025']} / {s['dropped_after_2021']}",
        "",
        "| 2021 Category | 2025 Category | CWE Count |",
        "| --- | --- | ---: |",
    ]
    for e in report["migration_edges"]:
        lines.append(f"| {md_escape(e['from_2021'])} | {md_escape(e['to_2025'])} | {e['count']} |")
    return "\n".join(lines)


def format_diff_csv(report: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["change_type", "cwe", "name", "from_2021", "to_2025"])
    for item in report["reclassified"]:
        writer.writerow(
            [
                "reclassified",
                csv_safe(item["cwe"]),
                csv_safe(item["name"]),
                csv_safe(",".join(item["from_2021"])),
                csv_safe(",".join(item["to_2025"])),
            ]
        )
    for item in report["added_in_2025"]:
        writer.writerow(
            ["added_2025", csv_safe(item["cwe"]), csv_safe(item["name"]), "", csv_safe(",".join(item["categories_2025"]))]
        )
    for item in report["dropped_after_2021"]:
        writer.writerow(
            [
                "dropped_after_2021",
                csv_safe(item["cwe"]),
                csv_safe(item["name"]),
                csv_safe(",".join(item["categories_2021"])),
                "",
            ]
        )
    return buf.getvalue().rstrip("\n")


def format_map_text(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "OWASP Top 10:2025 Coverage & Blind-Spot Report",
        f"Inputs: {', '.join(strip_control_chars(i) for i in report['inputs'])}",
        f"Findings: total={s['total_findings']}, mapped_2025={s['mapped_findings_2025']}, unmapped={s['unmapped_findings']}",
        f"Coverage: {s['covered_cwes_2025']}/{s['total_cwes_2025']} CWEs ({s['cwe_coverage_pct']}%), "
        f"{s['covered_categories']}/10 categories covered, {s['blind_spot_categories']} blind spot(s)",
        "",
        "Category Breakdown:",
    ]
    for cat in report["categories"]:
        lines.append(
            f"  {cat['code']} {strip_control_chars(cat['title']):42s} | {cat['status']:17s} | "
            f"CWEs {cat['rule_covered_cwes']:2d}/{cat['total_cwes']:2d} ({cat['cwe_coverage_pct']:5.1f}%) | "
            f"hits={cat['finding_hits']}"
        )
    if report["reclassification_drift"]:
        lines.append("")
        lines.append(f"2021 -> 2025 Reclassification Drift ({len(report['reclassification_drift'])} CWEs):")
        for d in report["reclassification_drift"]:
            lines.append(
                f"  {d['cwe']} ({','.join(d['from_2021'])} -> {','.join(d['to_2025'])}) "
                f"hits={d['finding_hits']} tools={','.join(strip_control_chars(t) for t in d['tools'])}"
            )
    if report["prioritized_blind_spots"]:
        lines.append("")
        lines.append("Prioritized Blind Spots (by derived empirical exposure proxy):")
        for b in report["prioritized_blind_spots"]:
            lines.append(
                f"  {b['code']} {strip_control_chars(b['title'])} "
                f"(priority={b['priority_score']}, inc={b['avg_incidence_pct']}%, "
                f"exploit={b['avg_weighted_exploit']}, impact={b['avg_weighted_impact']})"
            )
    return "\n".join(lines)


def format_map_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "## OWASP Top 10:2025 Coverage & Blind-Spot Report",
        "",
        f"- **CWE Coverage:** {s['covered_cwes_2025']}/{s['total_cwes_2025']} ({s['cwe_coverage_pct']}%)",
        f"- **Categories Covered / Blind Spots:** {s['covered_categories']} / {s['blind_spot_categories']}",
        f"- **Findings (Mapped / Unmapped):** {s['mapped_findings_2025']} / {s['unmapped_findings']}",
        f"- **2021->2025 Drift CWEs:** {s['reclassified_drift_count']}",
        "",
        "| Category | Title | Status | CWE Coverage | Hits |",
        "| --- | --- | --- | ---: | ---: |",
    ]
    for cat in report["categories"]:
        lines.append(
            "| "
            + " | ".join(
                [
                    md_escape(cat["code"]),
                    md_escape(cat["title"]),
                    md_escape(cat["status"]),
                    f"{cat['rule_covered_cwes']}/{cat['total_cwes']} ({cat['cwe_coverage_pct']}%)",
                    str(cat["finding_hits"]),
                ]
            )
            + " |"
        )
    if report["reclassification_drift"]:
        lines.extend(["", "### 2021 -> 2025 Reclassification Drift", "", "| CWE | 2021 | 2025 | Hits | Tools |", "| --- | --- | --- | ---: | --- |"])
        for d in report["reclassification_drift"]:
            lines.append(
                f"| {md_escape(d['cwe'])} | {md_escape(','.join(d['from_2021']))} | "
                f"{md_escape(','.join(d['to_2025']))} | {d['finding_hits']} | {md_escape(','.join(d['tools']))} |"
            )
    return "\n".join(lines)


def format_map_csv(report: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "category",
            "title",
            "status",
            "rule_covered_cwes",
            "total_cwes",
            "cwe_coverage_pct",
            "finding_hits",
            "priority_score",
            "primary_reference",
        ]
    )
    for cat in report["categories"]:
        priority = cat["metrics"]["priority_score"] if cat["metrics"] else ""
        primary_ref = cat["references"][0]["url"] if cat["references"] else ""
        writer.writerow(
            [
                csv_safe(cat["code"]),
                csv_safe(cat["title"]),
                csv_safe(cat["status"]),
                cat["rule_covered_cwes"],
                cat["total_cwes"],
                cat["cwe_coverage_pct"],
                cat["finding_hits"],
                priority if priority is not None else "",
                csv_safe(primary_ref),
            ]
        )
    return buf.getvalue().rstrip("\n")


def render_report(report: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=False)
    if report["mode"] == "diff":
        if fmt == "markdown":
            return format_diff_markdown(report)
        if fmt == "csv":
            return format_diff_csv(report)
        return format_diff_text(report)
    if fmt == "markdown":
        return format_map_markdown(report)
    if fmt == "csv":
        return format_map_csv(report)
    return format_map_text(report)


def build_parser() -> argparse.ArgumentParser:
    default_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Offline Purple-Team SARIF coverage, blind-spot, and 2021->2025 drift analyzer."
    )
    parser.add_argument("--repo-root", type=Path, default=default_root, help="OWASP/Top10 repo root.")
    parser.add_argument(
        "--mode",
        choices=("map", "diff"),
        default="map",
        help="Mode: 'map' analyzes SARIF/JSON/CSV inputs; 'diff' emits 2021->2025 CWE migration matrix.",
    )
    parser.add_argument(
        "--input",
        action="append",
        dest="inputs",
        type=Path,
        default=[],
        help="Authorized SARIF v2.1.0, JSON, or CSV input file (repeatable for multi-scanner runs).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown", "csv"),
        default="text",
        dest="output_format",
        help="Output format (default: text).",
    )
    parser.add_argument("--output", type=Path, default=None, help="Optional output file path.")
    parser.add_argument(
        "--fail-on-uncovered-category",
        action="store_true",
        help="Exit 1 in map mode if any A01-A10:2025 category is a blind spot.",
    )
    parser.add_argument(
        "--max-input-bytes",
        type=int,
        default=DEFAULT_MAX_INPUT_BYTES,
        help=f"Maximum input file size in bytes (default: {DEFAULT_MAX_INPUT_BYTES}).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    args = build_parser().parse_args(argv)
    try:
        if args.mode == "diff":
            tax21 = load_edition_taxonomy(args.repo_root, "2021")
            tax25 = load_edition_taxonomy(args.repo_root, "2025")
            report = compute_taxonomy_diff(tax21, tax25)
        else:
            report = analyze_coverage(args.repo_root, args.inputs, max_input_bytes=args.max_input_bytes)
        rendered = render_report(report, args.output_format)
        if args.output is not None:
            args.output.write_text(rendered + "\n", encoding="utf-8", newline="\n")
        else:
            print(rendered)
    except AnalyzerError as exc:
        print(f"ERROR: {strip_control_chars(str(exc))}", file=sys.stderr)
        return 2

    if args.mode == "map" and args.fail_on_uncovered_category:
        if report["summary"]["blind_spot_categories"] > 0:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
