#!/usr/bin/env python3
"""Extract CVE information from an OWASP dependency-check HTML report.

Usage:
    python agent/extract_owasp_cves.py [path/to/dependency-check-report.html]

If no path is given the script looks for the default Maven output location:
    target/dependency-check-report.html

Output:
    1. A human-readable table of CVE IDs, CVSS scores, and affected libraries.
    2. Ready-to-paste XML suppression entries for .github/owasp-suppressions.xml.

Example:
    python agent/extract_owasp_cves.py
    python agent/extract_owasp_cves.py /tmp/my-report.html
"""

from __future__ import annotations

import argparse
import datetime
import html
import re
import sys
from pathlib import Path
from typing import NamedTuple


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

class CveEntry(NamedTuple):
    cve_id: str
    cvss_score: str
    affected_library: str
    description: str


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

_CVE_SECTION_RE = re.compile(
    r'<div[^>]+id="([^"]*CVE-\d{4}-\d+[^"]*)"[^>]*>(.*?)</div\s*>',
    re.IGNORECASE | re.DOTALL,
)

_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
_CVSS_RE = re.compile(r"(?:cvssV[23]?|CVSS)[^0-9]*([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]+>")

# OWASP reports wrap vulnerable dependency names in a <a name="..."> or in a
# <li class="name"> element just before the vulnerability table.
_DEP_NAME_RE = re.compile(
    r'<(?:a\s+name|[a-z]+ class="name")[^>]*>([^<]+)</[^>]+>',
    re.IGNORECASE,
)


def _strip_tags(text: str) -> str:
    return html.unescape(_TAG_RE.sub(" ", text)).strip()


def _parse_html_report(report_text: str) -> list[CveEntry]:
    """Parse the OWASP HTML report and return a list of CveEntry objects."""
    entries: list[CveEntry] = []
    seen: set[str] = set()

    # The OWASP HTML report contains one section per dependency with a table of
    # CVEs.  Each CVE row contains the CVE ID, CVSS score, and description.
    # We use a broad regex to capture CVE IDs and their surrounding context.

    # Strategy: find all CVE IDs in the document and for each capture nearby
    # CVSS score and the enclosing dependency name (the nearest heading above).
    dep_name_map: dict[int, str] = {}
    for m in _DEP_NAME_RE.finditer(report_text):
        dep_name_map[m.start()] = _strip_tags(m.group(1))

    for cve_match in _CVE_ID_RE.finditer(report_text):
        cve_id = cve_match.group(0).upper()
        if cve_id in seen:
            continue
        seen.add(cve_id)

        pos = cve_match.start()
        # Take a window of text around the CVE ID to hunt for CVSS score.
        # Use a small pre-window (50 chars) so we don't accidentally pick up
        # the CVSS score from an adjacent CVE entry above.
        window = report_text[max(0, pos - 50): pos + 400]
        cvss_m = _CVSS_RE.search(window)
        cvss_score = cvss_m.group(1) if cvss_m else "N/A"

        # Find nearest dependency name that appears before this CVE mention.
        dep_candidates = [(k, v) for k, v in dep_name_map.items() if k < pos]
        affected = dep_candidates[-1][1] if dep_candidates else "unknown"

        # Extract a short description from the surrounding text.
        desc_window = report_text[pos: pos + 300]
        desc_text = _strip_tags(desc_window)[:120].replace("\n", " ").strip()

        entries.append(CveEntry(
            cve_id=cve_id,
            cvss_score=cvss_score,
            affected_library=affected,
            description=desc_text,
        ))

    return sorted(entries, key=lambda e: (
        # Sort by CVSS score descending, then CVE ID ascending.
        -float(e.cvss_score) if e.cvss_score != "N/A" else 0.0,
        e.cve_id,
    ))


# ---------------------------------------------------------------------------
# Output formatters
# ---------------------------------------------------------------------------

def _print_table(entries: list[CveEntry]) -> None:
    if not entries:
        print("No CVE entries found in the report.")
        return

    col_cve = max(len("CVE ID"), max(len(e.cve_id) for e in entries))
    col_cvss = max(len("CVSS"), max(len(e.cvss_score) for e in entries))
    col_lib = min(50, max(len("Affected Library"), max(len(e.affected_library) for e in entries)))

    header = (
        f"{'CVE ID':<{col_cve}}  {'CVSS':<{col_cvss}}  {'Affected Library':<{col_lib}}"
    )
    sep = "-" * len(header)
    print(f"\n{sep}")
    print(header)
    print(sep)
    for e in entries:
        lib = e.affected_library[:col_lib]
        print(f"{e.cve_id:<{col_cve}}  {e.cvss_score:<{col_cvss}}  {lib:<{col_lib}}")
    print(sep)
    print(f"Total: {len(entries)} CVE(s)\n")


def _print_suppressions(entries: list[CveEntry]) -> None:
    if not entries:
        return

    today = datetime.date.today().isoformat()
    print("=" * 72)
    print("Suppression XML entries (copy into .github/owasp-suppressions.xml)")
    print("=" * 72)
    print()
    for e in entries:
        safe_lib = html.escape(e.affected_library)
        safe_cve = html.escape(e.cve_id)
        print(
            f"    <!-- {safe_lib} — review before suppressing (CVSS {e.cvss_score}, added {today}) -->"
        )
        print(f"    <suppress>")
        print(f"        <notes>TODO: justify why {safe_cve} is acceptable or not applicable.</notes>")
        print(f"        <cve>{safe_cve}</cve>")
        print(f"    </suppress>")
        print()


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Extract CVEs from an OWASP dependency-check HTML report."
    )
    parser.add_argument(
        "report",
        nargs="?",
        default="target/dependency-check-report.html",
        help="Path to the HTML report (default: target/dependency-check-report.html)",
    )
    parser.add_argument(
        "--suppress-only",
        action="store_true",
        help="Only print suppression XML entries (skip the summary table).",
    )
    args = parser.parse_args(argv)

    report_path = Path(args.report)
    if not report_path.exists():
        print(f"ERROR: Report not found: {report_path}", file=sys.stderr)
        print(
            "Run the OWASP scan first: mvn org.owasp:dependency-check-maven:check -Dformat=HTML",
            file=sys.stderr,
        )
        return 1

    print(f"Parsing: {report_path.resolve()}")
    report_text = report_path.read_text(encoding="utf-8", errors="replace")
    entries = _parse_html_report(report_text)

    if not args.suppress_only:
        _print_table(entries)
    _print_suppressions(entries)

    return 0 if entries else 1


if __name__ == "__main__":
    sys.exit(main())
