from __future__ import annotations

import datetime
import html
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# config.py requires GITHUB_TOKEN at import time, which is correct for CI but
# makes this module unusable locally, where the HTML reports are the whole
# point and no token exists. Fall back to plain environment defaults so the
# renderers below always import; only the GitHub advisory lookup needs the
# token, and ADVISORY_LOOKUP_AVAILABLE records whether it is usable.
try:
    from config import (
        ADVISORY_TIMEOUT_SECONDS,
        BASE_BRANCH,
        CVSS_THRESHOLD_FLOAT,
        ENABLE_CHILD_AUTOFIX,
        GITHUB_ADVISORY_API,
        GITHUB_TOKEN,
        LLM_MODEL,
        MAX_ADVISORY_PAGES,
        MAX_BATCH_PR_BODY_CHARS,
        MAX_BATCH_PR_ERROR_SNIPPET_CHARS,
        MAX_BATCH_PR_FAILED_CHILD_DETAILS,
        MAX_BATCH_PR_TRIGGER_SNIPPETS,
        REPO,
        _SEVERITY_RANK,
    )
    from utils import log, log_step, summarize_error

    ADVISORY_LOOKUP_AVAILABLE = True
except Exception:
    ADVISORY_LOOKUP_AVAILABLE = False

    ADVISORY_TIMEOUT_SECONDS = 20
    BASE_BRANCH = os.getenv("BASE_BRANCH", "master")
    CVSS_THRESHOLD_FLOAT = float(os.getenv("CVSS_THRESHOLD", "7.0") or 7.0)
    ENABLE_CHILD_AUTOFIX = False
    GITHUB_ADVISORY_API = "https://api.github.com/advisories"
    GITHUB_TOKEN = ""
    LLM_MODEL = os.getenv("COPILOT_MODEL", "") or "local Copilot CLI"
    MAX_ADVISORY_PAGES = 20
    MAX_BATCH_PR_BODY_CHARS = 60000
    MAX_BATCH_PR_ERROR_SNIPPET_CHARS = 300
    MAX_BATCH_PR_FAILED_CHILD_DETAILS = 25
    MAX_BATCH_PR_TRIGGER_SNIPPETS = 3
    REPO = os.getenv("GITHUB_REPOSITORY", "HON-HCE/cyber-java-parent")
    _SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

    def log(msg: str) -> None:
        print(msg, flush=True)

    def log_step(step: str, detail: str = "") -> None:
        print(f"  >> {step}{f'  ({detail})' if detail else ''}", flush=True)

    def summarize_error(text: str, limit: int = 1200) -> str:
        text = (text or "").strip()
        return text[:limit]


def _parse_cvss_score(advisory: dict[str, Any]) -> float | None:
    cvss = advisory.get("cvss")
    if isinstance(cvss, dict):
        score = cvss.get("score")
        if score is not None:
            try:
                return float(score)
            except (TypeError, ValueError):
                pass

    cvss_severities = advisory.get("cvss_severities")
    if isinstance(cvss_severities, dict):
        for key in ("cvss_v4", "cvss_v3", "cvss_v31", "cvss_v30"):
            entry = cvss_severities.get(key)
            if isinstance(entry, dict) and entry.get("score") is not None:
                try:
                    return float(entry["score"])
                except (TypeError, ValueError):
                    pass
    return None


def _highest_severity(advisories: list[dict[str, Any]]) -> str:
    top = "-"
    rank = 0
    for advisory in advisories:
        severity = str(advisory.get("severity", "")).lower().strip()
        current_rank = _SEVERITY_RANK.get(severity, 0)
        if current_rank > rank:
            top = severity
            rank = current_rank
    return top


def fetch_advisories(deps: list[dict[str, str]]) -> dict[str, Any]:
    """Fetch GitHub advisories for queued Maven upgrades and evaluate CVSS gate."""
    log_step("Fetching GitHub advisories", f"deps={len(deps)}")
    # SECURITY_NOTE: Advisory queries use HTTPS with default certificate
    # verification. Authentication uses GITHUB_TOKEN from env only; sensitive
    # values are redacted from log output and never written to disk.
    results: list[dict[str, Any]] = []

    for dep in deps:
        package_name = f"{dep['group_id']}:{dep['artifact_id']}"
        version = dep["new_version"]
        affects = f"{package_name}@{version}"
        page = 1
        advisories: list[dict[str, Any]] = []
        lookup_error = ""

        while True:
            if page > MAX_ADVISORY_PAGES:
                lookup_error = (
                    f"Advisory lookup exceeded pagination limit ({MAX_ADVISORY_PAGES} pages)"
                )
                break
            query = urllib.parse.urlencode(
                {
                    "ecosystem": "maven",
                    "affects": affects,
                    "per_page": 100,
                    "page": page,
                }
            )
            url = f"{GITHUB_ADVISORY_API}?{query}"
            request = urllib.request.Request(
                url,
                headers={
                    "Authorization": "Bearer " + GITHUB_TOKEN,
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
                method="GET",
            )
            try:
                with urllib.request.urlopen(request, timeout=ADVISORY_TIMEOUT_SECONDS) as response:
                    body = json.loads(response.read().decode("utf-8"))
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                lookup_error = summarize_error(str(exc), limit=500)
                break

            if not isinstance(body, list):
                lookup_error = "Unexpected advisory API response shape"
                break
            advisories.extend(body)
            if len(body) < 100:
                break
            page += 1

        parsed_advisories: list[dict[str, Any]] = []
        blocking = False
        highest_cvss: float | None = None

        if lookup_error:
            log(
                f"Advisory lookup failed for {affects} - infrastructure error, not a CVE finding: "
                f"{lookup_error}"
            )
        else:
            for advisory in advisories:
                score = _parse_cvss_score(advisory)
                severity = str(advisory.get("severity", "")).lower().strip() or "-"
                advisory_id = (
                    str(advisory.get("cve_id", "")).strip()
                    or str(advisory.get("ghsa_id", "")).strip()
                    or "UNKNOWN"
                )
                advisory_url = str(
                    advisory.get("html_url")
                    or advisory.get("url")
                    or (
                        f"https://github.com/advisories/{advisory.get('ghsa_id')}"
                        if advisory.get("ghsa_id")
                        else ""
                    )
                ).strip()

                if score is not None and (highest_cvss is None or score > highest_cvss):
                    highest_cvss = score
                is_blocking = False
                if score is not None:
                    is_blocking = score >= CVSS_THRESHOLD_FLOAT
                elif severity in {"high", "critical"}:
                    # SECURITY_NOTE: Fail-safe behavior for advisories that do not
                    # include a numeric score but are marked high/critical.
                    is_blocking = True
                if is_blocking:
                    blocking = True

                parsed_advisories.append(
                    {
                        "id": advisory_id,
                        "severity": severity,
                        "cvss": score,
                        "url": advisory_url,
                        "blocking": is_blocking,
                    }
                )

        gate_result = "LOOKUP-ERROR" if lookup_error else ("BLOCKED" if blocking else "OK")
        results.append(
            {
                "group_id": dep["group_id"],
                "artifact_id": dep["artifact_id"],
                "version": version,
                "package": package_name,
                "key": f"{package_name}@{version}",
                "advisories": parsed_advisories,
                "lookup_error": lookup_error,
                "gate_result": gate_result,
                "highest_cvss": highest_cvss,
                "highest_severity": _highest_severity(parsed_advisories),
            }
        )

    blocked_count = sum(1 for item in results if item["gate_result"] == "BLOCKED")
    lookup_error_count = sum(1 for item in results if item["gate_result"] == "LOOKUP-ERROR")
    non_blocking_advisory_count = sum(
        1 for item in results if item["gate_result"] == "OK" and item["advisories"]
    )
    return {
        "dependencies": results,
        "summary": {
            "scanned": len(results),
            "blocked": blocked_count,
            "non_blocking_advisories": non_blocking_advisory_count,
            "lookup_errors": lookup_error_count,
        },
    }


def generate_html_report(scan_results: dict[str, Any], out_path: Path) -> None:
    """Write self-contained advisory report HTML for artifact upload."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    dependencies = scan_results.get("dependencies", [])
    summary = scan_results.get("summary", {})
    generated_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # SECURITY_NOTE: Every dynamic value inserted into HTML is escaped with
    # html.escape to prevent markup/script injection from package/advisory data.
    rows: list[str] = []
    for item in dependencies:
        advisory_links: list[str] = []
        for advisory in item.get("advisories", []):
            advisory_id = html.escape(str(advisory.get("id", "-")))
            advisory_url = str(advisory.get("url", "")).strip()
            if advisory_url:
                advisory_links.append(
                    f'<a href="{html.escape(advisory_url)}" target="_blank" rel="noopener noreferrer">{advisory_id}</a>'
                )
            else:
                advisory_links.append(advisory_id)
        advisories_cell = ", ".join(advisory_links) if advisory_links else "-"

        highest_cvss = item.get("highest_cvss")
        highest_cvss_text = f"{highest_cvss:.1f}" if isinstance(highest_cvss, (int, float)) else "-"
        lookup_error = str(item.get("lookup_error", "")).strip()
        gate = str(item.get("gate_result", "OK"))
        if lookup_error:
            advisories_cell = (
                f'{advisories_cell}<br><span class="error">{html.escape(lookup_error)}</span>'
            )
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(item.get('package', '-')))}</td>"
            f"<td>{html.escape(str(item.get('version', '-')))}</td>"
            f"<td>{html.escape(highest_cvss_text)}</td>"
            f"<td>{html.escape(str(item.get('highest_severity', '-')))}</td>"
            f"<td>{advisories_cell}</td>"
            f"<td><strong>{html.escape(gate)}</strong></td>"
            "</tr>"
        )

    html_text = "\n".join(
        [
            "<!doctype html>",
            '<html lang="en">',
            "<head>",
            '  <meta charset="utf-8" />',
            "  <title>Dependency Advisory Report</title>",
            "  <style>",
            "    body { font-family: Arial, sans-serif; margin: 24px; color: #1f2937; }",
            "    h1 { margin-bottom: 8px; }",
            "    .meta { margin: 0 0 8px 0; }",
            "    .summary { margin: 18px 0; padding: 10px; background: #f3f4f6; border-radius: 6px; }",
            "    table { border-collapse: collapse; width: 100%; }",
            "    th, td { border: 1px solid #d1d5db; padding: 8px; vertical-align: top; text-align: left; }",
            "    th { background: #f9fafb; }",
            "    .error { color: #b91c1c; font-weight: 600; }",
            "  </style>",
            "</head>",
            "<body>",
            "  <h1>Dependency Advisory Report</h1>",
            f"  <p class='meta'><strong>Repository:</strong> {html.escape(REPO)}</p>",
            f"  <p class='meta'><strong>Base branch:</strong> {html.escape(BASE_BRANCH)}</p>",
            f"  <p class='meta'><strong>Timestamp (UTC):</strong> {html.escape(generated_at)}</p>",
            f"  <p class='meta'><strong>LLM model:</strong> {html.escape(LLM_MODEL)}</p>",
            "  <div class='summary'>",
            f"    Dependencies scanned: {html.escape(str(summary.get('scanned', 0)))} | ",
            f"    Blocking CVE deps: {html.escape(str(summary.get('blocked', 0)))} | ",
            f"    Non-blocking advisories: {html.escape(str(summary.get('non_blocking_advisories', 0)))} | ",
            f"    Lookup errors: {html.escape(str(summary.get('lookup_errors', 0)))}",
            "  </div>",
            "  <table>",
            "    <thead>",
            "      <tr>",
            "        <th>Dependency</th><th>Version</th><th>Highest CVSS</th><th>Severity</th><th>CVE/GHSA IDs</th><th>Gate Result</th>",
            "      </tr>",
            "    </thead>",
            "    <tbody>",
            *[f"      {row}" for row in rows],
            "    </tbody>",
            "  </table>",
            "</body>",
            "</html>",
        ]
    )
    out_path.write_text(html_text, encoding="utf-8")


# ---------------------------------------------------------------------------
# Local run reports
#
# These are rendered at the end of every local run into <repo root>/reports.
# They are deliberately self-contained (inline CSS, no external assets) so a
# report can be copied or attached to a ticket and still render.
# ---------------------------------------------------------------------------

_SHARED_CSS = """
    :root { color-scheme: light; }
    body { font-family: "Segoe UI", Arial, sans-serif; margin: 24px; color: #1f2937; }
    h1 { margin-bottom: 4px; }
    h2 { margin-top: 32px; border-bottom: 2px solid #e5e7eb; padding-bottom: 4px; }
    .meta { margin: 2px 0; color: #4b5563; font-size: 13px; }
    .cards { display: flex; flex-wrap: wrap; gap: 12px; margin: 18px 0; }
    .card { background: #f3f4f6; border-radius: 8px; padding: 10px 16px; min-width: 120px; }
    .card .n { font-size: 24px; font-weight: 700; display: block; }
    .card .l { font-size: 12px; text-transform: uppercase; color: #6b7280; }
    table { border-collapse: collapse; width: 100%; margin-top: 10px; font-size: 14px; }
    th, td { border: 1px solid #d1d5db; padding: 6px 8px; vertical-align: top; text-align: left; }
    th { background: #f9fafb; position: sticky; top: 0; }
    tr:nth-child(even) td { background: #fcfcfd; }
    code { font-family: Consolas, monospace; background: #f3f4f6; padding: 1px 4px; border-radius: 3px; }
    .pill { display: inline-block; padding: 1px 8px; border-radius: 10px; font-size: 12px; font-weight: 600; }
    .ok { background: #dcfce7; color: #166534; }
    .fail { background: #fee2e2; color: #991b1b; }
    .warn { background: #fef3c7; color: #92400e; }
    .muted { background: #e5e7eb; color: #374151; }
    .tags span { display: inline-block; background: #eef2ff; color: #3730a3; border-radius: 3px;
                 padding: 1px 6px; margin: 1px 2px; font-size: 12px; font-family: Consolas, monospace; }
    details summary { cursor: pointer; font-weight: 600; }
    pre { background: #111827; color: #e5e7eb; padding: 8px; border-radius: 6px;
          overflow-x: auto; font-size: 12px; white-space: pre-wrap; }
"""

_OK_STATUSES = {
    "ok", "passed", "success", "accepted", "created", "committed",
    "validated", "pushed", "compiled", "up-to-date",
}
_FAIL_STATUSES = {"failed", "fail", "error", "dropped", "broken"}


def _status_class(status: str) -> str:
    value = (status or "").strip().lower()
    if value in _OK_STATUSES:
        return "ok"
    # Compound statuses such as "passed (auto-fixed)" must still read as good.
    if value.startswith(("passed", "auto-fixed", "accepted", "created")):
        return "ok"
    if any(value.startswith(bad) for bad in _FAIL_STATUSES):
        return "fail"
    if value.startswith("skip") or "skip" in value:
        return "warn"
    return "muted"


def _pill(status: str) -> str:
    text = str(status or "-")
    return f'<span class="pill {_status_class(text)}">{html.escape(text)}</span>'


def _local_timestamp() -> str:
    """Local wall-clock timestamp, matching the agent log convention."""
    now = datetime.datetime.now().astimezone()
    return now.strftime("%Y-%m-%d %H:%M:%S %Z")


def _duration_text(seconds: float) -> str:
    try:
        total = int(float(seconds))
    except (TypeError, ValueError):
        return "-"
    if total < 60:
        return f"{total}s"
    if total < 3600:
        return f"{total // 60}m {total % 60}s"
    return f"{total // 3600}h {total % 3600 // 60}m"


def _render_page(title: str, body: list[str]) -> str:
    return "\n".join(
        [
            "<!doctype html>",
            '<html lang="en">',
            "<head>",
            '  <meta charset="utf-8" />',
            '  <meta name="viewport" content="width=device-width, initial-scale=1" />',
            f"  <title>{html.escape(title)}</title>",
            "  <style>",
            _SHARED_CSS,
            "  </style>",
            "</head>",
            "<body>",
            *body,
            "</body>",
            "</html>",
        ]
    )


def _card(number: object, label: str, css: str = "") -> str:
    cls = f" {css}" if css else ""
    return (
        f'<div class="card{cls}"><span class="n">{html.escape(str(number))}</span>'
        f'<span class="l">{html.escape(label)}</span></div>'
    )


def _affected_names(dep: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Return (consumers, unresolved) child repo names for one bumped library.

    Falls back to the compile matrix when the run predates ``affected_children``
    or the dependency index was not built, so an older run still renders.
    """
    affected = dep.get("affected_children") or {}
    consumers = [str(n) for n in (affected.get("consumers") or [])]
    unresolved = [str(n) for n in (affected.get("unresolved") or [])]
    if not consumers and not unresolved:
        consumers = [
            str(child.get("name", "?"))
            for child in (dep.get("children") or [])
            if "unaffected" not in str(child.get("status", "")).lower()
        ]
    return consumers, unresolved


def _affected_children_sections(dependencies: list[dict[str, Any]]) -> list[str]:
    """Render which child repositories each bumped library affects.

    Reviewers need the blast radius of an upgrade, not just its pass/fail count:
    this maps every bumped library to the child repositories that resolve it,
    and then inverts the mapping so each repository shows the libraries it is
    exposed to in this run.
    """
    if not dependencies:
        return []

    # name -> compile status, taken from whichever bump last validated the child.
    child_status: dict[str, str] = {}
    for dep in dependencies:
        for child in dep.get("children") or []:
            status = str(child.get("status", "")).strip()
            if status and "unaffected" not in status.lower():
                child_status[str(child.get("name", "?"))] = status

    def _chip(name: str) -> str:
        status = child_status.get(name, "")
        css = _status_class(status) if status else ""
        title = f" title=\"{html.escape(status)}\"" if status else ""
        return (
            f"<span class='pill {css}'{title}><code>{html.escape(name)}</code></span>"
        )

    rows: list[str] = []
    inverted: dict[str, list[str]] = {}
    for dep in dependencies:
        artifact = str(dep.get("artifact_id", "-"))
        consumers, unresolved = _affected_names(dep)
        for name in consumers:
            inverted.setdefault(name, []).append(artifact)
        cell = " ".join(_chip(name) for name in consumers) if consumers else (
            "<span class='meta'>no child repository resolves this library</span>"
        )
        if unresolved:
            cell += (
                "<details><summary>"
                f"{len(unresolved)} not indexed (compiled anyway)</summary>"
                + " ".join(f"<code>{html.escape(n)}</code>" for n in unresolved)
                + "</details>"
            )
        rows.append(
            f"    <tr><td><code>{html.escape(artifact)}</code></td>"
            f"<td>{html.escape(str(dep.get('old_version', '-')))} &rarr; "
            f"<strong>{html.escape(str(dep.get('new_version', '-')))}</strong></td>"
            f"<td>{_pill(str(dep.get('status', '-')))}</td>"
            f"<td>{len(consumers)}</td><td>{cell}</td></tr>"
        )

    out = [
        "  <h2>Affected child repositories per upgraded library</h2>",
        "  <p class='meta'>Which local child repositories resolve each bumped "
        "library, and how that repository compiled against it. Repositories that "
        "could not be indexed are compiled defensively and listed separately.</p>",
        "  <table><thead><tr><th>Library</th><th>Version</th><th>Upgrade status</th>"
        "<th>Affected</th><th>Child repositories</th></tr></thead><tbody>",
    ]
    out.extend(rows)
    out.append("  </tbody></table>")

    if inverted:
        out.extend(
            [
                "  <h2>Upgraded libraries per child repository</h2>",
                "  <p class='meta'>The same mapping inverted: what each child "
                "repository is exposed to in this run.</p>",
                "  <table><thead><tr><th>Child repository</th><th>Compile result</th>"
                "<th>Libraries</th><th>Count</th></tr></thead><tbody>",
            ]
        )
        for name in sorted(inverted):
            libraries = sorted(set(inverted[name]))
            out.append(
                f"    <tr><td><code>{html.escape(name)}</code></td>"
                f"<td>{_pill(child_status.get(name, '-'))}</td>"
                "<td>"
                + " ".join(f"<code>{html.escape(lib)}</code>" for lib in libraries)
                + f"</td><td>{len(libraries)}</td></tr>"
            )
        out.append("  </tbody></table>")
    return out


def generate_run_report(run_data: dict[str, Any], out_path: Path) -> Path:
    """Write the final HTML report summarising one local agent run.

    ``run_data`` keys (all optional):
        mode, started_at, finished_at, duration_seconds, log_file, stats,
        config      -> dict of effective settings
        dependencies-> list of {group_id, artifact_id, old_version, new_version,
                                status, branch, pr_url, note,
                                children: [{name, status, detail, duration_seconds}],
                                affected_children: {consumers: [...], unresolved: [...]}}
        skipped     -> list of {artifact_id, old_version, new_version, reason}
        repos       -> list of {name, status, branch, note}
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)

    stats = run_data.get("stats", {}) or {}
    dependencies = run_data.get("dependencies", []) or []
    skipped = run_data.get("skipped", []) or []
    repos = run_data.get("repos", []) or []
    config = run_data.get("config", {}) or {}

    processed = len(dependencies)
    created = sum(1 for d in dependencies if _status_class(str(d.get("status", ""))) == "ok")
    failed = sum(1 for d in dependencies if _status_class(str(d.get("status", ""))) == "fail")

    body = [
        "  <h1>Dependency Upgrade Agent - Run Report</h1>",
        f"  <p class='meta'><strong>Repository:</strong> {html.escape(REPO)}"
        f" (<code>{html.escape(BASE_BRANCH)}</code>)</p>",
        f"  <p class='meta'><strong>Mode:</strong> "
        f"{html.escape(str(run_data.get('mode', 'full run')))}</p>",
        f"  <p class='meta'><strong>Generated:</strong> "
        f"{html.escape(str(run_data.get('finished_at') or _local_timestamp()))}</p>",
        f"  <p class='meta'><strong>Duration:</strong> "
        f"{html.escape(_duration_text(run_data.get('duration_seconds')))}</p>",
    ]

    log_file = str(run_data.get("log_file", "")).strip()
    if log_file:
        body.append(
            f"  <p class='meta'><strong>Log file:</strong> <code>"
            f"{html.escape(log_file)}</code></p>"
        )

    parent_branch = str(run_data.get("parent_branch", "")).strip()
    if parent_branch:
        body.append(
            f"  <p class='meta'><strong>Upgrade branch:</strong> <code>"
            f"{html.escape(parent_branch)}</code>"
            f" (one branch and one PR for every accepted upgrade)</p>"
        )

    parent_pr = str(run_data.get("parent_pr_url", "")).strip()
    if parent_pr:
        body.append(
            f"  <p class='meta'><strong>Parent PR:</strong> <a href=\""
            f"{html.escape(parent_pr)}\" target=\"_blank\" rel=\"noopener noreferrer\">"
            f"{html.escape(parent_pr)}</a></p>"
        )

    # Child auto-fix PRs are collected across all dependencies: one PR per child
    # repo per run, so the same URL can legitimately appear under several bumps.
    child_prs: dict[str, str] = {}
    for dep in dependencies:
        for child in dep.get("children", []) or []:
            url = str(child.get("autofix_pr_url", "")).strip()
            if url:
                child_prs[str(child.get("name", "?"))] = url

    body.append("  <div class='cards'>")
    body.append("    " + _card(processed, "processed"))
    body.append("    " + _card(created, "succeeded"))
    body.append("    " + _card(failed, "failed"))
    body.append("    " + _card(len(skipped), "skipped"))
    body.append("    " + _card(len(child_prs), "child fix PRs"))
    for key, value in sorted(stats.items()):
        body.append("    " + _card(value, key.replace("_", " ")))
    body.append("  </div>")

    body.append("  <h2>Dependency upgrades</h2>")
    if child_prs:
        body.insert(
            len(body) - 1,
            "  <h2>Child auto-fix pull requests</h2>"
            "<p>These repositories needed source changes to build against the "
            "upgraded libraries. Each fix was produced by the local Copilot CLI, "
            "re-compiled successfully, and opened as its own PR against that "
            "repository. <strong>Merge these before the parent PR.</strong></p>"
            "<table><thead><tr><th>Repository</th><th>Pull request</th></tr>"
            "</thead><tbody>"
            + "".join(
                f"<tr><td><code>{html.escape(name)}</code></td>"
                f"<td><a href=\"{html.escape(url)}\" target=\"_blank\" "
                f"rel=\"noopener noreferrer\">{html.escape(url)}</a></td></tr>"
                for name, url in sorted(child_prs.items())
            )
            + "</tbody></table>",
        )

    if not dependencies:
        body.append("  <p>No dependency upgrades were processed in this run.</p>")
    else:
        body.append("  <table><thead><tr>")
        body.append(
            "    <th>Dependency</th><th>From</th><th>To</th><th>Status</th>"
            "<th>Branch / PR</th><th>Children validated</th><th>Notes</th>"
        )
        body.append("  </tr></thead><tbody>")
        for dep in dependencies:
            children = dep.get("children", []) or []
            child_ok = sum(1 for c in children if _status_class(str(c.get("status", ""))) == "ok")
            child_bad = [c for c in children if _status_class(str(c.get("status", ""))) == "fail"]
            child_cell = f"{child_ok}/{len(children)} passed" if children else "-"

            fixed = [c for c in children if c.get("autofix_pr_url")]
            if fixed:
                links = ", ".join(
                    f"<a href=\"{html.escape(str(c.get('autofix_pr_url')))}\" "
                    f"target=\"_blank\" rel=\"noopener noreferrer\">"
                    f"{html.escape(str(c.get('name', '?')))}</a>"
                    for c in fixed
                )
                child_cell += f"<br><span class='pill ok'>auto-fix PR</span> {links}"
            if child_bad:
                items = "".join(
                    f"<li><code>{html.escape(str(c.get('name', '?')))}</code>"
                    f"<pre>{html.escape(str(c.get('detail', '')).strip()[:2000])}</pre></li>"
                    for c in child_bad
                )
                child_cell += (
                    f"<details><summary>{len(child_bad)} failing</summary>"
                    f"<ul>{items}</ul></details>"
                )

            pr_url = str(dep.get("pr_url", "")).strip()
            branch = html.escape(str(dep.get("branch", "-")))
            link_cell = f"<code>{branch}</code>"
            if pr_url:
                link_cell += (
                    f"<br><a href=\"{html.escape(pr_url)}\" target=\"_blank\" "
                    f"rel=\"noopener noreferrer\">pull request</a>"
                )

            body.append(
                f"    <tr><td><code>{html.escape(str(dep.get('artifact_id', '-')))}"
                f"</code><br><span class='meta'>{html.escape(str(dep.get('group_id', '')))}"
                f"</span></td><td>{html.escape(str(dep.get('old_version', '-')))}"
                f"</td><td><strong>{html.escape(str(dep.get('new_version', '-')))}"
                f"</strong></td><td>{_pill(str(dep.get('status', '-')))}"
                f"</td><td>{link_cell}"
                f"</td><td>{child_cell}"
                f"</td><td>{html.escape(str(dep.get('note', '')))}</td></tr>"
            )
        body.append("  </tbody></table>")

    body.extend(_affected_children_sections(dependencies))

    if skipped:
        body.append("  <h2>Skipped dependencies</h2>")
        body.append(
            "  <table><thead><tr><th>Dependency</th><th>Current</th>"
            "<th>Candidate</th><th>Reason</th></tr></thead><tbody>"
        )
        for item in skipped:
            body.append(
                f"    <tr><td><code>{html.escape(str(item.get('artifact_id', '-')))}"
                f"</code></td><td>{html.escape(str(item.get('old_version', '-')))}"
                f"</td><td>{html.escape(str(item.get('new_version', '-')))}"
                f"</td><td>{html.escape(str(item.get('reason', '-')))}</td></tr>"
            )
        body.append("  </tbody></table>")

    if repos:
        body.append("  <h2>Child repositories</h2>")
        body.append(
            "  <table><thead><tr><th>Repository</th><th>Branch</th>"
            "<th>Sync status</th><th>Notes</th></tr></thead><tbody>"
        )
        for repo in repos:
            body.append(
                f"    <tr><td><code>{html.escape(str(repo.get('name', '-')))}"
                f"</code></td><td>{html.escape(str(repo.get('branch', '-')))}"
                f"</td><td>{_pill(str(repo.get('status', '-')))}"
                f"</td><td>{html.escape(str(repo.get('note', '')))}</td></tr>"
            )
        body.append("  </tbody></table>")

    if config:
        body.append("  <h2>Effective configuration</h2>")
        body.append("  <table><thead><tr><th>Setting</th><th>Value</th></tr></thead><tbody>")
        for key in sorted(config):
            body.append(
                f"    <tr><td><code>{html.escape(str(key))}</code></td>"
                f"<td>{html.escape(str(config[key]))}</td></tr>"
            )
        body.append("  </tbody></table>")

    out_path.write_text(
        _render_page("Dependency Upgrade Agent - Run Report", body), encoding="utf-8"
    )
    return out_path


def generate_dependency_map_report(
    repo_dependencies: dict[str, Any], out_path: Path
) -> Path:
    """Write the HTML report mapping which dependencies each repository uses.

    ``repo_dependencies`` maps a repository name to either a plain iterable of
    ``groupId:artifactId`` (or ``artifactId``) strings, or a dict with keys
    ``artifacts`` (iterable), ``status``, ``pom_path`` and ``note``.
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)

    normalised: dict[str, dict[str, Any]] = {}
    for repo_name, value in repo_dependencies.items():
        if isinstance(value, dict):
            artifacts = sorted({str(a) for a in (value.get("artifacts") or [])})
            entry = {
                "artifacts": artifacts,
                "status": str(value.get("status", "ok")),
                "pom_path": str(value.get("pom_path", "")),
                "note": str(value.get("note", "")),
            }
        else:
            entry = {
                "artifacts": sorted({str(a) for a in (value or [])}),
                "status": "ok",
                "pom_path": "",
                "note": "",
            }
        normalised[repo_name] = entry

    usage: dict[str, list[str]] = {}
    for repo_name, entry in normalised.items():
        for artifact in entry["artifacts"]:
            usage.setdefault(artifact, []).append(repo_name)

    resolved = [n for n, e in normalised.items() if e["artifacts"]]
    unresolved = [n for n, e in normalised.items() if not e["artifacts"]]
    shared = sum(1 for repos in usage.values() if len(repos) > 1)

    body = [
        "  <h1>Dependency Usage Map</h1>",
        f"  <p class='meta'><strong>Parent repository:</strong> {html.escape(REPO)}"
        f" (<code>{html.escape(BASE_BRANCH)}</code>)</p>",
        f"  <p class='meta'><strong>Generated:</strong> "
        f"{html.escape(_local_timestamp())}</p>",
        "  <div class='cards'>",
        "    " + _card(len(normalised), "repositories"),
        "    " + _card(len(resolved), "mapped"),
        "    " + _card(len(unresolved), "unmapped"),
        "    " + _card(len(usage), "distinct deps"),
        "    " + _card(shared, "shared deps"),
        "  </div>",
        "  <h2>Dependencies per repository</h2>",
        "  <table><thead><tr><th>Repository</th><th>Pom</th><th>Count</th>"
        "<th>Dependencies</th></tr></thead><tbody>",
    ]

    for repo_name in sorted(normalised):
        entry = normalised[repo_name]
        artifacts = entry["artifacts"]
        if artifacts:
            tags = "".join(f"<span>{html.escape(a)}</span>" for a in artifacts)
            cell = f"<div class='tags'>{tags}</div>"
        else:
            note = entry["note"] or (
                "dependency list could not be resolved - this repo is always rebuilt"
            )
            cell = _pill(entry["status"] or "unresolved") + " " + html.escape(note)
        body.append(
            f"    <tr><td><code>{html.escape(repo_name)}"
            f"</code></td><td><code>{html.escape(entry['pom_path'] or '-')}"
            f"</code></td><td>{len(artifacts)}"
            f"</td><td>{cell}</td></tr>"
        )

    body.append("  </tbody></table>")

    body.append("  <h2>Repositories per dependency</h2>")
    body.append(
        "  <table><thead><tr><th>Dependency</th><th>Used by</th>"
        "<th>Repositories</th></tr></thead><tbody>"
    )
    # Most widely used first, so the highest-blast-radius upgrades are obvious.
    for artifact in sorted(usage, key=lambda a: (-len(usage[a]), a.lower())):
        repos = sorted(usage[artifact])
        tags = "".join(f"<span>{html.escape(r)}</span>" for r in repos)
        body.append(
            f"    <tr><td><code>{html.escape(artifact)}"
            f"</code></td><td>{len(repos)}"
            f"</td><td><div class='tags'>{tags}</div></td></tr>"
        )

    body.append("  </tbody></table>")

    out_path.write_text(_render_page("Dependency Usage Map", body), encoding="utf-8")
    return out_path


def write_reports_index(reports: list[tuple[str, Path]], out_path: Path) -> Path:
    """Write a small index page linking to every generated report."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    body = [
        "  <h1>Dependency Upgrade Agent - Reports</h1>",
        f"  <p class='meta'><strong>Generated:</strong> "
        f"{html.escape(_local_timestamp())}</p>",
        "  <table><thead><tr><th>Report</th><th>File</th></tr></thead><tbody>",
    ]
    for title, path in reports:
        name = html.escape(path.name)
        body.append(
            f"    <tr><td><a href=\"{name}\">{html.escape(title)}</a></td>"
            f"<td><code>{name}</code></td></tr>"
        )
    body.append("  </tbody></table>")
    out_path.write_text(_render_page("Agent Reports", body), encoding="utf-8")
    return out_path


def _markdown_cell(value: str) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ").strip()

def build_batch_pr_body(
    run_records: list[dict[str, Any]],
    stats: dict[str, int],
    *,
    total_scanned: int,
) -> str:
    applied_records = [r for r in run_records if r.get("disposition") == "applied"]
    skipped_records = [r for r in run_records if r.get("disposition") != "applied"]

    upgraded_lines = [
        "| Artifact | Property | Old Version | New Version | CVE Gate |",
        "|---|---|---|---|---|",
    ]
    for record in applied_records:
        upgraded_lines.append(
            "| "
            + " | ".join(
                [
                    f"`{_markdown_cell(record.get('artifact'))}`",
                    f"`{_markdown_cell(record.get('property') or 'N/A')}`",
                    f"`{_markdown_cell(record.get('old_version'))}`",
                    f"`{_markdown_cell(record.get('new_version'))}`",
                    _markdown_cell(record.get("gate_result") or "OK"),
                ]
            )
            + " |"
        )

    skipped_lines = [
        "| Artifact | Reason |",
        "|---|---|",
    ]
    for record in skipped_records:
        skipped_lines.append(
            f"| `{_markdown_cell(record.get('artifact'))}` | {_markdown_cell(record.get('reason') or record.get('disposition') or 'skipped')} |"
        )

    child_status: dict[tuple[str, str], str] = {}
    failed_child_details: dict[tuple[str, str], list[tuple[str, str]]] = {}
    child_autofix_prs: list[tuple[str, str, str]] = []
    for record in applied_records:
        trigger = _markdown_cell(record.get("artifact"))
        for child in record.get("child_results", []):
            repo = child.get("repo", "")
            branch = child.get("branch", "")
            key = (repo, branch)
            is_pass = child.get("status") in {"passed", "autofix-pr-created"}
            merged = "passed" if is_pass else "failed"
            previous = child_status.get(key)
            child_status[key] = "failed" if previous == "failed" or merged == "failed" else "passed"
            if not is_pass:
                failed_child_details.setdefault(key, []).append(
                    (trigger, child.get("error_summary", "") or "No error output captured.")
                )
            if child.get("autofix_pr_url"):
                child_autofix_prs.append((repo, child["autofix_pr_url"], trigger))

    child_lines = [
        "| Child Repo | Branch | Result |",
        "|---|---|---|",
    ]
    for repo, branch in sorted(child_status.keys()):
        child_lines.append(
            f"| `{_markdown_cell(repo)}` | `{_markdown_cell(branch)}` | {child_status[(repo, branch)]} |"
        )

    checks = "\n".join(
        [
            "- [x] Parent pom batch built from validated per-dependency commits",
            "- [x] Parent `mvn validate` passed per included dependency (auto-fix retries where needed)",
            "- [x] Parent installed locally with `mvn install -DskipTests` for included dependencies",
            "- [x] Affected child compile matrix executed per included dependency",
            (
                "- [x] Child compile failures auto-fix attempt enabled "
                f"(ENABLE_CHILD_AUTOFIX={str(ENABLE_CHILD_AUTOFIX).lower()})"
            ),
            "- [x] GitHub Advisory Database CVE gate evaluated once for the run",
        ]
    )
    human_review = "\n".join(
        [
            "- [ ] Verify combined dependency compatibility across all included bumps",
            "- [ ] Review failed child compile details and linked child auto-fix PRs",
            "- [ ] Confirm rollout timing for downstream repos",
        ]
    )

    body_parts = [
        "## Automated Dependency Upgrade Batch",
        "",
        "This PR was generated automatically by the dependency-upgrade agent.",
        "It batches all successfully applied production dependency upgrades from this run.",
        "",
        "### Run Summary",
        f"- Total scanned: **{total_scanned}**",
        f"- Applied: **{stats.get('applied', 0)}**",
        f"- Skipped (validation): **{stats.get('skipped_validation', 0)}**",
        f"- Skipped (no change): **{stats.get('skipped_no_change', 0)}**",
        f"- Blocked (CVE gate): **{stats.get('blocked_cve', 0)}**",
        f"- Lookup errors: **{stats.get('lookup_error', 0)}**",
        "",
        "### Upgraded Dependencies",
        "\n".join(upgraded_lines),
        "",
    ]

    if skipped_records:
        body_parts.extend(
            [
                "### Skipped / Blocked",
                "\n".join(skipped_lines),
                "",
            ]
        )

    body_parts.extend(
        [
            "### Child Repo Compile Matrix",
            "\n".join(child_lines),
        ]
    )

    if child_autofix_prs:
        body_parts.extend(["", "### Child Auto-Fix PRs", ""])
        for repo, url, trigger in child_autofix_prs:
            body_parts.append(f"- `{_markdown_cell(repo)}` - [{_markdown_cell(url)}]({_markdown_cell(url)}) (trigger: `{trigger}`)")

    if failed_child_details:
        body_parts.extend(["", "### Failed Child Repo Details", ""])
        failed_detail_keys = sorted(failed_child_details.keys())
        visible_detail_keys = failed_detail_keys[:MAX_BATCH_PR_FAILED_CHILD_DETAILS]
        for repo, branch in visible_detail_keys:
            details_lines = [f"<details><summary>{_markdown_cell(repo)} ({_markdown_cell(branch)})</summary>", ""]
            trigger_details = failed_child_details[(repo, branch)]
            for trigger, summary in trigger_details[:MAX_BATCH_PR_TRIGGER_SNIPPETS]:
                details_lines.extend(
                    [
                        f"Triggered by `{trigger}`",
                        "",
                        "```text",
                        summarize_error(summary, limit=MAX_BATCH_PR_ERROR_SNIPPET_CHARS),
                        "```",
                        "",
                    ]
                )
            hidden_trigger_count = len(trigger_details) - MAX_BATCH_PR_TRIGGER_SNIPPETS
            if hidden_trigger_count > 0:
                details_lines.append(f"_... and {hidden_trigger_count} more failure snippet(s) not shown._")
                details_lines.append("")
            details_lines.append("</details>")
            body_parts.append("\n".join(details_lines))
        hidden_detail_count = len(failed_detail_keys) - MAX_BATCH_PR_FAILED_CHILD_DETAILS
        if hidden_detail_count > 0:
            body_parts.append(f"_... and {hidden_detail_count} more failed child repo detail block(s) not shown._")

    body_parts.extend(
        [
            "",
            "### Automated Checks",
            checks,
            "",
            "### Required Human Review",
            human_review,
        ]
    )
    body = "\n".join(body_parts)
    if len(body) > MAX_BATCH_PR_BODY_CHARS:
        truncation_note = "\n\n_... batch PR body truncated to stay within size safeguards._"
        body = body[: MAX_BATCH_PR_BODY_CHARS - len(truncation_note)] + truncation_note
    return body
