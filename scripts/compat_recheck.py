#!/usr/bin/env python3
"""Recheck the compatibility matrix against current upstream releases.

compat/matrix.json records the External Secrets Operator (ESO) releases and
bw CLI versions the bridge was checked against. This script reports drift:

* the matrix is older than ``recheck.max_age_days``
* ESO has a stable release newer than every release in the matrix, or a
  newer patch for a minor line the matrix lists
* npm ``latest`` for @bitwarden/cli is newer than the pinned version
* OSV.dev lists advisories for the pinned bw CLI, for any bw CLI version in
  the matrix, or for any package in bw-cli/package-lock.json

It only reads public APIs (GitHub releases, the npm registry, OSV.dev). It
never logs in to a vault and needs no secret material. GITHUB_TOKEN or
GH_TOKEN, when set, is used only to raise the GitHub API rate limit.

Exit codes: 0 no drift, 1 drift found, 2 an upstream lookup failed.

Every network read goes through a ``Fetcher``. ``--fixtures DIR`` replays
saved responses instead of calling the network, so the whole flow can be
tested locally and offline.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable, Iterable

USER_AGENT = "vaultwarden-eso-bridge-compat-recheck"
MATRIX_REL = "compat/matrix.json"
LOCKFILE_REL = "bw-cli/package-lock.json"
GITHUB_API = "https://api.github.com"
NPM_REGISTRY = "https://registry.npmjs.org"
OSV_API = "https://api.osv.dev/v1"
STABLE_TAG = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
OSV_BATCH_LIMIT = 1000
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1}


class FetchError(Exception):
    """An upstream lookup failed."""


# --------------------------------------------------------------------------
# Fetchers
# --------------------------------------------------------------------------


class Fetcher:
    """Reads JSON from upstream APIs."""

    def get_json(self, url: str, *, headers: dict[str, str] | None = None):
        raise NotImplementedError

    def post_json(self, url: str, body: dict):
        raise NotImplementedError


def fixture_name(method: str, url: str, body: dict | None = None) -> str:
    """Stable file name for a recorded response."""
    key = f"{method} {url}"
    if body is not None:
        key += " " + json.dumps(body, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    host = urllib.parse.urlsplit(url).netloc.replace(".", "_")
    return f"{method.lower()}-{host}-{digest}.json"


class HttpFetcher(Fetcher):
    def __init__(self, token: str = "", record_dir: Path | None = None, timeout: int = 60):
        self.token = token
        self.record_dir = record_dir
        self.timeout = timeout

    def _open(self, request: urllib.request.Request):
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise FetchError(f"{request.get_method()} {request.full_url}: HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            raise FetchError(f"{request.get_method()} {request.full_url}: {exc.reason}") from exc
        except json.JSONDecodeError as exc:
            raise FetchError(f"{request.get_method()} {request.full_url}: invalid JSON") from exc

    def _record(self, name: str, payload) -> None:
        if self.record_dir is None:
            return
        self.record_dir.mkdir(parents=True, exist_ok=True)
        (self.record_dir / name).write_text(json.dumps(payload, indent=1), encoding="utf-8")

    def get_json(self, url, *, headers=None):
        merged = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        merged.update(headers or {})
        if self.token and url.startswith(GITHUB_API):
            merged["Authorization"] = f"Bearer {self.token}"
        payload = self._open(urllib.request.Request(url, headers=merged))
        self._record(fixture_name("GET", url), payload)
        return payload

    def post_json(self, url, body):
        data = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=data,
            method="POST",
            headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"},
        )
        payload = self._open(request)
        self._record(fixture_name("POST", url, body), payload)
        return payload


class FixtureFetcher(Fetcher):
    """Replays responses saved by ``--record DIR``.

    A missing fixture is a FetchError, the same as a failed network read.
    """

    def __init__(self, directory: Path):
        self.directory = directory

    def _load(self, name: str, label: str):
        path = self.directory / name
        if not path.is_file():
            raise FetchError(f"{label}: no fixture {name}")
        return json.loads(path.read_text(encoding="utf-8"))

    def get_json(self, url, *, headers=None):
        return self._load(fixture_name("GET", url), f"GET {url}")

    def post_json(self, url, body):
        return self._load(fixture_name("POST", url, body), f"POST {url}")


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def parse_version(text: str) -> tuple[int, int, int] | None:
    match = STABLE_TAG.match(text.strip())
    if not match:
        return None
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def fmt(version: tuple[int, int, int]) -> str:
    return ".".join(str(part) for part in version)


def load_matrix(root: Path) -> dict:
    with (root / MATRIX_REL).open(encoding="utf-8") as handle:
        return json.load(handle)


def github_token() -> str:
    # GH_ADMIN_TOKEN is ignored on purpose: public reads only.
    for key in ("GITHUB_TOKEN", "GH_TOKEN"):
        value = os.environ.get(key, "").strip()
        if value:
            return value
    return ""


# --------------------------------------------------------------------------
# Checks. Each returns (findings, errors).
# A finding is a dict with "kind", "severity" ("drift" or a CVE level) and
# "message". Errors are lookup failures.
# --------------------------------------------------------------------------


def check_age(matrix: dict, today: dt.date) -> list[dict]:
    max_age = int(matrix.get("recheck", {}).get("max_age_days", 35))
    recorded = dt.date.fromisoformat(matrix["recorded_on"])
    age = (today - recorded).days
    if age > max_age:
        return [
            {
                "kind": "matrix-age",
                "severity": "drift",
                "message": (
                    f"compat/matrix.json was recorded on {recorded.isoformat()}, "
                    f"{age} days ago (limit {max_age})."
                ),
            }
        ]
    return []


def list_eso_releases(fetcher: Fetcher, repo: str, max_pages: int = 5) -> list[tuple[int, int, int]]:
    versions: set[tuple[int, int, int]] = set()
    for page in range(1, max_pages + 1):
        url = f"{GITHUB_API}/repos/{repo}/releases?per_page=100&page={page}"
        payload = fetcher.get_json(url, headers={"Accept": "application/vnd.github+json"})
        if not isinstance(payload, list):
            raise FetchError(f"GET {url}: expected a list")
        for item in payload:
            if item.get("draft") or item.get("prerelease"):
                continue
            parsed = parse_version(str(item.get("tag_name", "")))
            if parsed:
                versions.add(parsed)
        if len(payload) < 100:
            break
    return sorted(versions)


def check_eso(matrix: dict, fetcher: Fetcher) -> tuple[list[dict], list[str]]:
    eso = matrix["eso"]
    try:
        upstream = list_eso_releases(fetcher, eso["repository"])
    except FetchError as exc:
        return [], [f"ESO release list: {exc}"]
    if not upstream:
        return [], ["ESO release list: no stable vX.Y.Z releases found"]
    recorded = [v for v in (parse_version(r["version"]) for r in eso["releases"]) if v]
    findings: list[dict] = []
    newest = upstream[-1]
    if recorded and newest > max(recorded):
        findings.append(
            {
                "kind": "eso-release",
                "severity": "drift",
                "message": (
                    f"ESO {fmt(newest)} is newer than every release in the matrix "
                    f"(newest recorded {fmt(max(recorded))})."
                ),
                "latest": fmt(newest),
            }
        )
    for version in recorded:
        line = [v for v in upstream if v[:2] == version[:2]]
        if line and line[-1] > version:
            findings.append(
                {
                    "kind": "eso-patch",
                    "severity": "drift",
                    "message": f"ESO {fmt(version)} has a newer patch: {fmt(line[-1])}.",
                    "latest": fmt(line[-1]),
                }
            )
    return findings, []


def check_bw_latest(matrix: dict, fetcher: Fetcher) -> tuple[list[dict], list[str]]:
    package = matrix["bw_cli"]["package"]
    url = f"{NPM_REGISTRY}/{urllib.parse.quote(package, safe='@')}"
    try:
        payload = fetcher.get_json(url, headers={"Accept": "application/vnd.npm.install-v1+json"})
    except FetchError as exc:
        return [], [f"npm {package}: {exc}"]
    if not isinstance(payload, dict) or not isinstance(payload.get("dist-tags", {}), dict):
        return [], [f"npm {package}: unexpected response shape"]
    latest_text = str(payload.get("dist-tags", {}).get("latest", ""))
    latest = parse_version(latest_text)
    pinned = parse_version(matrix["bw_cli"]["pinned"])
    if latest is None or pinned is None:
        return [], [f"npm {package}: cannot compare latest {latest_text!r} with pinned"]
    if latest > pinned:
        return [
            {
                "kind": "bw-release",
                "severity": "drift",
                "message": f"{package} {fmt(latest)} is on npm; the bridge pins {fmt(pinned)}.",
                "latest": fmt(latest),
            }
        ], []
    return [], []


def lockfile_packages(root: Path) -> list[tuple[str, str]]:
    """Production packages from an npm v2/v3 lockfile as (name, version)."""
    path = root / LOCKFILE_REL
    data = json.loads(path.read_text(encoding="utf-8"))
    found: set[tuple[str, str]] = set()
    for key, meta in data.get("packages", {}).items():
        if not key or meta.get("dev") or meta.get("link"):
            continue
        name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
        version = meta.get("version")
        if name and version:
            found.add((name, version))
    return sorted(found)


def vuln_severity(vuln: dict) -> str:
    level = str(vuln.get("database_specific", {}).get("severity", "")).upper()
    if level in SEVERITY_ORDER:
        return "MODERATE" if level == "MEDIUM" else level
    for affected in vuln.get("affected", []):
        level = str(affected.get("database_specific", {}).get("severity", "")).upper()
        if level in SEVERITY_ORDER:
            return "MODERATE" if level == "MEDIUM" else level
    return "UNKNOWN"


def chunked(items: list, size: int) -> Iterable[list]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


def osv_batch(fetcher: Fetcher, packages: list[tuple[str, str]]) -> dict[tuple[str, str], list[str]]:
    hits: dict[tuple[str, str], list[str]] = {}
    for chunk in chunked(packages, OSV_BATCH_LIMIT):
        body = {
            "queries": [
                {"package": {"name": name, "ecosystem": "npm"}, "version": version}
                for name, version in chunk
            ]
        }
        payload = fetcher.post_json(f"{OSV_API}/querybatch", body)
        results = payload.get("results", []) if isinstance(payload, dict) else None
        if not isinstance(results, list):
            raise FetchError("OSV querybatch returned an unexpected response shape")
        if len(results) != len(chunk):
            raise FetchError("OSV querybatch returned a different number of results")
        for pkg, result in zip(chunk, results):
            vulns = result.get("vulns") if isinstance(result, dict) else None
            ids = [v["id"] for v in vulns or [] if isinstance(v, dict) and "id" in v]
            if ids:
                hits[pkg] = ids
    return hits


def check_cves(
    matrix: dict, root: Path, fetcher: Fetcher, min_severity: str = "LOW"
) -> tuple[list[dict], list[str]]:
    package = matrix["bw_cli"]["package"]
    pinned = matrix["bw_cli"]["pinned"]
    targets: set[tuple[str, str]] = {(package, pinned)}
    targets.update((package, item["version"]) for item in matrix["bw_cli"]["versions"])
    try:
        targets.update(lockfile_packages(root))
    except (OSError, json.JSONDecodeError) as exc:
        return [], [f"{LOCKFILE_REL}: {exc}"]
    try:
        hits = osv_batch(fetcher, sorted(targets))
    except FetchError as exc:
        return [], [f"OSV: {exc}"]

    threshold = SEVERITY_ORDER.get(min_severity.upper(), 1)
    details: dict[str, dict] = {}
    errors: list[str] = []
    findings: list[dict] = []
    for (name, version), ids in sorted(hits.items()):
        for vuln_id in ids:
            if vuln_id not in details:
                try:
                    doc = fetcher.get_json(f"{OSV_API}/vulns/{vuln_id}")
                    if not isinstance(doc, dict):
                        raise FetchError("unexpected response shape")
                    details[vuln_id] = doc
                except FetchError as exc:
                    errors.append(f"OSV {vuln_id}: {exc}")
                    details[vuln_id] = {"id": vuln_id}
            vuln = details[vuln_id]
            severity = vuln_severity(vuln)
            if severity != "UNKNOWN" and SEVERITY_ORDER[severity] < threshold:
                continue
            aliases = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]
            label = vuln_id + (f" ({', '.join(aliases)})" if aliases else "")
            scope = "pinned bw CLI" if (name, version) == (package, pinned) else (
                "bw CLI in matrix" if name == package else "bw CLI dependency"
            )
            summary = str(vuln.get("summary", "")).strip() or "no summary"
            findings.append(
                {
                    "kind": "cve",
                    "severity": severity,
                    "package": name,
                    "version": version,
                    "id": vuln_id,
                    "aliases": aliases,
                    "scope": scope,
                    "message": f"{severity} {label} in {name}@{version} ({scope}): {summary}",
                }
            )
    return findings, errors


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------


def run_checks(
    root: Path,
    fetcher: Fetcher,
    today: dt.date,
    *,
    min_severity: str = "LOW",
    skip: Iterable[str] = (),
) -> dict:
    matrix = load_matrix(root)
    skip = set(skip)
    findings: list[dict] = []
    errors: list[str] = []
    if "age" not in skip:
        findings.extend(check_age(matrix, today))
    steps: list[tuple[str, Callable[[], tuple[list[dict], list[str]]]]] = [
        ("eso", lambda: check_eso(matrix, fetcher)),
        ("bw", lambda: check_bw_latest(matrix, fetcher)),
        ("cve", lambda: check_cves(matrix, root, fetcher, min_severity)),
    ]
    for name, step in steps:
        if name in skip:
            continue
        found, failed = step()
        findings.extend(found)
        errors.extend(failed)
    status = "error" if errors else ("drift" if findings else "ok")
    return {
        "status": status,
        "checked_on": today.isoformat(),
        "recorded_on": matrix["recorded_on"],
        "bw_cli_pinned": matrix["bw_cli"]["pinned"],
        "eso_recorded": [r["version"] for r in matrix["eso"]["releases"]],
        "findings": findings,
        "errors": errors,
    }


def render_markdown(report: dict) -> str:
    lines = [
        "<!-- compat-recheck -->",
        f"Scheduled compatibility recheck on {report['checked_on']}: **{report['status']}**.",
        "",
        f"- Matrix recorded on: {report['recorded_on']}",
        f"- Pinned bw CLI: {report['bw_cli_pinned']}",
        f"- ESO releases in the matrix: {', '.join(report['eso_recorded'])}",
        "",
    ]
    drift = [f for f in report["findings"] if f["kind"] != "cve"]
    cves = [f for f in report["findings"] if f["kind"] == "cve"]
    if drift:
        lines += ["### Version drift", ""] + [f"- {f['message']}" for f in drift] + [""]
    if cves:
        cves.sort(key=lambda f: -SEVERITY_ORDER.get(f["severity"], 0))
        lines += ["### Advisories (OSV.dev)", "", "| Severity | ID | Package | Scope |", "| --- | --- | --- | --- |"]
        for f in cves:
            ident = f["id"] + (f" / {', '.join(f['aliases'])}" if f["aliases"] else "")
            lines.append(f"| {f['severity']} | {ident} | `{f['package']}@{f['version']}` | {f['scope']} |")
        lines.append("")
    if report["errors"]:
        lines += ["### Lookup errors", ""] + [f"- {e}" for e in report["errors"]] + [""]
    if report["status"] == "ok":
        lines += ["No drift and no advisories found.", ""]
    else:
        lines += [
            "To fix: update `compat/matrix.json` (and pins), run",
            "`./scripts/check-compat-matrix.sh --write`, then rerun",
            "`python3 scripts/compat_recheck.py` locally.",
            "",
        ]
    return "\n".join(lines)


def render_text(report: dict) -> str:
    lines = [f"compat recheck: {report['status']}"]
    lines += [f"DRIFT: {f['message']}" if f["kind"] != "cve" else f"CVE: {f['message']}" for f in report["findings"]]
    lines += [f"ERROR: {e}" for e in report["errors"]]
    return "\n".join(lines)


def exit_code(report: dict) -> int:
    return {"ok": 0, "drift": 1, "error": 2}[report["status"]]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--today", help="override today's date (YYYY-MM-DD)")
    parser.add_argument("--fixtures", type=Path, help="replay saved responses from DIR (offline)")
    parser.add_argument("--record", type=Path, help="save every live response into DIR")
    parser.add_argument("--json-out", type=Path, help="write the JSON report here")
    parser.add_argument("--markdown-out", type=Path, help="write a Markdown summary here")
    parser.add_argument(
        "--min-severity",
        default="LOW",
        choices=["LOW", "MODERATE", "HIGH", "CRITICAL"],
        help="ignore advisories below this level (UNKNOWN is always reported)",
    )
    parser.add_argument(
        "--skip",
        action="append",
        default=[],
        choices=["age", "eso", "bw", "cve"],
        help="skip one check (repeatable)",
    )
    args = parser.parse_args(argv)

    if args.fixtures and args.record:
        parser.error("--fixtures and --record cannot be combined")
    today = dt.date.fromisoformat(args.today) if args.today else dt.datetime.now(dt.timezone.utc).date()
    fetcher: Fetcher
    if args.fixtures:
        fetcher = FixtureFetcher(args.fixtures)
    else:
        fetcher = HttpFetcher(token=github_token(), record_dir=args.record)

    try:
        report = run_checks(args.root, fetcher, today, min_severity=args.min_severity, skip=args.skip)
    except (OSError, KeyError, ValueError, AttributeError, TypeError) as exc:
        # An unreadable or malformed matrix, or an upstream payload of an
        # unexpected shape, is a failed lookup (exit 2), never drift (exit 1).
        print(f"ERROR: recheck could not complete: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.markdown_out:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(render_markdown(report), encoding="utf-8")
    print(render_text(report))
    return exit_code(report)


if __name__ == "__main__":
    raise SystemExit(main())
