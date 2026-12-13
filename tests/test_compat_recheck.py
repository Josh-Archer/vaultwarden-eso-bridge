"""Tests for scripts/compat_recheck.py. No network access."""

import contextlib
import datetime as dt
import importlib.util
import io
import json
import pathlib
import shutil
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "scripts" / "compat_recheck.py"


def _load():
    spec = importlib.util.spec_from_file_location("compat_recheck", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


recheck = _load()

ESO_REPO = "external-secrets/external-secrets"
BW = "@bitwarden/cli"
NPM_URL = f"{recheck.NPM_REGISTRY}/@bitwarden%2Fcli"
ESO_URL = f"{recheck.GITHUB_API}/repos/{ESO_REPO}/releases?per_page=100&page=1"
BATCH_URL = f"{recheck.OSV_API}/querybatch"


def make_matrix(**overrides):
    matrix = {
        "recorded_on": "2026-11-09",
        "recheck": {"max_age_days": 35},
        "eso": {
            "repository": ESO_REPO,
            "releases": [{"version": "0.16.2"}, {"version": "1.3.2"}, {"version": "2.14.0"}],
        },
        "bw_cli": {
            "package": BW,
            "pinned": "2026.11.0",
            "versions": [{"version": "2026.10.1"}, {"version": "2026.11.0"}],
        },
    }
    matrix.update(overrides)
    return matrix


def make_lockfile(packages):
    data = {
        "name": "bw-cli-pin",
        "lockfileVersion": 3,
        "packages": {"": {"name": "bw-cli-pin", "version": "0.0.0"}},
    }
    for key, meta in packages.items():
        data["packages"][key] = meta
    return data


def release(tag, draft=False, prerelease=False):
    return {"tag_name": tag, "draft": draft, "prerelease": prerelease}


class FakeFetcher(recheck.Fetcher):
    """Serves canned responses. OSV batch answers come from a vuln map."""

    def __init__(self, gets=None, vulns_by_pkg=None, vuln_docs=None, fail=()):
        self.gets = dict(gets or {})
        self.vulns_by_pkg = dict(vulns_by_pkg or {})
        self.vuln_docs = dict(vuln_docs or {})
        self.fail = set(fail)
        self.calls = []

    def get_json(self, url, *, headers=None):
        self.calls.append(("GET", url))
        if url in self.fail:
            raise recheck.FetchError(f"GET {url}: HTTP 503")
        if url.startswith(f"{recheck.OSV_API}/vulns/"):
            vuln_id = url.rsplit("/", 1)[-1]
            if vuln_id in self.vuln_docs:
                return self.vuln_docs[vuln_id]
        if url in self.gets:
            return self.gets[url]
        raise recheck.FetchError(f"GET {url}: HTTP 404")

    def post_json(self, url, body):
        self.calls.append(("POST", url))
        if url in self.fail:
            raise recheck.FetchError(f"POST {url}: HTTP 503")
        results = []
        for query in body["queries"]:
            key = (query["package"]["name"], query["version"])
            ids = self.vulns_by_pkg.get(key, [])
            results.append({"vulns": [{"id": i} for i in ids]} if ids else {})
        return {"results": results}


def clean_gets(eso_tags=("v2.14.0", "v1.3.2", "v0.16.2"), npm_latest="2026.11.0"):
    return {
        ESO_URL: [release(tag) for tag in eso_tags],
        NPM_URL: {"dist-tags": {"latest": npm_latest}},
    }


class TempRepo:
    """A throwaway repo root with compat/matrix.json and a lockfile."""

    def __init__(self, matrix, lock_packages=None):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="compat-recheck-test-"))
        (self.dir / "compat").mkdir()
        (self.dir / "bw-cli").mkdir()
        (self.dir / "compat" / "matrix.json").write_text(json.dumps(matrix), encoding="utf-8")
        packages = lock_packages if lock_packages is not None else {
            "node_modules/@bitwarden/cli": {"version": "2026.11.0"},
            "node_modules/node-forge": {"version": "1.4.3"},
            "node_modules/typescript": {"version": "5.0.0", "dev": True},
        }
        (self.dir / "bw-cli" / "package-lock.json").write_text(
            json.dumps(make_lockfile(packages)), encoding="utf-8"
        )

    def __enter__(self):
        return self.dir

    def __exit__(self, *exc):
        shutil.rmtree(self.dir, ignore_errors=True)


TODAY = dt.date(2026, 12, 1)


class VersionTests(unittest.TestCase):
    def test_parse_version_accepts_only_stable_semver(self):
        self.assertEqual(recheck.parse_version("v2.15.0"), (2, 15, 0))
        self.assertEqual(recheck.parse_version("2026.11.2"), (2026, 11, 2))
        self.assertIsNone(recheck.parse_version("helm-chart-2.15.0"))
        self.assertIsNone(recheck.parse_version("v2.15.0-rc.1"))

    def test_fixture_name_is_stable_and_body_sensitive(self):
        a = recheck.fixture_name("POST", BATCH_URL, {"queries": [1]})
        self.assertEqual(a, recheck.fixture_name("POST", BATCH_URL, {"queries": [1]}))
        self.assertNotEqual(a, recheck.fixture_name("POST", BATCH_URL, {"queries": [2]}))
        self.assertTrue(a.startswith("post-api_osv_dev-"))


class AgeTests(unittest.TestCase):
    def test_within_limit_is_clean(self):
        self.assertEqual(recheck.check_age(make_matrix(), dt.date(2026, 12, 14)), [])

    def test_older_than_limit_is_drift(self):
        findings = recheck.check_age(make_matrix(), dt.date(2026, 12, 15))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["kind"], "matrix-age")
        self.assertIn("36 days", findings[0]["message"])


class EsoTests(unittest.TestCase):
    def test_no_drift_when_matrix_has_newest(self):
        fetcher = FakeFetcher(gets=clean_gets())
        self.assertEqual(recheck.check_eso(make_matrix(), fetcher), ([], []))

    def test_newer_minor_and_patch_are_flagged_and_noise_ignored(self):
        tags = [
            release("helm-chart-2.16.0"),
            release("v3.0.0-rc.1", prerelease=True),
            release("v2.99.0", draft=True),
            release("v2.15.0"),
            release("v2.14.0"),
            release("v1.3.3"),
            release("v1.3.2"),
            release("v0.16.2"),
        ]
        fetcher = FakeFetcher(gets={ESO_URL: tags})
        findings, errors = recheck.check_eso(make_matrix(), fetcher)
        self.assertEqual(errors, [])
        kinds = sorted((f["kind"], f["latest"]) for f in findings)
        self.assertEqual(kinds, [("eso-patch", "1.3.3"), ("eso-release", "2.15.0")])

    def test_paginates_until_short_page(self):
        page1 = [release(f"v0.{i}.0") for i in range(100)]
        page2_url = f"{recheck.GITHUB_API}/repos/{ESO_REPO}/releases?per_page=100&page=2"
        fetcher = FakeFetcher(gets={ESO_URL: page1, page2_url: [release("v2.14.0")]})
        findings, errors = recheck.check_eso(make_matrix(), fetcher)
        self.assertEqual(errors, [])
        self.assertIn(("GET", page2_url), fetcher.calls)
        self.assertEqual(findings, [])

    def test_lookup_failure_is_error(self):
        fetcher = FakeFetcher(fail={ESO_URL})
        findings, errors = recheck.check_eso(make_matrix(), fetcher)
        self.assertEqual(findings, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("HTTP 503", errors[0])


class BwLatestTests(unittest.TestCase):
    def test_same_version_is_clean(self):
        fetcher = FakeFetcher(gets=clean_gets())
        self.assertEqual(recheck.check_bw_latest(make_matrix(), fetcher), ([], []))

    def test_newer_npm_latest_is_drift(self):
        fetcher = FakeFetcher(gets=clean_gets(npm_latest="2026.11.2"))
        findings, errors = recheck.check_bw_latest(make_matrix(), fetcher)
        self.assertEqual(errors, [])
        self.assertEqual(findings[0]["latest"], "2026.11.2")

    def test_older_npm_latest_is_clean(self):
        fetcher = FakeFetcher(gets=clean_gets(npm_latest="2026.10.1"))
        self.assertEqual(recheck.check_bw_latest(make_matrix(), fetcher), ([], []))


class CveTests(unittest.TestCase):
    def test_lockfile_skips_root_and_dev_packages(self):
        with TempRepo(make_matrix()) as root:
            self.assertEqual(
                recheck.lockfile_packages(root),
                [(BW, "2026.11.0"), ("node-forge", "1.4.3")],
            )

    def test_reports_scope_severity_and_cve_alias(self):
        fetcher = FakeFetcher(
            vulns_by_pkg={
                (BW, "2026.11.0"): ["GHSA-pin"],
                (BW, "2026.10.1"): ["GHSA-old"],
                ("node-forge", "1.4.3"): ["GHSA-dep"],
            },
            vuln_docs={
                "GHSA-pin": {
                    "id": "GHSA-pin",
                    "aliases": ["CVE-2026-1"],
                    "summary": "pinned bug",
                    "database_specific": {"severity": "HIGH"},
                },
                "GHSA-old": {"id": "GHSA-old", "database_specific": {"severity": "CRITICAL"}},
                "GHSA-dep": {
                    "id": "GHSA-dep",
                    "affected": [{"database_specific": {"severity": "MEDIUM"}}],
                },
            },
        )
        with TempRepo(make_matrix()) as root:
            findings, errors = recheck.check_cves(make_matrix(), root, fetcher)
        self.assertEqual(errors, [])
        by_id = {f["id"]: f for f in findings}
        self.assertEqual(by_id["GHSA-pin"]["scope"], "pinned bw CLI")
        self.assertEqual(by_id["GHSA-pin"]["aliases"], ["CVE-2026-1"])
        self.assertEqual(by_id["GHSA-old"]["scope"], "bw CLI in matrix")
        self.assertEqual(by_id["GHSA-old"]["severity"], "CRITICAL")
        self.assertEqual(by_id["GHSA-dep"]["scope"], "bw CLI dependency")
        self.assertEqual(by_id["GHSA-dep"]["severity"], "MODERATE")
        # The pinned bw CLI appears in both the matrix and the lockfile: one query.
        self.assertEqual(sum(1 for c in fetcher.calls if c[0] == "POST"), 1)

    def test_min_severity_filters_but_keeps_unknown(self):
        fetcher = FakeFetcher(
            vulns_by_pkg={("node-forge", "1.4.3"): ["GHSA-low", "GHSA-unknown"]},
            vuln_docs={
                "GHSA-low": {"id": "GHSA-low", "database_specific": {"severity": "LOW"}},
                "GHSA-unknown": {"id": "GHSA-unknown"},
            },
        )
        with TempRepo(make_matrix()) as root:
            findings, _ = recheck.check_cves(make_matrix(), root, fetcher, min_severity="HIGH")
        self.assertEqual([f["id"] for f in findings], ["GHSA-unknown"])

    def test_osv_outage_is_error(self):
        fetcher = FakeFetcher(fail={BATCH_URL})
        with TempRepo(make_matrix()) as root:
            findings, errors = recheck.check_cves(make_matrix(), root, fetcher)
        self.assertEqual(findings, [])
        self.assertTrue(errors and errors[0].startswith("OSV:"))


    def test_malformed_osv_payload_is_error(self):
        class ListBatch(FakeFetcher):
            def post_json(self, url, body):
                return ["not", "a", "dict"]

        with TempRepo(make_matrix()) as root:
            findings, errors = recheck.check_cves(make_matrix(), root, ListBatch())
        self.assertEqual(findings, [])
        self.assertTrue(errors and errors[0].startswith("OSV:"), errors)


class ReportTests(unittest.TestCase):
    def test_clean_run_exits_zero(self):
        with TempRepo(make_matrix()) as root:
            report = recheck.run_checks(root, FakeFetcher(gets=clean_gets()), TODAY)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(recheck.exit_code(report), 0)
        self.assertIn("No drift and no advisories found.", recheck.render_markdown(report))

    def test_drift_exits_one_and_renders_sections(self):
        fetcher = FakeFetcher(
            gets=clean_gets(eso_tags=("v2.15.0", "v2.14.0"), npm_latest="2026.11.2"),
            vulns_by_pkg={("node-forge", "1.4.3"): ["GHSA-dep"]},
            vuln_docs={"GHSA-dep": {"id": "GHSA-dep", "aliases": ["CVE-2026-9"],
                                    "database_specific": {"severity": "LOW"}}},
        )
        with TempRepo(make_matrix()) as root:
            report = recheck.run_checks(root, fetcher, TODAY)
        self.assertEqual(report["status"], "drift")
        self.assertEqual(recheck.exit_code(report), 1)
        md = recheck.render_markdown(report)
        self.assertIn("<!-- compat-recheck -->", md)
        self.assertIn("### Version drift", md)
        self.assertIn("ESO 2.15.0", md)
        self.assertIn("| LOW | GHSA-dep / CVE-2026-9 | `node-forge@1.4.3` |", md)

    def test_lookup_error_wins_over_drift(self):
        fetcher = FakeFetcher(gets=clean_gets(npm_latest="2026.11.2"), fail={ESO_URL})
        with TempRepo(make_matrix()) as root:
            report = recheck.run_checks(root, fetcher, TODAY)
        self.assertEqual(report["status"], "error")
        self.assertEqual(recheck.exit_code(report), 2)
        self.assertIn("### Lookup errors", recheck.render_markdown(report))

    def test_skip_avoids_network_calls(self):
        fetcher = FakeFetcher()
        with TempRepo(make_matrix()) as root:
            report = recheck.run_checks(root, fetcher, TODAY, skip=["eso", "bw", "cve"])
        self.assertEqual(report["status"], "ok")
        self.assertEqual(fetcher.calls, [])


class FixtureReplayTests(unittest.TestCase):
    """main() end to end with --fixtures: responses saved under their hashed names."""

    def _write(self, directory, method, url, payload, body=None):
        name = recheck.fixture_name(method, url, body)
        (directory / name).write_text(json.dumps(payload), encoding="utf-8")

    def test_main_replays_fixtures_and_writes_reports(self):
        matrix = make_matrix()
        with TempRepo(matrix) as root:
            fixtures = root / "fixtures"
            fixtures.mkdir()
            self._write(fixtures, "GET", ESO_URL, [release("v2.15.0"), release("v2.14.0")])
            self._write(fixtures, "GET", NPM_URL, {"dist-tags": {"latest": "2026.11.0"}})
            targets = sorted({(BW, "2026.11.0"), (BW, "2026.10.1"), ("node-forge", "1.4.3")})
            body = {"queries": [{"package": {"name": n, "ecosystem": "npm"}, "version": v}
                                for n, v in targets]}
            self._write(fixtures, "POST", BATCH_URL, {"results": [{} for _ in targets]}, body)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = recheck.main([
                    "--root", str(root), "--today", "2026-12-01",
                    "--fixtures", str(fixtures),
                    "--json-out", str(root / "out" / "report.json"),
                    "--markdown-out", str(root / "out" / "report.md"),
                ])
            self.assertEqual(code, 1, out.getvalue())
            report = json.loads((root / "out" / "report.json").read_text())
            self.assertEqual([f["kind"] for f in report["findings"]], ["eso-release"])
            self.assertIn("ESO 2.15.0", (root / "out" / "report.md").read_text())

    def test_missing_fixture_is_lookup_error(self):
        with TempRepo(make_matrix()) as root:
            empty = root / "empty"
            empty.mkdir()
            with contextlib.redirect_stdout(io.StringIO()):
                code = recheck.main(["--root", str(root), "--today", "2026-12-01",
                                     "--fixtures", str(empty)])
        self.assertEqual(code, 2)


    def test_malformed_npm_payload_is_lookup_error_not_drift(self):
        with TempRepo(make_matrix()) as root:
            fixtures = root / "fixtures"
            fixtures.mkdir()
            (fixtures / recheck.fixture_name("GET", NPM_URL)).write_text("[]", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                code = recheck.main(["--root", str(root), "--today", "2026-11-10",
                                     "--fixtures", str(fixtures), "--skip", "eso", "--skip", "cve"])
        self.assertEqual(code, 2)


class RepoWiringTests(unittest.TestCase):
    def test_report_upload_includes_dot_directory(self):
        workflow = (ROOT / ".github" / "workflows" / "compat-recheck.yml").read_text()
        self.assertIn("path: .artifacts/compat-recheck.*", workflow)
        self.assertIn("include-hidden-files: true", workflow)

    def test_issue_step_ignores_lookup_failures(self):
        workflow = (ROOT / ".github" / "workflows" / "compat-recheck.yml").read_text()
        self.assertIn("steps.drift.outputs.exit_code == '1' || steps.matrix.outcome == 'failure'", workflow)


    def test_repo_matrix_and_workflow_are_wired(self):
        matrix = json.loads((ROOT / "compat" / "matrix.json").read_text())
        workflow = (ROOT / matrix["recheck"]["workflow"]).read_text()
        self.assertIn("scripts/compat_recheck.py", workflow)
        self.assertIn("cron:", workflow)
        self.assertEqual(matrix["recheck"]["script"], "scripts/compat_recheck.py")


if __name__ == "__main__":
    unittest.main()
