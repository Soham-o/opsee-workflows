"""Run shell steps taken from release-build.yml itself, so CI and tests cannot drift apart."""

import hashlib
import json
import os
import pathlib
import subprocess
from typing import Any

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/release-build.yml").read_text(encoding="utf-8"))
JOBS = WORKFLOW["jobs"]


def step(name: str, cwd: pathlib.Path, **env: str) -> tuple[int, str, dict[str, str]]:
    script = next(s["run"] for job in JOBS.values() for s in job["steps"] if s.get("id") == name)
    output = cwd / "output"
    output.write_text("")
    run = subprocess.run(
        ["bash", "--noprofile", "--norc", "-euo", "pipefail", "-c", script], cwd=cwd, capture_output=True, text=True,
        env={**os.environ, "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(cwd / "summary"), **env},
    )  # fmt: skip
    outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
    return run.returncode, run.stdout + run.stderr, outputs


def vuln(number: int, severity: str, fixed: str = "") -> dict[str, str]:
    return {"VulnerabilityID": f"CVE-{number}", "PkgName": "p", "Severity": severity, "FixedVersion": fixed}


def grype(number: int, severity: str, name: str = "python") -> dict[str, Any]:
    """Only findings about the interpreter count here. Trivy covers the packages."""
    return {
        "artifact": {"name": name, "type": "binary"},
        "vulnerability": {"id": f"CVE-{number}", "severity": severity, "fix": {}},
    }


def policy(
    tmp: pathlib.Path,
    vulns: list[Any],
    secrets: int = 0,
    config: tuple[str, ...] = (),
    interpreter: tuple[str, ...] = (),
    **replace: Any,
) -> tuple[int, str, dict[str, str]]:
    (tmp / "scan").mkdir()
    packages = {"Class": "os-pkgs", "Target": "x", "Type": "debian", "Vulnerabilities": vulns}
    secret = {"Class": "secret", "Target": "f", "Secrets": [{"RuleID": "r", "Match": "SECRET-TEXT"}] * secrets}
    failed = {"Class": "config", "Target": "Dockerfile",
              "Misconfigurations": [{"ID": "DS", "Status": "FAIL", "Severity": s} for s in config]}  # fmt: skip
    files = {
        "image": {"SchemaVersion": 2, "ArtifactName": "i", "Results": [packages, secret]},
        "source": {"SchemaVersion": 2, "ArtifactName": "s", "Results": [failed]},
        "sbom.cdx": {"bomFormat": "CycloneDX", "components": [{"name": "x"}]},
        "grype": {"matches": [grype(4, s) for s in interpreter] + [grype(5, "Critical", "bash")]},
        "grype.cdx": {"components": [{"name": "python", "version": "3.12.16"}]},
        **{k.replace("_", "."): v for k, v in replace.items()},
    }
    for name, content in files.items():
        (tmp / "scan" / f"{name}.json").write_text(json.dumps(content))
    return step("policy", tmp, ARCHIVE="a" * 64)


@pytest.mark.parametrize(
    ("vulns", "secrets", "config", "decision", "reason"),
    [
        ([], 0, (), "clear", None),
        ([vuln(1, "MEDIUM"), vuln(2, "LOW", "2")], 0, ("LOW", "MEDIUM"), "clear", None),
        ([vuln(1, "HIGH")], 0, (), "needs_approval", "high_vulnerabilities"),
        ([vuln(1, "UNKNOWN")], 0, (), "needs_approval", "unknown_vulnerabilities"),
        ([], 0, ("HIGH",), "needs_approval", "config_scan_high"),
        ([], 0, ("CRITICAL",), "needs_approval", "config_scan_high"),
        ([vuln(1, "CRITICAL")], 0, (), "blocked", "critical_vulnerabilities"),
        ([vuln(1, "CRITICAL", "2"), vuln(2, "HIGH")], 0, (), "blocked", "critical_vulnerabilities"),
        ([], 1, (), "blocked", "secrets_found"),
        ([vuln(1, "NEW-LEVEL")], 0, (), "blocked", "unexpected_severity"),
    ],
)
def test_policy(
    tmp_path: pathlib.Path, vulns: list[Any], secrets: int, config: tuple[str, ...], decision: str, reason: str | None
) -> None:
    code, log, outputs = policy(tmp_path, vulns, secrets, config)
    result = json.loads((tmp_path / "evidence/scan.json").read_text())
    assert result["decision"] == outputs["decision"] == decision
    assert (code == 0) == (decision != "blocked")
    assert reason is None or reason in result["blocked_by"] + result["approval_for"]
    assert outputs["scan-sha256"] == hashlib.sha256((tmp_path / "evidence/scan.json").read_bytes()).hexdigest()
    assert "SECRET-TEXT" not in log + "".join(f.read_text() for f in (tmp_path / "evidence").iterdir())


@pytest.mark.parametrize(
    ("replace", "why"),
    [
        ({"image": {}}, "not a Trivy report"),
        ({"source": {}}, "not a Trivy report"),
        ({"image": {"SchemaVersion": 2, "ArtifactName": "i", "Results": []}}, "no packages were found"),
        ({"sbom_cdx": {"bomFormat": "CycloneDX", "components": []}}, "SBOM is empty"),
        ({"grype_cdx": {"components": []}}, "interpreter was not found"),
    ],
)
def test_an_empty_report_is_never_clear(tmp_path: pathlib.Path, replace: dict[str, Any], why: str) -> None:
    code, log, outputs = policy(tmp_path, [], **replace)
    assert code != 0 and why in log and "decision" not in outputs


@pytest.mark.parametrize(
    ("severity", "decision"),
    [
        ("Critical", "blocked"),
        ("High", "needs_approval"),
        ("Unknown", "needs_approval"),
        ("Medium", "clear"),
        ("Negligible", "clear"),
    ],
)
def test_the_python_interpreter_follows_the_same_policy(tmp_path: pathlib.Path, severity: str, decision: str) -> None:
    _, _, outputs = policy(tmp_path, [], interpreter=(severity,))
    assert outputs["decision"] == decision


def test_signing_refuses_replaced_evidence(tmp_path: pathlib.Path) -> None:
    names = {"TESTS": "tests.json", "SCAN": "scan.json", "SBOM": "sbom.cdx.json"}
    (tmp_path / "evidence").mkdir()
    for name in names.values():
        (tmp_path / "evidence" / name).write_text(name)
    good = {k: hashlib.sha256(n.encode()).hexdigest() for k, n in names.items()}
    assert step("verify-evidence", tmp_path, **good)[0] == 0
    for key, name in names.items():
        assert step("verify-evidence", tmp_path, **{**good, key: ""})[0] != 0
        (tmp_path / "evidence" / name).write_text("replaced by another job")
        assert step("verify-evidence", tmp_path, **good)[0] != 0, name
        (tmp_path / "evidence" / name).write_text(name)


@pytest.mark.parametrize(
    ("counts", "ok"),
    [("tests='3' failures='0' errors='0' skipped='0'", True), ("tests='3' failures='1' errors='0' skipped='0'", False),
     ("tests='3' failures='0' errors='1' skipped='0'", False), ("tests='0' failures='0' errors='0' skipped='0'", False),
     ("tests='2' failures='0' errors='0' skipped='2'", False)],
)  # fmt: skip
def test_only_a_passing_run_becomes_evidence(tmp_path: pathlib.Path, counts: str, ok: bool) -> None:
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports/junit.xml").write_text(f"<testsuites><testsuite {counts}/></testsuites>")
    code, _, outputs = step("test-evidence", tmp_path, REPOSITORY="o/app", COMMIT="b" * 40)
    assert (code == 0) == ok and ("sha256" in outputs) == ok


def test_only_one_job_can_sign_and_it_runs_no_application_code() -> None:
    writers = {name: {k for k, v in job["permissions"].items() if v == "write"} for name, job in JOBS.items()}
    assert {n: w for n, w in writers.items() if w} == {
        "publish": {"packages"}, "sign": {"id-token", "attestations"},
    }  # fmt: skip
    uses = [s["uses"].split("@")[0] for s in JOBS["sign"]["steps"] if "uses" in s]
    assert set(uses) == {"actions/download-artifact", "actions/attest"}
    assert not any("docker" in s.get("run", "") for s in JOBS["sign"]["steps"])


def test_nothing_is_published_before_the_policy_or_signed_before_publishing() -> None:
    assert WORKFLOW["permissions"] == {}
    assert "scan" in JOBS["publish"]["needs"] and "if" not in JOBS["scan"]
    assert set(JOBS["sign"]["needs"]) == {"test", "scan", "publish"} and "if" not in JOBS["sign"]
