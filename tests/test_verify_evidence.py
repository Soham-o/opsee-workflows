"""Eight kinds of bad evidence, each refused for its own reason. The data is synthetic."""

import copy
import dataclasses
import subprocess
from typing import Any

import pytest
import verify_evidence as v

DIGEST, SOURCE, REVIEWED = "sha256:" + "a" * 64, "b" * 40, "c" * 40
GOOD = v.Expected("ghcr.io/o/app", DIGEST, "o/app", "42", SOURCE, frozenset({REVIEWED}))
CONTENT: dict[str, Any] = {
    v.PROVENANCE: {"buildDefinition": {}},
    v.SBOM: {"bomFormat": "CycloneDX", "components": [{"name": "x"}]},
    v.TESTS: {"result": "PASSED", "source": {"repository": "o/app", "commit": SOURCE}},
    v.SCAN: {"decision": "needs_approval"},
}


def attestation(predicate_type: str, **certificate: str) -> dict[str, Any]:
    cert = {
        "issuer": v.ISSUER,
        "buildSignerURI": f"https://github.com/{v.WORKFLOW}@refs/heads/main",
        "buildSignerDigest": REVIEWED,
        "sourceRepositoryURI": "https://github.com/o/app",
        "sourceRepositoryIdentifier": "42",
        "sourceRepositoryDigest": SOURCE,
        "sourceRepositoryRef": "refs/heads/main",
        "runnerEnvironment": "github-hosted",
        **certificate,
    }
    subject = [{"name": "ghcr.io/o/app", "digest": {"sha256": "a" * 64}}]
    statement = {"subject": subject, "predicateType": predicate_type, "predicate": copy.deepcopy(CONTENT[predicate_type])}
    return {"verificationResult": {"signature": {"certificate": cert}, "statement": statement}}


def evidence(**certificate: str) -> dict[str, list[dict[str, Any]]]:
    return {name: [attestation(p, **certificate)] for name, p in v.REQUIRED.items()}


def test_good_evidence_is_accepted() -> None:
    assert v.judge(evidence(), GOOD) == []


@pytest.mark.parametrize(
    ("certificate", "reason"),
    [
        ({"buildSignerURI": "https://github.com/o/app/.github/workflows/ci.yml@refs/heads/main"}, "wrong signer workflow"),
        ({"sourceRepositoryURI": "https://github.com/stranger/app"}, "unregistered source repository"),
        ({"sourceRepositoryIdentifier": "43"}, "unregistered source repository"),
        ({"buildSignerDigest": "d" * 40}, "unreviewed workflow commit"),
        ({"sourceRepositoryRef": "refs/heads/feature"}, "wrong branch"),
        ({"sourceRepositoryDigest": "d" * 40}, "wrong source commit"),
        ({"runnerEnvironment": "self-hosted"}, "not a GitHub-hosted runner"),
        ({"issuer": "https://example.com"}, "wrong issuer"),
    ],
)
def test_wrong_identity_is_refused_for_that_reason_only(certificate: dict[str, str], reason: str) -> None:
    assert v.judge(evidence(**certificate), GOOD) == [f"{name}: {reason}" for name in v.REQUIRED]


def test_wrong_digest_is_refused() -> None:
    other = dataclasses.replace(GOOD, digest="sha256:" + "e" * 64)
    assert v.judge(evidence(), other) == [f"{name}: wrong image digest" for name in v.REQUIRED]


@pytest.mark.parametrize("name", list(v.REQUIRED))
def test_each_missing_attestation_is_refused(name: str) -> None:
    assert v.judge({**evidence(), name: []}, GOOD) == [f"{name}: missing attestation"]


def test_a_second_subject_is_refused() -> None:
    found = evidence()
    found["sbom"][0]["verificationResult"]["statement"]["subject"].append({"digest": {"sha256": "f" * 64}})
    assert v.judge(found, GOOD) == ["sbom: wrong image digest"]


@pytest.mark.parametrize(
    ("name", "change", "reason"),
    [
        ("scan result", {"decision": "blocked"}, "scan blocked the image"),
        ("scan result", {"decision": None}, "scan blocked the image"),
        ("test result", {"result": "FAILED"}, "tests did not pass for this commit"),
        ("test result", {"source": {}}, "tests did not pass for this commit"),
        ("sbom", {"components": []}, "empty SBOM"),
    ],
)
def test_genuine_bad_news_is_refused(name: str, change: dict[str, Any], reason: str) -> None:
    found = evidence()
    found[name][0]["verificationResult"]["statement"]["predicate"].update(change)
    assert v.judge(found, GOOD) == [f"{name}: {reason}"]


def test_problems_are_never_combined_from_two_attestations() -> None:
    found = evidence()
    found["sbom"] = [
        attestation(v.SBOM, sourceRepositoryRef="refs/heads/x"),
        attestation(v.SBOM, buildSignerDigest="d" * 40),
    ]
    assert len(v.judge(found, GOOD)) == 1


def test_an_extra_bad_attestation_does_not_hide_a_good_one() -> None:
    found = evidence()
    found["sbom"].insert(0, attestation(v.SBOM, buildSignerDigest="d" * 40))
    assert v.judge(found, GOOD) == []


def test_unreadable_attestation_is_refused() -> None:
    assert v.judge({**evidence(), "sbom": [{}]}, GOOD) == ["sbom: unreadable attestation"]


def test_every_forgery_in_the_live_proof_is_refused_for_its_reason() -> None:
    for name, (changed, reason) in v.forgeries(GOOD).items():
        assert all(reason in line for line in v.judge(evidence(), changed)), name


@pytest.mark.parametrize("bad", [{"digest": "latest"}, {"source_commit": "abc"}, {"repository_id": "x"}])
def test_vague_expectations_are_an_error(bad: dict[str, str]) -> None:
    with pytest.raises(v.CheckError):
        dataclasses.replace(GOOD, **bad)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("code", "out", "err", "outcome"),
    [
        (1, "", "no attestations found for subject", []),
        (1, "", "HTTP 503: unavailable", v.CheckError),
        (0, "[]", "", v.CheckError),
        (0, '[{"a": 1}]', "", [{"a": 1}]),
    ],
)
def test_an_outage_is_never_reported_as_missing_or_good(
    monkeypatch: pytest.MonkeyPatch, code: int, out: str, err: str, outcome: Any
) -> None:
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, code, out, err))
    if outcome is v.CheckError:
        with pytest.raises(v.CheckError):
            v.fetch("i", DIGEST, "o/app", v.SBOM, v.WORKFLOW)
    else:
        assert v.fetch("i", DIGEST, "o/app", v.SBOM, v.WORKFLOW) == outcome


def test_the_signer_workflow_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    """Found with the first real signatures: gh otherwise looks for a signer in the calling repository."""
    seen: list[list[str]] = []

    def run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        seen.append(command)
        return subprocess.CompletedProcess(command, 0, "[{}]", "")

    monkeypatch.setattr(subprocess, "run", run)
    v.fetch("i", DIGEST, "o/app", v.SBOM, v.WORKFLOW)
    assert seen[0][seen[0].index("--signer-workflow") + 1] == v.WORKFLOW
    assert seen[0][seen[0].index("--repo") + 1] == "o/app"
