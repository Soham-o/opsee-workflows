#!/usr/bin/env python3
"""Decide whether the signed evidence of one published image can be trusted.

    python tools/verify_evidence.py --image ghcr.io/OWNER/NAME --digest sha256:... \\
        --repository OWNER/NAME --repository-id 123 --source-commit SHA --workflow-commit SHA

GitHub's CLI checks the signature, the certificate and the transparency log. This script then
compares every identity in the certificate with values the caller already trusts, because a valid
signature alone only proves that *somebody's* build signed it. Anyone may call this workflow.

Exit codes: 0 accepted, 1 refused, 2 the check itself could not run.
Needs only read access: `gh` and a token that can read public data.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import subprocess
import sys
from typing import Any

WORKFLOW = "Soham-o/opsee-workflows/.github/workflows/release-build.yml"
GITHUB = "https://github.com/"
ISSUER = "https://token.actions.githubusercontent.com"
PROVENANCE = "https://slsa.dev/provenance/v1"
SBOM = "https://cyclonedx.org/bom"
TESTS = f"{GITHUB}Soham-o/opsee-workflows/predicate/test-result/v1"
SCAN = f"{GITHUB}Soham-o/opsee-workflows/predicate/scan-result/v1"
REQUIRED = {"provenance": PROVENANCE, "sbom": SBOM, "test result": TESTS, "scan result": SCAN}

Json = dict[str, Any]


class CheckError(Exception):
    """The check could not run. This is never the same as "accepted"."""


@dataclasses.dataclass(frozen=True)
class Expected:
    """What OP.see already knows. Nothing here is read from the evidence."""

    image: str
    digest: str
    repository: str
    repository_id: str
    source_commit: str
    workflow_commits: frozenset[str]
    source_ref: str = "refs/heads/main"
    workflow: str = WORKFLOW

    def __post_init__(self) -> None:
        commits = {self.source_commit, *self.workflow_commits}
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", self.digest):
            raise CheckError("digest must be sha256:<64 hex characters>")
        if not self.workflow_commits or not all(re.fullmatch(r"[0-9a-f]{40}", c) for c in commits):
            raise CheckError("commits must be full 40-character SHAs")
        if not self.repository_id.isdigit():
            raise CheckError("repository id must be a number")


def problems(entry: Json, expected: Expected, predicate_type: str) -> list[str]:
    """Reasons to refuse one attestation whose signature `gh` has already verified."""
    try:
        result = entry["verificationResult"]
        cert, statement = result["signature"]["certificate"], result["statement"]
        subjects = {s["digest"].get("sha256") for s in statement["subject"]}
    except (KeyError, TypeError, AttributeError):
        return ["unreadable attestation"]
    signer, _, _ = str(cert.get("buildSignerURI", "")).partition("@")
    checks = {
        "wrong issuer": cert.get("issuer") == ISSUER,
        "wrong signer workflow": signer == GITHUB + expected.workflow,
        "unreviewed workflow commit": cert.get("buildSignerDigest") in expected.workflow_commits,
        "unregistered source repository": cert.get("sourceRepositoryURI") == GITHUB + expected.repository
        and str(cert.get("sourceRepositoryIdentifier")) == expected.repository_id,
        "wrong source commit": cert.get("sourceRepositoryDigest") == expected.source_commit,
        "wrong branch": cert.get("sourceRepositoryRef") == expected.source_ref,
        "not a GitHub-hosted runner": cert.get("runnerEnvironment") == "github-hosted",
        "wrong image digest": subjects == {expected.digest.removeprefix("sha256:")},
        "wrong kind of statement": statement.get("predicateType") == predicate_type,
    }
    return [reason for reason, ok in checks.items() if not ok]


def content_problems(entry: Json, expected: Expected, predicate_type: str) -> list[str]:
    """Genuine evidence can still carry bad news."""
    predicate = entry["verificationResult"]["statement"].get("predicate") or {}
    if predicate_type == TESTS:
        source = {"repository": expected.repository, "commit": expected.source_commit}
        ok = predicate.get("result") == "PASSED" and predicate.get("source") == source
        return [] if ok else ["tests did not pass for this commit"]
    if predicate_type == SCAN:
        return [] if predicate.get("decision") in ("clear", "needs_approval") else ["scan blocked the image"]
    if predicate_type == SBOM:
        return [] if predicate.get("components") else ["empty SBOM"]
    return []


def fetch(image: str, digest: str, repository: str, predicate_type: str, signer: str) -> list[Json]:
    """Attestations with a valid signature. An empty list means there are none.

    A reusable workflow signs with its own identity, not the caller's. Without `--signer-workflow`,
    gh expects a signer inside `repository` and refuses genuine evidence.
    """
    command = ["gh", "attestation", "verify", f"oci://{image}@{digest}", "--repo", repository,
               "--signer-workflow", signer, "--predicate-type", predicate_type, "--format", "json"]  # fmt: skip
    try:
        run = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CheckError(f"gh did not run: {error}") from error
    if run.returncode == 0:
        found = json.loads(run.stdout)
        if isinstance(found, list) and found:
            return found
        raise CheckError("gh reported success without any attestation")
    if re.search(r"no attestations found|HTTP 404|no matching predicate", run.stderr, re.IGNORECASE):
        return []
    raise CheckError(run.stderr.strip()[-500:] or f"gh failed with exit code {run.returncode}")


def judge(evidence: dict[str, list[Json]], expected: Expected) -> list[str]:
    """Every required kind needs one attestation without a single problem."""
    refused = []
    for name, predicate_type in REQUIRED.items():
        entries = evidence.get(name, [])
        if not entries:
            refused.append(f"{name}: missing attestation")
            continue
        attempts = [problems(e, expected, predicate_type) or content_problems(e, expected, predicate_type) for e in entries]
        if all(attempts):
            refused.append(f"{name}: {', '.join(min(attempts, key=lambda a: len(a)))}")
    return refused


def forgeries(good: Expected) -> dict[str, tuple[Expected, str]]:
    """The same genuine evidence, judged as if OP.see trusted something else."""
    other = "0" * 40
    change = dataclasses.replace
    return {
        "wrong signer": (change(good, workflow=good.repository + "/.github/workflows/ci.yml"), "wrong signer workflow"),
        "unregistered caller": (change(good, repository_id="1"), "unregistered source repository"),
        "unreviewed workflow commit": (change(good, workflow_commits=frozenset({other})), "unreviewed workflow commit"),
        "wrong branch": (change(good, source_ref="refs/heads/other"), "wrong branch"),
        "wrong source commit": (change(good, source_commit=other), "wrong source commit"),
        "wrong digest": (change(good, digest="sha256:" + "0" * 64), "wrong image digest"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    for name in ("image", "digest", "repository", "repository-id", "source-commit"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--workflow-commit", required=True, action="append", help="reviewed commit; repeatable")
    parser.add_argument("--source-ref", default="refs/heads/main")
    parser.add_argument("--prove-refusals", action="store_true", help="also show that changed expectations are refused")
    args = parser.parse_args()
    try:
        expected = Expected(args.image, args.digest, args.repository, args.repository_id, args.source_commit,
                            frozenset(args.workflow_commit), args.source_ref)  # fmt: skip
        evidence = {
            name: fetch(expected.image, expected.digest, expected.repository, kind, expected.workflow)
            for name, kind in REQUIRED.items()
        }
    except (CheckError, json.JSONDecodeError) as error:
        print(f"ERROR the check could not run: {error}")
        return 2
    refused = judge(evidence, expected)
    print("ACCEPTED" if not refused else "REFUSED\n  " + "\n  ".join(refused))
    if refused or not args.prove_refusals:
        return 1 if refused else 0

    failures = 0
    cases = {name: (judge(evidence, changed), reason) for name, (changed, reason) in forgeries(expected).items()}
    cases["missing attestation"] = (judge({**evidence, "sbom": []}, expected), "missing attestation")
    for name, (reasons, reason) in cases.items():
        ok = any(reason in r for r in reasons)
        failures += not ok
        print(f"  {'refused' if ok else 'WRONGLY ACCEPTED'}: {name}")
    print("  not shown live: self-hosted runner (unit test only; this project has no such runner)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
