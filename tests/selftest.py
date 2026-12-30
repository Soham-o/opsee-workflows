#!/usr/bin/env python3
"""Live checks that need Docker and the network. CI runs them; nothing here is ever published.

1. An image with a really vulnerable package must be blocked by the policy.
2. A planted secret must be found and block the build, without its text reaching a report.
3. Genuine, valid evidence from a stranger's repository must be refused.
"""

import json
import os
import pathlib
import random
import string
import subprocess
import sys
import tempfile
from typing import Any

import verify_evidence as v
from test_workflow_steps import step

BASE = "python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc"
PACKAGE = (pathlib.Path(__file__).parent / "vulnerable-package.lock").read_text().strip()  # from 2019
TRIVY = next(
    line.split("TRIVY: ")[1].strip()
    for line in (pathlib.Path(__file__).parents[1] / ".github/workflows/release-build.yml").read_text().splitlines()
    if "TRIVY: " in line
)
results: list[bool] = []


def check(name: str, ok: bool, detail: object = "") -> None:
    results.append(ok)
    print(f"  {'pass' if ok else 'FAIL'}  {name} {'' if ok else detail}")


def sh(*command: str, stdin: str = "") -> str:
    return subprocess.run(command, input=stdin, text=True, check=True, stdout=subprocess.PIPE).stdout


def scanned(image: str, content: str = "") -> tuple[int, dict[str, Any], str, list[dict[str, str]]]:
    work = pathlib.Path(tempfile.mkdtemp())
    (work / "scan").mkdir()
    (work / "source").mkdir()
    (work / "source/settings.txt").write_text(f"value = {content}\n")
    sh("docker", "save", image, "--output", str(work / "scan/image.tar"))
    code, log, _ = step("scan", work, TRIVY=TRIVY)
    if code:
        raise SystemExit(f"the scan did not run\n{log[-2000:]}")
    code, log, _ = step("policy", work, ARCHIVE="a" * 64)
    text = log + "".join(p.read_text() for p in (work / "evidence").iterdir())
    report = json.loads((work / "evidence/vulnerabilities.json").read_text())
    rows = [x for r in report["Results"] for x in r["Vulnerabilities"]]
    return code, json.loads((work / "evidence/scan.json").read_text()), text, rows


def main() -> None:
    print("deliberately vulnerable image, built here and thrown away")
    install = "RUN pip install --quiet --no-deps --require-hashes --only-binary :all: -r /r.txt"
    dockerfile = f"FROM {BASE}\nRUN echo '{PACKAGE}' > /r.txt\n{install}\n"
    sh("docker", "build", "--quiet", "--tag", "opsee-selftest:vulnerable", "-", stdin=dockerfile)
    code, scan, _, rows = scanned("opsee-selftest:vulnerable")
    check("critical vulnerability blocks the build", code != 0 and "critical_vulnerabilities" in scan["blocked_by"], scan)
    planted = [x for x in rows if x["PkgName"].lower() == "django"]
    check("because of the package that was planted", any(x["Severity"] == "CRITICAL" for x in planted), planted)

    print("planted secret")
    sh("docker", "pull", "--quiet", BASE)
    planted_text = "ghp_" + "".join(random.choices(string.ascii_letters + string.digits, k=36))  # noqa: S311
    code, scan, text, _ = scanned(BASE, planted_text)
    check("a secret blocks the build", code != 0 and "secrets_found" in scan["blocked_by"], scan)
    check("its text is in no log or report", planted_text not in text)

    print("genuine evidence from somebody else")
    with tempfile.TemporaryDirectory() as tmp:
        sh("gh", "release", "download", "--repo", "cli/cli", "--pattern", "gh_*_linux_amd64.tar.gz", "--dir", tmp)
        file = next(pathlib.Path(tmp).iterdir())
        found = json.loads(sh("gh", "attestation", "verify", str(file), "--repo", "cli/cli", "--format", "json"))
    ours = v.Expected("ghcr.io/o/app", "sha256:" + "a" * 64, "o/app", "42", "b" * 40, frozenset({"c" * 40}))
    reasons = set(v.problems(found[0], ours, v.PROVENANCE))
    identity = {"wrong signer workflow", "unreviewed workflow commit", "unregistered source repository",
                "wrong source commit", "wrong image digest"}  # fmt: skip
    check("a valid signature alone is not enough", identity <= reasons, reasons)
    check(
        "issuer and runner were read correctly",
        not reasons & {"wrong issuer", "not a GitHub-hosted runner", "unreadable attestation"},
        reasons,
    )
    print(f"RESULT passed={results.count(True)} failed={results.count(False)}")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    os.environ.setdefault("GH_PROMPT_DISABLED", "1")
    main()
