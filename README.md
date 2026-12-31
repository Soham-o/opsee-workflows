# opsee-workflows

> **Part of the [OP.see platform](https://github.com/Soham-o/opsee).** OP.see decides whether a build may reach production, and keeps the proof.
>
> | Repository | Role |
> |---|---|
> | [opsee](https://github.com/Soham-o/opsee) | The control plane: checks evidence, applies the policy, asks people, deploys through Git, goes back |
> | **opsee-workflows** (you are here) | The one trusted build: test, scan, publish, sign |
> | [opsee-demo-payments](https://github.com/Soham-o/opsee-demo-payments) | Demo service: payments |
> | [opsee-demo-orders](https://github.com/Soham-o/opsee-demo-orders) | Demo service: orders, calls payments |
> | [opsee-gitops](https://github.com/Soham-o/opsee-gitops) | What should run in each environment. Argo CD follows it |

The reusable workflow that builds every OP.see demo service. OP.see trusts builds only from here, and only from commits that were reviewed.

```mermaid
flowchart LR
    caller["Demo service<br/>calls this workflow<br/>at a pinned commit"] --> test["Test"] --> build["Build once"] --> scan{"Scan<br/>and policy"}
    scan -- "critical finding or secret" --> stop["Blocked<br/>nothing published"]
    scan -- "clear, or marked for approval" --> publish["Publish<br/>by digest"] --> sign["Sign four<br/>statements"]
    sign --> opsee["OP.see checks<br/>every signature"]
```

Publishing and signing happen only on `main` of a service. A pull request ends after the scan.

| Job | Can write | Does |
|---|:-:|---|
| Check request | No | Validates the caller and inputs |
| Lint, types and tests | No | Checks that references are pinned, then tests |
| Build and start image | No | Builds once, starts it read-only and without root, saves it |
| Scan and policy | No | Scans the image and the source with Trivy and the Python interpreter with Grype, writes the SBOM, applies the policy. **A blocked build ends here** |
| Publish by digest | Packages | On the default branch only: checks the hash, then pushes that same image |
| Sign evidence | Signatures | Runs no application code. Signs provenance, SBOM, test result and scan result for the published digest |

## What this repository proves

- **One build, one way.** The image that was tested and scanned is the one that is published; its hash is checked in between.
- **Separate powers.** The job that signs runs no application code, and jobs that run application code cannot publish or sign.
- **A signature alone is not trusted.** [Seven changed variants](https://github.com/Soham-o/opsee-workflows/actions/runs/52905885964) of a genuine check are refused: signer, repository, workflow commit, branch, source commit, digest, missing statement.
- **The gate really blocks.** Every pull request here builds a vulnerable image and plants a secret; both must be refused.
- **Pinned.** Every action and scanner is named by its full hash.

## Scan policy

| Finding | Decision |
|---|---|
| Critical vulnerability, or a secret | **Blocked.** Not published |
| High or unrated vulnerability, or a high configuration finding | **Needs approval.** Published and marked; OP.see asks for the approval |
| Anything else | Clear |

"Needs approval" is not an approval. An empty or unreadable report fails the build. Trivy covers packages; Grype covers the Python interpreter compiled into the base image. The build fails if Grype cannot find it.

## Calling it

Use the full commit SHA, never a tag or branch:

```yaml
jobs:
  release-build:
    uses: Soham-o/opsee-workflows/.github/workflows/release-build.yml@<40-character commit>
    permissions:
      contents: read
      packages: write # used only by "Publish by digest"
      id-token: write # used only by "Sign evidence"
      attestations: write # used only by "Sign evidence"
```

Anyone can call a public reusable workflow. A valid signature therefore does not make an image ours.

## Checking the evidence

`tools/verify_evidence.py` accepts an image only if all four signed statements come from this workflow, at a reviewed commit, on a GitHub-hosted runner, for the registered repository, branch, commit and digest. The workflow **Verify evidence** runs it with read access only and shows that each changed value is refused.

**Signatures are public and permanent.** They are written to Sigstore's transparency log and name the repository, workflow and commit.

## Work on it

```bash
python3.12 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.txt
ruff format --check . && ruff check . && mypy && pytest
```

`tests/selftest.py` needs Docker and runs in CI: it builds a deliberately vulnerable image, plants a secret, and checks a stranger's genuine signature. All three must be refused. Nothing it builds is published.
