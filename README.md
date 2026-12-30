# opsee-workflows

The reusable workflow that builds every OP.see demo service. OP.see trusts builds only from here, and only from commits that were reviewed.

| Job | Can write | Does |
|---|:-:|---|
| Check request | No | Validates the caller and inputs |
| Lint, types and tests | No | Checks that references are pinned, then tests |
| Build and start image | No | Builds once, starts it read-only and without root, saves it |
| Publish by digest | Packages | On the default branch only: checks the hash, then pushes that same image |
| Vulnerability report | No | **Temporary.** Scans the published digest and its base image. Reports only, never blocks |

**Calling it.** Use the full commit SHA, never a tag or branch:

```yaml
uses: Soham-o/opsee-workflows/.github/workflows/release-build.yml@<40-character commit>
```

Anyone can call a public reusable workflow. OP.see therefore also checks which repository was built and which commit of this workflow signed the result.

**Not here yet:** enforced scanning, SBOM and signed attestations. They are Phase 2. The vulnerability report above does not approve an image; Phase 2 replaces it with a policy that blocks critical vulnerabilities.
