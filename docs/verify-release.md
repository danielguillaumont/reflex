# Verify a release

From v3.0.0, every release's wheel and sdist are built by GitHub Actions from the release tag
(`.github/workflows/release.yml`), with a signed attestation of where and how they were built
(SLSA build provenance, signed through Sigstore). Reflex is a tool that can switch credentials
off; check that the copy you run is the one built from this repository before you give it a
role.

Nothing is published to PyPI. Download the files from the release page.

## Check the attestation

With the GitHub CLI:

```bash
gh attestation verify reflex_responder-3.0.0-py3-none-any.whl \
  --repo danielguillaumont/reflex \
  --signer-workflow danielguillaumont/reflex/.github/workflows/release.yml \
  --source-ref refs/tags/v3.0.0 \
  --deny-self-hosted-runners
```

Do the same for the `.tar.gz`. A pass means: the file's SHA-256 is in an attestation signed for
this repository's release workflow, run on GitHub's runners, from the tag you name. It does not
mean the code is free of bugs, only that nobody swapped the file after the build.

## Check the checksums

`SHA256SUMS` on the release lists both files:

```bash
sha256sum -c SHA256SUMS
```

On Windows:

```powershell
Get-FileHash reflex_responder-3.0.0-py3-none-any.whl -Algorithm SHA256
```

The checksum file is attached by the same workflow; on its own it only catches a broken
download. The attestation is the check that matters.

## What this doesn't cover

- Releases before v3.0.0 have no attestation.
- A build from source (`uv sync` in a clone) is checked by the commit you cloned, not by this.
- The attestation names the workflow, not a person. A maintainer who can push a tag can release.
  Tags are annotated; check who made one with `git tag -v` if it is signed, or the release page.
