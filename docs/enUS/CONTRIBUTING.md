# Contributing (English)

See the root [`CONTRIBUTING.md`](../../CONTRIBUTING.md) for the full guide.

Key rules: Go 1.27.5 standard library only; never commit private keys; keep signing
logic in `internal/issuer` and `internal/suite`; keep the verifier fail-closed and panic-free; run
`gofmt`, `go vet`, `go build`, `go test -race`, and the fuzz target before a PR.

Branch protection / PR flow: `main` is protected — land changes via a
feature/fix PR (no direct or force pushes), get ≥ 1 review (solo-maintainer
emergency self-merge allowed with an audit note), require the CI checks
(`test`/`vet`/`vuln`/`lint` + coverage gate) to pass, squash-merge, and publish
generated reports out-of-tree rather than committing them to `main`. See the
root guide for details.

Preserve [v2](protocol-v2.md) and [v3](protocol-v3.md) signing inputs.
Test default v3 acceptance, explicit v2 compatibility, purpose, rotation and migration. Run `go test ./cmd/license-tool -run TestPostQuantumDocumentation`
to replay both languages. Generate test keys only at runtime.

## Reproduce the v3 and delivery checks

From the repository root, use Python 3.9+ and OpenSSL 3.5+ on `PATH`.
On macOS with Homebrew, run `export PATH="$(brew --prefix openssl@3)/bin:$PATH"` first.

```bash
go test ./pkg/license -run '^FuzzV3(License|RevocationList)$' -count=1
python3 pkg/license/testdata/v3/verify.py --live
python3 -B -m unittest discover -s scripts -p 'test_*.py'
```

The Go command replays the v3 seeds. The cross-check verifies public fixtures,
then tests both Go → OpenSSL and OpenSSL → Go for v3 licenses and lists.
Python builds the composite framing for the OpenSSL components. Record the
OpenSSL version and any unsupported operations. See the [review status](v2-readiness.md).
The last command tests the release and tap helpers offline.
The Python and OpenSSL checks add no Go runtime dependencies.

## Check a target device

Build and run from the repository root, or use a trusted native binary with `-policy-file` support on the target. The device check needs Python 3.8+, the script and five public JSON fixtures. Keep all private keys off the device.

```bash
go build -o ./license-tool ./cmd/license-tool
python3 -B scripts/check_offline_device.py --tool ./license-tool --vectors pkg/license/testdata/v3
```

The script runs 16 `inspect` checks covering all five suites, policy rejection and altered signatures. It tests each hybrid component separately. Expect `status=passed` and exit 0. It leaves the system clock alone and does not evaluate expiry, binding, revocation or speed. Run `verify` with the actual license on the target during commissioning.

## Release recovery and Homebrew

These instructions apply to tags containing [the new workflow](../../.github/workflows/release.yml).
A tag push and a web publication for the same tag run serially. A duplicate can reuse
a successful run only when its receipt matches the tag, commit, release ID and all
asset digests. Missing or expired evidence for a nonempty release stops automatic
publication. Check the existing files and workflow history before repair.
Manual dispatch rebuilds the release and may replace matching assets. Select the exact
tag both as the workflow ref and as the `tag` input. Older tags use their own workflows.

For the latest stable release, the workflow checks the manifest digest again and updates
the four macOS/Linux archive hashes, formula version and README row together in
[soulteary/homebrew-tap](https://github.com/soulteary/homebrew-tap). If changes are needed,
it uploads `grantseal-homebrew.patch`. Without `HOMEBREW_TAP_TOKEN`, apply the patch
on a clean tap branch, review both files and open a PR. To automate the PR, configure
that secret with contents and pull request write access scoped to the tap.
Auto-merge is off by default. Set the repository variable `HOMEBREW_TAP_AUTO_MERGE=true`
only if the tap allows it. The workflow requests squash merge for the generated commit.
If the tap step fails after publication, inspect the patch and tap PR before retrying
that step. Rebuilding the GitHub release is unnecessary.
A retry reuses an existing branch or PR only if the entire tree matches. It leaves existing merge settings unchanged.
