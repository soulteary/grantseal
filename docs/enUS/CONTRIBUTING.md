# Contributing (English)

See the root [`CONTRIBUTING.md`](../../CONTRIBUTING.md) for the full guide.

Key rules: Go 1.27.5 standard library only; never commit private keys; keep signing
logic in `internal/issuer` and `internal/suite`; keep the verifier fail-closed and panic-free; run
`gofmt`, `go vet`, `go build`, `go test -race`, and the fuzz target before a PR.

Submit source changes through feature or fix PRs. Do not push code directly
to `main` or rewrite its history. Squash-merge after CI passes and at least one
review. A solo maintainer must document any emergency self-merge on the PR.
PRs do not write reports back. The [report workflow](../../.github/GO-REPORTS.md)
can commit five reports and both quality guides if the tested SHA still heads
the default branch.

Preserve [v2](protocol-v2.md) and [v3](protocol-v3.md) signing inputs.
Test default v3 acceptance, explicit v2 compatibility, purpose, rotation and migration. Run `go test -count=1 ./cmd/license-tool -run '^Test(PostQuantumDocumentation|OfflineMigrationDrill)$'`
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
OpenSSL version and any unsupported operations. See the [verification guide](v2-readiness.md).
The last command tests the release and tap helpers offline.
The Python and OpenSSL checks add no Go runtime dependencies.

Run `go test -count=1 ./pkg/license -run '^TestLongTermOfflineDrill$'` for the
long-term offline drill. With Git, tar and v1.5.0 commit `aa6027a` in local
history, run `python3 -B scripts/check_v1_interop.py` to check all five suites
in both directions between the old and current CLIs.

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
