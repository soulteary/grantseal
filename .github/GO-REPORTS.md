# Go report workflow

The PR job runs both owned Actions with `commit: false` and released CLIs
(`go-test-report-action v1.1.3`, `goreportcard-action v1.1.7`, pinned wrapper SHAs).
It replaces the primary Linux Go test/coverage invocation and reuses its profile
for existing coverage artifacts/gates. Other OS matrices, release verification,
integration, benchmarks and fuzz workflows retain their distinct checks.

The [report workflow](workflows/go-quality-reports.yml) runs on tag pushes,
published releases and manual or automated dispatches. Its write job can update
five reports under `.github/` and the two `docs/{enUS,zhCN}/quality.md` files in
one commit if the tested SHA still heads the default branch. Older tags and
other SHAs retain downloadable artifacts. PRs never enter the write job.
Branch protection can reject the push. The workflow uses no bypass or force push.

The report covers `./cmd/... ./internal/... ./pkg/...` from the repository root
with `-race -count=1`. Coverage must reach 93% overall and 88% per package.
The quality-score threshold is 0%. Raw profiles and logs stay in artifacts.
For the 90% changed-code gate, [PR CI](workflows/ci.yml) appends the separate
`./examples/client` profile to a copy of the report profile.

Published releases and automated release dispatches reuse only completed successful tag-push report runs for the tested SHA that still have an unexpired stable report artifact. An artifact from an earlier attempt of the same run is valid after a partial retry (`artifact_attempt <= run_attempt`). Active, failed, cancelled, missing, or expired runs do not suppress fresh reports. API errors fail the gate rather than silently assume evidence exists.

The producing reports job outputs its artifact name. Writeback uses that output even when only failed jobs are rerun. The artifact preserves repository paths under `.github/` and `docs/`.

Report concurrency includes the source ref and unique run ID, so pending reports cannot replace each other. Writeback concurrency includes the tested SHA, so historical releases cannot replace the current source's pending writer. Only the unchanged default-branch source can publish; identical-source writers serialize and a successful report commit makes later writers stale. Artifacts remain available when writeback is skipped or blocked by branch protection.

Cleanup runs even after preceding steps fail. Stable and raw evidence is uploaded after gate failures, and failed report jobs cannot publish repository changes. Report commits have no CI skip annotation: the normal workflow token prevents recursive push triggers. Production Actions and CLI versions remain pinned to formal releases; PR report calls remain read-only.
