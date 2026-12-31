# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

本项目的所有重要变更都记录在本文件中，格式参考
[Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循
[语义化版本](https://semver.org/lang/zh-CN/)。

## [2.0.1] - 2027-01-01

### Changed

- Refresh CI recipes, test reporting, lint and release tools. The Go module remains dependency-free. License formats and verification policies are unchanged.
- 更新 CI 配方、测试报告、代码检查及发布工具。Go 模块仍为零依赖，许可证格式和验证策略保持不变。

## [2.0.0] - 2026-12-18

### Post-quantum signatures by default

- **Breaking change.** Update the Go module and imports to `github.com/soulteary/grantseal/v2`.
  New licenses and revocation lists use ML-DSA-65 and protocol v3 by default.
  The default `require-post-quantum` policy accepts ML-DSA-44, ML-DSA-65,
  ML-DSA-87 and the complete hybrid suite. Ed25519 v2 requires an explicit legacy policy.
- Preserve existing v2 and v3 signing inputs and schema 2 claims. Require both
  hybrid components to rotate together, including replacements under the same ID.
- Add bidirectional OpenSSL checks, v1.5.0 interoperability tests, local ARM64
  benchmarks and a simulated ten-year offline migration and rollback drill.

[Release notes](docs/enUS/release-notes-v2.0.0.md) · [Upgrade guide](docs/enUS/v2-readiness.md) · [Compatibility](COMPATIBILITY.md)

### 默认启用后量子签名

- **不兼容变更。** Go 模块和导入路径改为 `github.com/soulteary/grantseal/v2`。
  许可和撤销列表默认使用 ML-DSA-65 与协议 v3。默认策略 `require-post-quantum`
  接受 ML-DSA-44、ML-DSA-65、ML-DSA-87 及两个组件均验证通过的混合签名。
  验证历史 Ed25519 v2 文件需显式选择兼容策略。
- 保留原有 v2 和 v3 签名输入以及 schema 2 业务字段。轮换混合密钥时须同时
  更换两个组件，即使在同一密钥标识下替换也适用。
- 新增 OpenSSL 双向互验、v1.5.0 互操作测试、本地 ARM64 基准测试，以及模拟十年离线运行的迁移与回滚演练。

[发布说明](docs/zhCN/release-notes-v2.0.0.md) · [升级指南](docs/zhCN/v2-readiness.md) · [兼容策略](COMPATIBILITY.md)

## [1.5.0] - 2026-12-18

### Offline deployment

- Load a [trusted client policy](docs/enUS/offline-policy.md) in Go or with
  `-policy-file`. Restrict suites, protocol versions and retirement dates.
- Require a signed revocation list by ID and minimum sequence. Enforce the
  exact validity window at load and use, including for perpetual licenses.
- Track the latest signed list across `verify` invocations with `-init-revocation-state`
  and `-revocation-state`. Use public keys only. Serialize local CLI processes and
  fail closed on missing or corrupted state.
- Run [16 public fixture checks](scripts/check_offline_device.py) with the actual CLI,
  including on a native Linux ARM64 runner.
- Check a signed v2 to v3 replacement on the target device with `migrate-check`
  or `Manager.CheckMigration`. Keep issuer approval and application authorization separate.
- Add tested [migration steps](docs/enUS/migration.md), policy fuzzing and
  [ARM64 and AMD64 measurements](docs/enUS/performance.md). Existing defaults and wire formats remain unchanged.

新增[可信客户端策略](docs/zhCN/offline-policy.md)、撤销列表标识及最低序号约束。
支持以签名列表保存撤销序号，跨进程互斥，状态缺失或损坏时拒绝验证。
新增只使用公开样本的设备自检和 Linux ARM64 原生测试。
支持使用公钥在设备端只读核对换签权益，签发审批与运行时授权仍需分别执行。
补充[离线迁移演练](docs/zhCN/migration.md)、策略模糊测试和[双平台实测](docs/zhCN/performance.md)。
默认策略和现有文件格式保持不变。

## [1.4.1] - 2026-12-18

### Verification and delivery

- Exercise v3 licenses and revocation lists across all client policies. Verify
  public vectors and fresh CLI documents with OpenSSL in macOS CI.
- Record [five Linux AMD64 benchmark runs](docs/enUS/performance.md) for all suites.
- Verify all six downloads against the signed manifest and pre-publication hashes.
  Skip verified duplicate release events and preserve unmatched public assets for review.
- Prepare a Homebrew patch for the formula and version table after verification.
  Tap PRs and auto-merge require explicit configuration.

新增 v3 授权与撤销列表的策略回归测试，自动交叉验证固定样本及新签发文件，
补充[五轮 Linux AMD64 实测](docs/zhCN/performance.md)。发布流程逐一核验六个归档，
重复事件仅复用已核验的成功记录。Homebrew 配方和版本表同步生成补丁，可选自动提交 PR 和合并。
默认 v2、显式启用的实验性 v3 和公开 Go API 保持不变。

## [1.4.0] - 2026-12-17

### Experimental post-quantum signatures

[Release notes](docs/enUS/release-notes-v1.4.0.md) · [发布说明](docs/zhCN/release-notes-v1.4.0.md)

- Add an opt-in protocol v3 envelope for licenses and revocation lists using
  ML-DSA-44, ML-DSA-65, ML-DSA-87 or RFC 10073 ML-DSA-65 + Ed25519.
  Default Ed25519 issuance and verification, the frozen v2 wire format and
  schema 2 business payloads remain unchanged.
- Add `algorithms`, explicit signature policies, typed public keys, per-suite
  retirement times and `migrate` with independent approval and a dry run.
  Add `LICENSE_SIGNATURE_POLICY` and `LICENSE_MIGRATION_DENIED`.
- Test the [documented examples](docs/enUS/post-quantum.md) and
  [migration workflow](docs/enUS/migration.md) in both languages.

v1.4.0 新增可选的后量子与混合签名，许可和撤销列表均可使用 v3 信封。
默认仍采用 Ed25519 v2，业务载荷保持 schema 2。新增算法清单、验签策略、
带算法标识的公钥、退役时间及带独立审批的迁移与预检。参阅[算法选择](docs/zhCN/post-quantum.md)
与[存量迁移](docs/zhCN/migration.md)。

## [1.3.0] - 2026-12-17

### Fixed

- Repair the quick start, Docker mounts, required version and revocation arguments.
  Replay the documented commands in both languages during `go test`.
- Check issuer configurations before loading a private key. Reject malformed
  SemVer bounds, empty ranges, invalid product and edition settings and files
  that would exceed the license size cap. Invalid issuer configurations exit 2 after
  a successful read. File read errors still exit 1.
  Existing signed v2 files retain their original verification rules.

### Added

- `lint` checks an order offline without a signing key. `verify`, `version`,
  `lint`, `batch` and `diff` support opt-in JSON output.
- `request` creates an unsigned device request. `issue -request` binds an
  order to the reviewed device. `batch` stages a complete delivery from a
  manifest. `renew` extends a subscription and `diff` compares verified payloads.
- Go clients can use `license.VerifyFile`, `license.Config`,
  `license.WithEditionFeatures` and `fingerprint.NewDeviceRequest`.

### Changed

- Reuse one JSON encoder per canonicalization and decode each verified payload
  from the same bytes used for signature verification. Updated local measurements
  are in [the benchmark report](docs/enUS/performance.md).
- Build with Go 1.27.5. Keep the v2 license and revocation formats unchanged.

本次更新将构建工具链升级到 Go 1.27.5，修复快速开始、容器及撤销示例，增加签发预检、JSON 输出、设备申请、批量签发、
订阅续期、授权对比和可定制的套餐功能。详见[离线交付指南](docs/zhCN/delivery.md)。

## [1.1.3] - 2026-10-22

### Changed

- Require Go 1.27.3, update the pinned builder image and restore the project
  toolchain after the report steps. Improve retries and cancellation handling
  for CI reports.

构建工具链升级到 Go 1.27.3，更新构建镜像，完善报告步骤后的工具链恢复和重试处理。

## [1.1.2] - 2026-10-11

### Changed

- Build release artifacts with Go 1.27.2 and refresh pinned CI tooling.

### Fixed

- Recognize the pinned base image timezone link and Docker exported empty
  console placeholder in the centralized image allowlist, while retaining
  rejection of unexpected files and link targets.

Version 1.1.1 was reserved by an unpublished release attempt; its image
allowlist gate rejected these base/runtime entries before publishing.

### CI

- Replaced repository-local CI policy Bash scripts and their shell self-tests
  with the SHA-pinned `ci-recipes` Go CLI and its centralized unit tests.

## [1.1.0] - 2026-08-24

No wire, error-code, CLI, or main-chain validation behavior changed relative to
`1.0.0`. This release is additive: an optional in-process single-writer
guardrail for the file revocation-state store, plus a frozen v2 wire-protocol
specification and cross-process state-serialization guidance.

相对 `1.0.0` 未改动任何 wire、错误码、CLI 或主链路校验行为。本次为纯增量发布：
文件撤销状态存储新增可选的进程内单写者护栏，并冻结 v2 wire 协议规范、补充跨进程
状态序列化指引。

### Added

- **Optional in-process single-writer guardrail for revocation state.**
  `NewFileRevocationStateStoreExclusive(path, hmacKey)` constructs a
  `FileRevocationStateStore` that registers itself as the sole in-process writer
  for the normalized state path and fails closed
  (`LICENSE_REVOCATION_STATE_INTEGRITY_FAILURE`) if a second exclusive store is
  built for the same path within the same process before the first is `Close`d.
  A new `(*FileRevocationStateStore).Close()` releases the reservation (and is a
  no-op for stores built via the unchanged `NewFileRevocationStateStore`). This
  surfaces accidental in-process duplicate writers early; it provides **no**
  cross-process protection. `NewFileRevocationStateStore`'s signature and
  behavior are unchanged (additive per the API compatibility rules).

### Documentation

- **v2 wire protocol spec, frozen (`docs/*/protocol-v2.md`).** New bilingual
  normative machine-protocol specification for the v2 wire format —
  `schema_version`, deterministic canonicalization (sorted keys +
  `SetEscapeHTML(false)` + no whitespace + `UseNumber`; **not** RFC 8785 JCS),
  envelope/payload/revocation grammar, signature input (`domain || canonical`,
  Ed25519), the `grantseal/license/v2\x00` / `grantseal/revocation/v2\x00`
  domain separators, Base64URL/timestamp/integer-limit rules, unknown-field
  policy, and the extension policy — pinned to the code and golden vectors. It
  declares **v2 wire format frozen after v1.0**: any change to the wire,
  canonical form, signature input, domain, or encoding (including adding a
  `Payload` field) is a MAJOR-bump breaking change with a migration note.
  `docs/*/architecture.md` (English + 简体中文) is corrected — the stale
  "schema version is 1" / "schema 版本为 1" in the verification-order step now
  reads `2`, and the Envelope-format section links to `protocol-v2.md` as the
  authoritative wire spec — and `pkg/license/model.go` gains protocol-freeze
  pointer comments on the schema-version and signing-domain constants. No wire,
  error-code, or validation behavior changed.
  新增双语 v2 wire 协议规范 `docs/*/protocol-v2.md`（机器协议，含规范化算法、
  信封/payload/撤销语法、签名输入与两个签名域、Base64URL/时间戳/整数上限、未知
  字段与扩展策略），声明 **v2 wire format frozen after v1.0**；修正
  architecture.md 中残留的 schema v1 描述为 `2` 并加指向 protocol-v2.md 的链接；
  在 `pkg/license/model.go` 相关常量补协议冻结指针注释。未改动任何 wire、错误码或
  校验行为。

- **Cross-process state serialization contract (P1-1).** The
  `RevocationStateStore` interface doc now includes an "IMPLEMENTING A
  CROSS-PROCESS BACKEND" guide (SQLite/Redis/RDBMS atomic compare-and-set and the
  cross-process serializability requirement), clarifying that
  `FileRevocationStateStore` is the single-process reference implementation.
  `SECURITY.md` and `docs/*/architecture.md` (English + 简体中文) gain a
  "revocation state store: concurrency & deployment" section with the
  cross-process race sequence diagram and three safe deployment shapes
  (single writer process, custom atomic backend, read-only replicas plus one
  writer). No wire, error-code, or main-chain validation behavior changed.

## [1.0.0] - 2026-08-22

First **stable** release. `grantseal` now declares its four surfaces — the
on-disk/wire schema, the `LICENSE_*` error codes, the `license-tool` CLI, and
the exported `pkg/...` Go API — **stable under SemVer** (see `COMPATIBILITY.md`).
The one-time protocol clean break to `schema_version = 2` and the
`grantseal/license/v2\x00` signing domain, previously staged during pre-1.0
development (the `0.9.0` entry below), is carried forward unchanged and is now
the stabilized baseline. **From `1.0.0` onward, removing acceptance of a schema
version — or otherwise breaking a previously-valid artifact — requires a MAJOR
bump** with a migration note. No wire, error-code, or CLI behavior changes
relative to `0.9.0`; the items below are additive CLI/tooling and governance
improvements, plus one keyed-v1 fingerprint tag correction (see **Fixed**).

### Added

- `license-tool verify` gains **keyring input**: the `-pubkey` flag is now
  repeatable and accepts either a bare key-file path (unchanged single-key
  behavior) or a `keyID=path` pair, and a new `-keyring path.json` flag loads a
  multi-key ring (`{"keys":[{"key_id","public_key","enabled","revoked",
  "not_before","not_after"}]}`). An optional `-revocation-keyring path.json`
  authenticates the revocation list with a separate key set. Duplicate key IDs
  across any source are rejected as a usage error. All new flags default to
  preserving the prior single-`-pubkey` behavior (additive per the CLI
  compatibility rules).
- `pkg/fingerprint.RequestCodeFromFingerprint(fp Fingerprint) string` derives a
  request code from an already-computed `Fingerprint` without re-reading
  hardware; it is the pure counterpart of `RequestCode*`.

### Changed

- **CLI output errors are now propagated.** The `license-tool` commands build
  their primary stdout output and write it in a single checkable call, returning
  a non-nil error (mapped to a non-zero exit) when the write fails — e.g. a
  broken pipe, a full disk, or a closed stdout. Previously stdout write errors
  were unconditionally discarded, so a failed write could exit `0`. Diagnostics
  written to stderr remain best-effort. Exit-code meanings are unchanged
  (`0`/`2`/`1`; see `COMPATIBILITY.md` §3).
- `license-tool fingerprint` collects hardware **exactly once** per invocation.
  The `-request-code` output is now derived from the same computed fingerprint
  as the other modes (via `RequestCodeFromFingerprint`) instead of triggering a
  second hardware read.

### Tooling / CI

- Added `.golangci.yml` with an **explicit** enabled linter set (no reliance on
  drifting defaults): `staticcheck`, `govet`, `errcheck`, `ineffassign`,
  `unused`, `misspell`, `unconvert`, `bodyclose`, `errorlint`, plus `gofmt` /
  `gofumpt` formatters. A SHA-pinned `golangci-lint` CI job (pinned CLI version)
  runs on pull requests and pushes to the default branch, alongside — not
  replacing — the existing `go vet` and `govulncheck` steps.
- Removed the hand-written, drift-prone coverage percentages from the CI
  workflow comment; the authoritative numbers come from
  `.github/go-test-report.json` and the generated `docs/*/quality.md`. Coverage
  gates are unchanged (total 93 / per-package 88).
- `CONTRIBUTING.md` (and the `docs/*/CONTRIBUTING.md` mirrors) document the
  **branch-protection / PR flow** expectations for a solo-maintainer project.

### Fixed

- **Keyed v1 fingerprint algorithm tag corrected to `hmac-sha256`.** In v0.9.0,
  a *keyed* v1 fingerprint (`ComputeHMAC` with a non-empty key) incorrectly
  emitted the tag `fp:v1:sha256:` even though the digest was computed with
  HMAC-SHA256. It now correctly emits `fp:v1:hmac-sha256:`, matching the v2
  behavior and the actual algorithm. **Migration:** the tag now truthfully names
  the algorithm, so a single tag no longer denotes two different meanings.
  Anyone who persisted a *keyed* v1 fingerprint value produced by v0.9.0 (a
  `fp:v1:sha256:<hex>` that was actually HMAC-keyed) must **regenerate/migrate**
  that stored value — recompute it with `ComputeHMACVersion(ns, 1, key)` (now
  `fp:v1:hmac-sha256:<hex>`) or move to the recommended v2 scheme. Plain
  (unkeyed) v1 and all v2 values are unaffected.

### Security

- **Device-binding format enforcement (Scheme A).** A signed license's
  `device_binding.device_ids` must now be strictly-parseable values: a versioned
  fingerprint `fp:v<N>:<algo>:<digest>` (produced by `pkg/fingerprint`) or an
  explicit opaque identifier `opaque:<namespace>:<value>`. Values are validated
  via `fingerprint.Parse` during static validation; legacy bare values
  (`sha256:<hex>` without a version, `dev-1`, or arbitrary strings) are rejected
  fail-closed with `LICENSE_MALFORMED`. See `COMPATIBILITY.md` §1.1. New
  `fingerprint.Parse`/`Scheme`/`ComputeVersion`/`ComputeHMACVersion` APIs make
  the accepted format an explicit, testable contract.

## [0.9.0] - 2026-08-22

### Security & protocol hardening (quality hardening initiative)

This release is a one-time, clean protocol upgrade. Read the **Migration** notes
below before upgrading.

- **License payload schema v2.** The license payload `schema_version` is
  raised from `1` to **`2`**, paired with the new `grantseal/license/v2\x00`
  signing domain. **v0.1.0 licenses can no longer be verified.** The prior
  release (`schema_version = 1`) signed the canonical payload **directly, with
  no signing-domain prefix**; the new verifier checks the signature over the
  domain-separated input (`grantseal/license/v2\x00` + canonical) *before* it
  inspects `schema_version`, so a genuine v0.1.0 license fails at signature
  verification and is reported as **`LICENSE_SIGNATURE_INVALID`** (not
  `LICENSE_UNSUPPORTED_SCHEMA`). `LICENSE_UNSUPPORTED_SCHEMA` is reserved for a
  payload whose signature *does* verify under the v2 domain but whose
  `schema_version` is not `2`. Both paths are fail-closed. **All existing
  licenses must be re-issued** as v2.
- **Signing domain separation.** License signatures are now computed over a
  domain-separated payload (`grantseal/license/v2\x00` prefix) and revocation
  lists over `grantseal/revocation/v2\x00`. Previously (v0.1.0) signatures
  covered the canonical payload bytes directly, with no domain prefix; adding
  the prefix binds a signature to its intended context and prevents
  cross-protocol signature reuse (which is why pre-upgrade artifacts no longer
  verify — see **Migration**).
- **Revocation protocol v2 (replay-resistant).** Revocation lists carry
  `list_id`, `sequence`, `issued_at`, and `expires_at`, verified against an
  integrity-protected (HMAC) high-water-mark state so a client cannot be rolled
  back to an older list. Legacy v1 lists are **rejected by default** and only
  accepted via the explicit `AllowLegacyV1Revocation()` option.
- **Strict JSON parsing.** Payload and list decoding reject trailing garbage,
  duplicate keys, and non-canonical encodings (`CodeNonCanonicalPayload`).
- **Fail-closed limits.** `RequireLimit` treats an undeclared limit key as a
  denial (`CodeLimitRequired`) rather than an implicit allow; `CheckLimitStrict`
  is the fail-closed counterpart of `CheckLimit`.
- **SemVer 2.0 version comparison.** Version-constraint checks implement full
  SemVer 2.0 precedence (including prerelease ordering) and **reject** malformed
  versions instead of coercing/stripping them.
- **KeyRing issuance-window semantics.** Signatures are verified first, then the
  signed `Payload.IssuedAt` is checked against the key's `NotBefore`/`NotAfter`
  window; `Revoked` remains an immediate kill switch. Lookup is split into
  `LookupPublicKey(id)` + `CheckKeyPolicy(entry, issuedAt)`.
- **Durable file writes.** `keygen` and license writes use `O_EXCL` (no-clobber)
  and atomic temp-file + `fsync` + `rename` (with parent-dir fsync) so a crash
  cannot leave a partially written or half-overwritten key/license.
- **Fingerprint v2 is the default for new integrations.** Version-agnostic
  entry points `ComputeDefault` / `ComputeHMACDefault` / `RequestCodeDefault`
  (and `Manager.GetDeviceRequestCode`, the `license-tool fingerprint` command,
  and the client example) now resolve to the more stable v2 per-platform
  primary identifier. The legacy `Compute` / `RequestCode` remain pinned to v1
  for compatibility; the CLI keeps `-v2` as a no-op and adds `-v1` to opt back
  into the drift-prone all-components scheme.
- **Signing enforces static validity.** `Signer.SignPayload` now runs
  `ValidatePayloadStatic` before canonicalizing/signing (matching the
  `BuildPayload` contract), so a structurally invalid payload can no longer be
  signed through that path. `Issue(nil, req)` and `(*Signer)(nil).KeyID()` are
  nil-safe instead of panicking.
- **Device-binding cardinality is enforced.** `DeviceModeNone` must carry no
  device IDs, `DeviceModeSingle` requires exactly one, and `DeviceModeMulti`
  requires at least one; violations are rejected by static validation.
- **Bounded CLI file reads.** `verify`, `inspect`, `issue`, `revoke-list`, and
  public-key loading read through a shared `Stat` + `io.LimitReader` helper so an
  oversized input is rejected before it is buffered, rather than being read in
  full and only then size-checked by the parser.
- **Anti-rollback state store hardening.** `RollbackStore` now shares the same
  per-path mutex as `FileRevocationStateStore` (serializing writers to the same
  file within a process), and its `atomicWriteFile` handles the parent-directory
  fsync consistently with the rest of the codebase — returning the error on
  POSIX (so "durable" is truthful) and skipping it on Windows. The
  single-process-writer limitation is now documented.

### Added

- New stable error codes (appended, never repurposed): `CodeProductRequired`,
  `CodeNonCanonicalPayload`, `CodeRevocationStale`, `CodeRevocationFromFuture`,
  `CodeRevocationExpired`, `CodeRevocationRollback`,
  `CodeRevocationStateIntegrityFailure`, `CodeLimitRequired`.
- Fingerprint **v2**: per-platform primary identifier (Linux `machine-id`,
  macOS `platform_uuid`, Windows `MachineGuid`) with placeholder filtering; v1
  strict-all-components behavior is unchanged. `RequestCode` is tagged with the
  version (`V1-`/`V2-`), keyed fingerprints use an `hmac-sha256:` algorithm tag,
  and every persisted fingerprint value now carries a versioned scheme prefix
  `fp:v<N>:` (e.g. `fp:v1:sha256:<hex>`, `fp:v2:hmac-sha256:<hex>`) so a value
  written into a license's `device_ids` records which fingerprint scheme
  produced it and cannot be silently invalidated when the default scheme
  evolves. `license-tool fingerprint` gains a `-v2` flag.
- Repository governance: `.github/dependabot.yml` (weekly grouped Actions + Go
  toolchain updates), issue templates + `PULL_REQUEST_TEMPLATE.md`, and a
  `COMPATIBILITY.md` policy for the schema / error-code / CLI / Go API surfaces.
- Supply-chain hardening in CI: all third-party Actions pinned to full commit
  SHAs, per-job minimal `permissions`, `govulncheck` (pinned to `v1.7.0`), a
  4-target fuzz matrix (plus a nightly longer campaign), a `goreleaser
  --snapshot` packaging check (GoReleaser pinned to `v2.17.1`), a release-time
  re-run of the full quality gate, and a release-archive allowlist
  (`scripts/check-archive-allowlist.sh`). Full SBOM generation, `cosign`
  keyless signing, and provenance attestation are **not yet implemented** and
  remain tracked for the maintainer (they need repository OIDC configuration and
  a real release run).
- Single source of truth for quality metrics: `scripts/generate-quality-docs.sh`
  regenerates the coverage blocks of `docs/*/quality.md` from
  `.github/go-test-report.json`. The JSON now also carries an `environment`
  block (commit, generation time, Go version, OS/arch), stamped in CI by
  `scripts/inject-report-environment.sh`, so the "environment of record" shown
  in `quality.md` is generated from that JSON instead of being hand-maintained.
- The Go Report Card Markdown report (`.github/goreportcard-report.md`) is now
  regenerated alongside the badge by the `goreportcard` workflow (via the
  action's `report` output) and committed through the same restricted
  write-back allowlist, so the report the README links to can no longer drift
  from the current code (previously it was a hand-maintained snapshot that still
  listed already-refactored complexity warnings).

### Changed

- Security documentation now matches enforced behavior: the absolute
  "never panics" phrasing is replaced with "returns errors on every supported
  entry point, continuously fuzz/race verified"; fingerprint docs state that raw
  values are **not returned by the API** (rather than claiming the hash is
  irreversible); revocation docs distinguish **signature authenticity** vs
  **distribution freshness** vs **local anti-rollback**; and the CI artifact
  scan is described as scanning the **final release archives** plus enforcing an
  allowlist.
- Coverage figures are no longer hardcoded to `77.5%`/commit `e5c6e93` in the
  README/quality docs; they are published from `.github/go-test-report.json`
  (the value quoted here, ~84.02% total with an 80% gate, was the measurement at
  the time of this changelog entry; the current measured total and gate are
  generated into `docs/*/quality.md` from that JSON and may be higher).
- CI coverage now uses the GTR (Go Test Report) Action
  (`soulteary/go-test-report-action`) instead of hand-rolled scripts. The
  `coverage` job runs tests once with the race detector over
  `./cmd/... ./internal/... ./pkg/...` (the tests-free `examples/` demo is left
  out of the package set) and enforces a total gate of 80% plus a per-package
  gate of 70%; the default-branch `coverage-report` job writes back
  `.github/coverage.svg`, `.github/go-test-report.md`, and
  `.github/go-test-report.json`. The removed helper scripts
  `scripts/check-coverage.sh` and `scripts/gen-coverage-badge.sh` are superseded
  by this Action.
- CI 覆盖率改用 GTR (Go Test Report) Action
  (`soulteary/go-test-report-action`) 取代手写脚本:`coverage` 作业带竞态检测在
  `./cmd/... ./internal/... ./pkg/...` 上跑一次测试(不含无测试的 `examples/`
  演示),执行总覆盖率 80% 与单包 70% 门禁;默认分支的 `coverage-report` 作业写回
  `.github/coverage.svg`、`.github/go-test-report.md` 与
  `.github/go-test-report.json`。已删除的辅助脚本 `scripts/check-coverage.sh`
  与 `scripts/gen-coverage-badge.sh` 由该 Action 取代。
- Sensitive-file scan (`scripts/check-sensitive-files.sh`) now performs a
  git-tracked audit by default: it enumerates only tracked files
  (`git ls-files -z`) and fails if any private-key filename or PEM private-key
  header was committed (including keys force-added past `.gitignore`), while
  git-ignored local example keys never trip the gate. The `keys/` blanket
  exemption was removed; the `dist/`/explicit-path artifact scan (used by the
  CI full-tree `.` audit) is preserved for backward compatibility.
- 敏感文件扫描(`scripts/check-sensitive-files.sh`)默认改为基于 git 跟踪的审计:
  仅枚举已跟踪文件(`git ls-files -z`),命中私钥文件名或 PEM 私钥头即失败(含
  用 `-f` 绕过 `.gitignore` 强制添加的密钥),而本地 gitignored 的示例密钥不会
  误报;移除了对 `keys/` 的无条件豁免,并保留 `dist/`/显式路径的产物扫描
  (兼容 CI 的全树 `.` 审计)。
- Example and documentation keys are now generated at runtime into gitignored
  directories: `examples/run-scenarios.sh` writes to `examples/out/keys`, and
  the READMEs (`README.md`, `docs/enUS/README.md`, `docs/zhCN/README.md`) show
  `keygen ... -out-dir ./_keys` before referencing `./_keys/k1-*.key`. This
  removes the impression that the repo ships fixed `keys/k1-*.key` private keys.
- 示例与文档密钥改为运行时生成到 gitignored 目录:`examples/run-scenarios.sh`
  写入 `examples/out/keys`,三份 README(`README.md`、`docs/enUS/README.md`、
  `docs/zhCN/README.md`)先 `keygen ... -out-dir ./_keys` 再引用
  `./_keys/k1-*.key`,消除"仓库自带固定 `keys/k1-*.key` 私钥"的错误印象。
- Documentation rewritten to be evidence-based: removed unsubstantiated quality
  labels ("commercial-grade" / "商业级") in favor of verifiable positioning, and
  reorganized `README.md`, `docs/enUS/README.md`, and `docs/zhCN/README.md`.
- Rewrote `SECURITY.md` around an explicit threat table, trust boundaries, and a
  deployment checklist; synced the `docs/*/SECURITY.md` summaries.

### Added

- Architecture, quality, and performance docs under `docs/enUS/` and
  `docs/zhCN/` (`architecture.md`, `quality.md`, `performance.md`), backfilled
  with measured coverage and benchmark numbers from a recorded commit/environment.
- Benchmarks: `pkg/license/benchmark_test.go` and
  `pkg/fingerprint/benchmark_test.go` (parse, verify, in-memory validate,
  validate-with-revocation at 0/100/10000 entries, canonical bytes, cached
  result, key-ring lookup, fingerprint canonicalization).
- Expanded tests: `cmd/license-tool` CLI (was 0% coverage), `internal/issuer`,
  canonical golden vectors, envelope/keyring/rollback/revocation/version/facade
  edge cases; total statement coverage raised from ~53.6% to 77.5%.
- Fuzz targets for canonical bytes / payload decode, revocation-list parsing,
  and rollback-state parsing (in addition to `FuzzParseEnvelope`).
- CI jobs: coverage gate (`>= 77%`, floor of measured total) with profile
  artifact, an auto-generated coverage SVG badge (committed only on default
  branch/tag pushes), doc-language check (blocks unverifiable quality labels),
  sensitive-file scan (no private keys), Markdown link check, and a benchmark
  smoke run.
- Helper scripts under `scripts/`: `check-coverage.sh`, `check-doc-language.sh`
  (+ `doc-language-allowlist.txt`), `check-sensitive-files.sh`,
  `gen-coverage-badge.sh`.

The documentation/testing/CI groundwork above changed no public API, license
file format, error code, or CLI behavior. The **protocol hardening** items at
the top of this release do — see **Migration** below.

### Migration

The signing domain separation and revocation v2 are a **one-time, clean
protocol upgrade** — they are not wire-compatible with pre-upgrade artifacts:

- **Re-issue licenses and re-sign revocation lists** with the upgraded
  `license-tool`. Signatures produced before the domain-separation change will
  not verify against the new verifier, and vice versa.
- **Revocation lists must be v2.** Re-generate them (they gain `list_id`,
  `sequence`, `issued_at`, `expires_at`). If you must temporarily keep serving a
  legacy v1 list, opt in explicitly with `AllowLegacyV1Revocation()`; this is a
  stopgap, not a supported long-term mode.
- **Verification now requires a ProductID by default.** The library returns
  `LICENSE_PRODUCT_REQUIRED` (`CodeProductRequired`) when `ValidationContext`
  carries no `ProductID`, unless you explicitly opt out with
  `WithUnscopedProductValidation`; the CLI `verify` command now requires
  `-product`. Scope every verification to the product it authorizes.
- **Audit limit checks.** If you relied on `CheckLimit` returning "allowed" for
  an *undeclared* limit key, switch security-relevant checks to `RequireLimit` /
  `CheckLimitStrict`, which are fail-closed (`LICENSE_LIMIT_REQUIRED`).
- **Version constraints must be valid SemVer 2.0.** Previously tolerated
  malformed versions (e.g. two-part `1.2`, leading zeros) are now rejected;
  normalize your `version_constraint` values.
- **Fingerprint value format changed.** Persisted fingerprint strings now carry
  a versioned scheme prefix `fp:v<N>:` in front of the algorithm tag: the plain
  digest is `fp:v1:sha256:<hex>` / `fp:v2:sha256:<hex>` and the keyed digest is
  `fp:v1:hmac-sha256:<hex>` / `fp:v2:hmac-sha256:<hex>` (previously the value was
  just `sha256:<hex>` with no version, and keyed v2 was `hmac-sha256:<hex>`).
  Re-issue any device-bound licenses so their `device_ids` use the new
  self-describing form, and update any stored comparisons; the plain-text
  request codes (`V1-`/`V2-...`) are unchanged.

## [0.1.0] - 2026-08-21

Initial public release of `grantseal`, an **offline software licensing** system
written in Go 1.26 using **only the standard library**.

首个公开版本。使用 Go 1.26 **纯标准库**实现的**离线软件授权系统**。

### Added

- Ed25519-signed license issuing, verification, and management.
- License wire format `Envelope{algorithm, key_id, payload, signature}` with a
  canonical (deterministic sorted-key) JSON payload. The on-disk license schema
  is fixed at **`schema_version = 1`**; unknown versions are rejected. The
  Ed25519 signature covers the canonical payload bytes **directly**, without a
  signing-domain prefix. (Both are changed by the 0.9.0 protocol upgrade
  above — schema `2` and a `grantseal/license/v2\x00` signing domain.)
- `pkg/license`: client-side, fail-closed verification (public keys only, never
  contains private keys) with a read-only `ValidationResult` facade
  (`RequireFeature`, `CheckLimit`, `GetEdition`, `GetExpiration`,
  `GetRemainingDays`, `RemainingTime`, `KeyID`, `DeviceMatched`).
- `pkg/fingerprint`: cross-platform device fingerprint (Linux/macOS/Windows +
  fallback).
- `internal/issuer`: issuer-side private-key logic (keygen, signing, issuing,
  revocation lists), isolated via Go `internal/`.
- `cmd/license-tool` CLI with 8 subcommands: `keygen`, `public-key`, `issue`,
  `verify`, `inspect`, `fingerprint`, `revoke-list`, `version`.
- Policy features: device binding (`none`/`single`/`multi`), feature/limit
  gating, expiry with grace periods, clock-rollback detection, and signed
  revocation lists.
- 31 stable `LICENSE_*` wire codes (`LICENSE_OK` plus 30 failure codes). The
  feature-gate failure surfaces as `LICENSE_FEATURE_UNAVAILABLE`; in Go it is
  reachable via both `CodeFeatureUnavailable` and its alias identifier
  `CodeFeatureDenied`, which resolve to the same wire code (there is not a
  separate `LICENSE_FEATURE_DENIED` wire string — that spelling is not emitted).
- `examples/`: client integration sample and multi-scenario batch-issue configs
  with an assertion script.

### Schema

- `schema_version = 1` — the license schema version shipped in this release.
  The signature covers the canonical payload bytes directly (no signing-domain
  prefix). Any future breaking change to the payload layout bumps this value and
  is recorded here (see the 0.9.0 entry, which raises it to `2` and adds
  signing-domain separation).

[2.0.0]: https://github.com/soulteary/grantseal/pull/28
[1.5.0]: https://github.com/soulteary/grantseal/pull/27
[1.4.1]: https://github.com/soulteary/grantseal/pull/26
[1.4.0]: https://github.com/soulteary/grantseal/pull/25
[1.3.0]: https://github.com/soulteary/grantseal/pull/24
[1.1.3]: https://github.com/soulteary/grantseal/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/soulteary/grantseal/compare/v1.1.0...v1.1.2
[1.1.0]: https://github.com/soulteary/grantseal/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/soulteary/grantseal/compare/v0.9.0...v1.0.0
[0.9.0]: https://github.com/soulteary/grantseal/compare/v0.1.0...v0.9.0
[0.1.0]: https://github.com/soulteary/grantseal/releases/tag/v0.1.0
