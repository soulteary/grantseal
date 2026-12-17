# Performance & Benchmarks

[English](./performance.md) | [中文文档](../zhCN/performance.md) — back to the [project README](../../README.md)

Related docs: [README](./README.md) · [architecture](./architecture.md) · [quality & coverage](./quality.md) · [security](../../SECURITY.md)

## Post-quantum benchmarks

On 2026-12-17 we compared main at `e12292b` with [`3870925`](https://github.com/soulteary/grantseal/commit/3870925d4d6d8a235fcf098dd3a9984d2d843440) (same source tree as local `62c0e51`) on one Apple M5,
macOS 26.5.1 (darwin/arm64), Go 1.27.5. The benchmarks ran serially with the
default GOMAXPROCS of 10. Each benchmark result is the median of five runs for that
metric. Ranges show the minimum and maximum run averages. AMD64, other ARM64
devices and other operating systems were unmeasured. Cross-builds do not
count as measurements.

With the same claims and compatibility policy, full in-memory validation
took 190.7 µs with Ed25519, 398.1 µs with ML-DSA-65 and 580.4 µs with the
hybrid suite. Host load varied substantially, including within a suite.
For example, ML-DSA-44 key generation ranged from 0.45 to 1.48 ms. Use
the timings for sizing experiments only. They do not establish a stable
ranking across suites.

### Storage and memory budgets

All sizes are bytes. The fixture has 381 canonical bytes and key ID `k1`.
Key files include their trailing LF. License files use the indented
`issue -out` encoding without a trailing LF. Hybrid denotes
`MLDSA65-Ed25519-SHA512`, which requires both signature components.

| Suite | Raw public | Public file | Seed(s) | Private file | Signature | License | Payload budget |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 | 32 | 45 | 32 | 45 | 64 | 678 | 49023 |
| ML-DSA-44 | 1312 | 1783 | 32 | 76 | 2420 | 3880 | 46620 |
| ML-DSA-65 | 1952 | 2635 | 32 | 76 | 3309 | 5064 | 45732 |
| ML-DSA-87 | 2592 | 3487 | 32 | 76 | 4627 | 6824 | 44412 |
| Hybrid | 1984 | 2692 | 64 | 133 | 3373 | 5165 | 45657 |

The payload budget applies only to this envelope and key ID. Subtract the envelope
overhead (all bytes other than the encoded payload) and the one-byte
stdout LF reserve from 65,536 bytes. Each complete group of four remaining Base64URL characters
holds three raw bytes. Longer IDs reduce the budget and claim limits still
apply. Even the ML-DSA-87 signature encodes to 6,172 bytes, within the
8,192-byte signature array limit. Revocations have a separate 4 MiB cap.
Allocation totals below do not measure peak memory.

### Signing and validation

Run from the updated source tree.

```bash
go test ./internal/issuer -run '^$' -bench '^BenchmarkLicenseSuites$' -benchmem -benchtime=350ms -count=5
```

Primitives use the same 512-byte message. Key generation uses system
randomness. Signing and verification reuse parsed keys. Each cell gives
**ns/op · B/op · allocs/op**.

| Suite | Key generation | Sign | Verify |
| --- | ---: | ---: | ---: |
| Ed25519 | 38263 · 144 · 3 | 55119 · 64 · 1 | 122528 · 0 · 0 |
| ML-DSA-44 | 1188442 · 196662 · 3 | 1217177 · 2704 · 2 | 199463 · 0 · 0 |
| ML-DSA-65 | 842945 · 196660 · 3 | 1398093 · 3472 · 2 | 216612 · 0 · 0 |
| ML-DSA-87 | 625902 · 196658 · 3 | 941857 · 4880 · 2 | 383903 · 0 · 0 |
| Hybrid | 412238 · 196754 · 5 | 844688 · 8464 · 4 | 388229 · 128 · 1 |

Full validation uses `Manager.Validate` with `LegacyCompatible`, a fixed clock
and matching product. It includes signature verification, strict parsing,
canonical equality and license policy for a professional subscription.
It excludes device binding, revocation and persistent rollback state.

| Suite | Full validation ns/op (range) | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| Ed25519 | 190659 (180278–277057) | 17929 | 246 |
| ML-DSA-44 | 331995 (242008–469711) | 44344 | 264 |
| ML-DSA-65 | 398114 (357560–553680) | 65780 | 266 |
| ML-DSA-87 | 672747 (563601–812414) | 72202 | 266 |
| Hybrid | 580444 (477987–1816563) | 65958 | 267 |

Each batch contains 16 distinct license IDs and serials. Issuance builds
and validates the claims, signs them and encodes the JSON. Validation checks
all 16 pre-signed documents individually. Timings exclude manifest parsing,
file I/O, key loading and process startup. Cells show **licenses per second ·
bytes allocated per batch · allocations per batch**.

| Suite | Issue 16 | Validate 16 |
| --- | ---: | ---: |
| Ed25519 | 8848 · 172019 · 2049 | 4098 · 288532 · 3976 |
| ML-DSA-44 | 1235 · 470396 · 2133 | 3755 · 710609 · 4262 |
| ML-DSA-65 | 861 · 680141 · 2198 | 1340 · 1053566 · 4298 |
| ML-DSA-87 | 814 · 852954 · 2201 | 1448 · 1156106 · 4298 |
| Hybrid | 878 · 760973 · 2232 | 1804 · 1056687 · 4316 |

### Existing v2 paths and CLI size

Use separate source archives of both commits to exclude VCS metadata.
Each cell gives **ns/op · B/op · allocs/op**.

```bash
go test ./pkg/license -run '^$' -bench 'Benchmark(ValidateMemory|VerifySignature|ParseEnvelope|ValidateWithRevocation)$' -benchmem -benchtime=350ms -count=5
go build -trimpath -ldflags="-s -w -X main.version=dev" -o ./license-tool ./cmd/license-tool
wc -c ./license-tool
```

| v2 benchmark | Before | After |
| --- | ---: | ---: |
| `ParseEnvelope` | 2531 · 6555 · 40 | 9411 · 6554 · 40 |
| `VerifySignature` | 41040 · 17647 · 232 | 143463 · 17616 · 230 |
| `ValidateMemory` | 39635 · 18002 · 234 | 147090 · 17996 · 234 |
| `ValidateWithRevocation/entries=0` | 41292 · 18032 · 236 | 143804 · 18028 · 236 |
| `ValidateWithRevocation/entries=100` | 40718 · 18002 · 234 | 118483 · 18006 · 234 |
| `ValidateWithRevocation/entries=10000` | 40060 · 18031 · 234 | 120881 · 18026 · 234 |

The default v2 `ValidateMemory` path ranged from 38.9–40.6 µs before
and 125.7–165.1 µs after. `VerifySignature` calls `Manager.Inspect`,
including parsing and the canonical byte comparison. Revocation lists were
loaded before timing. These original fixtures and policies differ from
the compatibility benchmark above. The two builds ran in separate sessions,
so machine load can affect timings.

The stripped CLI changed from 3322706 bytes to 3606098 bytes
(+283392 bytes, +8.53%).

### Alternating v2 comparison

The separate runs show a substantial shift even in the unchanged
`ParseEnvelope` benchmark. To check for drift, we repeated the three
main v2 paths in five pairs, swapping which version ran first each round.
From a working directory with the two extracted archives in `before`
and `after`, run the following in Bash.

```bash
set -e
(cd before && go test -c -o ../before.test ./pkg/license)
(cd after && go test -c -o ../after.test ./pkg/license)
for order in "before after" "after before" "before after" "after before" "before after"
do
  for build in $order
  do
    "./$build.test" -test.run '^$' -test.bench '^Benchmark(ValidateMemory|VerifySignature|ParseEnvelope)$' -test.benchmem -test.benchtime=300ms
  done
done
```

| v2 benchmark | Before | After |
| --- | ---: | ---: |
| `ParseEnvelope` | 14428 · 6553 · 40 | 13320 · 6553 · 40 |
| `VerifySignature` | 162979 · 17612 · 230 | 144531 · 17613 · 230 |
| `ValidateMemory` | 188937 · 17987 · 234 | 151179 · 18046 · 236 |

With alternating order, the full validation medians reversed. The five
runs spanned 134.4–809.5 µs before and 130.0–308.4 µs after. Both sets of
measurements show similar allocated bytes per operation. These samples
cannot establish a latency improvement or regression. Repeat the comparison
on a device with controlled load before setting a time budget.

## Historical results for the v1.3 release cycle

### Measurement setup

On 2026-12-17, the [baseline](https://github.com/soulteary/grantseal/commit/928b7b2f7fb4664f1a876dee642592bf40fa5b6c)
and [the updated build](https://github.com/soulteary/grantseal/commit/1f9345469bd33204bcdf14c5046d71ebb5e23f2a) ran on Apple M5, macOS ARM64 and Go 1.27.4. Each build ran
seven times, alternating which build ran first. The table gives medians per
metric. Full in-memory validation allocated 24.0% fewer bytes and 23.5%
fewer objects. Latency varied substantially across runs (105–416 µs before
and 97–823 µs after). Measure on your target device before relying on timings.

Run the following once per round from each checkout.

```bash
go test ./pkg/license -run '^$' -bench '^Benchmark(ValidateMemory|VerifySignature|CanonicalBytes|ParseEnvelope)$' -benchmem -benchtime=500ms -cpu=1 -count=1
```

| Benchmark | ns/op | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| `BenchmarkParseEnvelope` | 10546 → 10386 | 6544 → 6544 | 40 → 40 |
| `BenchmarkVerifySignature` | 163301 → 152709 | 23258 → 17609 | 302 → 232 |
| `BenchmarkValidateMemory` | 156798 → 145696 | 23634 → 17953 | 306 → 234 |
| `BenchmarkCanonicalBytes/small` | 35846 → 26865 | 11153 → 5888 | 180 → 109 |
| `BenchmarkCanonicalBytes/large` | 1364949 → 1032435 | 429455 → 244257 | 6871 → 4390 |

`BenchmarkVerifySignature` calls `Manager.Inspect`, including envelope parsing,
signature verification, payload decoding and canonical equality checks.
`BenchmarkValidateMemory` also evaluates policy. Canonicalization now reuses
one encoder per traversal and verification decodes the payload from the
bytes already used for signature verification. These benchmarks exclude
hardware collection, file reads and persistent rollback state.

### Other operations

These independent medians use five runs on the updated build with default
parallelism. CPU settings differ from the paired table. The fingerprint
benchmark uses fixed components and revocation lists are loaded before timing.

```bash
go test ./pkg/license ./pkg/fingerprint -run '^$' -bench . -benchmem -count=5 -benchtime=450ms
```

| Benchmark | ns/op | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| `BenchmarkValidateWithRevocation/entries=0` | 74946 | 18004 | 234 |
| `BenchmarkValidateWithRevocation/entries=100` | 73117 | 18010 | 234 |
| `BenchmarkValidateWithRevocation/entries=10000` | 93054 | 18033 | 234 |
| `BenchmarkCachedResult` | 148.7 | 0 | 0 |
| `BenchmarkKeyRingLookup/keys=1` | 54.25 | 32 | 1 |
| `BenchmarkKeyRingLookup/keys=10` | 49.07 | 32 | 1 |
| `BenchmarkKeyRingLookup/keys=100` | 55.29 | 32 | 1 |
| `BenchmarkFingerprintCanonicalization` | 1532 | 1216 | 23 |
| `BenchmarkFingerprintCanonicalizationSizes/components=1` | 847.4 | 208 | 8 |
| `BenchmarkFingerprintCanonicalizationSizes/components=4` | 1844 | 1008 | 19 |
| `BenchmarkFingerprintCanonicalizationSizes/components=16` | 4106 | 2608 | 35 |

The [weekly benchmark workflow](../../.github/workflows/benchmark.yml) uploads raw results and environment metadata without enforcing a latency threshold.
