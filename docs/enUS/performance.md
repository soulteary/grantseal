# Performance & Benchmarks

[English](./performance.md) | [中文文档](../zhCN/performance.md) — back to the [project README](../../README.md)

Related docs: [README](./README.md) · [architecture](./architecture.md) · [quality & coverage](./quality.md) · [security](../../SECURITY.md)

## Measurement setup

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

## Other operations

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
