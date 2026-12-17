# 性能与 Benchmark

[English](../enUS/performance.md) | [中文文档](./performance.md) —— 返回[项目 README](../../README.md)

相关文档：[README](./README.md) · [架构](./architecture.md) · [质量与覆盖率](./quality.md) · [安全](../../SECURITY.md)

## 实测环境与方法

2026 年 12 月 17 日在 Apple M5、macOS ARM64、Go 1.27.4 上，对比
[原始提交](https://github.com/soulteary/grantseal/commit/928b7b2f7fb4664f1a876dee642592bf40fa5b6c)
和[新版实现](https://github.com/soulteary/grantseal/commit/1f9345469bd33204bcdf14c5046d71ebb5e23f2a)。每个版本各运行七次，逐轮交换先后顺序，表中列出各指标中位数。
完整内存校验的单次分配字节数下降约 24.0%，分配次数下降约 23.5%。
本机延迟波动较大，优化前后完整校验耗时范围分别为 105–416 和 97–823 微秒。
请在目标设备复测，勿将时间差视为固定收益。

每次在相应版本的仓库根目录执行下列命令。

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

`BenchmarkVerifySignature` 调用 `Manager.Inspect`，包含信封解析、验签、载荷解码和规范化比对。
`BenchmarkValidateMemory` 还会执行策略检查，不包含文件读写。
规范化过程在一次遍历中复用同一编码器，验证器直接解析验签时使用的载荷字节。
这些基准不测量设备硬件访问、文件读取或回拨状态持久化。

## 其他路径

以下是新版实现使用默认并行度独立运行五次的中位数。CPU 设置与上表不同。
指纹基准使用固定组件，撤销列表在计时前载入。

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

[每周基准工作流](../../.github/workflows/benchmark.yml) 会上传原始测量和环境信息，未设置耗时门槛。
