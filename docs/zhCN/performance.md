# 性能与 Benchmark

[English](../enUS/performance.md) | [中文文档](./performance.md) —— 返回[项目 README](../../README.zh-CN.md)

相关文档：[README](./README.md) · [架构](./architecture.md) · [质量与覆盖率](./quality.md) · [安全](../../SECURITY.md)

## Grantseal v2.0.0 在 Apple M5 上的本地实测

2026-12-18 在 MacBook Air 上测试了[提交 `8fdd88c`](https://github.com/soulteary/grantseal/commit/8fdd88c1ba6526d3bf01285890d08f0069d14031)。环境为 10 核 Apple M5、macOS 26.5.1 ARM64、Go 1.27.5、GOMAXPROCS=10。[原始数据](../benchmarks/2026-12-18-darwin-arm64-v2.json)包含构建版本、样本摘要和全部计时。设备名称由操作人员填写。

每项每轮预热一次，串行测量 100 次，表内为五轮各自分位数的中位数，单位均为**微秒**。使用内存中的公开样本和固定验证时刻，计时排除读盘、生成密钥、签发和采集设备指纹。文档验签包括解析、签名和规范编码校验。完整验证还会检查业务条件。列表加载包含验签和一次成员查询。拒绝撤销许可复用已验证的列表。Ed25519 显式设置传统策略。数据仅代表本机。

| 套件 | 文档验签 p50 | 完整验证 p50 | 完整验证 p95 | 完整验证 p99 | 列表加载 p50 | 拒绝撤销许可 p50 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 | 46.04 | 44.79 | 53.04 | 78.58 | 31.08 | 43.88 |
| ML-DSA-44 | 81.04 | 82.08 | 91.75 | 198.38 | 70.71 | 83.21 |
| ML-DSA-65 | 113.88 | 113.08 | 127.50 | 236.83 | 100.17 | 112.33 |
| ML-DSA-87 | 164.12 | 164.42 | 176.54 | 276.38 | 151.83 | 164.08 |
| Hybrid | 137.38 | 137.71 | 148.50 | 263.92 | 124.96 | 137.46 |

从干净的 Git 工作区根目录执行。可设置 `DEVICE` 记录实际设备型号和 CPU，请勿填写序列号。未设置时只记录系统和架构。

```sh
(
  set -e
  out=$(mktemp -d)
  device=${DEVICE:-$(uname -sm)}
  CGO_ENABLED=0 go build -trimpath -buildvcs=true -o "$out/grantseal-bench" ./cmd/grantseal-bench
  for n in 1 2 3 4 5; do
    "$out/grantseal-bench" -device "$device" -samples 100 > "$out/bench-$n.json"
  done
  printf '%s\n' "$out"
)
```

> 以下各节保留 v1 系列的历史实测数据。当时默认使用的协议 v2 采用 Ed25519。软件 v2.0.0 默认签发协议 v3 的 ML-DSA-65 许可。

## v1.5.0 开发版的离线校验与迁移验收

从 Ed25519 迁移到 ML-DSA-65 的只读验收耗时中位数，在 Apple M5 上为 **192.0 µs**，
在 AMD EPYC 9V74 上为 **414.5 µs**。迁移到混合签名时分别为 **216.6 µs** 和 **473.1 µs**。
验收复用了已验证的撤销列表，更新列表时还需计入 `LoadList` 的开销。

2026 年 12 月 18 日，两台主机均使用 Go 1.27.5 运行[离线基准](../../pkg/license/offline_benchmark_test.go)。
公开基线为 [v1.4.1 (`8f1951d`)](https://github.com/soulteary/grantseal/commit/8f1951d79e1ec74f2de2cac2f769f3ef65531a2d)，开发版为 [`b84e1fe`](https://github.com/soulteary/grantseal/commit/b84e1feb30083b66d43be36d3ffaa30eb03f1569)。两组数据对应这两个版本的 Go 代码。
后续将迁移验收的时钟容差改为零并补充文档测试后，尚未复测。

- **macOS 26.5.1 ARM64**，Apple M5，GOMAXPROCS 10。[离线基准](../benchmarks/2026-12-18-darwin-arm64-offline.txt)和[交替对比](../benchmarks/2026-12-18-darwin-arm64-paired.txt)的本地基线与开发版提交分别为 `886fc9fc8fe7674f0a8742634a4cd5fefc56a7db` 和 `56e092f24c2cd6c3125028ce9cda77e4320cda52`。
- **Ubuntu 26.04.1 LTS AMD64**，Linux 7.0.0-1024-azure，AMD EPYC 9V74，GOMAXPROCS 4。[GitHub Actions 实测](https://github.com/soulteary/grantseal/actions/runs/50104442572/job/154484419744)使用上述公开提交，见[原始记录](../benchmarks/2026-12-18-linux-amd64-offline.txt)。

每项运行五轮，各指标独立取中位数。每格按 **ns/op（五轮均值范围）· B/op · allocs/op** 排列。

```bash
go test ./pkg/license -run '^$' -bench '^Benchmark(Offline|ParseSignaturePolicyJSON)$' -benchmem -benchtime=350ms -count=5
```

| 套件 | 操作 | macOS ARM64 | Linux AMD64 |
| --- | --- | ---: | ---: |
| Ed25519 | `LoadList` | 30781 (30466–32160) · 8115 · 116 | 65590 (65440–65673) · 8110 · 116 |
| Ed25519 | `Validate` | 44825 (44741–45091) · 27832 · 356 | 93323 (92924–94101) · 27803 · 356 |
| Ed25519 | `ValidateRequiredList` | 45262 (44827–48682) · 27837 · 356 | 94257 (93775–97467) · 27800 · 356 |
| ML-DSA-65 | `LoadList` | 101087 (99182–103957) · 58374 · 147 | 230229 (226264–231077) · 58320 · 147 |
| ML-DSA-65 | `Validate` | 116544 (115693–118434) · 76172 · 389 | 257330 (255476–266467) · 76063 · 388 |
| ML-DSA-65 | `ValidateRequiredList` | 115563 (115327–118559) · 76161 · 389 | 257584 (256714–258803) · 76059 · 388 |
| ML-DSA-65 | `CheckMigration` | 191983 (191871–192844) · 166299 · 995 | 414478 (412391–414892) · 166038 · 994 |
| 混合 | `LoadList` | 126112 (124588–127919) · 58579 · 148 | 281493 (279725–281926) · 58501 · 148 |
| 混合 | `Validate` | 140989 (140782–141819) · 76379 · 390 | 315742 (311376–320804) · 76238 · 389 |
| 混合 | `ValidateRequiredList` | 142354 (140967–142840) · 76391 · 390 | 314600 (312329–326942) · 76252 · 389 |
| 混合 | `CheckMigration` | 216638 (216489–219378) · 166580 · 997 | 473082 (471469–474530) · 166230 · 995 |
| JSON | `ParseSignaturePolicyJSON` | 2433 (2417–2480) · 4024 · 62 | 5706 (5633–6223) · 4020 · 62 |

[历史 v2 样本](../../pkg/license/testdata/v3/ed25519.json)的规范化载荷长 545 字节，不绑定设备。
测试将时钟固定在 `2026-12-18T00:00:00Z`，计时前使用新密钥按原条款重签。
`LoadList` 验证独立密钥签发的撤销列表，列表只包含一个无关 ID，指定列表标识为 `bench`、最低序号为 4。
`Validate` 不查撤销列表。`ValidateRequiredList` 复用已加载列表，每次复核标识、序号、有效期并查询撤销状态。
`CheckMigration` 验证新旧许可、比对条款，并按目标策略和撤销列表检查新许可。
这些计时均不含密钥生成、签名、文件读写及防重放状态持久化。两台主机的运行环境和负载不同，
请用实际规模的列表在目标设备上复测。

### 历史协议 v2 路径与 CLI 体积对比

`BenchmarkValidateMemory` 使用独立的 v2 载荷。每台主机各做五组配对测试，逐组交换先后顺序。

| 平台 | 提交 | CLI 字节数 | ns/op | 范围 (ns/op) | B/op | allocs/op |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| macOS ARM64 | `886fc9f` | 3606098 | 37343 | 36807–38305 | 17997 | 234 |
| macOS ARM64 | `56e092f` | 3640082 | 37296 | 37222–38072 | 18045 | 234 |
| Linux AMD64 | `8f1951d` | 3702944 | 79322 | 79182–80392 | 18074 | 237 |
| Linux AMD64 | `b84e1fe` | 3739808 | 79454 | 77746–80687 | 18093 | 235 |

协议 v2 路径的耗时中位数在 macOS 上下降 0.13%，在 Linux 上增加 0.17%。
两台主机上各自的基线与开发版测量区间均有重叠，无法据此认定速度变化。
去掉调试信息后，CLI 在 macOS 上增加 33,984 字节（+0.94%），在 Linux 上增加 36,864 字节（+1.00%）。

复测时将两份源码分别解压到干净目录下的 `before` 和 `after`，在上级目录用 Bash 执行以下命令。
Linux 实测的 `go build` 额外指定了 `-buildvcs=false`。

```bash
set -e
for build in before after
do
  (cd "$build" && go test -c -o ../"$build".test ./pkg/license &&
    go build -trimpath -ldflags='-s -w -X main.version=dev' -o ../"$build".cli ./cmd/license-tool)
  wc -c < "$build.cli"
done
for order in "before after" "after before" "before after" "after before" "before after"
do
  for build in $order
  do
    "./$build.test" -test.run '^$' -test.bench '^BenchmarkValidateMemory$' -test.benchmem -test.benchtime=350ms
  done
done
```

## 后量子签名实测 · Linux AMD64

2026 年 12 月 17 日，[GitHub Actions 实测](https://github.com/soulteary/grantseal/actions/runs/50092741259)
在 Intel Xeon 6975P-C 上运行，系统为 Ubuntu 26.04.1 LTS，Go 1.27.5，GOMAXPROCS 为 4。
提交 [`f1b0a4a`](https://github.com/soulteary/grantseal/commit/f1b0a4a31850c910b1585a40b6d17c541769cc3c) 的 Go 代码与 v1.4.0 相同。
[原始记录](../benchmarks/2026-12-17-linux-amd64.txt)保留了五种套件各六项基准的五轮结果。
各指标独立取中位数，括号内为五轮平均耗时的最小值和最大值。

```bash
go test ./pkg/license ./pkg/fingerprint ./internal/issuer -run '^$' -bench . -benchmem -count=5
```

单次操作按 **ns/op · B/op · allocs/op** 排列。签名和验签复用已解析的密钥，消息长 512 字节。
完整校验使用 381 字节的规范载荷、固定时钟和 `LegacyCompatible`，包括签名、解析、规范化比对及授权策略检查。

| 套件 | 生成密钥 | 签名 | 验签 | 完整校验（范围） |
| --- | ---: | ---: | ---: | ---: |
| Ed25519 | 13390 · 144 · 3 | 17983 · 64 · 1 | 39300 · 0 · 0 | 65798 (65665–65968) · 18026 · 248 |
| ML-DSA-44 | 133598 · 196656 · 3 | 311247 · 2704 · 2 | 89256 · 0 · 0 | 135816 (134982–136386) · 44304 · 264 |
| ML-DSA-65 | 226263 · 196656 · 3 | 513481 · 3472 · 2 | 141550 · 0 · 0 | 197721 (197002–197836) · 65714 · 266 |
| ML-DSA-87 | 309225 · 196656 · 3 | 572494 · 4880 · 2 | 230482 · 0 · 0 | 293563 (293176–296950) · 72119 · 266 |
| 混合 | 242487 · 196752 · 5 | 528833 · 8464 · 4 | 181574 · 128 · 1 | 240016 (239391–241778) · 65878 · 267 |

串行处理每批 16 份授权，按 **每秒授权份数 · 每批分配字节数 · 每批分配次数** 排列。
内存基准不含磁盘读写、设备采集、撤销列表和回拨状态持久化。

| 套件 | 批量签发 | 批量校验 |
| --- | ---: | ---: |
| Ed25519 | 30625 · 171793 · 2049 | 15079 · 288253 · 3975 |
| ML-DSA-44 | 2907 · 469539 · 2131 | 7269 · 710009 · 4261 |
| ML-DSA-65 | 1776 · 679212 · 2196 | 5013 · 1052457 · 4295 |
| ML-DSA-87 | 1575 · 851599 · 2197 | 3349 · 1155007 · 4296 |
| 混合 | 1739 · 759682 · 2228 | 4083 · 1055245 · 4311 |

共享运行器上的结果适合估算资源开销。下方 Apple M5 数据的主机负载与采样时长不同，
请在目标工控机或机器人上按相同条件复测，再设定延迟预算。

## 后量子签名实测 · macOS ARM64

2026 年 12 月 17 日，在同一台 Apple M5（macOS 26.5.1，darwin/arm64）上使用 Go 1.27.5，
对比原始主分支 `e12292b` 和升级版 [`3870925`](https://github.com/soulteary/grantseal/commit/3870925d4d6d8a235fcf098dd3a9984d2d843440)（与本地实测提交 `62c0e51` 的源码树一致）。默认并行度为 10，基准本身串行运行。
每个指标取五次运行的中位数，耗时范围表示五次运行结果的最小值和最大值。
本组数据仅覆盖 Apple M5，未在工业 ARM64 设备上实测。交叉编译不计入性能测量。

同一份授权在兼容策略下进行完整内存校验，Ed25519 用时 190.7 µs，
ML-DSA-65 用时 398.1 µs，混合签名用时 580.4 µs。
机器负载波动明显，同一套件也有较大差异。例如 ML-DSA-44 密钥生成的单次平均耗时
范围为 0.45–1.48 ms。这些数据可帮助规划实测，不能断定各套件的性能排名。

### 文件与内存预算

所有长度以字节计。固定的规范化载荷为 381 字节，`key_id` 为 `k1`。
公钥和私钥文件均包含末尾换行。授权文件使用 `issue -out` 的缩进格式，不带末尾换行。
混合方案使用 `MLDSA65-Ed25519-SHA512`，同时验证两个分量。

| 套件 | 公钥原始值 | 公钥文件 | 私钥种子 | 私钥文件 | 原始签名 | 授权文件 | 载荷上限 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 | 32 | 45 | 32 | 45 | 64 | 678 | 49023 |
| ML-DSA-44 | 1312 | 1783 | 32 | 76 | 2420 | 3880 | 46620 |
| ML-DSA-65 | 1952 | 2635 | 32 | 76 | 3309 | 5064 | 45732 |
| ML-DSA-87 | 2592 | 3487 | 32 | 76 | 4627 | 6824 | 44412 |
| 混合 | 1984 | 2692 | 64 | 133 | 3373 | 5165 | 45657 |

载荷上限只反映当前信封和键名下可容纳的规范化字节数。去掉已编码载荷后，
用 65,536 字节减去剩余信封长度和为标准输出预留的 1 字节，
每完整 4 字节带填充的 Base64URL 空间可容纳 3 个原始字节。
更长的键名会挤占预算，字段数量和取值限制仍然生效。
最长的 ML-DSA-87 签名编码后为 6,172 字节，可放入 8,192 字节的签名数组限制。
撤销列表另有 4 MiB 文件上限。表中的分配总量不代表峰值内存。

### 签名、验签和授权校验

在升级版仓库根目录运行。

```bash
go test ./internal/issuer -run '^$' -bench '^BenchmarkLicenseSuites$' -benchmem -benchtime=350ms -count=5
```

密码操作使用同一条 512 字节消息。密钥生成使用系统随机源，签名和验签复用已解析的密钥。
每格按 **ns/op · B/op · allocs/op** 排列。

| 套件 | 生成密钥 | 签名 | 验签 |
| --- | ---: | ---: | ---: |
| Ed25519 | 38263 · 144 · 3 | 55119 · 64 · 1 | 122528 · 0 · 0 |
| ML-DSA-44 | 1188442 · 196662 · 3 | 1217177 · 2704 · 2 | 199463 · 0 · 0 |
| ML-DSA-65 | 842945 · 196660 · 3 | 1398093 · 3472 · 2 | 216612 · 0 · 0 |
| ML-DSA-87 | 625902 · 196658 · 3 | 941857 · 4880 · 2 | 383903 · 0 · 0 |
| 混合 | 412238 · 196754 · 5 | 844688 · 8464 · 4 | 388229 · 128 · 1 |

完整校验使用 `Manager.Validate`、`LegacyCompatible`、固定时钟和匹配的产品，
包含签名、严格解析、规范化比对和授权策略。输入为专业版订阅，不绑定设备，
不加载撤销列表，不读写持久化回拨状态。

| 套件 | 完整校验 ns/op（范围） | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| Ed25519 | 190659 (180278–277057) | 17929 | 246 |
| ML-DSA-44 | 331995 (242008–469711) | 44344 | 264 |
| ML-DSA-65 | 398114 (357560–553680) | 65780 | 266 |
| ML-DSA-87 | 672747 (563601–812414) | 72202 | 266 |
| 混合 | 580444 (477987–1816563) | 65958 | 267 |

每批 16 个不同的授权 ID 和序列号，签发包括组装、校验、签名和 JSON 编码。
校验逐份验证已签名文件。均不含清单解析、文件写入、密钥加载或进程启动。
表内依次为 **每秒授权份数 · 每批分配字节数 · 每批分配次数**。

| 套件 | 批量签发 | 批量校验 |
| --- | ---: | ---: |
| Ed25519 | 8848 · 172019 · 2049 | 4098 · 288532 · 3976 |
| ML-DSA-44 | 1235 · 470396 · 2133 | 3755 · 710609 · 4262 |
| ML-DSA-65 | 861 · 680141 · 2198 | 1340 · 1053566 · 4298 |
| ML-DSA-87 | 814 · 852954 · 2201 | 1448 · 1156106 · 4298 |
| 混合 | 878 · 760973 · 2232 | 1804 · 1056687 · 4316 |

### 旧版 v2 路径与 CLI 体积

在两个提交的独立源码归档中分别运行，避免嵌入不同的版本控制信息。
每格依次为 **ns/op · B/op · allocs/op**。

```bash
go test ./pkg/license -run '^$' -bench 'Benchmark(ValidateMemory|VerifySignature|ParseEnvelope|ValidateWithRevocation)$' -benchmem -benchtime=350ms -count=5
go build -trimpath -ldflags="-s -w -X main.version=dev" -o ./license-tool ./cmd/license-tool
wc -c ./license-tool
```

| v2 基准 | 升级前 | 升级后 |
| --- | ---: | ---: |
| `ParseEnvelope` | 2531 · 6555 · 40 | 9411 · 6554 · 40 |
| `VerifySignature` | 41040 · 17647 · 232 | 143463 · 17616 · 230 |
| `ValidateMemory` | 39635 · 18002 · 234 | 147090 · 17996 · 234 |
| `ValidateWithRevocation/entries=0` | 41292 · 18032 · 236 | 143804 · 18028 · 236 |
| `ValidateWithRevocation/entries=100` | 40718 · 18002 · 234 | 118483 · 18006 · 234 |
| `ValidateWithRevocation/entries=10000` | 40060 · 18031 · 234 | 120881 · 18026 · 234 |

`ValidateMemory` 使用当时默认的协议 v2 路径，五次耗时范围从 38.9–40.6 µs
变为 125.7–165.1 µs。`VerifySignature` 调用 `Manager.Inspect`，
包含解析和规范化比对。撤销列表在计时前加载。该组使用原有测试载荷和策略，
请勿直接与上方兼容策略数据比较。测量按版本先后进行，系统负载会影响耗时。

相同构建参数下，CLI 从 3322706 字节变为 3606098 字节（+283392 字节，+8.53%）。

### v2 交替复测

分开运行时，连代码未变的 `ParseEnvelope` 耗时也出现明显变化。为观察环境波动，
另将三个主要路径按五组配对复测，每组交换两个版本的执行顺序。
把两份源码归档分别解压到 `before` 和 `after` 子目录，在上级目录用 Bash 运行。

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

| v2 基准 | 升级前 | 升级后 |
| --- | ---: | ---: |
| `ParseEnvelope` | 14428 · 6553 · 40 | 13320 · 6553 · 40 |
| `VerifySignature` | 162979 · 17612 · 230 | 144531 · 17613 · 230 |
| `ValidateMemory` | 188937 · 17987 · 234 | 151179 · 18046 · 236 |

交替复测时，完整校验的耗时中位数高低顺序反转。五轮耗时范围分别为
134.4–809.5 µs 和 130.0–308.4 µs，两种测量方式下每次操作的分配字节数均接近。
这些结果无法证明延迟改善或退化。请在负载可控的目标设备上复测，再设定耗时预算。

## v1.3 发布周期的历史数据

### 实测环境与方法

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

### 其他路径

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
