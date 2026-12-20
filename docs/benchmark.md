# 对比基准

> 测试日期：2026-12-20（全部重跑；「Premium 单项探测」一节为 2026-12-17，本次没有重跑）。机器：2 核 arm64 Linux，所有工具依次运行、不并行。
> 全部转换在只有回环网卡的网络命名空间里完成（`unshare -rn`），样例里的主机、密码、密钥全是假的，没有任何订阅离开本机。
> 本文只在数字显示 submorph 更好的地方说它更好；持平和落后的地方单独列出（见「submorph 落后或持平的地方」）。

## 版本

| 项目 | 版本 / 提交 |
|---|---|
| submorph | 0.1.0，main `1b59d86` 的 release 构建（本次只改了 `bench/` 脚本和文档，没有改转换代码） |
| Sub-Store | 2.44.55，提交 `96e34c6`（上次 2.44.18；直接调用其 `proxy-utils` 的 parse / produce） |
| Sublink Worker | 2.5.0，提交 `1733088`（上次 2.4.2 之后的 `8091c6e`；直接调用其 ConfigBuilder，默认 balanced 规则） |
| subconverter（tindy2013） | v0.9.0 release 二进制（2026-12-20 查过，仍是最新 release） |
| subconverter（asdlokj1qpi233 活跃分支） | v0.9.9 release 二进制（仍是最新 release） |
| subconverter（MetaCubeX 分支） | v0.9.2 release 二进制（自报 v0.9.1-mihomo；仍是最新 release） |
| SubConverter-Extended（Aethersailor，asd 分支的衍生版） | v1.16.0 linux-arm64 release 二进制（构建提交 `dbee25f`），本次新加 |
| SubBoost | `@subboost/core` 0.1.0，提交 `fb4615c`（上次 `664a9c8`） |
| ConfigFlow | 提交 `00f5c189`（后端解析器 + Mihomo 节点转换）。上游最新提交 `7c6427ed` 把后端改写成 Go，原来的 Python 解析器已删除，运行器不能直接沿用，所以没有更新 |
| 内核 | Mihomo Meta v1.19.34；sing-box 1.12.12；sing-box 1.14.10（上次 1.14.4） |
| 运行环境 | Node.js v22.24.0，Python 3.12.16 |

## 样例和方法

样例在 `bench/samples/`（由 `bench/make_samples.py` 生成）：

| 文件 | 内容 |
|---|---|
| `full.yaml` / `full.json` | 17 个节点、6 个策略组、16 条规则（含规则集）、6 个 DNS 服务器、fake-ip 的完整 Clash 配置；JSON 是同一份 |
| `links.txt` / `links.b64` | 26 条分享链接（SS 各种写法、SSR、VMess、VLESS、Trojan、Hysteria、Hysteria2、TUIC、AnyTLS、WireGuard、SOCKS5、HTTPS）及其 Base64；`links.truth.json` 是标准答案 |
| `singbox.json` | sing-box 1.12 配置：11 个节点、2 个组、9 条规则、规则集、新格式 DNS |
| `messy.yaml` | 9 个应保留的「脏」节点（端口是字符串、类型大写、未知字段、重名、密码是数字、旧 ws-path、短 UUID、名字含制表符）和 2 个应拒绝/报告的节点（缺端口、未知类型）；`messy.truth.json` 是答案 |
| `errors/*` | 7 种坏输入：空文件、HTML 页、坏 YAML、坏 JSON、坏 Base64、无节点配置、坏 vmess 链接 |
| `large.yaml` / `large.b64` | 5000 个节点（另 2000 条规则），运行时生成，不入库 |

脚本：`bench/setup.sh` 准备竞品；`bench/run.py --phase run --mode offline` 运行；`bench/score.py` 打分，写出 `bench/out/score.md` 和 `score.json`；`bench/others.py` 做其他目标的小对比，写出 `bench/out/others.md` 和 `others.json`；`bench/clash_load.py` 做原版 Clash 加载，写出 `bench/out/clash.md`。

打分规则：

- **内核加载**：mihomo 目标用 `mihomo -t`；sing-box 目标用 1.12.12 和 1.14.10 的 `check`。整份配置加载失败时，再把每个节点单独加载，得出「可用节点数」。
- **节点和字段**：按名字（找不到再按服务器+端口+类型）把输出节点和标准答案配对，比较一组规范化字段（服务器、端口、凭据、加密、传输、路径、Host、TLS、SNI、ALPN、指纹、Reality、obfs、端口跳跃……）。客户端默认值（如 TUIC `udp_relay_mode: native`）省略不算丢。sing-box 目标不要求 SSR（sing-box 已移除 SSR）。
- **策略组/规则/DNS**：源配置里的组名、规则（条件+目标）、DNS 主机在输出里还剩多少，另外工具自己加了多少（来自它的模板）。
- **诊断**：每个丢掉的东西（节点、字段有变化的节点、组、规则、DNS 服务器），工具的输出信息里有没有点名它。只转节点的工具（Sub-Store、ConfigFlow）不计组/规则/DNS。
- **报错**：坏输入是否被拒绝，以及报错里是否出现说明问题的关键词（`errors.keywords.json`）。
- **速度和内存**：大样例每个工具跑 3 次，取时间中位数和最大峰值内存。进程类工具量整个进程（含 Node/Python 启动）；subconverter 系列量对已启动服务的一次 HTTP 请求，内存是服务进程峰值（每次重启服务）。这对 subconverter 系列略有利（不含启动时间）。

SubConverter-Extended 的接法和另外三个 subconverter 不同，原因都来自它自己的设计：

- 它只从自己的配置文件里读本地文件，`/sub` 请求里给本地路径会被当作不受信任的来源拒绝；而 clash 目标遇到 http(s) 订阅时不在服务端转换，而是写成一个 `proxy-providers`，留给 mihomo 运行时去拉。所以每个样例以 `data:` URL 内联传给它，它对所有目标都在服务端解析。
- 大样例超过它的请求长度上限，改由本机回环 HTTP 服务提供；clash 目标加 `list=true`（只输出节点列表），这是它对远程订阅做服务端转换的唯一方式。所以它的「large → mihomo」只是节点列表，不是完整配置。
- 它总要套一个外部配置，默认从 jsDelivr 拉 `Custom_Clash.ini`。这里用的是同一个文件的本地副本（2026-12-20 下载）。非 clash 目标在转换时还要下载并转换 7 个远程 `clash-domain` / `clash-classic` 规则集，离线做不到，所以这些目标用去掉这 7 行的副本（`config=` 参数）。

## 一、mihomo 和 sing-box 目标（完整基准）

### 1. 节点保留和字段正确率

单元格：保留节点 / 应有节点 · 已保留节点的字段正确率。

| 工具 | 目标 | full.yaml | full.json | links.txt | links.b64 | singbox.json | 合计 |
|---|---|---|---|---|---|---|---|
| **submorph** | mihomo | 17/17 · 100% | 17/17 · 100% | 26/26 · 100% | 26/26 · 100% | 11/11 · 100% | **97/97 · 100%** |
| **submorph** | sing-box | 17/17 · 100% | 17/17 · 100% | 25/25 · 100% | 25/25 · 100% | 11/11 · 100% | **95/95 · 100%** |
| Sub-Store | mihomo | 17/17 · 100% | 17/17 · 100% | 26/26 · 100% | 26/26 · 100% | 0/11 | 86/97 · 100% |
| Sub-Store | sing-box | 17/17 · 100% | 17/17 · 100% | 25/25 · 100% | 25/25 · 100% | 0/11 | 84/95 · 100% |
| Sublink Worker | mihomo | 13/17 · 99% | 13/17 · 99% | 22/26 · 94% | 22/26 · 94% | 1/11 · 100% | 71/97 · 96% |
| Sublink Worker | sing-box | 13/17 · 99% | 13/17 · 99% | 22/25 · 96% | 22/25 · 96% | 11/11 · 100% | 81/95 · 97% |
| subconverter tindy | mihomo | 11/17 · 100% | 11/17 · 100% | 13/26 · 92% | 13/26 · 92% | 0/11 | 48/97 · 96% |
| subconverter asd | mihomo | 16/17 · 99% | 16/17 · 99% | 21/26 · 95% | 21/26 · 95% | 0/11 | 74/97 · 97% |
| subconverter asd | sing-box | 16/17 · 95% | 16/17 · 95% | 20/25 · 93% | 20/25 · 93% | 0/11 | 72/95 · 94% |
| subconverter mcx | mihomo | 16/17 · 95% | 16/17 · 95% | 20/26 · 92% | 20/26 · 92% | 0/11 | 72/97 · 93% |
| subconverter mcx | sing-box | 16/17 · 88% | 16/17 · 87% | 19/25 · 82% | 19/25 · 82% | 0/11 | 70/95 · 85% |
| SubConverter-Extended | mihomo | 17/17 · 100% | 17/17 · 100% | 23/26 · 97% | 24/26 · 98% | 0/11 | 81/97 · 99% |
| SubConverter-Extended | sing-box | 16/17 · 99% | 16/17 · 99% | 24/25 · 99% | 24/25 · 99% | 11/11 · 99% | 91/95 · 99% |
| SubBoost | mihomo | 17/17 · 100% | 17/17 · 100% | 26/26 · 100% | 26/26 · 100% | 0/11 | 86/97 · 100% |
| ConfigFlow | mihomo | 17/17 · 100% | 0/17 | 11/26 · 68% | 0/26 | 0/11 | 28/97 · 88% |

和 2026-12-16 比：Sublink Worker 2.5.0 节点数不变，字段正确率 mihomo 95% → 96%、sing-box 93% → 97%（full.yaml → sing-box 从 93% 到 99%）。Sub-Store 2.44.55 和 SubBoost 新提交的数字不变。

结论：在 Clash YAML/JSON 和分享链接输入上，submorph 与 Sub-Store、SubBoost **持平**（都是 100%）；SubConverter-Extended 在 full.yaml / full.json → mihomo 上也是 17/17 · 100%，持平。合计领先来自 `singbox.json` 和分享链接：SubConverter-Extended 的 sing-box 目标也读得了 sing-box 配置（11/11），但分享链接和 Clash 输入各少 1 个节点（91/95 对 95/95）。对 subconverter 原来三个版本、Sublink Worker、ConfigFlow，submorph 在节点数和字段上都更好。

### 2. 内核加载

| 工具 | 目标 | 整份配置能加载（6 个内容样例） | 节点级可用（失败的配置逐个节点加载；sing-box 为两个内核合计） |
|---|---|---|---|
| **submorph** | mihomo | **6/6** | 107/107 |
| **submorph** | sing-box（1.12 和 1.14） | **6/6** | 208/208 |
| Sub-Store | mihomo | 5/6（messy 失败：缺端口节点原样写出） | 94/96 |
| Sub-Store | sing-box | 3/6（links 的 `mux` 值写成 "undefined"；messy 重复 tag） | 182/186 |
| Sublink Worker | mihomo | 2/6 | 78/81 |
| Sublink Worker | sing-box | 0/6（`dns.enable` 未知字段、HTTP 传输的 `path` 写成数组、DNS 缺解析器、密码写成数字） | 164/182 |
| subconverter tindy | mihomo | 4/6（2 个样例无输出） | 48/48 |
| subconverter asd | mihomo | 5/6（singbox.json 无输出） | 83/83 |
| subconverter asd | sing-box | 0/6（1.12：已删除的 geoip 规则；1.14：旧 fake-ip DNS） | 156/160 |
| subconverter mcx | mihomo | 4/6 | 72/72 |
| subconverter mcx | sing-box | 0/6（1.12：旧特殊 outbound；1.14：旧 fake-ip DNS） | 108/160 |
| SubConverter-Extended | mihomo | 4/6（singbox.json、messy 无输出） | 81/81 |
| SubConverter-Extended | sing-box | 0/6（1.14：6/6；1.12：0/6，`http_clients` 是 1.12 没有的字段） | 198/198 |
| SubBoost | mihomo | 4/6（messy 失败；singbox.json 无输出） | 95/96 |
| ConfigFlow | mihomo | 1/6（SS-2022 密钥被改坏等） | 35/43 |

和 2026-12-16 比：Sublink Worker 的 `plugin_opts` 类型错误已修好，sing-box 节点级可用从 140/182 升到 164/182，但整份配置仍是 0/6。其他竞品的整份加载数不变。

结论：submorph 是唯一 12 份输出全部被对应内核加载的工具。只看 sing-box 1.14，SubConverter-Extended 也是 6/6，与 submorph **持平**；它的输出面向 1.13 以后的版本，1.12 全部不加载。mihomo 目标上 Sub-Store（5/6）和 subconverter asd（5/6）接近。

### 3. 策略组、规则、DNS

单元格：保留 / 源配置（+工具自己加的）。

| 工具 | 样例 → 目标 | 策略组 | 规则 | DNS 服务器 | fake-ip |
|---|---|---|---|---|---|
| **submorph** | full.yaml → mihomo | 6/6 (+0) | 16/16 (+0) | 6/6 (+0) | 保留 |
| **submorph** | full.yaml → sing-box | 6/6 (+0) | 14/16 (+0) | 5/6 (+0) | 保留 |
| **submorph** | singbox.json → mihomo | 2/2 (+0) | 9/9 (+0) | 2/2 (+0) | 保留 |
| **submorph** | singbox.json → sing-box | 2/2 (+0) | 9/9 (+0) | 2/2 (+0) | 保留 |
| Sub-Store | 全部 | 0（设计上只转节点） | 0 | 0 | 否 |
| Sublink Worker | full.yaml → mihomo | 6/6 (+11) | 0/16 (+13) | 6/6 (+3) | 保留 |
| Sublink Worker | full.yaml → sing-box | 5/6 (+11) | 0/16 (+13) | 3/6 (+0) | 保留 |
| Sublink Worker | singbox.json → sing-box | 2/2 (+11) | 3/9 (+18) | 2/2 (+0) | 保留 |
| subconverter tindy | full.yaml → mihomo | 0/6 (+13) | 0/16 (+9617) | 0/6 | 否 |
| subconverter asd / mcx | full.yaml → mihomo | 0/6 (+13) | 0/16 (+10034) | 0/6 | 否 |
| subconverter asd / mcx | full.yaml → sing-box | 0/6 (+14) | 0/16 (+10020) | 3/6 (+1) | 保留 |
| SubConverter-Extended | full.yaml → mihomo | 0/6 (+35) | 0/16 (+45) | 0/6 | 否 |
| SubConverter-Extended | full.yaml → sing-box | 0/6 (+36) | 0/16 (+38) | 3/6 (+0) | 保留 |
| SubConverter-Extended | singbox.json → sing-box | 0/2 (+36) | 0/9 (+38) | 2/2 (+1) | 保留 |
| SubBoost | full.yaml → mihomo | 0/6 (+14) | 0/16 (+23) | 3/6 (+15) | 保留 |
| ConfigFlow | full.yaml → mihomo | 0/6（运行器只包了一个 PROXY 组） | 0/16 | 0/6 | 否 |

submorph 转 sing-box 少的 2 条规则和 1 个 DNS 服务器是 sing-box 表达不了的：`ads` 是 mihomo 二进制 .mrs 规则集（无已知 sing-box 版本）、`telegram-ip` 是 Clash YAML 列表（可用 `--provider` 内联）、DNS `fallback`（sing-box 没有 fallback）。三者都有诊断。

结论：保留用户自己的组/规则/DNS，submorph 明显更好；唯一持平的是 Sublink Worker 在 full.yaml → mihomo 上的策略组（6/6）和 DNS（6/6），但它把 16 条规则全部换成了自己的 13 条模板规则。SubConverter-Extended 和其他 subconverter 一样，用自己的模板（这里是 `Custom_Clash.ini`）替换源配置的组和规则。

### 4. 丢失项的诊断

| 工具 | 目标 | 丢失项 | 输出信息里点名的 |
|---|---|---|---|
| **submorph** | mihomo | 0 | — |
| **submorph** | sing-box | 6 | **6** |
| Sub-Store | mihomo / sing-box | 11 / 11 | 0 / 0 |
| Sublink Worker | mihomo / sing-box | 79 / 70 | 0 / 0 |
| subconverter tindy | mihomo | 111 | 0 |
| subconverter asd | mihomo / sing-box | 89 / 89 | 0 / 0 |
| subconverter mcx | mihomo / sing-box | 101 / 109 | 0 / 0 |
| SubConverter-Extended | mihomo / sing-box | 80 / 70 | 0 / 0 |
| SubBoost | mihomo | 61 | 0（脚本算出 1：丢掉的规则值 `22` 碰巧出现在 stderr 的耗时数字里，不是点名） |
| ConfigFlow | mihomo | 79 | 0 |

判断方式是启发式的：丢失项的名字（节点名、组名、规则值、DNS 主机，或 DNS 所在的键名）出现在工具的 stderr 里就算点名。结论：只有 submorph 对丢失项一个一个说明。

### 5. 输入容错（messy.yaml）

| 工具 | 目标 | 应保留的保留了 | 无效项处理正确 | 输出能加载 |
|---|---|---|---|---|
| **submorph** | mihomo / sing-box | **9/9 / 9/9** | **2/2 / 2/2** | **是 / 是** |
| Sub-Store | mihomo / sing-box | 8/9 / 8/9 | 0/2 / 1/2 | 否 / 否 |
| Sublink Worker | mihomo / sing-box | 9/9 / 9/9 | 1/2 / 1/2 | 否 / 否 |
| subconverter tindy | mihomo | 0/9（无输出） | 2/2 | 无输出 |
| subconverter asd | mihomo / sing-box | 8/9 / 8/9 | 2/2 / 2/2 | 是 / 否 |
| subconverter mcx | mihomo / sing-box | 0/9（无输出） / 8/9 | 2/2 / 2/2 | 无输出 / 否 |
| SubConverter-Extended | mihomo / sing-box | 0/9（无输出） / 8/9 | 2/2 / 2/2 | 无输出 / 否（只有 1.14 能加载） |
| SubBoost | mihomo | 9/9 | 1/2 | 否 |
| ConfigFlow | mihomo | 9/9 | 0/2 | 否 |

结论：只有 submorph 三项全对。Sublink Worker、SubBoost、ConfigFlow 在「应保留」上与 submorph 持平。

### 6. 坏输入的报错

7 个坏输入中「拒绝且报错说清了问题」的个数：

| 工具 | 清楚拒绝 | 备注 |
|---|---|---|
| **submorph**（两个目标） | **7/7** | |
| subconverter（tindy / asd / mcx） | 3/7 | 其余拒绝但信息不相关或没有信息 |
| SubBoost | 3/7 | |
| ConfigFlow | 1/7 | |
| SubConverter-Extended | 0/7 | 7 个都拒绝，但信息都是同一句「未找到有效的代理节点或远程资源」 |
| Sublink Worker | 0/7 | 7 个坏输入都输出了配置（2.4.2 时是 1/7、5 个输出配置；2.5.0 改为跳过坏链接继续） |
| Sub-Store | 0/7 | 7 个都输出了空配置；这是库调用的行为，Sub-Store 应用界面可能另有提示，本测试未覆盖 |

### 7. 速度和峰值内存（5000 节点，3 次中位数）

| 工具 | large.yaml → mihomo | large.yaml → sing-box | large.b64 → mihomo | large.b64 → sing-box |
|---|---|---|---|---|
| **submorph** | **0.09 s / 26 MB** | **0.16 s / 29 MB** | **0.06 s / 20 MB** | **0.09 s / 23 MB** |
| Sub-Store | 1.35 s / 150 MB | 1.38 s / 156 MB | 0.51 s / 64 MB | 0.55 s / 72 MB |
| Sublink Worker | 23.53 s / 71 MB | 70.35 s / 74 MB | 23.50 s / 91 MB | 48.14 s / 92 MB |
| subconverter tindy | 0.86 s / 78 MB（只输出 3000 个节点） | — | 0.55 s / 59 MB（3000 个） | — |
| subconverter asd | 2.00 s / 110 MB | 1.20 s / 110 MB | 1.67 s / 107 MB | 0.87 s / 46 MB |
| subconverter mcx | 1.45 s / 111 MB | 1.17 s / 111 MB | 1.05 s / 107 MB | 0.78 s / 46 MB |
| SubConverter-Extended | 0.25 s / 83 MB（只是节点列表） | 0.48 s / 148 MB | 0.23 s / 68 MB（只是节点列表） | 0.20 s / 65 MB |
| SubBoost | 0.67 s / 111 MB | — | 0.50 s / 76 MB | — |
| ConfigFlow | 3.74 s / 104 MB | — | 失败（Base64 解析出 0 个节点） | — |

上次（2026-12-16）submorph 的 large.yaml → mihomo 是 0.19 s / 26 MB，本次 0.09 s / 26 MB（另外单独跑 5 次，0.08 到 0.09 s）。Sub-Store 2.44.55 比 2.44.18 快（large.yaml → mihomo 3.75 s / 220 MB → 1.35 s / 150 MB）。

结论：所有组合里 submorph 最快、内存最小。最接近的是 SubConverter-Extended（large.b64 → sing-box 0.20 s / 65 MB，约为 submorph 的 2.2 倍时间、2.8 倍内存；它的 mihomo 两格只输出节点列表，不能直接比），其次是 SubBoost（large.b64 → mihomo 0.50 s）。注意进程类竞品的时间包含 Node/Python 启动，subconverter 系列不含启动；SubConverter-Extended 的时间还包含从本机回环服务取样例。

### 8. 完全本地

这次只做了离线运行，上面所有结果都来自只有回环网卡的命名空间。没有做联网对照，所以无法说哪个竞品「联网时会更好」。SubConverter-Extended 按出厂设置需要联网（默认外部配置在 jsDelivr 上；非 clash 目标转换时要下载规则集），这里改用本地副本才能离线运行，见「样例和方法」。

## 二、其他目标（小对比）

工具：submorph、Sub-Store（surge、surfboard、qx、loon、clash、stash、shadowrocket、egern）、subconverter 三个版本和 SubConverter-Extended（surge `ver=4`、surfboard、quanx、loon、clash）。样例：full.yaml（17 个节点）、links.txt（26 个节点）。

单元格：输出里的节点数 / 用 submorph 自己的 Surge、Loon、Quantumult X、Clash 解析器读回后剩下的节点数 · 读回后转成的 mihomo 配置能否被 mihomo 加载（clash 目标另外直接用 mihomo 加载原输出）。Shadowrocket 和 Egern 在 submorph 里没有输入解析器，只数节点。Sub-Store 的 Surge/Loon/QX 等生成器只输出节点行，读回前加上 `[Proxy]` 或 `[server_local]` 段头。

**没有在任何客户端应用（Surge、Surfboard、Quantumult X、Loon、Stash、Shadowrocket、Egern）里做加载测试**，这些都是 iOS/macOS/Android 应用，本机无法运行。原版 Clash 见「三、原版 Clash」。

full.yaml：

| 工具 | surge | surfboard | quantumultx | loon | clash | stash | shadowrocket | egern |
|---|---|---|---|---|---|---|---|---|
| submorph | 12 / 12 · ok | 11 / 11 · ok | 11 / 11 · ok | 13 / 13 · ok | 10 / 10 · ok · 直接 ok | 17 / 17 · ok | 16 | 15 |
| Sub-Store | 11 / 11 · ok | 10 / 10 · ok | 11 / 11 · ok | 13 / 13 · ok | 11 / 11 · ok · 直接 ok | 17 / 17 · ok | 17 | 15 |
| subconverter tindy | 7 / 7 · ok | 7 / 7 · ok | 10 / 10 · ok | 7 / 7 · ok | 11 / 11 · ok · 直接 ok | — | — | — |
| subconverter asd | 8 / 8 · ok | 7 / 7 · ok | 12 / 12 · ok | 9 / 9 · ok | 16 / 16 · ok · 直接 ok | — | — | — |
| subconverter mcx | 9 / 8 · ok | 7 / 7 · ok | 10 / 10 · ok | 8 / 8 · ok | 16 / 16 · ok · 直接 ok | — | — | — |
| SubConverter-Extended | 9 / 9 · ok | 7 / 7 · ok | 9 / 9 · ok | 10 / 10 · ok | 17 / 17 · ok · 直接 ok | — | — | — |

links.txt：

| 工具 | surge | surfboard | quantumultx | loon | clash | stash | shadowrocket | egern |
|---|---|---|---|---|---|---|---|---|
| submorph | 19 / 19 · ok | 18 / 18 · ok | 18 / 18 · ok | 21 / 21 · ok | 16 / 16 · ok · 直接 ok | 25 / 25 · ok | 25 | 21 |
| Sub-Store | 18 / 18 · ok | 18 / 18 · ok | 18 / 18 · ok | 20 / 20 · ok | 18 / 18 · ok · 直接 ok | 25 / 25 · ok | 26 | 22 |
| subconverter tindy | 9 / 9 · ok | 9 / 9 · ok | 13 / 13 · ok | 10 / 10 · ok | 13 / 13 · ok · 直接 ok | — | — | — |
| subconverter asd | 11 / 11 · ok | 9 / 9 · ok | 16 / 16 · ok | 13 / 13 · ok | 21 / 21 · ok · 直接 ok | — | — | — |
| subconverter mcx | 12 / 10 · ok | 9 / 9 · ok | 13 / 13 · ok | 12 / 12 · ok | 20 / 20 · ok · 直接 ok | — | — | — |
| SubConverter-Extended | 15 / 15 · ok | 12 / 12 · ok | 15 / 15 · ok | 16 / 16 · ok | 23 / 23 · ok · 直接 ok | — | — | — |

怎么读这两张表：

- **读回**：2026-12-16 发现的 submorph 输入解析器 bug 修好后（见文末），所有输出读回后都能被 mihomo 加载。唯一读回变少的是 subconverter mcx 的 Surge 输出（9 / 8、12 / 10）：它把 Hysteria2 节点写成 `hysteria` 类型、密码写坏（`password=fakepassl=`），submorph 拒绝这些行并报告（Surge 没有 Hysteria v1）。
- **节点数**：submorph 丢掉的每个节点都有诊断说明原因；Sub-Store 和 subconverter 系列丢节点时 stderr 里不点名。
- submorph 节点数更多：Surge（12 对 11/7/8/9/9；19 对 18/9/11/12/15）、Surfboard full.yaml（11 对 10/7）、Loon links.txt（21 对 20/10/13/12/16）。
- 持平：Surfboard links.txt 与 Sub-Store 都是 18；Loon full.yaml 与 Sub-Store 都是 13（Sub-Store 2.44.18 时是 11）；Quantumult X 与 Sub-Store 都是 11 / 18；Stash 都是 17 / 25；Egern full.yaml 都是 15。
- Quantumult X full.yaml 少于 subconverter asd（11 对 12）：asd 的 12 个里有 3 个（VMess gRPC、VMess H2、Trojan gRPC）被去掉了传输层，只剩 `obfs=over-tls` / `over-tls=true`，连不上服务器（Quantumult X 的 sample.conf 里没有 grpc / h2 写法，submorph 因此丢弃并报告这 3 个）（2026-12-17 复查输出确认）。
- Egern links.txt 少于 Sub-Store（21 对 22）：Sub-Store 多写了 SSR（`shadowsocksr`）和 VLESS HTTPUpgrade（`http_upgrade_tls` 传输），少写了 VMess gRPC。2026-12-20 查 Egern 文档（egernapp.com/docs/configuration/proxies），没有这两种写法，有 gRPC；submorph 按文档丢弃前两个并报告、保留 VMess gRPC。Sub-Store 的写法在 Egern 里能否加载，本测试无法验证。
- Clash 目标节点数更少（10 对 Sub-Store 11、subconverter asd/mcx 16、SubConverter-Extended 17；16 对 18、21、20、23）：submorph 的 clash 目标面向原版 Clash / Premium，丢掉它没有的协议并逐个报告；竞品照样写出。在原版内核里的结果见「三、原版 Clash」：竞品多写的正是原版 Clash 拒绝的节点，它们的整份配置因此加载失败。
- Shadowrocket 少 1 个（16 对 17，25 对 26）：submorph 因 Shadowrocket 配置文件里 SSH/SSR 写法无文档而丢弃并报告。但 Sub-Store 的 Shadowrocket 输出不是 Shadowrocket 的 `.conf`，而是一份 Clash YAML 的 `proxies:` 列表（2026-12-20 再次确认），所以这两个数不是同一种输出，不能直接比。

## 三、原版 Clash：Clash Premium 可加载

内核：Clash Premium 2023.08.17 和开源 Clash v1.18.0（两者的最后一个版本），用 `-t` 测试配置。submorph 和竞品版本同上表；Sublink Worker 只有一个按 mihomo 字段写的 Clash 生成器，用 `clash/v1.18.0` 的 UA 调用（只把规则集从 MRS 换成 YAML）；SubConverter-Extended 只有面向 mihomo 的 clash 目标，照样调用。规则提供者和代理提供者的 URL 都换成本机回环服务器，按扩展名返回一份格式正确的小列表，所以只测配置本身，不测真实规则列表的内容。脚本：`bench/clash_load.py`。

单元格：输出里的节点数 · 整份配置能否被 Clash Premium 加载 · 单独放进一份只有 `MATCH,DIRECT` 的配置时 Premium 接受的节点数（整份失败的配置里仍可能有能用的节点）。

| 工具 | full.yaml | full.json | links.txt | links.b64 | singbox.json | messy.yaml | Premium 整份加载 | 单独可加载节点（合计） |
|---|---|---|---|---|---|---|---|---|
| **submorph** | 10 · ok · 10 | 10 · ok · 10 | 16 · ok · 16 | 16 · ok · 16 | 6 · ok · 6 | 8 · ok · 8 | **6/6** | **66/66** |
| Sub-Store | 11 · FAIL · 10 | 11 · FAIL · 10 | 18 · FAIL · 16 | 18 · FAIL · 16 | 0 · ok · 0 | 9 · FAIL · 7 | 1/6（唯一通过的一份没有节点） | 59/67 |
| subconverter tindy | 11 · FAIL · 10 | 11 · FAIL · 10 | 13 · ok · 13 | 13 · ok · 13 | 无输出 | 7 · ok · 7 | 3/6 | 53/55 |
| subconverter asd | 16 · FAIL · 10 | 16 · FAIL · 10 | 21 · FAIL · 13 | 21 · FAIL · 13 | 无输出 | 9 · FAIL · 7 | 0/6 | 53/83 |
| subconverter mcx | 16 · FAIL · 10 | 16 · FAIL · 10 | 20 · FAIL · 13 | 20 · FAIL · 13 | 无输出 | 8 · FAIL · 7 | 0/6 | 53/80 |
| SubConverter-Extended | 17 · FAIL · 10 | 17 · FAIL · 10 | 23 · FAIL · 13 | 24 · FAIL · 14 | 无输出 | 无输出 | 0/6 | 47/81 |
| Sublink Worker | 13 · FAIL · 7 | 13 · FAIL · 7 | 22 · FAIL · 12 | 22 · FAIL · 12 | 10 · FAIL · 4 | 10 · FAIL · 8 | 0/6 | 50/90 |

竞品整份失败的第一个错误：Sub-Store `unsupport proxy type: vless`（messy.yaml：`key 'port' missing`）；subconverter 系列（含 SubConverter-Extended）`cipher not supported`（SS-2022）、`unsupport proxy type: vless` / `mieru`；Sublink Worker `yaml: unmarshal errors ... cannot unmarshal !!seq into string`（singbox.json：`bind address parse error`）。

- 每个样例上，submorph 单独可加载的节点数都不少于任何竞品，而且它输出的每个节点都能加载。竞品多出、被 Premium 单独拒绝的节点是 VLESS、Hysteria / Hysteria2、TUIC、AnyTLS、mieru、SS-2022，以及写坏的节点（Sublink Worker 把 `plugin-opts` 写成字符串、端口写成 `NaN`、类型写成 `socks`、SS-2022 节点里写出 YAML 不允许的控制字符；Sub-Store 漏掉 `port`）。
- 「单独可加载」只说明 Premium 接受这个节点的类型和取值，不说明能连上：Premium 不认识的字段直接忽略（例如被去掉传输层的 VMess gRPC 照样「可加载」），密钥等也要到连接时才检查。
- 开源 Clash v1.18.0：submorph 只有 messy.yaml 1/6 通过，其余 5 份因为用了 Premium 才有的功能（规则提供者 / RULE-SET、TUN、WireGuard）被拒；submorph 对此给出一条诊断（「需要 Clash Premium 内核」）。竞品在 v1.18.0 上：Sub-Store 1/6（没有节点的那一份）、subconverter tindy 3/6、asd 0/6、mcx 0/6、SubConverter-Extended 0/6、Sublink Worker 0/6。所以在 v1.18.0 上 submorph 与 Sub-Store 持平、少于 subconverter tindy。

### Premium 单项探测（2026-12-17，本次未重跑）

`bench/clash_probe.py` 用 129 份最小配置一项一项测 Premium 和 v1.18.0（代理类型、SS 加密方式和插件、VMess / Trojan 传输层、规则类型、DNS 服务器写法和字段、TUN stack、策略组、规则提供者、mode），并对照 submorph `-t clash` 是保留还是丢弃并报告。Premium 接受 86 项。修复后，没有「Premium 接受、submorph 却丢弃」的项，submorph 对每份探测配置的输出都能被 Premium 加载。

当时据此修复（各有测试，`tests/target_clash.rs`）：

- WireGuard：Premium 支持（v1.18.0 不支持）。现在保留，只写 Premium 的字段（`ip`、`ipv6`、`private-key`、`public-key`、`preshared-key`、`mtu`、`dns`、`remote-dns-resolve`、`udp`），一个 peer；多 peer 只保留第一个、`reserved`、`persistent-keepalive`、非全局的 `allowed-ips` 丢弃并报告；AmneziaWG 节点整个丢弃并报告。
- `IN-PORT` 规则写成原版 Clash 的 `INBOUND-PORT`（Premium 和 v1.18.0 都接受，只接受单个端口）；Clash 输入里的 `INBOUND-PORT` 也能读入。
- SS 加密方式 `dummy`（不加密）现在保留；`none` / `plain`（两个内核都拒绝）写成 `dummy` 并报告。

`-t` 的局限：Premium 不检查 SS 插件名、传输层名、TUN stack、DNS 主机名（对照组里 `plugin: bogus`、`network: bogus`、`stack: bogus` 都能加载），所以这几类上 Premium 的「接受」不算证据，submorph 继续按文档丢弃 shadow-tls / restls / gost-plugin、VMess httpupgrade、Trojan h2、`lwip` / `mixed` stack 并报告。`system` DNS、`geosite:` 开头的 nameserver-policy 和 fake-ip-filter 会被 Premium 当成普通主机名 / 域名读入，实际不起作用，submorph 也继续丢弃并报告。字段名以 Premium 二进制里的结构体标签（`proxy:"..."`）为准。

## submorph 落后或持平的地方（汇总）

- 节点/字段：Clash YAML 和分享链接输入上与 Sub-Store、SubBoost 持平（100%）；SubConverter-Extended 在 full.yaml / full.json → mihomo 上也是 17/17 · 100%。
- 内核加载：只看 sing-box 1.14，SubConverter-Extended 也是 6/6（它的输出 1.12 不加载）；mihomo 目标上 subconverter asd 和 Sub-Store 只差一份（5/6 对 6/6）。
- 策略组/DNS：Sublink Worker 在 full.yaml → mihomo 上组和 DNS 也是全保留。
- 输入容错：「应保留」一项 Sublink Worker、SubBoost、ConfigFlow 同为 9/9。
- 原版 Clash v1.18.0：submorph 1/6，与 Sub-Store 持平，少于 subconverter tindy 的 3/6（submorph 的输出用了 Premium 才有的功能，并有诊断说明）。
- 其他目标：
  - Egern links.txt 比 Sub-Store 少 1 个（21 对 22；Sub-Store 多写的 SSR 和 VLESS HTTPUpgrade 在 Egern 文档里没有，见上）。
  - Shadowrocket 比 Sub-Store 少 1 个（但 Sub-Store 输出的是 Clash YAML 节点列表，不是 `.conf`，见上）。
  - 与 Sub-Store 持平：Quantumult X、Stash、Egern full.yaml、Loon full.yaml（13）、Surfboard links.txt（18）。
  - Quantumult X full.yaml 少于 subconverter asd（11 对 12，但 asd 的 12 个里有 3 个传输层被去掉、连不上）。
  - Clash 目标节点数少于竞品，但在 Clash Premium 里整份能加载的只有 submorph（见「三、原版 Clash」）。

## 2026-12-16 发现的 submorph bug（已修复）

> 以下 4 个问题在 2026-12-16 的基准里发现，已在 main 上修复，各配一个回归测试（`tests/regression.rs`）。本文的数据（2026-12-20）是修复后重跑的：「二、其他目标」里 submorph 读回竞品输出不再出错。本次重跑没有发现新的 submorph bug。

1. **带 `bypass-tun` 的 Surge 配置被认成 Loon，SS 节点被读坏且无诊断。** subconverter 的默认 Surge 模板就有这个键。最小复现：

   ```
   [General]
   bypass-tun = 192.168.0.0/16

   [Proxy]
   A = ss, 203.0.113.1, 8388, encrypt-method=aes-256-gcm, password=fakepass

   [Proxy Group]
   P = select, A

   [Rule]
   FINAL,P
   ```

   `submorph -t mihomo` 输出 `cipher: encrypt-method=aes-256-gcm, password: password=fakepass`，mihomo 拒绝加载。两个问题：Surge 检测把 `bypass-tun` 当成 Loon 专有键（Surge 旧版也有这个键）；Loon 解析器把 `key=value` 当成位置参数（加密方式、密码）直接收下，没有报错。只有 `[Proxy]` 段的 Surge 节点列表（Sub-Store 的 Surge 输出、Surge 的 policy-path 文件）也会被认成 Loon（本次 Sub-Store 的 Surge 输出读回时就是这样），出现同样的问题。

2. **Surge/Surfboard 的 `DIRECT = direct` 被当成节点。** subconverter 的 Surfboard 和 Surge 输出都在 `[Proxy]` 里写这一行。最小复现：

   ```
   [Proxy]
   DIRECT = direct
   A = ss, 203.0.113.1, 8388, encrypt-method=aes-256-gcm, password=fakepass

   [Proxy Group]
   P = select, A, DIRECT

   [Rule]
   FINAL,P
   ```

   转 mihomo 后多出一个名叫 `DIRECT` 的代理，mihomo 报 `proxy DIRECT is the duplicate name`。（这个复现同时触发 bug 1 的 SS 字段问题，两者独立。）

3. **Clash 输入读到 Stash 写法的 Hysteria 速率（`up-speed` / `down-speed`）时原样透传。** 最小复现：

   ```yaml
   proxies:
     - {name: H, type: hysteria, server: 203.0.113.9, port: 443, auth-str: fakeauth, up-speed: 50, down-speed: 200, protocol: udp, sni: h.example.com}
   ```

   `submorph -t mihomo` 输出仍是 `up-speed` / `down-speed`，没有 `up` / `down`，mihomo 报 `unset fields: down, up`，没有诊断。这就是 links.txt → stash 读回后加载失败的原因（submorph 和 Sub-Store 的 Stash 输出都受影响；两者的 Stash 输出本身按 Stash 文档写 `up-speed` 是对的）。

4. **（待确认）Loon VMess 的加密方式 `chacha20-ietf-poly1305` 原样传给 mihomo。** subconverter 的 Loon 输出这样写，mihomo 的 VMess 只认 `chacha20-poly1305`，加载失败。是否应在输入时规范化，要先对照 Loon 文档确认 Loon 接受的拼写。

## 未完成

- 没有做联网对照运行（`bench/run.py` 默认的 online 阶段），「完全本地」只有离线数据。
- 其他目标没有在客户端应用里加载（原版 Clash 除外，见第三节）；Shadowrocket、Egern 没有读回检查（submorph 无对应解析器）。
- 原版 Clash 只测了加载（`-t`），没有测节点能否真正连上；TUN stack `lwip` / `mixed`、SS 插件和传输层名 Premium 在 `-t` 时不检查，无法用这种方法验证。`bench/clash_probe.py` 本次没有重跑。
- SubConverter-Extended 只按出厂外部配置的本地副本测试，没有测它的其他外部配置；它的 mihomo 大样例只测了节点列表（`list=true`）。
- ConfigFlow 停在 `00f5c189`（上游已改写成 Go 后端）。
- 诊断维度是按名字匹配的启发式，可能把只提到名字但没说清原因的信息也算作点名（本次 SubBoost 的 1 次就是这样，见第 4 节）。

## 复现

```sh
export CONVERTERS=/path/to/converters          # 竞品源码和 bin/（内核、subconverter 系列）
export KERNELS=/path/to/kernels                # 可选：sing-box-1.12.12、sing-box（1.14.x）、mihomo、mihomo-geo/；默认 $CONVERTERS/bin
export SUBMORPH=/path/to/target/release/submorph
bench/setup.sh
python3 bench/make_samples.py                   # 生成 large.yaml / large.b64
unshare -rn -- python3 bench/run.py --phase run --mode offline --lo-up
python3 bench/score.py                          # -> bench/out/score.md, score.json
unshare -rn -- python3 bench/others.py --lo-up  # -> bench/out/others.md, others.json
export CLASHBIN=/path/to/clashbin               # premium、clash（v1.18.0）和 Country.mmdb
python3 bench/clash_load.py                     # -> bench/out/clash.md, clash.json（自己进入 unshare -rn）
python3 bench/clash_probe.py                    # -> bench/out/clash_probe.md, clash_probe.json
```

`CONVERTERS` 默认是仓库上一级目录旁边的 `converters`；仓库在别处（例如 git worktree）时必须显式设置，否则 Node/Python 竞品会因找不到依赖而全部失败。SubConverter-Extended 放在 `$CONVERTERS/bin/sc-ext/SubConverter-Extended`（release 包解压后的目录）；`setup.sh` 第一次运行时会下载它的默认外部配置 `Custom_Clash.ini` 到 `$CONVERTERS/bin/sc-ext/`，之后离线使用。
