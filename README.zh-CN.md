<div align="center">

<a href="https://submorph.juwanh.com">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img src="docs/images/logo.svg" alt="submorph" width="300">
  </picture>
</a>

<p><strong>在 13 种客户端之间转换代理订阅，配置原样保留。<br>转不过去的内容，都会写明原因。</strong></p>

<p>
  <a href="https://github.com/Juwan-Hwang/submorph/actions/workflows/ci.yml"><img src="https://github.com/Juwan-Hwang/submorph/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Juwan-Hwang/submorph/actions/workflows/kernels.yml"><img src="https://github.com/Juwan-Hwang/submorph/actions/workflows/kernels.yml/badge.svg" alt="Kernels"></a>
  <a href="https://crates.io/crates/submorph"><img src="https://img.shields.io/crates/v/submorph" alt="crates.io"></a>
  <a href="https://docs.rs/submorph"><img src="https://img.shields.io/docsrs/submorph" alt="docs.rs"></a>
  <a href="https://www.npmjs.com/package/submorph"><img src="https://img.shields.io/npm/v/submorph" alt="npm"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2f6feb" alt="MIT 许可证"></a>
  <a href="https://submorph.juwanh.com"><img src="https://img.shields.io/badge/%E7%BD%91%E9%A1%B5%E7%89%88-submorph.juwanh.com-bf3f0b" alt="网页版"></a>
</p>

<p>
  <a href="https://submorph.juwanh.com"><b>网站</b></a>
  &nbsp;·&nbsp;
  <a href="#文档"><b>文档</b></a>
  &nbsp;·&nbsp;
  <a href="deploy/README.md"><b>自行部署</b></a>
  &nbsp;·&nbsp;
  <a href="README.md">English</a> | <b>简体中文</b>
</p>

<br>

<a href="https://submorph.juwanh.com">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/web-app-zh-dark.webp">
    <img src="docs/images/web-app-zh-light.webp" alt="submorph 网页版：左侧是订阅内容，中间是各客户端可用的节点数，右侧是转换好的 mihomo 配置" width="100%">
  </picture>
</a>

</div>

<br>

submorph 读取常见格式的代理订阅，转换成另一个客户端的配置。它不套用模板，而是保留**你自己的**策略组、规则和 DNS；目标客户端表达不了的节点、字段、策略组或规则，都会点名报告，不会悄悄消失。同一套 Rust 引擎可以在命令行里运行，也可以编译成 WebAssembly 在浏览器里运行，或者作为一个小型服务器自行部署。

## 特点

<table>
<tr>
<td width="33%" valign="top">

**保留原配置，不套模板**<br>
策略组、规则、规则集、DNS 和 fake-ip 按原样转过去，不会被换成一套通用规则。

</td>
<td width="33%" valign="top">

**丢了什么，都有记录**<br>
每个被丢弃、近似处理或修复的条目都有一条诊断。加上 `--strict`，只要有内容被丢弃，就以退出码 2 结束。

</td>
<td width="33%" valign="top">

**在真实内核里验证**<br>
CI 把输出放进 sing-box、Xray、mihomo 和 Clash Premium 加载，内核发布新版本后也会随之检查。

</td>
</tr>
<tr>
<td width="33%" valign="top">

**一套引擎，13 种客户端**<br>
mihomo、sing-box、Xray、Clash、Stash、Surge、Surfboard、Quantumult X、Loon、Shadowrocket、Egern、V2Ray 和纯链接。

</td>
<td width="33%" valign="top">

**默认在本地转换**<br>
网页版在浏览器里转换，命令行在本机转换。只有需要客户端自动更新的订阅链接时，才需要自己的服务器。

</td>
<td width="33%" valign="top">

**速度快，占用少**<br>
5000 个节点转 mihomo 用时 0.09 秒，峰值内存 26 MB，是对比基准里所有工具中最快的。

</td>
</tr>
</table>

## 与同类工具对比

数据来自[离线对比基准](docs/benchmark.md)（2026 年 12 月，2 核 arm64，样例中的主机和密钥都是假的，全程断网）<sup>[1]</sup>。

| | **submorph** | Sub-Store | Sublink Worker | subconverter<sup>[2]</sup> | SubConverter-Extended | SubBoost |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| 保留的节点 → mihomo | **97/97** | 86/97 | 71/97 | 74/97 | 81/97 | 86/97 |
| 保留的节点 → sing-box | **95/95** | 84/95 | 81/95 | 72/95 | 91/95 | — |
| 能被 mihomo 加载 | **6/6** | 5/6 | 2/6 | 5/6 | 4/6 | 4/6 |
| 能被 sing-box 1.12 和 1.14 加载 | **6/6** | 3/6 | 0/6 | 0/6 | 0/6<sup>[3]</sup> | — |
| 能被 Clash Premium 加载 | **6/6** | 1/6 | 0/6 | 0/6 | 0/6 | — |
| 保留原有规则（`full.yaml` 的 16 条） | **16/16** | 只转节点 | 0/16 | 0/16 | 0/16 | 0/16 |
| 丢失项被点名（点名 / 丢失） | **6 / 6** | 0 / 22 | 0 / 149 | 0 / 178 | 0 / 150 | 0 / 61 |
| 坏输入被拒绝并说明原因 | **7/7** | 0/7 | 0/7 | 3/7 | 0/7 | 3/7 |
| 用时：5000 个节点 → mihomo | **0.09 s** | 1.35 s | 23.53 s | 2.00 s | 0.25 s<sup>[4]</sup> | 0.67 s |
| 峰值内存：同一次运行 | **26 MB** | 150 MB | 71 MB | 110 MB | 83 MB<sup>[4]</sup> | 111 MB |

持平的地方照实说：在 Clash YAML / JSON 和分享链接输入上，Sub-Store 和 SubBoost 同样保留了 100% 的节点，字段也全部正确；submorph 对它们在节点数上的领先只来自 sing-box JSON 输入，这两个工具读不了这种格式。SubConverter-Extended 在 Clash YAML / JSON → mihomo 上也保留了 17/17 个节点、字段全部正确，它的 sing-box 输出在 sing-box 1.14 上和 submorph 一样 6/6 能加载。Sublink Worker 也完整保留了 `full.yaml` 的 6 个策略组和 6 个 DNS 服务器（但把 16 条规则换成了它自己的 13 条）。

<sub>
[1] 测试日期 2026-12-20。版本：Sub-Store 2.44.55、Sublink Worker 2.5.0、subconverter v0.9.9、SubConverter-Extended v1.16.0、SubBoost <code>@subboost/core</code> 0.1.0、mihomo v1.19.34、sing-box 1.12.12 和 1.14.10、Clash Premium 2023.08.17。节点数统计 5 个样例，加载检查 6 个样例。「—」表示该工具没有这个目标，或这一项没有测。Node / Python 工具的用时包含进程启动，subconverter 系列不包含（以已启动的服务方式测量）。上一次（2026-12-16）基准发现了 submorph 输入解析器的 4 个 bug，已经修复，上面的数据是修复后重跑的。完整方法、全部样例以及 submorph 落后的地方，见 <a href="docs/benchmark.md">docs/benchmark.md</a>。<br>
[2] 指仍在维护的 asdlokj1qpi233 分支。tindy2013 原版和 MetaCubeX 分支的得分更低，详见基准文档。<br>
[3] 它写出了 sing-box 1.12 不认识的字段；只用 sing-box 1.14 时 6 份都能加载。<br>
[4] 只是节点列表（<code>list=true</code>）：它的 Clash 目标把远程订阅写成 <code>proxy-providers</code>，不在服务端转换，而 5000 个节点的文件太大，不能内联传入。
</sub>

## 支持的格式

**输入**，自动识别：

- Clash / mihomo 的 YAML 和 JSON
- sing-box JSON，包括旧版 `geoip` / `geosite` 规则和旧 DNS 格式
- Surge 和 Surfboard 配置
- Quantumult X 配置和 `[server_local]` 节点列表
- Loon 配置和节点列表
- 分享链接：`ss`、`ssr`、`vmess`、`vless`、`trojan`、`hysteria`、`hysteria2` / `hy2`、`tuic`、`anytls`、`naive+https` / `naive+quic`、`wireguard`、`socks`、`http(s)`
- Base64 订阅，最多嵌套三层

可以同时给多个输入：以第一个的策略组、规则和 DNS 为准，其余的只添加节点和代理集合。已经有的节点（协议、服务器、端口、凭据相同，传输层路径或 gRPC 服务名也相同，名字不论）只保留一个：它缺的设置从另一个输入补上；不同格式的输入把某项设置写得不一样时，两种写法都保留，每个目标用自己格式的那一种（sing-box 用 sing-box JSON 的写法，mihomo、Clash、Stash 用 YAML 的写法，Xray 和 v2ray 用分享链接的写法）。mihomo 输出把其余写法放在 `x-variants`（以及 `x-origin`）里，mihomo 会忽略，submorph 能读回，所以 mihomo 文件再转换也不会丢。重名的加编号（`HK 2`），它所在订阅里的链式代理（`dialer-proxy`）跟着改名。新加的节点会加入第一个输入中列出全部节点的策略组。

**以多个客户端的身份抓取。** 很多机场按 User-Agent 决定返回哪种格式。多次给出 `--user-agent` 或 `--client`（`/sub` 和 `/api/fetch` 上是 `ua=` 和 `client=`，连接服务器的网页版里是「以客户端身份获取」），每个链接按每个 User-Agent 各抓一次，再按上面的方式合并，每个目标都拿到机场为它写的那种写法。多个链接同时抓取，但同一链接的各个 User-Agent 依次抓取（第一个最先），因为机场常限制同一订阅令牌的抓取频率。第一个 User-Agent 的结果就是订阅本身，它失败则转换失败；之后的 User-Agent 失败（例如 `429 Too Many Requests`）只跳过该客户端的结果，并给出警告。默认 User-Agent 是 mihomo 的。每个 `--client` 的字符串都逐字节取自该客户端截至 2026-12-22 最新发布版本的源码（`submorph --list-clients` 列出文件和行号）；运行时才确定的部分由 id 固定，sing-box 官方客户端的语言标签按英语（美国）填写。

| `--client` | User-Agent | 取自 |
|---|---|---|
| `mihomo` | `clash.meta/v1.19.36` | mihomo v1.19.36 |
| `clash-verge` | `clash-verge/v2.6.0` | Clash Verge Rev v2.6.0 |
| `flclash-android` `flclash-windows` `flclash-macos` `flclash-linux` | `FlClash/v0.9.7 clash-verge Platform/android` (`windows`, `macos`, `linux`) | FlClash v0.9.7 |
| `sfa` `sfi` `sfm` `sft` | `SFA (sing-box 1.14.10; language en_US)` (`SFI`, `SFM`, `SFT`) | sing-box v1.14.10 （Android 和 Apple 客户端） |
| `hiddify-android` `hiddify-ios` `hiddify-windows` `hiddify-macos` `hiddify-linux` | `HiddifyNext/5.9.15 (android) like ClashMeta v2ray sing-box` (`ios`, `windows`, `macos`, `linux`) | Hiddify v5.9.15 |
| `v2rayn` | `v2rayN/7.25.6` | v2rayN 7.25.6 |
| `v2rayng` | `v2rayNG/2.3.15` | v2rayNG 2.3.15 |

Stash、Surge、Shadowrocket、Quantumult X、Loon、Egern 是闭源软件，文档也没有给出确切的 User-Agent；Karing 公开的源码缺少拼 User-Agent 的代码，所以都没有列出。需要时用 `--user-agent` 填入实际抓到的字符串。

**输出**（`-t ID`，不区分大小写）：

| 目标 | `-t` | 别名 | 输出如何验证 |
|---|---|---|---|
| mihomo（Clash.Meta） | `mihomo` | `clash-meta` `clashmeta` `meta` | `mihomo -t` |
| sing-box 1.12–1.14 | `sing-box` | `singbox` `sb` | `sing-box check` |
| Xray-core | `xray` | `xray-core` | `xray run -test` |
| Clash / Clash Premium | `clash` | `clash-premium` `clashpremium` | `mihomo -t` 和 Clash Premium `-t` |
| Stash | `stash` | | 由 submorph 读回检查 |
| Surge | `surge` | `surge5` `surge-mac` | 由 submorph 读回检查 |
| Surfboard | `surfboard` | | 由 submorph 读回检查 |
| Quantumult X | `quantumultx` | `quanx` `qx` | 由 submorph 读回检查 |
| Loon | `loon` | | 由 submorph 读回检查 |
| Shadowrocket | `shadowrocket` | `sr` | 结构检查 |
| Egern | `egern` | | 结构检查 |
| V2Ray / v2rayN（Base64） | `v2ray` | `v2rayn` `base64` | 由 submorph 读回检查 |
| 纯分享链接 | `uri` | `links` | 由 submorph 读回检查 |

sing-box 输出采用 1.12 格式（之后的版本都能加载）：规则使用 `rule_set`，不再使用已移除的 `geoip` / `geosite` 字段，DNS 使用新的服务器格式。mihomo 的 `listeners` 和 `tunnels` 转成入站；指定了 `proxy` 或 `rule` 的 TUN 监听器，仍像 mihomo 一样先自己应答 DNS。`xray` 输出完整的 Xray-core 配置（v26.11.9 格式，与 26.12.22 不同之处按所选版本写，见下文），包括路由、DNS 和负载均衡；v2rayN、v2rayNG 订阅请用 `v2ray`（分享链接）。`clash` 面向原版 Clash 和 Premium 内核；`clash-meta` 仍然指 mihomo。

**sing-box 版本。** sing-box 只要遇到一个不认识类型的出站，就会拒绝整份配置，所以 1.12 之后才加入的节点类型，只在客户端的版本支持时才写入。用 `--sing-box-version` 指定版本（`/sub` 和 `/convert` 用 `sing_box_version=`，网页里是「sing-box 版本」选项）：

| 节点类型 | `1.12`（默认） | `1.13` | `1.14` |
|---|:---:|:---:|:---:|
| NaiveProxy | 丢弃 | ✓ | ✓ |
| Snell v4、v6 | 丢弃 | 丢弃 | ✓ |
| Snell v5 | 丢弃 | 丢弃 | 按 v4 写入 |
| Snell v1–v3 | 丢弃 | 丢弃 | 丢弃 |
| 其他类型 | ✓ | ✓ | ✓ |

默认取最旧的版本，是因为少一个节点只损失这一个节点、而且会报告，而一个不认识的类型会让旧内核整份配置都无法启动。现在的官方客户端（SFA、SFI / sing-box MT、SFM、SFW、SFL）都是 1.14（截至 2026-12-21 最新稳定版是 1.14.10），Karing 的内核跟随 1.14，Hiddify 基于 1.13 及之后的版本；已归档的 NekoBox for Android 停在 1.12，路由器和发行版的软件包也可能落后。用当前官方客户端就选 `1.14`。`1.14` 的输出在 1.15 预发布版里也能加载（用 1.15.0-beta.7 验证过）。

**mihomo 和 Xray 版本。** mihomo 遇到一个不认识的代理或监听类型也会拒绝整份配置，Xray-core 同理。用 `--mihomo-version` / `--xray-version` 指定版本（`/sub` 和 `/convert` 用 `mihomo_version=` / `xray_version=`，网页里是「mihomo 版本」「Xray 版本」选项）。和 sing-box 一样，默认取各自最旧的版本；给出更新的版本号时，取不高于它的最新一档（`1.19.35` 属于 `1.19.34` 这一档）：

| mihomo | `1.19.34`（默认，也适用于 1.19.35） | `1.19.36` |
|---|:---:|:---:|
| NaiveProxy 代理 | 丢弃 | ✓ |
| Sudoku v2 代理（`server-key`） | 丢弃 | ✓ |
| NaiveProxy 监听器、Sudoku v2 监听器（`users`） | 丢弃 | ✓ |
| 其他类型 | ✓ | ✓ |

| Xray-core | `26.11.9`（默认） | `26.12.22` |
|---|---|---|
| `REJECT` | `blackhole` 出站 | 带一条拦截 `firewall` 规则的 `freedom`（26.12.22 弃用 `blackhole`，内部就这样构建它） |

没有 `server-key` 的 sudoku 节点是 v1，两档 mihomo 都会写入。

NaiveProxy 节点（`naive+https://` / `naive+quic://` 链接、sing-box 的 `naive` 出站，以及 mihomo 1.19.36 及以上或 Stash TestFlight 配置里的 `type: naive`）写入 1.13 及以上的 `sing-box`、1.19.36 及以上的 `mihomo` 和分享链接目标。sing-box 只有包含 NaiveProxy 的构建才能用它，所以含这类节点的配置会提示需要这样的构建。mihomo 的 `naive` 代理只取 TLS 设置里的 `sni`、`ech-opts` 和 `ca`，其余丢弃并报告。mihomo 的 `naive` 监听器转成 sing-box 的 `naive` 入站。其他目标的正式版客户端都没有这个协议，这些节点会被丢弃并给出说明。

sing-box 解析不了 mihomo 1.19.36 支持的 ML-DSA SSH 密钥（`ssh-mldsa44-ed25519`）：写 `sing-box` 目标时略去这类主机密钥和主机密钥算法（其余保留）；节点同时有密码时略去 ML-DSA 私钥；除此之外什么都不剩的节点（主机密钥或算法全是 ML-DSA，或只有 ML-DSA 私钥）会被丢弃，因为 sing-box 遇到解析不了的密钥会拒绝整份配置。每一项都会报告。

Snell 节点写入 1.14 及以上的 `sing-box`，用它的 v4 或 v6 出站，带上 `psk`、`obfs-opts`（`http`、`tls`，仅 v4），以及 mihomo 的 `reuse`、`userkey` 和 `mode`（仅 v6）。v5 节点按 v4 写入：sing-box 没有 v5 客户端，而 Surge 说明 v5 服务端向后兼容 v4 客户端。损失的是 v5 的 QUIC Proxy Mode（QUIC 改为和其他 UDP 一样走 UDP over TCP），会在该节点上报告；Dynamic Record Sizing 只在服务端，照常生效。v1 到 v3 在 sing-box 里没有客户端，会被丢弃。Surge 和 Loon 的 `reuse`、Surge 的 v6 `mode` 也会读入，并写回 Surge 和 mihomo（Surfboard 没有 `reuse`，会报告）。

代理集合（proxy-providers）在客户端自己能读时保持原样（mihomo，以及 Stash、Clash、Loon、Quantumult X、Egern 的 http 集合）。其他客户端由命令行和 `submorph serve` 下载集合，按 mihomo 的方式套用集合的 `filter`、`exclude-filter`、`exclude-type` 和 `override`，把节点写进输出；`--no-fetch-providers` 可以关闭。http 集合下载时带上它的 `header`，发送方式与 mihomo 相同（其中的 `User-Agent` 替换默认值；`Host`、`Accept-Encoding` 和连接相关的头不发送；重定向到别的主机时不带凭据）。命令行还会读取 `file` 集合，路径相对于 mihomo 的主目录：`--home-dir`，默认是第一个输入文件所在的目录；`path` 指向目录之外的会被拒绝，与 mihomo 一样。`submorph serve` 从不读取本地文件。网页版不下载代理集合，会逐个报告，并指出因此只剩 DIRECT 的策略组。

## 快速上手

### 网页版

打开 **[submorph.juwanh.com](https://submorph.juwanh.com)**，粘贴订阅或打开文件，再选择客户端。转换由编译成 WebAssembly 的同一套引擎在浏览器里完成，输出与命令行逐字节一致。

### 命令行

```sh
cargo install submorph --locked
```

需要 Rust 1.85 或更高版本。每个 [GitHub Release](https://github.com/Juwan-Hwang/submorph/releases) 都附有 Linux、macOS 和 Windows 的预编译二进制文件（包含 `submorph serve`）。

```sh
# 读文件，写文件
submorph -t sing-box config.yaml -o config.json

# 从标准输入读取，写到标准输出
cat subscription.txt | submorph -t mihomo > config.yaml

# 在本机抓取订阅链接，并合并一个本地文件
submorph -t surge 'https://provider.example.com/sub?token=…' extra.yaml -o surge.conf

# 分别以 mihomo 和 sing-box Android 客户端的身份抓取，合并两份回答
submorph -t sing-box --client mihomo --client sfa 'https://provider.example.com/sub?token=…'
```

诊断信息写到标准错误，每项一行：

```text
warning[approximated] dns `fallback`: sing-box has no fallback/fallback-filter; fallback servers are not used
error[unsupported] rule-provider "ads": not converted: it is a mihomo binary (.mrs) list with no known sing-box build
error[unsupported] rule #1 (RULE-SET,ads,REJECT): rule provider "ads" could not be converted; rule dropped
```

<details>
<summary><b>全部选项</b>（<code>submorph --help</code>）</summary>

```text
usage: submorph -t <TARGET> [options] [INPUT...]
       submorph serve [serve options]     (see `submorph serve --help`)

Reads a subscription (Clash/Mihomo YAML or JSON, sing-box JSON, Surge,
Surfboard, Quantumult X, Loon, share links or Base64) from INPUT or stdin and
writes the converted config to stdout. An INPUT may be a file, `-` (stdin)
or an http(s) subscription URL, fetched directly from this computer. With
several INPUTs the first one's groups and rules are kept and the others add
their nodes. A node that several inputs share (same server, port and
credentials) is kept once; where inputs of different formats write it
differently, each target gets the form written in its own format.

options:
  -t, --target ID          mihomo (clash-meta), sing-box, xray (Xray-core JSON),
                           stash, clash (original Clash / Premium), surge,
                           surfboard, quantumultx (quanx, qx), loon,
                           shadowrocket (sr), egern, v2ray (base64 links),
                           uri (plain links)
  -o, --output FILE        write the config to FILE instead of stdout
      --provider NAME=FILE inline a rule provider's list (repeatable)
      --sing-box-version V sing-box release the sing-box target writes for:
                           1.12 (default), 1.13 or 1.14 (a full version such
                           as 1.14.10 also works). Node types added after it
                           are dropped and reported: NaiveProxy needs 1.13,
                           Snell 1.14
      --mihomo-version V   mihomo release the mihomo target writes for:
                           1.19.34 (default, and releases up to 1.19.35) or
                           1.19.36 (and later 1.19.x). Proxy and listener
                           types added after it are dropped and reported:
                           NaiveProxy and Sudoku v2 need 1.19.36
      --xray-version V     Xray-core release the xray target writes for:
                           26.11.9 (default) or 26.12.22 (and later); 26.12.22
                           gets freedom with a firewall rule for REJECT
                           instead of the deprecated blackhole
      --no-defaults        do not add a group, final rule or port to bare node lists
      --no-fetch-providers do not load proxy providers; by default those the
                           target cannot read are downloaded (with their
                           `header`) or read (`file`), and their nodes
                           written into the output
      --home-dir DIR       where `file` proxy providers are read from, like
                           mihomo's -d (default: the first input file's
                           directory; none for stdin and URLs). A path outside
                           it is refused, as mihomo refuses it
      --diagnostics FMT    text (default, to stderr), json (to stderr) or none
      --strict             exit with status 2 when any item was dropped
      --user-agent UA      User-Agent for URL inputs (default: mihomo's, see
                           --list-clients). Repeat it, or mix it with --client,
                           to fetch each URL once per User-Agent and merge the
                           answers: a provider that answers each client in its
                           own format then gives every target its own form of
                           each node. Proxy providers use the first one
      --client ID          fetch URL inputs as this client: its exact User-Agent
                           (repeatable, like --user-agent)
      --list-clients       list the clients --client knows, with the source each
                           User-Agent was read from
      --timeout SECS       timeout per URL request (default 20)
      --max-size SIZE      largest URL response accepted, e.g. 16M (default 16M)
  -h, --help               show this help
  -V, --version            show the version
```

</details>

### 自行部署服务器

`submorph serve` 把客户端可以自动更新的订阅链接（`/sub?target=…&url=…`）、可选的短链接、转换 API 和网页版放在同一个进程里。它需要 `server` 特性：

```sh
cargo install submorph --locked --features server
submorph serve                       # http://127.0.0.1:8787，只有本机能访问
```

如果还要提供网页版，先构建 `web/`（见 [deploy/README.md](deploy/README.md)），或者直接使用已包含网页版的 Docker 镜像：

```sh
docker build -t submorph .
docker run -d --name submorph --restart unless-stopped \
  -p 127.0.0.1:8787:8787 -v submorph-data:/data \
  -e SUBMORPH_TOKEN=change-me submorph
```

镜像默认带 `--trust-proxy` 运行，请放在启用 HTTPS 的反向代理后面。Caddy、Nginx 和 systemd 的配置示例见 [deploy/README.md](deploy/README.md)。

<details>
<summary><b>服务器选项</b>（<code>submorph serve --help</code>）</summary>

```text
usage: submorph serve [options]

Runs an HTTP server with subscription links (/sub), a conversion API and the
web UI. Binds to 127.0.0.1 by default, so only this computer can reach it;
use --listen 0.0.0.0:8787 (behind a reverse proxy with HTTPS) to expose it.

options:
  --listen ADDR        address to bind (default 127.0.0.1:8787; env SUBMORPH_LISTEN)
  --token TOKEN        require this token on /sub, /convert and /api/* (as ?token=,
                       `Authorization: Bearer`, or `X-Submorph-Token`; env SUBMORPH_TOKEN)
  --web-root DIR       serve the built web UI from DIR (default: $SUBMORPH_WEB_ROOT,
                       else ./web/dist when present); `none` disables it
  --short-links FILE   enable short links, stored encrypted in FILE
  --short-max N        most short links kept (default 100000)
  --user-agent UA      User-Agent for fetching subscriptions (default: mihomo's,
                       clash.meta/v1.19.36); a /sub link can ask for others
                       with ua= and client= (see `submorph --list-clients`)
  --timeout SECS       timeout per upstream request (default 20)
  --max-size SIZE      largest upstream response (default 16M)
  --max-body SIZE      largest POST body (default 8M)
  --max-urls N         most subscription fetches in one /sub request, URLs times
                       user agents (default 8)
  --rate-limit N       requests per minute per client IP, 0 = off (default 60)
  --trust-proxy        take the client IP from X-Forwarded-For / X-Real-IP
                       (only behind a reverse proxy you control)
  --allow-private      allow fetching subscriptions from private/loopback addresses
                       (a LAN-only helper; never on a public server)
  --cors-origin ORIGIN Access-Control-Allow-Origin for the API (default *)
  --threads N          worker threads (default 4)
  --quiet              no access log
  -h, --help           show this help
```

环境变量 `SUBMORPH_LISTEN`、`SUBMORPH_TOKEN`、`SUBMORPH_WEB_ROOT` 分别设置 `--listen`、`--token`、`--web-root` 的默认值。

</details>

<details>
<summary><b>HTTP 接口</b></summary>

| 接口 | 作用 |
|---|---|
| `GET /sub?target=ID&url=URL[&url=URL…]` | 抓取、合并并转换。可选参数：`strict=1`（有内容被丢弃时返回 422）、`add_defaults=0`、`fetch_providers=0`（不下载目标读不了的代理集合）、`sing_box_version=`（`1.12`、`1.13` 或 `1.14`，默认 `1.12`）、`mihomo_version=`（`1.19.34` 或 `1.19.36`，默认 `1.19.34`）、`xray_version=`（`26.11.9` 或 `26.12.22`，默认 `26.11.9`；三者见上文，`/convert` 也接受）、`ua=`（User-Agent）和 `client=`（`--client` 的 id），二者都可重复，以多个客户端的身份抓取每个链接（最多 4 个，且链接数 × User-Agent 数不超过 `--max-urls`）、`filename=`。会传回 `subscription-userinfo`，并附加 `X-Submorph-Diagnostics: error=N; warning=N; info=N`。第一个之后的 User-Agent 抓取失败时只跳过它的结果：诊断里记一条警告，并在 `X-Submorph-Fetch-Warnings` 里列出（每条为百分号编码的 `位置: 说明`，以 `, ` 分隔；没有跳过时不返回该头）。 |
| `GET /s/TOKEN` | 短链接，等同于生成它的那个 `/sub`。 |
| `POST /convert?target=ID` | 请求体是订阅原文，返回转换结果，例如 `curl --data-binary @sub.yaml`。参数同 `/sub`，同样会下载代理集合。 |
| `POST /api/convert`、`POST /api/matrix` | 网页版使用的 JSON 接口，结果与 WebAssembly 引擎相同（不下载代理集合）。 |
| `POST /api/short` | `{"link": "<一个 /sub 链接或其查询串>"}` → `{"ok": true, "path": "/s/…"}` |
| `GET /api/fetch?url=URL[&url=URL…]` | 返回未转换的订阅。服务商不允许浏览器跨域访问（CORS），或需要以某个客户端的 User-Agent 抓取时，网页版用它获取订阅。和 `/sub` 一样接受 `ua=`、`client=`，限制也相同。只有一份结果时原样返回；有多份（多个链接，或机场对不同客户端返回不同内容）时合并后以 mihomo YAML 返回，保留每个节点在各格式里的写法。会传回 `subscription-userinfo`。第一个之后的 User-Agent 抓取失败时与 `/sub` 一样跳过，列在 `X-Submorph-Fetch-Warnings` 里，并计入 `X-Submorph-Diagnostics`。 |
| `GET /api/health` | 供网页版读取的服务器信息，包括 `client=` 可用的客户端，始终不需要令牌。 |

设置令牌后，`/sub`、`/convert` 和 `/api/*` 都需要令牌，可以用 `?token=`、`Authorization: Bearer` 或 `X-Submorph-Token` 传入。除非加上 `--allow-private`，服务器只会抓取公网地址（解析出的每个地址、每次重定向都会检查）。访问日志从不记录查询参数。

</details>

### 作为 Rust 库使用

[![crates.io](https://img.shields.io/crates/v/submorph)](https://crates.io/crates/submorph)
[![docs.rs](https://img.shields.io/docsrs/submorph)](https://docs.rs/submorph)

```toml
[dependencies]
submorph = { version = "0.1", default-features = false }
```

```rust
use submorph::{ConvertOptions, Severity, convert};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = std::fs::read_to_string("config.yaml")?;
    let out = convert(&input, "sing-box", &ConvertOptions::default())?;

    std::fs::write("config.json", &out.output)?;
    for d in &out.diagnostics {
        if d.severity >= Severity::Warning {
            eprintln!("{d}");
        }
    }
    Ok(())
}
```

`default-features = false` 不包含命令行和它的 HTTP 客户端，库本身也就完全不含网络代码。多个输入用 `convert_sources`；原始字节（UTF-16、无效 UTF-8）用 `convert_bytes`；想在输出前查看或修改解析结果，用 `parse` 和 `convert_config`。开启 `fetch` 特性时，`fetch::convert_sources` 会顺带下载目标读不了的代理集合；不开启时，可以把集合内容放进 `ConvertOptions::proxy_provider_contents`。[API 文档](https://docs.rs/submorph)里有示例，[`examples/`](examples) 里有可直接运行的例子（`cargo run --example clash_to_singbox -- config.yaml`）。

### 在 JavaScript 中使用

[![npm](https://img.shields.io/npm/v/submorph)](https://www.npmjs.com/package/submorph)

同一套引擎编译成 WebAssembly，自带 TypeScript 类型，没有任何依赖。可在 Node.js 18+、Bun、Deno、浏览器、各类打包工具和 Cloudflare Workers 中运行，不会访问网络。

```sh
npm install submorph
```

```js
import { init, convert } from 'submorph';

await init(); // 加载 WebAssembly 模块；浏览器以外的环境会立即完成

const result = convert(clashYaml, 'sing-box', { singBoxVersion: '1.14' });
console.log(result.output);
for (const d of result.diagnostics) {
  if (d.level !== 'info') console.warn(`${d.level} ${d.location}: ${d.message}`);
}
```

什么都转换不出来时，`convert` 会抛出带 `code` 的 `SubmorphError`。可用选项有 `addDefaults`、`strict`、`singBoxVersion`、`mihomoVersion`、`xrayVersion`、`ruleProviders` 和 `proxyProviders`，详见 [npm 包的 README](crates/submorph-wasm/npm/README.md)（英文）。

## 隐私

| 使用方式 | 哪些内容会离开你的设备 |
|---|---|
| 网页版：粘贴文本或打开文件 | 没有。转换在浏览器里完成。 |
| 网页版：填写订阅链接 | 浏览器直接抓取订阅。服务商不允许浏览器跨域访问（CORS），或在「以客户端身份获取」里选了客户端时，由网站的服务器代为抓取（`/api/fetch`），不做转换（多个客户端的结果会合并）；服务器能看到链接和内容，但都不记录。 |
| 自动更新链接（`/sub`） | 每次客户端更新订阅，托管该链接的服务器都会抓取并转换你的订阅。如果介意，请用 `submorph serve` 自己部署。 |
| 命令行 | 只有你的电脑向订阅链接（以及目标客户端读不了的代理集合链接）发出的请求，没有其他。 |

## 如何测试

- **CI**，每次 push 和 pull request 都运行：`cargo fmt --check`、对全部目标和特性运行 clippy（`-D warnings`）、在默认特性和全部特性下运行 `cargo test`、构建 `wasm32-unknown-unknown` 版引擎、网页版的类型检查、ESLint 和 Vitest（其中一项测试要求 WebAssembly 输出与命令行逐字节一致），以及构建 Docker 镜像。
- **内核**：把 [`bench/samples`](bench/samples) 里的每个样例，以及 [`tests/data/kernel`](tests/data/kernel) 里只有较新内核才支持的节点类型，转成每个目标，再放进真实内核加载：
  - sing-box **v1.12.0**（支持的最低版本）、最新稳定版和最新预发布版（`sing-box check`），每个版本都用为它写出的输出（`--sing-box-version`；比 1.14 新的预发布版用 1.14 的输出）
  - Xray-core **v26.11.9**（支持的最低版本）、最新稳定版和最新预发布版（`xray run -test`），每个版本都用为它写出的输出（`--xray-version`）
  - mihomo **v1.19.34**（支持的最低版本）、最新稳定版和 Prerelease-Alpha（`mihomo -t`），每个版本都用为它写出的输出（`--mihomo-version`；Prerelease-Alpha 用最新一档）
  - Clash Premium **2023.08.17**，即最后一个版本（`-t`）

  没有 Linux 内核的目标（Stash、Surge、Surfboard、Quantumult X、Loon、V2Ray、URI）由 submorph 读回，要求节点都在、没有错误；Shadowrocket 和 Egern 做结构检查。这个工作流每周运行一次；有内核发布新版本时，当天也会运行。预发布版失败只发出警告；稳定版在定时运行中失败时，会自动开一个 issue。
- **内核新类型**：同一个工作流读取 mihomo、sing-box 和 Xray-core 最新稳定版的源码，列出其中定义的代理和监听类型（`scripts/kernel-types.py`），与 [`.github/kernel-types`](.github/kernel-types) 里已审阅的列表比较。出现新类型时运行失败；定时运行时每个内核开一个 issue。

在本地运行内核检查：

```sh
cargo build --release
scripts/fetch-kernel.sh mihomo v1.19.34 /tmp/kernels      # 打印内核路径
SUBMORPH_KERNEL_MIHOMO=/tmp/kernels/mihomo-v1.19.34 \
SUBMORPH_KERNEL_SINGBOX=/path/to/sing-box \
SUBMORPH_KERNEL_XRAY=/path/to/xray \
  python3 scripts/kernel-check.py
```

## 已知不足

- **没有在客户端 App 里测试。**Stash、Surge、Surfboard、Quantumult X、Loon、Shadowrocket 和 Egern 的输出按官方文档编写，并由 submorph 读回检查，但没有在这些 App 里实际加载过。
- **Egern** 没有输入解析器；**Shadowrocket** 没有专门的解析器（它的 `.conf` 按 Surge 格式读取）。
- Quantumult X、Shadowrocket 和 Egern 上的 **GEOSITE** 映射到 blackmatrix7 规则列表（近似处理，会给出警告）；不在映射表里的分类会被丢弃并报告。
- **原版 Clash**：GEOSITE 转成 RULE-SET，只有 Premium 内核能加载。
- **Xray** 没有可选择的策略组：`select` 组走它的第一个成员，`url-test`、`fallback` 和 `load-balance` 转成负载均衡器。Xray-core 自带的 geoip.dat 里没有的 GEOIP 代码需要换用完整的 geoip.dat（会报告）。
- Shadowrocket 的 AnyTLS 写法和 `mport` 等键参照分享链接格式，官方手册中没有说明。
- Docker 镜像在 CI 中构建，但 systemd 单元和 Caddy / Nginx 示例还没有在真实服务器上运行过。
- 转换过程不连接你的服务器，所以无法判断节点是否真的可用。

脚本、覆写和订阅管理不在 submorph 的范围内。

## 文档

- [Rust API（docs.rs）](https://docs.rs/submorph) · [JavaScript 包](crates/submorph-wasm/npm/README.md) · [更新日志](CHANGELOG.md)
- [需求](docs/requirements.md) · [设计](docs/design.md)
- [对比基准](docs/benchmark.md)
- [网页版](docs/web.md) · [部署服务器](deploy/README.md)
- [进度和下一步](docs/progress.md)
- [现有转换器调研](docs/research.html)

## 参与贡献

欢迎提交 issue 和 pull request。提交 pull request 之前，请先运行：

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

改动 `web/` 时，还要在该目录下运行 `npm ci`、`npm run typecheck`、`npm run lint` 和 `npm test`。

报告转换问题时，请附上能复现问题的**最小**样例，主机、密码和密钥请换成虚构的。请不要把真实订阅贴到 issue 里。

## 许可证

[MIT](LICENSE) © 2026 Juwan Hwang。

submorph 依据 mihomo、sing-box 及各目标客户端的公开格式文档编写，不包含任何 GPL 或 AGPL 转换器的代码。
