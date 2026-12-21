# 设计

## 总体结构

```
输入文本/字节 ──► input::parse ──► model::Config（中间表示） ──► output::Target::render ──► 目标配置文本
                      │                                              │
                      └──────────── diag::Diagnostics ◄──────────────┘
```

每一步都往同一个 `Diagnostics` 里写诊断。任何没能原样带过去的东西（修复过的输入、跳过的节点、近似转换的策略组、丢掉的字段、改过的名字）都会留下一条诊断，不会悄悄丢掉。

源码布局（`src/`）：

| 文件 | 作用 |
|---|---|
| `lib.rs` | 对外 API：`convert`、`convert_bytes`、`ConvertOptions`、`Converted` |
| `main.rs` | 命令行 |
| `model.rs` | 中间表示 |
| `diag.rs` | 诊断 |
| `value.rs` | 通用的有序值树（解析 YAML/JSON 后的统一表示） |
| `yaml.rs` | 基于 `saphyr-parser` 事件的 YAML 读写，带深度、节点数、别名展开上限 |
| `input/mod.rs` | 格式识别和总入口 |
| `input/clash.rs` | Clash/Mihomo YAML 与 JSON |
| `input/singbox.rs` | sing-box JSON |
| `input/links.rs` | 分享链接 |
| `output/mod.rs` | `Target` 接口、目标注册表、裸节点列表的默认策略组 |
| `output/mihomo.rs` | mihomo YAML |
| `output/singbox.rs` | sing-box 1.12+ JSON |
| `output/rulesets.rs` | 公开规则集在 mihomo（.mrs/.yaml/.list）和 sing-box（.srs）之间的 URL 映射 |

依赖只有 `base64`、`saphyr-parser`、`serde_json`、`percent-encoding`、`regex`，全部 MIT 或 MIT/Apache-2.0。

## 中间表示（`model.rs`）

`Config` 是与客户端无关的整份配置：

- `proxies: Vec<Proxy>`：节点。`Proxy` 由名称、`Protocol`、拨号选项 `Dial`（interface、routing-mark、tfo、mptcp、ip-version、dialer-proxy）、`Transport`、`Tls` 组成。
  - `Protocol` 覆盖 Shadowsocks（含 obfs、v2ray-plugin、shadow-tls 等插件 `SsPlugin`）、ShadowsocksR、VMess、VLESS（含 flow）、Trojan、Hysteria、Hysteria2（含端口跳跃）、TUIC、AnyTLS、NaiveProxy、WireGuard、SSH、SOCKS、HTTP、Snell、Mieru，以及 `Other`（未知类型原样保留，留给支持它的目标）。
  - `Transport`：ws、httpupgrade、grpc、http/h2、xhttp、quic。
  - `Tls`：SNI、ALPN、跳过校验、uTLS 指纹、证书指纹、Reality、ECH、客户端证书，以及 NaiveProxy 信任的服务器证书。
- `groups: Vec<Group>`：策略组。`GroupKind` 有 select、url-test、fallback、load-balance（含策略）、relay、`Other`。
- `rules: Vec<Rule>`：规则。`Matcher` 覆盖 mihomo 的全部常见匹配项（DOMAIN 系、GEOSITE/GEOIP、IP-CIDR、ASN、端口、进程、UID、网络、DSCP、RULE-SET、AND/OR/NOT 等），以及 sub-rules。
- `rule_providers`、`proxy_providers`：规则集和远程节点列表（代理集合）。
- `dns: Option<Dns>`、`general`（端口、模式、控制器）、`tun`、`hosts`、`sub_rules`。
- `extra`：源配置里没有建模的顶层键，按原顺序保留，目标支持就原样写出。

设计原则：IR 存「意思」而不是某个客户端的写法，例如 Hysteria2 端口跳跃存成端口范围，输出时 mihomo 写 `ports`、sing-box 写 `server_ports`。

## 输入（`input/`）

识别顺序：HTML 错误页 → JSON（sing-box 或 Clash）→ 分享链接列表 → Clash/Mihomo YAML → Base64（最多嵌套三层）。识别失败时报错会给出第一行内容和支持的格式。

容错：

- 去掉 BOM，兼容 CRLF。
- 端口写成字符串、类型大写、密码是数字等常见写法照常读。
- 旧写法（`ws-path`、`ws-headers` 等）转成新结构。
- 单个节点坏了只跳过这个节点并报错，不影响其他节点。
- 重名节点自动改名并报告：后出现的改成 `名字 n`（最小的空闲编号），原样写着的名字先保留，所以 `[A, A, "A 2"]` 里第二个 `A` 叫 `A 3`，引用 `A 2` 的分组和链式代理仍指向原来那个节点。
- 输入大小上限 64 MiB；YAML 有深度、节点数和别名展开上限，防止恶意输入。

## 输出（`output/`）

### `Target` 接口

```rust
pub trait Target {
    fn id(&self) -> &'static str;          // 命令行用的名字：mihomo、sing-box
    fn extension(&self) -> &'static str;   // 文件扩展名
    // 客户端自己能读哪些类型的代理集合（http、file、inline），默认都不能
    fn reads_proxy_providers(&self, kind: &str) -> bool { false }
    // 把 IR 写成自己的格式
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String;
    // 入口：先把客户端读不了、但 submorph 拿得到内容的代理集合写成节点，再 emit
    fn render(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String;
}
```

新加一个客户端（Surge、Stash、Loon、Quantumult X、Shadowrocket、Surfboard、Egern、V2Ray、Xray）就是新加一个实现 `Target` 的模块，并在 `output::targets()` 里注册。它只需要关心「怎么把 IR 写成自己的格式」以及「哪些东西写不出来，要报什么诊断」。输入端同理：新输入格式只需产出 `Config`。

### 代理集合（`proxy_providers.rs`）

mihomo 能读全部三种代理集合，Stash 和 Clash 读 http / file，Loon、Quantumult X、Egern 只读 http 订阅；sing-box、Xray、Surge、Surfboard、Shadowrocket 和分享链接一种都读不了。对客户端读不了的代理集合，只要 submorph 拿得到内容（`inline` 集合的 `payload`，或调用方放进 `ConvertOptions::proxy_provider_contents` 的下载内容），就按 mihomo 的方式把节点写进配置：

- 先用集合自己的 `filter`、`exclude-filter`、`exclude-type` 按原名筛选，再套 `override`（`proxy-name`、`additional-prefix/suffix` 改名，以及 udp、tfo、mptcp、skip-cert-verify、dialer-proxy、interface-name、routing-mark、ip-version、up/down、udp-over-tcp）。
- `use` 了这个集合的策略组，按组自己的过滤器（看改名后的名字）加入这些节点；`include-all` 本来就包含集合节点，`include-all-proxies` 只包含配置自己的节点，必要时先展开。
- 与已有节点重名时改名并报告；每个写入的集合给一条 info，说明这是转换时的快照。

命令行和 `submorph serve`（`/sub`、`POST /convert`）默认下载这些 http 集合（经过同样的私有地址防护，最多 16 个），`--no-fetch-providers` / `fetch_providers=0` 关闭。网页版、WebAssembly 和 `/api/convert` 不下载。没有内容的集合留给目标报告；某个策略组因此只剩 DIRECT 时，会单独给一条警告。

### mihomo

保留原来的节点、策略组、规则、规则集、DNS 和其余顶层设置。来自 sing-box 的输入会转成等价的 mihomo 写法。

### sing-box（1.12+）

- 规则用 `rule_set`。`GEOSITE`/`GEOIP` 映射成 SagerNet 的 sing-geosite / sing-geoip 远程规则集；MetaCubeX meta-rules-dat 的 mihomo 规则集映射到同仓库 `sing` 分支的 .srs。映射不了的规则集报错，不瞎猜。
- 用户可以用 `--provider NAME=FILE` 提供规则集内容，内联成 sing-box 的 inline 规则集。
- DNS 用 1.12 的新服务器格式（`type` + `server`），fake-ip、规则、策略都转。
- 输出按 1.12 格式写，之后的版本都能加载。`ConvertOptions::sing_box_version`（`SingBoxVersion`：1.12 / 1.13 / 1.14，默认 1.12）只决定写不写之后才加入的出站类型：NaiveProxy 需要 1.13，Snell 需要 1.14。sing-box 遇到不认识的出站类型会拒绝整份配置，所以低于所需版本时丢弃节点并报告该写哪个版本。默认取最旧版本，因为少一个节点只影响这个节点，而多一个不认识的类型会让旧内核整份配置无法启动。
- Snell：v4 / v6 原样写（`psk`、`obfs_mode` / `obfs_host` 仅 v4 且只有 `http`、`tls`，mihomo 的 `reuse`、`userkey`，`mode` 仅 v6）；v5 写成 v4（sing-box 没有 v5 客户端，v5 服务端兼容 v4 客户端），以 info 报告丢失 QUIC Proxy Mode；v1–v3 丢弃。
- sing-box 没有 fallback 和 load-balance 策略组，转成 urltest 并报告；没有 SSR，丢弃并报告。
- 入站：`mixed-port` 等端口、`tun`，以及 mihomo 的 `listeners`（mixed、http、socks、redir、tproxy、tun、tunnel、shadowsocks、vmess）和 `tunnels`（转成带 `override_address` 的 direct 入站）。`authentication` 用于没有自己 `users` 的 HTTP / SOCKS / mixed 入站。监听器或隧道指定了 `proxy`（或监听器指定了子规则 `rule`）时，生成按入站匹配的路由规则，排在 DNS 劫持和其他所有规则之前，与 mihomo 一样先于规则列表处理；子规则没匹配上的流量走 DIRECT。
- 其余 sing-box 没有对应项的顶层设置逐个报告；`external-ui` / `external-ui-url` 写进 Clash API。
- Clash API 的 `default_mode` 用小写（`rule` / `global` / `direct`）。有选择组时开启 `cache_file`，重启后保留选择（对应 mihomo 默认开启的 `profile.store-selected`；设为 `false` 则不开启）；fake-ip 时同时 `store_fakeip`（`profile.store-fake-ip: false` 关闭）。
- 裸节点列表（没有策略组和规则）会补一个 `PROXY` 选择组、最终规则；整份配置一个入站都没有时，再补一个本地 mixed 入站，保证输出能直接用；`--no-defaults` 关掉。

### Xray-core（`xray.rs`）

- 按 Xray-core v26.11.9 的配置加载代码（`infra/conf`）写：扁平的出站 `settings`、`streamSettings`（`rawSettings` / `xhttpSettings` / `hysteriaSettings`），Hysteria2 的混淆、端口跳跃和带宽写进 `finalmask`。v26 已删除的 HTTP/2 和 QUIC 传输、`allowInsecure` 等写不出的内容丢弃并报告。SSR、TUIC、AnyTLS 等 Xray 没有的协议丢弃并报告。
- Xray 没有策略组：`select` 取第一个成员；`url-test`、`fallback`、`load-balance` 转成负载均衡器（`leastPing` / `roundRobin` / `random`），由 observatory 测延迟。负载均衡器按标签前缀选成员，所以一个标签是另一个标签开头的节点会被改名。`relay` 转成逐跳的 `dialerProxy`。
- 规则：`GEOSITE` / `GEOIP` 用 Xray 自带数据库的 `geosite:` / `geoip:`；MetaCubeX meta-rules-dat 和 SagerNet sing-geosite / sing-geoip 的规则集按分类名换成 `geosite:` / `geoip:`；其他规则集需要 `--provider NAME=FILE` 内联。用到 Xray-core 发布包自带的 geoip.dat 里没有的 GEOIP 代码时提示换用完整的 geoip.dat。
- 端口、`tun`、`listeners`（mixed / http / socks / redir / tproxy / tun / tunnel / shadowsocks / vmess）、`tunnels` 转成入站（`xray/inbounds.rs`），语义与 sing-box 目标一致：`authentication` 用于没有自己 `users` 的 HTTP / SOCKS / mixed 入站；监听器或隧道的 `proxy`、监听器的 `rule`（子规则展开，其余走 DIRECT）转成按 `inboundTag` 匹配的路由规则，排在 DNS 劫持和其他规则之前；`IN-TYPE` 匹配该类型的全部入站；同名入站改名并报告；只有一个入站都没有时才补 127.0.0.1:7890 的 mixed 入站。其余顶层键逐个报告。
- `xray` 指这个目标；v2rayN、v2rayNG 用的分享链接仍是 `v2ray` / `v2rayn` / `base64`。

## 诊断（`diag.rs`）

每条诊断有级别（info / warning / error）、类别（Repaired、Invalid、Unsupported、Approximated、FieldDropped、Renamed）、位置（如 `proxy "HK 01"`、`rule #12`、`dns`）、可选字段名和一句说明。命令行可以输出文本或 JSON；`--strict` 在有东西被丢弃时以状态码 2 退出，方便 Zephyr 这样的调用方判断。
