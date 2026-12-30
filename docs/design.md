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
| `merge.rs` | 多个输入合并成一份配置 |
| `variants.rs` | 同一节点在不同格式来源里的不同写法：端点身份、补全、变体、按目标选用 |
| `user_agents.rs` | 各客户端拉订阅时发送的 User-Agent（取自各客户端源码） |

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
- 节点的 `variants`：同一个节点在其他格式家族的来源里的写法（见下文「合并与节点变体」），只在确实有不同写法时存在。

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

## 合并与节点变体（`merge.rs`、`variants.rs`）

多个输入时，第一个是基础：它的策略组、规则、DNS 和设置原样保留；后面的输入只贡献节点和代理集合，被忽略的策略组和规则给一条警告。

**同一个节点。** 按端点判断（`variants::identity`）：协议、服务器（不分大小写）和端口、凭据（SS/SSR 的加密方式和密码、VMess/VLESS/TUIC 的 UUID、Trojan/Hysteria2/AnyTLS/Snell 的密码、用户名和密码、WireGuard 的私钥和对端公钥……），加上服务器据以分流的传输路径（ws/httpupgrade/h2/xhttp 的 path、grpc 的 serviceName），再加链式代理指向的节点（已映射成合并后的名字）。名字、SNI、ALPN、指纹、UDP 等都不算身份。没有端点的类型（`direct`、IR 未建模的类型）仍按「除名字外全部相同」判断。

**补全与冲突。** 后来的同一节点不再新增，引用它的策略组、链式代理（`dialer-proxy`）和代理集合的 `proxy` 都改指保留的节点。逐字段（`Fold`，解构穷举，新增字段不会漏掉）比较：

- 一方没设、另一方设了：补进保留的节点（info，列出补了哪些字段）。
- 双方都设了但不同：保留节点的值不变。来源属于另一个格式家族（`SourceFormat::family`：clash、sing-box、links、surge、quantumultx、loon；Clash YAML 与 JSON 同属 clash）时，把这个来源的写法（同样补全过）作为该节点在这个家族下的**变体**保存（info，列出不同的字段）；同一家族已有写法时，后来的值不用，给一条警告。
- 与节点本身相同的变体会被去掉，所以 `variants` 只在确有不同时存在。

这正是「同一订阅、不同 User-Agent」的情况：服务商给 mihomo 返回 YAML、给 sing-box 返回 JSON，各自带默认值和对方表达不了的字段。

**按目标选用。** `Target::render` 在写入代理集合节点之后调用 `variants::resolve`：每个目标声明自己读的输入格式（`Target::native_formats`：mihomo、Clash、Stash → clash；sing-box → sing-box；Surge、Surfboard → surge；Loon、Quantumult X 各自；Xray、v2ray、uri → links；Shadowrocket、Egern 没有），有该家族写法的节点就用它，否则用节点本身的写法；每个有变体的节点给一条 info，说明用了哪种写法、各写法在哪些字段不同。

协议类型是端点身份的一部分，所以一个节点的各种写法协议相同；sing-box 目标按 `sing_box_version` 去掉旧版本不认识的类型（NaiveProxy 要 1.13，Snell 要 1.14）发生在选好写法之后，不论选的是哪种写法，结果都一样。Snell 的 `psk` 算凭据，`version`、`obfs`、`mode`、`reuse`、`userkey`（后三个按 mihomo 的键名存在 `extra` 里）和其他设置一样补全或成为变体。

**往返。** mihomo YAML 可以带厂商扩展键，所以 mihomo 目标（`Target::keeps_variants`）把其余写法写成 `x-variants`：键是格式家族，值是相对本节点映射的 JSON Merge Patch（RFC 7396，`null` 表示删除）；本节点的写法不是来自 clash 家族时再写 `x-origin`。mihomo 会忽略这两个键（已用 mihomo 内核验证）。Clash 和 sing-box 输入都读这两个键：把补丁套到节点映射上再按同一解析器读出变体，读不了的条目给警告并跳过。sing-box 会拒绝未知字段，所以 sing-box 目标从不写它们；网页版合并（`web/src/ui/pipeline.ts` 的 `mergeConfigs`）在交回引擎的 sing-box JSON 里写同样的键，规则与 Rust 一致（端点身份、补全、按格式家族保存变体），并有与命令行逐节点比对的测试。

**按多个 User-Agent 抓取。** 命令行可以重复 `--user-agent` 或 `--client`，`/sub` 和 `/api/fetch` 可以重复 `ua=`、`client=`：每个订阅链接按每个 User-Agent 各抓一次（多个链接并行，同一链接的各 User-Agent 依次抓取、第一个最先，因为这些请求带着同一个订阅令牌，限制单个令牌抓取频率的机场会拒绝同时到达的请求；同样的私有地址防护和大小限制；`/sub` 最多 4 个 User-Agent，且链接数 × User-Agent 数不超过 `--max-urls`），按顺序作为后续来源合并。第一个 User-Agent 的回答就是订阅本身，它失败则整个请求失败；之后的 User-Agent 只是补充该客户端的写法，失败时（例如 429）跳过其回答，记一条警告，不重试（`fetch::fetch_each_lenient` 返回 `Answers { answers, skipped }`）。命令行把它们作为警告打印；`/sub` 和 `/api/fetch` 把它们计入 `X-Submorph-Diagnostics`，并逐条放进 `X-Submorph-Fetch-Warnings`（百分号编码，以 `, ` 分隔，跨域时放行）。与之前某次回答字节完全相同的回答不再加入；流量信息每个链接只算一次；代理集合用第一个 User-Agent 下载。只给一个 User-Agent 时行为与以前相同。`/api/fetch` 与 `/sub` 共用这段抓取代码（`server::fetch_query`）：只有一份回答时原样返回，有多份时合并后用 `output::mihomo::render_lossless` 输出（带 `x-variants`，不按 mihomo 能否加载删改，也不补默认策略组和规则），交给网页版再转换，结果与同参数的 `/sub` 相同（有测试）。

`user_agents.rs` 里的 User-Agent 逐字节取自各客户端 2026-12-22 时最新发布版本的源码（版本和文件行号写在 `Client::source` 里），运行时才确定的部分（平台、语言）固定成 id 里写明的值。闭源客户端（Stash、Surge、Shadowrocket、Quantumult X、Loon、Egern）的官方文档没有给出确切的 User-Agent，Karing 公开的源码缺少拼 User-Agent 的文件，Xray-core 本身不拉订阅，所以都不列；需要时用 `--user-agent` 填实际抓到的值。默认 User-Agent 即 mihomo v1.19.36 发送的 `clash.meta/v1.19.36`（2026-12-30 更新）。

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
    // 为这个客户端写的输入格式（选用节点变体），以及输出是否保留其余变体（x-variants）
    fn native_formats(&self) -> &'static [SourceFormat] { &[] }
    fn keeps_variants(&self) -> bool { false }
    // 入口：先把客户端读不了、但 submorph 拿得到内容的代理集合写成节点，
    // 再给每个节点选用适合这个目标的写法，然后 emit
    fn render(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String;
}
```

新加一个客户端（Surge、Stash、Loon、Quantumult X、Shadowrocket、Surfboard、Egern、V2Ray、Xray）就是新加一个实现 `Target` 的模块，并在 `output::targets()` 里注册。它只需要关心「怎么把 IR 写成自己的格式」以及「哪些东西写不出来，要报什么诊断」。输入端同理：新输入格式只需产出 `Config`。

### 代理集合（`proxy_providers.rs`）

mihomo 能读全部三种代理集合，Stash 和 Clash 读 http / file，Loon、Quantumult X、Egern 只读 http 订阅；sing-box、Xray、Surge、Surfboard、Shadowrocket 和分享链接一种都读不了。对客户端读不了的代理集合，只要 submorph 拿得到内容（`inline` 集合的 `payload`，或调用方放进 `ConvertOptions::proxy_provider_contents` 的下载内容），就按 mihomo 的方式把节点写进配置：

- 先用集合自己的 `filter`、`exclude-filter`、`exclude-type` 按原名筛选，再套 `override`（`proxy-name`、`additional-prefix/suffix` 改名，以及 udp、tfo、mptcp、skip-cert-verify、dialer-proxy、interface-name、routing-mark、ip-version、up/down、udp-over-tcp）。
- `use` 了这个集合的策略组，按组自己的过滤器（看改名后的名字）加入这些节点；`include-all` 本来就包含集合节点，`include-all-proxies` 只包含配置自己的节点，必要时先展开。
- 与已有节点重名时改名并报告；每个写入的集合给一条 info，说明这是转换时的快照。

命令行和 `submorph serve`（`/sub`、`POST /convert`）默认下载这些 http 集合（经过同样的私有地址防护，最多 16 个），`--no-fetch-providers` / `fetch_providers=0` 关闭。

- 请求头按 mihomo v1.19.35 的方式带上集合的 `header`（`adapter/provider/parser.go`、`component/http/http.go`）：每个名字对应一组值，其中的 `User-Agent` 替换默认值；`Host`（Go 也忽略）、`Accept-Encoding`、`Content-Length` 等分帧头、`Connection` 等逐跳头和 `Proxy-*` 不发送并给 info；名字不合法或值里有换行的给警告不发送。重定向离开原主机（及其子域名）时，像 Go 的 HTTP 客户端一样去掉 `Authorization`、`Cookie` 等凭据头（`fetch::fetch`）。
- `file` 集合只有命令行读：`FetchOptions::provider_dir` 相当于 mihomo 的主目录（`-d`），命令行取 `--home-dir`，默认第一个输入文件所在的目录（标准输入和 URL 没有目录，不读）。相对路径从这里算，清理 `.`、`..` 后落在目录之外的（包括目录外的绝对路径）拒绝，与 mihomo `constant/path.go` 的 `Resolve` / `IsSafePath` 一致。服务器从不设置它，所以从不读本地文件；没读到的 `file` 集合在诊断里说明只有命令行能读。网页版、WebAssembly 和 `/api/convert` 不下载。没有内容的集合留给目标报告；某个策略组因此只剩 DIRECT 时，会单独给一条警告。

### mihomo

保留原来的节点、策略组、规则、规则集、DNS 和其余顶层设置。来自 sing-box 的输入会转成等价的 mihomo 写法。

- `ConvertOptions::mihomo_version`（`MihomoVersion`：1.19.34 / 1.19.36，默认 1.19.34；`output/mihomo/version.rs`）决定写不写之后才加入的代理和监听类型。mihomo 遇到不认识的代理类型会拒绝整份配置（`adapter/parser.go` 的 `switch proxyType` 以 `unsupport proxy type` 结束），而且 mihomo 在补丁版本里加类型，所以版本档用完整版本号，给出的版本取不高于它的最新一档（1.19.35 属于 1.19.34）。需要 1.19.36 的：NaiveProxy 代理（`adapter/parser.go:198`）、带 `server-key` 的 Sudoku v2 代理（`adapter/outbound/sudoku.go:66`、`:185-186`；旧版忽略这个键、按 v1 用用户私钥握手，v2 服务端不会应答）、NaiveProxy 监听器（`listener/parse.go:178`）和带 `users` 的 Sudoku v2 监听器。低于所需版本时丢弃并报告该选哪个版本；默认取最旧版本，理由同 sing-box。
- NaiveProxy 代理按 mihomo v1.19.36 的 `adapter/outbound/naive.go:32-50` 写：TLS 设置只有 `sni`、`ech-opts` 和受信任的 `ca`，没有 QUIC 拥塞控制，其余逐项丢弃并报告。

### sing-box（1.12+）

- 规则用 `rule_set`。`GEOSITE`/`GEOIP` 映射成 SagerNet 的 sing-geosite / sing-geoip 远程规则集；MetaCubeX meta-rules-dat 的 mihomo 规则集映射到同仓库 `sing` 分支的 .srs。映射不了的规则集报错，不瞎猜。
- 用户可以用 `--provider NAME=FILE` 提供规则集内容，内联成 sing-box 的 inline 规则集。
- DNS 用 1.12 的新服务器格式（`type` + `server`），fake-ip、规则、策略都转。
- 输出按 1.12 格式写，之后的版本都能加载。`ConvertOptions::sing_box_version`（`SingBoxVersion`：1.12 / 1.13 / 1.14，默认 1.12）只决定写不写之后才加入的出站类型：NaiveProxy 需要 1.13，Snell 需要 1.14。sing-box 遇到不认识的出站类型会拒绝整份配置，所以低于所需版本时丢弃节点并报告该写哪个版本。默认取最旧版本，因为少一个节点只影响这个节点，而多一个不认识的类型会让旧内核整份配置无法启动。
- Snell：v4 / v6 原样写（`psk`、`obfs_mode` / `obfs_host` 仅 v4 且只有 `http`、`tls`，mihomo 的 `reuse`、`userkey`，`mode` 仅 v6）；v5 写成 v4（sing-box 没有 v5 客户端，v5 服务端兼容 v4 客户端），以 info 报告丢失 QUIC Proxy Mode；v1–v3 丢弃。Surge、Loon 的 `reuse` 和 Surge v6 的 `mode` 读入时按 mihomo 的键名存进节点的 `extra`，sing-box、mihomo、Surge 都写出；Surfboard 没有 `reuse`，以 info 报告。
- mihomo v1.19.36 的 NaiveProxy 监听器（`listener/inbound/naive.go:13-25`）转成 sing-box 的 `naive` 入站（`option/naive.go`）：用户、网络（mihomo 默认只听 TCP，`listener/naive/server.go:132-134`；sing-box 默认两者都听，所以显式写出）和 1.13 起的 QUIC 拥塞控制；走 QUIC 时两边都要求 TLS。
- SSH：sing-box（v1.14.12 `protocol/ssh/outbound.go:104-119`，golang.org/x/crypto v0.55.0）不认识 mihomo v1.19.36 新支持的 ML-DSA 密钥（`ssh-mldsa44-ed25519`，metacubex/ssh v0.1.1 `keys.go:61`、`certs.go:48`），遇到解析不了的密钥会拒绝整份配置。所以去掉这类主机密钥和主机密钥算法（保留其余）；节点另有密码时去掉 ML-DSA 私钥（OpenSSH 私钥的公钥部分明文存放，即使私钥加密也能读出类型）；什么都不剩时丢弃节点。都会报告。
- sing-box 没有 fallback 和 load-balance 策略组，转成 urltest 并报告；没有 SSR，丢弃并报告。
- 入站：`mixed-port` 等端口、`tun`，以及 mihomo 的 `listeners`（mixed、http、socks、redir、tproxy、tun、tunnel、shadowsocks、vmess、naive）和 `tunnels`（转成带 `override_address` 的 direct 入站）。`authentication` 用于没有自己 `users` 的 HTTP / SOCKS / mixed 入站。监听器或隧道指定了 `proxy`（或监听器指定了子规则 `rule`）时，生成按入站匹配的路由规则，排在 DNS 劫持和其他所有规则之前，与 mihomo 一样先于规则列表处理；子规则没匹配上的流量走 DIRECT。例外是绑定了 `proxy` / `rule` 的 TUN 监听器：mihomo 在交给监听器的策略之前先应答它的 DNS（`listener/sing_tun/server.go`、`dns.go`），所以为这个入站生成的 `hijack-dns` 规则排在它的策略规则之前：`dns-hijack` 里的每个地址（`any` 表示任意地址的该端口），以及 TUN 每个地址的下一个地址的 53 端口。
- 其余 sing-box 没有对应项的顶层设置逐个报告；`external-ui` / `external-ui-url` 写进 Clash API。
- Clash API 的 `default_mode` 用小写（`rule` / `global` / `direct`）。有选择组时开启 `cache_file`，重启后保留选择（对应 mihomo 默认开启的 `profile.store-selected`；设为 `false` 则不开启）；fake-ip 时同时 `store_fakeip`（`profile.store-fake-ip: false` 关闭）。
- 裸节点列表（没有策略组和规则）会补一个 `PROXY` 选择组、最终规则；整份配置一个入站都没有时，再补一个本地 mixed 入站，保证输出能直接用；`--no-defaults` 关掉。

### Xray-core（`xray.rs`）

- 按 Xray-core v26.11.9 的配置加载代码（`infra/conf`）写：扁平的出站 `settings`、`streamSettings`（`rawSettings` / `xhttpSettings` / `hysteriaSettings`），Hysteria2 的混淆、端口跳跃和带宽写进 `finalmask`。v26 已删除的 HTTP/2 和 QUIC 传输、`allowInsecure` 等写不出的内容丢弃并报告。SSR、TUIC、AnyTLS 等 Xray 没有的协议丢弃并报告。
- Xray 没有策略组：`select` 取第一个成员；`url-test`、`fallback`、`load-balance` 转成负载均衡器（`leastPing` / `roundRobin` / `random`），由 observatory 测延迟。负载均衡器按标签前缀选成员，所以一个标签是另一个标签开头的节点会被改名。`relay` 转成逐跳的 `dialerProxy`。
- 规则：`GEOSITE` / `GEOIP` 用 Xray 自带数据库的 `geosite:` / `geoip:`；MetaCubeX meta-rules-dat 和 SagerNet sing-geosite / sing-geoip 的规则集按分类名换成 `geosite:` / `geoip:`；其他规则集需要 `--provider NAME=FILE` 内联。用到 Xray-core 发布包自带的 geoip.dat 里没有的 GEOIP 代码时提示换用完整的 geoip.dat。
- 端口、`tun`、`listeners`（mixed / http / socks / redir / tproxy / tun / tunnel / shadowsocks / vmess）、`tunnels` 转成入站（`xray/inbounds.rs`），语义与 sing-box 目标一致：`authentication` 用于没有自己 `users` 的 HTTP / SOCKS / mixed 入站；监听器或隧道的 `proxy`、监听器的 `rule`（子规则展开，其余走 DIRECT）转成按 `inboundTag` 匹配的路由规则，排在 DNS 劫持和其他规则之前；`IN-TYPE` 匹配该类型的全部入站；同名入站改名并报告；只有一个入站都没有时才补 127.0.0.1:7890 的 mixed 入站。其余顶层键逐个报告。
- `ConvertOptions::xray_version`（`XrayVersion`：26.11.9 / 26.12.22，默认 26.11.9；`output/xray/version.rs`）：v26.12.22 弃用 `blackhole`，把它构建成带一条拦截 `firewall` 规则（不延迟、不记日志）的 `freedom`（`infra/conf/blackhole.go:22-28`），所以 26.12.22 的 `REJECT` 直接写成这样（`infra/conf/freedom.go:48-57`、`:343-347`）；之前的版本没有 `firewall`，仍写 `blackhole`。
- `xray` 指这个目标；v2rayN、v2rayNG 用的分享链接仍是 `v2ray` / `v2rayn` / `base64`。

## 诊断（`diag.rs`）

每条诊断有级别（info / warning / error）、类别（Repaired、Invalid、Unsupported、Approximated、FieldDropped、Renamed）、位置（如 `proxy "HK 01"`、`rule #12`、`dns`）、可选字段名和一句说明。命令行可以输出文本或 JSON；`--strict` 在有东西被丢弃时以状态码 2 退出，方便 Zephyr 这样的调用方判断。
