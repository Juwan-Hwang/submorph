# 进度、下一步和接手说明

更新于 2026 年 12 月 18 日。这份文档写给接手的人（或另一个 AI）：不看任何聊天记录，读完 `docs/` 就能接着做。

先读的顺序：[requirements.md](requirements.md) → [design.md](design.md) → [benchmark.md](benchmark.md) → 本文 → [research.html](research.html)。

## 当前状态：全部目标格式已实现，未发布

| 部分 | 状态 |
|---|---|
| 输入 | Clash/Mihomo YAML 与 JSON、sing-box JSON（含旧版 geoip/geosite、旧 DNS 格式）、Surge/Surfboard、Loon、Quantumult X、分享链接、Base64。检测顺序见 `src/input/mod.rs` 的 `parse_inner`：Surge → Loon → QX → JSON → 链接 → YAML |
| 输出 | mihomo 1.19.34 / 1.19.36（`--mihomo-version`，默认 1.19.34）、sing-box 1.12–1.14（`--sing-box-version`，默认 1.12）、Xray-core JSON 26.11.9 / 26.12.22（`--xray-version`，默认 26.11.9）、Stash、原版 Clash / Clash Premium、Surge、Surfboard、Quantumult X、Loon、Shadowrocket、Egern、V2Ray Base64、纯 URI 链接 |
| 诊断 | 每个丢弃或近似的节点、字段、策略组、规则都有一条诊断（Unsupported / Approximated / FieldDropped / Repaired / Invalid） |
| 测试 | `cargo test` 共 201 个，全过；clippy `-D warnings`、`fmt --check` 通过 |
| 网页版 | `web/`：真实引擎编译为 WebAssembly（`crates/submorph-wasm`，契约在 `src/api.rs`），与命令行输出逐字节一致；体积、耗时见 [web.md](web.md) |
| 订阅抓取与合并 | 命令行可直接给订阅链接、多个输入合并（`src/fetch.rs`、`src/merge.rs`，`fetch` 特性随 `cli` 默认开启） |
| 服务器 | `submorph serve`（`server` 特性，默认关闭；`src/server/`）：`/sub`、短链接、转换 API、网页、令牌、限流、SSRF 防护。部署见 [deploy/README.md](../deploy/README.md)，Docker/systemd/反代没测 |
| 对比基准 | 进行中（`bench/score.py`、`docs/benchmark.md` 在 bench 分支上补） |

代码约 31800 行 Rust（`src/`）。

## 验证方式与结果

- 内核加载：mihomo v1.19.34、sing-box 1.12.12 和 1.14.10。bench/samples 和 30 份真实订阅转 mihomo / sing-box 的输出全部能加载。Xray 目标：bench/samples 的输出在 Xray-core v26.11.9 上 `run -test` 全部通过。
- 其他目标：真实订阅转每个目标都成功；Surge、Surfboard、Loon、QX、Stash、Clash 的输出再用 submorph 读回并转 mihomo，全部能被 mihomo 加载。Egern 没有输入解析器，不做读回；Shadowrocket 也没有专门的解析器（它的 `.conf` 会被当成 Surge 读，多数节点按 Surge 语法报错丢弃），所以 CI 对这两个只做形状检查。
- 原版 Clash 输出在 Clash Premium 2023.08.17 上全部能加载；开源 Clash 1.18 只拒绝 Premium 专有功能（RULE-SET、`mode: script`），输出里有诊断说明。
- **没测**：Stash、Surge、Surfboard、Loon、Quantumult X、Shadowrocket、Egern 这些客户端本身没有可用的 Linux 检查器，输出只按官方文档核对、并经 submorph 读回检查，没在真机 App 里加载过。

## CI（2026-12-18）

- `ci.yml`（每次 push / PR）：fmt、clippy `-D warnings`（全目标全特性）、`cargo test`（默认和全特性）、`submorph-wasm` 的 wasm32 clippy 与构建、网页 `npm ci` + tsc + eslint + vitest（含 wasm/CLI 逐字节一致测试）、Dockerfile 构建（不推送）。
- `kernels.yml`：`scripts/kernel-check.py` 把 `bench/samples` 里每个样例转成每个目标，再放进真实内核加载。sing-box：v1.12.0（最低支持）、最新稳定版、最新预发布版；Xray-core：v26.11.9（最低支持）、最新稳定版、最新预发布版（发布包自带 geoip.dat / geosite.dat）；mihomo：v1.19.34（最低支持）、最新稳定版、Prerelease-Alpha（每个内核都用为它的版本写出的输出）；Clash Premium 2023.08.17（GitHub 发布已随仓库删除，用作者在 Docker Hub 上的官方镜像，按 digest 固定，取出其中的二进制和 Country.mmdb）。映射：`sing-box` → sing-box `check`；`xray` → `xray run -test`；`mihomo`、`clash` → `mihomo -t`；`clash` 另加 Premium `-t`（规则 / 代理提供者的 URL 指到本机回环服务器）。Stash 输出不进 mihomo：Stash 有自己的键名（`user`、`up-speed`）、规则集不写 `type`，mihomo 会拒绝；它和 Surge、Surfboard、QX、Loon、V2Ray、URI 一样用 submorph 读回，要求有节点且没有 error 诊断。Shadowrocket、Egern 只做形状检查。
- 触发：改动转换器的 push / PR、每周一次、每天一次（只有内核出了新版本才真正跑，已测版本记在 actions cache 里）、手动。预发布版 `continue-on-error`，只警告；稳定版在定时任务里失败时自动开（或追加评论到）标题为「Kernel compatibility: <内核> <版本> fails」的 issue。结果表写到 job summary。
- 本地：`scripts/fetch-kernel.sh <sing-box|xray|mihomo|clash-premium> <tag> <dir>` 下载内核并打印路径，`SUBMORPH_KERNEL_SINGBOX` / `SUBMORPH_KERNEL_XRAY` / `SUBMORPH_KERNEL_MIHOMO` / `SUBMORPH_KERNEL_CLASH_PREMIUM` 指向内核后运行 `python3 scripts/kernel-check.py`（`--no-roundtrip` 只测内核）。2026-12-18 本地结果：sing-box 1.12.0、1.12.12、1.14.4、1.14.9、1.15.0-beta.1，mihomo v1.19.34、v1.19.35、alpha-148bb6b，Clash Premium 2023.08.17 全部通过。2026-12-31 本地结果：mihomo v1.19.34、v1.19.36，sing-box 1.12.0、1.14.12（1.15.0-beta.7 只警告，也通过），Xray-core v26.11.9、v26.12.22 全部通过（各自版本的输出）；`scripts/kernel-types.py` 对 mihomo v1.19.36、sing-box v1.14.12、Xray-core v26.12.22 没有新类型。
- `kernels.yml` 的 `types` 任务：读取三个内核最新稳定版的源码（tag 的 tarball），用 `scripts/kernel-types.py` 列出代理和监听类型，与 `.github/kernel-types/{mihomo,sing-box,xray}.txt` 比较；有新类型时失败，定时运行时每个内核按标题去重开一个 issue（列表变化时更新）。
- Dependabot：GitHub Actions、cargo、`web/` 的 npm，每周。

## 已知限制

- Egern 没有输入解析器。
- GEOSITE 在 QX / Shadowrocket / Egern 上映射到 blackmatrix7 列表（近似，有警告）；表外的分类会被丢弃并报错。
- 原版 Clash：GEOSITE 转成 RULE-SET，开源内核无法加载（Premium 可以）。
- Xray 没有可选择的策略组：`select` 取第一个成员，`url-test` / `fallback` / `load-balance` 转成负载均衡器（观测器测延迟）。
- Shadowrocket 的 AnyTLS 行、`mport` 等键来自分享链接格式，手册未写明。
- 节点可达性不在范围内：转换不连接服务器。

## 下一步

0. 在真实服务器上跑一遍 Dockerfile、systemd 单元和 Caddy/Nginx 配置（目前没测），记录镜像体积。

1. 合并 bench 分支：跑分结果写入 benchmark.md，只在数据支持时写"超越"。
2. 模糊测试与大样本性能、内存测量。
3. 发布准备：版本号、CHANGELOG、二进制构建。
