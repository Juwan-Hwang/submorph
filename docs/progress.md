# 进度、下一步和接手说明

更新于 2026 年 12 月 16 日。这份文档写给接手的人（或另一个 AI）：不看任何聊天记录，读完 `docs/` 就能接着做。

先读的顺序：[requirements.md](requirements.md) → [design.md](design.md) → [benchmark.md](benchmark.md) → 本文 → [research.html](research.html)。

## 当前状态：全部目标格式已实现，未发布

| 部分 | 状态 |
|---|---|
| 输入 | Clash/Mihomo YAML 与 JSON、sing-box JSON（含旧版 geoip/geosite、旧 DNS 格式）、Surge/Surfboard、Loon、Quantumult X、分享链接、Base64。检测顺序见 `src/input/mod.rs` 的 `parse_inner`：Surge → Loon → QX → JSON → 链接 → YAML |
| 输出 | mihomo、sing-box 1.12+、Stash、原版 Clash / Clash Premium、Surge、Surfboard、Quantumult X、Loon、Shadowrocket、Egern、V2Ray Base64、纯 URI 链接 |
| 诊断 | 每个丢弃或近似的节点、字段、策略组、规则都有一条诊断（Unsupported / Approximated / FieldDropped / Repaired / Invalid） |
| 测试 | `cargo test` 共 201 个，全过；clippy `-D warnings`、`fmt --check` 通过 |
| 网页版 | `web/`：真实引擎编译为 WebAssembly（`crates/submorph-wasm`，契约在 `src/api.rs`），与命令行输出逐字节一致；体积、耗时见 [web.md](web.md) |
| 订阅抓取与合并 | 命令行可直接给订阅链接、多个输入合并（`src/fetch.rs`、`src/merge.rs`，`fetch` 特性随 `cli` 默认开启） |
| 服务器 | `submorph serve`（`server` 特性，默认关闭；`src/server/`）：`/sub`、短链接、转换 API、网页、令牌、限流、SSRF 防护。部署见 [deploy/README.md](../deploy/README.md)，Docker/systemd/反代没测 |
| 对比基准 | 进行中（`bench/score.py`、`docs/benchmark.md` 在 bench 分支上补） |

代码约 31800 行 Rust（`src/`）。

## 验证方式与结果

- 内核加载：mihomo v1.19.34、sing-box 1.12.12 和 1.14.4。bench/samples 和 30 份真实订阅转 mihomo / sing-box 的输出全部能加载。
- 其他目标：真实订阅转每个目标都成功；Surge、Surfboard、Loon、QX、Shadowrocket、Stash、Clash 的输出再用 submorph 读回并转 mihomo，全部能被 mihomo 加载。Egern 没有输入解析器，不做读回。
- 原版 Clash 输出在 Clash Premium 2023.08.17 上全部能加载；开源 Clash 1.18 只拒绝 Premium 专有功能（RULE-SET、`mode: script`），输出里有诊断说明。
- **没测**：Stash、Surge、Surfboard、Loon、Quantumult X、Shadowrocket、Egern 这些客户端本身没有可用的 Linux 检查器，输出只按官方文档核对、并经 submorph 读回检查，没在真机 App 里加载过。

## 已知限制

- Egern 没有输入解析器。
- GEOSITE 在 QX / Shadowrocket / Egern 上映射到 blackmatrix7 列表（近似，有警告）；表外的分类会被丢弃并报错。
- 原版 Clash：GEOSITE 转成 RULE-SET，开源内核无法加载（Premium 可以）。
- Shadowrocket 的 AnyTLS 行、`mport` 等键来自分享链接格式，手册未写明。
- 节点可达性不在范围内：转换不连接服务器。

## 下一步

0. 在真实服务器上跑一遍 Dockerfile、systemd 单元和 Caddy/Nginx 配置（目前没测），记录镜像体积。

1. 合并 bench 分支：跑分结果写入 benchmark.md，只在数据支持时写"超越"。
2. 模糊测试与大样本性能、内存测量。
3. 发布准备：版本号、CHANGELOG、二进制构建。
