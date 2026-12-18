# submorph 网页版（web/）

一个纯静态、可离线的订阅转换页面。转换在浏览器的 Web Worker 中由真正的 submorph 引擎（WebAssembly）完成，粘贴的内容不会离开页面。需要让客户端「订阅」并自动更新时，用自己部署的 `submorph serve`（服务器模式）：页面由该服务器提供时会自动连接，部署方法见 [deploy/README.md](../deploy/README.md)。

> 现状：页面运行的是**真正的 submorph 引擎**——Rust 核心编译成 WebAssembly（`crates/submorph-wasm`，前端封装在 `web/src/wasm/engine.ts`），在 Web Worker 中执行。对 `bench/samples/` 下全部 6 个样例 × 12 个目标，网页输出与命令行 `submorph -t <目标>` 的输出**逐字节相同**（`web/tests/wasm.test.ts`，设置 `SUBMORPH_BIN` 时运行；CI 中也运行）。只有当 wasm 模块缺失或加载失败时才退回**模拟引擎**（`web/src/mock/`），此时顶部徽标显示「模拟引擎」并提示加载失败原因。

## 竞品对比

2026-12 调研以下网页转换器（页面与打包后的 JS 存于调研目录，逐项从界面文案、请求参数和官方 README 中读出）。

| 简称 | 网站 | 底层 | 来源 |
| --- | --- | --- | --- |
| Dler | sub.dler.io | sub-web 前端（v0.9.0）+ 公共 subconverter 后端 | https://sub.dler.io/ 页面 |
| Amy | amyconvert.com | sub-web 分支 + 公共 subconverter 后端 | https://amyconvert.com/ 页面与其 JS 包 |
| WCC | sub-web.wcc.best | sub-web 分支 + 公共 subconverter 后端 | https://sub-web.wcc.best/ 页面与其 JS 包 |
| V1 | sub.v1.mk | sub-web 分支（肥羊增强版）+ 公共后端 | https://sub.v1.mk/ 页面与其 JS 包 |
| Nex | nexconvert.com | Nexitally 机场的官方转换页 | 本次抓取被 403 拦截，功能**未核实**；归属见 https://subconverter.org/ 列表 |
| SL.dev | sublink.dev | 未核实（Cloudflare 质询页，拿不到页面） | 归属见 https://subconverter.org/ 列表 |
| SLW | sub.haitunt.org | Sublink Worker（Cloudflare Workers / Node） | 页面 + https://github.com/7Sageer/sublink-worker |
| SubBoost | subboost.org | SubBoost（Next.js，需登录、服务器存储） | https://github.com/SubBoost/subboost |
| SH | scripthub.vercel.app | Script Hub：重写/模块/规则集转换 | https://scripthub.vercel.app/ 页面 |

**功能矩阵**（✓ 有；– 没有；? 未核实；「本地」= 在浏览器内完成，不把订阅交给第三方）

| 功能 | submorph | Dler | Amy | WCC | V1 | Nex | SL.dev | SLW | SubBoost | SH |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 转换在本地完成，订阅不发给公共后端 | ✓ 本地 wasm | – | – | – | – | ? | ? | – | – | 部分（「纯前端转换」仅限本地文本） |
| 直接粘贴完整配置 / 打开文件 | ✓ | – | – | – | – | ? | ? | ✓ | ✓ | ✓ |
| 合并多个订阅 | ✓ | ✓ | ✓ | ✓ | ✓ | ? | ? | ✓ | ✓ | – |
| 页面内预览输出 | ✓ 语法高亮、虚拟滚动 | – | – | – | – | ? | ? | – | ✓ | ✓ |
| 逐节点说明保留/近似/丢弃及原因 | ✓ 报告 + 节点表 | – | – | – | – | ? | ? | – | – | – |
| 全部客户端兼容矩阵 | ✓ 12 个目标 | – | – | – | – | ? | ? | – | – | – |
| 改动前后对比（diff） | ✓ 合并/并排 | – | – | – | – | ? | ? | – | – | – |
| 包含/排除节点（正则） | ✓ | ✓ | ✓ | ✓ | ✓ | ? | ? | – | ✓（按来源/地区） | – |
| 重命名规则 | ✓ | ? | ✓ new_name | ✓ new_name | ✓ 节点命名 | ? | ? | – | ✓ | – |
| 旗帜 emoji 添加/去除 | ✓ | ? | ✓ | ✓ | ✓ | ? | ? | – | – | – |
| 排序 | ✓ 名称/地区 | ? | ✓ | ✓ | ✓ | ? | ? | – | – | – |
| UDP / TFO / 跳过证书验证 | ✓ 三态 | ? | ✓ | ✓ | ✓ | ? | ? | – | – | – |
| 名称前加协议（append_type） | ✓ | ? | ✓ | ✓ | ✓ | ? | ? | – | – | – |
| 去重 / 去除信息条目 | ✓ | – | – | – | – | ? | ? | – | – | – |
| 只输出节点（Node List） | ✓ | ✓ | ✓ | ✓ | ✓ | ? | ? | – | – | – |
| 规则预设 | ✓ 精简/均衡/全面 | ✓ 远程配置 | ✓ ACL4SSR | ✓ | ✓ | ? | ? | ✓ 三档 | ✓ 模板库 | – |
| 逐类别挑选分流规则 | ✓ 自定义（本轮新增） | – | – | – | – | ? | ? | ✓ | ✓ | – |
| 自定义规则行 | ✓（含 GEOSITE/GEOIP） | – | – | – | – | ? | ? | ✓ | ✓ | – |
| 自动测速组 / 按地区分组 | ✓ | 靠远程配置 | 靠远程配置 | 靠远程配置 | 靠远程配置 | ? | ? | – | ? | – |
| 输出文件名 | ✓ | ✓ | ✓ | ✓ | ✓ | ? | ? | – | – | – |
| 可自动更新的订阅链接 | ✓ 用户自建 `submorph serve` | ✓ 公共后端 | ✓ 公共后端 | ✓ 公共后端 | ✓ 公共后端 | ? | ? | ✓ | ✓ 登录后 | ✓ |
| 短链接 | ✓ 自建服务器 | ✓ | ✓ | ✓ | ✓ 可自定后缀 | ? | ? | ✓ 可自定路径 | – | – |
| 二维码 | ✓ | – | – | – | – | ? | ? | ✓ | – | – |
| 一键导入客户端 | ✓ 8 个客户端 | ✓ 仅 Clash | ✓ 仅 Clash | ✓ 仅 Clash | – | ? | ? | – | – | ✓ |
| 解析已有转换链接回填设置 | ✓ subconverter 与 submorph 链接 | ✓ | – | ✓ | ✓ 长/短链接 | ? | ? | – | – | – |
| 分享设置（不含订阅内容） | ✓ `#setup=` 链接 | – | – | – | – | ? | ? | – | – | – |
| 自定义后端 | ✓ 自己的服务器 | ✓ | ? | ✓ | ✓ | ? | ? | – | – | – |
| 托管配置更新间隔（interval） | –（见下） | – | – | – | ✓ | ? | ? | – | ✓ 自动刷新 | – |
| TLS 1.3 / XUDP 开关、QX 设备 ID | –（见下） | – | – | – | ✓ | ? | ? | – | – | – |
| 规则展开（expand） | –（见下） | – | – | ✓ | ✓ | ? | ? | – | – | – |
| 深色模式 | ✓ 跟随系统 | – | – | – | – | ? | ? | ✓ | ✓ | – |
| 多语言 | ✓ 中/英 | – | – | – | – | ? | ? | ✓ 4 种 | – | – |
| 命令面板与快捷键 | ✓ | – | – | – | – | ? | ? | – | – | – |
| 离线可用（PWA） | ✓ | – | – | – | – | ? | ? | – | – | – |

「–」表示在该站页面、JS 包或 README 里没有找到；网站可能隐藏了我们没看到的功能。Dler 的「更多选项」在抓到的页面中是折叠的，其中各项标「?」。Nex 与 SL.dev 拿不到页面，全部标「?」。

**有意不做的竞品功能**

| 功能（出现在） | 不做的原因 |
| --- | --- |
| 自定义 JS 筛选/排序脚本（V1）、Script Hub 的脚本转换与 eval（SH） | 在页面里执行用户或第三方脚本，与「本地、可审计、不执行外来代码」的定位冲突 |
| 代管他人订阅、上传远程配置、Gist 同步、账号与自动刷新（V1、Amy、WCC、SubBoost） | 需要替用户长期保存订阅或配置；submorph 只连用户自己的服务器 |
| 域名解析（subconverter 的服务端解析） | 浏览器内做 DNS 只能走第三方 DoH，会泄露节点域名 |
| 浏览器内自定义 User-Agent（V1） | 浏览器的 fetch 不允许改 UA；服务器模式按服务器配置抓取 |
| DoH 预设、网易云解锁模板、Tailscale、链式代理/中转组（Amy、WCC、SubBoost） | 属于特定网络方案的模板，不是格式转换；链式代理各客户端语义差异大，转换结果无法如实报告 |
| Script Hub 的模块/重写/插件转换（SH） | 另一个领域（重写脚本），不是订阅转换 |

**本轮没做、仍在范围内的**

- 托管配置更新间隔（Surge `#!MANAGED-CONFIG … interval=`、QX 远程资源间隔）：只对服务器模式的订阅链接有意义，需要改 Rust 服务端输出，本轮只改前端，没做。
- TLS 1.3、XUDP、QX 设备 ID 开关：要先确认引擎在 sing-box 中转形态下能否把这些字段如实映射到各客户端，本轮没做。
- 规则展开：需要在浏览器里抓取第三方规则列表（跨域、可用性不受控），没做。
- 粘贴自己的基础配置（SLW 的 Base Config）：没做；目前可用「合并另一个来源」带入一份完整配置的分组与规则，但不等同。

## 我们的做法

**功能**

- **本地转换**：Rust 引擎编译为 WebAssembly，在 Web Worker 中运行；页面顶部明确提示「全部在本地运行」。
- **布局**：三栏信号链——01 来源、02 客户端、03 结果。客户端栏每项显示「保留/总数」和保留比例条，选之前就知道哪个客户端会丢节点；平板为两栏（客户端横排在上），手机为单栏、客户端栏吸顶，底部固定复制/保存。
- **输入**：粘贴、拖放、打开文件、订阅链接（浏览器直取；跨域失败时经自建服务器 `/api/fetch` 取回原文）、合并多个来源；粘贴 subconverter / submorph 转换链接时识别并一键回填其设置。
- **结果**：摘要带（保留数、来源 → 目标、保留/近似/丢弃分段条，点图例跳到对应节点）；六个标签页——配置（高亮、行号、虚拟滚动）、节点（搜索、筛选、原因）、报告（按丢弃/改动/修复分组，可搜索）、变化（与上一次结果的行级 diff，合并/并排，可固定基准）、兼容矩阵、分享（服务器模式、短链接、二维码、8 个客户端一键导入、`#setup=` 设置链接）。
- **节点处理**（「处理」标签）：包含/排除正则、排除协议、去信息条目、去重、重命名规则、前缀、旗帜 emoji、协议前缀、排序、UDP/TFO/证书三态、自动测速组与按地区分组、规则预设（精简/均衡/全面/**自定义类别**）、自定义规则行、只输出节点、文件名；处理经 sing-box 结构化形态完成，sing-box 装不下的节点会在报告中列出。
- **命令面板**：`Ctrl/⌘+K`，模糊搜索客户端与命令，显示各客户端保留数；其他快捷键见页脚。
- **中英双语、浅/深/跟随系统主题、PWA 离线**；Service Worker 只缓存本站产物，从不处理跨域请求。
- **无障碍**：原生单选组与 ARIA 标签页、可见焦点、对比度 AA；axe-core 在下列 17 个场景 0 违规。

**设计取舍**

- **不用框架**：原生 TypeScript + DOM，运行时零依赖。
- **首屏只装首屏要用的**：结果视图（高亮器、虚拟列表、摘要）与第一次转换并行加载；处理、报告、变化、分享、命令面板的代码和文案（`src/i18n/en-more.ts` / `zh-more.ts`）都在打开时才加载；只有页面由服务器提供（`api/health` 返回 JSON）时才加载服务器客户端。
- **首屏零布局偏移**：客户端栏、空状态、摘要带的英文版写在 `index.html` 里，脚本到来前就占好位置；`⌘K`/`Ctrl K` 由首屏前的内联脚本决定；数字位留足宽度。
- **不碰第三方后端**；**引擎契约先行**；**二维码自写**；**短链接由自建服务器加密存储**（同前）。

## 一键导入 URL Scheme 来源

| 客户端 | Scheme | 来源 |
| --- | --- | --- |
| sing-box | `sing-box://import-remote-profile?url=<编码>#<名称>` | sing-box 官方客户端文档 https://sing-box.sagernet.org/clients/general/ |
| Surge | `surge:///install-config?url=<编码>` | Surge 手册 URL Scheme 一节（manual.nssurge.com/others/url-scheme） |
| Stash | `stash://install-config?url=<编码>`（也接受 `clash://`） | https://stash.wiki/en/faq/url-schema |
| Loon | `loon://import?sub=<编码>`（安装远程配置；`nodelist=` 是节点订阅） | https://nsloon.app/en/docs/Scheme |
| Quantumult X | `quantumult-x:///add-resource?remote-resource=<编码的 JSON {"server_remote":["url, tag=名称"]}>` | https://github.com/crossutility/Quantumult-X/blob/master/url-scheme.md |
| Shadowrocket | `shadowrocket://add/sub://<URL 安全 base64，无填充>?remark=<编码>` | **非官方**，社区约定，界面中标注「社区方案」 |
| Egern | `egern:/profiles/new?name=<编码>&url=<编码>` | https://egernapp.com/docs/url-scheme/ |
| Clash / mihomo 系（Clash Verge Rev 等） | `clash://install-config?url=<编码>` | https://clashverge.dev/guide/url_schemes |

Surfboard、V2Ray（base64）和 URI 列表没有导入 scheme，页面提示复制链接或扫码。

## 开发

```sh
cd web
npm ci
sh scripts/build-wasm.sh   # 构建 wasm 引擎到 src/wasm/pkg/（需要 wasm32-unknown-unknown 目标与同版本 wasm-bindgen-cli；有 wasm-opt 时自动 -Oz）
npm run dev        # 本地开发
npm test           # vitest
npm run typecheck  # tsc
npm run lint       # eslint
npx vite build     # 输出到 web/dist
```

- `?demo` 载入示例订阅（全部为 example.com 上的假数据），`?tab=matrix` 等直接打开对应标签页。
- 不构建 wasm 也能开发：`loadEngine()` 找不到模块时退回模拟引擎并显示徽标。
- GitHub Pages 由 `.github/workflows/pages.yml` 发布：先安装 wasm32 目标、与 `Cargo.lock` 同版本的 wasm-bindgen-cli 和 binaryen，构建 wasm 与命令行，再做类型检查、lint、测试（含 wasm/命令行逐字节一致性测试）和 `vite build`。

## 体积与性能

wasm 一节为 2026-12-17 测量：`scripts/build-wasm.sh`（`profile.wasm`：opt-level z、fat LTO、codegen-units 1、panic=abort；再 `wasm-opt -Oz`，binaryen 132）后 `npx vite build`，本机 vite preview，headless Chromium，2 核 arm64 机器。

**wasm 模块**

| 阶段 | 原始 | gzip -9 |
| --- | --- | --- |
| cargo 输出（未 wasm-bindgen / wasm-opt） | 2.11 MB | 没测 |
| wasm-opt -Oz 后（实际发布） | 1.56 MB | 约 600 KB（`gzip -9`）/ 617 KB（Node zlib level 9）|

- 体积大头：代码段约 1.08 MB、数据段约 0.48 MB（主要是 regex 的 Unicode 表）。
- wasm 构建关闭 regex 的 `perf` 特性（核心 crate 新增默认开启的 `fast-regex` 特性，wasm 不启用）：匹配结果相同，只少了加速代码，体积由 699 KB gz 降到 601 KB gz。
- 试过只保留部分 Unicode 表（去掉 age/bool/segment）：只省约 35 KB gz，但会让 `\p{Emoji}` 之类的分组过滤正则失效（Surge 的过滤正则支持它），没有采用。opt-level s 反而更大（725 KB gz）。

**首次加载**（2026-12-18，改版后；`RUNS=3 node scripts/perf.mjs`，空页面实际请求的文件，从 `dist/` 读取后 Node zlib level 9 压缩）

| 文件 | 原始 | gzip -9 |
| --- | --- | --- |
| index.html（含客户端栏、空状态、摘要带的首屏标记与 SVG 图标） | 25.5 KB | 6.0 KB |
| 主程序 JS | 35.5 KB | 12.4 KB |
| CSS | 39.2 KB | 9.3 KB |
| 首屏文案（en） | 6.1 KB | 2.4 KB |
| Worker | 4.9 KB | 2.2 KB |
| wasm 胶水 JS | 4.2 KB | 1.7 KB |
| **HTML + JS + CSS + 文案合计（不含 wasm）** | | **33,953 B ≈ 33.2 KiB** |
| wasm | 1.56 MB | 617 KB |

- 按需加载（不在上表）：结果视图 1.1 KB gz（与第一次转换并行）、处理/报告/变化/分享/命令面板各自的模块和 2.7 KB gz 的按需文案、示例订阅、服务器客户端（只在 `api/health` 返回 JSON 时加载）。
- 模拟引擎仍在构建产物中，只在 wasm 加载失败时才请求；Service Worker 预缓存全部产物，第二次打开起不再下载 wasm。

**改版前后**（同一台机器、同一脚本；「之前」= 本轮开始时的工作树，2026-12-18 测；`RUNS=3`，取中位数，CLS 取最大值）

| 指标 | 之前 | 之后 |
| --- | --- | --- |
| 首屏 gzip（HTML+JS+CSS+文案，不含 wasm） | 36,744 B（静态估算；当时空页面还会额外请求服务器客户端 chunk，未计入） | 33,953 B（实际请求） |
| CLS，桌面 1440×900，空页面 / `?demo` | 0.150 / 0.150 | 0 / 0 |
| CLS，手机 390×844，空页面 / `?demo`（单次加载） | 0.558 / 1.05（两次偏移之和） | 0 / 0 |
| axe-core 违规（wcag2a/aa、21a/aa、22aa、best-practice） | 14 个场景中 11 个各 1 处（`label-content-name-mismatch`，命令按钮） | 17 个场景（含手机、手机深色命令面板、手机中文空页面、手机报告）全部 0 |
| FCP / LCP（空页面） | 128 / 376 ms | 180 / 424 ms |
| `?demo` 首个结果（导航开始起） | 262 ms（最长 288） | 279 ms（最长 293） |
| 切换客户端（点击到下一帧） | 13.2 ms（最长 17.2） | 14.2 ms（最长 23.5） |
| 切换标签页 | 16.4 ms（最长 26.1） | 14.8 ms（最长 34） |
| 5000 节点：结果出现 / 矩阵完成 | 895 / 1366 ms | 900 / 1407 ms |
| 5000 节点：真实按键打字（`keyboard.type`，间隔 40 ms，Event Timing 到下一帧） | 没测（当时脚本只有合成输入） | 中位 16 ms，最长 24 ms |
| 5000 节点：按键间隔 320 ms（每次停顿都完成一次 5000 节点转换） | 没测 | 中位 32–40 ms，最长 40–72 ms（3 次运行间波动；JS 自身耗时约 15 ms，其余为渲染，未细分） |
| 5000 节点：合成输入（`value += ' '` + input 事件，到下一帧） | 96 ms（最长 103） | 82 ms（最长 85） |
| 主线程长任务（5000 节点全过程） | 6 次，最长 94 ms | 6 次，最长 77 ms |

- FCP/LCP 的差异在本机 3 次运行的波动范围内（另两次完整运行为 164/396 ms、164/376 ms），不能据此说变快或变慢；首屏 HTML 变大是为了零布局偏移。
- 合成输入一项主要是脚本整体替换 364 KB 文本框内容的成本，不代表真实打字；真实打字以上面两行为准。打字时大输入的行数/字节统计改为停顿 150 ms 后再算。
- 慢速网络、真实手机、Lighthouse 分数：没测。

**浏览器内转换耗时**（`scripts/bench-wasm.mjs`，主线程直接调用 wasm，每项 7 次取中位数；Worker 中运行的是同一模块）

| 输入 | 节点 | 单个目标转换 | 12 目标兼容矩阵（解析一次） |
| --- | --- | --- | --- |
| `bench/samples/full.yaml`（6 KB） | 17 | 1–17 ms | 7 ms |
| 5000 节点 Clash YAML（假数据，1.1 MB，含 2000 条规则） | 5000 | 169–390 ms（mihomo 217，sing-box 274，Quantumult X 390） | 1226 ms |
| 5000 条分享链接 Base64（假数据，1.07 MB） | 5000 | 137–313 ms | 822 ms |

- wasm 下载（本机回环）+ 编译 + 实例化：40 ms（脚本输出 `initMs`）。
- 若服务器/CDN 支持 Brotli（quality 11），wasm 传输约 461 KB；GitHub Pages 实际用哪种压缩没测。
- 大输入的矩阵在 Worker 中计算，不阻塞输入；UI 每次改动会先出当前目标结果再算矩阵。

**服务器模式**（2026-12-17，本机实测 `submorph serve` release 构建，aarch64）

- 带 `server` 特性的 release 二进制 5.9 MB（thin LTO，未 strip）；不带 `server` 的大小没测。
- 本机回环抓取 6 KB 的 `full.yaml` 并转换为 sing-box：`/sub` 5 ms；短链接 `/s/…` 1 ms（服务器日志）。
- 浏览器从 `submorph serve` 打开页面、自动发现服务器并进入分享页：见截图 `served-desktop-light-share.png`、`served-mobile-dark-share.png`。
- 公网部署、Docker 镜像、Caddy/Nginx 反向代理：没测。

**截图与测量脚本**

- `PLAYWRIGHT=<playwright 的 index.mjs> AXE=<axe.min.js> node scripts/perf.mjs`：首屏体积（以空页面实际请求为准）、FCP/LCP/CLS、交互延迟、5000 节点（含真实按键打字延迟）、17 个场景的 axe 检查，输出 JSON。
- `PLAYWRIGHT=<playwright 的 index.mjs> node scripts/shots.mjs <输出目录> [场景正则]`：桌面/移动端、浅色/深色等截图，并打印首次加载实际请求的文件体积与耗时；设置 `SUBMORPH_BIN=<带 server 特性的 submorph>` 时额外启动 `submorph serve` 截取服务器模式。截图使用 Noto Color Emoji 渲染旗帜表情；CSS 字体栈末尾已加 `"Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji"`（放在通用族之后：放在前面会让数字和空格也落到表情字体上，实测会错位）。
- `PLAYWRIGHT=... node scripts/bench-wasm.mjs <文件>...`：浏览器内转换耗时。5000 节点假数据由 `bench/make_samples.py` 生成（`large.yaml`、`large.b64`，不入库）。
