# submorph 网页版（web/）

一个纯静态、可离线的订阅转换页面。转换在浏览器的 Web Worker 中由真正的 submorph 引擎（WebAssembly）完成，粘贴的内容不会离开页面。需要让客户端「订阅」并自动更新时，用自己部署的 `submorph serve`（服务器模式）：页面由该服务器提供时会自动连接，部署方法见 [deploy/README.md](../deploy/README.md)。

> 现状：页面运行的是**真正的 submorph 引擎**——Rust 核心编译成 WebAssembly（`crates/submorph-wasm`，前端封装在 `web/src/wasm/engine.ts`），在 Web Worker 中执行。对 `bench/samples/` 下全部 6 个样例 × 13 个目标，网页输出与命令行 `submorph -t <目标>` 的输出**逐字节相同**（`web/tests/wasm.test.ts`，设置 `SUBMORPH_BIN` 时运行；CI 中也运行）。只有当 wasm 模块缺失或加载失败时才退回**模拟引擎**（`web/src/mock/`），此时顶部徽标显示「模拟引擎」并提示加载失败原因。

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
| 全部客户端兼容矩阵 | ✓ 13 个目标 | – | – | – | – | ? | ? | – | – | – |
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
| 浏览器内自定义 User-Agent（V1） | 浏览器的 fetch 不允许改 UA；连接服务器时可在「以客户端身份获取」里选客户端，由服务器按其 User-Agent 抓取（见下文） |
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
- **输入**：粘贴、拖放、打开文件、订阅链接（浏览器直取；机场不允许网页读取时，经本站或访客自建的服务器 `/api/fetch` 取回原文，再在浏览器里转换；连接服务器时，链接下方的「以客户端身份获取」（`src/ui/clients.ts`，客户端列表来自 `/api/health` 的 `clients`）可选最多 4 个客户端，此时一律经服务器以这些客户端的 User-Agent 抓取，机场对它们返回不同内容时由服务器合并成保留各格式写法的 mihomo YAML；某个客户端（第一个之外）抓取失败、结果被跳过时，服务器在 `X-Submorph-Fetch-Warnings` 里列出，链接下方的提示说明有几个客户端被跳过并逐条列出原因（`input.skippedClients`），其余结果照常使用；选择存在 localStorage，自动更新链接也带上同样的 `client=`）、合并多个来源；粘贴 subconverter / submorph 转换链接时识别并一键回填其设置。
- **结果**：摘要带（可用数、来源 → 目标、保留/改写/丢弃分段条），下面只有一行提示：节点都在时是「11 个节点全部可用」，有丢弃时说后果（「2 个节点 Surge 不支持，已跳过 · 查看」，点「查看」打开节点表并筛出这些节点）。标签页：配置（高亮、行号、虚拟滚动）、节点（搜索、筛选、原因）、详情（按丢弃/改写/修复分组，可搜索）、分享（自动更新链接入口、`#setup=` 设置链接）、改动（与上一次结果的行级 diff）、兼容性（13 个客户端的矩阵），全部直接显示。
- **自动更新链接**（页头按钮、获取订阅后的提示、分享标签、命令面板都能打开）：见下文「自动更新链接」。
- **节点处理**（「处理」标签）：包含/排除正则、排除协议、去信息条目、去重、重命名规则、前缀、旗帜 emoji、协议前缀、排序、UDP/TFO/证书三态、自动测速组与按地区分组、规则预设（精简/均衡/全面/**自定义类别**）、自定义规则行、只输出节点、文件名；处理经 sing-box 结构化形态完成，sing-box 装不下的节点会在报告中列出。
- **命令面板**：`Ctrl/⌘+K`，模糊搜索客户端与命令，显示各客户端保留数；其他快捷键见页脚。
- **中英双语、浅/深/跟随系统主题、PWA 离线**；Service Worker 只缓存本站产物，从不处理跨域请求。
- **无障碍**：原生单选组与 ARIA 标签页、可见焦点、对比度 AA；axe-core 在下列 21 个场景 0 违规（含自动更新链接弹窗的 4 个状态）。
- **页脚**：GitHub、使用说明（README）、自建服务器指南（`deploy/README.md`）、隐私（`public/privacy.html`，中英）、反馈问题（Issues）、MIT 许可证、版本号；快捷键只在 1600 px 以上的宽屏显示。页头另有 GitHub 链接（手机上只在页脚）。
- **公开站点的基本件**：`<meta name=description>`、Open Graph / Twitter 卡片（`public/og.png`，1200×630，20 KB）、图标与 PWA manifest、`public/404.html`（GitHub Pages 自动使用；`submorph serve` 在 web root 里有 `404.html` 时，对不存在的文件返回它，状态码仍是 404）、隐私说明页。
  图标（`public/icons/`）、`public/og.png` 和 `docs/images/logo*.svg` 分别由 `web/scripts/icons.mjs`、`og.mjs`、`logo.py` 生成，改标志时重跑它们。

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
- 线上站点是 https://submorph.juwanh.com（`submorph serve` + 网页）。不再发布 GitHub Pages。`.github/workflows/web.yml` 只做构建检查：先安装 wasm32 目标、与 `Cargo.lock` 同版本的 wasm-bindgen-cli 和 binaryen，构建 wasm 与命令行，再做类型检查、lint、测试（含 wasm/命令行逐字节一致性测试）和 `vite build`。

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

## 自动更新链接（服务器模式）

页面由 `submorph serve` 提供时（同源 `GET /api/health` 返回 JSON），访客可以生成一个客户端定期拉取的 `/sub` 链接。入口：页头「自动更新链接」按钮（手机上是链接图标）、获取订阅成功后的提示、「分享」标签、命令面板。弹窗按需加载（`src/ui/autolink.ts` + `autolink.css`，约 6.4 KB + 1.2 KB gzip），不计入首屏。

- **服务器**：默认用本站服务器；「更换服务器」可填访客自建的 submorph 服务器地址（实时检查 `/api/health`，显示「已连接」或「无法连接」），旁边是部署指南链接（GitHub 上的 `deploy/README.md`）。生成的链接、短链接、测试、获取订阅都走当前选中的服务器。静态部署（GitHub Pages）没有本站服务器，弹窗直接显示自建服务器地址栏。
- **访问令牌**：只在 `/api/health` 报 `auth: true` 时出现（公开站点默认不需要）。密码框、显示/隐藏、「在此设备上记住」（记住时存 localStorage，否则 sessionStorage，按服务器地址分开存，键为 `submorph.token:<地址>`）；不写入页面 URL、不打日志。本站的提示是「请向站点管理员索取」，另有一行给管理员的小字（令牌在 `/opt/submorph/env`）；自建服务器的提示是启动参数 `--token` / `SUBMORPH_TOKEN`。
- **令牌必须在链接里**：客户端拉订阅时不能带自定义请求头，所以需要令牌的服务器，完整 `/sub` 链接只能带 `?token=`。界面上把它显示成 `token=••••••`（复制时是完整链接），并提示「完整链接含有令牌，请勿公开。短链接不含令牌」。短链接创建时服务器会去掉 `token`（`short_create` 只保留 `target/url/strict/add_defaults/fetch_providers/sing_box_version/mihomo_version/xray_version/ua/client/filename`），`/s/…` 不需要令牌。
- **链接内容**：`target`、每个订阅一个 `url`、与默认值不同的 `strict` / `add_defaults`、目标是 sing-box、mihomo、xray 时分别总带上 `sing_box_version`、`mihomo_version`、`xray_version`（这样服务器默认值以后变了，链接的含义也不变；导入链接时更新的版本号取不高于它的那一档，如 `v1.19.35` → `1.19.34`）、设置了文件名时的 `filename`，选了「以客户端身份获取」时每个客户端一个 `client=`（链接数 × 客户端数超过服务器的 `maxUrls` 时提示）。节点处理（筛选、重命名、规则等）只在浏览器里做，服务器不做，弹窗在节点处理开启时明说。
- **操作**：复制链接、生成短链接（服务器开启时）、测试链接（像客户端一样请求一次，显示节点数和该客户端不支持的项数；读的是新增的 `X-Submorph-Nodes` 和已有的 `X-Submorph-Diagnostics` 响应头，跨域时由 `Access-Control-Expose-Headers` 放行）、导入到客户端（沿用 `schemes.ts`，Surfboard / V2Ray / URI 没有 scheme 时提示复制或扫码）、二维码（太长时不显示，短链接可解决）。
- **状态与错误**：没有服务器、需要令牌、没填订阅链接、粘贴的是配置内容（提示自动更新需要订阅链接，配置内容只能下载）、链接不是 http(s)、超过服务器的 `maxUrls`，都显示成带锁图标或说明的一行，不报错。401 →「令牌不正确。请检查后重试。」；429 → 读 `Retry-After`，「请求过于频繁。请 30 秒后重试。」（获取订阅时同样处理）；机场返回错误码 →「机场返回了 HTTP 404。请检查订阅链接是否正确。」
- **服务器日志**：访问日志只记方法、路径（不含查询串）、状态、大小、耗时和 IP，`/s/…` 的令牌部分记成 `/s/…`（`log_path`）；查询串里的订阅链接和令牌不会进日志。Cloudflare 等 CDN 的日志不在本程序控制范围内，所以仍推荐短链接。

## 文案规范与术语表

**规范**（参照 Apple HIG「Writing」、Apple Style Guide 的简体中文约定和 Google Material 的写作指南）

- 从第一次来的访客的角度写；只说完成任务需要的信息，不讲内部实现（引擎、模式、报告结构）。
- 中文像中文产品自己写的：短句，动词加宾语，单句不超过约 20 字；不用「逐项、无缝、一键（真按钮除外）、轻松、强大、智能、全面、助你、让你、为你、赋能、体验」，不用「不仅……还……」和破折号式解释。
- 中文全角标点；中文与英文、数字之间加空格（「支持 Clash 和 sing-box」「最多 8 个」）；数字用阿拉伯数字。英文用句首大写（sentence case）。
- 按钮是动词，中文 2–4 字为主（复制、下载、获取、生成链接、测试链接）；按钮、标签、标题、提示框（toast）末尾不加句号；完整的句子加句号。
- 出错时先说发生了什么，再说怎么办，不责怪用户，不加「错误：」前缀。
- 空状态：一行标题 + 一行说明 + 操作按钮，不多说。
- 「你」少用；重要的词放前面；同一个东西始终用同一个词。
- 页头的提示条和按钮文字不超过 16 个汉字，1280 px 宽也不截断（`tests/i18n.test.ts` 检查）。

**术语表**

| 中文 | English | 指什么 |
| --- | --- | --- |
| 本地转换 | converts on your device / in your browser | 粘贴、打开的内容在浏览器里转换，不上传 |
| 本站服务器 | this site's server | 提供本页面的 `submorph serve`；公开站点上访客不是站长，不说「你的服务器」 |
| 自建服务器 | a server you run / own server | 访客自己部署的 submorph 服务器 |
| 订阅链接 | subscription URL | 访客从机场拿到、粘贴进来的链接 |
| 自动更新链接 | auto-update link | 本服务的 `/sub` 链接，客户端定期重新拉取 |
| 短链接 | short link | `/s/…`，不含令牌 |
| 访问令牌 | access token | 服务器启用 `--token` 时需要的口令，由站点管理员提供 |
| 保留 / 改写 / 丢弃 | kept / rewritten / dropped | 节点原样可用 / 换成该客户端支持的写法 / 该客户端不支持 |
| 可用 | usable | 保留 + 改写的节点数 |
| 详情 | Details | 原「报告」标签 |
| 机场 | provider | 订阅来源 |

`tests/i18n.test.ts` 还检查：不出现「你的服务器」「服务器令牌」「模拟引擎」等旧说法；中文后面不跟半角逗号、冒号、分号；`index.html` 里首屏前替换用的中文标签与 `zh.ts` 一致。

**主要文案改前改后**（完整对照见下方折叠表）

| 位置 | 之前 | 之后 |
| --- | --- | --- |
| 页头提示（静态站） | 本地转换，内容不离开浏览器 | 本地转换，不上传 |
| 页头提示（服务器） | 粘贴在本地转换，链接由你的服务器获取 | 本地转换，订阅可经本站获取 |
| 页头徽标 | 服务器 0.1.0 / 本地引擎 / 模拟引擎 | （移除；版本号只在页脚） |
| 副标题 | 会说明每一处改动的订阅转换器 | 代理订阅转换 |
| 空状态标题 | 粘贴，选客户端，完成。 | 粘贴订阅，选客户端，拿配置 |
| 空状态说明 | 放入 Clash / mihomo、sing-box、Surge、Loon、Quantumult X 配置，分享链接或 base64 订阅。转换在本机完成，报告逐项说明每个客户端保留、近似或丢弃了什么。 | 支持 Clash、sing-box、Surge、Loon、Quantumult X 配置和分享链接。 |
| 摘要下方 | 原样 9 · 近似 1 · 丢弃 2（三个计数按钮） | 2 个节点 Surge 不支持，已跳过；1 个已改写 · 查看（没有损失时：11 个节点全部可用） |
| 标签 | 报告 / 变化 / 兼容矩阵 | 详情 / 改动 / 兼容性 |
| 跨域失败（静态站） | 该机场不允许浏览器直接读取订阅（CORS 限制）。可由你自己运行的 submorph 服务器获取：从你的服务器打开本页面，或在「分享」中设置服务器。也可以先下载订阅文件再在这里打开。 | 机场不允许网页直接读取此订阅。可以下载订阅文件，再在这里打开，也可以用自建服务器获取。 |
| 经服务器获取 | 已通过你的 submorph 服务器获取。 | 已通过本站服务器获取。 |
| 服务器也失败 | 你的 submorph 服务器也无法获取：{msg} | 本站服务器也无法获取此订阅：{msg}；机场返回错误码时：机场返回了 HTTP 404。请检查订阅链接是否正确。 |
| 读不了输入 | 无法读取这段输入 / 请确认这是完整配置或分享链接列表，而不是片段或网页。 | 无法读取此内容 / 请粘贴完整的配置或分享链接，不要粘贴片段或网页。（引擎原话降为小字） |
| 节点处理说明 | 节点处理经由 sing-box 的结构化格式重建配置；sing-box 无法表达的节点类型（如 SSR）会被丢弃，并在报告中列出。 | 启用后，SSR 等 sing-box 不支持的节点会被丢弃。 |
| 示例按钮 | 示例 / 试试示例 | 示例 / 载入示例 |

<details><summary>全部改动的字符串（自动生成：HEAD 7320da6 对比本次提交；「—」表示新增或删除）</summary>


#### 中文（236 条）

| 键 | 之前 | 之后 |
| --- | --- | --- |
| `adv.label` | — | 显示改动和兼容性标签 |
| `al.backToSite` | — | 改回本站 |
| `al.badSource` | — | 订阅链接需以 http:// 或 https:// 开头。 |
| `al.checking` | — | 正在连接… |
| `al.close` | — | 关闭 |
| `al.connected` | — | 已连接 |
| `al.copy` | — | 复制链接 |
| `al.customHint` | — | 在 VPS 上运行 submorph serve 即可自建。 |
| `al.customLabel` | — | 服务器地址 |
| `al.deployDocs` | — | 部署指南 |
| `al.errAuth` | — | 令牌不正确。请检查后重试。 |
| `al.errFailed` | — | 未成功：{msg} |
| `al.errRate` | — | 请求过于频繁。请 {s} 秒后重试。 |
| `al.errShortOff` | — | 此服务器未开启短链接。 |
| `al.fill` | — | 填写订阅链接后即可生成。 |
| `al.hide` | — | 隐藏 |
| `al.import` | — | 导入到 {client} |
| `al.lead` | — | 把链接导入客户端。客户端每次更新时，{where}会重新获取并转换订阅。 |
| `al.leadNone` | — | 自动更新链接需要 submorph 服务器。本页是静态页面，请填写自建服务器的地址。 |
| `al.linkFor` | — | {client} 自动更新链接 |
| `al.lockedNoServer` | — | 需要 submorph 服务器。填写服务器地址后即可使用。 |
| `al.lockedToken` | — | 此服务器需要访问令牌。 |
| `al.noScheme` | — | {client} 不支持通过链接导入。请复制链接或扫码。 |
| `al.opsNote` | — | 节点处理不会应用到自动更新链接。 |
| `al.pasted` | — | 需要订阅链接（https://…）。粘贴的内容无法自动更新，请直接下载配置。 |
| `al.qr` | — | {client} 二维码 |
| `al.remember` | — | 在此设备上记住 |
| `al.server` | — | 服务器 |
| `al.short` | — | 生成短链接 |
| `al.shortFor` | — | {client} 短链接 |
| `al.shortMade` | — | 已生成并复制短链接 |
| `al.show` | — | 显示 |
| `al.source` | — | 订阅链接 |
| `al.sourceHint` | — | 每行一个，最多 {n} 个。多个订阅会合并。 |
| `al.target` | — | 客户端 |
| `al.test` | — | 测试链接 |
| `al.testDropped` | — | 其中 {d} 项 {client} 不支持。 |
| `al.testOk` | — | 链接可用，共 {n} 个节点。 |
| `al.testOkPlain` | — | 链接可用。 |
| `al.testing` | — | 正在测试… |
| `al.title` | — | 自动更新链接 |
| `al.token` | — | 访问令牌 |
| `al.tokenAdmin` | — | 管理员：令牌在服务器的 /opt/submorph/env 中。 |
| `al.tokenCustomHint` | — | 即服务器启动时设置的 --token 或 SUBMORPH_TOKEN。 |
| `al.tokenInLink` | — | 完整链接含有令牌，请勿公开。短链接不含令牌。 |
| `al.tokenSiteHint` | — | 请向站点管理员索取。 |
| `al.tooMany` | — | 此服务器最多合并 {n} 个订阅。 |
| `al.unofficial` | — | 非官方 |
| `al.unreachable` | — | 无法连接。请确认这是 submorph 服务器的地址。 |
| `al.useCustom` | — | 更换服务器 |
| `app.skip` | 跳到转换器 | 跳到内容 |
| `app.tagline` | 会说明每一处改动的订阅转换器 | 代理订阅转换 |
| `autolink.open` | — | 自动更新链接 |
| `cmd.autolink` | — | 自动更新链接 |

(Full table: 236 zh and 215 en strings changed; kept out of the repo.)

</details>

## 首访走查清单（2026-12-18）

以第一次来的访客身份，在本机对 `submorph serve`（开放站点、带令牌站点、限流站点各一个实例）和静态副本（等同 GitHub Pages）逐项操作。订阅只用 `bench/samples` 里的假数据（本机 http 服务，不带 CORS 头，所以浏览器直取会失败，正好覆盖「经服务器获取」）。脚本：工作区 `srvui/walk.mjs`（不入库）；截图在工作区 `web-shots-v2/server/`，下表列文件名。视口：桌面 1280×800、1440×900，手机 390×844（2x），浅色/深色，中/英。

| Scene | Result | Screenshot |
|---|---|---|
| empty-server-d1280-zh-light | pass | empty-server-d1280-zh-light.png |
| empty-static-d1280-zh-light | pass | empty-static-d1280-zh-light.png |
| empty-server-d1280-en-dark | pass | empty-server-d1280-en-dark.png |
| empty-static-d1280-en-dark | pass | empty-static-d1280-en-dark.png |
| empty-server-d1440-zh-dark | pass | empty-server-d1440-zh-dark.png |
| empty-static-d1440-zh-dark | pass | empty-static-d1440-zh-dark.png |
| empty-server-d1440-en-light | pass | empty-server-d1440-en-light.png |
| empty-static-d1440-en-light | pass | empty-static-d1440-en-light.png |
| empty-server-m390-zh-light | fail: truncated al-label: 自动更新链接 | empty-server-m390-zh-light.png |
| empty-static-m390-zh-light | fail: truncated al-label: 自动更新链接 | empty-static-m390-zh-light.png |
| empty-server-m390-en-dark | fail: truncated al-label: Auto-update link | empty-server-m390-en-dark.png |
| empty-static-m390-en-dark | fail: truncated al-label: Auto-update link | empty-static-m390-en-dark.png |
| paste-d1440-zh-light | pass | paste-d1440-zh-light.png |
| paste-d1280-en-light | pass | paste-d1280-en-light.png |
| paste-m390-zh-dark | fail: truncated al-label: 自动更新链接 | paste-m390-zh-dark.png |
| demo-surge-zh | pass | demo-surge-zh.png, demo-surge-zh-view.png |
| demo-surge-en-dark | pass | demo-surge-en-dark.png |
| clients-zh | pass | clients-zh-mihomo.png, clients-zh-sing-box.png, clients-zh-stash.png, clients-zh-clash.png, clients-zh-surge.png, clients-zh-surfboard.png, clients-zh-quantumultx.png, clients-zh-loon.png, clients-zh-shadowrocket.png, clients-zh-egern.png, clients-zh-v2ray.png, clients-zh-uri.png |
| tabs-zh | pass | tabs-zh-nodes.png, tabs-zh-diagnostics.png, tabs-zh-share.png, tabs-zh-compare.png, tabs-zh-matrix.png |
| tabs-en-dark | pass | tabs-en-dark-diagnostics.png, tabs-en-dark-matrix.png, tabs-en-dark-share.png |
| process-zh | pass | process-zh.png |
| pasteurl-zh | pass | pasteurl-zh-card.png, pasteurl-zh-fetched.png |
| pasteurl-subconverter-en | pass | pasteurl-subconverter-en.png |
| fetch-server-zh | pass | fetch-server-zh.png |
| fetch-server-en | pass | fetch-server-en.png |
| fetch-static-zh | pass | fetch-static-zh.png |
| fetch-static-en | pass | fetch-static-en.png |
| fetch-missing-server-zh | pass | fetch-missing-server-zh.png |
| fetch-token-site-zh | pass | fetch-token-site-zh.png |
| file-zh | pass | file-zh.png |
| bad-input-zh | pass | bad-input-zh.png |
| bad-input-en | pass | bad-input-en.png |
| autolink-open-d1440-zh-light | fail: truncated sr-only: 关闭 | autolink-open-d1440-zh-light-link.png, autolink-open-d1440-zh-light-tested.png, autolink-open-d1440-zh-light-short.png |
| autolink-open-d1280-en-light | fail: truncated sr-only: Close | autolink-open-d1280-en-light-link.png, autolink-open-d1280-en-light-tested.png, autolink-open-d1280-en-light-short.png |
| autolink-open-d1440-zh-dark | fail: truncated sr-only: 关闭 | autolink-open-d1440-zh-dark-link.png, autolink-open-d1440-zh-dark-tested.png, autolink-open-d1440-zh-dark-short.png |
| autolink-open-m390-zh-light | fail: truncated al-label: 自动更新链接, sr-only: 关闭 | autolink-open-m390-zh-light-link.png, autolink-open-m390-zh-light-tested.png, autolink-open-m390-zh-light-short.png |
| autolink-open-m390-en-dark | fail: truncated al-label: Auto-update link, sr-only: Close | autolink-open-m390-en-dark-link.png, autolink-open-m390-en-dark-tested.png, autolink-open-m390-en-dark-short.png |
| autolink-empty-zh | fail: truncated sr-only: 关闭 | autolink-empty-zh.png |
| autolink-pasted-zh | fail: truncated sr-only: 关闭 | autolink-pasted-zh.png |
| autolink-qx-en | fail: truncated sr-only: Close | autolink-qx-en-surfboard.png, autolink-qx-en-qx.png |
| autolink-token-zh | fail: truncated sr-only: 关闭 | autolink-token-zh-locked.png, autolink-token-zh-entered.png, autolink-token-zh-wrong.png, autolink-token-zh-ok.png, autolink-token-zh-short.png |
| autolink-token-en-dark | fail: truncated sr-only: Close | autolink-token-en-dark.png |
| rate-limit-zh | fail: truncated sr-only: 关闭 | rate-limit-zh.png |
| rate-limit-fetch-en | pass | rate-limit-fetch-en.png |
| own-server-static-zh | fail: truncated sr-only: 关闭 | own-server-static-zh-none.png, own-server-static-zh-connected.png, own-server-static-zh-unreachable.png |
| own-server-static-en | fail: truncated sr-only: Close | own-server-static-en-none.png, own-server-static-en-connected.png, own-server-static-en-unreachable.png |
| own-server-from-site-zh | fail: truncated sr-only: 关闭 | own-server-from-site-zh-custom-token.png |
| palette-zh | pass | palette-zh.png |
| footer-zh | pass | footer-zh.png |
| footer-m390-en | fail: truncated al-label: Auto-update link | footer-m390-en.png |
| privacy-page | pass | privacy-page.png |
| privacy-page-dark-m390 | pass | privacy-page-dark-m390.png |
| notfound-server | pass | notfound-server.png |

53 scenes, 0 page errors. Screenshots were taken locally (not committed).
