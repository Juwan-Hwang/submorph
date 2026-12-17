# submorph 网页版（web/）

一个纯静态、可离线的订阅转换页面。转换在浏览器的 Web Worker 中由真正的 submorph 引擎（WebAssembly）完成，粘贴的内容不会离开页面。需要让客户端「订阅」并自动更新时，用自己部署的 `submorph serve`（服务器模式）：页面由该服务器提供时会自动连接，部署方法见 [deploy/README.md](../deploy/README.md)。

> 现状：页面运行的是**真正的 submorph 引擎**——Rust 核心编译成 WebAssembly（`crates/submorph-wasm`，前端封装在 `web/src/wasm/engine.ts`），在 Web Worker 中执行。对 `bench/samples/` 下全部 6 个样例 × 12 个目标，网页输出与命令行 `submorph -t <目标>` 的输出**逐字节相同**（`web/tests/wasm.test.ts`，设置 `SUBMORPH_BIN` 时运行；CI 中也运行）。只有当 wasm 模块缺失或加载失败时才退回**模拟引擎**（`web/src/mock/`），此时顶部徽标显示「模拟引擎」并提示加载失败原因。

## 竞品对比

| 项目 | 技术栈 | 许可证 | 运行方式 | 不足 |
| --- | --- | --- | --- | --- |
| sub-web | Vue 2 + Element UI | MIT | 纯前端，但把订阅链接交给**公共 subconverter 后端**转换 | 订阅（含 token）发给第三方；无预览、无诊断，丢了什么节点不知道 |
| Sub-Store | Vue 前端 + Node 后端 | AGPL-3.0 | 必须运行后端（脚本/面板） | 部署重；AGPL 限制复用 |
| Sublink Worker | Hono SSR + JSX，Alpine.js / Tailwind 走 CDN | MIT | 依赖 Cloudflare Workers + KV | 不能离线；短链、存储依赖 KV |
| SubBoost | Next.js 16 | AGPL-3.0 | 仅 Docker 服务器部署 | 无纯前端/离线模式 |
| ConfigFlow | Vue 3 + shadcn-vue | MIT | 功能完整的面板，需要后端 | 面板很重，单纯转换也要起服务 |

## 我们的做法

**功能**

- **本地转换**：引擎在 Web Worker 中运行（`src/worker.ts`），大订阅也不卡输入；页面顶部明确提示「全部在本地运行」。
- **输入**：粘贴、拖放文件、打开文件；订阅链接输入框先尝试浏览器直接获取，若机场不允许跨域（CORS）或是 http 混合内容：已连接服务器时自动改由服务器 `GET /api/fetch` 取回原文（转换仍在本地），否则解释原因并一键跳到服务器模式。
- **自动识别来源格式**（Clash/mihomo、sing-box、Surge、Quantumult X、Loon、分享链接、base64，多层 base64 自动剥离），以徽标显示。
- **实时转换**：输入防抖 220 ms 后自动转换，显示耗时（毫秒）；`Ctrl/⌘+Enter` 立即转换。
- **目标栏**：12 个客户端，每个都显示「保留 / 总数」和保留比例条，选之前就知道哪个客户端会丢节点。
- **输出区五个标签页**
  - 输出：YAML / JSON / INI 语法高亮（全部 HTML 转义，超过 400 KB 只转义不着色）、行号、复制、按正确扩展名下载（`Ctrl/⌘+S`）。
  - 节点：搜索（`/` 聚焦）、按保留/丢弃和协议筛选，丢弃的节点直接显示原因。
  - 兼容矩阵：全部节点 × 全部 12 个目标，✕ 可悬停/聚焦查看原因，底部为各目标保留数。
  - 诊断：按丢弃 / 改动 / 修复分级筛选，每条都写明位置、字段和原因（对应 Rust 端 `diag::Kind`）。
  - 分享（服务器模式）：页面启动时请求同源 `/api/health`，若由 `submorph serve` 提供则顶部显示「服务器」徽标、自动填好服务器地址；纯静态部署（如 GitHub Pages）时说明「自建后可用」，填入的服务器地址会实时检查（版本、是否需要令牌、是否开启短链接）。支持多行填写多个订阅（合并），需要令牌时显示令牌输入框（只存于当前标签页），生成 `/sub?target=&url=` 链接、短链接（`POST /api/short`，短链接不含令牌）、二维码（自写编码器）和各客户端一键导入按钮。
- **选项**：由引擎的 `options()` 描述，UI 通用渲染（目前是「补全纯节点列表」「严格模式」）。
- **中英双语**：按浏览器语言自动选择，可手动切换并记住。
- **主题**：浅色 / 深色 / 跟随系统，首屏前应用，避免闪烁。
- **无障碍**：所有控件有标签，键盘可达（目标栏是原生单选组，标签页支持方向键/Home/End），焦点清晰可见，前景/背景对比度按 WCAG AA 选色；移动端单列布局，目标栏横向滚动。
- **PWA**：manifest、图标（ImageMagick 生成，`scripts/make-icons.sh`），构建时生成的 Service Worker 只预缓存本站构建产物，**从不处理跨域请求**（订阅链接、服务器链接永远直连网络、永不缓存）。

**设计取舍**

- **不用框架**：原生 TypeScript + DOM，运行时零依赖（jsQR 只用于测试）。首屏 JS 小、无 CDN、离线可用、审计简单。
- **不碰第三方后端**：浏览器模式下订阅内容只在本机；服务器模式只指向用户自己的服务器，没有默认的公共后端。服务器不可用时页面的转换、诊断、矩阵、下载全部照常工作。
- **引擎契约先行**（已兑现：wasm 引擎实现同一接口，另提供一次解析算完 12 个目标的 `matrix()`）：`engine.ts` 把 `convert({input,target,options}) → {output,fileExt,sourceFormat,nodes,diagnostics,ms}`、`targets()`、`options()` 和 `EngineError` 固定下来；模拟引擎与将来的 wasm 引擎、服务器引擎实现同一接口。
- **二维码自己写**：`src/qr.ts` 支持字节模式、1–40 版、L/M/Q/H 纠错和掩码评分，测试中用 jsQR 解码做往返校验。
- **短链接**：由服务器加密存储（存储文件里没有令牌和订阅链接），见 deploy/README.md。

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

2026-12-17 测量：`scripts/build-wasm.sh`（`profile.wasm`：opt-level z、fat LTO、codegen-units 1、panic=abort；再 `wasm-opt -Oz`，binaryen 132）后 `npx vite build`，本机 vite preview，headless Chromium，2 核 arm64 机器。

**wasm 模块**

| 阶段 | 原始 | gzip -9 |
| --- | --- | --- |
| cargo 输出（未 wasm-bindgen / wasm-opt） | 2.11 MB | 没测 |
| wasm-opt -Oz 后（实际发布） | 1.56 MB | 约 600 KB（`gzip -9`）/ 617 KB（Node zlib level 9）|

- 体积大头：代码段约 1.08 MB、数据段约 0.48 MB（主要是 regex 的 Unicode 表）。
- wasm 构建关闭 regex 的 `perf` 特性（核心 crate 新增默认开启的 `fast-regex` 特性，wasm 不启用）：匹配结果相同，只少了加速代码，体积由 699 KB gz 降到 601 KB gz。
- 试过只保留部分 Unicode 表（去掉 age/bool/segment）：只省约 35 KB gz，但会让 `\p{Emoji}` 之类的分组过滤正则失效（Surge 的过滤正则支持它），没有采用。opt-level s 反而更大（725 KB gz）。

**首次加载（实际请求的文件，模拟引擎不再加载）**

| 文件 | 原始 | gzip -9 |
| --- | --- | --- |
| index.html | 13.1 KB | 3.4 KB |
| 主程序 JS | 46.9 KB | 17.4 KB |
| CSS | 20.7 KB | 5.5 KB |
| Worker | 4.9 KB | 2.2 KB |
| wasm 胶水 JS | 4.2 KB | 1.7 KB |
| wasm | 1.56 MB | 617 KB |
| **合计** | **1.65 MB** | **647 KB** |

- 模拟引擎（15.7 KB / 5.7 KB gz）仍在构建产物中，但只在 wasm 加载失败时才请求。
- Service Worker 预缓存全部产物，第二次打开起不再下载 wasm。
- `load` 事件中位数约 66 ms，FCP 中位数约 112 ms；从开始导航到 `?demo` 示例的转换结果显示（含 Worker 启动、下载并实例化 wasm、转换和 12 目标兼容矩阵）中位数约 245 ms，最长 425 ms（13 次加载，本机回环网络，未限速；慢速网络下以 618 KB 的下载为主，没测）。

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

- `PLAYWRIGHT=<playwright 的 index.mjs> node scripts/shots.mjs <输出目录>`：桌面/移动端、浅色/深色等截图，并打印首次加载实际请求的文件体积与耗时；设置 `SUBMORPH_BIN=<带 server 特性的 submorph>` 时额外启动 `submorph serve` 截取服务器模式。截图使用 Noto Color Emoji 渲染旗帜表情；CSS 字体栈末尾已加 `"Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji"`（放在通用族之后：放在前面会让数字和空格也落到表情字体上，实测会错位）。
- `PLAYWRIGHT=... node scripts/bench-wasm.mjs <文件>...`：浏览器内转换耗时。5000 节点假数据由 `bench/make_samples.py` 生成（`large.yaml`、`large.b64`，不入库）。
