# submorph 网页版（web/）

一个纯静态、可离线的订阅转换页面。转换在浏览器的 Web Worker 中完成，粘贴的内容不会离开页面；需要让客户端「订阅」时，再切换到自己部署的 submorph 服务器（服务器模式）。

> 现状：页面目前运行在**模拟引擎**（`web/src/mock/`）上，输出仅为示意、凭据一律写成 `<elided>`。真正的引擎是 submorph 编译成的 WebAssembly，实现 `web/src/engine.ts` 中的 `Engine` 接口后，在 `loadEngine()` 中替换即可，UI 无需改动。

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
- **输入**：粘贴、拖放文件、打开文件；订阅链接输入框会尝试直接获取，若机场不允许跨域（CORS）或是 http 混合内容，则解释原因并一键跳到服务器模式。
- **自动识别来源格式**（Clash/mihomo、sing-box、Surge、Quantumult X、Loon、分享链接、base64，多层 base64 自动剥离），以徽标显示。
- **实时转换**：输入防抖 220 ms 后自动转换，显示耗时（毫秒）；`Ctrl/⌘+Enter` 立即转换。
- **目标栏**：12 个客户端，每个都显示「保留 / 总数」和保留比例条，选之前就知道哪个客户端会丢节点。
- **输出区五个标签页**
  - 输出：YAML / JSON / INI 语法高亮（全部 HTML 转义，超过 400 KB 只转义不着色）、行号、复制、按正确扩展名下载（`Ctrl/⌘+S`）。
  - 节点：搜索（`/` 聚焦）、按保留/丢弃和协议筛选，丢弃的节点直接显示原因。
  - 兼容矩阵：全部节点 × 全部 12 个目标，✕ 可悬停/聚焦查看原因，底部为各目标保留数。
  - 诊断：按丢弃 / 改动 / 修复分级筛选，每条都写明位置、字段和原因（对应 Rust 端 `diag::Kind`）。
  - 分享：填写自己的 submorph 服务器与订阅链接，生成 `/sub?target=&url=` 链接、二维码（自写编码器）和各客户端一键导入按钮。
- **选项**：由引擎的 `options()` 描述，UI 通用渲染（目前是「补全纯节点列表」「严格模式」）。
- **中英双语**：按浏览器语言自动选择，可手动切换并记住。
- **主题**：浅色 / 深色 / 跟随系统，首屏前应用，避免闪烁。
- **无障碍**：所有控件有标签，键盘可达（目标栏是原生单选组，标签页支持方向键/Home/End），焦点清晰可见，前景/背景对比度按 WCAG AA 选色；移动端单列布局，目标栏横向滚动。
- **PWA**：manifest、图标（ImageMagick 生成，`scripts/make-icons.sh`），构建时生成的 Service Worker 只预缓存本站构建产物，**从不处理跨域请求**（订阅链接、服务器链接永远直连网络、永不缓存）。

**设计取舍**

- **不用框架**：原生 TypeScript + DOM，运行时零依赖（jsQR 只用于测试）。首屏 JS 小、无 CDN、离线可用、审计简单。
- **不碰第三方后端**：浏览器模式下订阅内容只在本机；服务器模式只指向用户自己的服务器，没有默认的公共后端。
- **引擎契约先行**：`engine.ts` 把 `convert({input,target,options}) → {output,fileExt,sourceFormat,nodes,diagnostics,ms}`、`targets()`、`options()` 和 `EngineError` 固定下来；模拟引擎与将来的 wasm 引擎、服务器引擎实现同一接口。
- **二维码自己写**：`src/qr.ts` 支持字节模式、1–40 版、L/M/Q/H 纠错和掩码评分，测试中用 jsQR 解码做往返校验。
- **短链接**：`serverClient.shortLink()` 目前是桩，服务器提供接口后接入。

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
npm run dev        # 本地开发
npm test           # vitest
npm run typecheck  # tsc
npm run lint       # eslint
npx vite build     # 输出到 web/dist
```

- `?demo` 载入示例订阅（全部为 example.com 上的假数据），`?tab=matrix` 等直接打开对应标签页。
- GitHub Pages 由 `.github/workflows/pages.yml` 构建 `web/` 并发布；其中的 wasm 构建步骤目前是占位。

## 体积与性能

2026-12-17 测量（`npx vite build` 后运行 `scripts/shots.mjs`，本机 vite preview，headless Chromium，2 核机器且同时有 Rust 编译任务）：

| 文件 | 原始 | gzip -9 |
| --- | --- | --- |
| index.html | 12.4 KB | 3.3 KB |
| 主程序 JS | 39.1 KB | 14.9 KB |
| CSS | 19.6 KB | 5.3 KB |
| Worker | 3.3 KB | 1.6 KB |
| 模拟引擎（将被 wasm 替换） | 15.6 KB | 5.6 KB |
| **合计** | **90.1 KB** | **30.7 KB** |

- 首次内容绘制（FCP）中位数约 194 ms，`load` 事件中位数约 119 ms。
- 从开始导航到 `?demo` 示例的转换结果显示出来：中位数约 309 ms，最长 413 ms（12 次加载，含 Worker 启动与 12 个目标的兼容矩阵计算）。
- 截图脚本：`PLAYWRIGHT=<playwright 的 index.mjs> node scripts/shots.mjs <输出目录>`，生成桌面/移动端、浅色/深色等截图并打印体积与耗时。
