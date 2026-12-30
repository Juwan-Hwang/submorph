# 部署 submorph serve

`submorph serve` 把转换器、可自动更新的订阅链接（`/sub`）、短链接和网页版放进一个进程。先在本机用起来，再按需部署到自己的服务器。

> 状态说明：本文中的命令行用法、HTTP 接口、SSRF 防护、短链接、限流均有自动化测试并在本机实测过；**Dockerfile、systemd 单元、Caddy/Nginx 配置没有在真实环境里跑过（没测）**，是按官方文档写的，第一次部署请留意日志。

## 1. 本机使用（不需要服务器）

```sh
# 网页版：直接打开 GitHub Pages 上的页面即可，转换在浏览器里完成。

# 命令行：输入可以是文件、`-`（标准输入）或订阅链接，多个输入会合并（同一节点只留一个，各格式的写法分别保留）
submorph -t mihomo https://provider.example.com/sub?token=xxx -o config.yaml
submorph -t sing-box --user-agent 'clash.meta' --timeout 30 --max-size 32M URL1 URL2 local.yaml
```

- 多个输入时，以**第一个**的分组、规则、DNS 为准，后面的只贡献节点和代理集合；完全相同的节点（只是名字不同）只保留一个，重名节点自动改名，同一订阅里指向它的链式代理（`dialer-proxy`）跟着改，新节点加入「包含全部节点」的分组，并给出诊断。
- 命令行出错时不会打印链接里的查询参数（订阅 token 一般在那里）。
- 命令行抓取不限制内网地址（你在自己电脑上抓自己的订阅）；服务器默认限制，见下文。

## 2. 本机或局域网小助手

需要带 `server` 特性构建（默认不带）：

```sh
cargo build --release --features server
cd web && npm ci && sh scripts/build-wasm.sh && npx vite build && cd ..
./target/release/submorph serve            # 默认只监听 127.0.0.1:8787，自动使用 ./web/dist
```

打开 http://127.0.0.1:8787/ ，页面会自动发现服务器（顶部出现「服务器」徽标），「分享」页生成的 `/sub?target=…&url=…` 链接可以直接填进本机客户端，客户端每次更新订阅时服务器重新抓取并转换。

- 让同一局域网的手机也能用：`--listen 0.0.0.0:8787 --token 一串随机字符`，客户端里填 `http://电脑IP:8787/sub?...&token=...`。
- 机场订阅本身在局域网里（少见）时才加 `--allow-private`；**公网服务器上永远不要加**。

## 3. 部署到自己的服务器

### 必须知道的安全设置

| 设置 | 说明 |
| --- | --- |
| `--token` / `SUBMORPH_TOKEN` | 对外开放时务必设置。`/sub`、`/convert`、`/api/*` 都需要令牌（`?token=`、`Authorization: Bearer` 或 `X-Submorph-Token`）。`/api/health` 和短链接 `/s/…` 不需要：短链接本身就是 128 位随机凭证。 |
| SSRF 防护（默认开） | 只抓取 http/https；域名解析后**所有**地址都检查，只连接检查过的地址（防 DNS 重绑定）；拒绝回环、私网、CGNAT、链路本地（含云元数据 169.254.169.254）、组播、文档/基准测试网段，以及嵌入这些 IPv4 的 IPv6 形式（::ffff:、NAT64、6to4）；重定向逐跳重新检查，最多 5 跳；超时 `--timeout`（默认 20 s）；响应体上限 `--max-size`（默认 16 MiB，按解压后计算）；拒绝 `user:pass@` 形式的链接。 |
| `--rate-limit N` | 每个客户端 IP 每分钟 N 次（默认 60，令牌桶），超出返回 429 和 `Retry-After`。 |
| `--trust-proxy` | 只在反向代理后面使用：从 `X-Forwarded-For`（取最后一个，即你的代理看到的地址）或 `X-Real-IP` 取客户端 IP，用于限流和日志。 |
| `--max-urls`、`--max-body` | 单次 `/sub` 或 `/api/fetch` 最多抓取几次（订阅数 × User-Agent 数，默认 8）、POST 请求体上限（默认 8 MiB）。 |
| 日志 | 每个请求一行：UTC 时间、IP、方法、路径、状态码、字节数、耗时。**从不记录查询参数**（订阅链接、令牌），短链接路径记为 `/s/…`。 |

### 短链接

`--short-links /path/short-links.jsonl` 开启。短链接是 `/s/<22 位令牌>`；存储文件里每条只有 `SHA-256(令牌)` 派生的查找 ID 和用令牌派生密钥加密（ChaCha20-Poly1305）的查询串，**令牌本身从不写盘**。因此拿到存储文件（备份、其他管理员）既看不到订阅链接，也无法列出可用的短链接。局限：服务器在创建短链接和客户端访问时必然看到明文查询，能修改服务器程序或抓包的运维者仍可截获。生成短链接时服务器令牌会被去掉，短链接无需令牌即可使用。`--short-max` 限制条数（默认 10 万）。

### 方式 A：Docker（没测）

```sh
docker build -t submorph .
docker run -d --name submorph --restart unless-stopped \
  -p 127.0.0.1:8787:8787 -v submorph-data:/data \
  -e SUBMORPH_TOKEN=一串随机字符 submorph
```

镜像为多阶段构建：Rust（musl 静态链接）+ wasm 构建 → Node 构建网页 → `scratch` 运行时，只含二进制和静态文件，以 65534 用户运行；TLS 根证书内置在二进制中（webpki-roots）。默认参数是 `--short-links /data/short-links.jsonl --trust-proxy`，因此**只应通过反向代理访问**（上面的 `-p 127.0.0.1:...` 就是这个目的）。镜像体积没测。

### 方式 B：systemd（没测）

见 `deploy/submorph.service`：`DynamicUser`、`ProtectSystem=strict`、系统调用过滤等加固；状态目录 `/var/lib/submorph`；令牌通过 `systemctl edit submorph` 写入覆盖文件。

### 反向代理与 HTTPS（没测）

submorph 本身不做 TLS，放在 Caddy 或 Nginx 后面。

**Caddy**（自动申请证书）：

```caddyfile
sub.example.com {
	encode zstd gzip
	reverse_proxy 127.0.0.1:8787
}
```

Caddy 默认会设置 `X-Forwarded-For`，配合 `--trust-proxy` 使用。`encode` 会压缩 wasm（约 1.56 MB → 600 KB 左右）。

**Nginx**：

```nginx
server {
    listen 443 ssl http2;
    server_name sub.example.com;
    ssl_certificate     /etc/letsencrypt/live/sub.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sub.example.com/privkey.pem;

    gzip on;
    gzip_types application/wasm application/javascript text/css application/json text/yaml text/plain;

    # 不要把订阅链接写进访问日志：查询参数里有机场 token 和服务器令牌
    access_log off;   # 或自定义 log_format，只记录 $uri 而不是 $request

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
    }
}
server {
    listen 80;
    server_name sub.example.com;
    return 301 https://$host$request_uri;
}
```

注意：Nginx 和 Caddy 默认的访问日志会记录完整 URL（含查询参数）。若在意隐私，请关闭或改成只记录路径——submorph 自己的日志已经这样做。

## 4. HTTP 接口

| 接口 | 说明 |
| --- | --- |
| `GET /api/health` | `{"ok","name":"submorph","version","auth","shortLinks","maxUrls","web","clients"}`（`clients` 是 `client=` 可用的 `{"id","name"}` 列表），网页用它自动发现服务器；不需要令牌。 |
| `GET /sub?target=ID&url=URL[&url=URL…]` | 抓取（多个链接并行，同一链接的多个 User-Agent 依次抓取）、合并、转换。可选 `strict=1`（有内容被丢弃则 422）、`add_defaults=0`、`fetch_providers=0`（不下载目标读不了的代理集合；默认会下载，带上集合的 `header`，按 mihomo 的方式发送；`type: file` 的集合服务器从不读取，会给出警告）、`sing_box_version=`（sing-box 目标写给哪个版本：`1.12`、`1.13` 或 `1.14`，默认 `1.12`）、`mihomo_version=`（mihomo 目标写给哪个版本：`1.19.34` 或 `1.19.36`，默认 `1.19.34`）、`xray_version=`（xray 目标写给哪个版本：`26.11.9` 或 `26.12.22`，默认 `26.11.9`；三者 `/convert` 也接受，值不合法时 400）、`ua=`（覆盖 User-Agent）、`client=`（按 `submorph --list-clients` 里某个客户端的 User-Agent 抓取）；`ua=` 和 `client=` 都可重复，每个链接按每个 User-Agent 各抓一次再合并，同一节点在不同格式里的写法各自保留（最多 4 个 User-Agent，链接数 × User-Agent 数不超过 `--max-urls`）、`filename=`。返回 `Content-Type`、`Content-Disposition`（文件名优先 `filename=`，其次单一上游的文件名，否则 `submorph-<目标>`）、`subscription-userinfo`（多个订阅时流量相加、取最早到期）、`profile-update-interval`、`X-Submorph-Diagnostics: error=N; warning=N; info=N`、`X-Submorph-Fetch-Warnings`（第一个之后的 User-Agent 抓取失败、结果被跳过时才有：每条为百分号编码的 `位置: 说明`，以 `, ` 分隔，同时计入诊断警告）、`Cache-Control: no-store`。第一个 User-Agent 的上游失败 502，被 SSRF 防护拦截 403。 |
| `GET /s/<令牌>` | 短链接，等同于对应的 `/sub`。 |
| `POST /convert?target=ID` | 请求体为订阅原文，返回转换结果（方便 `curl --data-binary @sub.yaml`）。 |
| `POST /api/convert`、`POST /api/matrix` | 网页版的 JSON 接口（与 wasm 引擎完全相同的结果）。 |
| `POST /api/short` | `{"link":"<一个 /sub 链接或其查询串>"}` → `{"ok":true,"path":"/s/…"}`。 |
| `GET /api/fetch?url=URL[&url=URL…]` | 返回未转换的订阅（同样的防护与限制），网页在机场不允许跨域、或选了「以客户端身份获取」时用它，转换仍在浏览器本地完成。和 `/sub` 一样接受 `ua=`、`client=`（链接数 × User-Agent 数不超过 `--max-urls`）。只有一份结果时原样返回；有多份时按 `/sub` 的方式合并，以 mihomo YAML 返回（保留每个节点在各格式里的写法，不补默认策略组和规则）。传回相加后的 `subscription-userinfo`。第一个之后的 User-Agent 抓取失败时跳过其结果，列在 `X-Submorph-Fetch-Warnings`，并计入 `X-Submorph-Diagnostics`。 |
| 其他 `GET` | `--web-root` 下的网页文件；`assets/` 带长期缓存，其余 `no-cache`。 |

所有 API 响应带 `Access-Control-Allow-Origin`（`--cors-origin`，默认 `*`；认证用令牌而不是 Cookie，所以 `*` 是安全的），以及 `X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`。

## 5. 为什么用 tiny_http

转换是有界的 CPU 工作加几次外部抓取，用一个小线程池（`--threads`，默认 4）处理阻塞请求即可。tiny_http 只带来很少的依赖、没有异步运行时；axum 需要 tokio + hyper，依赖和二进制体积都大得多，这里用不上。HTTP 客户端用 ureq 2（rustls + 内置根证书），它允许自定义 DNS 解析器，这正是「解析后检查、只连检查过的地址」所需要的。
