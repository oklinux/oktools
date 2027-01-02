# okwebview / okget C 版：与 Python 版逐项对照

Python 原版：`oktools/okwebview`，6,460 行单文件，版本 0.4.7。
C 版：`oktools/src/okwebview-c/`，两个可执行文件 `okwebview`（浏览/交互）与 `okget`（下载）。
版本号 `0.5.0-c1`。下载已完全拆到独立程序 `okget`：`okwebview` 不再带 `-d/-o/-t/-u/--retries/-r` 选项，也不再转调 `okget`，REPL 里没有 `d` 命令。

## 1. 命令行

| Python 参数 | C 版 | 状态 |
|---|---|---|
| `-V/--version` | 同 | 已实现 |
| `url` 位置参数 | 同 | 已实现 |
| `-c/--cookies` | 同，Netscape 格式读写 | 已实现（`cookies.c`） |
| `-k/--insecure` | 同 | 已实现 |
| `-b/--backend {auto,qt,pyqt,gtk,http}` | 接受同集合；qt 用 qmake 按需编译 C++ 宿主，pyqt 映射到同一 Qt 宿主，gtk 需 WebKitGTK 头 | 已实现（http 实测；qt/gtk 本机缺 Qt5/WebKitGTK 开发包，`--list-backends` 如实报不可用） |
| `-g/--gtk` | 同 | 同上 |
| `--wait` | 同 | 已实现 |
| `--js` | 同 | 仅渲染后端可用；http 后端返回明确提示 |
| `--shot` | 同 | 同上 |
| `-d/--download` | 转 `okget`（fork+exec） | 已实现 |
| `-o/--output`、`-t/--threads` | 同 | 已实现 |
| `-u/--auth` | 同（Basic） | 已实现 |
| `-r`/`--no-resume` | 同 | 已实现 |
| `--retries` | 同 | 已实现 |
| `--bt-pieces`、`--bt-peer`、`--no-dht`、`--no-utp`、`--allow-tcp`、`--use-utp`、`--bt-seed` | 同 | 已实现并生效（DHT/LSD 参与找 peer，传输默认 TCP，uTP 作后备） |
| `--bind-iface`、`--stun-server` | 解析齐全 | STUN/绑定在 okudp 引擎内使用 |
| `--no-punch`、`--stun-server` | 同 | 已实现（okudp） |
| `--ed2k-servers`、`--ed2k-peer`、`--no-kad` | 同 | 已实现（ed2k） |
| `--okudp-bind/-rv/-trackers`、`--no-okudp-punch`、`--via-okudp`、`--okudp-source` | 同，含环境变量默认 | 已实现 |
| `--ed2k-share`、`--ed2k-share-port` | 扫描目录、应答 eD2K 共享协议 | 已实现（`proto_ed2kshare.c`），无 URL 时直接起共享服务 |
| `--list-backends` | 同格式（`%-5s 可用/不可用`） | 已实现 |
| `-v` | 同 | 已实现 |

## 2. 交互命令（REPL）

提示符 `okwebview> `、开场语、别名表、编号续批、错误提示文案均按 Python 版对齐。

| 命令 | 别名 | C 版状态 |
|---|---|---|
| `o URL` | o | 已实现（相对地址按当前页解析） |
| `g 关键词` | g | 已实现（`OKWEBVIEW_SEARCH`，默认 `https://cn.bing.com/search?q=%s`） |
| `j 表达式` | j | 仅 JS 后端；http 后端明确提示不支持 |
| `t`/`m`/`i`/`u` | t/m/i/u | 已实现（文本/HTML 各截 4000 字符） |
| `f` 表单 | f,e | 已实现（`表单N method` + `序号 类型 名称`，默认跳 hidden） |
| `l` 链接 | l | 已实现（每批 10 条，`共 N 条，输入 l 0 看下一批`/`已到末尾`） |
| `数字` | — | 已实现（`编号超出范围，共 N 条`、`该条没有网址`） |
| `v 选择器 值` | v | 已实现（按 name/#id/`input[name=x]` 匹配，输出 `ok`/`not found`） |
| `c 选择器` | c | 已实现（提交所属表单；退化按链接文字匹配） |
| `s 文件` | s | 渲染后端可用；http 后端提示不支持截图 |
| `p k=v` | p | 已实现（表单 urlencoded POST） |
| `k` | k | 已实现（按主机过滤输出） |
| `w 毫秒` | w | 已实现 |
| `d URL [文件] [线程]` | d | 转 `okget` |
| `b [后端]` | b,switch | 已实现（切换后重载原地址） |
| `q` | q,x | 已实现 |
| `h`/`?` | h,? | 已实现 |

## 3. okget 下载引擎（下载只在这里，okwebview 不含下载入口）

| 协议 | Python | C 版 |
|---|---|---|
| HTTP(S) | 分段多线程、续传、重试、进度、Basic、Range、chunked、重定向 | 全部实现（`http.c` + `get.c`）；实测 3MB 文件与 1MB 续传内容一致 |
| eD2K | server.met 取源 + HELLO/文件名/文件状态/分片哈希/排队/0x47 三连拉块 + MD4 校验 | 全部实现（`proto_ed2k.c`），帧格式与 `okshareserver/c/src/ed2k.c` 对齐 |
| OKUDP | 直连 + `?rv=` 信令 + 打洞 + 分片哈希 + 多节点分块 + 续传 + DONE | 全部实现（`proto_okudp.c`），报文与 Python/服务端逐字节一致（`OKU1`/`OKR1`） |
| BT | .torrent、magnet(ut_metadata)、tracker(HTTP)、peer 线协议、sha1 校验、续传、webseed、DHT、uTP、LSD、做种 | 全部实现：`proto_bt.c`（分片/多文件/续传/webseed/做种）+ `bencode.c`、`proto_lsd.c`（BEP14）、`proto_dht.c`（BEP5 walk）、`proto_utp.c`（uTP 传输 + 重传）。实测：libtorrent 2.1.3 做种，okget 走 TCP 拉满 3,000,000 字节 `cmp` 一致；LSD 生效（会过滤自身回环通告）；DHT bootstrap + get_peers 生效 |
| eD2K 共享服务 | `--ed2k-share-dir` 扫描共享、应答下载请求 | 已内建（`proto_ed2kshare.c`）：扫描目录算 eD2K 主 hash 与分片 MD4，HELLO/文件名/状态/分片哈希/允许上传/0x47 分块上传全部应答；实测 okget 自身作客户端从该共享拉 3,000,000 字节 `cmp` 一致 |

## 4. 已知边界（不假装完成）

- **qt / pyqt 后端**：源码完整（按需编译 Qt5 宿主、行协议、截图/JS/HTML/标题），但本机（Debian 容器）没有 Qt5 + QtWebKitWidgets，`--list-backends` 只能报不可用，未在真机验证；pyqt 在 C 版没有进程内 PyQt 绑定，统一落到同一个 Qt 宿主。
- **gtk 后端**：`HAVE_WEBKIT` 条件编译下有真实实现（GtkOffscreenWindow + load-changed + run_javascript），本机无 `webkit2gtk-4.1/4.0` 开发包，因此编成“不可用”stub，不假装支持。
- **uTP 数据面**：与 libtorrent 2.1.3 对端能完成 SYN/STATE 握手，但对端不接收我方 DATA（我方 BT 握手包未送达），因此传输默认走 TCP，uTP 仅作后备；这一点未打通，不夸大。
- **BT 分片上限**：请求/回包用 32 位偏移，单分片 >4GiB 的超大分片不支持（与多数种子 piece 256KiB~4MiB 无关）。
- **ufw/权限**：LSD 依赖组播可达；容器内可能被过滤，此时 LSD peer 为 0。

## 5. 构建

```
cd src/okwebview-c && make -j4     # 产出 ./okwebview 与 ./okget
make install DESTDIR=/            # 安装到 /usr/bin
```
依赖：`-lssl -lcrypto -lpthread`（OpenSSL 可用时启用 TLS）。

## 2026-01 修正记录（HTTP 传输层）

- **TLS 曾被静默编译掉**：Makefile 原来没有 `-DHAVE_OPENSSL`，`http.c` 的 TLS 分支整体被 `#ifdef` 掉，HTTPS 实际不可用且无任何提示。现在 Makefile 用一段试探编译探测 OpenSSL，命中才加 `-DHAVE_OPENSSL -lssl -lcrypto`，否则 `$(warning)`。
- **chunked / 无 Content-Length 下载 0 字节**：`http_conn` 新增 `Transfer-Encoding: chunked` 解析与流式解码状态机（`chunk_left/chunk_done/chunk_crlf`，`conn_read_chunked`：hex 长度行、块数据、块后 CRLF、0 块结束）；`okget` 在长度未知时把分段终点设成“读到 EOF”，完成字节数用实际写入量统计。
- **非 2xx 不再假报完成**：分片连接一次都没打开成功时置失败，HTTP 403/404 这类响应会明确报“下载失败”，而不是“下载完成（0 B）”。
- 实测：`https://example.com/`（chunked）577 B 与 curl 逐字节一致；`https://ftp.gnu.org/gnu/bash/bash-5.2.tar.gz` 10,950,833 B 与 curl 逐字节一致；`https://mirrors.aliyun.com/ubuntu/ls-lR.gz` 41,140,220 B 且 `gzip -t` 通过。
