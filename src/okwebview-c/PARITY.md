# okwebview / okget C 版：与 Python 版逐项对照

Python 原版：`oktools/okwebview`，6,460 行单文件，版本 0.4.7。
C 版：`oktools/src/okwebview-c/`，两个可执行文件 `okwebview`（浏览/交互）与 `okget`（下载）。
版本号 `0.5.0-c1`。下载部分已从浏览程序里拆出，`okwebview -d`/REPL 的 `d` 改为调用独立 `okget`。

## 1. 命令行

| Python 参数 | C 版 | 状态 |
|---|---|---|
| `-V/--version` | 同 | 已实现 |
| `url` 位置参数 | 同 | 已实现 |
| `-c/--cookies` | 同，Netscape 格式读写 | 已实现（`cookies.c`） |
| `-k/--insecure` | 同 | 已实现 |
| `-b/--backend {auto,qt,pyqt,gtk,http}` | 接受同集合；qt/pyqt/gtk 报告不可用（C 版无 Qt 宿主，gtk 需 WebKitGTK 头） | 部分（http 全功能） |
| `-g/--gtk` | 同 | 同上 |
| `--wait` | 同 | 已实现 |
| `--js` | 同 | 仅渲染后端可用；http 后端返回明确提示 |
| `--shot` | 同 | 同上 |
| `-d/--download` | 转 `okget`（fork+exec） | 已实现 |
| `-o/--output`、`-t/--threads` | 同 | 已实现 |
| `-u/--auth` | 同（Basic） | 已实现 |
| `-r`/`--no-resume` | 同 | 已实现 |
| `--retries` | 同 | 已实现 |
| `--bt-pieces`、`--bt-peer`、`--no-dht`、`--no-utp`、`--allow-tcp`、`--bt-seed` | 参数解析齐全 | 解析齐全，见第 4 节实现边界 |
| `--bind-iface`、`--stun-server` | 解析齐全 | STUN/绑定在 okudp 引擎内使用 |
| `--no-punch`、`--stun-server` | 同 | 已实现（okudp） |
| `--ed2k-servers`、`--ed2k-peer`、`--no-kad` | 同 | 已实现（ed2k） |
| `--okudp-bind/-rv/-trackers`、`--no-okudp-punch`、`--via-okudp`、`--okudp-source` | 同，含环境变量默认 | 已实现 |
| `--ed2k-share-dir`、`--ed2k-port`、`--ed2k-kad-port`、`--ed2k-seed` | 解析齐全 | 共享服务见第 4 节 |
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

## 3. okget 下载引擎

| 协议 | Python | C 版 |
|---|---|---|
| HTTP(S) | 分段多线程、续传、重试、进度、Basic、Range、chunked、重定向 | 全部实现（`http.c` + `get.c`）；实测 3MB 文件与 1MB 续传内容一致 |
| eD2K | server.met 取源 + HELLO/文件名/文件状态/分片哈希/排队/0x47 三连拉块 + MD4 校验 | 全部实现（`proto_ed2k.c`），帧格式与 `okshareserver/c/src/ed2k.c` 对齐 |
| OKUDP | 直连 + `?rv=` 信令 + 打洞 + 分片哈希 + 多节点分块 + 续传 + DONE | 全部实现（`proto_okudp.c`），报文与 Python/服务端逐字节一致（`OKU1`/`OKR1`） |
| BT | .torrent、magnet(ut_metadata)、tracker(HTTP)、peer 线协议、sha1 校验、续传、webseed、DHT、uTP、LSD、做种 | .torrent/magnet/tracker/peer/sha1/续传/做种已实现；**webseed、DHT、uTP、LSD 未实现**（`--no-dht`/`--no-utp` 等开关保留但当前总是走 TCP+tracker） |
| eD2K 共享服务 | `--ed2k-share-dir` 扫描共享、KAD 发布、（复用 `okshareserver`） | **未接**：C 版 okget 暂不内建共享服务，共享由 `okshareserver` 承担 |

## 4. 已知边界（不假装完成）

- **qt / pyqt 后端**：Python 版是内嵌 C++ 宿主按需编译 Qt WebEngine；C 版没有这套宿主，`--list-backends` 如实报“不可用”，`-b qt` 返回“后端初始化失败”。
- **gtk 后端**：代码路径已留（`HAVE_WEBKIT` 条件编译），但本机无 `webkitgtk-4.0/4.1` 头文件，未编译进去。
- **BT 的 DHT/uTP/LSD/webseed**：上述四项未移植，磁力链接目前只能靠 tracker 找 peer 再取元数据。
- **eD2K 共享服务**：仍在 `okshareserver`，okget 未内建。

## 5. 构建

```
cd src/okwebview-c && make -j4     # 产出 ./okwebview 与 ./okget
make install DESTDIR=/            # 安装到 /usr/bin
```
依赖：`-lssl -lcrypto -lpthread`（OpenSSL 可用时启用 TLS）。
