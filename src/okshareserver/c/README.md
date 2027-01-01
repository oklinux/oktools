# okshareserver（C 实现）

Python 版 `okshareserver 0.1.23` 的 C 重写，目标是行为对位：同样的子命令、同样的参数、
同样的报文格式，产物（.torrent 字节、infohash、eD2K 哈希与链接）与 Python 版逐字节一致。

## 构建

```sh
make            # 产出 ./okshareserver，仅需 C99、POSIX、pthread、zlib
```

依赖：gcc/clang、pthread、zlib（KAD 引导 `nodes.dat` 解压用）。

## 已对位的能力

| 模块 | 状态 |
| --- | --- |
| CLI（version / serve / rendezvous / gen-torrent / gen-ed2k / list / status） | 完成，参数与环境变量与 Python 版一致 |
| bencode/bdecode（键按字节序排序，与 Python 版同序） | 完成，生成的 .torrent 与 Python 版逐字节相同 |
| 种子生成（单文件/多目录、piece 哈希、announce-list） | 完成 |
| magnet 链接（xt/dn/tr 与去重） | 完成 |
| eD2K 哈希（9728000 字节分片 + 整块补齐规则）与 ed2k 链接 | 完成，哈希与 Python 版一致 |
| BT 做种（peer wire 握手、bitfield、request/piece、BEP10 扩展握手与 ut_metadata） | 完成，实测对端握手与分片数据一致 |
| BT tracker 通告（HTTP，compact peer 解析） | 完成 |
| BT DHT（BEP5：bootstrap、find_node、get_peers、announce_peer、应答） | 主链路完成，未做 IPv6 与 BEP42 |
| eD2K 共享服务（0xe3 包：HELLO/FILENAME/SETREQ/HASHSET/UPLOAD/QUERY_CHUNKS/SENDINGPART） | 完成，实测数据与文件一致 |
| KAD（HELLO/FIND_NODE/SEARCH/PUBLISH + 应答、nodes.dat 引导） | 完成：Kad2 混淆（RC4+pad+rsk）、HELLO_RES_ACK 握手验证、就近 16 节点应答、publish_source 发布共享源 |
| OKUDP 打洞信令（OKR1：REGISTER/LOOKUP/PEER/PUNCH） | 完成 |
| OKUDP 共享回传（OKU1：HELLO/HASH_REQ/REQ/DATA/DONE） | 完成：2048 块滑动窗口、256 字节位图 ACK、0.5s 超时重传、64 会话上限、STUN+tracker 打洞、BT 别名键 |
| μTP 上传（SYN/STATE/DATA/FIN/RESET） | 完成：可靠字节流（MTU 1300、1MiB 窗口、乱序缓存、累积 ACK、0.5s 重传），复用 BT 会话逻辑发放 piece |
| 多引擎并存（同一 BT 端口按 infohash 分派会话） | 完成 |

## 与 Python 版的一致性验证

- `gen-torrent`：同目录同参数生成 `.torrent`，`cmp` 逐字节相同（含 infohash 与 magnet）。
- `gen-ed2k`：同文件哈希一致。
- `list` / `status`：输出逐行一致。
- BT：外部客户端握手 → 收到 bitfield → 请求 piece → 数据与文件头 16 KiB 一致。
- eD2K：外部客户端 HELLO → 请求文件名 → QUERY_CHUNKS → OP_SENDINGPART 数据与文件一致。

## 目录

```
include/okss.h      公共头（工具、哈希、bencode、种子、引擎接口）
src/util.c          动态缓冲、日志、十六进制、随机、文件、URL、网络小工具
src/crypto.c        SHA1 / MD4 / RC4
src/bencode.c       bencode 编解码（dict 键排序输出）
src/torrent.c       共享文件收集、种子生成、magnet、eD2K 哈希与链接
src/serve.c         serve 编排（扫描、做种、eD2K/KAD、OKUDP）
src/bt.c            BT 做种：种子解析、peer 会话、tracker
src/dht.c           BT DHT（BEP5）
src/utp.c           μTP 上传侧
src/ed2k.c          eD2K 共享服务与目录索引
src/kad.c           eMule KAD
src/okudp.c         OKUDP 信令与共享
src/main.c          CLI
```
