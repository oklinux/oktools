# okrpc —— okrp 的 C 实现

把 okrp 的 Python 实现（19 个模块、8792 行）翻成 C。**运行时不需要 Python**：`okrpc` 一个二进制包办协议、加密、网络、守护化、命令行与开机自启，`okrp` 是纯 POSIX sh 的包装（只做转发）。Python 只是可选的便捷 API（`python/okrpc/`），不装也全功能可用。

## 当前进度

| 层 | 状态 | 说明 |
|---|---|---|
| 加密 | 完成 | Ed25519 / X25519 / HKDF-SHA256 / ChaCha20 / HMAC-SHA256 / SHA-1 / SHA-256 / SHA-512 全部内置实现，零外部加密库依赖（RFC 8032、RFC 7748、RFC 7539、RFC 4231、RFC 5869 向量自测通过） |
| 密钥 | 完成 | openssh-key-v1 私钥读写，与 Python 原版双向可读，指纹一致 |
| 种子 / 配置 | 完成 | okrp-seed2 验签（只认 id，兼容 seed1）、.okr 的 [link]/[port] 解析 |
| 控制面 | 完成 | Unix socket + 单行 JSON，命令：version / status / key.ensure / key.info / seed.verify / okr.info / crypto.selftest / shutdown |
| UDP 传输 | 完成 | bind / STUN 发现 / 打洞 / 13 字节头收发 + `UdpStream` 可靠流（窗口 64、MTU 1186、RTO 250ms、重传 12、乱序表 1024、4MB 接收缓冲、300s 空闲） |
| 打洞（底层） | 完成 | tcp.simopen 与 tcp.punch；本机 relay + 双 peer 真实打通（accept/dial 两种路径） |
| 多路复用 | 完成 | 握手（X25519+HKDf 派生，Ed25519 验签）→ Cipher 帧加解密 → T_OPEN/T_DATA/T_CLOSE 单流 + T_STREAM 多路（flags 1..5）+ 15s 心跳 |
| Tracker | 完成 | BEP15 UDP connect/announce、swarm→info_hash(SHA1)、peers 解析；已对公网 tracker.opentrackr.org 拿到真实 peer |
| 网卡 / 标识 | 完成 | 接口枚举、GNB 网卡识别（名/点对点+1280）、网段判定、默认路由取主网卡、MAC 短哈希 |
| 虚拟域分发 | 完成 | HTTP Host 与 TLS SNI 解析、`*`/`*.base` 规则匹配、首包预读 |
| btdht（BT DHT 名字层） | 完成 | 自带 bencode、BEP5 bootstrap / get_peers 迭代 / announce、name→infohash(SHA1("okrp:"+name))、publish / resolve |
| HTTP 代理 | 完成 | CONNECT 与 `GET http://` 两种请求，经多路流由对端发出，默认只绑 127.0.0.1 |
| DHT（KRPC + Kademlia + 签名记录 + 打洞信令 + 小流量转发） | 完成 | bencode、161 桶路由表、Ed25519 签名记录、observe、sget/sput、attach/xfer、状态落盘 |
| 小流量通道（DHT 转发） | 完成 | MTU 512、限速 64KB/s、窗口 8 片并发、乱序按 seq 重排、空闲 60s 断开、背压 256 片 |
| NAT 打洞验证（用户态模拟） | 完成 | cone / symmetric 两种 UDP NAT 模拟器 + rendezvous + 双向打洞，输出成功率 |
| 服务端（端口转发） | 完成 | 服务端侧握手（验签 + X25519/HKDF/ChaCha20 协商）、T_STREAM 多流分发到后端端口、T_OPEN 单流 |
| 客户端（本地转发） | 完成 | 连服务端 → 本地监听 → 每连接一个 T_STREAM 流双向泵（加密 + 多路），链路断则拒新连接 |
| TCP STUN / 端口窗口 | 完成 | TCP 上的 Binding 探测（XOR-MAPPED-ADDRESS）、±span 端口展开、同时打开 / 纯监听 / 纯出向、IP 频率过滤、relay 签名与验签（600s 窗口） |
| holepunch（中继打洞） | 完成 | relay 信令 + 探测双端口、peer 异步线程、NAT 类型判定（cone/symmetric）、双向 PING 确认 |

## 编译

```sh
make            # 只需 libc；不需要 OpenSSL 头文件或 libcrypto
make install    # 默认 /usr/local/bin/okrpc
```

## CLI（形态对齐 okgnb，纯 sh + C，无 Python）

`okrpc` 自己就是命令行前端：argv[1] 不以 `-` 开头时走子命令模式，否则按守护参数启动。

```sh
./okrp build                 # 编译 C
./okrp start                 # 后台起，默认 ~/.okrp/okrp.okr
./okrp status                # pid / 版本 / 隧道数
./okrp key                   # 私钥、ssh 公钥、指纹
./okrp selftest              # 加密往返自测
./okrp conn                  # 隧道数
./okrp restart | stop
./okrp seed verify <文件>      # 校验服务端签发的种子
./okrp seed show <文件>
./okrp srv start --cport 9201              # 服务端：监听 + 多流分发到后端
./okrp cli start 127.0.0.1 9201 --cport 18101 --sport 8080    # 客户端：本地端口转发
./okrp bt open --port 48001                # 公共 BT DHT 名字层
./okrp bt publish dev-a --rport 7799       # 把名字登记到公共 DHT
./okrp bt resolve dev-a                    # 从公共 DHT 取回地址
./okrp tstun discover                      # TCP STUN 查自身映射
./okrp tstun expand --cands 1.2.3.4:40530  # 端口窗口展开
./okrp hp relay --port 9101 --probe-port 9102   # 中继打洞
./okrp mksysd                # systemd 或 SysV 自启
./okrp remove                # 卸服务
```

## 跑起来

```sh
./okrpc --sock /tmp/okrpc.sock --key-dir ~/.okrp --log ~/.okrp/okrpc.log
```

零 Python / 零外部加密库验证：`ldd okrpc` 只有 `libc`（loongarch64 上另带 `libz`，部分 x86 发行版带 `libpthread`/`libdl`）；`strings okrpc | grep -i python` 为空；
在上面全部命令前加 `env -i PATH=/nonexistent` 也照常工作（已实测 start / status / key / selftest /
srv / cli / bt / dht / proxy / tstun / hp / stop 全流程）。

可选 Python 侧：

```python
from okrpc import Control, start, stop

start()                      # 已在自己跑就跳过
c = Control()
print(c.status())            # pid / version / sock
print(c.key())               # 私钥路径、ssh 公钥、SHA256 指纹
print(c.selftest())          # 本地往返：X25519 → HKDF → ChaCha20
stop()
```

命令行：

```sh
PYTHONPATH=python python3 -m okrpc.client start
PYTHONPATH=python python3 -m okrpc.client selftest
PYTHONPATH=python python3 -m okrpc.client stop
```

## 已验证

- 与 Python 原版的加密会话互通：C 客户端握手 → 服务端验签 → 双方 `T_ENC` 帧解密一致（C 侧收到对端指纹）
- 单流隧道 51 200 字节分块回环逐字节一致
- 多路流：双流并发、40 960 字节、1 MB（1.9 s）回环逐字节一致
- 空闲 25 秒（跨一次心跳）流仍可用，链路 `connected=true` 不落
- `link.close` 后重连再开隧道正常
- 服务端 + 客户端端到端：本地 18096 → 服务端 → 后端 echo 18097，单流 5 011 字节、双流并发、30 KB 大包三流同时在线全部逐字节一致，双方字节计数 70 058 对齐
- holepunch：relay 9101/9102 + peer A(7791)/B(7792)，A `via=accept`、B `via=dial`，双向 PING 互认，`rc=0`，NAT 判定 `cone`（约 500 ms）
- tcpstun：`tstun.expand` ±3 展开 7 个目标、`tstun.freq` 正确保留高频 IP、`tstun.listen`/`tstun.dial` 本机打通、公网 STUN 拿到映射 `180.184.45.21:36401`
- btdht：两个 C 节点互相 bootstrap 后 `publish name=dev-a port=7799` → `resolve` 取回 `127.0.0.1:7799`；infohash 与 Python `sha1(b"okrp:dev-a")` 一致
- `./okrp mux 127.0.0.1 47001 47002` 一条命令跑通握手→开流→回环→关流
- NAT 模拟验证：cone 8/8 全通，symmetric 0/8（换目标即换公网端口，入向过滤丢弃，符合预期）
- 小流量通道：两端经 DHT 转发 16KB / 64KB 逐字节一致（64KB 用时 0.89s ≈ 71.7KB/s，受 64KB/s 限速约束）；关闭重开、11 字节小包正常
- DHT 双节点：ping / find_node / observe / publish / lookup / 信令 sput+sget / 状态保存加载全部通过；与 Python 原版 DHTNode 双向互操作（C 发布的记录 Python 能验签取回，Python 发布的 C 能取回）
- HTTP 代理端到端：`GET http://127.0.0.1:48090/a` 经代理改写后到后端拿到 `/a`；`CONNECT` 回 200 后在隧道内再发 `GET /inside-path` 也到达后端；不支持的 scheme 回 400
- 网卡枚举与 `ip -4 addr` 一致；`netif.isgnb 10.80.0.5 10.80.0.0/24` 判真并回网段
- `ident.show` 取到 eth1 / MAC / mac_id / 默认路由，与原版 `ident.describe()` 一致
- vhost：精确、`*.api.example.com` 后缀、`*` 兜底、带端口 Host、小写 host 头全部匹配正确
- tracker：与本地 BEP15 mock 完整握手+announce（info_hash 一致）；对 `tracker.opentrackr.org:1337` announce 拿到 1 个真实 peer
- UdpStream 与原版 Python `UdpStream` 直接互通：640 B、200 KB（0.3 s）逐字节一致；对端随机丢 20% 入包时 100 KB 仍在 1 s 内完整还原（重传生效）

- `./okrp start → status → key → selftest → conn → stop` 全链路通过
- UDP：C 侧绑端口后 `udp.send` 到对端，抓包是 `OKRP|<type>|seq(4)|ack(4)|flag(1)` 14 字节头 + 载荷；对端回帧后 `udp.recv` 正确解出 `pong`
- `tcp.punch` 在超时路径下正常返回 `punch timeout`，不崩；真实打洞需两端对称，单机回环无法复现

- C 生成私钥 → Python `okrp_common.load_privkey` 可读，指纹一致
- Python 生成的 `dk` → C 可读，指纹一致
- `crypto.selftest`：两端 X25519 共享秘密一致、HKDF 派生一致、ChaCha20 加解密往返一致

## 目录

```
include/okrp.h     公共声明与帧类型
src/util.c         日志、base64
src/hash.c         内置 SHA-1 / SHA-256 / SHA-512 / HMAC-SHA256 / HKDF
src/chacha.c       内置 ChaCha20（RFC 7539）
src/curve.c        内置 X25519（RFC 7748）与 Ed25519（RFC 8032）
src/keys.c         openssh 密钥
src/seed.c         种子与 .okr
src/ctl.c          控制面
src/daemon.c       主程序（含入口分派）
src/cli.c          C 版命令行前端（start/stop/srv/cli/bt/tstun/hp/mksysd…）
src/dht.c          DHT（KRPC + Kademlia + 签名记录）
src/btdht.c        公共 BitTorrent DHT 名字层
src/tcpstun.c      TCP STUN / 端口窗口 / relay 签名
src/holepunch.c    中继打洞（relay + peer + NAT 判定）
src/server.c       服务端：握手 + T_STREAM 多流分发
src/client.c       客户端：本地监听 → 多路流转发
src/small.c        DHT 小流量通道
src/symnat.c       用户态 NAT 打洞模拟
src/httpproxy.c    HTTP 代理
src/tracker.c      BEP15 tracker
src/vhost.c        虚拟域分发
src/netif.c        网卡
src/ident.c        设备标识
src/udpstream.c    UDP 可靠流
okrp               纯 POSIX sh 包装（转发到 okrpc，另加 build）
okrp.py            原 Python 版包装（可选，功能等价）
python/okrpc/      可选 Python API
```

## 跨架构安装包（形态对齐 okgnb）

`pack.py` 是本工程唯一用 Python 的地方，只干编译编排和打包两件事；目标机上的安装同样是这一段 Python，装完就不再需要它。

```sh
python3 pack.py native          # 本机编译并打本机架构包
python3 pack.py remote <host>   # 推源码过去编译，二进制拉回来打该架构包（主机表见 hosts.json）
python3 pack.py all             # 本机 + 所有已配置远端
python3 pack.py list            # 看已产出的包
```

产物是一个**可执行单文件安装包**（和 okgnb 的 `.run` 同一种形态），内嵌 C 源码 tar.gz 与同架构预编译 `okrpc`，旁边带 `.sha256`：

```sh
./okrp-install-0.6-x86_64 arch              # 包架构 / 本机架构 / 是否自带源码和二进制
./okrp-install-0.6-x86_64 build             # 解源码 → make -B → 装到 /usr/local/bin
./okrp-install-0.6-x86_64 install           # 不编译，直接用包里预编译的 okrpc
./okrp-install-0.6-x86_64 install --prefix /opt/okrp
./okrp-install-0.6-x86_64 start | startsys | stop | restart | status
./okrp-install-0.6-x86_64 mksysd | remove
```

`install` 会读 ELF 的 `e_machine` 自检架构，装错架构直接拒装；`mksysd` 有 systemd 就装 unit，没有就落 `/etc/init.d/okrp` + rcN.d；其余子命令（`srv`、`cli`、`bt`、`tstun`、`hp`、带点的 `dht.stat` 之类）原样转给 `okrpc`。

已产出并实测的架构：

| 包 | 大小 | 编译环境 | 实测 |
|---|---|---|---|
| `okrp-install-0.6-x86_64` | 2.2 MB | 本机 gcc 11.4 / glibc 2.35 | install + build 两条路径装到独立 prefix；空 PATH 下 start→srv→cli→30 KB 回环逐字节一致 |
| `okrp-install-0.6-loongarch64` | 2.2 MB | loongarch64 主机 gcc 14.2 / glibc 2.40 | 该主机 install 后三段回环（17 B / 2005 B / 20 KB）全一致，双方各记 44044 字节；空 PATH 下 start/status/key/stop 全通 |

内网主机的 ssh 直连走不通时，可经跳板传源码、远端编译后再把二进制拉回来打包。远端主机表放本地 `hosts.json`（不进仓库），仓库里只有 `hosts.example.json`。

x86_64 已实测细节：

- `build` 与 `install` 两条路径都能装到独立 prefix，`sha256` 与包内一致
- `env -i PATH=/nonexistent` 下 `start → srv start → cli start → 30 KB 回环` 逐字节一致（双方各记 60000 字节），`stop` 正常
- 同一 daemon 内 srv 常驻、cli 反复起停 + srv/cli 各 15 轮 start/stop 循环（ASAN 版）无崩、无泄漏报告

旧式 `install.sh`（tar 包版本）保留作参考，现在推荐用单文件安装包。

## UPnP 端口映射（对应 okgnb 的 upnp）

客户端本地端口要对外可达、但机器在 NAT 后面时，让路由器自动开映射。全手写实现 IGD 协议，不依赖 miniupnpc：SSDP 组播发现 → HTTP 取设备描述 → SOAP 调 `AddPortMapping / DeletePortMapping / GetExternalIPAddress`。

```sh
okrpc upnp discover                 # 只做 SSDP，打印网关的 LOCATION
okrpc upnp map --ext 19000 --in 18101 --proto TCP --ttl 3600
okrpc upnp ip                       # 取网关报告的外网 IP
okrpc upnp stat                     # 当前映射、外网 IP、出口 IP、双层NAT判定、controlURL、最近一次错误
okrpc upnp unmap --ext 19000

okrpc cli start 127.0.0.1 9601 --cport 18101 --sport 8080 --upnp
```

`cli start --upnp` 起来之后按 cport 同号映射一个外网端口，失败只在返回里标 `upnp:false`，不影响监听；`cli stop` 会把这条映射一起撤掉。

`upnp map` 的内网客户端地址按这个顺序挑：显式 `--client` > 网关报的外网 IP（仅当它等于本机某块网卡地址，说明本机已在公网侧，`public:1`）> 本机主网卡 IP。首选被网关拒掉会自动换下一个再试一次。

```sh
okrpc upnp map --ext 19000 --in 18101 --client 10.0.0.99
okrpc cli start 127.0.0.1 9601 --cport 18101 --sport 8080 --upnp --client 10.0.0.99
```

### 双层 NAT 判定

`upnp stat` 除了网关报的 `ext_ip`，还会给出本机实际出口公网 IP `pub_ip` 和判定 `double_nat`：

- `1`：`ext_ip` 与 `pub_ip` 不同 —— 机器在两层 NAT 后面（路由器 WAN 口自己拿到的就是运营商内网地址），UPnP 只在路由器那层开洞，公网侧那个 IP 上并没有入口，外网访问不通
- `0`：两者相同，网关的外网地址就是本机出口，映射直接对公网生效
- `-1`：判定不了（网关不支持 `GetExternalIPAddress`，或本机没有外网出口）

出口 IP 走明文 HTTP 查（`cloudflare.com/cdn-cgi/trace` 的 `ip=` 行，回退 `ip.sb`），结果缓存 5 分钟；查不到只影响这个字段，不影响映射本身。

实测：双层 NAT 的路由器环境判为 `1`（网关报的是运营商 100.64/10 段地址、与本机实际出口不同），外网连映射端口超时、内网访问正常；不返回外网 IP 的路由器判为 `-1`。

### 配置里的 upnp 项

不想每次都敲 `--upnp`，就写进配置。`.okr` 加一段：

```ini
[upnp]
enabled = on      ; 也可 off / 1 / 0
ext     = 19010   ; 外网端口，留空则用 cport
ttl     = 3600    ; 租期秒，0 = 永久
client  =         ; 内网客户端 IP，留空则自动（公网 IP 优先）
```

装好之后 `okrpc --okr link.okr` 起守护，`cli start` 不带 `--upnp` 也会照配置自动映射，`cli stop` 照样自动撤。命令行显式给的 `--upnp / --ext / --ttl / --client` 优先级高于配置。

签名种子（`.okseed`）里也能写同一组键，放在 `[template]` 段之外：

```ini
ver=2
id=...
sig=...
upnp=on
upnp_ext=19010
upnp_ttl=3600
upnp_client=
```

**加这些不影响验签**：seed2 的签名消息是 `okrp-seed2|id|pub_ssh|issued`，upnp 项进不了签名内容，所以已签发的种子直接补几行 upnp 照样能过 `seed.verify`。老格式照旧按 `okrp-seed1|id|server|pub_ssh|issued` 验（无 `ver` 键即按 seed1），所以以前发出去的带 `server` 的种子不会失效。守护用 `okrpc --seed link.okseed` 载入，验签失败会记 ERR 并忽略该种子（不会拿未验签的地址起作用）。`okrpc okr.info --path FILE` 可以把解析出的 `upnp / upnp_ext / upnp_ttl / upnp_client` 打出来核对。

组播出口默认交给内核按路由选。多网卡机器（比如既有隧道网卡又有 LAN 网卡）想强制从那块发，设 `OKRP_UPNP_IF=1` 即可。

实测（假 IGD：本地起 SSDP 响应 + 设备描述 XML + SOAP 端点）：`discover` 拿到 LOCATION、`map` 后 `stat` 显示 `mapped:1` 与解析出的外网 IP、`ip` 返回 `203.0.113.7`、`unmap` 后归零；`cli start --upnp` 建立映射 → 5000 字节回环通 → `cli stop` 自动撤销；配置 `[upnp] enabled=on ext=19010 ttl=3600` 后，不带 `--upnp` 起 cli 同样映射到 19010（网关侧收到 `ADD ext=19010 in=19171 ttl=3600`），6000 字节回环通，stop 时 `DEL`；签名种子带 `upnp_ext=19030 / upnp_ttl=1800` 时按种子值走。真实路由器未接入验证，网关行为差异（个别型号只开 WANPPPConnection）已在选服务类型时兼容。

## 标识与配置（seed3，不兼容）

0.9.0 起标识与配置格式都换了，旧文件一律 `parse failed`，不做迁移。

### 标识拆成两个

```
uid = base32( sha256("okrp-uid1" | pubkey) [0:10] )          → 16 字符，身份
iid = base32( sha256("okrp-iid1" | hex(inst_id)) [0:8] )      → 13 字符，接入点
```

- `uid` 只由本机公钥派生，换网卡、换机器（同私钥）都不变，用来表征“这是谁”。
- `iid` 来自 `~/.okrp/inst_id` 的 16 字节随机数，首次用到时生成（0600），之后固定；`okrpc iid.regen` 换一个，等于换接入点，所有指向旧 `iid` 的客户端配置立刻失效。
- 不再掺 MAC，克隆机不会撞身份，`ident.show` 也不再输出 `mac_id`。

### 配置按角色分两个文件

`xxx-client.okr` —— 身份 + 规则：

```ini
[seed]
ver=3
role=client
uid=<16 字符，公钥派生>
iid=<13 字符，实例随机>
server_pub=ssh-ed25519 AAAA... okrp
fingerprint=SHA256:<指纹>
issued=<签发时间戳>
sig=<签名>

[link]
id=<同 [seed] iid>
sshkey=ssh-ed25519 AAAA... okrp
crypto=1
mux=1

[port]
name=ssh
cport=58500
upnp=0
sport=22

[proxy]
bind=127.0.0.1
port=18080
```

`xxx-server.okr` —— 只有监听，没有规则：

```ini
[seed]
ver=3
role=server
uid=...
iid=...
server_pub=...
fingerprint=...
issued=...
sig=...

[link]
crypto=1
mux=1

[server]
port=58500
publish=0
upnp=0
```

字段约定：

- `cport` 客户端本地监听（原 `fport`），`sport` 服务端侧目标端口（原 `lport`）。`[port]` 段可写多段，每段一条隧道。
- `[server] port` 是服务端自己的监听端口，`publish` 决定是否把 `iid` announce 到公共 tracker，`upnp` 映射的就是这个端口。
- `[proxy] bind/port` 只在 client 配置里出现，是本地 HTTP 代理，与隧道无关；同一实例只能有一个，与任何 `cport` 重号都 `parse failed`。
- `fport`、`lport`、`addr`、`[seed] id` 一律当错误处理，直接 `parse failed`。
- client 的 `[link] id` 必须等于 `[seed] iid`；server 配置出现 `[port]`、client 出现 `[server]` 报 `role mismatch`。
- 签名升为 `okrp-seed3|uid|pub_ssh|issued`，`iid` 不进签名；`ver=1/2` 直接拒绝。

### 签发、核对、加载

```sh
okrpc seed.issue --role server --server-port 58500        # 本机 isp 签发 server 配置
okrpc seed.issue --role client --cport 58500 --sport 22 --upnp 1
okrpc seed.verify --path lab-client.okr
okrpc okr.info --path lab-client.okr                      # role/uid/iid/cport/sport/proxy_*

okrpc start --okr a-client.okr --okr b-client.okr         # 启动时多份
okrpc start --okr-dir ~/.okrp/conf.d                     # 或扫目录，按文件名排序
okrpc okr load /etc/okrp/lab-client.okr                  # 运行时追加（顺带建隧道）
okrpc okr list                                           # 已加载、状态、冲突标记
okrpc okr unload lab-client.okr                          # 按 basename 或绝对路径摘掉
```

- `cport` 与 `[proxy] port` 全局唯一。后加载的文件里冲突的那条规则标 `conflict` 并跳过，不拖垮其它文件、其它规则。
- 同一绝对路径重复加载幂等；解析失败的文件也进 `okr list`，`state:2`、`note:"parse failed"`。
- `cli start` 不带地址时遍历注册表里所有 client 配置逐条建隧道：首条留在守护进程内，其余 fork 独立进程；`cli stop` 全部回收。
- 多个 `role=server` 只能生效第一个，`srv` 是单实例，其余标 `server busy`。
- `okr set FILE --cport N --sport M --upnp X --name Y` 就地改第一个 `[port]` 段，签名段不动，改完仍能过 `seed.verify`。

### 实测

x86_64 主机：两类文件签发 → `seed.verify`/`okr.info` 全 `ok`；只改 `[link] id` 一位 → `parse failed`；`fport/lport` 旧键 → 行号级报错；三份配置加载（两份正常、一份 cport 重号）→ `okr list` 标 `state:1 conflict`，`cli start` 报 `skipped:1`；显式地址回环 `cli start ... --cport 19002 --sport 19003` 回 8 字节 `ECHO:hello` 通。在 NAT 后直连 tracker 拿到的 peer 不可达（`connect failed`），属环境限制，走 ID 解析的链路要在有映射出口的机器上验。

## 非 root 运行

整个守护和客户端都不需要 root：不写 `/etc`、不写 `/var`，也不绑特权端口（默认本地监听是 8000 以上）。

- 落盘目录按这个顺序找第一个可写的：`$OKRP_DIR` → `$HOME/.okrp` → `$XDG_RUNTIME_DIR/okrp` → `/tmp/okrp-<uid>`（权限 0700）。三者都没有时（`env -i` 之类）也能起来。
- 装到自己的家目录即可：`./okrp-install-0.6 build --prefix $HOME/.local`
- 只有 `mksysd` / `remove`（写 systemd unit 或 `/etc/init.d`）和装到 `/usr/local` 需要 root，其余全部普通用户可跑。
- 实测：`env -i PATH=/nonexistent`（无 HOME、无 PATH）下 start → srv → cli `--upnp` → 6000 字节回环 → cli stop 自动撤映射 → stop，全程无 root，sock/密钥落在 `/tmp/okrp-<uid>`。
