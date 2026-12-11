> 飞书知识库同步副本，原文：https://my.feishu.cn/docx/KyKcdt08PoqsZwx7Mc7c137Onnd
> 同步时间：2026-12-08，内容以飞书原文为准。


<title>okrp 开发与运维经验</title>

# 定位

okrp（ok reverse proxy）是纯 Python 标准库实现的反向代理与 P2P 隧道工具，目标是在没有公网入口的两台机器之间打通 TCP，并把 SSH 这类长连接稳定送过去。当前版本 0.7.4，源码在 `/home/user/Doubao/chats/38457395324605186/okrp/`，仓库副本在 g9 的 `/home/data/mousekey/othertools/src/okrp`。

# 五阶段路线

1. 控制面与端口转发：客户端认证、公钥校验、基础 relay。
2. DHT 寻址：自建 DHT 节点记录服务端地址，客户端按 key 查到入口。
3. IPv4 P2P 打洞：同端口既 bind+listen 被动接受又主动 connect_ex，任一方向成功即用；服务端另起 `--p2p-port`（SO_REUSEPORT）不占控制口。
4. DHT 小流量通道 + 反向拨号信令。
5. 隧道加密与单连接多路复用。

另有一条横切改造：IPv6 优先。链路顺序为 IPv6 直连 → UDP 打洞 → TCP → DHT，`_try_ipv6()` 放在 `connect_backend` 首位，打洞监听改双栈 `AF_INET6` 加 `IPV6_V6ONLY=0`。

# 加密与多路复用

握手内协商 X25519 + HKDF-SHA256 + ChaCha20 + HMAC，前向保密；RFC 7748 / 8439 / 5869 的测试向量全部通过。多路复用走 T_STREAM 帧，一条物理连接承载多条流，避免每条流重新握手。

加密帧的 seq 曾出现并发竞争：两个流同时递增序号会撞号，修法是在 Link 层加锁，序号分配与帧写入放在同一个临界区。

# 屏蔽 GNB 网段

okrp 会主动识别并跳过 OpenGNB 虚拟网段，避免把 10.80.0.0/24 当成可打洞地址。实现是 `okrp_netif.py`：ioctl 取接口地址、掩码、flags，接口名 `gnb*` / `opengnb*` 直接判定；名字被改过时用 `POINTOPOINT + mtu1280` 兜底；网段用 ipaddress 现算，不写死。

屏蔽落在三处：目标在 GNB 网段时直接走 TCP 并把链路类型记 `gnb-direct`、不再跑探测与同时打开；本机地址枚举排除 gnb 接口；服务端启动时打印识别结果。实测 g2 识别出 `gnb80:10.80.0.2(10.80.0.0/24,gnb,mtu1280)`，可用打洞地址只剩 `192.168.31.232`。

# 踩过的坑

1. 服务端 `_handle` 传了不存在的 `send_lock`，跨机会 500ms 断连。
2. `keyinfo` 的公钥 blob 少了 4 字节长度字段，47 字节与 ssh-keygen 的 51 字节对不上，导致公钥认证失败。
3. `status` 写 `/run/okrp` 时普通用户没权限，改为回退 `~/.okrp/state.json`。
4. 客户端 `crypto:0` 时服务端仍强启加密，握手对不上。
5. `/usr/bin/okrp` 装好后缺模块路径，需要 `/usr/lib/okrp` 一起部署。

# 实测数据

g2（oukan-pc，mips64 / Python 3.7）到 g9：`::19123` → g9 `127.0.0.1:9123` 回声正常；`::10022` → g9:22 取到 `SSH-2.0-OpenSSH_8.2p1` 横幅；错误公钥被拒并报指纹不匹配。

加密隧道下 SSH 公钥登录成功，4MB scp 用 18.92s、216KB/s，md5 一致。IPv6 优先级改造后，g9 日志出现 `UDP 打洞成功` 与 `多路流建立 流=1 -> 127.0.0.1:22`，`ssh -p 10022` 返回 `TUNNEL_OK`。

# 已知限制

- 纯 Python 的 ChaCha20 吞吐有限：本机 520KB/s、g2 216KB/s，大文件传输是瓶颈。
- g9 没有 IPv6 出网，v6 直连真正命中没有实测过。
- 对称 NAT 场景的打洞成功率仍低（symnat 工具实测锥形 10/10、对称 0/10）。
- UDP 长期稳定性未验证。

# 提交与部署

提交链：`83ae9cb`（阶段 1）→ `2cd801f`（0.4.0 加密与复用）→ `b363f6a`（打洞）→ `e327755`（GNB 网段屏蔽）→ `4d80e7a`（IPv6 优先，0.6.1）。gitee 与 github master 同步。

g9 上 `/usr/bin/okrp` 加 `/usr/lib/okrp` 模块目录是标配；服务端配置放 `/etc/okrp/server.ini`，转发规则放 `/etc/okrp/*.okr`。规则文件为空时端口虽然在监听，但没有任何转发，连上去只会超时。

# 配置种子与独立密钥（0.7.3）

这一阶段把服务端和客户端的职责切开：服务端签发一份「配置种子」交给客户端，转发规则永远由客户端定，服务端只验身份、按请求执行。服务端不再预置任何端口。

密钥也从 ssh 里独立出来，默认 `~/.okrp/id_ed25519`，目录 0700、私钥 0600，首次启动自动生成。生成逻辑自己按 openssh-key-v1 不加密格式写，不调用 `ssh-keygen`，不读也不写 `~/.ssh`。换密钥等于换隧道身份，两端必须同时更新。

## 种子格式

种子是 ini 文本，`[seed]` 段带六个字段，`[template]` 段给客户端一个起步规则。

```ini
[seed]
id = g3-kr+xxl2u
server = 47.236.139.20:7000
server_pub = ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
fingerprint = SHA256:kr+Xxl2uV29nW2YFyyMRptRvXPoNq1YSu5EMFgZjNRg
issued = 1796...
sig = base64...

[template]
name = ssh
fport = 10022
lport = 22
```

签名覆盖 `okrp-seed1|id|server|server_pub|issued` 这条拼接消息。客户端 `okrp import` 时验签，再用 `fingerprint` 和 `server_pub` 交叉校验一次；握手阶段还会拿 `.okr` 里的 `sshkey` 再校一次指纹，两道校验互相独立。把种子里的 `server` 改成别的地址，导入直接 rc=2，报「种子签名校验失败（被改过，或不是该服务端签发）」。

# 开机入口、多种子与虚拟域名（0.7.4）

## okrp boot

给 rc.d / systemd 用的唯一入口，一个进程管两端。启动顺序固定：扫 `/etc/okrp/seeds/*.seed` 逐个验签导入成 `/etc/okrp/clients/*.okr`，然后服务端起，最后看 clients 目录有没有 `.okr`——有就同时起客户端，没有就只起服务端。已经存在的 `.okr` 不覆盖，客户端改过的 `[port]`、`[vhost]` 规则不会被开机冲掉。

- 服务端私钥取 `server.ini` 的 `host_key`，回落 `/etc/okrp/host.key`
- 客户端私钥 `/etc/okrp/client.key`，两端身份分开
- 启动脚本 `OKRP_ROLE` 默认值改成 `boot`，`rc.okrp start` 一次拉起

## 多种子

`seeds/` 里放几个 `.seed` 就起几条客户端，`clients/` 下每条 `.okr` 各自一套规则，互不影响。实测两粒种子分别生成 10022 和 10023 两个本地监听，服务端只有一份进程。

## 虚拟域名

一个监听端口按域名分流到不同目标端口，HTTP 看 `Host` 头，TLS 看 ClientHello 里的 SNI。

```ini
[vhost]
name = web
fport = 80
domain = a.example.com:8080, *.b.example.com:8081, *:8090
```

- 精确匹配、`*.` 泛域名（同时命中 `x.b.example.com` 和 `b.example.com`）、`*` 兜底三档
- `*` 覆盖首包解析不出域名的情况：裸 TCP、非 HTTP 协议
- 没匹配上又没有 `*`，直接断开，不放行
- 首包预读最多 8 KB，读到的字节原样转给后端，HTTP 头和 ClientHello 都不动

实测 a.test 落到 8081 返回 AAA，x.b.test 按 `*.b.example.com` 规则落到 8082 返回 BBB，zzz.test 走兜底回到 8081。

## 两个踩过的坑

SNI 解析第一版写成 `raw.decode('idna', 'ignore')`，idna 编解码器不支持 ignore 错误处理，抛 UnicodeError 被外层 except 吞掉，结果永远返回空串。改成 `decode('idna')` 严格解、失败回落 `ascii`。

`okrp boot` 的服务端线程最初是非 daemon，主线程收到 SIGTERM 退出后进程被这个线程吊着不结束，rc.d stop 停不下来。改成 daemon，无种子时主线程用 `while th.is_alive(): sleep(3)` 挂着。

# 提交记录

仓库在 g9 的 `/home/data/mousekey`，okrp 子目录为 `othertools/src/okrp`，推送 `github.com:oklinux/mousekey.git` 的 master。

- `0f2a42b` okrp 0.7.4：配置种子与独立密钥、boot 开机入口、多种子、虚拟域名 [vhost]
- 远端从 0.7.2 直接跳到 0.7.4，7 个文件改动、2 个新增（`okrp_vhost.py`、`vhost.example.okr`），535 行新增