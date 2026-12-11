> 飞书知识库同步副本，原文：https://my.feishu.cn/docx/JoGjdAmneofWp0xurZlcwkV3nMf
> 同步时间：2026-12-08，内容以飞书原文为准。


<title>OpenGNB 1.5 部署与运维知识库</title>

本文记录 OpenGNB 从 1.6.9 回退到 1.5.0.c 的完整过程、脚本用法、协议约束和排障经验。适用对象是维护 JK、g2、g9、g3 四台节点的运维人员。

<callout emoji="💡">
1.5 与 1.6.9 协议不兼容（1.5.0 / 1.6.0），切换不能让中间态停留太久，必须两端同时完成，否则隧道直接全断。
</callout>

# 版本与源码

1.5.0.c 对应 opengnb 仓库提交 `89a6d43`（2024-08-29），仓库根目录 `version` 文件内容为 `1.5.0.c`，版本字符串定义在 `src/gnb.h`：

```c
#define GNB_VERSION_STRING    "GNB version Dev 1.5.0.c  protocol version 1.5.0"
```

1.6.9 的对应位置在 `src/gnb_version.h`，字符串为 `GNB version Dev 1.6.9  protocol version 1.6.0`。两个版本的源码目录结构不同，不能混用构建脚本里的路径判断。

| 项目 | 1.5.0.c | 1.6.9 |
|-|-|-|
| 协议版本 | 1.5.0 | 1.6.0 |
| 版本定义文件 | `src/gnb.h` | `src/gnb_version.h` |
| `-E` 极值 NAT 穿透 | 不支持，getopt 忽略后继续运行 | 支持 |
| 与对方互通 | 仅能与 1.5 节点 | 仅能与 1.6 节点 |

1.5 支持且脚本会用到：`--port-detect`、`--multi-socket`、`--detect-interval`、`--pid-file`、`--multi-index-type`、`--set-tun`、`-P`（索引模式）、`-e "--upnp"`。生成启动行时不要写 `-E`，虽然 1.5 会忽略，但会留下无效参数和误导。

# 部署脚本 okgnb-gnb150.run

单文件、源码内嵌（tar.gz 约 415 KB），不依赖 GitHub。用 base64 内嵌，构建时解到 `/var/okgnb/opengnb` 再 `make -f Makefile.linux`。

文件头部是三行 polyglot，支持三种调用方式：

```sh
#!/bin/sh
# -*- coding: utf-8 -*-
"exec" "python3" "$0" "$@"
```

`./脚本`、`bash ./脚本`、`python3 ./脚本` 都能跑，沿用旧脚本的 `bash ./link-index.bin` 习惯不会报错。

## 命令

| 命令 | 作用 |
|-|-|
| `build` | 解源码、编译、安装到 `/usr/bin/gnb`，刷新 `/tmp/lite-gnb` 与 `/tmp/index-gnb` |
| `<末位> <口令> [网段] [索引IP]` | 等价旧版 pzjd，生成配置行并启动。例：`9 口令 80` 得到节点 1089、gnb80、10.80.0.9 |
| `start` / `startsys` | 后台启动 / systemd 前台入口 |

## 构建时的版本校验

旧逻辑只判断 `/var/okgnb/opengnb` 目录是否存在就“复用”，导致内嵌 1.5 却编译了机器上残留的 1.6.9。正确做法是比对目录下的 `version` 文件：

```python
cur = open(os.path.join(tgt, "version")).read().strip()
if cur == VERSION and os.path.exists(os.path.join(tgt, "Makefile.linux")):
    print("[*] 复用已存在的 %s（版本 %s 一致）" % (tgt, cur))
else:
    # 备份旧目录，重新解包
```

# 切换与回滚

推荐顺序是先全部构建、再统一切换，把断线窗口压到最短：

1. 每台机器执行 `build`，只替换磁盘上的二进制，运行中的进程仍用内存里的旧版本，网络不受影响
2. 全部构建完成后，逐台 `stop` 再 `start`，每台间隔几秒
3. 切换完成后从 JK 侧 ping 各节点验证

回滚同样简单：旧的源码树会自动改名为 `opengnb.bak-<时间戳>`，把它换回 `opengnb` 再 `build` 即可。二进制本身不保留备份，回滚依赖源码树。

<callout emoji="💡">
切换中途如果一台已经是 1.5、另一台还是 1.6.9，GNB 隧道会断，ssh 到隧道内的 IP 会直接超时。此时走 PPTP 备用通道：JK 的 `ppp0` 是 192.168.10.199，对端 g2 是 192.168.10.241。
</callout>

# 防误杀设计

旧脚本用 `pkill -f lite-gnb` 停进程，只要命令行里带这个字符串就一起杀，包括别的实验实例。现在的规则：

- 先读 `/etc/okgnb-id.conf`，取出本机 tun 名（如 `gnb80`）
- 只杀命令行里带 `-i gnb80` 的 lite-gnb；index-gnb 必须带 `-P -l 9188`
- pidfile 里的 pid 也要校验命令行，不匹配就跳过并打印原因
- 自身 pid、父进程、pid 1 一律不碰

实测：造一个同名但命令行不同的进程，`stop` 后它存活，日志输出 `[!] pid 16999 命令行不属于本配置，保留不动`。

# 双守护的坑

设计意图是 attend 和 keeper 两个角色互相拉起，名字不同，`pkill` 按名字无法一次杀干净。实现时踩了一个严重问题：

```python
os.execve(sys.executable, ["okgnb-attend", exe, "_attend"], env)
```

在 sudo 加 fork 的场景下 `sys.executable` 会取到空字符串，execve 抛 `FileNotFoundError: ''`，子进程没有被替换掉，异常被外层 except 兜住，又回到循环继续 fork。两分钟内滚出上百个进程，把机器的进程数上限占满，连 `pkill` 都起不来，只能重启。

正确做法：

- 解释器路径固定为 `shutil.which("python3")` 的绝对路径，不用 `sys.executable`
- execve 包 try，失败直接 `os._exit(127)`，绝不允许回落到父进程逻辑
- fork 加全局速率上限，超过只记日志
- 这类改动不要在有业务的机器上试，先在一次性环境压测

# 连接数控制

199 条 `-r` 路由是静态网段成员表，不等于连接。实测三台节点都只有 7 到 9 个 socket，远低于 100。控制手段：

```sh
./okgnb-gnb150.run conn     # socket=9 udp=8 端口=7 上限=100
./okgnb-gnb150.run guard    # 超限则收紧 port-detect 与 detect-interval 后重启
```

守护进程每 60 秒统计一次，超过 100 写日志告警；设置 `GNB_AUTOFIX=1` 才会自动收敛重启，默认只报警。

# 故障排查速查

## 1. SSH 连 JK 被拒

现象：`kex_exchange_identification: Connection closed by remote host`，端口 22 连不上，但机器本身正常。原因是 sshd 对高频新建连接做了限制。对策是建立连接复用：

```sh
ssh -o ControlMaster=yes -o ControlPath=/tmp/cm_jk -o ControlPersist=3600 root@47.236.139.20
```

之后所有操作加 `-o ControlPath=/tmp/cm_jk`，不再新建 TCP，就不会触发。被拒后需要等五分钟左右才恢复。

## 2. 两个 lite-gnb 抢 tun

现象：`Cannot open /dev/net/tun: Device or resource busy`。原因是手动 `start` 的进程脱离 systemd cgroup，`systemctl restart` 杀不到它，新实例又起一个。现在的 `gnbrun` 启动前会先按命令行匹配清掉本配置的旧实例。

## 3. 索引正常但节点之间不通

先看是否每台都注册成功（JK 上能看到 RECEIVE_PUSH_ADDR），再看打洞。1.5 没有 `-E`，对称 NAT 下只能靠两端各自的默认策略，CGNAT 一侧（如 g9 的 114.92.168.69）跟公网节点直连概率低，通常走中转，表现为延迟接近中转链路、偶发丢包。

## 4. g9 这类 CGNAT 机器的备用入口

g9 的 22 端口从公网不可达，可走 g2 上的 okrp 转发（`10022`）。注意 `/etc/okrp/g9.okr` 为空时端口虽在监听但无转发规则，连上去只会超时。

# 机器清单

| 节点 | 地址 | 说明 |
|-|-|-|
| g2（1082） | 10.80.0.2，PPTP 192.168.10.241 | Loongnix，内网 192.168.31.x |
| g3（1083） | 10.80.0.3 | 在 g2 内网，另入口 192.168.31.102；Slackware，账号 root |
| g9（1089） | 10.80.0.9，出口 114.92.168.69 | Ubuntu 20.04，CGNAT |

公共参数：网段 `10.80.0.0/24`，接口 `gnb80`，密码 `见凭据文件`，端口 `-l 9080`，索引 `47.236.139.20/9188`。

## 登录凭据

| 节点 | 账号 | 备注 |
|-|-|-|
| JK | root | 47.236.139.20，22 端口有 sshd 限流，高频连接会封源 IP 数分钟 |
| g2 | oukan | sudo 同登录密码；密码含 `/` 与 `,` 时，脚本里必须用单引号 `printf '%s\n' '...'` |
| g3 | root | Slackware，无 systemctl，走 mksysv |
| g9 | ck | Ubuntu 20.04，sudo 同登录密码 |

连接顺序建议：JK → g2（PPTP 192.168.10.241 最稳）→ g3 / g9；g9 与 g3 之间也可直连。主机重装或重启后指纹变了会禁用密码认证，先 `ssh-keygen -R` 清掉旧记录。

# 经验清单

1. 版本切换先全部构建、再统一切换，不要一台一台切
2. 构建必须比对版本文件，不能只看目录存在
3. 停进程用 pidfile 加命令行双重校验，不要用 `pkill -f` 宽匹配
4. start 之前先清旧实例，否则会和 systemd 托管实例叠加抢 tun
5. 守护类改动先在一次性环境压测，execve 失败必须退出而不是回落
6. JK 的 ssh 会被限流，长操作一律用 ControlMaster 复用连接
7. PPTP 是 GNB 之外唯一稳定备用通道，切换期间要靠它

# 密钥打包

这一块从老版 othertools/okgnb（8639 字节 bash）拆出来，整合进 okgnb-gnb150.run。用 ed25519 密钥对替代全节点共用密码，每个节点一套独立身份，任意节点掉线不影响其他节点。

## 原理

gnb_crypto -c -p X.private -k X.public 生成密钥对；每个节点目录含四件套：node.conf（nodeid 与监听端口）、route.conf（nodeid|10.x.y.z|mask，0-199 正序）、address.conf（i|0|索引IP|9188）、security/（私钥）。

互信靠把所有节点的 .public 铺进每个节点的 ed25519/ 目录。老版用 for c in 1\*/; do cp \*.public \$c/ed25519/; done，新版把它封装成 \_trust_sync()，keygen 每建一个节点就同步一次。

## 四条命令

```bash
okgnb keygen 9 90                  # 生成 1099：密钥 + node/route/address.conf + meta，并互铺公钥
okgnb pack 9 90 okgnb-1099.run     # 打 tar.gz（engine + 1099/），前置 bash 自解压头
okgnb usekey 1099                  # 从包里取 meta 得 tun，写一行配置并起节点
okgnb delkey 1099                  # 只停这个 tun、摘这一行、删目录，别的 tun 不动
```

安装包结构：头部是 INSTALLER_TPL 自解压器，用 sed -e '1,/^bin\\/data\$/d' \$0 把自身剩余部分交给 tar。老版的做法一致，只是新版把引擎脚本一起打进包里，装完就是一个完整节点。

## g2 实测（2026-12-04）

keygen 9 90 生成 1099 节点、gnb90、10.90.0.9、监听 9090，route 1090-1289 对应 10.90.0.0/24 的 0-199，address 指向 47.236.139.20/9188。

pack 9 90 /tmp/okgnb-1099.run 产出 437239 字节，sed -e '1,/^bin\\/data\$/d' | tar tzf - 能列出 engine 和 1099/ 全套。bash 装包后 gnb90 起来、CONF 从 1 行变 2 行。delkey 1099 后 CONF 回 1 行、/usr/share/okgnb 只剩 engine，gnb80 的进程被正确识别为不属于本配置而保留。

# 2026-12-04 两个新坑

## tun 残留让进程假活

症状：进程在、接口在、路由在，但双向 ping 全丢；ping 几毫秒就结束，像是被本地 ICMP 拒绝。

原因：旧进程被杀后 gnb80 接口还留在内核里，新实例打开 tun 失败，只打一行 MAIN tun_fd[-1] err 就继续常驻，看着活着其实一个包都收不到。

修复：start_tun() 和 gnbrun() 在拉起前先 ip link del <tun>，忽略报错。8 秒后守护自动拉起的新进程恢复正常。

## 索引节点不在守护范围

症状：重启 okgnb-lite 后全网友好节点变孤岛，JK 上 9188 不再监听。

原因：索引服务是独立进程 index-gnb -P -l 9188 --set-tun=off，由老脚本临时启动，而 /etc/okgnb-id.conf 里只有 lite-gnb 那一行，守护按 tun 巡检时看不到它。systemd 重启把它的 cgroup 一起收走后就没人再拉。

修复：\_role_loop 增加索引巡检——/etc/okgnb.index 存在且 index-gnb 不在时，safe_copy lite-gnb 成 index-gnb 再拉起，Popen 加 start_new_session=True 脱离进程组。重启后 9188 由守护自动恢复。

另一个细节：index-gnb 必须带 -P。不带 -P 的普通节点不会开索引服务，9188 不会监听。

# 重启后 gnb 起不来（2026-12-04 修复）

## 现象

g9 重启后，`systemctl is-active okgnb-lite` 是 active，`okgnb-attend` 和 `okgnb-keeper` 都在跑，但 `gnb80` 不通，全网失联。journal 里每隔几秒刷一行：

```bash
[attend] gnb80 不在，单独拉起
/bin/sh: 1: /tmp/lite-gnb: not found
```

## 根因

`/tmp/lite-gnb` 是 gnb 的二进制。多数发行版 `/tmp` 是 tmpfs，重启必清空。守护进程只会照着 `/etc/okgnb-id.conf` 里那行命令去 Popen `/tmp/lite-gnb`，文件不存在就每轮失败一次，永远拉不起来。

第二个缺口：`mksysd` 只写了 `/etc/init.d/okgnb-lite`，没建 `/usr/local/lib/okgnb`，所以守护互拉兄弟角色用的稳定副本 `engine` 也不存在。Slackware 的 `mksysv` 有这个目录，Debian/Ubuntu 分支漏了。

## 修法

1. 装服务时把 `engine` 和 `lite-gnb` 一起落到 `/usr/local/lib/okgnb/`，持久目录，重启不丢。
2. 新增 `_persist_bins()`：从 `/tmp/lite-gnb` 或 `/usr/bin/gnb` 复制一份到 `BIN_PERSIST`。
3. 新增 `_ensure_bins()`：守护每轮先把 `/tmp/lite-gnb` 补回去，索引节点再重建 `/tmp/index-gnb`，然后才按 tun 拉起。
4. `daemon()` 开头依次调 `_ensure_stable()` / `_persist_bins()` / `_ensure_bins()`，不等第一轮循环。

## 顺带修的两个判据

一、角色存活判据从读 pidfile 改成抢锁文件。pidfile 可能指向已经死掉的进程，此时会误判"不在"然后反复 fork，新进程又被锁挡回，日志刷满 `已有实例，退出`。改成 `_role_locked()`：能抢到锁说明真没人，抢不到说明活着。

二、`start_tun()` 和 `gnbrun()` 拉起前先 `ip link del <tun>`。进程被杀后 tun 接口会残留在内核里，新实例打不开会打一行 `MAIN tun_fd[-1] err` 然后照常常驻，看着活着其实一个包都收不到。

## 验证方法

不用真重启，删二进制再杀进程即可模拟：

```bash
sudo rm -f /tmp/lite-gnb /tmp/index-gnb
sudo pkill -f '/tmp/lite-gnb'
sleep 20
ls -l /tmp/lite-gnb        # 应已从 /usr/local/lib/okgnb/lite-gnb 补回
ping -c 3 10.80.0.2        # 应恢复
```

g9 实测 20 秒内恢复，JK 上 `index-gnb` 也自动重建、9188 恢复监听。

## 教训

把二进制放在 `/tmp` 里跑长驻服务本身就是隐患。凡是重启必须活着的东西，二进制和入口脚本都得落在持久路径，`/tmp` 只当作运行时缓存，且要有人负责补。

还有一次自己踩的坑：想验证自愈，却在装新版之前就删了 JK 的 `/tmp/lite-gnb`，旧版没有持久副本可补，全网断了约两分钟。验证性破坏动作要放在"已装新版"之后。

# 两个连带的坑（2026-12-04）

## ssh 主机指纹变了，密码认证被禁用

g3 重启后 `root@10.80.0.3` 用正确密码也进不去，报：

```bash
Password authentication is disabled to avoid man-in-the-middle attacks.
Keyboard-interactive authentication is disabled to avoid man-in-the-middle attacks.
Permission denied (publickey,password,keyboard-interactive)
```

不是密码错，是 known_hosts 里的旧指纹和新主机对不上，ssh 客户端出于防中间人攻击主动关掉了密码认证。`ssh-keygen -R 10.80.0.3` 清掉旧记录即可，或临时用 `-o UserKnownHostsFile=/dev/null`。

## gitee 推送报"无法读取远程仓库"

仓库里远端名是 `origin`（指向 gitee）和 `github`，没有叫 `gitee` 的。敲 `git push gitee` 会被当成远端名解析失败，报 `fatal: 无法读取远程仓库`，看起来像权限问题，其实是名字不对。正确写法 `git push origin master`，凭据走 `credential.helper=store`。

当前版本 `57f0ffca`（597517 字节），已同步到 GitHub 与 Gitee，提交 `b94f748`。

# JK → g3 直连复核（2026-12-04）

结论：四台之间现在全通，JK 到 g3 不需要中转。此前记录的“g3 → JK 不通、公网打洞未建立”是误判。

## 实测

| 项目 | 结果 |
|-|-|
| JK ping 10.80.0.3 | 4 包 0% 丢包，avg 212ms |
| 路由 | `10.80.0.3 dev gnb80 src 10.80.0.1` |
| g3 TCP 22 | open |
| JK 直接 ssh root@10.80.0.3 | 登录成功，hostname `darkstar.example.net` |
| g3 反向 ping 10.80.0.1 | 3 包 0% 丢包，avg 213ms |

212ms 是新加坡到国内公网线路本身的时延，不是中继绕行的征兆。

## 真相

第一次从 JK 连 g3 报的是 `Password authentication is disabled to avoid man-in-the-middle attacks`。g3 重启后主机指纹变了，JK 的 `/root/.ssh/known_hosts` 第 6 行还留着旧的 ECDSA 指纹，SSH 客户端认定主机不可信，主动禁用了密码与 keyboard-interactive 认证。表现像网络不通，实际是客户端拒绝认证。

这跟云主机口令被判“密码错误”是同一个原因，不是两个问题。

## 处理

```
ssh-keygen -f /root/.ssh/known_hosts -R 10.80.0.3
# 一次性绕过，不想动 known_hosts 时用：
ssh -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no root@10.80.0.3
```

清掉指纹后立刻可登录，什么都没改，打洞一直是通的。

## 教训

看到 `Permission denied (publickey,password,keyboard-interactive)` 且带 mitm 警告，先怀疑 known_hosts 里的旧主机指纹，别先去查 GNB 打洞或防火墙。判据：`ping` 与 TCP 端口探测都通、只有 ssh 密码认证被拒，就是指纹问题。