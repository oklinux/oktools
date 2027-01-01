# othertools

日常运维中积累的一组独立小工具，以 Bash 为主，另有一个 Python 服务。每个脚本可单独拷贝使用，互不依赖；多数脚本首次运行会自行安装到 `/bin`、`/etc/init.d` 并生成 systemd 服务。

## 目录结构

```
othertools/
├── README.md
├── okgnb  okwebview  okpkg  okssh  okvpn  ...   成品脚本，可直接拷到 /bin 用
├── others/                                     跟具体主机绑死、不便打包的脚本
│   ├── f21sys                                  chroot（/home/lsf）环境准备与进入
│   └── qq-auto                                 Wine/CrossOver 下 QQ 自动登录
└── src/
    ├── okrp/                                    多文件源码（C 工程 + 单文件安装包）
    └── okwsh/                                   okwsh 源码与 deb/rpm 打包脚本
```

根目录下的都是单文件成品：okgnb、okwebview 这类把自己要用的源码/二进制内嵌在
脚本里，拷贝即用；C 实现的工具另产 `<工具>-install-<版本>` 安装包（内嵌 C 源码、目标机现场编译，见下节规范）。`src/` 只放需要整目录维护的多文件源码（okrp、okwsh 打包）。
`others/` 放的是绑死某台机器、不出包也不进 deb/rpm 流程的脚本。

## deb / rpm 规范化打包

仓库内所有工具（`ok*`）都按 deb / rpm 规范打包，每个工具的打包文件位于 `src/<工具>/packaging/`：

```
packaging/
├── build-deb.sh        dpkg-deb 直接组包，产物放仓库根 deb/，不依赖 debhelper
├── build-rpm.sh        rpmbuild 组包，产物放仓库根 rpm/（需安装 rpm-build）
├── build-install.sh    生成单文件安装包 <工具>-install-<版本>（okrp 风格，见下节）
├── <工具>.spec         RPM spec（noarch）
├── <工具>.1            man 手册
├── copyright           MIT 版权信息
└── *.service / *.init / *.config   服务型工具的系统集成文件
```

用法：`sh src/<工具>/packaging/build-deb.sh [版本号]`，然后 `dpkg -i deb/<工具>_<版本>_all.deb`。

- 安装布局：可执行文件 `/usr/bin/<工具>`（`okwebip.py` 安装为 `okwebip`，去掉 `.py`）、man 手册 `/usr/share/man/man1/<工具>.1.gz`、文档 `/usr/share/doc/<工具>/`（README + copyright）。
- 服务型工具：`okwsh`、`okautorun`、`okwebip`、`okshareserver` 安装后自动启用并启动；`okwebip` 的监听端口和后台前缀由 `/etc/okwebip.conf`（`IPR_PORT`、`IPR_ADMIN_PATH`，默认 3099 / address）配置；`okshareserver` 的共享目录和端口由 `/etc/okshareserver.conf` 配置；`okddns-noip6`、`okddns-oray` 只安装 unit / init 脚本，不自动启用：前两者需先配置 `/etc/noip.cnf` 或 `/etc/okddns-oray-<域名>.cnf` 再启用。systemd 单元在 `/usr/lib/systemd/system/`，SysV 脚本在 `/etc/init.d/`（RPM 下 `/etc/rc.d/init.d/`）。
- 配置文件（`/etc/okautorun`、`/etc/noip.cnf`、`/etc/okwsh/config.json`、`/etc/okwebip.conf`、`/etc/okshareserver.conf`）登记为 conffile（RPM 用 `%config(noreplace)`），升级不覆盖用户修改。
- 版本号：`okgnb` 1.5.0.c、`okrp` 0.9.42、`okwsh` 0.5.7、`okshareserver` 0.1.23、`okwebview` 0.4.7、`okpkg` 0.1.1，其余无版本字段的工具统一从 0.1.0 起。
- 已构建好的全架构 deb 直接放在仓库根 `deb/` 目录，单文件安装包放在仓库根（`okrp`、`okshareserver-install-0.1.23`）；`slack/` 放 Slackware 的 txz，由 `okpkg convert` 在 Slackware 上生成；仓库里不堆历史版本（当前这批旧包已清空，需要时重新生成）。

## 单文件安装包（okrp 风格）规范

C 实现的工具一律额外产出一个单文件安装包，参照 `okrp`（`okrp-install-0.9.42`）。这条是打包硬规范，新工具按此落地，老工具改造时同样按此收口。

产物：仓库根下 `<工具>-install-<版本>`，一个 POSIX sh 脚本，前段是安装逻辑，`__PAYLOAD_BELOW__` 之后是 `base64(tar.gz(源码目录))`。

- **包内只有源码**：`Makefile` + `include/` + `src/` + 配置模板 + 服务模板，不放编译产物、不放 `.o`、不放解释器脚本。目标机现场 `make -B` 编译，生成日志落到临时目录，编译失败只回显尾 20 行。
- **零解释器运行时**：编译产物只链 `libc` 与必要的系统库（如 zlib），目标机不要求 python3 或任何解释器；脚本自身只用 POSIX sh + `awk`/`tail`/`base64`/`tar`。
- **统一子命令**：`build`（编译+安装+装服务+启动）、`remove`（停服务、删单元、删二进制，保留配置），选项 `--prefix DIR`、`--no-start`、`--purge`（`remove` 时连配置一起删）。
- **权限分层**：root 装到 `/usr/local`（或 `--prefix`），配置写 `/etc/<工具>.conf`（已存在则保留），man 进 `/usr/share/man/man1`，优先装 systemd 单元，无 systemd 时落 SysV 脚本并建 `/etc/rc2..5.d/S99<工具>` 链接；非 root 装到 `$HOME/.local`，配置与 man 收到 `$PREFIX` 下，不碰 `/etc`、不装服务。
- **版本一处定义**：脚本头部 `VERSION="<版本>"`，与 `<工具> version` 输出、deb/rpm 版本号一致；同一份源码同时供 deb、rpm、单文件包三处打包，不各写一套。
- **生成脚本固定位置**：`src/<工具>/packaging/build-install.sh [版本号]`，在仓库根生成安装包；包内布局以 `Makefile` 在顶层能直接 `make` 为准。`okrp` 是这条规范的样板，历史上用 `src/okrp/pack.py` + `installer.tpl` 生成（含交叉架构与远端编译），产物形态与本节一致，保持原样不强行改写。
- **验收标准**：`build --prefix <临时目录> --no-start` 能编译通过，`<PREFIX>/bin/<工具> version` 与包内 `VERSION` 一致，实跑一次真实协议交互（如 BT 握手取块、端口监听），再 `remove --purge` 能把安装痕迹清干净。

当前落实：`okrp`（源 `src/okrp/`，成品 `okrp`）、`okshareserver`（源 `src/okshareserver/c/`，成品 `okshareserver-install-0.1.23`，生成脚本 `src/okshareserver/packaging/build-install.sh`）。deb / rpm 与单文件包并存：有包管理的机器走 deb/rpm，裸机或临时机器直接拷单文件包现场编译。

## 工具一览

| 工具 | 语言 | 用途 |
| --- | --- | --- |
| okgnb | sh+python3 | GNB 1.5.0.c 组网：源码内嵌、双守护、密钥打包 |
| okvpn | bash | PPTP VPN 客户端拨号与服务器配置 |
| okddns-noip6 | bash | 每步（meibu）IPv6 DDNS，附带 IPv6 默认路由维护 |
| okddns-oray | bash | 贝锐（花生壳）DDNS 更新 |
| okwebip.py | python3 | 按账号记录客户机最新 IP 的 Web 服务 |
| okapps | bash | apt 本地镜像与私有 deb 仓库构建、deb 打包改造 |
| okrp | sh + C | 隧道与反向代理：okrp-install-0.9.42 单文件，内嵌 C 源码、现场编译，运行零 Python 依赖 |
| okpkg | python3 | 在 Slackware 上转换安装 deb 包 |
| okssh | python3 | SSH 主机信息管理与自动输密码（含 scp/VNC 辅助） |
| okvncs | bash | VNC/xrdp 远程桌面部署，配合 frp 暴露端口 |
| okautorun | bash | 通用开机自启：执行 `/etc/okautorun` 中的命令 |
| okgit | bash | 一键提交并推送，带凭据缓存 |
| okwebview | python3 | SSH 下查看网页/登录：qt、pyqt、gtk、http 四后端自动选择 |
| okshareserver | C | BT/DHT/eD2K/KAD/OKUDP/μTP 长期共享做种服务：扫描 `/Home/upload`，生成种子与电驴链接 |
| okwsh | python3 | 单文件本机 WebShell：系统账号登录、多标签终端、文件面板、虚拟显示器图形视图 |
| okqn | bash | 基于 qshell 的七牛云存储同步与静态索引生成 |
| others/f21sys | bash | chroot（/home/lsf）环境准备：bind 挂载 proc/srv/sys/run/dev 后进入，并生成 boot.sh |
| others/qq-auto | bash | Wine 环境下 QQ 自动登录 |

---

## 网络与组网

### okgnb

GNB 1.5.0.c 组网工具，源码内嵌在脚本里，不需要联网 clone。一次配置生成 `/etc/okgnb-id.conf`，之后由 `okgnb-attend` / `okgnb-keeper` 双守护互相看护：按 tun 逐个检查、逐个拉起，启动前先清同名残留接口，索引服务 `index-gnb` 也归守护管。二进制另存一份到 `/usr/local/lib/okgnb/lite-gnb`，`/tmp` 重启被清空后守护会自己补回。

```bash
sudo ./okgnb                          # 无参数：装自启并打印用法
sudo ./okgnb 1 口令 1             # 本机号 1、密码、网段 1 → 1001 / gnb1 / 10.1.0.1
sudo ./okgnb 1 口令 1 192.0.2.1   # 指定索引服务器
sudo ./okgnb build                    # 只编译（源码在脚本 SRC 段）
```

日常维护：

```bash
okgnb status         # 节点、接口、守护状态
okgnb start          # 起双守护
okgnb stop           # 停全部（lite-gnb + index-gnb + 双守护）
okgnb restart        # 重启
okgnb conn           # socket / udp / 端口 / 连接数上限
okgnb mksysd         # systemd 自启（Debian/Ubuntu/Loongnix）
okgnb mksysv         # SysV + rc.local 自启（Slackware，只装不启动）
okgnb index          # 开索引服务：写 /etc/okgnb.index，起 index-gnb -P -l 9188
okgnb rmindex        # 关索引服务
okgnb del <tun>      # 删单个 tun 的进程和配置行
okgnb rmlite         # 清掉本机节点配置
okgnb remove         # 完全卸载（含自启）
```

密钥打包（ed25519 互信，从老版 okgnb 拆出并整合）：

```bash
okgnb keygen 9 90                 # 生成 1099 密钥 + node/route/address 配置，并向已有机节点互铺公钥
okgnb pack 9 90 okgnb-1099.run    # 打成自解压安装包（头部 bash 安装器 + tar.gz）
okgnb usekey 1099                 # 用包里带来的密钥起节点（只加一行，不动别的 tun）
okgnb delkey 1099                 # 只删这个节点：停它的进程、摘配置行、删目录
```

密钥仓库 `/var/okgnb/keys/<nodeid>/`，安装后 `/usr/share/okgnb/<nodeid>/`；每套含 `node.conf`（nodeid/端口）、`route.conf`（0-199 正序）、`address.conf`（索引地址）、`security/`（私钥）、`ed25519/`（全部节点公钥）。互信靠 `_trust_sync()` 把每台公钥铺进所有节点目录。

索引服务器地址默认写在脚本头部的 `SRVIP`，部署时按自己的环境改；接口名 `gnb<网段>`，节点号 `1000+末位`。

### okvpn

PPTP 拨号工具，同时支持客户端和服务器两种角色。无参数运行会交互式询问用户名、密码、服务器、是否设为默认路由，配置写入 `/etc/vpn-userscfg`，之后可用 `auto` 免输入拨号。

```bash
sudo ./okvpn                    # 交互式配置并拨号
sudo okvpn auto                 # 按 /etc/vpn-userscfg 自动拨号
sudo okvpn dns                  # 配置 VPN 侧 DNS
sudo okvpn iptables             # 生成 PPTP 所需防火墙规则
sudo okvpn defsrv               # 配置默认路由
sudo okvpn srvuser <用户> <密码> # 服务器端添加账号（写 chap-secrets）
```

别名 `lro` 对应脚本里预置的一个服务器入口，换环境时改脚本头部的地址即可。脚本末尾附有一份 Perl 版 pptpsetup 源码备用。

### okddns-noip6

守护循环，维护 IPv6 默认路由，并在全局 IPv6 地址变化时向每步（meibu）上报。

```bash
sudo ./okddns-noip6
```

配置文件 `/etc/noip.cnf`，字段：

```bash
addr=你的域名
pass=密码
```

上报地址为 `http://v6.meibu.com/v6.asp?name=...&pwd=...`，地址未变化时不重复请求。

### okddns-oray

贝锐（花生壳）DDNS。先用 `nc` 探测目标地址 22 端口判断当前 IP 是否已经生效，未生效才调用更新接口，避免频繁请求。

```bash
sudo ./okddns-oray
```

配置文件按通配 `/etc/okddns-oray*.cnf` 加载，可同时放多个：

```bash
addr=你的域名
user=用户名
pass=密码
```

更新接口：`http://ddns.oray.com/ph/update?hostname=...`。

### okwebip.py

按账号记录最新访问 IP 的轻量 Web 服务，自带 systemd 部署和客户机上报脚本生成。

```bash
# 前台运行
python3 okwebip.py

# systemd 部署（默认端口 3099）
sudo python3 okwebip.py install
sudo python3 okwebip.py install --port 9399
sudo python3 okwebip.py status
sudo python3 okwebip.py uninstall

# 生成客户机上报脚本
python3 okwebip.py gen-client --account demo --server http://192.0.2.1:3099
```

接口（后台前缀 `ADMIN_PATH`，默认 `address`）：

- `GET /<ADMIN_PATH>/<账号>`：记录访问者自身 IP，覆盖旧值
- `GET /<ADMIN_PATH>/<账号>?ipv6=240e:...`：同时记录上报的 IPv6
- `GET /<ADMIN_PATH>/client/<账号>?server=<URL>`：下发该账号的上报脚本
- `GET /<账号>`：纯文本返回最新 IP（优先 IPv6）

---

## 软件包与源

### okapps

apt 本地镜像、私有仓库构建和 deb 包改造的综合工具。首次运行生成 `/etc/okapps` 主配置（仓库名、镜像目录、发布服务器等），子命令如下：

```bash
okapps setup                 # 初始化环境
okapps deb <包.deb>          # 按架构归类 deb 到仓库目录
okapps tb                    # bind 挂载本地镜像，生成全套 deb/deb-src 源条目
okapps down                  # 爬取 apt 仓库索引，生成下载脚本
okapps look                  # 查看索引
okapps build                 # 构建仓库（生成 apt 列表、签名、客户端安装脚本）
okapps jicons                # 提取 deb 内图标
okapps uos <包.deb>          # 改造为 UOS 应用格式（补 appid 等）
okapps rebuild <包.deb>      # 解包重打（Electron 应用路径改造等）
okapps relib                 # 合并 libs 仓库列表
okapps n <名称> <版本> <架构> # 打包 NW.js 应用
okapps e <名称> <版本> <架构> # 打包 Electron 应用，自动下载对应运行时
okapps auto                  # 自动化执行
okapps ftp                   # 上传相关操作
```

支持 amd64、i386、arm64、mips（loongson）、loongarch64 等架构归类；Electron/NW.js 的 mips64el 运行时使用华为云镜像。

### okpkg

在 Slackware 上安装 deb：`ar` 解包 deb，按 Slackware 布局重打成 txz，再调用 `installpkg`/`upgradepkg`。转换时保留 `.new` 配置并在首次安装恢复默认配置；检测到 SysV init 脚本时生成 `/etc/rc.d/rc.<包名>` 包装脚本。

```bash
okpkg <包名.deb>        # 转换并安装单个 deb
okpkg convert <包.deb>  # 只转换，输出 Slackware txz
okpkg xzdeb [参数]     # 爬 apt 仓库索引，生成 .down 下载脚本
```

配置文件 `/etc/okpkg.conf`（root 首次运行时自动从脚本中剥离生成）。只用于安装应用层软件，不替换系统组件。

---

## 远程与自动化

### okssh

管理常用 SSH 主机，配置存在 `~/.okssh/`。没有 sshpass 时用 pynput 模拟键盘自动输入密码。

```bash
okssh setup                      # 安装到 /bin 并尝试装 sshpass
okssh add <名称> <主机> [端口]    # 添加主机
okssh add <名称>                 # 按已有配置更新
okssh edit <名称>                # 编辑主机配置
okssh pass <名称>                # 调用该主机连接
okssh v<名称>                    # VNC 连接辅助（krdc）
```

scp 封装：

```bash
okssh ul <名称> <本地路径>           # 上传
okssh dl <名称> <远程路径> [本地路径] # 下载
```

### okwsh

浏览器里的本机终端（WebShell，界面对标 Xshell），不是远程 SSH 客户端：用本机系统账号密码（PAM）登录，直接进入本机 shell 和本机文件面板（权限按登录用户）。单文件、零第三方 Python 依赖（仅标准库），前端资源（xterm.js、noVNC）已内嵌在文件里，拷贝即用。

```bash
okwsh                             # 启动服务，默认 http://127.0.0.1:8088
okwsh --listen 0.0.0.0:8088       # 对外监听（页面登录用本机系统用户名/密码）
okwsh version
okwsh service install             # 安装为 systemd 或 SysV（自动检测）开机服务并启动
okwsh service install --type sysv        # 强制 /etc/init.d/okwsh + rc?.d 链接
okwsh service install --type systemd     # 强制 /etc/systemd/system/okwsh.service
okwsh service install --user             # systemd 用户级服务
okwsh service install --root DIR         # 暂存到指定根目录（打包用，不执行 systemctl）
okwsh service status | uninstall
```

配置文件 `~/.config/okwsh/config.json`（首次启动自动生成，0600）只存监听地址和 cookie 签名密钥。每个终端会话附带一个独立虚拟 X11 显示器（`Xvnc`，仅 unix socket、无 VNC 密码、由 okwsh 鉴权代理），分辨率由浏览器决定，终端内已注入 `DISPLAY`；顶部“图形/终端”按钮切换查看，画面经 noVNC（WebSocket 透传）推送，鼠标/触摸/键盘输入回传。系统没有 `Xvnc` 时自动降级为纯终端。root 运行时可登录并切换到任意系统用户。

deb/rpm 打包（`src/okwsh/packaging/`）：按发行版常规布局安装到 `/usr/bin/okwsh`、`/etc/okwsh/config.json`、`/usr/lib/systemd/system/okwsh.service`、`/etc/init.d/okwsh`（RPM 下 `/etc/rc.d/init.d/okwsh`）、`/usr/share/man/man1/okwsh.1.gz`、`/usr/share/doc/okwsh/`，SysV 日志 `/var/log/okwsh/okwsh.log`。

```bash
src/okwsh/packaging/build-deb.sh     # 生成 deb/okwsh_<版本>_all.deb
src/okwsh/packaging/build-rpm.sh     # 生成 rpm/okwsh-<版本>-1.<dist>.noarch.rpm
```

### okvncs

一键部署 VNC 远程桌面：创建 `vncuser`、生成 xstartup（全屏终端）、启动 vncserver，并通过 okfrp 暴露 5900/5800 端口；也支持 xrdp。

```bash
sudo ./okvncs              # 安装依赖并完整部署
okvncs start               # 守护方式启动
okvncs xrdp                # 安装配置 xrdp
okvncs vncpw reset         # 重置 VNC 密码
```

VNC 密码文件 `/etc/okvnc.pass`，显示号从 50 起。部署时同时 frp 映射 22、5900、3389。

### okautorun

通用开机自启框架。安装后每次开机执行 `/etc/okautorun` 中的内容。

```bash
sudo ./okautorun                  # 安装服务
okautorun edit                    # 编辑 /etc/okautorun
okautorun start                   # 立即执行一次
okautorun "<命令>"                # 追加一条自启命令
```

同时提供 SysV init 头和 systemd 服务，两类系统都能用。

### okgit

在当前仓库一键 `git add -A && git commit && git push`，凭据缓存到 `~/.git-credentials`，无图形界面也可运行。

```bash
okgit                # 提交并推送到 origin
okgit github         # 推送到指定 remote
```

GitHub 推送须使用 PAT 或 SSH 密钥（账号密码已不支持），Gitee 仍可用密码；凭据按 remote 分别存在 `~/.gituserpass*`。

### okqn

基于 qshell 的七牛云同步工具。读取 `qn-*.conf` 配置（`name` 桶名、`dir` 本地目录、`title` 索引标题），生成 `/bin/okqn-<名称>` 独立实例并注册开机服务。

```bash
sudo ./okqn                 # 按 qnconf/qn-*.conf 生成各实例
okqn-<名称> start           # 启动同步循环
okqn-<名称> html            # 只生成静态 HTML 索引
okqn-<名称> down            # 拉取/校验本地文件
okqn-<名称> del             # 清理远端多余文件
okqn-<名称> setup           # 重建 systemd 服务
```

同步使用 `qshell qupload2`，自动生成目录 `index.html`；对 iso/rpm/tgz/deb 等大文件设置下载类型；凌晨 3 点额外执行一次远端清理，删除本地已不存在的对象。

### others/qq-auto

Wine（或 CrossOver）环境下自动启动 QQ 并输入密码登录。

```bash
./others/qq-auto
```

首次运行生成 `~/.qq.pass` 模板，填入后再运行：

```bash
pp=QQ密码
xx=850        # QQ 图标屏幕坐标 x
yy=520        # 坐标 y
ss=23         # 启动等待秒数
```

脚本自动查找 Wine 目录或 CrossOver 菜单中的 QQ，双击后用 pynput 输入密码并回车。

---

### okwebview

SSH 下使用的轻量网页工具，按场景自动选择渲染后端。四个后端共用一套命令，`open / js / text / forms / fill / click / shot` 都能用在同一套操作习惯上。

| 后端 | 依赖 | 特点 |
| --- | --- | --- |
| qt | qtbase5-dev、libqt5webkit5-dev | C++ 宿主源码内嵌在脚本里，首次运行自动 qmake+make 编译，无头可跑 |
| pyqt | python3-pyqt5、python3-pyqt5.qtwebkit | 纯 Python 进程内调用 QtWebKit，无头可跑 |
| gtk | python3-gi、gir1.2-webkit2-4.0 | WebKitGTK，必须有真实 X（`DISPLAY=:0 XAUTHORITY=~/.Xauthority`） |
| http | 无 | 纯标准库，只解析 HTML 表单，不执行 JS、不渲染 |

默认 `--backend auto`，按 qt → pyqt → gtk → http 顺序探测，用第一个可用的；探测失败会自动降级，不会中断。

```bash
./okwebview --list-backends                      # 看各后端可用性
./okwebview https://example.com                  # auto，进交互模式
./okwebview https://example.com --js "document.title"
./okwebview https://example.com --shot page.png   # qt / pyqt 支持截图
./okwebview http://192.168.1.1 --wait 2000 --js "document.querySelectorAll('input').length"  # 动态页面先等 JS 跑完
./okwebview -b gtk http://192.168.1.1           # 强制 GTK（路由器这类 JS 登录页）
./okwebview -g http://192.168.1.1               # 等价写法
./okwebview -d https://mirrors.aliyun.com/ubuntu/ls-lR.gz -o t.gz -t 4
```

#### 下载（纯标准库，不用 wget/curl）

支持的协议与写法：

| 协议 | 多线程 | 续传 | 备注 |
|---|---|---|---|
| http / https | 是（服务器支持 Range 且 ≥1MB） | 单线程时自动从已有文件续传 | `-k` 忽略证书 |
| ftp | 否 | 是（服务器支持 REST） | 大块 256KB 传输 |
| file | 否 | — | 本地复制，带进度 |
| ed2k | 是（多 peer 分片窗口并发） | 是（多分片按 hashset 校验后续传） | 电驴 eMule 客户端协议 |

认证用 `-u 用户:密码`，或直接写在 URL 里 `https://user:pass@host/...`，凭据会被剥出，不会带进请求路径。

```bash
./okwebview -d https://example.com/big.iso -o big.iso -t 4
./okwebview -d file:///tmp/a.tar.gz -o a.tar.gz
./okwebview -d ftp://ftp.gnu.org/gnu/hello/hello-2.10.tar.gz
./okwebview -d https://example.com/priv.zip -u user:pass
./okwebview -d https://example.com/big.iso -t 1          # 单线程，可断点续传
./okwebview -d https://example.com/big.iso --no-resume   # 强制从头下
./okwebview -d https://example.com/big.iso --retries 5   # 失败重试次数
```

交互里 `d URL [文件名] [线程数]`，也可以 `d 编号` 下链接列表里的那一条。多线程分段时目标文件已存在会直接重下（分段位置未知），要续传就用单线程。

#### BitTorrent（纯标准库，不依赖 libtorrent）

```bash
./okwebview -d ./xxx.torrent -o ./download            # 本地种子
./okwebview -d https://example.com/xxx.torrent -o .    # 在线种子
./okwebview -d ./xxx.torrent --bt-peer 1.2.3.4:6881    # 手动补 peer
./okwebview -d ./xxx.torrent --bt-pieces 5            # 只下前 5 个分片（测试）
./okwebview -d "magnet:?xt=urn:btih:..." -o .          # 磁力链接（DHT 取元数据）
./okwebview -d ./xxx.torrent --bt-seed 300             # 下完后继续做种 300 秒
./okwebview -d ./xxx.torrent --no-dht                  # 只用 tracker/手动 peer
./okwebview -d ./xxx.torrent --no-utp                  # 只用 TCP 对等连接
./okwebview -d ./xxx.torrent --allow-tcp                # μTP 失败时才回退 TCP
./okwebview -d ./xxx.torrent --bind-iface eth0         # 绑定指定出口网卡
./okwebview -d ./xxx.torrent --stun-server stun.l.google.com:19302
./okwebview -d ./xxx.torrent --no-punch                 # 关闭 UDP 打洞探针
./okwebview -d ./xxx.torrent --via-okudp -o ./download   # 文件数据走 OKUDP（默认 punch 打洞）
./okwebview -d ./xxx.torrent --via-okudp --okudp-source [2001:db8::1]:4665
```

支持：BEP 3 种子解析、HTTP/HTTPS 与 UDP(BEP 15) tracker、WebSocket(`ws/wss`) tracker、TCP 与最小 μTP/UDP（BEP 29）对等连接（出站默认只走 μTP/UDP，按 BEP 29 的 connection_id 方向收发，可被动接收 μTP；`--allow-tcp` 才回退 TCP，`--no-utp` 只用 TCP）、BEP 19 webseed、逐分片 SHA1 校验、多文件按目录落盘、已下载分片自动跳过续传；BEP 5 DHT（节点引导、get_peers 迭代查找、announce_peer、被动应答）；BEP 9/10 扩展协议与磁力链接取元数据；BEP 11 PEX（接收并在做种连接里下发）；BEP 14 LSD 组播发现；被动监听端口做种上传（含 bitfield、request 应答、ut_metadata 下发）。UDP 穿透层参考 okrp 的模式：DHT 与 UDP tracker 复用同一 UDP 端点，通过 STUN 探测外网映射，可选绑定出口网卡，连接 TCP peer 前发送 UDP 探针，失败后仍回退 TCP 连接。

IPv6：DHT 双栈（IPv4 `nodes` + IPv6 `nodes6`，`values` 按连接族解析，v6 引导走域名 AAAA，并会用 v4 节点返回的 `nodes6` 当种子节点）；对等连接、监听端口（双栈 `::` 监听，IPv4 映射可连）、HTTP tracker 的 `peers6`、UDP tracker 按域名解析结果选 IPv4/IPv6 均支持；手动 peer 写 `[2001:db8::1]:6881` 即可。

BT 走 OKUDP：`--via-okudp`（或 `OKUDP_VIA=1`）时，文件数据不再走 BT peer/μTP 协议，而是按每个文件的 16 字节键 `sha1('okudp-bt/1:' + 20字节infohash + '\0' + 相对路径)[:16]` 经 OKUDP/1 从做种端拉取（默认 `okudp://<键>@punch/<文件名>` 用 STUN+UDP tracker 打洞，也可用 `--okudp-source host:port` 指定直连地址），拉完后再逐分片做种子 SHA1 校验；多文件种子逐文件拉取。磁力链接仍先用 BT DHT/peer 取元数据，拿到元数据后再由 OKUDP 传输文件数据。

已知限制：LSD 只有 IPv4 组播 239.192.152.143:6771（BEP 14 本身只有 IPv4 定义）；不做全量 DHT 爬虫；不做上传限速、不做选择性下载全部文件；WebSocket tracker 走纯文本 announce，未在真实服务上验证过；μTP 为最小实现，不含 SACK、LEDBAT 延迟拥塞控制和报文大小自适应。

#### eD2K / 电驴（纯标准库，不依赖 aMule/eMule）

```bash
./okwebview -d "ed2k://|file|xxx.exe|3389035|3D366ED505B977FC61C9A6EE01E96329|/" -o .
./okwebview -d "ed2k://..." --ed2k-peer 1.2.3.4:4662      # 手动指定 peer
./okwebview -d "ed2k://..." --ed2k-servers 1.2.3.4:4232   # 手动指定服务器
./okwebview -d "ed2k://..." --ed2k-share-dir /tmp/share --ed2k-seed 300
./okwebview --ed2k-share-dir /tmp/share --ed2k-seed 3600   # 只扫描共享目录并发布源
./okwebview -d "ed2k://..." --via-okudp -o .              # 文件数据走 OKUDP（默认 punch 打洞）
./okwebview -d "ed2k://..." --via-okudp --okudp-source 192.0.2.3:4665
./okwebview -d "ed2k://..." --via-okudp --okudp-source 192.0.2.3:4665,192.0.2.4:4665  # 多节点并行
```

`--via-okudp`（或 `OKUDP_VIA=1`）时，电驴链接直接复用其中的 32 位 eD2K hash 作为 OKUDP 键，从共享服务端经 OKUDP/1 拉取并照常做分片 MD4 与整文件 eD2K 哈希校验；`--okudp-source` 默认 `punch`，即通过 STUN + 公共 UDP tracker 打洞寻找做种端，也可写逗号分隔的多个 `host:port`，客户端会与多个节点分别握手并按块区间并行拉取、节点超时后自动重分配；BT 的 `--via-okudp` 与直连 `okudp://` 链接加 `--okudp-source` 同样支持多节点。

#### OKUDP/1 自有 UDP 传输协议

okwebview 与 okshareserver 之间的私有 UDP 文件传输协议：不依赖 eMule 兼容性，直接经 UDP 传输大文件，支持 IPv4/IPv6 直连和打洞寻址。链路走 UDP，滑动窗口（2048 块）+ 位图 ACK（2048 位）+ 超时重传；按 1024 字节块编号，完成后再做 eD2K 分片 MD4 与整文件 hash 校验，支持按分片校验续传。

链接格式：
- 直连：`okudp://<32位文件hash>@<主机>[:端口][/文件名]`，端口默认 4665；主机可写 IPv6 字面量 `[2001:db8::1]`。
- 打洞：把主机写成 `punch`（或 `rdv` / `rendezvous` / `tracker`），即 `okudp://<hash>@punch/<文件名>`；可用 `?rv=host:port` 或 `--okudp-rv` 指定自建 OKR 信令，不指定则默认用 STUN + 公共 BEP15 UDP tracker 打洞。

```bash
./okwebview -d "okudp://867935DEE66DD468E2F0D8404279DBC8@192.0.2.3:4665/sai-installer.iso" -o . -v
./okwebview -d "okudp://867935DEE66DD468E2F0D8404279DBC8@192.0.2.3:4665/sai-installer.iso" --okudp-source 192.0.2.3:4665,192.0.2.4:4665  # 多节点
./okwebview -d "okudp://<hash>@[2001:db8::1]:4665"                 # IPv6 直连
./okwebview -d "okudp://<hash>@punch/name.iso"                     # STUN + UDP tracker 打洞
./okwebview -d "okudp://<hash>@punch/name.iso?rv=192.0.2.4:4666"   # 自建 OKR 信令打洞
./okwebview -d "okudp://<hash>@192.0.2.3:4665" --okudp-trackers off --no-okudp-punch
```

报文（小端）：13 字节头 `magic 'OKU1' + type u8 + session u32 + seq u32`。类型：`1 HELLO`（带 16 字节文件 hash）；`2 HELLO_ACK`（`<QIHI` 大小、块大小、文件名长度、eD2K 分片数 + 文件名）；`3 HASH_REQ`/`4 HASH_DATA`（每包 64 个分片 hash）；`5 REQ`（分片区间请求，每包 `<IHH> total,cidx,nrun` 最多 64 个 `(起始块, 块数)` 区间，服务端收齐后再调度）；`6 DATA`（seq=块号）；`7 ACK`（seq=首个缺失块，256 字节位图覆盖其后 2048 块，客户端每 0.5 秒定期回一次）；`8 DONE`；`9 ERROR`；`10 PUNCH`（打洞探针）。每轮最多重传 64 块，窗口 2048 块。服务端 okshareserver 在 `OKUDP_PORT`（默认 4665，`-1` 禁用）上监听，共享目录里的文件按 eD2K hash 寻址。

BT 文件映射：okshareserver 把已做种 BT 种子里的每个文件按 `sha1('okudp-bt/1:' + 20字节infohash + '\0' + 相对路径)[:16]` 派生 16 字节键，额外登记到独立的 OKUDP 目录（不写入 eD2K 目录，避免污染电驴共享与 KAD 发布），所以 BT 文件也能用同一套直连/打洞寻址拉取；客户端 `--via-okudp` 自动使用该派生键。

多节点：握手阶段会向 `--okudp-source` 的全部直连节点（或打洞/信令得到的多个候选）同时发 `HELLO`，最多保留 8 个文件信息一致的节点；随后向多节点并发请求分片 hash，下载阶段把缺失块按区间分配给各节点并行拉取，每个节点使用以自身区间起始缺失块为基准的独立位图 ACK，节点超时或报错时把剩余块重新分配给健康节点。单节点路径与原有行为一致。

打洞寻址：客户端与服务端共用同一 UDP 套接字做 STUN 映射发现（默认 `stun.cloudflare.com:3478`、`stun.l.google.com:19302`），再对每个文件用 `sha1('okudp/1:' + 16字节eD2K hash)` 作为 infohash 向 BEP15 UDP tracker（默认 `tracker.opentrackr.org:1337`、`tracker.torrent.eu.org:451`）announce；双方拿到对端公网映射地址后互发 `PUNCH` 探针并握手；客户端收到 `PUNCH` 探针时也会把探针的实际来源地址加入候选并回发 `HELLO`，以适配端口映射变化。也可用 `okshareserver rendezvous --port 4666 --ttl 120` 启动 OKR 信令服务（register/lookup/peer/punch 四类报文），客户端用 `?rv=` 指向它即可。服务端双栈监听 `::`（可回退 IPv4），`okshareserver serve` 默认启用打洞，`--no-okudp-punch` / `OKUDP_NO_PUNCH=1` 关闭，`--okudp-trackers off` 或 `--okudp-trackers host:port,...` 可禁用/替换 tracker。

支持：自写 MD4（RFC1320）与 eD2K 哈希（分片 9728000 字节、片哈希串接再 MD4；单分片文件直接用文件 MD4）；server.met 解析（默认 upd.emule-security.org）；服务器 LOGIN 与 GET_SOURCES；客户端 HELLO、EMULEINFO、REQUESTFILENAME、SETREQFILEID/FILESTATUS、HASHSETREQUEST、STARTUPLOADREQ、REQUESTPARTS/SENDINGPART；按 FILESTATUS 位图只向该 peer 实际持有的分片要数据；多 peer 并行握手筛选（试拉一个块确认真的有数据），再按分片窗口并发拉取；多分片用 hashset 逐片 MD4 校验；已存在且校验通过的分片直接跳过（续传）。

KAD/UDP：按 Kad2 协议完整实现一个 UDP 节点——从 nodes.dat 引导后批量向池中节点要联系人（每应答 20 个）快速扩表，迭代 FIND_NODE（KADEMLIA2_REQ，check 填对端 KadID，只认实际应答过的节点）向目标 hash 收敛；PUBLISH_SOURCE 只发给 KadID 与文件 hash 的 XOR 前 32 位在容差（2^24）内的节点并认 PUBLISH_RES；SEARCH_SOURCE 解析 0x3B 应答里的源；解析 zlib 压缩（0xE5）应答，标签解析支持 UINT8/16/32/64、STRING、BSOB/BLOB、STR1-16；入站侧会应答 BOOTSTRAP/HELLO/FIND_NODE/SEARCH_SOURCE/PING，收到 PUBLISH_SOURCE 时按同样容差落库并回 PUBLISH_RES，查源时按库回源（带 SOURCEIP/PORT/UPORT/SIZE/FILENAME 标签）；共享服务还会把本节点 KadID 对准首个共享文件的 hash（使本机落在该 hash 的容差球内），向池中节点发 HELLO 宣告自己，这样即使 hash 附近没有可应答的远端节点，本机也能作为该文件的最近节点直接应答查源。共享侧提供最小 TCP 回传服务：应答 HELLO、文件名、文件位图、hashset、槽位确认和块请求，读取本地文件并回传 SENDINGPART。

实测：真实 eMule peer 下 `eMule0.50a-Installer.exe`（3389035 字节），MD4 `3D366ED505B977FC61C9A6EE01E96329` 与链接一致；20MB/3 分片文件 hashset 全片校验通过；在 x86_64 Ubuntu 20.04 与 Loongnix mips64 / Python 3.7 两台机器上各自下完，sha256 完全相同（`28411261cb3f...c832`）；本地回传服务已用环回连接验证 HELLO、文件位图和 18432 字节块应答。

已知限制：KAD 未实现混淆/加密握手（UDP receiver key）、未做关键词搜索；本节点 KadID 只对准首个共享文件，其余文件的 KAD 发布仍取决于 hash 附近容差内是否有在线的 aMule/eMule 节点接收并落库，没有时只能依赖 eD2K 服务器查源；共享没有积分、好友槽、排队优先级、上传限速和 AICH；eD2K 协议本身是 IPv4，IPv6 只在 BitTorrent/DHT 和 OKUDP 直连/打洞寻址支持；冷门文件可能全无源。OKUDP 已支持 IPv6 直连、OKR 信令与 STUN/UDP tracker 打洞，但对称 NAT 或阻断入站的防火墙下打洞仍可能失败，不含中继转发。

#### okshareserver 共享做种服务

```bash
okshareserver serve                         # 扫描 /Home/upload 并长期做种
okshareserver serve --rescan-interval 300 --reannounce-interval 1800
okshareserver gen-torrent /Home/upload/a.iso
okshareserver gen-torrent /Home/upload/dir --announce udp://tracker.example:6969
okshareserver gen-ed2k /Home/upload/a.iso
okshareserver list                          # 列出磁力链接和电驴链接
okshareserver rendezvous --port 4666 --ttl 120  # 启动 OKR 打洞信令服务
okshareserver status                        # 检查种子完整性、缺失文件和共享数量
```

服务把 okwebview 中的 BT/DHT/UDP tracker/LSD 与 eD2K/KAD/TCP 回传代码拆出，只保留共享做种链路：启动后校验已有种子文件，标记全部分片可上传；运行中按间隔重新扫描目录，新增的 BT 种子和 eD2K 文件无需重启即可加入共享；每 30 分钟重通告 tracker、DHT 和 KAD 源。除 eD2K TCP 外还启动 OKUDP/1 自有 UDP 回传服务（`OKUDP_PORT`，默认 4665，`--okudp-port -1` 可关），双栈监听 IPv6/IPv4，默认启用 STUN + 公共 BEP15 UDP tracker 打洞寻址（`--okudp-trackers`、`--no-okudp-punch`、`OKUDP_TRACKERS`、`OKUDP_NO_PUNCH` 可调），也可用 `--okudp-rendezvous` / `OKUDP_RENDEZVOUS` 指向自建 OKR 信令，供 okwebview 用 `okudp://<hash>@<ip>:<port>/<name>`、IPv6 地址或 `okudp://<hash>@punch/<name>` 直接按 UDP 拉取共享文件。eD2K 哈希在后台线程计算（分片哈希按文件大小与 mtime 缓存在 `~/.okshareserver-ed2k-cache.json`，重启后直接复用），不阻塞 BT 监听和 KAD UDP 绑定；上传时按 180 KiB 块拆成多个 OP_SENDINGPART 包发送，兼容 aMule 等对单包 2MB 上限的客户端；连上公网 eD2K 服务器并拿到 HighID 时用 OP_OFFERFILES 登记共享文件并周期保活、重发（LowID 服务器自动跳过换下一台），其它客户端用标准电驴链接即可从服务器查到本机源。配置文件为 `/etc/okshareserver.conf`，默认共享目录 `/Home/upload`；同时提供 systemd 单元和 `/etc/init.d/okshareserver` SysV 脚本。

已知限制：BT 种子文件需要先放在共享目录并保证目录结构与种子一致；状态检查目前按文件存在和大小校验，不逐分片重算 SHA1；μTP 仍是最小实现，未实现 Selective ACK 扩展、LEDBAT 延迟拥塞控制和报文大小自适应，真实公网客户端互通仍需现场复测；KAD 与 eD2K 共享沿用 okwebview 的最小实现，不含积分、排队优先级、上传限速和加密握手。


互通情况：已与 Transmission 2.94 实测互通（5MB/20 分片单文件种子，4 线程下载完成后整文件 SHA1 与源一致）。针对其回包省略 length 字段的情况做了自适应解析，并给每条连接分配独立 peer id 避免被对端按重复 ID 断开。

交互命令（单字母即可，长名同样可用）：

| 键 | 作用 |
| --- | --- |
| o URL | 打开网页 |
| j 表达式 | 执行 JavaScript |
| t / m | 纯文本 / HTML |
| i / u | 标题 / 地址 |
| g 关键词 | 搜索（默认必应，可用 OKWEBVIEW_SEARCH 换引擎） |
| f / l | 表单 / 链接 |
| v 选择器 值 | 填值 |
| c 选择器 | 点击 |
| s 文件 | 截图 |
| p k=v | POST（http） |
| k | Cookie（http） |
| d URL [文件名] [线程数] | 多线程分段下载（http/https/ftp/file），纯标准库 |
| w 毫秒 | 等待 |
| b [qt\|pyqt\|gtk\|http] | 查看或切换后端 |
| q | 退出 |

查看内嵌的 C++ 源码可直接搜脚本里的 `QT_CPP_SOURCE`。

## 通用约定

- 需要 root 的操作脚本内部会自动 sudo 提权，部分脚本首次运行会把自身拷贝到 `/bin`。
- 服务类脚本同时生成 SysV init 脚本（`/etc/init.d/`）和 systemd unit（`/etc/systemd/system/`），在两类系统上均可部署。
- 配置统一放在 `/etc` 或用户家目录的点文件中，脚本内不写死业务密码。
- 依赖按工具不同主要为：`pynput`（Python3）、`sshpass`、`qshell`、`vnc4server`、`git`、`wine`，各脚本在 setup/install 时会尝试自行安装。
