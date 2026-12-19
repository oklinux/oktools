> 飞书知识库同步副本，原文：https://my.feishu.cn/docx/IxCXdgeUxopWZtxaI66c5YNpnsd
> 同步时间：2026-12-08，内容以飞书原文为准。


<title>okwebview 开发与运维经验</title>

# 定位

okwebview 解决的是“SSH 里怎么登录一个网页”这件事。终端下没有浏览器、没有图片渲染、也不执行 JavaScript，所以它的目标不是还原页面，而是把表单填掉、把结果拿回来。纯 Python 标准库，单文件，零依赖。

# 四后端与自动降级

同一个脚本里封装了 qt / pyqt / gtk / http 四种后端，`--backend auto` 按 qt → pyqt → gtk → http 顺序探测，第一个能用的即选中，`--list-backends` 可查看当前环境哪个可用。

- **qt**：内嵌 C++ 源码，首次运行自动编译，之后常驻进程驱动，动态页面也能拿到 DOM。
- **pyqt**：进程内调用，不编译。
- **gtk**：走 WebKitGTK，需要 `DISPLAY=:0`，纯 SSH 会话下不可用。
- **http**：标准库 urllib，只处理表单，不渲染。

实测两台机器都自动选中 qt（其中 mips64 那台没装 PyQt5）。

# 表单登录

支持 Cookie 持久化、表单识别、字段填写、快速登录、GET/POST、链接查看、Basic Auth、跳过证书校验。REPL 里可以按编号打开链接、回填字段后提交。

动态页面有个坑：页面结构还没渲染完就去取 DOM，会拿到 0 个 input，看起来像“表单识别失败”。后来加了 `--wait` 毫秒参数，各后端在取 DOM 前统一等待。路由器页面上 `http://192.168.1.1 --wait 2000` 能读到 3 个输入框。

另一个是 button 类型识别错误，把 `type=button` 当成了提交按钮，修掉后才能正确判断“哪个按钮真的会提交”。

# 多线程分段下载

不依赖 wget/curl 的实现思路：先用 `Range: bytes=0-0` 请求探测，返回 206 且总长已知、文件大于 1MB 时，按总长切成 N 段（默认 4 线程），每个线程各写自己的区间；否则退回单线程流式下载。

关键细节是强制 `Accept-Encoding: identity`，否则服务器压缩后字节会错位，分段偏移全废。进度每 0.3 秒刷一次百分比、已下载大小和速度。REPL 里 `d URL [文件名] [线程数]`，也支持 `d 编号` 直接下链接列表里的条目。

实测 38MB 文件：4 线程约 4.9MB/s，2 线程约 2.6MB/s，下载后 `gzip -t` 校验通过，大小 39999507 与 Content-Length 一致。

# IPv6 支持

DHT 同时开 IPv4 与 IPv6 两个 UDP 节点，分别解析 `nodes` 与 `nodes6`；`values` 按地址族解析；HTTP tracker 额外解析 `peers6`；UDP tracker 按 getaddrinfo 结果选协议栈；监听端口优先用 `::` 双栈 socket，同时接 IPv4 与 IPv6 连接；`--bt-peer [2001:db8::1]:6881` 可解析。

实测 `::1` 直连做种端，13 分片下完字节一致；IPv4 DHT 回归仍能找到 326 个 peer。遗留：LSD 只支持 IPv4 组播，真实公网 IPv6 下 DHT 没法测（测试机都没有 IPv6 出网路由）。

# eD2K KAD 与共享

KAD 是 Kad2 UDP，不是 BT DHT：引导包是 `0xE4/0x01`，引导应答是 `0xE4/0x09`；源查找请求 `0x34`，源查找应答 `0x3B`；发布源请求 `0x44`，应答 `0x4B`。请求和应答 opcode 不同，超时等待表必须按“应答 opcode + 对端地址”建键，不能按请求 opcode 建键。

节点种子用 nodes.dat：v0 直接是 4 字节计数；v1/v2/v3 以 4 个零开头，后面是版本号、可选 edition 与计数。宽记录只出现在 v2，解析时要跳过额外 9 字节。联系记录 25 字节：16 字节节点 ID、4 字节 IP、UDP 端口、TCP 端口、版本字节；磁盘里 IP 按小端存放，读出来要反转，线上联系记录 IP 仍是网络序。

应答可能是 `0xE5`，整段 payload 用 zlib 压缩；解压后仍是 `0xE4` 开头的完整 Kad2 包。源结果条目先读 16 字节 answer ID，再读 tag 列表：源 IP 标签 `0xFE`、TCP 端口 `0xFD`、UDP 端口 `0xFC`；缺 IP 时才用应答来源地址。

共享侧先把本地文件算成 eD2K 哈希，目录表必须保存 16 字节哈希键，不能保存十六进制字符串，否则 TCP 块请求按字节哈希查不到。最小回传服务只应答 HELLO、文件名、文件位图、hashset、槽位确认和 REQUESTPARTS/SENDINGPART；没有积分、排队优先级、上传限速、AICH 和 Kad 混淆加密握手。

# BT/DHT UDP 穿透层

DHT、UDP tracker 可以复用同一个 UDP 端点，避免每个 UDP 会话各开一套临时 socket 导致 NAT 映射不一致。共享 socket 必须标记所有权：DHTNode 复用 transport 时不能在 close() 里关闭 transport，否则后续 tracker/peer 探针会断包。

STUN 解析只认标准绑定应答：响应类型 `0x0101`，属性 `0x0001` MAPPED-ADDRESS 或 `0x0020` XOR-MAPPED-ADDRESS；XOR 端口异或 `0x2112`，IPv4 地址异或 `0x2112A442`。属性头是 type(2)+length(2)，解包必须用 `>HH`，不能把 4 字节头当一个 H 解。

连接 TCP peer 前可向 peer 的 BT 端口连发几帧 UDP 探针，先在内网 NAT/防火墙上创建出站映射；探针不是 okrp 私有链路协议，也不会等待对端响应。穿透失败仍回退 TCP 连接。当前没有实现 μTP/UDP peer 数据流，不能把 STUN 探测或探针理解成已经完成 UDP 数据传输；真实公网对称 NAT 打穿结果必须在现场网络条件下复测，不能在代码里宣称已打穿。

# 提交与部署

提交链：`287edc2`（新增）→ `4159662` / `49ca905`（多后端整合与自动选择）→ `80cafd9`（分段下载）→ `bcd2497`（IPv6）。

部署就是把单文件 `sudo install` 到 `/usr/bin/okwebview`（root、755），`which okwebview` 指向该路径。

# 适用边界

它不适合需要 JavaScript 渲染后再操作的站点（除非用 qt 后端并配 `--wait`）、也不适合需要图形验证码的登录。要完整页面效果还是得上 VNC 或者 okwebview 的 qt 后端配 X 显示。