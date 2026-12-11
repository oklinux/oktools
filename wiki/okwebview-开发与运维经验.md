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

实测 g9 自动选中 qt，g2 同样（g2 没有 PyQt5）。

# 表单登录

支持 Cookie 持久化、表单识别、字段填写、快速登录、GET/POST、链接查看、Basic Auth、跳过证书校验。REPL 里可以按编号打开链接、回填字段后提交。

动态页面有个坑：页面结构还没渲染完就去取 DOM，会拿到 0 个 input，看起来像“表单识别失败”。后来加了 `--wait` 毫秒参数，各后端在取 DOM 前统一等待。g2 上 `http://192.168.31.1 --wait 2000` 能读到 3 个输入框。

另一个是 button 类型识别错误，把 `type=button` 当成了提交按钮，修掉后才能正确判断“哪个按钮真的会提交”。

# 多线程分段下载

不依赖 wget/curl 的实现思路：先用 `Range: bytes=0-0` 请求探测，返回 206 且总长已知、文件大于 1MB 时，按总长切成 N 段（默认 4 线程），每个线程各写自己的区间；否则退回单线程流式下载。

关键细节是强制 `Accept-Encoding: identity`，否则服务器压缩后字节会错位，分段偏移全废。进度每 0.3 秒刷一次百分比、已下载大小和速度。REPL 里 `d URL [文件名] [线程数]`，也支持 `d 编号` 直接下链接列表里的条目。

g9 实测 38MB 文件：4 线程约 4.9MB/s，2 线程约 2.6MB/s，下载后 `gzip -t` 校验通过，大小 39999507 与 Content-Length 一致。

# IPv6 支持

DHT 同时开 IPv4 与 IPv6 两个 UDP 节点，分别解析 `nodes` 与 `nodes6`；`values` 按地址族解析；HTTP tracker 额外解析 `peers6`；UDP tracker 按 getaddrinfo 结果选协议栈；监听端口优先用 `::` 双栈 socket，同时接 IPv4 与 IPv6 连接；`--bt-peer [2001:db8::1]:6881` 可解析。

实测 `::1` 直连做种端，13 分片下完字节一致；IPv4 DHT 回归仍能找到 326 个 peer。遗留：LSD 只支持 IPv4 组播，真实公网 IPv6 下 DHT 没法测（本机和 g9 都没有 IPv6 出网路由）。

# 提交与部署

提交链：`287edc2`（新增）→ `4159662` / `49ca905`（多后端整合与自动选择）→ `80cafd9`（分段下载）→ `bcd2497`（IPv6）。

g9 上从 `/home/data/mousekey/othertools/okwebview` 用 `sudo install` 到 `/usr/bin/okwebview`（root、755），`which okwebview` 指向该路径。

# 适用边界

它不适合需要 JavaScript 渲染后再操作的站点（除非用 qt 后端并配 `--wait`）、也不适合需要图形验证码的登录。要完整页面效果还是得上 VNC 或者 okwebview 的 qt 后端配 X 显示。