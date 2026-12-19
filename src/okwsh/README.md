# okwsh

浏览器里的本机终端（WebShell），界面对标 Xshell：多标签终端 + 本机文件面板 + 图形视图。
用本机系统用户名和密码登录（PAM，`/etc/pam.d/login`），登录后直接在本机 shell
里操作，文件面板也是本机文件系统（权限按登录用户）。

**单文件交付**：`okwsh` 一个文件（可执行、无扩展名）即完整程序，前端资源（xterm.js、noVNC）已压缩内嵌；
兼容 Python 3.6+，零第三方 Python 依赖：只用标准库。
- Web / WebSocket：标准库 `http.server`（多线程）
- 终端：pty 直接运行登录用户的 shell（需要以该用户或 root 运行 okwsh；root 运行时可切换到登录用户）
- 系统账号校验：ctypes 直调 `libpam.so.0`
- 图形视图：每会话一个 `Xvnc` 虚拟显示器，优先使用本地 Unix socket；
  老版本 Xvnc 不支持该参数时自动回退到 127.0.0.1 随机端口，分辨率由浏览器决定，
  画面经 noVNC（WebSocket 透传）推送，鼠标/触摸/键盘输入回传

## 用法

    okwsh                            启动服务，默认 http://127.0.0.1:8088
    okwsh --listen 0.0.0.0:8088      对外监听
    okwsh version
    okwsh service install            安装为 systemd 或 SysV（自动检测）开机服务并启动
    okwsh service install --type sysv        强制 SysV（/etc/init.d/okwsh + rc?.d 链接）
    okwsh service install --type systemd     强制 systemd（/etc/systemd/system/okwsh.service）
    okwsh service install --user              systemd 用户级服务
    okwsh service install --root DIR         暂存到指定根目录（打包用，不执行 systemctl）
    okwsh service status | uninstall

配置文件：`~/.config/okwsh/config.json`（权限 0600，首次启动自动生成）只存监听地址和 cookie 签名密钥。
登录密码就是系统账号密码（passwd 改）。

依赖（系统包，非 Python 包）：`Xvnc`（TigerVNC，图形视图用，没有时自动降级为纯终端）。

## deb / rpm 打包

目录按发行版常规布局安装：

```
/usr/bin/okwsh                             可执行单文件
/etc/okwsh/config.json                     配置文件（0600 root:root，conffile）
/usr/lib/systemd/system/okwsh.service      systemd 单元（ExecStart 用 /etc/okwsh/config.json）
/etc/init.d/okwsh                          SysV 启动脚本（RPM 下为 /etc/rc.d/init.d/okwsh）
/usr/share/man/man1/okwsh.1.gz             手册页
/usr/share/doc/okwsh/                     README 与 copyright
/var/log/okwsh/okwsh.log                   SysV 启动方式日志（systemd 走 journald）
```

```sh
packaging/build-deb.sh        # 生成 dist/okwsh_<版本>_<架构>.deb（依赖 dpkg-deb）
packaging/build-rpm.sh        # 生成 dist/okwsh-<版本>-1.<dist>.noarch.rpm（依赖 rpmbuild）
```

`packaging/` 下另有 `okwsh.service`、`okwsh.init`、`okwsh.config.json`、`okwsh.1`、`okwsh.spec`、`copyright`。
Debian 包 Depends：`python3 (>= 3.8), libpam0g`，Recommends：`tigervnc-standalone-server`（图形视图用）。
安装后由 postinst/systemd 自动启用并启动，配置里 `secret` 为空时首次启动会自动生成并写回 `/etc/okwsh/config.json`。
