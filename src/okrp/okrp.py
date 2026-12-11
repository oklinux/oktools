#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""okrp 0.6 —— okrp 的 C 实现封装，形态对齐 okgnb 的单文件部署脚本。

    ./okrp build                  编译 C 守护进程（make）
    ./okrp start [--link 配置]     后台起守护（默认 ~/.okrp/okrp.okr）
    ./okrp startsys               systemd 前台入口（双守护由 okrpc 自己管）
    ./okrp restart | stop | status
    ./okrp conn                   看当前隧道数
    ./okrp key                    身份：私钥路径、ssh 公钥、指纹
    ./okrp selftest               本地加密自测
    ./okrp seed verify <文件>      校验服务端签发的配置种子
    ./okrp mksysd                 装成开机自启（有 systemd 用 systemd，否则 SysV）
    ./okrp remove                 卸服务与脚本
"""

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
BIN = os.environ.get("OKRPC_BIN") or os.path.join(ROOT, "okrpc")
SOCK = os.environ.get("OKRP_CTL_SOCK") or os.path.expanduser("~/.okrp/okrp.sock")
KEY_DIR = os.environ.get("OKRP_KEY_DIR") or os.path.expanduser("~/.okrp")
LOGF = os.path.expanduser("~/.okrp/okrpc.log")
UNIT = "/etc/systemd/system/okrp.service"
INITD = "/etc/init.d/okrp"

sys.path.insert(0, os.path.join(ROOT, "python"))


# ---------------------------------------------------------------- 控制面
def call(cmd, **kw):
    req = {"cmd": cmd}
    req.update(kw)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(SOCK)
        s.sendall((json.dumps(req, ensure_ascii=False) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            c = s.recv(4096)
            if not c:
                break
            buf += c
    finally:
        s.close()
    if not buf:
        raise SystemExit("守护进程没有应答（先 ./okrp start）")
    r = json.loads(buf.decode())
    if not r.get("ok"):
        raise SystemExit(r.get("err", "命令失败"))
    return r


def alive():
    try:
        call("version")
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- 子命令
def cmd_build(a):
    sub = ["make", "-C", ROOT] + (["clean"] if a.clean else [])
    r = subprocess.run(sub)
    raise SystemExit(r.returncode)


def cmd_start(a):
    if alive():
        print("已在运行：%s" % SOCK)
        return
    os.makedirs(KEY_DIR, mode=0o700, exist_ok=True)
    os.makedirs(os.path.dirname(LOGF), exist_ok=True)
    args = [BIN, "--sock", SOCK, "--key-dir", KEY_DIR, "--log", LOGF]
    link = a.link or os.path.expanduser("~/.okrp/okrp.okr")
    if os.path.exists(link):
        args += ["--okr", link]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    deadline = time.time() + 5
    while time.time() < deadline:
        if alive():
            print("已启动 pid=%d sock=%s" % (p.pid, SOCK))
            return
        if p.poll() is not None:
            raise SystemExit("启动失败，退出码 %s，日志 %s" % (p.returncode, LOGF))
        time.sleep(0.1)
    raise SystemExit("启动超时，检查 %s" % LOGF)


def cmd_startsys(a):
    """systemd 前台入口：直接 exec 守护进程，不 fork。"""
    os.execv(BIN, [BIN, "--sock", SOCK, "--key-dir", KEY_DIR, "--log", LOGF])


def cmd_stop(a):
    try:
        call("shutdown")
        print("已停止")
    except Exception:
        print("没在运行")


def cmd_restart(a):
    cmd_stop(a)
    time.sleep(0.3)
    cmd_start(a)


def cmd_status(a):
    if not alive():
        print("未运行（sock=%s）" % SOCK)
        raise SystemExit(1)
    r = call("status")
    print(json.dumps(r, ensure_ascii=False, indent=2))


def cmd_conn(a):
    r = call("tunnel.list") if a.verbose else None
    if r is None:
        r = call("status")
    n = r.get("tunnels", 0)
    print("当前隧道数 %s%s" % (n, "（上限 %s）" % r.get("max") if r.get("max") else ""))


def cmd_link(a):
    r = call("link.connect", host=a.addr, port=a.port, fp=a.fp or "")
    print("已连上 %s:%s 指纹=%s 加密=%s 多路=%s" % (
        a.addr, a.port, r.get("fp"), r.get("crypto"), r.get("mux")))


def cmd_linkstatus(a):
    r = call("link.status")
    print(json.dumps(r, ensure_ascii=False))


def cmd_tun(a):
    if a.action == "open":
        call("tunnel.open", lport=a.lport, timeout=a.timeout)
        print("单流隧道已开 -> 127.0.0.1:%d" % a.lport)
    elif a.action == "send":
        r = call("tunnel.send", data=__import__("base64").b64encode(a.text.encode()).decode())
        print("已发 %d 字节" % r.get("sent", 0))
    elif a.action == "recv":
        r = call("tunnel.recv", timeout=a.timeout)
        print(__import__("base64").b64decode(r["data"]).decode(errors="replace"))
    elif a.action == "close":
        call("tunnel.close")
        print("已关")


def cmd_stream(a):
    import base64 as B
    if a.action == "open":
        call("stream.open", sid=a.sid, lport=a.lport)
        for _ in range(60):
            st = call("stream.state", sid=a.sid)["state"]
            if st in (1, 2):
                break
            time.sleep(0.05)
        print("流 %d 状态 %d" % (a.sid, st))
    elif a.action == "send":
        r = call("stream.send", sid=a.sid, data=B.b64encode(a.text.encode()).decode())
        print("已发 %d 字节" % r.get("sent", 0))
    elif a.action == "recv":
        r = call("stream.recv", sid=a.sid, timeout=a.timeout)
        print(B.b64decode(r["data"]).decode(errors="replace"))
    elif a.action == "close":
        call("stream.close", sid=a.sid)
        print("流 %d 已关" % a.sid)


def cmd_mux(a):
    """一体化自测：握手 → 开流 → 回环 → 关流。"""
    import base64 as B
    call("link.connect", host=a.host, port=a.port, fp="")
    call("stream.open", sid=1, lport=a.lport)
    st = 0
    for _ in range(60):
        st = call("stream.state", sid=1)["state"]
        if st in (1, 2):
            break
        time.sleep(0.05)
    if st != 1:
        raise SystemExit("流没开起来（state=%d）" % st)
    payload = b"okrp-mux-selftest-0123456789"
    call("stream.send", sid=1, data=B.b64encode(payload).decode())
    got = b""
    for _ in range(6):
        try:
            got += B.b64decode(call("stream.recv", sid=1, timeout=800)["data"])
        except SystemExit:
            pass
        if len(got) >= len(payload):
            break
    call("stream.close", sid=1)
    print("回环 %d 字节，%s" % (len(got), "一致" if got == payload else "不一致"))



def cmd_srv(a):
    if a.action == "start":
        r = call("srv.start", lport=a.lport, bind=a.bind)
        print("服务端监听 %s:%d" % (a.bind, r["port"]))
    elif a.action == "stop":
        call("srv.stop")
        print("服务端已停")
    else:
        print(json.dumps(call("srv.stat"), ensure_ascii=False))


def cmd_cli(a):
    if a.action == "start":
        r = call("cli.start", host=a.addr, sport=a.sport, lport=a.lport,
                 bhost=a.bhost, bport=a.bport, fp=a.fp or "")
        print("客户端本地 127.0.0.1:%d → %s:%d（经 %s:%d）" % (r["lport"], a.bhost, a.bport, a.addr, a.sport))
    elif a.action == "stop":
        call("cli.stop")
        print("客户端已停")
    else:
        print(json.dumps(call("cli.stat"), ensure_ascii=False))


def cmd_bt(a):
    if a.action == "open":
        r = call("btdht.open", port=a.port)
        print("BT DHT 已开 node=%s port=%d" % (r["id"][:16], r["port"]))
    elif a.action == "bootstrap":
        print("引导完成 节点 %d" % call("btdht.bootstrap", seeds=a.seeds or "")["nodes"])
    elif a.action == "publish":
        r = call("btdht.publish", name=a.name, port=a.rport, seeds=a.seeds or "", timeout=a.timeout)
        print("已登记 %s → %d（announce %d / token %d）" % (a.name, a.rport, r["announced"], r["tokens"]))
    elif a.action == "resolve":
        r = call("btdht.resolve", name=a.name, seeds=a.seeds or "", timeout=a.timeout)
        print("解析 %s → %s" % (a.name, ", ".join(r["peers"]) or "无"))
    elif a.action == "stat":
        print(json.dumps(call("btdht.stat"), ensure_ascii=False))
    else:
        call("btdht.close")
        print("BT DHT 已关")


def cmd_tstun(a):
    if a.action == "discover":
        r = call("tstun.discover", lport=a.lport, timeout=a.timeout, servers=a.servers or "")
        print("映射 %s:%d" % (r["ip"], r["port"]))
    elif a.action == "expand":
        r = call("tstun.expand", cands=a.cands, span=a.span)
        print("%d 个目标：%s" % (r["count"], ", ".join(r["targets"])))
    elif a.action == "listen":
        r = call("tstun.listen", lport=a.lport, duration=a.duration * 1000)
        print("监听成功，对端 %s" % r["peer"])
    elif a.action == "dial":
        r = call("tstun.dial", lport=a.lport, cands=a.cands, duration=a.duration * 1000)
        print("出向成功 %s（试了 %d 个）" % (r["peer"], r["tried"]))
    elif a.action == "freq":
        r = call("tstun.freq", cands=a.cands)
        print("保留 %d 个：%s" % (r["count"], ", ".join(r["cands"])))
    else:
        r = call("tstun.relaysign", name=a.name, ip=a.ip, port=a.rport)
        print("ts=%d sig=%s" % (r["ts"], r["sig"]))


def cmd_hp(a):
    if a.action == "relay":
        r = call("hp.relay", port=a.port, probe_port=a.probe_port)
        print("relay 就绪 信令 %d 探测 %d" % (a.port, a.probe_port))
    elif a.action == "peer":
        call("hp.peer", id=a.id, relay_host=a.addr, relay_port=a.port, probe_host=a.addr,
             probe_port=a.probe_port, lport=a.lport)
        print("peer 已启动")
    elif a.action == "stop":
        call("hp.relay.stop")
        print("relay 已停")
    else:
        print(json.dumps(call("hp.peer.state"), ensure_ascii=False))

def cmd_key(a):
    r = call("key.ensure")
    print("私钥  %s" % r["path"])
    print("公钥  %s" % r["pub"])
    print("指纹  %s" % r["fingerprint"])


def cmd_selftest(a):
    print(json.dumps(call("crypto.selftest"), ensure_ascii=False))


def cmd_seed(a):
    if a.action == "verify":
        r = call("seed.verify", path=os.path.abspath(a.file))
        print("签名通过  id=%s  server=%s\n指纹 %s" % (r["id"], r["server"], r["fingerprint"]))
    elif a.action == "show":
        print(json.dumps(call("okr.info", path=os.path.abspath(a.file)),
                         ensure_ascii=False, indent=2))


def write_unit():
    text = """[Unit]
Description=okrp tunnel daemon (C)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s startsys
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
""" % os.path.abspath(__file__)
    with open(UNIT, "w") as f:
        f.write(text)


def write_sysv():
    text = """#!/bin/sh
### BEGIN INIT INFO
# Provides:          okrp
# Required-Start:    $network
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
### END INIT INFO
case "$1" in
  start)   %s startsys >/dev/null 2>&1 & ;;
  stop)    %s stop ;;
  restart) %s restart ;;
  status)  %s status ;;
esac
""" % ((BIN,) * 4)
    with open(INITD, "w") as f:
        f.write(text)
    os.chmod(INITD, 0o755)
    for lvl in ("2", "3", "4", "5"):
        p = "/etc/rc%s.d/S99okrp" % lvl
        try:
            if not os.path.exists(p):
                os.symlink(INITD, p)
        except OSError:
            pass


def cmd_mksysd(a):
    if os.path.isdir("/run/systemd/system"):
        write_unit()
        subprocess.run(["systemctl", "daemon-reload"])
        subprocess.run(["systemctl", "enable", "--now", "okrp.service"])
        print("已装 systemd 单元 %s" % UNIT)
    else:
        write_sysv()
        print("无 systemd，已装 SysV %s" % INITD)


def cmd_remove(a):
    cmd_stop(a)
    for p in (UNIT, INITD):
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass
    for lvl in ("2", "3", "4", "5"):
        p = "/etc/rc%s.d/S99okrp" % lvl
        if os.path.islink(p):
            os.remove(p)
    if os.path.isdir("/run/systemd/system"):
        subprocess.run(["systemctl", "daemon-reload"])
    print("已卸载服务")


def main():
    ap = argparse.ArgumentParser(prog="okrp", add_help=True)
    sub = ap.add_subparsers(dest="cmd")

    b = sub.add_parser("build", help="编译 C 守护进程")
    b.add_argument("--clean", action="store_true")
    b.set_defaults(fn=cmd_build)

    s = sub.add_parser("start", help="后台启动")
    s.add_argument("--link", help=".okr 配置文件")
    s.set_defaults(fn=cmd_start)

    sub.add_parser("startsys", help="systemd 前台入口").set_defaults(fn=cmd_startsys)
    sub.add_parser("stop", help="停止").set_defaults(fn=cmd_stop)
    sub.add_parser("restart", help="重启").set_defaults(fn=cmd_restart)
    sub.add_parser("status", help="状态").set_defaults(fn=cmd_status)
    c = sub.add_parser("conn", help="隧道数")
    c.add_argument("-v", "--verbose", action="store_true")
    c.set_defaults(fn=cmd_conn)
    lk = sub.add_parser("link", help="连到服务端")
    lk.add_argument("addr")
    lk.add_argument("port", type=int)
    lk.add_argument("--fp", help="期望服务端指纹")
    lk.set_defaults(fn=cmd_link)
    sub.add_parser("linkstatus", help="链路状态").set_defaults(fn=cmd_linkstatus)

    tn = sub.add_parser("tun", help="单流隧道")
    tn.add_argument("action", choices=["open", "send", "recv", "close"])
    tn.add_argument("--lport", type=int, default=0)
    tn.add_argument("--timeout", type=int, default=2000)
    tn.add_argument("text", nargs="?", default="")
    tn.set_defaults(fn=cmd_tun)

    stm = sub.add_parser("stream", help="多路流")
    stm.add_argument("action", choices=["open", "send", "recv", "close"])
    stm.add_argument("--sid", type=int, default=1)
    stm.add_argument("--lport", type=int, default=0)
    stm.add_argument("--timeout", type=int, default=2000)
    stm.add_argument("text", nargs="?", default="")
    stm.set_defaults(fn=cmd_stream)

    mx = sub.add_parser("mux", help="多路自测")
    mx.add_argument("host")
    mx.add_argument("port", type=int)
    mx.add_argument("lport", type=int)
    mx.set_defaults(fn=cmd_mux)


    sv = sub.add_parser("srv", help="服务端：监听 + 多流分发")
    sv.add_argument("action", choices=["start", "stop", "stat"])
    sv.add_argument("--lport", type=int, default=0)
    sv.add_argument("--bind", default="0.0.0.0")
    sv.set_defaults(fn=cmd_srv)

    cl = sub.add_parser("cli", help="客户端：本地端口转发")
    cl.add_argument("action", choices=["start", "stop", "stat"])
    cl.add_argument("addr", nargs="?", default="127.0.0.1")
    cl.add_argument("sport", nargs="?", type=int, default=0)
    cl.add_argument("--lport", type=int, default=0)
    cl.add_argument("--bhost", default="127.0.0.1")
    cl.add_argument("--bport", type=int, default=0)
    cl.add_argument("--fp", default="")
    cl.set_defaults(fn=cmd_cli)

    bt = sub.add_parser("bt", help="公共 BT DHT 名字层")
    bt.add_argument("action", choices=["open", "close", "bootstrap", "publish", "resolve", "stat"])
    bt.add_argument("name", nargs="?", default="")
    bt.add_argument("--port", type=int, default=0)
    bt.add_argument("--rport", type=int, default=0, help="要登记的端口")
    bt.add_argument("--seeds", default="")
    bt.add_argument("--timeout", type=int, default=20)
    bt.set_defaults(fn=cmd_bt)

    ts = sub.add_parser("tstun", help="TCP STUN 与端口窗口打洞")
    ts.add_argument("action", choices=["discover", "expand", "listen", "dial", "freq", "sign"])
    ts.add_argument("--lport", type=int, default=0)
    ts.add_argument("--cands", default="")
    ts.add_argument("--span", type=int, default=32)
    ts.add_argument("--duration", type=int, default=20)
    ts.add_argument("--timeout", type=int, default=5000)
    ts.add_argument("--servers", default="")
    ts.add_argument("--name", default="relay")
    ts.add_argument("--ip", default="")
    ts.add_argument("--rport", type=int, default=0)
    ts.set_defaults(fn=cmd_tstun)

    hp = sub.add_parser("hp", help="中继打洞")
    hp.add_argument("action", choices=["relay", "peer", "stop", "state"])
    hp.add_argument("addr", nargs="?", default="127.0.0.1")
    hp.add_argument("--id", default="A")
    hp.add_argument("--port", type=int, default=9101)
    hp.add_argument("--probe-port", type=int, default=9102)
    hp.add_argument("--lport", type=int, default=0)
    hp.set_defaults(fn=cmd_hp)

    sub.add_parser("key", help="身份与指纹").set_defaults(fn=cmd_key)
    sub.add_parser("selftest", help="加密自测").set_defaults(fn=cmd_selftest)
    sub.add_parser("mksysd", help="装开机自启").set_defaults(fn=cmd_mksysd)
    sub.add_parser("remove", help="卸服务").set_defaults(fn=cmd_remove)

    sd = sub.add_parser("seed", help="种子/配置")
    sd.add_argument("action", choices=["verify", "show"])
    sd.add_argument("file")
    sd.set_defaults(fn=cmd_seed)

    a = ap.parse_args()
    if not a.cmd:
        ap.print_help()
        return
    a.fn(a)


if __name__ == "__main__":
    main()
