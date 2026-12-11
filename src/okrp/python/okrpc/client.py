"""okrpc 控制面客户端：Unix socket + 单行 JSON，不依赖任何 C 绑定。"""
import json
import os
import socket
import subprocess
import sys
import time

DEFAULT_SOCK = os.environ.get("OKRP_CTL_SOCK") or "/tmp/okrpc.sock"
BIN = os.environ.get("OKRPC_BIN") or os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "okrpc")


class OkrpError(RuntimeError):
    pass


class Control:
    """一条命令一个连接，请求应答都是单行 JSON。"""

    def __init__(self, sock=None, timeout=10.0):
        self.sock = sock or DEFAULT_SOCK
        self.timeout = timeout

    def call(self, cmd, **kw):
        req = {"cmd": cmd}
        req.update(kw)
        line = json.dumps(req, ensure_ascii=False).encode()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect(self.sock)
            s.sendall(line)
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
        finally:
            s.close()
        if not buf:
            raise OkrpError("守护进程没有应答")
        rsp = json.loads(buf.decode())
        if not rsp.get("ok"):
            raise OkrpError(rsp.get("err") or "命令失败")
        return rsp

    # ---- 常用命令 ----------
    def version(self):
        return self.call("version")["version"]

    def status(self):
        return self.call("status")

    def key(self):
        r = self.call("key.ensure")
        return {"path": r["path"], "pub": r["pub"], "fingerprint": r["fingerprint"]}


    # ---- 服务端 / 客户端 ----------
    def srv_start(self, lport, bind="0.0.0.0"):
        return self.call("srv.start", lport=lport, bind=bind)

    def srv_stat(self):
        return self.call("srv.stat")

    def srv_stop(self):
        return self.call("srv.stop")

    def cli_start(self, host, sport, lport, bhost="127.0.0.1", bport=0, fp=""):
        return self.call("cli.start", host=host, sport=sport, lport=lport,
                         bhost=bhost, bport=bport, fp=fp)

    def cli_stat(self):
        return self.call("cli.stat")

    def cli_stop(self):
        return self.call("cli.stop")

    # ---- 公共 BT DHT 名字层 ----------
    def bt_open(self, port=0):
        return self.call("btdht.open", port=port)

    def bt_bootstrap(self, seeds=""):
        return self.call("btdht.bootstrap", seeds=seeds)

    def bt_publish(self, name, port, timeout=20, seeds=""):
        return self.call("btdht.publish", name=name, port=port, timeout=timeout, seeds=seeds)

    def bt_resolve(self, name, timeout=20, seeds=""):
        return self.call("btdht.resolve", name=name, timeout=timeout, seeds=seeds)

    def bt_stat(self):
        return self.call("btdht.stat")

    def bt_close(self):
        return self.call("btdht.close")

    # ---- TCP STUN / 端口窗口 ----------
    def tstun_discover(self, lport=0, timeout=5000, servers=""):
        return self.call("tstun.discover", lport=lport, timeout=timeout, servers=servers)

    def tstun_expand(self, cands, span=32):
        return self.call("tstun.expand", cands=cands, span=span)

    def tstun_dial(self, lport, cands, duration=20000):
        return self.call("tstun.dial", lport=lport, cands=cands, duration=duration)

    def tstun_listen(self, lport, duration=20000):
        return self.call("tstun.listen", lport=lport, duration=duration)

    def tstun_freq(self, cands):
        return self.call("tstun.freq", cands=cands)

    # ---- 中继打洞 ----------
    def hp_relay(self, port=9101, probe_port=9102):
        return self.call("hp.relay", port=port, probe_port=probe_port)

    def hp_peer(self, id, host="127.0.0.1", port=9101, probe_port=9102, lport=0):
        return self.call("hp.peer", id=id, relay_host=host, relay_port=port,
                         probe_host=host, probe_port=probe_port, lport=lport)

    def hp_state(self):
        return self.call("hp.peer.state")

    def verify_seed(self, path):
        return self.call("seed.verify", path=os.path.abspath(path))

    def okr_info(self, path):
        return self.call("okr.info", path=os.path.abspath(path))

    def selftest(self):
        return self.call("crypto.selftest")

    def shutdown(self):
        try:
            return self.call("shutdown")
        except Exception:
            return None


def running(sock=None):
    try:
        Control(sock).version()
        return True
    except Exception:
        return False


def start(sock=None, key_dir=None, log=None, okr=None, wait=3.0):
    """拉起守护进程（已在自己跑就跳过），返回底层的 subprocess 对象。"""
    sock = sock or DEFAULT_SOCK
    if running(sock):
        return None
    args = [BIN, "--sock", sock]
    if key_dir:
        args += ["--key-dir", key_dir]
    if log:
        args += ["--log", log]
    if okr:
        args += ["--okr", okr]
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + wait
    while time.time() < deadline:
        if running(sock):
            return p
        if p.poll() is not None:
            raise OkrpError("okrpc 启动失败，退出码 %s" % p.returncode)
        time.sleep(0.1)
    p.terminate()
    raise OkrpError("okrpc 启动超时")


def stop(sock=None, proc=None):
    sock = sock or DEFAULT_SOCK
    if running(sock):
        Control(sock).shutdown()
    if proc:
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    argv = sys.argv[1:]
    if not argv:
        print(json.dumps(Control().status(), ensure_ascii=False, indent=2))
        sys.exit(0)
    cmd, rest = argv[0], argv[1:]
    if cmd == "start":
        start()
        print(json.dumps(Control().status(), ensure_ascii=False, indent=2))
    elif cmd == "stop":
        stop()
        print("已停止")
    elif cmd == "selftest":
        print(json.dumps(Control().selftest(), ensure_ascii=False))
    else:
        print(json.dumps(Control().call(cmd), ensure_ascii=False))
