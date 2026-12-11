"""okrpc —— okrp 的 C 实现与 Python 封装。

C 守护进程负责协议、加密与网络；Python 只通过控制 socket 下命令，
不再把逻辑复制一份到 Python 里。

    from okrpc import Control, start, stop
    start()
    print(Control().status())
    print(Control().selftest())
"""

from .client import Control, OkrpError, running, start, stop, DEFAULT_SOCK, BIN

__all__ = ["Control", "OkrpError", "running", "start", "stop", "DEFAULT_SOCK", "BIN"]
__version__ = "0.5.0"
