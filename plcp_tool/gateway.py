"""PLC 网关（SigmaStar 主控 + 一块 LME4015B PLC 模块，网关上只有 busybox）。

找网关：在本机直连的各个 IPv4 网段里找 23 端口（telnet）开着、并且 ARP 表里 MAC 以 4C5A00 开头的主机
（和网关里 PLC 模块的 MAC 是同一号段）。只用标准库，不需要 root；/24 网段一秒左右扫完。
注意只有网关有线网卡的 MAC 是这个号段，接 Wi-Fi 的网关扫不到。

接管网关的串口：模块接在网关的 /dev/ttyS3，平时被网关主程序 plcp_run 独占，还有看门狗 monitor 把它拉起来。
Gateway.start() 用 telnet 登录网关，停掉这两个进程，用 busybox 自带的 nc 把串口中转成 TCP；restore() 再登录一次
把它们恢复。网关上没有 Python，所以做的事情就是往 /tmp 写两段固定的 shell 再执行。
中转脚本里带一个看门狗：中转端口上连续 IDLE_SECONDS 秒没有客户端（本工具退出了、网线拔了）就自己把网关恢复。
"""
from __future__ import annotations

import contextlib
import errno
import ipaddress
import os
import re
import selectors
import socket
import threading
import time
from dataclasses import dataclass, field

GATEWAY_MAC_PREFIX = "4C5A00"     # 网关有线网卡的 MAC 前缀
TELNET_PORT = 23
BRIDGE_PORT = 9000               # 串口中转出来的 TCP 端口
GW_USER = "root"                 # 网关 telnet 的用户（出厂默认，写死在工具里）
GW_PASSWORD = "1234321"          # 网关 telnet 的密码（出厂默认，写死在工具里）
IDLE_SECONDS = 120               # 看门狗：中转上连续这么久没有客户端，网关自己恢复
DEADMAN_SECONDS = 600            # 兜底：接管开始后这么久内本工具没有确认中转可用，网关自己恢复
MAX_SUBNET_HOSTS = 4096          # 比这更大的网段（docker0 的 /16 之类）不逐个探测

BRIDGE_SH = "/tmp/plcp_bridge.sh"
RESTORE_SH = "/tmp/plcp_restore.sh"
DEADMAN_PID = "/tmp/plcp_deadman.pid"


class GatewayError(RuntimeError):
    """登录网关、接管、恢复出了问题。文字可以直接给用户看。"""


def default_account() -> tuple[str, str]:
    """接管网关用的 telnet 账号（用户名, 密码）：上面写死的出厂默认值；环境变量 PLCP_GW_USER / PLCP_GW_PASS 设了就用它们。"""
    return os.environ.get("PLCP_GW_USER") or GW_USER, os.environ.get("PLCP_GW_PASS") or GW_PASSWORD


# ====================================================================== 找网关
@dataclass
class GatewayInfo:
    ip: str
    mac: str                        # 冒号分隔的大写
    iface: str = ""                 # 从本机的哪块网卡出去
    bridged: bool = False           # 中转端口已经在监听：连上去就能用，不用接管

    def __str__(self) -> str:
        return f"{self.ip}（{self.mac}）"


@dataclass
class ScanResult:
    gateways: list[GatewayInfo]
    others: list[tuple[str, str]]   # 23 端口开着、但 MAC 不是网关号段的 (地址, MAC)
    probed: int = 0                 # 一共探测了多少个地址
    skipped: list[str] = field(default_factory=list)     # 太大、没有逐个探测的网段
    seconds: float = 0.0


def local_subnets(route_text: str | None = None) -> list[tuple[str, str, int]]:
    """/proc/net/route 里直连的网段（不带网关的路由）：[(网卡, 网络地址, 前缀长度)]，不含 lo。"""
    if route_text is None:
        with open("/proc/net/route", encoding="ascii") as f:
            route_text = f.read()
    out, seen = [], set()
    for line in route_text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 8:
            continue
        iface, dest, via, flags, mask = cols[0], cols[1], cols[2], int(cols[3], 16), cols[7]
        try:
            # 这两列是按主机字节序印的十六进制：00FFFFFF 就是 /24，004DA8C0 就是 192.168.77.0
            m = int.from_bytes(bytes.fromhex(mask), "little")
            network = socket.inet_ntoa(bytes.fromhex(dest)[::-1])
        except ValueError:
            continue
        prefix = m.bit_count()
        if (iface == "lo" or dest == "00000000" or via != "00000000" or flags & 0x2      # RTF_GATEWAY
                or (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF != m):                     # 掩码不连续
            continue
        if (network, prefix) not in seen:
            seen.add((network, prefix))
            out.append((iface, network, prefix))
    return out


def arp_table(text: str | None = None) -> dict[str, str]:
    """/proc/net/arp 里已经解析出来的条目：{IP: MAC}（小写、冒号分隔）。探测过 23 端口以后，在线的主机都在这里。"""
    if text is None:
        with open("/proc/net/arp", encoding="ascii") as f:
            text = f.read()
    table = {}
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 6 and cols[2] == "0x2":          # ATF_COM：MAC 已经解析出来
            table[cols[0]] = cols[3]
    return table


def sweep_tcp(hosts: list[str], port: int, timeout: float = 0.8, batch: int = 256, on_progress=None) -> list[str]:
    """对一批地址同时发起非阻塞 connect，返回 port 开着的地址。没人应答的地址等满 timeout 才放弃。"""
    found = []
    for base in range(0, len(hosts), batch):
        pending = {}
        sel = selectors.DefaultSelector()
        for host in hosts[base:base + batch]:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            try:
                rc = s.connect_ex((host, port))
            except OSError:
                rc = errno.EHOSTUNREACH
            if rc == 0:
                found.append(host)
                s.close()
            elif rc in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR):
                pending[s] = host
                sel.register(s, selectors.EVENT_WRITE)
            else:                       # 立刻被拒绝：这台主机在线，但这个端口没开
                s.close()
        deadline = time.monotonic() + timeout
        while pending and (left := deadline - time.monotonic()) > 0:
            events = sel.select(left)
            if not events:
                break
            for key, _mask in events:
                s = key.fileobj
                sel.unregister(s)
                host = pending.pop(s)
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                    found.append(host)
                s.close()
        for s in pending:
            s.close()
        sel.close()
        if on_progress:
            on_progress(min(base + batch, len(hosts)), len(hosts))
    return found


def bridge_listening(host: str, port: int | None = None, timeout: float = 1.0) -> bool:
    """网关的中转端口上有没有程序在监听（已经被接管过）。"""
    try:
        socket.create_connection((host, BRIDGE_PORT if port is None else port), timeout=timeout).close()
    except OSError:
        return False
    return True


def scan_gateways(mac_prefix: str = GATEWAY_MAC_PREFIX, telnet_port: int | None = None, bridge_port: int | None = None,
                  timeout: float = 0.8, subnets=None, on_progress=None, sweep=None, arp=None, listening=None) -> ScanResult:
    """在本机直连的各个网段里找 PLC 网关：23 端口开着，并且 ARP 表里它的 MAC 以 mac_prefix 开头。只探测，不登录。

    sweep / arp / listening 是三个要碰网络和系统文件的步骤，自检里换成假的。
    """
    t0 = time.monotonic()
    telnet_port = TELNET_PORT if telnet_port is None else telnet_port
    bridge_port = BRIDGE_PORT if bridge_port is None else bridge_port
    sweep, arp = (sweep_tcp if sweep is None else sweep), (arp_table if arp is None else arp)
    listening = bridge_listening if listening is None else listening
    if subnets is None:
        subnets = local_subnets()
    iface_of, skipped = {}, []
    for iface, network, prefix in subnets:
        addrs = [str(a) for a in ipaddress.ip_network(f"{network}/{prefix}", strict=False).hosts()]
        if len(addrs) > MAX_SUBNET_HOSTS:
            skipped.append(f"{iface} 上的 {network}/{prefix}（{len(addrs)} 个地址）")
            continue
        for a in addrs:
            iface_of.setdefault(a, iface)
    hosts = list(iface_of)
    open_hosts = sweep(hosts, telnet_port, timeout, on_progress=on_progress) if hosts else []
    table = arp()
    gateways, others = [], []
    for ip in open_hosts:
        mac = table.get(ip, "")
        if mac.replace(":", "").upper().startswith(mac_prefix.upper()):
            gateways.append(GatewayInfo(ip, mac.upper(), iface_of.get(ip, ""), listening(ip, bridge_port)))
        elif mac:
            others.append((ip, mac.upper()))
    gateways.sort(key=lambda g: ipaddress.IPv4Address(g.ip))
    others.sort(key=lambda o: ipaddress.IPv4Address(o[0]))
    return ScanResult(gateways, others, probed=len(hosts), skipped=skipped, seconds=time.monotonic() - t0)


# ====================================================================== 网关上的两段 shell
def restore_script(port: int | None = None, deadman: int | None = None) -> str:
    """RESTORE_SH 的内容：关中转（连同看门狗、兜底定时器），按 Start.sh 的方式拉起 plcp_run 和 monitor。可以重复执行。"""
    port = BRIDGE_PORT if port is None else port
    deadman = DEADMAN_SECONDS if deadman is None else deadman
    return "\n".join([
        "#!/bin/sh",
        "# plcp tool: stop the serial<->tcp bridge, its watchdog and the dead-man timer, then bring plcp_run + monitor back",
        f'kill "$(cat {DEADMAN_PID} 2>/dev/null)" 2>/dev/null',
        "for d in /proc/[0-9]*; do",
        '  c="$(tr "\\\\0" " " < "$d/cmdline" 2>/dev/null)"',
        '  case "$c" in',
        ('    "cat /dev/ttyS3"*|"cat /tmp/plcp_n2s"*|"nc -l -p %d"*|"sh %s"*|"sleep %d"*) kill "${d#/proc/}" 2>/dev/null ;;'
         % (port, BRIDGE_SH, deadman)),
        "  esac",
        "done",
        "sleep 1",
        "rm -f /tmp/plcp_s2n /tmp/plcp_n2s /tmp/plcp_bridge.sh " + DEADMAN_PID,     # 恢复脚本自己留着：兜底定时器到点还要用
        "cd /customer/jinyun",
        "export LD_LIBRARY_PATH=$LD_LIBRARY_PATH:/customer:/customer/jinyun:/customer/bluez/arm_install/lib:/customer/jinyun/lib:/config/jinyun/:/config",
        "pidof plcp_run >/dev/null || ./plcp_run > /dev/null &",
        "pidof monitor >/dev/null || /customer/jinyun/monitor plcp_run > /dev/null 2>&1 &",
    ])


def bridge_script(port: int | None = None, idle: int | None = None) -> str:
    """BRIDGE_SH 的内容：把 /dev/ttyS3 用两个 FIFO 和 nc 中转成 TCP，外加一个“没人连着就恢复”的看门狗。

    stty 的 min 1 time 0 不能省：plcp_run 留下的是 min 0 time 1，没有数据时 read 返回 0，cat 会当成 EOF 退出。
    两个 exec 也不能省：否则本工具一断开 nc 就退出，读管道的 cat 读到 EOF 也退出，下一轮 nc 卡在打开管道上。
    """
    port = BRIDGE_PORT if port is None else port
    idle = IDLE_SECONDS if idle is None else idle
    return "\n".join([
        "#!/bin/sh",
        "stty -F /dev/ttyS3 115200 cs8 -cstopb -parenb -parodd -crtscts clocal cread -icrnl -ixon -ixoff -opost -isig -icanon -echo -echoe min 1 time 0",
        "[ -p /tmp/plcp_s2n ] || mkfifo /tmp/plcp_s2n",
        "[ -p /tmp/plcp_n2s ] || mkfifo /tmp/plcp_n2s",
        "cat /dev/ttyS3 > /tmp/plcp_s2n &",
        "cat /tmp/plcp_n2s > /dev/ttyS3 &",
        "exec 3>/tmp/plcp_n2s",
        "exec 4</tmp/plcp_s2n",
        "# watchdog: no client connected on the bridge port for %d s (the tool is gone) -> restore the gateway" % idle,
        "( i=0",
        "  while [ $i -lt %d ]; do" % max(1, idle // 5),
        "    sleep 5",
        '    if netstat -tn 2>/dev/null | grep -q ":%d .*ESTABLISHED"; then i=0; else i=$((i+1)); fi' % port,
        "  done",
        f"  sh {RESTORE_SH} ) &",
        "while true; do nc -l -p %d < /tmp/plcp_s2n > /tmp/plcp_n2s; sleep 1; done" % port,
    ])


def _write_cmd(path: str, text: str) -> str:
    """用 printf 把一段 shell 写到网关的 /tmp：每一行是一个单引号参数，所以脚本里不能有单引号。"""
    assert "'" not in text
    args = " ".join("'" + line + "'" for line in text.splitlines())
    return f"printf '%s\\n' {args} > {path}; echo wrote {path}:$?"


# ====================================================================== telnet
class TelnetSession:
    """够用的 telnet 客户端：登录 busybox 的 telnetd（走 /bin/login），逐条执行命令并取回输出。

    选项协商一律回绝（网关的 telnetd 不在乎）。回显的命令会被终端按 80 列折行，所以去掉换行以后再找命令的结尾。
    """

    IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240

    def __init__(self, host: str, user: str, password: str, port: int = TELNET_PORT, timeout: float = 15.0):
        self.host, self.user, self.password, self.port, self.timeout = host, user, password, port, timeout
        self.sock: socket.socket | None = None
        self._text = ""              # 收到并处理过的文本（\r\n、\r 都换成 \n）
        self._iac = b""              # 上一块数据末尾还没收全的 IAC 序列

    def connect(self):
        try:
            self.sock = socket.create_connection((self.host, self.port), timeout=8.0)
        except OSError as ex:
            raise GatewayError(f"连不上网关 {self.host} 的 telnet（{self.host}:{self.port}）: {ex}") from None
        self.sock.settimeout(0.2)

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _send_line(self, text: str):
        try:
            self.sock.sendall(text.encode() + b"\r\n")
        except OSError as ex:
            raise GatewayError(f"网关 {self.host} 的 telnet 连接断了（{ex}）") from None

    def _strip_iac(self, data: bytes) -> tuple[bytes, bytes]:
        """去掉 telnet 的 IAC 序列。返回 (数据, 末尾还没收全的 IAC 序列)。"""
        out, i, n, rest = bytearray(), 0, len(data), b""
        while i < n:
            if data[i] != self.IAC:
                j = data.find(self.IAC, i)
                if j < 0:
                    out += data[i:]
                    break
                out += data[i:j]
                i = j
                continue
            if i + 1 >= n:
                rest, i = data[i:], n
            elif data[i + 1] == self.IAC:
                out.append(self.IAC)
                i += 2
            elif data[i + 1] in (self.DO, self.DONT, self.WILL, self.WONT):
                if i + 2 >= n:
                    rest, i = data[i:], n
                    continue
                cmd, opt = data[i + 1], data[i + 2]
                if cmd == self.DO:
                    self.sock.sendall(bytes([self.IAC, self.WONT, opt]))
                elif cmd == self.WILL:            # 对方要替我们回显、不再发 Go Ahead：随它；别的都不要
                    self.sock.sendall(bytes([self.IAC, self.DO if opt in (1, 3) else self.DONT, opt]))
                i += 3
            elif data[i + 1] == self.SB:
                j = data.find(bytes([self.IAC, self.SE]), i + 2)
                if j < 0:
                    rest, i = data[i:], n
                else:
                    i = j + 2
            else:                                 # Go Ahead、NOP 之类：占两个字节
                i += 2
        return bytes(out), rest

    def _pump(self, wait: float):
        """读一块数据（最多等 wait 秒），去掉 telnet 协商后追加到 _text。"""
        self.sock.settimeout(max(0.05, min(0.5, wait)))
        try:
            data = self.sock.recv(4096)
            if data:
                payload, self._iac = self._strip_iac(self._iac + data)
        except socket.timeout:
            return
        except OSError as ex:
            raise GatewayError(f"网关 {self.host} 的 telnet 连接断了（{ex}）") from None
        if not data:
            raise GatewayError(f"网关 {self.host} 的 telnet 连接断了")
        if payload:
            text = payload.decode("utf-8", "replace")
            self._text += text.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")

    def expect(self, pattern: str, timeout: float, what: str) -> str:
        """一直读到文本匹配 pattern 为止，返回读到的全部文本。"""
        end = time.monotonic() + timeout
        while True:
            if re.search(pattern, self._text):
                return self._text
            left = end - time.monotonic()
            if left <= 0:
                raise GatewayError(f"登录网关 {self.host} 失败：等不到{what}（{self.host}:{self.port}）")
            self._pump(left)

    def login(self):
        self._text = ""
        text = self.expect(r"login: ?$|[#$>] $", self.timeout, "登录提示")
        if not re.search(r"[#$>] $", text):          # 已经是 shell 提示符的不用登录
            self._send_line(self.user)
            self._text = ""                          # 只看发出用户名以后新收到的
            self.expect(r"[Pp]assword: ?$", self.timeout, "密码提示")
            self._send_line(self.password)
            self._text = ""                          # 同上：否则上一行 Password: 会被当成“密码错了又问一遍”
            text = self.expect(r"ncorrect|failed|[Pp]assword: ?$|login: ?$|[#$>] $", self.timeout, "登录结果")
            if not re.search(r"[#$>] $", text):
                raise GatewayError(f"登录网关 {self.host} 失败：用户名 {self.user} 或密码不对")
        self._text = ""

    def _output(self) -> tuple[int | None, str]:
        """命令结束了吗？结束返回 (退出码, 输出)。输出不含回显的命令、结束标记和后面的提示符。"""
        flat, index = "", []                           # 去掉换行的文本，以及每个字符在 _text 里的位置
        for i, ch in enumerate(self._text):
            if ch not in "\r\n":
                flat += ch
                index.append(i)
        m = re.search(r"__PLCP__:(\d+)", flat)
        if not m:
            return None, ""
        start = 0
        k = flat.find('__PLC""P__')                    # 回显的命令（里面带引号，不会和结束标记混）
        if k >= 0:
            eol = self._text.find("\n", index[k + len('__PLC""P__:$?') - 1])
            if eol >= 0:
                start = eol + 1
        return int(m.group(1)), self._text[start:index[m.start()]]

    def run(self, cmd: str, timeout: float | None = None) -> tuple[int, str]:
        """执行一条命令，等它结束。返回 (退出码, 输出)。"""
        self._text = ""
        self._send_line(cmd + ' ; echo "__PLC""P__:$?"')
        end = time.monotonic() + (self.timeout if timeout is None else timeout)
        while True:
            rc, out = self._output()
            if rc is not None:
                return rc, out
            left = end - time.monotonic()
            if left <= 0:
                raise GatewayError(f"网关 {self.host} 上的命令没有结束： {cmd[:50]}")
            self._pump(left)


# ====================================================================== 接管 / 恢复
class Gateway:
    """一台 PLC 网关的串口接管：start() 把它的串口中转成 TCP，restore() 恢复它原来的程序。

    on_status(text) 用来报告进度，可能在后台线程里调用。密码只留在这个对象里，不写任何文件。
    """

    def __init__(self, host: str, user: str = GW_USER, password: str = "", on_status=None,
                 telnet_port: int | None = None, bridge_port: int | None = None):
        self.host, self.user, self.password = host, user or GW_USER, password
        self.telnet_port = TELNET_PORT if telnet_port is None else telnet_port
        self.bridge_port = BRIDGE_PORT if bridge_port is None else bridge_port
        self.on_status = on_status
        self.taken_over = False
        self._restore_thread: threading.Thread | None = None

    def _say(self, text: str):
        if self.on_status:
            self.on_status(text)

    @contextlib.contextmanager
    def _session(self):
        t = TelnetSession(self.host, self.user, self.password, self.telnet_port)
        try:
            t.connect()
            yield t
        finally:
            t.close()

    def listening(self) -> bool:
        return bridge_listening(self.host, self.bridge_port)

    def start(self):
        """登录网关，停掉 monitor 和 plcp_run，把 /dev/ttyS3 中转到 bridge_port。

        登录不上时网关没有任何改动；之后的哪一步出了问题，都先尽量把网关恢复原样再报错。
        """
        if not self.password:
            raise GatewayError(f"没有网关 {self.host} 的 telnet 密码，不能接管它的串口")
        self._say(f"网关 {self.host} 上没有中转，正在登录它（telnet {self.host}:{self.telnet_port}）…")
        with self._session() as t:
            t.login()
            try:
                self._take_over(t)
            except GatewayError as ex:
                self._say(f"接管网关 {self.host} 没有成功（{ex}），正在把它恢复原样…")
                try:
                    self.restore()
                except GatewayError as again:
                    raise GatewayError(f"{ex}；恢复网关也没有成功：{again}") from None
                raise
        self.taken_over = True
        self._say(f"已接管网关 {self.host}：它的串口现在中转在 {self.host}:{self.bridge_port}。接管期间网关不连云端，断开后自动恢复")

    def _take_over(self, t: TelnetSession):
        port = self.bridge_port
        t.run(_write_cmd(RESTORE_SH, restore_script(port)))
        t.run(f"[ -e {RESTORE_SH} ] && sh {RESTORE_SH}; echo clean:$?")      # 上次没收尾的中转、兜底定时器先清掉
        t.run(_write_cmd(BRIDGE_SH, bridge_script(port)))
        # 兜底：后面哪一步没走完（本工具崩溃、网线断了），DEADMAN_SECONDS 秒后网关自己恢复。中转确认可用以后取消
        t.run(f'sh -c \'nohup sh -c "sleep {DEADMAN_SECONDS}; sh {RESTORE_SH}" >/dev/null 2>&1 & echo $! > {DEADMAN_PID}\'; '
              "echo deadman-started:$?")
        self._say(f"正在停掉网关 {self.host} 上的 monitor 和 plcp_run…")
        rc, out = t.run("killall monitor; sleep 1; killall plcp_run; sleep 2; pidof plcp_run && killall -9 plcp_run; sleep 1; "
                        'echo left:"$(pidof plcp_run)"')
        if out.strip().splitlines()[-1:] != ["left:"]:
            raise GatewayError(f"网关 {self.host} 上的 plcp_run 没有停掉")
        t.run(f"sh -c 'nohup sh {BRIDGE_SH} >/dev/null 2>&1 </dev/null &'; sleep 1; echo bridge-started:$?")
        rc, out = t.run(f"netstat -tln 2>/dev/null | grep -c ':{port} '")
        if out.strip() in ("", "0"):
            raise GatewayError(f"网关 {self.host} 上的中转没有起来（{self.host}:{port} 没有监听）")
        t.run(f'kill "$(cat {DEADMAN_PID} 2>/dev/null)" 2>/dev/null; rm -f {DEADMAN_PID}; echo deadman-cancelled:$?')

    def restore(self):
        """把网关恢复原样：关中转、看门狗和兜底定时器，重新拉起 plcp_run 和 monitor（与 Start.sh 相同）。可以重复执行。"""
        self._say(f"正在恢复网关 {self.host}（重新启动 plcp_run 和 monitor）…")
        with self._session() as t:
            t.login()
            t.run(f"[ -e {RESTORE_SH} ] && sh {RESTORE_SH}; echo restore:$?")
            t.run(f"rm -f {BRIDGE_SH} {RESTORE_SH} /tmp/plcp_s2n /tmp/plcp_n2s {DEADMAN_PID}; echo cleanup:$?")
            t.run("sleep 1")
            rc, out = t.run('echo plcp_run:"$(pidof plcp_run)" monitor:"$(pidof monitor)"')
            if not re.search(r"plcp_run:\d+", out) or not re.search(r"monitor:\d+", out):
                raise GatewayError(f"网关 {self.host} 恢复后 plcp_run / monitor 没有在运行")
        self.taken_over = False
        self._say(f"网关 {self.host} 已恢复：plcp_run 和 monitor 重新在运行")

    def restore_async(self) -> threading.Thread:
        """在后台线程里恢复，断开连接的调用方不用等。线程不是 daemon：程序退出时会等它做完（最多十几秒）。"""
        if self._restore_thread is not None and self._restore_thread.is_alive():
            return self._restore_thread

        def worker():
            try:
                self.restore()
            except GatewayError as ex:
                self._say(f"{ex}。网关上的看门狗会在中转上约 {IDLE_SECONDS // 60} 分钟没有客户端时自行恢复")

        self._restore_thread = threading.Thread(target=worker, daemon=False, name="plcp-gw-restore")
        self._restore_thread.start()
        return self._restore_thread
