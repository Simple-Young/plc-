"""串口链路：监控记录分帧、8 字节前导同步、请求-应答匹配。

串口上有两种数据：

1. 监控记录。设备处于监控模式时，把电力线上每一步收发都转发出来，一条记录的格式是

       BF 58 3A 64 | len（大端 u16）| 网络信息 59 字节 | 记录头 17 字节 | 前导 8 字节 | Uapps 报文

   len = 76 + 8 + 报文长度，整条记录 6 + len 字节。格式取自厂商监控软件的读取函数，并用它的 5 份日志
   （17238 条记录）和本机抓包逐条核对过。同一帧每被一个节点转发一次就有一条记录，只有"网络信息"里的
   上一跳地址不同。因为带长度，记录可以在最后一个字节到达时立即切出，不依赖空闲间隔。
2. 不带记录的报文。设备应答自己串口上的请求（以及未进监控模式时的所有收发）时只发"前导 + 报文"，没有
   长度字段：收到下一条记录 / 前导，或线路空闲超过 idle_gap 才算结束。监控器转发时常在中途停顿
   十几到 200 ms，所以 idle_gap 默认 300 ms；本地查询的应答一次到位、约 30 ms 返回，改用 fast_gap（50 ms）。

厂商软件还认两种块：BF 58 3A 74（固定 14 字节）和 BF 58 3A 84（带长度前缀的报文），日志里没有出现过；
这里按长度跳过并作为无前导数据送出。块内 [6:8]、[8]、[35]、[37] 和记录头第 2 字节的含义没有确认，
原样保留在 MonitorInfo 里，界面上标注为“未确认”。

链路除了串口（pyserial）和蓝牙（BleSerial），还可以是 TCP（TcpSerial）：PLC 网关上的串口被它的主程序占着，
在网关上用 nc 把串口中转成 TCP 之后，本工具连过去收发，字节流和直连串口完全一样。
"""
from __future__ import annotations

import logging
import re
import socket
import threading
import time
from dataclasses import dataclass, field

import serial

from . import uapps

log = logging.getLogger("plcp.transport")

FAST_GAP = 0.05
RECORD_TIMEOUT = 2.0       # 一条记录等了这么久还没收齐就按损坏处理（设备中途停顿实测 40～200 ms，留足余量）
RECORD_HEADER_LEN = 17     # 记录头：路由总跳数、剩余跳数、01 + 报文头和 token + 00 填充 + 载荷长度（大端 u16）
MAGIC_INFO = b"\xbf\x58\x3a\x64"        # 监控记录
MAGIC_STAT = b"\xbf\x58\x3a\x74"        # 状态块，固定 14 字节
MAGIC_FRAME = b"\xbf\x58\x3a\x84"       # 只带长度前缀的报文
INFO_LEN = 59                          # 网络信息：魔数和长度之后、记录头之前
INFO_PREFIX = 6 + INFO_LEN             # 65：网络信息结束
HEADER_AT = INFO_PREFIX                 # 65：记录头起始
BODY_AT = HEADER_AT + RECORD_HEADER_LEN    # 82：载荷（前导 + 报文）起始
MIN_INFO_LEN = RECORD_HEADER_LEN + len(uapps.PREAMBLE)     # 84：报文至少 1 字节，这里只要求放得下记录头和前导
MAX_LEN = 4096
MAC_LEN = 6
_ANCHORS = ((MAGIC_INFO, "info"), (MAGIC_STAT, "stat"), (MAGIC_FRAME, "frame"), (uapps.PREAMBLE, "pre"))


def mac_str(data: bytes) -> str:
    return data.hex().upper()


@dataclass
class MonitorInfo:
    """监控记录里的电力线网络信息（魔数和长度之后的 59 字节）以及记录头。偏移相对整条记录。

    字段名取自厂商监控软件（宽带载波协议监控）列表的列名，列与偏移的对应关系是从它的行填充函数里读出来的。
    日志里恒定不变的几个值（数据帧类型、路由模式、路由总跳数、地址类型）除了列名没有别的依据。
    """
    seq: int               # [10:12] 帧序号（大端）：同一帧各跳相同；重新发送（重传）会换新序号
    last_hop: bytes        # [12:18] 上一跳地址：发出这一步的节点
    hop_type: int          # [18]    上一跳地址类型（日志里恒为 00）
    source: bytes          # [19:25] 源地址
    src_type: int          # [25]    源地址类型（日志里恒为 00）
    dest: bytes            # [26:32] 目的地址
    dest_type: int         # [32]    目的地址类型：00 单播，01 广播（目的地址 FF 03 00 00 00 00）
    route_mode: int        # [33]    路由模式（日志里恒为 02）
    domain: int            # [6:8]   网络域标识（大端）
    signal: int            # [8]     信号强度：取值 06~1F，本机发出的恒为 1E
    frame_type: int        # [9]     数据帧类型（日志里恒为 00）
    level_tx: int          # [35]    厂商列表里没有这一列：高低调各一半（55 / 44 / 33 …），数值等于剩余跳数
    node37: int            # [37]    厂商列表里没有这一列：按转发节点取值（00 / 88 / BB …），同样高低调各一半
    hops_total: int        # 记录头 [65] 路由总跳数（日志里恒为 5）
    hops_left: int         # 记录头 [66] 剩余跳数：05 = 源节点自己发出或直接收到，04 / 03 = 经代理节点转发
    record_header: bytes   # 记录头 17 字节原样

    @classmethod
    def parse(cls, rec: bytes) -> "MonitorInfo | None":
        if len(rec) < BODY_AT:
            return None
        return cls(
            seq=int.from_bytes(rec[10:12], "big"), last_hop=bytes(rec[12:18]), hop_type=rec[18],
            source=bytes(rec[19:25]), src_type=rec[25], dest=bytes(rec[26:32]), dest_type=rec[32],
            route_mode=rec[33], domain=int.from_bytes(rec[6:8], "big"), signal=rec[8], frame_type=rec[9],
            level_tx=rec[35], node37=rec[37], hops_total=rec[HEADER_AT], hops_left=rec[HEADER_AT + 1],
            record_header=bytes(rec[HEADER_AT:BODY_AT]))

    @property
    def relayed(self) -> bool:
        """这一步由中间节点转发（上一跳不是源地址）。"""
        return self.last_hop != self.source

    def broadcast(self) -> bool:
        return self.dest_type == 1

    def route(self) -> str:
        """一行式的路由：源 → 上一跳 → 目的。"""
        hop = mac_str(self.last_hop)
        if self.relayed:
            hop += "（转发）"
        return f"{mac_str(self.source)} → {hop} → {mac_str(self.dest)}"


class Frame:
    """一段已同步的串口数据：原始字节 + 解析后的 Uapps 报文（或解析错误）。"""
    __slots__ = ("raw", "msg", "error", "timestamp", "noise", "record_header", "continuation", "monitor")

    def __init__(self, raw: bytes, timestamp: float | None = None, noise: bool = False,
                 record_header: bytes | None = None, continuation: bool = False, monitor: MonitorInfo | None = None):
        self.raw = raw
        self.timestamp = time.monotonic() if timestamp is None else timestamp   # 最后一个字节的到达时刻
        self.noise = noise                      # True = 不带前导的数据（续段 / 杂散字节 / 状态块）
        self.continuation = continuation        # True = 紧跟在上一帧之后到达，多半是上一帧的后半截
        self.record_header = record_header      # 监控记录里的记录头
        self.monitor = monitor                  # 监控记录里的网络信息
        self.msg = None
        self.error = None
        if noise:
            self.error = "非帧数据（未找到前导）"
            return
        body = raw[len(uapps.PREAMBLE):]
        try:
            self.msg = uapps.UappsMessage.decode(body)
        except (uapps.UappsError, IndexError) as ex:
            self.error = f"解析失败: {ex}"

    @property
    def key(self):
        return (self.msg.token, self.msg.msg_id) if self.msg else None

    def rtt_ms(self, sent_at: float) -> float:
        return (self.timestamp - sent_at) * 1000.0


@dataclass
class _Pending:
    sent_at: float = 0.0
    collect_all: bool = False
    fast: bool = False            # 本地查询：应答一次到位，用较短的空闲间隔判定结束
    done: bool = False
    frames: list = field(default_factory=list)


def list_ports():
    """返回 [(device, 描述)]，按设备名排序。"""
    from serial.tools import list_ports as _lp
    return sorted((p.device, f"{p.description} ({p.hwid})" if p.hwid else str(p.description))
                  for p in _lp.comports())


def _partial_tail(buf: bytearray) -> int:
    """buf 末尾有多少字节可能是"下一个前导或魔数的开头"。"""
    for k in range(min(8, len(buf)), 0, -1):
        tail = bytes(buf[-k:])
        if any(pat.startswith(tail) for pat, _ in _ANCHORS):
            return k
    return 0


def _token_length(body: bytes) -> int:
    """报文头 byte0 里的 token 长度；非法或数据不足时返回 -1。"""
    if not body or body[0] >> 6 != uapps.UAPPS_VERSION or (body[0] & 0x0F) > 8:
        return -1
    return body[0] & 0x0F


def _frame_key(body: bytes):
    """只看报文头，取出 (token, msg_id)；数据不足时返回 None。"""
    tkl = _token_length(body)
    if tkl < 0 or len(body) < 4 + tkl:
        return None
    return bytes(body[4:4 + tkl]), int.from_bytes(body[2:4], "little")


def is_local_rsl(rsl: str | None) -> bool:
    """RSL 不带节点地址（如 @0/2）表示查询监控器自身。"""
    try:
        return not uapps.RSL.parse(rsl or "").noda
    except uapps.UappsError:
        return False


class StreamParser:
    """把串口字节流切成 Frame，不碰串口，便于离线回放。

    feed(data, now) 返回这次切出的帧；之后在线路空闲时用 flush(now) 再问一次，把等待结束的无记录报文
    切出来。is_fast(key) 为 True 时，这条无记录报文按 fast_gap 判定结束（本地查询的应答）。
    """

    def __init__(self, idle_gap: float = 0.30, fast_gap: float = FAST_GAP, is_fast=None,
                 record_timeout: float = RECORD_TIMEOUT):
        self.idle_gap = idle_gap
        self.fast_gap = fast_gap
        self.record_timeout = record_timeout
        self.is_fast = is_fast or (lambda key: False)
        self.buf = bytearray()
        self.last_rx = 0.0
        self.last_emit: float | None = None
        self._fast = False         # 当前无记录报文是否走快速判定

    # ------------------------------------------------------------ 对外
    def feed(self, data: bytes, now: float) -> list[Frame]:
        if data:
            self.buf += data
            self.last_rx = now
        return self._parse(now)

    def flush(self, now: float) -> list[Frame]:
        """线路已经空闲：把没凑齐的数据按杂散送出。"""
        return self._parse(now)

    @property
    def pending(self) -> bool:
        return bool(self.buf)

    # ------------------------------------------------------------ 内部
    def _first_anchor(self, start: int = 0):
        best = None
        for pat, kind in _ANCHORS:
            i = self.buf.find(pat, start)
            if i >= 0 and (best is None or i < best[0]):
                best = (i, kind)
        return best

    def _record_size(self, i: int, kind: str):
        """buf[i:] 以块魔数开头。返回 (总长, 状态)，状态为 ok / wait / bad。"""
        if len(self.buf) < i + 6:
            return 0, "wait"
        ln = int.from_bytes(self.buf[i + 4:i + 6], "big")
        if kind == "stat":
            return (14, "ok") if ln == 8 else (14, "bad")
        if kind == "frame":
            return (6 + ln, "ok") if 1 <= ln <= MAX_LEN else (6 + ln, "bad")
        if not MIN_INFO_LEN <= ln <= MAX_LEN:
            return 6 + ln, "bad"
        if len(self.buf) >= i + BODY_AT + len(uapps.PREAMBLE):
            # 载荷必须以前导开头：长度字段和这个位置对不上就是坏记录
            if self.buf[i + BODY_AT:i + BODY_AT + len(uapps.PREAMBLE)] != uapps.PREAMBLE:
                return 6 + ln, "bad"
        return 6 + ln, "ok"

    def _emit_loose(self, end: int) -> list[Frame]:
        if end <= 0:
            return []
        data = bytes(self.buf[:end])
        del self.buf[:end]
        cont = self.last_emit is not None and self.last_rx - self.last_emit < 1.0
        return self._out([Frame(data, self.last_rx, noise=True, continuation=cont)])

    def _out(self, frames: list[Frame]) -> list[Frame]:
        if frames:
            self.last_emit = frames[-1].timestamp
        return frames

    def _gap(self) -> float:
        return self.fast_gap if self._fast else self.idle_gap

    def _parse(self, now: float) -> list[Frame]:
        out: list[Frame] = []
        idle = now - self.last_rx
        self._fast = False
        while self.buf:
            hit = self._first_anchor()
            if hit is None:
                # 没有任何锚点：空闲后作为续段 / 杂散字节送出，只保留末尾可能是半个锚点的字节
                if idle >= self._gap():
                    out += self._emit_loose(len(self.buf) - _partial_tail(self.buf))
                break
            at, kind = hit
            if at > 0:
                # 锚点之前的数据没有前导，直接送出（记录头现在包含在记录里，前导之前不该再有东西）
                out += self._emit_loose(at)
                continue

            if kind != "pre":
                total, state = self._record_size(0, kind)
                if state == "wait":
                    break
                if state == "bad":
                    out += self._emit_loose(len(MAGIC_INFO))      # 丢掉魔数，从下一个字节重新找
                    continue
                if len(self.buf) < total:
                    if idle >= self.record_timeout:      # 等不到剩余字节：按损坏处理
                        out += self._emit_loose(len(self.buf) - _partial_tail(self.buf))
                    break
                rec = bytes(self.buf[:total])
                del self.buf[:total]
                out += self._out([self._make_record(rec, kind, self.last_rx)])
                continue

            # 以 8 字节前导开头：不带记录的报文
            if len(self.buf) < len(uapps.PREAMBLE) + 1:
                break
            key = _frame_key(bytes(self.buf[len(uapps.PREAMBLE):]))
            self._fast = key is not None and self.is_fast(key)
            end = self._bare_end(idle)
            if end is not None:
                out += self._out([self._make_bare(end)])
            elif idle >= self._gap():
                out += self._out([self._make_bare(len(self.buf))])
            else:
                break
        return out

    def _bare_end(self, idle: float):
        """当前无记录报文的结束位置：下一个锚点处。数据不够判断时返回 None。"""
        hit = self._first_anchor(len(uapps.PREAMBLE))
        if hit is None:
            return None
        at, kind = hit
        if kind == "pre":
            # 下一个前导：等它的报文头到齐再切，免得把载荷里的前导字节当成帧边界
            tkl = _token_length(bytes(self.buf[at + len(uapps.PREAMBLE):at + len(uapps.PREAMBLE) + 1]))
            if tkl >= 0 and len(self.buf) >= at + len(uapps.PREAMBLE) + 4 + tkl:
                return at
            return at if idle >= self.idle_gap else None
        total, state = self._record_size(at, kind)
        if state != "ok":
            return None                  # 载荷里碰巧出现的魔数（bad），或者字节还没到齐（wait）
        if len(self.buf) >= at + total or idle >= self.idle_gap:
            return at
        if kind == "info" and len(self.buf) >= at + BODY_AT + len(uapps.PREAMBLE):
            return at                    # 记录还没收完，但长度已与载荷开头的前导对上
        return None

    def _make_bare(self, end: int) -> Frame:
        frame = Frame(bytes(self.buf[:end]), self.last_rx)
        del self.buf[:end]
        return frame

    def _make_record(self, rec: bytes, kind: str, ts: float) -> Frame:
        if kind == "info":
            return Frame(rec[BODY_AT:], ts, record_header=rec[HEADER_AT:BODY_AT], monitor=MonitorInfo.parse(rec))
        if kind == "frame":
            return Frame(uapps.PREAMBLE + rec[6:], ts)
        frame = Frame(rec, ts, noise=True)
        frame.error = "状态块（BF 58 3A 74，14 字节，含义未知）"
        return frame


TCP_TARGET = re.compile(r"^(?:tcp://)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+):(\d{1,5})$")


def tcp_target(text: str) -> tuple[str, int] | None:
    """“地址:端口”或“tcp://地址:端口”（如 192.168.77.37:9000）→ (地址, 端口)；不是这种写法返回 None。"""
    m = TCP_TARGET.match(text.strip())
    if not m or not 1 <= int(m.group(2)) <= 65535:
        return None
    host = m.group(1).strip("[]")
    return (host, int(m.group(2))) if host else None


NO_BRIDGE = ("网关上没有开中转（连接被拒绝）。界面的“网关 TCP”和命令行的 --tcp 会带着网关的 telnet 账号自动接管；"
             "手工做法见 README“通过 PLC 网关连接”")


class TcpSerial:
    """网关中转出来的 TCP 链路。对外和 pyserial 的串口对象一样：read / write / flush / close / is_open。

    连接由对端（网关上的 nc）接受，断开后对端要重新监听，所以这里不做自动重连：掉线由读线程照常报出来。
    """

    def __init__(self, host: str, port: int, timeout: float = 0.02):
        self.host, self.port = host, port
        self.address = f"{host}:{port}"     # 与界面上填的写法一致，用来判断“这条连接是不是连着这台网关”
        self.timeout = timeout              # read() 最多等这么久，与串口的读超时一致
        self._sock: socket.socket | None = None

    @property
    def is_open(self) -> bool:
        return self._sock is not None

    def open(self, timeout: float = 5.0):
        try:
            sock = socket.create_connection((self.host, self.port), timeout=timeout)
        except ConnectionRefusedError:
            # 对端直接回绝：地址是通的，只是这个端口上没有程序在监听（网关恢复常态以后中转就没了）
            raise ConnectionRefusedError(NO_BRIDGE) from None
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)     # 指令帧很小，不等 Nagle 攒包
        sock.settimeout(self.timeout)
        self._sock = sock

    def read(self, size: int = 4096) -> bytes:
        sock = self._sock
        if sock is None:
            raise OSError("TCP 链路未连接")
        try:
            data = sock.recv(size)
        except socket.timeout:
            return b""                    # 与串口一致：超时返回空，由分帧器按空闲间隔切帧
        if not data:                      # 对端关了连接（nc 退出、网关断电、网线拔了之后内核发现）
            raise OSError("连接被对端关闭")
        return data

    def write(self, data: bytes):
        if self._sock is None:
            raise OSError("TCP 链路未连接")
        self._sock.sendall(data)

    def flush(self):
        pass

    def reset_input_buffer(self):
        """丢掉链路里已经积压的字节（中转在连上之前就把串口上的数据往管道里写，可能积了半帧）。"""
        sock = self._sock
        if sock is None:
            return
        sock.setblocking(False)
        try:
            while True:
                if not sock.recv(65536):
                    break
        except (BlockingIOError, InterruptedError):
            pass
        finally:
            sock.settimeout(self.timeout)

    def close(self):
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)     # 把还在 recv() 里等的读线程叫醒
            except OSError:
                pass
            sock.close()


class PlcpSerial:
    """到监控器的链路：串口（pyserial）、蓝牙（BleSerial）或网关中转（TcpSerial）。收发、分帧、请求-应答匹配三种完全一样。"""

    def __init__(self, on_frame=None, on_tx=None, on_error=None, idle_gap: float = 0.30,
                 fast_gap: float = FAST_GAP, on_status=None, on_connected=None, on_closed=None):
        self.on_frame = on_frame      # 回调 (Frame)，在读线程中执行
        self.on_tx = on_tx            # 回调 (raw, msg_or_None)，在发送线程中执行
        self.on_error = on_error      # 回调 (str)，在读线程中执行
        self.on_status = on_status    # 回调 (str)，蓝牙连接过程中的进度提示，在读线程中执行
        self.on_connected = on_connected  # 回调 ()，蓝牙连上之后，在读线程中执行
        self.on_closed = on_closed    # 回调 ()，连接意外断开（读线程因此退出）时，在读线程中执行
        self.idle_gap = idle_gap
        self.fast_gap = fast_gap
        self.ser = None               # 当前的串口对象：pyserial 的 Serial、蓝牙的 BleSerial 或网关的 TcpSerial
        self.ble = None               # 当前链路是蓝牙时为 BleSerial，否则 None
        self.tcp = None               # 当前链路是网关中转时为 TcpSerial，否则 None
        self._gateway = None          # 这条链路是本工具接管网关以后连上的：断开时要把网关恢复（gateway.Gateway）
        self.last_gateway = None      # 最近一次由本工具接管的网关，只为断开时提示用
        self._cond = threading.Condition()
        self._pending: dict = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._tok = 0
        self.tx_frames = 0
        self.rx_frames = 0
        self.timeouts = 0
        self._enter_monitor = False   # 连上后进入监控模式、断开前退出（与厂商上位机相同）
        self._exit_until = 0.0        # 退出监控模式之后，读线程再跑到这个时刻为止，好把应答收进来
        self._dead = False            # 读线程因为链路出错而退出
        self._ble_ready = threading.Event()
        self._ble_error: str | None = None

    # ------------------------------------------------------------ 打开 / 关闭
    @property
    def is_open(self) -> bool:
        return self.ser is not None and self.ser.is_open and not self._dead

    @property
    def is_ble(self) -> bool:
        return self.ble is not None

    @property
    def is_tcp(self) -> bool:
        return self.tcp is not None

    @property
    def gateway(self):
        """这条链路连着的网关是不是本工具接管的（gateway.Gateway）；不是就返回 None。"""
        return self._gateway

    @property
    def enters_monitor(self) -> bool:
        """这条链路连上后会进入监控模式、断开前退出。"""
        return self._enter_monitor

    def open(self, port: str, baud: int = 115200, bytesize: int = serial.EIGHTBITS,
             parity: str = serial.PARITY_NONE, stopbits: float = serial.STOPBITS_ONE,
             dtr: bool = False, rts: bool = False, enter_monitor: bool = False, gateway=None):
        """打开串口。port 是蓝牙地址（F1:F2:1A:65:34:10）时改为连接蓝牙监控器，并等到连上或失败；
        是“地址:端口”（或 tcp://地址:端口）时改为连接网关中转出来的 TCP 链路，见 open_tcp()。

        dtr / rts 默认不置位：厂商工具只设置波特率/数据位/校验/停止位，从不驱动 DTR/RTS
        （Windows 打开串口的默认状态），这里保持一致，以免板上若接有复位/下载电路时出问题。
        enter_monitor=True：连上后发“进入监控模式”，close() 时先发“退出监控模式”。
        """
        from . import bluetooth
        if bluetooth.is_address(port):
            self.open_ble(port, enter_monitor=enter_monitor)
            return
        target = tcp_target(port)
        if target:
            self.open_tcp(*target, enter_monitor=enter_monitor, gateway=gateway)
            return
        if self.is_open or (self._thread is not None and self._thread.is_alive()):
            raise RuntimeError("已经连接" if self.is_open else "正在连接蓝牙，请稍候")
        s = serial.Serial()
        s.port, s.baudrate, s.bytesize, s.parity, s.stopbits = port, baud, bytesize, parity, stopbits
        s.timeout, s.write_timeout = 0.02, 1.0
        s.dtr, s.rts = dtr, rts          # 在 open 之前设置：pyserial 默认会置位两条线
        s.open()
        s.reset_input_buffer()
        time.sleep(0.05)                 # 芯片里积压的旧数据（串口关闭期间收到的）送到后再清一次
        s.reset_input_buffer()
        self.ble, self.tcp = None, None
        self.ser = s
        self._enter_monitor = bool(enter_monitor)
        self._start_reader(s)
        if enter_monitor:
            self._enter_monitor_mode()

    def open_ble(self, address: str, enter_monitor: bool = False, wait: bool = True, timeout: float = 40.0):
        """连接蓝牙监控器。连接要几秒钟，在读线程里做。

        wait=True（命令行用）：一直等到连上，失败抛 RuntimeError。
        wait=False（界面用）：马上返回，结果通过 on_connected / on_error 回调报告。
        """
        from .bluetooth import BleSerial
        if self.is_open or (self._thread is not None and self._thread.is_alive()):
            raise RuntimeError("已经连接")
        port = BleSerial(address, on_status=self.on_status)
        self.ser, self.ble, self.tcp = None, port, None
        self._enter_monitor = bool(enter_monitor)
        self._dead = False
        self._ble_error = None
        self._ble_ready.clear()
        self._stop.clear()
        self._exit_until = 0.0
        self._thread = threading.Thread(target=self._ble_reader, args=(port,), name="plcp-ble", daemon=True)
        self._thread.start()
        if wait:
            if not self._ble_ready.wait(timeout):
                self.close()
                raise RuntimeError(f"连接 {port.address} 超时")
            if self._ble_error:
                self.ble, self._thread = None, None
                raise RuntimeError(self._ble_error)

    def open_tcp(self, host: str, port: int, enter_monitor: bool = False, timeout: float = 5.0, gateway=None):
        """连接网关中转出来的 TCP 链路（网关上停掉占用串口的程序以后，用 nc 把串口中转成 TCP）。

        连不上抛 OSError（超时等），由调用方提示。串口参数（波特率等）是网关那边 stty 设好的，这里不用管。
        gateway 是 gateway.Gateway（带着网关的 telnet 账号）时：网关上还没有中转就由它登录网关去搭，要几秒钟；
        这条链路断开（close()）时再由它把网关恢复原样。
        """
        if self.is_open or (self._thread is not None and self._thread.is_alive()):
            raise RuntimeError("已经连接")
        link = TcpSerial(host, port)
        try:
            link.open(timeout)
        except ConnectionRefusedError:
            if gateway is None:
                raise
            if port != gateway.bridge_port:
                raise ConnectionRefusedError(f"{host}:{port} 上没有中转在监听。本工具接管网关时中转固定在 "
                                             f"{gateway.bridge_port} 端口，地址请填 {host}:{gateway.bridge_port}") from None
            if gateway.on_status is None:
                gateway.on_status = self.on_status
            gateway.start()
            link.open(timeout)
            self._gateway = self.last_gateway = gateway
        link.reset_input_buffer()
        self.ble, self.tcp, self.ser = None, link, link
        self._enter_monitor = bool(enter_monitor)
        self._start_reader(link)
        if enter_monitor:
            self._enter_monitor_mode()

    def close(self):
        if self._enter_monitor and self.is_open:
            self._leave_monitor_mode()
        self._stop.set()
        with self._cond:
            for p in self._pending.values():
                p.done = True
            self._cond.notify_all()
        port, self.ser, self.ble = self.ser, None, None
        thread, self._thread = self._thread, None
        if port is not None and hasattr(port, "wakeup_safe"):
            port.wakeup_safe()           # 把阻塞在 read() 里的蓝牙读线程叫醒
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=5.0 if hasattr(port, "shutdown") else 1.0)
        if port is not None:
            try:
                port.close()             # 串口：关闭；蓝牙：读线程已经收尾，这里只是兜底
            except (serial.SerialException, OSError):
                pass
        gw, self._gateway = self._gateway, None
        if gw is not None:               # 网关是本工具接管的：把 plcp_run 和 monitor 拉回来（在后台做）
            gw.restore_async()

    def _enter_monitor_mode(self):
        """与厂商上位机相同的一条命令：PUT @0/11/1、载荷 01 00，监控器开始把电力线上的收发转发过来。应答由读线程照常收。"""
        from .presets import monitor_switch
        if self.on_status:
            self.on_status("已发送“进入监控模式”（PUT @0/11/1，载荷 01 00）")
        self.send(monitor_switch(True))

    def _leave_monitor_mode(self):
        """断开前退出监控模式（载荷 00 00）。发不出去就算了，照常断开。"""
        from .presets import monitor_switch
        try:
            self.send(monitor_switch(False))
            self._exit_until = time.monotonic() + 0.8
            if self.on_status:
                self.on_status("已发送“退出监控模式”（PUT @0/11/1，载荷 00 00），等它的应答…")
        except (OSError, RuntimeError):
            self._exit_until = 0.0

    # ------------------------------------------------------------ 发送
    def next_token(self) -> bytes:
        """与厂商工具一致的 token：00 + 递增计数。设备对 token 内容没有要求，应答原样带回。"""
        self._tok = (self._tok + 1) & 0xFF
        return bytes([0x00, self._tok])

    def send(self, msg: uapps.UappsMessage | None = None, raw: bytes | None = None,
             add_preamble: bool = True) -> tuple[bytes, uapps.UappsMessage | None]:
        """发送一帧。raw 为不含前导的原始报文字节。"""
        if not self.is_open:
            raise RuntimeError("蓝牙尚未连上" if self.ble is not None else
                               "网关 TCP 未连接" if self.tcp is not None else "串口未打开")
        if raw is None:
            raw = msg.encode() if msg is not None else b""
        data = (uapps.PREAMBLE if add_preamble else b"") + raw
        self.ser.write(data)
        self.ser.flush()
        self.tx_frames += 1
        if self.on_tx:
            parsed = msg
            if parsed is None and add_preamble and data.startswith(uapps.PREAMBLE):
                try:
                    parsed = uapps.UappsMessage.decode(raw)
                except (uapps.UappsError, IndexError):
                    parsed = None
            self.on_tx(data, parsed)
        return data, msg

    def request(self, msg: uapps.UappsMessage, timeout: float = 2.0, collect_all: bool = False) -> list[Frame]:
        """发送请求并等待应答。返回匹配 (token, msg_id) 的应答帧列表，超时则可能为空。

        collect_all=True 时一直等到超时，用于广播搜索等需要收集全部应答的场景。
        """
        key = (msg.token, msg.msg_id)
        with self._cond:
            if key in self._pending:
                raise RuntimeError("重复的请求标识")
            p = _Pending(collect_all=collect_all, fast=(not collect_all and msg.type == uapps.MsgType.CON
                                                        and is_local_rsl(msg.rsl)))
            self._pending[key] = p
        deadline = time.monotonic() + timeout
        try:
            p.sent_at = time.monotonic()
            self.send(msg)
            with self._cond:
                while not p.done:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        break
                    self._cond.wait(left)
        finally:
            with self._cond:
                self._pending.pop(key, None)
                frames = list(p.frames)
        if not frames:
            self.timeouts += 1
        return frames

    # ------------------------------------------------------------ 读取
    def _is_fast(self, key) -> bool:
        with self._cond:
            p = self._pending.get(key)
            return p is not None and p.fast and not p.done

    def _start_reader(self, port):
        self._stop.clear()
        self._dead = False
        self._exit_until = 0.0
        self._thread = threading.Thread(target=self._reader, args=(port,), name="plcp-serial", daemon=True)
        self._thread.start()

    def _reader(self, port):
        try:
            self._pump(port)
        finally:
            if self._dead:
                try:
                    port.close()
                except Exception:
                    pass
                if self.on_closed:
                    self.on_closed()

    def _ble_reader(self, port):
        try:
            port.open()
        except Exception as ex:
            self._ble_error = f"连接蓝牙监控器失败: {ex}"
            self._ble_ready.set()
            if self.on_error:
                self.on_error(self._ble_error)
            return
        self.ser = port
        self._ble_ready.set()
        if self.on_connected:
            self.on_connected()
        if self._enter_monitor:
            try:
                self._enter_monitor_mode()
            except (OSError, RuntimeError) as ex:
                if self.on_error:
                    self.on_error(f"发送“进入监控模式”失败: {ex}")
        try:
            self._pump(port)
        finally:
            try:
                port.shutdown()
            except Exception:
                pass
            if self._dead and self.on_closed:
                self.on_closed()

    def _pump(self, port):
        """读线程的主体：把字节交给分帧器，切出的帧分发出去。close() 之前发过“退出监控模式”的话，再跑到 _exit_until 为止。"""
        parser = StreamParser(self.idle_gap, self.fast_gap, self._is_fast)
        while not self._stop.is_set() or time.monotonic() < self._exit_until:
            try:
                chunk = port.read(4096)
            except (serial.SerialException, OSError, TypeError, AttributeError) as ex:
                # 蓝牙掉线时 BleSerial 已经通过 on_status 报过“蓝牙连接已断开”，不再重复报错
                silent = port is self.ble and port.dropped
                if not self._stop.is_set() and self.on_error and not silent:
                    kind = "蓝牙" if port is self.ble else ("网关 TCP" if port is self.tcp else "串口")
                    self.on_error(f"{kind}读取失败: {ex}")
                self._dead = True
                break
            now = time.monotonic()
            if chunk:
                for frame in parser.feed(chunk, now):
                    self._dispatch(frame)
            elif parser.pending and now - parser.last_rx >= self.fast_gap:
                for frame in parser.flush(now):
                    self._dispatch(frame)

    def _dispatch(self, frame: Frame):
        if not frame.noise:
            self.rx_frames += 1
            if frame.msg is not None:
                with self._cond:
                    p = self._pending.get(frame.key)
                    if p is not None:
                        p.frames.append(frame)
                        if not p.collect_all:
                            p.done = True
                        self._cond.notify_all()
        if self.on_frame:
            try:
                self.on_frame(frame)
            except Exception as ex:  # 回调异常不能拖垮读线程
                log.exception("帧回调异常")
                if self.on_error:
                    self.on_error(f"帧回调异常: {ex!r}")
