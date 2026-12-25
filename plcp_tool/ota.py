"""固件升级（OTA）。协议来自厂商的 LME4015B OTA 上位机（蓝牙本地版 V1.4）：对它的程序做静态分析还原，
本工具没有在真机上跑过升级。

单播升级，与厂商的“开始下载”相同：

  1. PUT @0.<MAC>/ota/update    载荷 JSON：tkn、size、blkSize、oldVer、fileLostDelayMs 五个键
                               等应答 2.05；3 秒没有就重发，最多发 10 次
  2. PUT @0.<MAC>/ota/file      文件按 blkSize 切片，从 0 起编号，逐包发送；每包等应答 2.05，
                               3 秒没有就重发，最多发 10 次
  3. 全部得到应答为止。之后设备自己校验整个文件并重启，上位机不再发任何命令

数据包的载荷 = 12 字节头 + 这一片文件内容::

    AA 55          魔数
    CRC16          大端。CRC-16/XMODEM（多项式 0x1021，高位在前，初值 0，结果不取反），覆盖“包号”到数据末尾
    包号 u32 大端   从 0 起
    长度 u16 大端   这一片的字节数（最后一包可能短）
    00 00          保留
    数据

MAC 留空表示本地设备（监控器自己，RSL 写成 @0/…）；填 12 位则经监控器转发给电力线上的节点。

厂商工具还能广播升级（MAC 填 FFFFFFFFFFFF：请求和每个数据包都只发一次、不等应答；发完后 GET
@0.FFFFFFFFFFFF/ota/file/lost 查丢失包，设备应答的载荷是位图，第 i 字节第 j 位为 1 表示包 8i+j 已收到，
上位机按位图补发，最多查 6 轮）。本工具只实现位图和查询帧的编解码，不做广播发送。

只读查询（厂商的“获取版本 / 获取DID / 获取设备信息”按钮）：GET @0/ota/res（版本，JSON 文本）、
GET @0/3/1（2 字节，本工具原先叫 SNID）、GET @0/0/_info?p（产品信息文本）。目标是节点时同样加 MAC。
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import uapps
from .presets import build_rsl

BLK_SIZE = 350                       # 厂商默认值
COMPAT_BLK = {True: 170, False: 190}  # 勾选“兼容3281旧版本”时的块大小：键为“目标是节点”
BLK_SIZES = (350, 170, 190)
HEADER_LEN = 12
MAGIC = b"\xaa\x55"
UPDATE = "/ota/update"
FILE = "/ota/file"
LOST = "/ota/file/lost"
VERSION = "/ota/res"
DID = "/3/1"
INFO = "/0/_info?p"
OTA_PATHS = (UPDATE, FILE, LOST, VERSION, DID, INFO)
QUERIES = {"version": ("获取版本", VERSION), "did": ("获取DID", DID), "info": ("获取设备信息", INFO)}

ACK_TIMEOUT = 3.0          # 每次发送后等应答的时间
MAX_SENDS = 10             # 同一帧最多发几次
REPLY_PAUSE = 0.5          # 升级请求得到应答之后、发第一包之前
PACKET_PAUSE = 0.05        # 每个数据包之后到下一包（厂商发出数据包后先 Sleep(50) 再等应答）
BROADCAST = "ffffffffffff"
VENDOR_HEADER = b"\xaa\x55\x40\x00\x07\x01"     # 厂商“生成全量升级文件”写出的 263 字节文件头的前 6 字节
_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


class OtaError(RuntimeError):
    """升级没能开始或没能完成。"""


class OtaCancelled(OtaError):
    """用户停止了升级。"""


# ---------------------------------------------------------------- 纯函数
def _make_table():
    table = []
    for i in range(256):
        c = i << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
        table.append(c)
    return tuple(table)


_TABLE = _make_table()


def crc16(data: bytes) -> int:
    """CRC-16/XMODEM：多项式 0x1021，高位在前，初值 0，结果不取反（"123456789" → 0x31C3）。"""
    crc = 0
    for b in data:
        crc = ((crc << 8) & 0xFFFF) ^ _TABLE[((crc >> 8) ^ b) & 0xFF]
    return crc


def random_text(n: int) -> str:
    """与厂商相同的字符表（0-9 a-z A-Z）里取 n 个随机字符。"""
    return "".join(secrets.choice(_ALPHABET) for _ in range(n))


def target(mac: str) -> str:
    """校验并规范化目标 MAC：空串 = 本地设备；否则必须是 12 位十六进制（分隔符可有可无）且不是广播地址。
    和别处不同，这里不做“去掉非法字符”的宽容处理：MAC 里打错一个字符就当成空、升级发到监控器自己身上就糟了。"""
    mac = (mac or "").strip()
    if not mac:
        return ""
    cleaned = re.sub(r"[\s:\-_]", "", mac)
    if not re.fullmatch(r"[0-9a-fA-F]{12}", cleaned):
        raise OtaError(f"目标 MAC 必须是 12 位十六进制（现在是 {mac!r}）；留空表示本地设备（监控器自己）")
    if cleaned.lower() == BROADCAST:
        raise OtaError("本工具不支持广播升级（所有节点同时升级、只靠位图补包，风险太大）；请填单个节点的 MAC")
    return cleaned.lower()


def rsl_for(mac: str, path: str) -> str:
    return build_rsl("", "0", mac, path)


def tail_of(rsl: str | None) -> str:
    """RSL 的资源路径（去掉 <aei>@SE[.mac] 和查询串），小写。"""
    path = (rsl or "").partition("?")[0].rpartition("@")[2]
    path = re.sub(r"^(?:SE)?\d*(?:\.[0-9a-fA-F]*)?", "", path, flags=re.I) or "/"
    return path.lower().rstrip("/")


def block_count(size: int, blk_size: int = BLK_SIZE) -> int:
    return (size + blk_size - 1) // blk_size


def block_payload(block: int, data: bytes) -> bytes:
    """一个数据包的载荷（12 字节头 + 数据）。"""
    body = struct.pack(">IH", block, len(data)) + b"\x00\x00" + data
    return MAGIC + struct.pack(">H", crc16(body)) + body


@dataclass
class Block:
    block: int
    data: bytes
    crc_ok: bool
    length_ok: bool          # 载荷里的字节数不小于头里写的长度
    reserved: bytes


def parse_block(payload: bytes) -> Block | None:
    """解析数据包载荷；不是以 AA 55 开头或不足 12 字节时返回 None。"""
    if len(payload) < HEADER_LEN or payload[:2] != MAGIC:
        return None
    block, length = struct.unpack_from(">IH", payload, 4)
    data = payload[HEADER_LEN:]
    return Block(block=block, data=data[:length], crc_ok=crc16(payload[4:]) == struct.unpack_from(">H", payload, 2)[0],
                 length_ok=len(data) >= length, reserved=payload[10:12])


def update_json(tkn: str, size: int, blk_size: int = BLK_SIZE, old_ver: str = "", lost_ms: int = 1000) -> bytes:
    """升级请求的载荷。键的顺序与厂商程序一致（cJSON 按加入顺序输出），没有空格。"""
    obj = {"tkn": tkn, "size": size, "blkSize": blk_size, "oldVer": old_ver, "fileLostDelayMs": lost_ms}
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def lost_mask(total: int, have: set[int] | None = None) -> bytes:
    """设备应答“查询丢失包”时用的位图：第 i 字节第 j 位 = 包 8i+j（1 = 已收到）。have 为 None 表示全部收到。"""
    mask = bytearray((total + 7) // 8)
    for b in (range(total) if have is None else have):
        if 0 <= b < total:
            mask[b >> 3] |= 1 << (b & 7)
    return bytes(mask)


def lost_blocks(mask: bytes, total: int | None = None) -> list[int]:
    """位图里为 0 的包号。total 为 None 时按位图的位数算（末尾对齐位也算在内）。"""
    bits = len(mask) * 8 if total is None else min(total, len(mask) * 8)
    return [b for b in range(bits) if not mask[b >> 3] >> (b & 7) & 1]


def check_blk_size(blk_size: int) -> int:
    if blk_size not in BLK_SIZES:
        raise OtaError(f"块大小只能是 {', '.join(map(str, BLK_SIZES))}（厂商程序里出现过的取值），现在是 {blk_size}")
    return blk_size


def file_report(path: str, blk_size: int = BLK_SIZE) -> dict:
    """升级文件的情况：大小、包数、校验值，供升级前核对。"""
    data = Path(path).read_bytes()
    head = "以 AA 55 40 00 07 01 开头：厂商“全量升级文件”的文件头" if data[:6] == VENDOR_HEADER else \
        "不以厂商升级文件头开始（原始固件 bin 或其它文件）"
    total = block_count(len(data), blk_size) if data else 0
    return {"path": str(path), "name": Path(path).name, "size": len(data), "blocks": total,
            "sha256": hashlib.sha256(data).hexdigest(), "crc16": crc16(data), "head": data[:16], "kind": head,
            "last_size": len(data) - (total - 1) * blk_size if total else 0}


def request_lines(msg: uapps.UappsMessage) -> list[str]:
    """OTA 请求的解读。不是 OTA 报文时返回空列表。"""
    tail = tail_of(msg.rsl)
    if msg.is_response or tail not in (UPDATE, FILE, LOST, VERSION, INFO):
        return []
    if tail == UPDATE:
        try:
            obj = json.loads(msg.payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            obj = None
        if not isinstance(obj, dict):
            return ["OTA 升级请求（载荷不是 JSON）"]
        row = "; ".join(f"{k}={obj[k]}" for k in ("tkn", "size", "blkSize", "oldVer", "fileLostDelayMs") if k in obj)
        size, blk = obj.get("size"), obj.get("blkSize")
        if isinstance(size, int) and blk in BLK_SIZES:
            total = block_count(size, blk)
            return [f"OTA 升级请求: {row}", f"    文件 {size} 字节，每包 {blk} 字节，共 {total} 包（包号 0 ~ {total - 1}）"]
        return [f"OTA 升级请求: {row}"]
    if tail == FILE:
        b = parse_block(msg.payload)
        if b is None:
            return ["OTA 数据包：载荷不是 AA 55 开头的 12 字节头格式"]
        note = "" if b.length_ok else "，载荷比头里的长度短"
        note += f"，保留位 {b.reserved.hex().upper()}" if b.reserved != b"\x00\x00" else ""
        return [f"OTA 数据包: 包号 {b.block}，数据 {len(b.data)} 字节，CRC {'正确' if b.crc_ok else '错误'}{note}"]
    if tail == LOST:
        tkn = msg.option(uapps.OPT_OTA_TKN)
        return ["OTA 查询丢失包（广播升级用）" + (f": {tkn.decode('ascii', 'replace')}" if tkn else "（没有 tkn 选项）")]
    return ["OTA 读取版本" if tail == VERSION else "OTA 读取产品信息"]


def reply_lines(tail: str, payload: bytes) -> list[str]:
    """OTA 请求的应答载荷解读；tail 是请求 RSL 的资源路径。"""
    if not payload:
        return []
    if tail == LOST:
        missing = lost_blocks(payload)
        head = f"丢失包位图: {len(payload)} 字节（最多 {len(payload) * 8} 包）"
        if not missing:
            return [head + "，没有为 0 的位：都收到了"]
        shown = ", ".join(str(b) for b in missing[:40]) + (" …" if len(missing) > 40 else "")
        return [head + f"；为 0 的包号共 {len(missing)} 个（末尾对齐位也算在内）: {shown}"]
    if tail in (UPDATE, FILE):
        try:
            obj = json.loads(payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return []
        text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        return [f"OTA {'升级请求' if tail == UPDATE else '数据包'}应答: {text}"]
    return []


def plan(path: str, old_ver: str = "", blk_size: int = BLK_SIZE, lost_ms: int = 1000, tkn: str | None = None,
         mac: str = "", msg_id: int = 1, token: bytes = b"\x00\x01") -> dict:
    """不连接设备，只算出升级请求和首尾两个数据包（便于和厂商工具日志里的帧逐字节对照）。
    msg_id、token、tkn 都由调用方给定，同样的输入得到同样的字节。"""
    check_blk_size(blk_size)
    report = file_report(path, blk_size)
    data = Path(path).read_bytes()
    tkn = tkn or random_text(8)
    request = uapps.UappsMessage.request("put.con", rsl_for(target(mac), UPDATE),
                                         payload=update_json(tkn, len(data), blk_size, old_ver, lost_ms),
                                         msg_id=msg_id, token=token)
    picks = sorted({0, report["blocks"] - 1}) if data else []
    blocks = [uapps.UappsMessage.request("put.con", rsl_for(target(mac), FILE),
                                         payload=block_payload(i, data[i * blk_size:(i + 1) * blk_size]),
                                         msg_id=msg_id + 1 + n, token=bytes([token[0], (token[1] + 1 + n) & 0xFF]))
              for n, i in enumerate(picks)]
    return {"report": report, "tkn": tkn, "request": request, "blocks": blocks}


# ---------------------------------------------------------------- 客户端
class OtaClient:
    """在一条已连接的链路（串口或蓝牙，transport.PlcpSerial）上做 OTA 查询和升级。"""

    def __init__(self, link, mac: str = "", on_event=None, ack_timeout: float = ACK_TIMEOUT,
                 max_sends: int = MAX_SENDS, pause: float = PACKET_PAUSE):
        self.link = link
        self.mac = target(mac)
        self.on_event = on_event          # 回调 (kind, text)，kind 为 info / warn；在工作线程里执行
        self.ack_timeout = ack_timeout
        self.max_sends = max_sends
        self.pause = pause
        self._id = 0

    @property
    def local(self) -> bool:
        return not self.mac

    def describe_target(self) -> str:
        return "本地设备（@0）" if self.local else f"节点 {self.mac.upper()}"

    def _message(self, method: str, path: str, payload: bytes = b"") -> uapps.UappsMessage:
        self._id = (self._id + 1) & 0xFFFF
        return uapps.UappsMessage.request(method, rsl_for(self.mac, path), payload=payload,
                                          msg_id=self._id, token=self.link.next_token())

    def _event(self, kind: str, text: str):
        if self.on_event:
            self.on_event(kind, text)

    def _exchange(self, msg: uapps.UappsMessage, timeout: float) -> uapps.UappsMessage | None:
        """发一次，等应答。设备回了错误码就直接抛出，不重发。"""
        for f in self.link.request(msg, timeout=timeout):
            if f.msg is None:
                continue
            if not f.msg.is_success:
                raise OtaError(f"设备应答错误: {f.msg.describe_code()}（目标 {self.describe_target()}）")
            return f.msg
        return None

    def _send_until_acked(self, msg: uapps.UappsMessage, what: str, cancel: threading.Event, result: dict):
        for n in range(1, self.max_sends + 1):
            if cancel.is_set():
                raise OtaCancelled("已停止")
            resp = self._exchange(msg, self.ack_timeout)
            if resp is not None:
                return resp
            if n < self.max_sends:
                result["resends"] += 1
                self._event("warn", f"{what}没有应答，重发（第 {n} 次，最多 {self.max_sends - 1} 次）")
        raise OtaError(f"{what}连续 {self.max_sends} 次没有应答，升级中止")

    # ------------------------------------------------------------ 只读查询
    def query(self, which: str, timeout: float | None = None) -> uapps.UappsMessage | None:
        """version / did / info。没有应答时返回 None。超时时间与厂商相同：本地 2 秒，节点 5 秒。"""
        _, path = QUERIES[which]
        return self._exchange(self._message("get.con", path), timeout or (2.0 if self.local else 5.0))

    @staticmethod
    def reply_text(which: str, resp: uapps.UappsMessage | None) -> str:
        """查询结果的文字。"""
        if resp is None:
            return "（没有应答）"
        p = resp.payload
        if which == "did":
            return f"{p.hex().upper()}（{int.from_bytes(p, 'big')}）" if len(p) == 2 else f"载荷不是 2 字节: {uapps.hexstr(p)}"
        text = p.decode("utf-8", "replace").strip()
        try:
            obj = json.loads(text)
            text = json.dumps(obj, ensure_ascii=False, indent=1)
        except ValueError:
            pass
        return text or f"（应答没有载荷: {resp.describe_code()}）"

    # ------------------------------------------------------------ 升级
    def upgrade(self, path: str, old_ver: str = "", blk_size: int = BLK_SIZE, lost_ms: int = 1000,
                cancel: threading.Event | None = None, progress=None) -> dict:
        """把文件发给设备。progress(done, total) 在每包得到应答后调用；cancel 置位后停止并抛出 OtaCancelled。
        返回 {"size", "blocks", "blk_size", "sent", "resends", "seconds", "tkn"}。"""
        check_blk_size(blk_size)
        data = Path(path).read_bytes()
        if not data:
            raise OtaError("文件内容为空")
        total = block_count(len(data), blk_size)
        cancel = cancel or threading.Event()
        started = time.monotonic()
        tkn = random_text(8)
        result = {"size": len(data), "blocks": total, "blk_size": blk_size, "sent": 0, "resends": 0, "tkn": tkn}
        self._event("info", f"发送升级请求 → {self.describe_target()}: tkn={tkn}  size={len(data)}  blkSize={blk_size}  "
                            f"oldVer={old_ver}  fileLostDelayMs={lost_ms}（共 {total} 包）")
        req = self._message("put.con", UPDATE, update_json(tkn, len(data), blk_size, old_ver, lost_ms))
        resp = self._send_until_acked(req, "升级请求", cancel, result)
        self._event("info", f"设备已应答升级请求: {resp.describe_code()}"
                            + (f"，载荷 {uapps.hexstr(resp.payload)}" if resp.payload else ""))
        if cancel.wait(REPLY_PAUSE):
            raise OtaCancelled("已停止")
        for block in range(total):
            if cancel.is_set():
                raise OtaCancelled("已停止")
            piece = data[block * blk_size:(block + 1) * blk_size]
            msg = self._message("put.con", FILE, block_payload(block, piece))
            self._send_until_acked(msg, f"第 {block + 1}/{total} 包", cancel, result)
            result["sent"] = block + 1
            if progress:
                progress(block + 1, total)
            time.sleep(self.pause)
        result["seconds"] = time.monotonic() - started
        self._event("info", f"升级文件发送完毕: {total} 包，用时 {result['seconds']:.1f} s，重发 {result['resends']} 次。"
                            "设备接下来自己校验并重启，这期间不要断电、不要断开连接")
        return result
