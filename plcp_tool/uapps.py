"""Uapps / PLCP 报文编解码。

串口帧格式（从 PLBUS Test Tool V2.0.6.0 及其手册中的真实收发帧还原）::

    帧 = 8 字节前导 1B 1B 1B 1B 1B 0A 1B 0A  +  Uapps 报文

Uapps 报文头沿用 CoAP（RFC 7252），但 token 之后必须先有一个 0xFF 主体标记，选项才能出现::

    byte0   bit7-6 版本(=1)  bit5-4 类型(CON=0/NON=1/ACK=2/RST=3)  bit3-0 token 长度
    code    请求: 1=GET 2=POST 3=PUT 4=DELETE；响应: (类<<5)|明细，如 0x45=2.05、0x44=2.04
    msg_id  2 字节小端（工具写入递增计数，如 04 00 → 4），应答原样带回
    token   tkl 字节（工具固定 2 字节，形如 00 29；设备自发报文为随机值），应答原样带回
    0xFF    主体标记：只要后面还有选项或载荷就必须有；监控器对缺少它的报文不回应
    options CoAP 紧凑编码（长度、增量的 nibble 为 13 时后随 1 字节扩展）：#10 RSL 字符串，#11 内容类型
                      (1 字节)，#13 源地址 AEL。厂商上位机的 /_reg 请求里还见到 #12（节点 MAC 字符串）
                      和 #14（0x10），含义没有文档
    0xFF + payload   载荷标记 + 载荷（无载荷则没有）

例：GET @0/1 → 42 01 00 00 00 29 FF A4 40 30 2F 31；空的 2.04 ACK → 62 44 04 00 00 36（只有头和 token）。

标记之前的选项（pre_options）：厂商 OTA 上位机查询丢失包时，把 "tkn=…" 这个选项写在 token 之后、0xFF 标记之前，
标记之后才是 RSL（GET @0/ota/file/lost → 41 01 … 1C "tkn=xxxxxxxx" FF A4 40 …）。两段选项的编号各自从 0 起算。
平时见不到这种写法，编解码都支持它只是为了能原样收发这一种报文。

兜底规则：合法的选项头不会出现 nibble 15。选项区里一旦遇到 nibble 为 15 的字节（且不是 0xFF），就从此处
起按"没有 0xFF 标记的载荷"解析并置 unmarked_payload，而不是报错。帧边界切错时才会用到（见 transport）。

报文内没有长度字段和校验。监控器处于监控模式时报文包在带长度的记录里，边界是确定的；不带记录的报文
按 8 字节前导同步，以"下一个记录 / 前导"或"线路空闲"作为结束。
"""
from __future__ import annotations

import enum
import re
import zlib
from dataclasses import dataclass, field


class UappsError(ValueError):
    """报文格式错误。"""


PREAMBLE = b"\x1b\x1b\x1b\x1b\x1b\x0a\x1b\x0a"
UAPPS_VERSION = 1

# 已由真实帧确认的选项号
OPT_RSL = 10        # 目标 AE 资源&服务项，值为 RSL 字符串
OPT_CONTENT = 11    # 内容/数据类型，1 字节：请求 octets=0x00，响应中见 0x10
OPT_FROM = 13       # 源 AE 寻址（AEL），值为 RSL 字符串，多见于响应
OPT_OTA_TKN = 1     # 厂商 OTA 上位机查询丢失包时带的 "tkn=…"，写在 0xFF 标记之前（标准 CoAP 里 1 号是 If-Match）
OPTION_NAMES = {OPT_RSL: "RSL", OPT_CONTENT: "CONTENT", OPT_FROM: "FROM", OPT_OTA_TKN: "TKN"}


class MsgType(enum.IntEnum):
    CON = 0
    NON = 1
    ACK = 2
    RST = 3


TYPE_SUFFIX = {MsgType.CON: "con", MsgType.NON: "non", MsgType.ACK: "ack", MsgType.RST: "rst"}


class Method(enum.IntEnum):
    GET = 1
    POST = 2
    PUT = 3
    DELETE = 4


METHOD_BY_NAME = {"get": Method.GET, "post": Method.POST, "put": Method.PUT,
                  "delete": Method.DELETE, "del": Method.DELETE}
METHOD_NAMES = {Method.GET: "get", Method.POST: "post", Method.PUT: "put", Method.DELETE: "delete"}

# RFC 7252 风格的响应码说明，Uapps 沿用同类编号
RESPONSE_PHRASES = {
    0x41: "Created", 0x42: "Deleted", 0x43: "Valid", 0x44: "Changed", 0x45: "Content",
    0x60: "Continue", 0x80: "Bad Request", 0x81: "Unauthorized", 0x82: "Bad Option",
    0x83: "Forbidden", 0x84: "Not Found", 0x85: "Method Not Allowed", 0x86: "Not Acceptable",
    0x8C: "Request Entity Incomplete", 0x9B: "Too Many Requests",
    0xA0: "Internal Server Error", 0xA1: "Not Implemented", 0xA2: "Bad Gateway",
    0xA3: "Service Unavailable", 0xA4: "Gateway Timeout", 0xA5: "Proxying Not Supported",
}


def crc32(data: bytes) -> int:
    """PLCP 附录 A 的 CRC32（标准反射式 0xEDB88320），用于设备文件数据的 segCrc32。"""
    return zlib.crc32(data) & 0xFFFFFFFF


@dataclass
class UappsMessage:
    type: int = MsgType.CON
    code: int = Method.GET
    msg_id: int = 0
    token: bytes = b"\x00\x00"
    options: list = field(default_factory=list)   # [(option_number, value_bytes)]，在 0xFF 标记之后
    payload: bytes = b""
    unmarked_payload: bool = False   # 载荷前没有 0xFF 标记（监控器 _hbt 请求的写法），重编码时原样保留
    pre_options: list = field(default_factory=list)   # 写在 token 之后、0xFF 标记之前的选项，编号与 options 各自独立

    # ---------- 便捷访问 ----------
    @property
    def is_response(self) -> bool:
        return self.code >= 0x40

    @property
    def is_success(self) -> bool:
        return 0x40 <= self.code < 0x60

    def option_values(self, number: int) -> list[bytes]:
        return [v for n, v in self.pre_options + self.options if n == number]

    def option(self, number: int) -> bytes | None:
        vals = self.option_values(number)
        return vals[0] if vals else None

    @property
    def rsl(self) -> str | None:
        v = self.option(OPT_RSL)
        return v.decode("ascii", "replace") if v is not None else None

    @property
    def from_ael(self) -> str | None:
        v = self.option(OPT_FROM)
        return v.decode("ascii", "replace") if v is not None else None

    # ---------- 文字描述 ----------
    @property
    def code_str(self) -> str:
        if self.code == 0:
            return "0.00"
        if self.code < 0x40:
            return f"0.{self.code:02d}"
        return f"{self.code >> 5}.{self.code & 0x1F:02d}"

    def type_str(self) -> str:
        suffix = TYPE_SUFFIX.get(self.type, str(self.type))
        if self.code < 0x40:
            return f"{METHOD_NAMES.get(self.code, str(self.code))}.{suffix}"
        return f"{self.code_str}.{suffix}"

    def describe_code(self) -> str:
        if self.code < 0x40:
            return self.type_str()
        phrase = RESPONSE_PHRASES.get(self.code, "")
        return f"{self.code_str} {phrase}".strip()

    # ---------- 编码 ----------
    def encode(self) -> bytes:
        if not 0 <= len(self.token) <= 8:
            raise UappsError("token 长度必须在 0~8 字节")
        out = bytearray()
        out.append((UAPPS_VERSION << 6) | ((self.type & 3) << 4) | len(self.token))
        out.append(self.code & 0xFF)
        out += (self.msg_id & 0xFFFF).to_bytes(2, "little")
        out += self.token
        self._encode_options(out, self.pre_options)
        if self.options or self.payload:
            out.append(0xFF)            # 主体标记（Uapps 与标准 CoAP 的差别）
        self._encode_options(out, self.options)
        if self.payload and not self.unmarked_payload:
            out.append(0xFF)
        out += self.payload
        return bytes(out)

    @staticmethod
    def _encode_options(out: bytearray, options: list):
        last = 0
        for number, value in options:
            if number < last or number > 0xFFFF or number <= 0:
                raise UappsError(f"选项号必须递增且为正数: {number}")
            d, de = _opt_ext(number - last)
            length, le = _opt_ext(len(value))
            last = number
            out.append((d << 4) | length)
            out += de + le + value

    @classmethod
    def decode(cls, data: bytes) -> "UappsMessage":
        """解析一条完整报文（不含 8 字节前导）。"""
        if len(data) < 4:
            raise UappsError("报文不足 4 字节")
        b0 = data[0]
        version, msg_type, tkl = b0 >> 6, (b0 >> 4) & 3, b0 & 0x0F
        if version != UAPPS_VERSION:
            raise UappsError(f"版本号 {version} 不支持（期望 {UAPPS_VERSION}）")
        if tkl > 8:
            raise UappsError(f"token 长度非法: {tkl}")
        if len(data) < 4 + tkl:
            raise UappsError("token 被截断")
        msg = cls(type=msg_type, code=data[1],
                  msg_id=int.from_bytes(data[2:4], "little"), token=bytes(data[4:4 + tkl]))
        pos = 4 + tkl
        # 先读标记之前的选项；遇到 0xFF 后选项号重新从 0 起算，读第二段。兼容不带主体标记、token 后直接
        # 跟选项的标准 CoAP 写法：这种报文没有标记，读到的选项都算标记之后的
        number = 0
        before_marker = True
        n_pre = 0                     # 标记之前读到的选项个数
        while True:
            while pos < len(data) and data[pos] != 0xFF:
                delta, length = data[pos] >> 4, data[pos] & 0x0F
                if delta == 15 or length == 15:
                    # 合法选项头不会出现 nibble 15：从这里起是没有 0xFF 标记的载荷
                    msg.unmarked_payload = True
                    msg.payload = bytes(data[pos:])
                    if n_pre:
                        msg.pre_options, msg.options = msg.options[:n_pre], msg.options[n_pre:]
                    return msg
                pos += 1
                delta, pos = _read_ext(data, pos, delta, 13)
                length, pos = _read_ext(data, pos, length, 13)
                if pos + length > len(data):
                    raise UappsError("选项值被截断")
                number += delta
                msg.options.append((number, bytes(data[pos:pos + length])))
                pos += length
            if pos >= len(data) or not before_marker:
                break
            before_marker = False
            n_pre = len(msg.options)
            number = 0
            pos += 1                    # 主体标记
        if n_pre:
            msg.pre_options, msg.options = msg.options[:n_pre], msg.options[n_pre:]
        if pos < len(data) and data[pos] == 0xFF:
            msg.payload = bytes(data[pos + 1:])
        return msg

    # ---------- 构造 ----------
    @classmethod
    def request(cls, msg_type: str, rsl: str, payload: bytes = b"", content: int | None = 0x00,
                msg_id: int = 0, token: bytes = b"\x00\x00", extra_options=(), pre_options=()) -> "UappsMessage":
        """按工具的 "method.type" 写法构造请求，例如 get.con / put.con / delete.con。"""
        method_name, _, type_name = msg_type.lower().partition(".")
        if method_name not in METHOD_BY_NAME:
            raise UappsError(f"不支持的请求方法: {method_name}")
        type_id = {v: k for k, v in TYPE_SUFFIX.items()}.get(type_name)
        if type_id is None:
            raise UappsError(f"不支持的消息类型: {type_name}")
        options = [(OPT_RSL, rsl.encode("ascii"))]
        if payload and content is not None:
            options.append((OPT_CONTENT, bytes([content & 0xFF])))
        options += list(extra_options)
        return cls(type=type_id, code=METHOD_BY_NAME[method_name], msg_id=msg_id, token=token,
                   options=options, payload=payload, pre_options=list(pre_options))


def _opt_ext(n: int):
    if n < 13:
        return n, b""
    if n < 269:
        return 13, bytes([n - 13])
    return 14, (n - 269).to_bytes(2, "big")


def _read_ext(data: bytes, pos: int, nibble: int, base: int):
    if nibble < 13:
        return nibble, pos
    if nibble == 13:
        if pos >= len(data):
            raise UappsError("选项扩展长度被截断")
        return data[pos] + base, pos + 1
    if pos + 2 > len(data):
        raise UappsError("选项扩展长度被截断")
    return int.from_bytes(data[pos:pos + 2], "big") + base + 256, pos + 2


def frame(msg: UappsMessage) -> bytes:
    """加上 8 字节前导，得到可直接写入串口的帧。"""
    return PREAMBLE + msg.encode()


def hexstr(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)


def parse_hex(text: str) -> bytes:
    """解析 HEX 串，允许空格、逗号、0x 前缀。"""
    cleaned = re.sub(r"(0[xX])|[\s,;:\-_]", "", text)
    if (cleaned and not re.fullmatch(r"[0-9a-fA-F]+", cleaned)) or len(cleaned) % 2:
        raise UappsError(f"非法 HEX 串: {text!r}")
    return bytes.fromhex(cleaned)


# ---------------------------------------------------------------- RSL
@dataclass
class RSL:
    """<aei>@SEn.noda/resPath/rsi。线路上的写法不带 SE 前缀，形如 "@0/1"、"@0.4c5a00123a0b/104/4"。"""
    aei: str = ""
    se: str = "0"
    noda: str = ""
    path: str = "/1"

    def __str__(self) -> str:
        head = f"{self.aei}@{self.se}" if self.aei else f"@{self.se}"
        return f"{head}{('.' + self.noda.lower()) if self.noda else ''}{self.path}"

    @classmethod
    def parse(cls, rsl: str) -> "RSL":
        m = re.fullmatch(r"(?P<aei>[^@]*)@(?P<se>SE)?(?P<n>\d+)(?:\.(?P<noda>[0-9a-fA-F]+))?(?P<path>/.*)?",
                        rsl.strip())
        if not m:
            raise UappsError(f"RSL 格式错误: {rsl!r}")
        return cls(aei=m["aei"], se=m["n"], noda=m["noda"] or "", path=m["path"] or "")


def option_to_text(number: int, value: bytes) -> str:
    """把选项值转成便于显示的文本。"""
    if number in (OPT_RSL, OPT_FROM):
        return value.decode("ascii", "replace")
    if number == OPT_CONTENT and len(value) == 1:
        return f"0x{value[0]:02X}"
    if value and all(32 <= b < 127 for b in value):
        return f'{value.decode("ascii")} ({hexstr(value)})'
    return hexstr(value)


# ---------------------------------------------------------------- 回归测试：真实帧
# 厂商手册截图（PLBUS 测试工具 V1.0.3.4 经串口 COM16 与模块 4C5A00123A0C）与真实监控器上逐字节核对过的帧
CAPTURED_FRAMES = [
    # 查询模块信息 / MAC / SNID（GET）及其 2.05 应答
    "420100000029FFA440302F31", "624502000030FFB110FF4C5A00123A0C",
    "420102000030FFA440302F32",
    "420103000033FFA640302F332F31", "624503000033FFB110FF0000",
    # 设置 SNID / 恢复出厂 / 软复位（PUT）及其空 ACK
    "420304000036FFA640302F332F311100FF3131", "624404000036",
    "42030500003AFFA640302F312F32", "62440500003A",
    "42030600003DFFA640302F312F31", "62440600003D",
    # 回环测试：PUT @0.4c5a00123a0b/104/4 载荷 "1"；应答带 FROM 选项
    "42031900007BFFAD0840302E3463356130303132336130622F3130342F341100FF31",
    "624518000078FFB1102D0240302E346335613030313233613062FF31",
    # 真实监控器（MAC 4C5A0018CCBC）：读 MAC、读 SNID 的应答，以及它转发的节点 18CCB5 状态上报 NON POST
    # （载荷 10 字节，由所在监控记录的长度字段确定）
    "6245000B0029FFB110FF4C5A0018CCBC", "624500030029FFB110FF0000",
    # （载荷 10 字节，由所在监控记录的长度字段确定）
    "5202BA0496ECFFAD0F34313032405345312E3443354130303141373643392F5F737461746511102D08"
    "34313032405345312E344335413030313843434235FF02F00000010400E61004",
    # 节点 1A76C9 发给 4C5A00106FDA 的心跳请求（没有载荷）
    "44035E003720DE01FFAD0740302E3443354130303130364644412F5F686274",
    # 节点 4C5A00106FDA 对上面那条心跳的 2.05 应答，载荷 = 2 字节长度(0x004E) + JSON
    "64455E003720DE01FFB110FF004E7B22766572223A22504C435F4C4D455F436F"
    "6D7053775F6B70755F4C4D4534303135425F504C485F535F5630323035283230"
    "3236303431373136323835302922202C22646964223A32383231377D",
    # 厂商上位机软件的日志（2025-11-25.log）里主机节点 4C5A00153AA4 发出的请求：注册 / 广播搜索 / 读设备文件 /
    # 开灯，以及节点 1715FC 的状态上报（NON，msgId 0，带 FROM）
    "4403CE00DE054B70FFAD09405345302E3463356130303138656263362F5F7265672C3463356130303138656263362110FF789E",
    "4401DB000FB67F0CFFAD0840302E4646464646464646464646462F5F73726368",
    "4401CF004B70F558FFAD0A405345302E3463356130303161326538362F5F6C6F61641110FF"
    "030100EA010000000000005E01FEFEFEFEDDDD",
    "4403D800E0F81C86FFAD0640302E3443354130303141324545452F5F6F6E",
    "520300003F53FFAD0B405345302E3463356130303135336136642F5F737461746511102D04"
    "405345302E346335613030313731356663FF04C000000005C000010106C00000000000",
]


def self_test() -> list[str]:
    """解码并重新编码每条真实帧，返回不一致的报告（空列表表示全部通过）。"""
    problems = []
    for hex_text in CAPTURED_FRAMES:
        raw = parse_hex(hex_text)
        try:
            msg = UappsMessage.decode(raw)
        except UappsError as ex:
            problems.append(f"{hex_text}: 解码失败 {ex}")
            continue
        if msg.encode() != raw:
            problems.append(f"{hex_text}: 重编码不一致 -> {hexstr(msg.encode())}")
    # 语义抽查
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[0]))
    if (m.type, m.code, m.msg_id, m.token, m.rsl) != (MsgType.CON, Method.GET, 0, b"\x00\x29", "@0/1"):
        problems.append(f"帧 0 语义不符: {m}")
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[1]))
    if (m.type, m.code, m.msg_id, m.token) != (MsgType.ACK, 0x45, 2, b"\x00\x30") or m.payload != bytes.fromhex("4C5A00123A0C"):
        problems.append(f"帧 1 语义不符: {m}")
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[6]))
    if (m.type, m.code, m.msg_id, m.token, m.options, m.payload) != (MsgType.ACK, 0x44, 4, b"\x00\x36", [], b""):
        problems.append(f"空 ACK 语义不符: {m}")
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[11]))
    if m.rsl != "@0.4c5a00123a0b/104/4" or m.payload != b"1" or m.option(OPT_CONTENT) != b"\x00":
        problems.append(f"回环帧语义不符: rsl={m.rsl} payload={m.payload!r}")
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[12]))
    if m.from_ael != "@0.4c5a00123a0b" or m.option(OPT_CONTENT) != b"\x10" or m.payload != b"1":
        problems.append(f"回环应答语义不符: from={m.from_ael}")
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[15]))
    if (m.type, m.msg_id, m.token, m.rsl, m.from_ael) != (MsgType.NON, 0x04BA, b"\x96\xec",
                                                          "4102@SE1.4C5A001A76C9/_state", "4102@SE1.4C5A0018CCB5"):
        problems.append(f"状态上报语义不符: {m.type_str()} id={m.msg_id} rsl={m.rsl} from={m.from_ael}")
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[16]))
    if (m.type, m.code, m.msg_id, m.token, m.rsl, m.payload) != (
            MsgType.CON, Method.PUT, 0x5E, b"\x37\x20\xde\x01", "@0.4C5A00106FDA/_hbt", b""):
        problems.append(f"心跳请求语义不符: {m.type_str()} rsl={m.rsl} 载荷 {len(m.payload)} 字节")
    # 兜底：选项区遇到 nibble 15 时按无标记的载荷解析
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[16] + "BF583A6400B0"))
    if not m.unmarked_payload or m.payload != bytes.fromhex("BF583A6400B0"):
        problems.append("nibble 15 兜底解析不符")
    elif m.encode() != parse_hex(CAPTURED_FRAMES[16] + "BF583A6400B0"):
        problems.append("无标记载荷重编码不一致")
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[17]))
    if (m.type, m.code, m.msg_id, m.token) != (MsgType.ACK, 0x45, 0x5E, b"\x37\x20\xde\x01") or \
            not m.payload.endswith(b"}") or m.option(OPT_CONTENT) != b"\x10":
        problems.append(f"心跳应答语义不符: {m}")
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[15]))
    if m.payload != bytes.fromhex("02F00000010400E61004") or m.unmarked_payload:
        problems.append(f"状态上报的载荷不符: {m.payload.hex()}")
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[18]))
    if (m.msg_id, m.rsl, [(n, v) for n, v in m.options[1:]], m.payload) != (
            0xCE, "@SE0.4c5a0018ebc6/_reg", [(12, b"4c5a0018ebc6"), (14, b"\x10")], b"\x78\x9e"):
        problems.append(f"注册请求语义不符: rsl={m.rsl} {m.options} {m.payload.hex()}")
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[19]))
    if (m.msg_id, m.rsl, m.options, m.payload) != (0xDB, "@0.FFFFFFFFFFFF/_srch", [(10, b"@0.FFFFFFFFFFFF/_srch")], b""):
        problems.append(f"广播搜索语义不符: rsl={m.rsl}")
    m = UappsMessage.decode(parse_hex(CAPTURED_FRAMES[22]))
    if (m.type, m.msg_id, m.token, m.from_ael, len(m.payload)) != (MsgType.NON, 0, b"\x3f\x53", "@SE0.4c5a001715fc", 17):
        problems.append(f"节点状态上报语义不符: {m}")
    # 按工具写法重新构造，必须与真实帧逐字节一致
    built = UappsMessage.request("get.con", str(RSL(se="0", path="/1")), msg_id=0, token=b"\x00\x29")
    if built.encode().hex().upper() != CAPTURED_FRAMES[0]:
        problems.append(f"构造的 GET @0/1 与真实帧不一致: {hexstr(built.encode())}")
    built = UappsMessage.request("put.con", str(RSL(se="0", path="/3/1")), payload=b"11",
                                 msg_id=4, token=b"\x00\x36")
    if built.encode().hex().upper() != CAPTURED_FRAMES[5]:
        problems.append(f"构造的 PUT /3/1 与真实帧不一致: {hexstr(built.encode())}")
    ack = UappsMessage(type=MsgType.ACK, code=0x44, msg_id=4, token=b"\x00\x36").encode().hex().upper()
    if ack != CAPTURED_FRAMES[6]:
        problems.append(f"构造的 2.04 ACK 与真实帧不一致: {ack}")
    if str(RSL(aei="", se="1", noda="ffffffffffff", path="/1/1")) != "@1.ffffffffffff/1/1":
        problems.append("RSL 拼接错误")
    if RSL.parse("@0.4c5a00123a0b/104/4").noda != "4c5a00123a0b":
        problems.append("RSL 解析错误")
    return problems


if __name__ == "__main__":
    issues = self_test()
    print("\n".join(issues) if issues else f"uapps 自检通过：{len(CAPTURED_FRAMES)} 条真实帧全部可解码并逐字节重编码")
    for hex_text in CAPTURED_FRAMES[:3] + CAPTURED_FRAMES[11:13] + CAPTURED_FRAMES[14:16] + CAPTURED_FRAMES[18:]:
        msg = UappsMessage.decode(parse_hex(hex_text))
        print(" ", msg.type_str(), f"id={msg.msg_id} token={msg.token.hex().upper()}",
              [(OPTION_NAMES.get(n, n), option_to_text(n, v)) for n, v in msg.options],
              hexstr(msg.payload[:24]) + (" …" if len(msg.payload) > 24 else ""))
