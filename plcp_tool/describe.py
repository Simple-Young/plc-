"""把收到的 Uapps 报文 / 应答载荷解读成便于阅读的文本（不依赖 GTK，命令行与界面共用）。"""
from __future__ import annotations

import json
import re

from . import ota
from . import presets as pr
from . import uapps
from .transport import MonitorInfo


def _ascii(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def json_object(data: bytes):
    """data 是完整的一个 JSON 对象 / 数组时返回解析结果，否则返回 None。"""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text.lstrip() or text.lstrip()[0] not in "{[":
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def json_compact(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def json_pretty(obj) -> list[str]:
    return json.dumps(obj, ensure_ascii=False, indent=1, separators=(",", ": ")).splitlines()


def rsl_tail(rsl: str) -> str:
    """取 RSL 的资源路径部分（去掉 <aei>@SE[.mac]），小写，如 "/3/1"。"""
    path = rsl.partition("?")[0]
    path = re.sub(r"^.*@", "", path)
    path = re.sub(r"^(?:SE)?\d*(?:\.[0-9a-fA-F]*)?", "", path, flags=re.I) or "/"
    return path.lower().rstrip("/")


def describe_message(msg: uapps.UappsMessage) -> list[str]:
    ota_lines = ota.request_lines(msg)   # OTA 升级的请求另有解读；其它报文这里是空的
    lines = []
    if msg.is_response:
        lines.append(f"类型: {msg.describe_code()}   msgId: {msg.msg_id}   token: {msg.token.hex().upper()}")
    else:
        lines.append(f"类型: {msg.type_str()}   msgId: {msg.msg_id}   token: {msg.token.hex().upper()}")
    for n, v in msg.pre_options + msg.options:
        lines.append(f"选项 #{n} {uapps.OPTION_NAMES.get(n, '')}: {uapps.option_to_text(n, v)}")
    if msg.payload:
        lines.append(f"载荷 ({len(msg.payload)} 字节): {uapps.hexstr(msg.payload)}")
        obj = json_object(msg.payload)
        if obj is not None:
            lines.append("载荷 JSON:")
            lines += [f"    {s}" for s in json_pretty(obj)]
        elif not (ota_lines and ota_lines[0].startswith("OTA 数据包")):      # 固件内容的 ASCII 没有可读性
            lines.append(f"载荷 ASCII: {_ascii(msg.payload)}")
        if msg.unmarked_payload:
            lines.append("注意: 这段载荷前没有 0xFF 标记，是按兜底规则切出来的，请对照原始字节核对")
    return lines + ota_lines


def device_file_header(head: bytes) -> list[str]:
    """设备文件格式信息（V1.8 文档 APP_Interface_Resource_Param_t，19 字节，小端）。"""
    return [f"fileType={head[0]}", f"devInfoType={head[1]}", f"fileAttr={head[2]}",
            f"fileSize={int.from_bytes(head[3:7], 'little')}", f"offset={int.from_bytes(head[7:11], 'little')}",
            f"packSize={int.from_bytes(head[11:13], 'little')}", f"segCrc32={int.from_bytes(head[13:17], 'little'):08X}",
            f"AEIport={int.from_bytes(head[17:19], 'little')}"]


def looks_like_file_header(data: bytes) -> bool:
    return len(data) >= 19 and data[0] <= 0x03 and 0x01 <= data[1] <= 0x06 and data[2] <= 0x02


def monitor_route(info: MonitorInfo) -> str:
    """收发日志里的一行路由摘要：源 → 上一跳 → 目的。"""
    hop = info.last_hop.hex().upper() + ("（转发）" if info.relayed else "")
    return (f"{info.source.hex().upper()} → {hop} → {info.dest.hex().upper()}"
            f"{'（广播）' if info.broadcast() else ''}  帧序号 0x{info.seq:04X}")


def describe_monitor(info: MonitorInfo) -> list[str]:
    """详情面板里的监控记录说明，字段名与厂商监控软件的列表列名一致。"""
    return ["监控记录（电力线网络层信息，列名与厂商监控软件的列表一致）:",
            f"    路由: {info.route()}",
            "    " + ("上一跳不是源地址：这一步由中间节点转发" if info.relayed else "上一跳就是源地址：源节点发出或直接收到"),
            f"    帧序号: {info.seq} (0x{info.seq:04X})    目的地址类型: {'广播' if info.broadcast() else '单播'}",
            f"    网络域标识: {info.domain:02x}    信号强度: {info.signal}    数据帧类型: {info.frame_type}    "
            f"路由模式: {info.route_mode}",
            f"    路由总跳数: {info.hops_total}    剩余跳数: {info.hops_left}    "
            f"地址类型（上一跳/源/目的）: {info.hop_type}/{info.src_type}/{info.dest_type}",
            "  厂商列表里没有的字段（原样给出，含义未确认）:",
            f"    [35]=0x{info.level_tx:02X}  [37]=0x{info.node37:02X}  记录头: {uapps.hexstr(info.record_header)}"]


# 厂商监控软件列表的列（顺序、列名照搬）。前 20 列对应基础报文（块魔数 BF 58 3A 64），后 19 列是扩展域报文才有的，
# 这种报文在 5 份日志和本机抓包里都没有出现过，本工具不解码，列留空
MONITOR_COLUMNS = ["序号", "接收时间", "接收间隔(ms)", "监控帧类型", "网络域标识", "信号强度", "上一跳地址类型", "上一跳地址",
                   "源地址类型", "源地址", "目的地址类型", "目的地址", "数据帧类型", "帧序号", "路由模式", "路由总跳数",
                   "剩余跳数", "载荷数据长度", "应用层数据包", "uapps协议解析"]
EXT_COLUMNS = ["扩展域标志位", "扩展域命令码", "转发的总时隙数", "转发的当前时隙数", "转发的剩余时隙数", "转发节点数",
               "上行转发节点的mac地址", "关联请求", "汇总指示", "关联确认", "代理变更请求", "代理变更确认", "代理变更确认(位图)",
               "离线指示", "心跳检测", "发现列表", "成功率上报", "冲突上报", "NTB采集指示"]
PAYLOAD_STYLES = ("HEX", "HEX 空格", "解读")
KIND_RECORD = "基础报文"
KIND_DIRECT = "串口直收"       # 设备应答自己串口上的请求时不带记录，只有“前导 + 报文”
KIND_NOISE = "杂散数据"


def uapps_summary(frame) -> str:
    """厂商列表“uapps协议解析”一列：报文 ID、请求方法或响应码、版本、类型、token（记录里给了 8 字节，不足补 0）。

    取值都从原始字节读，与厂商的做法一致（版本、类型在报文第 1 字节的高 4 位）。
    """
    msg, b0 = frame.msg, frame.raw[8]
    token = frame.record_header[7:15] if frame.record_header else msg.token[:8].ljust(8, b"\x00")
    return (f"    id= {msg.msg_id}    请求方法/响应码= {msg.code:02x}    版本= {b0 >> 6}    "
            f"类型= {(b0 >> 4) & 3}    token= {token.hex()}")


def frame_line(frame, rsl_of: str | None = None) -> str:
    """一行文字概括一帧：请求写类型和 RSL，应答写响应码和对应请求的 RSL，后面跟载荷。"""
    msg = frame.msg
    if msg is None:
        return f"（{frame.error}）"
    if msg.is_response:
        text = f"{msg.describe_code()}" + (f"  ← {rsl_of}" if rsl_of else "")
    else:
        text = msg.type_str() + (f"  {msg.rsl}" if msg.rsl else "")
    if msg.from_ael:
        text += f"  from {msg.from_ael}"
    if msg.payload:
        brief = ota.request_lines(msg) if not msg.is_response else []
        if brief and brief[0].startswith("OTA 数据包"):
            text += f"  {brief[0]}"       # 每包几百字节的固件内容，只写一行摘要
        else:
            obj = json_object(msg.payload)
            text += f"  载荷({len(msg.payload)}): " + (json_compact(obj) if obj is not None else uapps.hexstr(msg.payload))
    return text


def record_cells(frame, payload_style: str = "HEX", rsl_of: str | None = None) -> list[str]:
    """一帧在厂商列表里从“监控帧类型”到“uapps协议解析”各列的文本（共 17 格）。

    数值和地址的写法照厂商：数值十进制，网络域标识和地址是小写十六进制，“应用层数据包”是前导 + 报文。
    rsl_of 是应答对应的请求的 RSL，只在“解读”方式下用到。
    """
    info = frame.monitor
    if info is not None:
        cells = [KIND_RECORD, f"{info.domain:02x}", str(info.signal), str(info.hop_type), info.last_hop.hex(),
                 str(info.src_type), info.source.hex(), str(info.dest_type), info.dest.hex(), str(info.frame_type),
                 str(info.seq), str(info.route_mode), str(info.hops_total), str(info.hops_left),
                 str(int.from_bytes(frame.record_header[15:17], "big"))]
    else:
        cells = [KIND_NOISE if frame.noise else KIND_DIRECT] + [""] * 14
    if frame.msg is None:                    # 杂散数据、解析不了的报文：没有可解读的内容
        return cells + [uapps.hexstr(frame.raw), frame.error or ""]
    if payload_style == "HEX 空格":
        cells.append(uapps.hexstr(frame.raw))
    elif payload_style == "解读":
        cells.append(frame_line(frame, rsl_of))
    else:
        cells.append(frame.raw.hex())
    return cells + [uapps_summary(frame) if frame.msg is not None else (frame.error or "")]


def decode_known_response(rsl: str | None, payload: bytes, template_lookup) -> list[str]:
    """按请求的 RSL 对响应载荷做常见格式的解读；返回补充说明行。"""
    if not rsl or not payload:
        return []
    tail = rsl_tail(rsl)
    try:
        if tail in ("/_desc", "/_srch") and len(payload) >= 25 and looks_like_file_header(payload[6:25]):
            # V1.8 文档：MAC 地址(6) + 设备文件格式信息(19 字节，小端) + 设备描述。/_srch 的应答格式相同；
            # 描述超过 400 字节时只有前 25 字节，其余要通过 /_load 读
            items = [f"MAC={payload[:6].hex().upper()}"] + device_file_header(payload[6:25])
            obj = json_object(payload[25:])
            extra = [f"描述 JSON: {json_compact(obj)}"] if obj is not None else []
            if len(payload) == 25:
                extra.append("（应答只有 25 字节：设备描述超过 400 字节，完整内容需用 /_load 分段读取）")
            return ["设备描述: " + "; ".join(items)] + extra
        if tail == "/_load" and looks_like_file_header(payload):
            # 应答：设备文件格式信息(19) + 文件内容
            obj = json_object(payload[19:])
            return ["设备文件: " + "; ".join(device_file_header(payload[:19]))] + (
                [f"文件 JSON: {json_compact(obj)}"] if obj is not None else [])
        if tail == "/_hbt" and len(payload) >= 2 and int.from_bytes(payload[:2], "big") == len(payload) - 2:
            # 心跳应答：2 字节长度（大端）+ JSON
            obj = json_object(payload[2:])
            if obj is not None:
                return ["心跳应答: " + json_compact(obj)]
        if tail in ("/2", "/_mac") and len(payload) == 6:
            return [f"MAC 地址: {payload.hex().upper()}"]
        if tail in ("/3/1", "/_node/1") and len(payload) == 2:
            return [f"SNID: {int.from_bytes(payload, 'little')} (0x{payload.hex().upper()})"]
        if tail in ota.OTA_PATHS:         # OTA 的应答：丢失包位图 / 请求应答；版本和产品信息仍是 JSON 或文本
            return ota.reply_lines(tail, payload)
        if tail == "/1":
            # 旧式"模块信息"（厂商工具在用，V1.8 文档已改为 /_info，没有逐字段定义）。两台设备的实测数据
            # （本机 4C5A0018CCBC 与手册中的 4C5A00123A0C）表明：前 3 字节与文档的设备文件头一致，
            # 第 15~20 字节就是 MAC（与 /2 读到的一致），第 6~9 字节是 BCD 日期（推测为版本日期）
            items = [f"fileType={payload[0]}", f"devInfoType={payload[1]}", f"fileAttr={payload[2]}"]
            if len(payload) >= 10 and all((0x20 <= payload[6] <= 0x21, 0x01 <= payload[7] <= 0x12,
                                           0x01 <= payload[8] <= 0x31)):
                items.append("日期(推测)=" + "-".join(f"{b:02X}" for b in payload[6:10]))
            if len(payload) >= 21:
                items.append(f"MAC(载荷[15:21])={payload[15:21].hex().upper()}")
            return ["节点信息: " + "; ".join(items) + f"; 原始 {uapps.hexstr(payload)}"]
        tpl = template_lookup(tail)
        if tpl is not None:
            rows = (pr.decode_variable(tpl.variable, payload) if tpl.is_variable
                    else pr.decode_fields(tpl.fields, payload, partial=True))
            return [f"载荷解析 ({tpl.name}): " + "; ".join(f"{k}={v}" for k, v in rows)]
        obj = json_object(payload)
        if obj is not None:
            return [f"JSON: {json_compact(obj)}"]
    except pr.TemplateValueError as ex:
        return [f"载荷按模板解析失败: {ex}（原始: {uapps.hexstr(payload)}）"]
    return []


def template_for_path(presets, templates, tail: str):
    """按资源路径找载荷模板：取第一条引用了模板且 RSL 以该路径结尾的预置指令。"""
    for p in presets:
        if p.template_ref and p.rsl.partition("?")[0].lower().endswith(tail):
            tpl = templates.get(p.template_ref)
            if tpl is not None:
                return tpl
    return None
