"""无硬件自检：编解码回归（真实帧）+ 模板 + 虚拟串口回环 + 监控记录分帧 + 监控器回放 + 厂商日志解析
+ 蓝牙（地址 / 识别，以及用虚拟串口模拟蓝牙链路的回环）+ 网关 TCP 链路 + 固件升级（在模拟固件上走一遍）。
运行: python3 -m plcp_tool.selftest"""
from __future__ import annotations

import json
import os
import pty
import re
import select
import socket
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path

from . import bluetooth, gateway, ota, uapps
from .describe import EXT_COLUMNS, MONITOR_COLUMNS, monitor_route, record_cells
from .presets import TemplateLibrary, load_presets, monitor_switch, pdf_presets
from .transport import Frame, PlcpSerial, StreamParser, RECORD_TIMEOUT, serial, tcp_target
from .vendorlog import iter_log_chunks

P = uapps.PREAMBLE
MAGIC = b"\xbf\x58\x3a\x64"
SWITCH_ACK = P + bytes.fromhex("62440100002d")        # 设备对"切换监控模式"的应答：2.04，id=1，token 00 2D

MONITOR_RECORDS = [
    # 应答：CCO 18EBC6 直接发给主机 153AA4（4 字节 token，2.05，载荷是 _load 的设备文件）
    "bf583a6400ffffff0c0008bc4c5a0018ebc6004c5a0018ebc6004c5a00153aa4000255550f000000000000000000000000000000000000000000000000000000000505016445d000f5580edf0000000000b31b1b1b1b1b0a1b0a6445d000f5580edfffb110ff030102eb0100005e0100008c00cf2b1b54dddd5b7b226165223a5b2231225d2c226e616d65223a224c69676874222c227365223a2231222c2270616e656c223a7b226964223a224c4d455f446f776e6c69676874222c2275726c223a2268747470733a2f2f776f776f6a612e636e2f6f73732f70616e656c2f6c6d652f4c4d455f446f776e6c696768742f76312e302f696e6465782e68746d6c227d7d5d7d",
    # 应答：节点 1A2E86 直接发给主机，369 字节载荷，记录总长 471
    "bf583a6401d1ffff190008c04c5a001a2e86004c5a001a2e86004c5a00153aa4000255550f000000000000000000000000000000000000000000000000000000000505016445cf004b70f5580000000001851b1b1b1b1b0a1b0a6445cf004b70f558ffb110ff030100ea010000000000005e012078b51cdddd7b22766572223a22312e30222c226e6f6465223a7b22766572223a22312e30222c2274797065223a22504c425553222c226d6163223a22346335613030316132653836222c2263686970223a226c6d653430313563222c22726f6c65223a22737461222c227068617365223a2231222c226e6964223a2230303030222c2276656e646f72223a224c4d45227d2c226677223a7b22766572223a22312e30222c22726576223a22312e332f323032352e30342e3239222c22617073223a22312e302f323032332e30382e3235222c226e776b223a22352e312f323032342e30312e3032227d2c2270726f64756374223a7b22766572223a22312e30222c226e616d65223a224c69676874222c226d6f64656c223a226c6d655f6c69676874222c22706964223a22222c226c6963656e7365223a2231323334353637222c2276656e646f72223a7b226e616d65223a226c6d655f313233227d7d2c224145223a",
    # 请求被节点 198712 转发：上一跳 != 源，记录头第 2 字节 04，[35]=44，[37]=88
    "bf583a64008c789e0c0008c14c5a00198712004c5a00153aa4004c5a0018ebc6000255440f880000000000000000000000000000000000000000000000000000000504014401d000f5580edf0000000000401b1b1b1b1b0a1b0a4401d000f5580edfffad0a405345302e3463356130303138656263362f5f6c6f61641110ff030102ea0100005e0100008c00fefefefedddd",
    # 广播搜索 _srch：目的地址类型 01，目的地址 FF 03 00 00 00 00
    "bf583a640074789e1e0008dd4c5a00153aa4004c5a00153aa400ff0300000000010255550f000000000000000000000000000000000000000000000000000000000505014401db000fb67f0c0000000000281b1b1b1b1b0a1b0a4401db000fb67f0cffad0840302e4646464646464646464646462f5f73726368",
    # 节点 1715FC 的状态上报，经 1A2E4B 转发，2 字节 token，msgId 0
    "bf583a64009c653f0a00000c4c5a001a2e4b004c5a001715fc004c5a00153a6d000255440faa000000000000000000000000000000000000000000000000000000050401520300003f5300000000000000501b1b1b1b1b0a1b0a520300003f53ffad0b405345302e3463356130303135336136642f5f737461746511102d04405345302e346335613030313731356663ff04c000000005c000010106c00000000000",
    # 节点 17D91A 直接发出（不经转发）的 NON 上报
    "bf583a6400a0653f0e0004dc4c5a0017d91a004c5a0017d91a004c5a00153a6d000255550f00000000000000000000000000000000000000000000000000000000050501520300003f5300000000000000541b1b1b1b1b0a1b0a520300003f53ffad0b405345302e3463356130303135336136642f5f737461746511102d04405345302e346335613030313764393161ff04e00000000005e00001010106e000000000000000",
    # 本机抓包：节点 18CCB5 发给 1A76C9 的状态上报（4102@SE1.…/_state，载荷 10 字节）
    "bf583a64009d6e390d000a014c5a0018ccb5004c5a0018ccb5004c5a001a76c9000255550f000000000000000000000000000000000000000000000000000000000505015202ba0496ec00000000000000511b1b1b1b1b0a1b0a5202ba0496ecffad0f34313032405345312e3443354130303141373643392f5f737461746511102d0834313032405345312e344335413030313843434235ff02f00000010400e61004",
    # 本机抓包：1A76C9 发给 106FDA 的心跳请求（CAPTURED_FRAMES[16]）
    "bf583a6400736e391e0007654c5a001a76c9004c5a001a76c9004c5a00106fda000255550f0000000000000000000000000000000000000000000000000000000005050144035e003720de010000000000271b1b1b1b1b0a1b0a44035e003720de01ffad0740302e3443354130303130364644412f5f686274",
]

VENDOR_LOG_LINES = [
    b'[2025-11-25 15:05:55:535] RECV[243]:1B 1B 1B 1B 1B 0A 1B 0A 62 44 01 00 00 2D BF 58 3A 64 00 FF FF FF 0C 00 08 BC 4C 5A 00 18 EB C6 00 4C 5A 00 18 EB C6 00 4C 5A 00 15 3A A4 00 02 55 55 0F 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 05 05 01 64 45 D0 00 F5 58 0E DF 00 00 00 00 00 B3 1B 1B 1B 1B 1B 0A 1B 0A 64 45 D0 00 F5 58 0E DF FF B1 10 FF 03 01 02 EB 01 00 00 5E 01 00 00 8C 00 CF 2B 1B 54 DD DD 5B 7B 22 61 65 22 3A 5B 22 31 22 5D 2C 22 6E 61 6D 65 22 3A 22 4C 69 67 68 74 22 2C 22 73 65 22 3A 22 31 22 2C 22 70 61 6E 65 6C 22 3A 7B 22 69 64 22 3A 22 4C 4D 45 5F 44 6F 77 6E 6C 69 67 68 74 22 2C 22 75 72 6C 22 3A 22 68 74 74 70 73 3A 2F 2F 77 6F 77 6F 6A 61 2E 63 6E 2F 6F 73 73 2F 70 61 6E 65 6C 2F 6C 6D 65 2F 4C 4D',
    b'[2025-11-25 15:05:55:542] RECV[243]:45 5F 44 6F 77 6E 6C 69 67 68 74 2F 76 31 2E 30 2F 69 6E 64 65 78 2E 68 74 6D 6C 22 7D 7D 5D 7D BF 58 3A 64 00 87 78 9E 1E 00 08 BD 4C 5A 00 15 3A A4 00 4C 5A 00 15 3A A4 00 4C 5A 00 18 EB C6 00 02 55 55 0F 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 05 05 01 44 03 CE 00 DE 05 4B 70 00 00 00 00 00 3B 1B 1B 1B 1B 1B 0A 1B 0A 44 03 CE 00 DE 05 4B 70 FF AD 09 40 53 45 30 2E 34 63 35 61 30 30 31 38 65 62 63 36 2F 5F 72 65 67 2C 34 63 35 61 30 30 31 38 65 62 63 36 21 10 FF 78 9E BF 58 3A 64 00 87 78 9E 0F 00 08 BD 4C 5A 00 17 D7 9C 00 4C 5A 00 15 3A A4 00 4C 5A 00 18 EB C6 00 02 55 55 0F 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 05 05 01 44 03',
    b'[2025-11-25 15:05:55:750] RECV[243]:CE 00 DE 05 4B 70 00 00 00 00 00 3B 1B 1B 1B 1B 1B 0A 1B 0A 44 03 CE 00 DE 05 4B 70 FF AD 09 40 53 45 30 2E 34 63 35 61 30 30 31 38 65 62 63 36 2F 5F 72 65 67 2C 34 63 35 61 30 30 31 38 65 62 63 36 21 10 FF 78 9E BF 58 3A 64 00 87 78 9E 18 00 08 BD 4C 5A 00 1A 2E 48 00 4C 5A 00 15 3A A4 00 4C 5A 00 18 EB C6 00 02 55 33 0F 77 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 05 03 01 44 03 CE 00 DE 05 4B 70 00 00 00 00 00 3B 1B 1B 1B 1B 1B 0A 1B 0A 44 03 CE 00 DE 05 4B 70 FF AD 09 40 53 45 30 2E 34 63 35 61 30 30 31 38 65 62 63 36 2F 5F 72 65 67 2C 34 63 35 61 30 30 31 38 65 62 63 36 21 10 FF 78 9E BF 58 3A 64 00 8C 78 9E 0C 00 08 BC 4C 5A 00 19 86 72 00 4C 5A 00 15 3A A4 00 4C 5A 00 18 EB',
    b'[2025-11-25 15:05:55:752] RECV[115]:C6 00 02 55 44 0F 66 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 05 04 01 64 45 CF 00 4B 70 F5 58 00 00 00 00 00 40 1B 1B 1B 1B 1B 0A 1B 0A 64 45 CF 00 4B 70 F5 58 FF B1 10 FF 03 01 00 EA 01 00 00 00 00 00 00 5E 01 20 78 B5 1C DD DD 7B 22 76 65 72 22 3A 22 31 2E 30 22 2C 22 6E 6F 64 65 22 3A 7B 22 76 65 72',
]


def _device(master: int, stop: threading.Event, replies: dict, log: list):
    """模拟监控器：解析请求，按 (token, id) 回应答，并故意把两帧粘在一起发送。"""
    buf = b""
    while not stop.is_set():
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        buf += chunk
        while True:
            i = buf.find(P)
            if i < 0:
                break
            j = buf.find(P, i + len(P))
            if j < 0:
                r, _, _ = select.select([master], [], [], 0.1)
                if r:
                    break                       # 还有数据在路上
                j = len(buf)
            msg = uapps.UappsMessage.decode(buf[i + len(P):j])
            log.append(msg)
            buf = buf[j:]
            ack = replies.pop((msg.token, msg.msg_id), None)
            if ack is None:
                continue
            data = P + ack.encode()
            if msg.msg_id == 2:                 # 第二个请求：噪声 + 两个连着的帧
                data = b"\x99\x1b\x1b\x1b" + data + P + uapps.UappsMessage(
                    type=uapps.MsgType.CON, code=0x45, msg_id=99, token=b"\x07\xff", payload=b"evt").encode()
            os.write(master, data)


def loopback_test() -> list[str]:
    problems = []
    master, slave = pty.openpty()
    got = []
    link = PlcpSerial(on_frame=got.append, idle_gap=0.05)
    link.open(os.ttyname(slave), 115200)
    stop = threading.Event()
    seen = []
    ack1 = uapps.UappsMessage(type=uapps.MsgType.ACK, code=0x45, msg_id=1, token=b"\xaa\xff",
                              options=[(uapps.OPT_CONTENT, b"\x10")], payload=b"\x01\x02\x03")
    ack2 = uapps.UappsMessage(type=uapps.MsgType.ACK, code=0x44, msg_id=2, token=b"\xbb\xff")
    replies = {(b"\xaa\xff", 1): ack1, (b"\xbb\xff", 2): ack2}
    t = threading.Thread(target=_device, args=(master, stop, replies, seen), daemon=True)
    t.start()
    try:
        r1 = uapps.UappsMessage.request("get.con", "@0/1", msg_id=1, token=b"\xaa\xff")
        t0 = time.monotonic()
        frames = link.request(r1, timeout=1.5)
        rtt = (time.monotonic() - t0) * 1000
        if not frames or frames[0].msg.code != 0x45 or frames[0].msg.payload != b"\x01\x02\x03":
            problems.append(f"回环 1：应答不符 {frames and frames[0].msg}")
        if rtt > 400:
            problems.append(f"回环 1：往返耗时异常 {rtt:.0f} ms")
        r2 = uapps.UappsMessage.request("put.con", "@0/1/1", msg_id=2, token=b"\xbb\xff")
        frames = link.request(r2, timeout=1.5)
        if not frames or frames[0].msg.code != 0x44:
            problems.append(f"回环 2：应答不符 {frames and frames[0].msg}")
        time.sleep(0.2)
        noise = [f for f in got if f.noise]
        good = [f for f in got if not f.noise]
        if b"".join(f.raw for f in noise) != b"\x99\x1b\x1b\x1b":
            problems.append(f"噪声提取不符: {[f.raw for f in noise]}")
        if [f.msg.code for f in good] != [0x45, 0x44, 0x45] or good[2].msg.payload != b"evt":
            problems.append(f"收帧序列不符: {[(f.msg.code, f.msg.payload) for f in good]}")
        if [m.rsl for m in seen] != ["@0/1", "@0/1/1"]:
            problems.append(f"设备侧收到的 RSL 不符: {[m.rsl for m in seen]}")
        t0 = time.monotonic()
        if link.request(uapps.UappsMessage.request("get.con", "@0/2", msg_id=3, token=b"\xcc\xff"), timeout=0.4):
            problems.append("回环 3：不应答的请求却收到了应答")
        elif (time.monotonic() - t0) < 0.35 or link.timeouts != 1:
            problems.append("回环 3：超时统计不符")
    finally:
        stop.set()
        link.close()
        os.close(master)
        os.close(slave)
    return problems


def make_record(frame: bytes, *, seq: int, hop: bytes, src: bytes, dst: bytes, dest_type: int = 0,
                domain: int = 0x6E39, signal: int = 0x1E, hops_left: int = 5, level_tx: int | None = None,
                node37: int = 0) -> bytes:
    """按监控记录的格式拼一条记录，各字段的含义见 transport.MonitorInfo。"""
    tkl = frame[0] & 0x0F
    info = (domain.to_bytes(2, "big") + bytes([signal, 0]) + seq.to_bytes(2, "big") + hop + b"\x00" + src + b"\x00"
            + dst + bytes([dest_type, 0x02, 0x55, (level_tx if level_tx is not None else hops_left) * 0x11, 0x0F, node37])
            + b"\x00" * 27)
    header = (bytes([0x05, hops_left, 0x01]) + frame[:4 + tkl] + b"\x00" * (8 - tkl)
              + (len(P) + len(frame)).to_bytes(2, "big"))
    body = info + header + P + frame
    return MAGIC + len(body).to_bytes(2, "big") + body


def parse_stream(parts, idle_gap: float = 0.30, t0: float = 100.0):
    """parts: [(数据, 之后停顿的秒数)]，依次喂给分帧器；最后按线路长时间空闲收尾。"""
    sp = StreamParser(idle_gap=idle_gap)
    out, t = [], t0
    for data, pause in parts:
        out += sp.feed(data, t)
        t += pause
    out += sp.flush(t + RECORD_TIMEOUT + 1)
    return out, sp


def monitor_record_test() -> list[str]:
    """监控记录分帧：真实记录整条 / 逐字节 / 中途停顿喂入，结果必须一致；坏记录和残缺记录要能恢复。"""
    problems = []
    recs = [bytes.fromhex(h) for h in MONITOR_RECORDS]
    whole, sp = parse_stream([(b"".join(recs), 0)])
    expect = [r[82:] for r in recs]
    if [f.raw for f in whole] != expect or any(f.noise or f.msg is None or f.monitor is None for f in whole):
        return [f"整条喂入：切出的帧不符 {[(len(f.raw), f.noise, f.error) for f in whole]}"]
    bytewise, sp2 = parse_stream([(bytes([b]), 0) for r in recs for b in r])
    if [(f.raw, f.record_header) for f in bytewise] != [(f.raw, f.record_header) for f in whole] or sp2.pending:
        problems.append("逐字节喂入：结果与整条喂入不一致")
    if [f.record_header for f in whole] != [r[65:82] for r in recs]:
        problems.append("记录头（记录内第 65~81 字节）不符")

    m = whole[2].monitor                       # 被 198712 转发的那一步
    got = (m.seq, m.last_hop, m.source, m.dest, m.relayed, m.hops_total, m.hops_left, m.level_tx, m.node37)
    if got != (0x08C1, b"\x4c\x5a\x00\x19\x87\x12", b"\x4c\x5a\x00\x15\x3a\xa4", b"\x4c\x5a\x00\x18\xeb\xc6",
               True, 5, 4, 0x44, 0x88):
        problems.append(f"转发记录的网络信息不符 {got}")
    if monitor_route(m) != "4C5A00153AA4 → 4C5A00198712（转发） → 4C5A0018EBC6  帧序号 0x08C1":
        problems.append(f"路由摘要不符: {monitor_route(m)}")
    b = whole[3].monitor                       # 广播搜索
    if (not b.broadcast() or b.dest != b"\xff\x03\x00\x00\x00\x00" or whole[3].msg.msg_id != 0xDB
            or whole[3].msg.rsl.lower() != "@0.ffffffffffff/_srch"):
        problems.append(f"广播记录不符 {b}")
    checks = [(0, 0x45, 0xD0, "f5580edf", 159), (4, 3, 0, "3f53", 17), (5, 3, 0, "3f53", 21),
              (6, 2, 0x4BA, "96ec", 10), (7, 3, 0x5E, "3720de01", 0)]
    for i, code, mid, tok, plen in checks:
        msg = whole[i].msg
        if (msg.code, msg.msg_id, msg.token) != (code, mid, bytes.fromhex(tok)) or len(msg.payload) != plen:
            problems.append(f"记录 {i} 的报文不符: {msg.code:#x} id={msg.msg_id} token={msg.token.hex()} 载荷 {len(msg.payload)}")
    if whole[6].msg.payload != bytes.fromhex("02f00000010400e61004") or whole[7].monitor.relayed:
        problems.append("本机抓包的两条记录不符")

    # 前导之前有杂散字节、设备对自己串口请求的应答不带记录、记录中途停顿 200 ms
    parts = [(b"\x00\x0f" + SWITCH_ACK, 0.05), (recs[0][:100], 0.2), (recs[0][100:], 0.5), (b"".join(recs[1:]), 0)]
    paused, _ = parse_stream(parts)
    noise = [f.raw for f in paused if f.noise]
    frames = [f for f in paused if not f.noise]
    if noise != [b"\x00\x0f"]:
        problems.append(f"杂散字节提取不符: {noise}")
    if (len(frames) != 1 + len(recs) or frames[0].raw != SWITCH_ACK or frames[0].monitor is not None
            or frames[0].msg.code != 0x44 or frames[0].msg.msg_id != 1):
        problems.append("不带记录的应答未被单独切出")
    if [f.raw for f in frames[1:]] != expect or any(f.monitor is None for f in frames[1:]):
        problems.append("中途停顿的记录切分不符")

    # 长度字段损坏：丢掉魔数后重新同步，这一条的报文被当成不带记录的报文，后面的记录照常解析
    bad = bytearray(recs[1])
    bad[4:6] = b"\x7f\xff"
    out, _ = parse_stream([(bytes(bad) + recs[2] + recs[3], 0)])
    good = [f for f in out if f.monitor is not None]
    bare = [f for f in out if not f.noise and f.monitor is None]
    if [f.raw for f in good] != [recs[2][82:], recs[3][82:]] or [f.raw for f in bare] != [recs[1][82:]]:
        problems.append("长度字段损坏后未能重新同步")
    # 长度合法但载荷开头不是前导
    bad = bytearray(recs[3])
    bad[82] ^= 0xFF
    out, _ = parse_stream([(bytes(bad) + recs[4], 0)])
    if [f.raw for f in out if not f.noise] != [recs[4][82:]]:
        problems.append("载荷开头不是前导的记录未被拒绝")
    # 残缺记录：等满 record_timeout 后按杂散送出，不拖住后面的数据
    sp = StreamParser(idle_gap=0.30)
    t = 100.0
    out = sp.feed(recs[0][:60], t)
    out += sp.flush(t + RECORD_TIMEOUT - 0.5)
    if out:
        problems.append("残缺记录提前被判为损坏")
    out += sp.flush(t + RECORD_TIMEOUT + 0.5)
    if [f.raw for f in out] != [recs[0][:60]] or not out[0].noise:
        problems.append(f"残缺记录未按杂散送出: {[f.raw for f in out]}")
    out = sp.feed(recs[5], t + RECORD_TIMEOUT + 1)
    if [(f.raw, f.monitor is not None) for f in out] != [(recs[5][82:], True)]:
        problems.append("残缺记录之后的数据未恢复")

    # 厂商读取函数还认的两种块：状态块原样送出，带长度前缀的报文当作通报文
    stat = b"\xbf\x58\x3a\x74\x00\x08" + bytes.fromhex("0001000000020003")
    framed = b"\xbf\x58\x3a\x84\x00\x06" + SWITCH_ACK[len(P):]
    out, _ = parse_stream([(stat + framed + recs[0], 0)])
    if (len(out) != 3 or not out[0].noise or "状态块" not in out[0].error or out[1].raw != SWITCH_ACK
            or out[1].monitor is not None or out[2].raw != recs[0][82:]):
        problems.append(f"状态块 / 带长度前缀的报文处理不符: {[(f.noise, f.error, len(f.raw)) for f in out]}")
    return problems


def heartbeat_replay_test() -> list[str]:
    """经虚拟串口按实测时序回放：设备对"切换监控模式"的应答（不带记录），然后是心跳请求、应答两条监控记录，
    请求的记录在中途停顿 39 ms。"""
    put = uapps.parse_hex(uapps.CAPTURED_FRAMES[16])
    ack = uapps.parse_hex(uapps.CAPTURED_FRAMES[17])
    a76, fda = b"\x4c\x5a\x00\x1a\x76\xc9", b"\x4c\x5a\x00\x10\x6f\xda"
    rec_put = make_record(put, seq=0x0765, hop=a76, src=a76, dst=fda)
    if rec_put != bytes.fromhex(MONITOR_RECORDS[7]):
        return ["按格式拼出的监控记录与本机抓到的那条不一致"]
    rec_ack = make_record(ack, seq=0x0766, hop=fda, src=fda, dst=a76, signal=0x16, hops_left=4, node37=0x77)

    master, slave = pty.openpty()
    got = []
    link = PlcpSerial(on_frame=got.append)
    link.open(os.ttyname(slave), 115200)
    stop = threading.Event()

    def device():
        time.sleep(0.2)
        os.write(master, SWITCH_ACK)
        time.sleep(0.1)
        os.write(master, rec_put[:100])
        time.sleep(0.039)                                   # 实测停顿 39 ms
        os.write(master, rec_put[100:])
        time.sleep(0.3)
        os.write(master, rec_ack)
        stop.wait(2)

    threading.Thread(target=device, daemon=True).start()
    stop.wait(1.2)
    link.close()
    stop.set()
    os.close(master)
    os.close(slave)
    problems = []
    if len(got) != 3:
        return [f"回放：应为 3 帧，实际 {len(got)}: {[(f.noise, f.error, len(f.raw)) for f in got]}"]
    if any(f.noise for f in got):
        problems.append(f"回放：出现无前导数据 {[f.raw.hex() for f in got if f.noise]}")
    if got[0].raw != SWITCH_ACK or got[0].monitor is not None or got[0].record_header is not None:
        problems.append("回放：切换监控模式的应答不符")
    m = got[1].msg
    if m is None or (m.type_str(), m.rsl, m.payload) != ("put.con", "@0.4C5A00106FDA/_hbt", b""):
        problems.append(f"回放：心跳请求解析不符 {m and (m.type_str(), m.rsl, len(m.payload))}")
    a = got[2].msg
    if a is None or not a.is_success or not a.payload.endswith(b"}") or a.msg_id != 0x5E or len(a.payload) != 80:
        problems.append(f"回放：心跳应答解析不符 {a and (a.code_str, len(a.payload))}")
    if [f.record_header for f in got[1:]] != [rec_put[65:82], rec_ack[65:82]]:
        problems.append("回放：记录头不符")
    if [(f.monitor.seq, f.monitor.relayed, f.monitor.dest) for f in got[1:]] != [
            (0x0765, False, fda), (0x0766, False, a76)]:
        problems.append(f"回放：网络信息不符 {[(f.monitor.seq, f.monitor.relayed) for f in got[1:]]}")
    return problems


def vendor_log_test() -> list[str]:
    """厂商监控软件日志的前 4 行 RECV（记录跨行）→ 1 帧不带记录的应答 + 5 条监控记录，没有多余数据。"""
    problems = []
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "2025-11-25.log"
        path.write_bytes(VENDOR_LOG_LINES[0] + b"\r\n[2025-11-25 15:05:55:535] CCKQtestDlg::call_back: begin\r\n"
                         + b"\r\n".join(VENDOR_LOG_LINES[1:]) + b"\r\n")
        chunks = list(iter_log_chunks(path))
    if [c[1] for c in chunks] != [243, 243, 243, 115] or any(declared != len(data) for _, declared, data in chunks):
        problems.append(f"日志分片读取不符: {[(d, len(c)) for _, d, c in chunks]}")
    times = [f"{w:%H:%M:%S}.{w.microsecond // 1000:03d}" if w else None for w, _, _ in chunks]
    if times != ["15:05:55.535", "15:05:55.542", "15:05:55.750", "15:05:55.752"]:
        problems.append(f"日志时间戳不符: {times}")
    sp = StreamParser(idle_gap=0.30)
    out = []
    for when, _, data in chunks:
        out += sp.feed(data, when.timestamp())
    out += sp.flush(chunks[-1][0].timestamp() + 10)
    frames = [f for f in out if not f.noise]
    if any(f.noise for f in out):
        problems.append(f"日志里出现无前导数据: {[f.raw.hex() for f in out if f.noise]}")
    if sp.pending:
        problems.append(f"日志末尾有未处理的数据: {bytes(sp.buf).hex()}")
    if len(frames) != 6 or frames[0].raw != SWITCH_ACK or frames[0].monitor is not None:
        return problems + [f"日志解析出的帧数不符: {len(frames)}"]
    if any(f.monitor is None or f.msg is None for f in frames[1:]):
        return problems + ["日志里的监控记录未被识别"]
    got = [(f.msg.msg_id, f.monitor.seq, f.monitor.last_hop, f.monitor.hops_left) for f in frames[1:]]
    if got != [(0xD0, 0x08BC, b"\x4c\x5a\x00\x18\xeb\xc6", 5), (0xCE, 0x08BD, b"\x4c\x5a\x00\x15\x3a\xa4", 5),
               (0xCE, 0x08BD, b"\x4c\x5a\x00\x17\xd7\x9c", 5), (0xCE, 0x08BD, b"\x4c\x5a\x00\x1a\x2e\x48", 3),
               (0xCF, 0x08BC, b"\x4c\x5a\x00\x19\x86\x72", 4)]:
        problems.append(f"日志记录的网络信息不符: {got}")
    reg = frames[2].msg
    # RSL 之外还有两个选项：#12 是要注册的节点 MAC，#14 为 0x10；载荷 78 9E 是 NID
    if ((reg.rsl or "").lower() != "@se0.4c5a0018ebc6/_reg" or reg.payload != b"\x78\x9e"
            or [(n, v) for n, v in reg.options[1:]] != [(12, b"4c5a0018ebc6"), (14, b"\x10")]):
        problems.append(f"注册请求不符: {reg.rsl} {reg.options} {reg.payload.hex()}")
    t = datetime.fromtimestamp(frames[1].timestamp)
    if f"{t:%H:%M:%S}.{t.microsecond // 1000:03d}" != "15:05:55.542":
        problems.append("帧的时间戳不是最后一个字节到达的时刻")
    return problems


def vendor_cells_test() -> list[str]:
    """日志模式表格的单元格：按厂商监控软件列表的列顺序和写法，从真实记录里取值（期望值是按偏移手算的）。"""
    problems = []
    recs = [bytes.fromhex(h) for h in MONITOR_RECORDS]
    frames, _ = parse_stream([(b"".join(recs), 0)])
    cells = record_cells(frames[2])            # 主机 153AA4 发出的 _load 请求，经 198712 转发
    expect = ["基础报文", "789e", "12", "0", "4c5a00198712", "0", "4c5a00153aa4", "0", "4c5a0018ebc6", "0",
              "2241", "2", "5", "4", "64", recs[2][82:].hex(),
              "    id= 208    请求方法/响应码= 01    版本= 1    类型= 0    token= f5580edf00000000"]
    if cells != expect:
        problems.append(f"转发记录的单元格不符: {cells}")
    head = record_cells(frames[3])[:15]        # 广播搜索：目的地址类型 01
    if head != ["基础报文", "789e", "30", "0", "4c5a00153aa4", "0", "4c5a00153aa4", "1", "ff0300000000", "0",
                "2269", "2", "5", "5", "40"]:
        problems.append(f"广播记录的单元格不符: {head}")
    resp = record_cells(frames[0], "解读", "@se0.4c5a0018ebc6/_load")[-2]
    if not resp.startswith("2.05 Content  ← @se0.4c5a0018ebc6/_load  载荷(159): 03 01 02 EB"):
        problems.append(f"应答的解读列不符: {resp}")
    spaced = record_cells(frames[5], "HEX 空格")[-2]
    if spaced != uapps.hexstr(recs[5][82:]):
        problems.append(f"带空格的应用层数据包不符: {spaced}")
    bare = record_cells(Frame(SWITCH_ACK))
    if bare != ["串口直收"] + [""] * 14 + [SWITCH_ACK.hex(), "    id= 1    请求方法/响应码= 44    版本= 1    类型= 2    token= 002d000000000000"]:
        problems.append(f"无记录报文的单元格不符: {bare}")
    broken = record_cells(Frame(P + bytes.fromhex("ff ff ff ff")), "解读")
    if broken[0] != "串口直收" or broken[-1] != "解析失败: 版本号 3 不支持（期望 1）" or broken[-2] != uapps.hexstr(P + b"\xff" * 4):
        problems.append(f"解析不了的报文的单元格不符: {broken}")
    noise = record_cells(Frame(b"\x00\x0f", noise=True))
    if noise != ["杂散数据"] + [""] * 14 + ["00 0F", "非帧数据（未找到前导）"]:
        problems.append(f"杂散数据的单元格不符: {noise}")
    if len(MONITOR_COLUMNS) != 20 or len(record_cells(frames[0])) + 3 != len(MONITOR_COLUMNS) or len(EXT_COLUMNS) != 19:
        problems.append("列定义的数目变了")
    return problems


def template_test() -> list[str]:
    from . import presets as pr
    problems = []
    lib = TemplateLibrary().load()
    refs = [p.template_ref for p in load_presets() if p.template_ref]
    missing = [r for r in refs if not lib.get(r)]
    if missing:
        problems.append(f"找不到模板: {missing}")
    for tpl in list(lib.by_key.values()):
        try:
            if tpl.is_variable:
                fv = {fl.name: fl.choices[-1][1] for fl in tpl.variable.flags if fl.choices}
                # 只给"有数据定义且标志取值匹配"的字段喂默认值
                enc = pr.encode_variable(tpl.variable, fv, {})
                pr.decode_variable(tpl.variable, enc)
            else:
                enc = pr.encode_fields(tpl.fields, {})
                pr.decode_fields(tpl.fields, enc)
        except pr.TemplateValueError as ex:
            problems.append(f"模板 {tpl.name} 往返失败: {ex}")
    if not pdf_presets():
        problems.append("PLCP 文档预置指令为空")
    # 厂商监控软件切换监控模式的那一帧，与它程序里内嵌的命令逐字节相同
    if (P + monitor_switch(True).encode()).hex() != "1b1b1b1b1b0a1b0a42030100002dffa740302f31312f31ff0100":
        problems.append("切换监控模式的命令帧与厂商程序里的不一致")
    switch = [p for p in pdf_presets() if p.rsl == "@0/11/1"]
    if len(switch) != 2 or sorted(p.data for p in switch) != ["0000", "0100"]:
        problems.append("监控模式预置指令不符")
    return problems


class _FakeBle:
    """在虚拟串口上模拟 BleSerial 的接口（open / read / write / shutdown / dropped），没有蓝牙适配器也能测试
    PlcpSerial 的蓝牙路径。write() 像真正的 BLE 一样分段写。"""
    tty = ""                      # 由测试设置：虚拟串口从端的设备名

    def __init__(self, address, on_status=None):
        self.address = bluetooth.normalize_address(address)
        self.on_status = on_status
        self.name = "ET07_TEST0000"
        self.mtu = 247
        self.ser = None
        self._stop = threading.Event()
        self._dropped = False

    @property
    def is_open(self) -> bool:
        return self.ser is not None and self.ser.is_open and not self._stop.is_set() and not self._dropped

    @property
    def dropped(self) -> bool:
        return self._dropped

    def describe(self) -> str:
        return f"{self.name} ({self.address})  服务 FFE1：FFE2 接收 / FFE3 发送  MTU {self.mtu}"

    def _say(self, text):
        if self.on_status:
            self.on_status(text)

    def open(self, connect_timeout: float = 30.0):
        self._say(f"正在连接 {self.address} …")
        self.ser = serial.Serial()
        self.ser.port, self.ser.baudrate, self.ser.timeout = self.tty, 115200, 0.05
        self.ser.dtr = self.ser.rts = False
        self.ser.open()
        self._say(f"蓝牙已连接：{self.describe()}")

    def read(self, size: int = 4096) -> bytes:
        if self._dropped:
            raise OSError("蓝牙连接已断开")
        if not self.is_open:
            return b""
        return self.ser.read(size)

    def write(self, data: bytes):
        if not self.is_open:
            raise OSError("蓝牙没有连接")
        step = max(20, self.mtu - 3) if self.mtu else 20
        for i in range(0, len(data), step):
            self.ser.write(data[i:i + step])
        self.ser.flush()

    def flush(self):
        pass

    def wakeup_safe(self):
        pass

    def close(self):
        self._stop.set()

    def drop(self):
        """模拟连接意外断开（BlueZ 报告 Connected=false）。"""
        self._dropped = True
        self.ser.close()
        self._say("蓝牙连接已断开")

    def shutdown(self):
        self._stop.set()
        if self.ser is not None and self.ser.is_open:
            self.ser.close()


def _ble_device(master: int, stop: threading.Event, seen: list):
    """模拟蓝牙监控器。收到的东西用工具自己的分帧器切（和真正的设备一样按前导 / 记录长度认帧）。
    对“进入 / 退出监控模式”回 2.04 应答，应答分两段发；进入监控模式后把一条真实格式的监控记录分三段转发过来。"""
    parser = StreamParser(0.05, 0.05)
    a76, fda = b"\x4c\x5a\x00\x1a\x76\xc9", b"\x4c\x5a\x00\x10\x6f\xda"
    rec = make_record(uapps.parse_hex(uapps.CAPTURED_FRAMES[16]), seq=0x0765, hop=a76, src=a76, dst=fda)
    while not stop.is_set():
        ready, _, _ = select.select([master], [], [], 0.03)
        now = time.monotonic()
        try:
            frames = parser.feed(os.read(master, 4096), now) if ready else parser.flush(now)
        except OSError:
            break
        for frame in frames:
            msg = frame.msg
            if msg is None:
                continue
            seen.append(msg)
            if msg.rsl == "@0/11/1":
                os.write(master, SWITCH_ACK[:5])
                time.sleep(0.02)
                os.write(master, SWITCH_ACK[5:])
                if msg.payload == b"\x01\x00":
                    for piece in (rec[:30], rec[30:100], rec[100:]):
                        time.sleep(0.01)
                        os.write(master, piece)
            elif msg.rsl == "@0/2":
                os.write(master, P + uapps.UappsMessage(type=uapps.MsgType.ACK, code=0x45, msg_id=msg.msg_id,
                                                         token=msg.token, payload=b"\x4c\x5a\x00\x12\x3a\x0c").encode())


def bluetooth_test() -> list[str]:
    """蓝牙模块里不碰适配器的部分：地址的写法、UUID 缩写、监控器的识别、下拉列表里的文字和排序。"""
    problems = []
    for text in ("F1:F2:1A:65:34:10", " f1f21a653410 ", "f1-f2-1a-65-34-10"):
        if not bluetooth.is_address(text) or bluetooth.normalize_address(text) != "F1:F2:1A:65:34:10":
            problems.append(f"地址 {text!r} 没有被认出 / 规范化")
    for text in ("", "/dev/ttyUSB0", "F1:F2:1A:65:34", "F1:F2:1A:65:34:1G", "COM3"):
        try:
            bad = bluetooth.is_address(text) or bluetooth.normalize_address(text)
        except ValueError:
            bad = False
        if bad:
            problems.append(f"{text!r} 不应被当成蓝牙地址")
    if (bluetooth.short_uuid(bluetooth.BLE_SERVICE), bluetooth.short_uuid(bluetooth.BLE_NOTIFY),
            bluetooth.short_uuid(bluetooth.BLE_WRITE)) != ("FFE1", "FFE2", "FFE3"):
        problems.append("透传服务的 UUID 缩写不符")
    if (bluetooth.short_uuid("00001800-0000-1000-8000-00805F9B34FB") != "1800"
            or bluetooth.short_uuid("6e400001-b5a3-f393-e0a9-e50e24dcca9e") != "6E400001-B5A3-F393-E0A9-E50E24DCCA9E"):
        problems.append("UUID 缩写不符")

    def info(name, uuids=(), rssi=-50, **extra):
        return bluetooth.device_info({"Address": "F1:F2:1A:65:34:10", "AddressType": "random", "Alias": name,
                                      "RSSI": rssi, "UUIDs": list(uuids), "Paired": False, "Connected": False, **extra})

    ffe1 = [bluetooth.BLE_SERVICE]
    cases = [(info("ET07_BLE653410"), True, "名称前缀"), (info("et07_lower", ffe1), True, "前缀不分大小写"),
             (info("BM_DEVICE", ffe1), True, "只广播了透传服务"), (info("BM_DEVICE"), False, "普通设备"),
             (info("", ffe1, Name="ET07_ONLYNAME"), True, "只有 Name 没有 Alias")]
    for dev, want, why in cases:
        if dev["monitor"] is not want:
            problems.append(f"监控器识别不符（{why}）: {dev['name']!r} → {dev['monitor']}")
    dev = info("ET07_BLE653410", ffe1 + ["00001800-0000-1000-8000-00805f9b34fb"], -52)
    if (dev["address"], dev["type"], dev["name"], dev["rssi"], dev["uuids"], dev["paired"], dev["connected"]) != (
            "F1:F2:1A:65:34:10", "random", "ET07_BLE653410", -52, ["FFE1", "1800"], False, False):
        problems.append(f"设备信息不符: {dev}")
    if bluetooth.device_label(dev) != "★ ET07_BLE653410 (F1:F2:1A:65:34:10)  -52 dBm":
        problems.append(f"下拉列表的文字不符: {bluetooth.device_label(dev)}")
    stale = dict(dev, fresh=False)
    if bluetooth.device_label(stale) != "★ ET07_BLE653410 (F1:F2:1A:65:34:10)  -52 dBm  （本次没听到）":
        problems.append(f"本次没听到的设备应标注: {bluetooth.device_label(stale)}")
    if bluetooth.device_label(info("", rssi=None)) != "(无名) (F1:F2:1A:65:34:10)":
        problems.append(f"无名设备的文字不符: {bluetooth.device_label(info('', rssi=None))}")
    # 排序：监控器在前，其中本次听到的在前、信号强的在前
    a, b = info("ET07_A", rssi=-70), info("ET07_B", rssi=-60)
    c, d = info("其它", rssi=-30), info("其它2", rssi=-90)
    b["fresh"] = False
    if sorted([c, b, a, d], key=bluetooth._rank) != [a, b, c, d]:
        problems.append(f"扫描结果的排序不符: {[x['name'] for x in sorted([c, b, a, d], key=bluetooth._rank)]}")
    return problems


def ble_loopback_test() -> list[str]:
    """PlcpSerial 的蓝牙路径（BleSerial 用虚拟串口模拟）：连上后自动发“进入监控模式”，收下应答和分段的监控记录；
    断开前自动发“退出监控模式”，应答收到之后才真正断开；连接意外断开时要报告出来。"""
    problems = []
    master, slave = pty.openpty()
    _FakeBle.tty = os.ttyname(slave)
    got, seen, events, errors = [], [], [], []
    link = PlcpSerial(on_frame=got.append, on_error=errors.append,
                      on_status=lambda text: events.append(f"状态: {text}"),
                      on_connected=lambda: events.append("connected"),
                      on_closed=lambda: events.append("closed"))
    stop = threading.Event()
    threading.Thread(target=_ble_device, args=(master, stop, seen), daemon=True).start()
    real = bluetooth.BleSerial
    bluetooth.BleSerial = _FakeBle          # open_ble() 用到时才从 bluetooth 模块里取 BleSerial
    try:
        link.open_ble("f1-f2-1a-65-34-10", enter_monitor=True, wait=False)
        deadline = time.monotonic() + 3
        while len(got) < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        if not link.is_open or not link.is_ble or link.ble.address != "F1:F2:1A:65:34:10" or not link.enters_monitor:
            problems.append(f"蓝牙链路没有打开: {link.is_open} {link.ble and link.ble.address}")
        first = [(m.type_str(), m.rsl, m.payload.hex()) for m in seen[:2]]
        if not first or first[0] != ("put.con", "@0/11/1", "0100"):
            problems.append(f"连上后应先发“进入监控模式”: {first}")
        if (len(got) < 2 or [f.noise for f in got] != [False] * len(got) or got[0].raw != SWITCH_ACK
                or got[0].monitor is not None or len(got) < 2 or got[1].monitor is None or got[1].monitor.seq != 0x0765):
            problems.append(f"应答 / 监控记录不符: {[(f.noise, f.error, len(f.raw)) for f in got[:4]]}")
        if events[:2] != ["状态: 正在连接 F1:F2:1A:65:34:10 …", "状态: 蓝牙已连接：ET07_TEST0000 (F1:F2:1A:65:34:10)  "
                          "服务 FFE1：FFE2 接收 / FFE3 发送  MTU 247"] or "connected" not in events[:3]:
            problems.append(f"状态提示 / 连接回调的顺序不符: {events[:4]}")
        frames = link.request(uapps.UappsMessage.request("get.con", "@0/2", msg_id=5, token=b"\x00\x07"), timeout=1.5)
        if len(frames) != 1 or frames[0].msg.payload != b"\x4c\x5a\x00\x12\x3a\x0c" or link.timeouts:
            problems.append(f"经蓝牙的请求-应答不符: {[f.msg and f.msg.payload for f in frames]}")

        # 断开：先发“退出监控模式”，应答收到之后才收尾
        events.clear()
        got.clear()
        t0 = time.monotonic()
        link.close()
        if len(got) != 1 or got[0].raw != SWITCH_ACK or got[0].noise:
            problems.append(f"断开前应收到“退出监控模式”的应答: {[(f.noise, f.raw.hex()) for f in got]}")
        if (seen[-1].type_str(), seen[-1].rsl, seen[-1].payload) != ("put.con", "@0/11/1", b"\x00\x00"):
            problems.append(f"断开前应发“退出监控模式”: {seen[-1].type_str()} {seen[-1].rsl} {seen[-1].payload.hex()}")
        if not 0.5 < time.monotonic() - t0 < 3:
            problems.append(f"断开耗时异常: {time.monotonic() - t0:.2f} s")
        if link.is_open or link.ble is not None or link.ser is not None or link._thread is not None:
            problems.append("close() 之后链路应已清理")
        if errors or "closed" in events:
            problems.append(f"正常断开不应报错: {errors} {events}")

        # 不进监控模式；连接意外断开
        events.clear()
        link.open_ble("F1:F2:1A:65:34:10", enter_monitor=False, wait=False)
        deadline = time.monotonic() + 3
        while "connected" not in events and time.monotonic() < deadline:
            time.sleep(0.02)
        n = len(seen)
        if "connected" not in events or not link.is_open:
            problems.append(f"第二次连接没有成功: {events}")
        if len(seen) != n:
            problems.append("不进监控模式时，连上后不应发任何命令")
        link.ble.drop()
        deadline = time.monotonic() + 3
        while "closed" not in events and time.monotonic() < deadline:    # 读线程发现断开之后才会回调
            time.sleep(0.02)
        if link.is_open or "closed" not in events or not any("蓝牙连接已断开" in t for t in events):
            problems.append(f"意外断开应被报告（状态 + on_closed）: {link.is_open} {events}")
    finally:
        stop.set()
        bluetooth.BleSerial = real
        link.close()
        os.close(master)
        os.close(slave)
    return problems


def bluetooth_busy_test() -> list[str]:
    """别的程序正连着的蓝牙设备：不去连它，收尾时也不去断它（用假的 D-Bus 层模拟 bluetoothd 的属性和调用）。
    自己刚断开的设备则要等它真的断开再连。"""
    state = {"connected": True}
    calls = []
    dev = "/org/bluez/hci0/dev_F1_F2_1A_65_34_10"

    class Proxy:
        def __init__(self, path):
            self.path = path

        def connect(self, *_args):
            pass

        def get_cached_property(self, _name):
            return None

    def fake_objects(_bus):
        return {
            "/org/bluez/hci0": {f"{bluetooth.BLUEZ}.Adapter1": {"Powered": True}},
            dev: {f"{bluetooth.BLUEZ}.Device1": {}},
            dev + "/service0001": {f"{bluetooth.BLUEZ}.GattService1": {"UUID": bluetooth.BLE_SERVICE}},
            dev + "/service0001/char0001": {f"{bluetooth.BLUEZ}.GattCharacteristic1": {"UUID": bluetooth.BLE_NOTIFY,
                                                                                     "Flags": ["notify"]}},
            dev + "/service0001/char0002": {f"{bluetooth.BLUEZ}.GattCharacteristic1": {"UUID": bluetooth.BLE_WRITE,
                                                                                     "Flags": ["write-without-response"]}},
        }

    def fake_get(_proxy, _iface, name):
        return {"Connected": state["connected"], "ServicesResolved": True, "Alias": "ET07_BUSY"}.get(name, False)

    def fake_call(_proxy, method, variant=None, timeout_ms=-1):
        calls.append(method)
        if method == "Connect":
            state["connected"] = True

    saved = {name: getattr(bluetooth, name) for name in ("system_bus", "find_adapter", "objects", "_proxy", "_get", "_call")}
    bluetooth._LEAVING.pop("F1:F2:1A:65:34:10", None)
    bluetooth.system_bus = lambda: None
    bluetooth.find_adapter = lambda bus: ("/org/bluez/hci0", {"Powered": True})
    bluetooth.objects = fake_objects
    bluetooth._proxy = lambda bus, path, iface: Proxy(path)
    bluetooth._get = fake_get
    bluetooth._call = fake_call
    try:
        link = bluetooth.BleSerial("F1:F2:1A:65:34:10")
        try:
            link.open()
            problems = ["别的程序连着的设备不应该被打开"]
        except RuntimeError as ex:
            problems = [] if "已经连着别的程序" in str(ex) else [f"拒绝的理由不符: {ex}"]
        if any(m in calls for m in ("Connect", "StartNotify", "Disconnect")):
            problems.append(f"设备被别的程序占用时，不应该去连接 / 订阅 / 断开它: {calls}")

        # 自己刚断开（_LEAVING 里有记录）：等它断开后再连，这次可以连
        bluetooth._LEAVING["F1:F2:1A:65:34:10"] = time.monotonic()

        def drop():
            time.sleep(0.3)
            state["connected"] = False
        threading.Thread(target=drop, daemon=True).start()
        calls.clear()
        link = bluetooth.BleSerial("F1:F2:1A:65:34:10")
        t0 = time.monotonic()
        link.open()
        if not link.is_open or not 0.2 < time.monotonic() - t0 < 4:
            problems.append(f"自己刚断开的设备应等它断开后连上（约 0.3 秒）: {link.is_open} {time.monotonic() - t0:.2f} s")
        if calls[:2] != ["Connect", "StartNotify"] or link.name != "ET07_BUSY":
            problems.append(f"等断开之后的连接过程不符: {calls} {link.name}")
        link.shutdown()
        if calls[-1] != "Disconnect" or "F1:F2:1A:65:34:10" not in bluetooth._LEAVING:
            problems.append(f"自己建立的连接收尾时应断开它并记下时刻: {calls}")
    finally:
        for name, value in saved.items():
            setattr(bluetooth, name, value)
        bluetooth._LEAVING.pop("F1:F2:1A:65:34:10", None)
    return problems


def _ota_device(master: int, stop: threading.Event, image: bytes, mode: str, seen: list, faults: list):
    """模拟固件：按厂商流程检查升级请求和每个数据包，回 2.05。mode = ok / error（升级请求回 4.04）/ mute（数据包不应答）。
    ok 模式下故意不回第 1 包的第一次发送，逼上位机重发。"""
    parser = StreamParser(0.04, 0.04, lambda key: True)
    state = {"next": 0, "parts": {}, "dropped": False}
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

    def reply(msg, code=0x45, payload=b""):
        os.write(master, P + uapps.UappsMessage(type=uapps.MsgType.ACK, code=code, msg_id=msg.msg_id, token=msg.token,
                                                payload=payload).encode())

    while not stop.is_set():
        r, _, _ = select.select([master], [], [], 0.02)
        now = time.monotonic()
        try:
            frames = parser.feed(os.read(master, 4096), now) if r else parser.flush(now)
        except OSError:
            break
        for f in frames:
            msg = f.msg
            if msg is None:
                faults.append(f"设备收到解析不了的帧: {f.error}")
                continue
            seen.append(msg)
            tail = ota.tail_of(msg.rsl)
            if tail == ota.UPDATE:
                obj = json.loads(msg.payload)
                if (msg.type, msg.code) != (uapps.MsgType.CON, uapps.Method.PUT) or msg.option(uapps.OPT_CONTENT) != b"\x00":
                    faults.append(f"升级请求的类型 / 方法 / 选项不对: {msg.type_str()} {msg.options}")
                if (obj.get("size"), obj.get("blkSize"), obj.get("oldVer"), obj.get("fileLostDelayMs")) != (len(image), 350, "V0102", 1000) \
                        or set(obj) != {"tkn", "size", "blkSize", "oldVer", "fileLostDelayMs"}:
                    faults.append(f"升级请求内容不符: {obj}")
                if len(obj.get("tkn", "")) != 8 or not all(c in alphabet for c in obj["tkn"]):
                    faults.append(f"tkn 不符: {obj.get('tkn')!r}")
                reply(msg, code=0x84 if mode == "error" else 0x45, payload=b'{"state":0}')
            elif tail == ota.FILE:
                b = ota.parse_block(msg.payload)
                n = state["next"]
                if b is None or not b.crc_ok or not b.length_ok or b.reserved != b"\x00\x00":
                    faults.append(f"第 {n} 包的头或 CRC 不对")
                elif b.block != n:
                    faults.append(f"包号跳变: 期望 {n}，收到 {b.block}")
                elif b.data != image[n * 350:(n + 1) * 350]:
                    faults.append(f"第 {n} 包的数据与文件不符")
                if mode == "mute":
                    continue
                if b is not None and b.block == 1 and not state["dropped"]:
                    state["dropped"] = True            # 第一次发来的第 1 包不回应答
                    continue
                reply(msg)
                state["parts"][b.block] = b.data
                state["next"] = max(state["next"], b.block + 1)
            elif tail == ota.VERSION:
                reply(msg, payload=b'{"ver":"V0102"}')
            elif tail == ota.DID:
                reply(msg, payload=b"\x12\x34")
            elif tail == "/0/_info":
                reply(msg, payload=b"PLCLME_DEMO_LME4015B_PLH_S_V0102(20230303)")
            else:
                faults.append(f"意外的请求 {msg.rsl}")
    state["image"] = b"".join(state["parts"][i] for i in sorted(state["parts"]))


def ota_test() -> list[str]:
    """固件升级：数据包格式、升级请求、位图的纯函数检查，再在模拟固件上走一遍升级（含丢应答重发、
    设备回错误码、设备不应答、用户停止）和三个只读查询。"""
    problems = []

    # ---- 纯函数
    def crc_slow(data):
        c = 0
        for byte in data:
            c ^= byte << 8
            for _ in range(8):
                c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
        return c

    if ota.crc16(b"123456789") != 0x31C3:
        problems.append("CRC-16/XMODEM 的标准校验值不对")
    body = b"\x00\x00\x01\x02" + b"\x00\x01" + b"\x00\x00" + b"\xab"
    want = b"\xaa\x55" + crc_slow(body).to_bytes(2, "big") + body
    if ota.block_payload(0x0102, b"\xab") != want:
        problems.append(f"数据包头的布局不对: {ota.block_payload(0x0102, b'\xab').hex()}")
    blk = ota.parse_block(want)
    if blk is None or (blk.block, blk.data, blk.crc_ok, blk.length_ok, blk.reserved) != (0x0102, b"\xab", True, True, b"\x00\x00"):
        problems.append(f"parse_block 与 block_payload 不互逆: {blk}")
    bad = bytearray(want)
    bad[-1] ^= 1
    if ota.parse_block(bytes(bad)).crc_ok or ota.parse_block(want[:-1]).length_ok:
        problems.append("CRC 错误 / 载荷被截断时没有标出来")
    if ota.parse_block(want[1:]) is not None or ota.parse_block(want[:8]) is not None or ota.parse_block(b"") is not None:
        problems.append("魔数不对或不足 12 字节的载荷应当返回 None")
    if ota.update_json("aB3xY9kQ", 515, 350, "V0102", 2000) != \
            b'{"tkn":"aB3xY9kQ","size":515,"blkSize":350,"oldVer":"V0102","fileLostDelayMs":2000}':
        problems.append(f"升级请求的 JSON 不符: {ota.update_json('aB3xY9kQ', 515, 350, 'V0102', 2000)}")
    q = uapps.UappsMessage.request("get.con", ota.rsl_for("", ota.LOST), msg_id=3, token=b"\x00\x09",
                                   pre_options=[(uapps.OPT_OTA_TKN, b"tkn=aB3xY9kQ")])
    qhex = "420103000009" "1c" "746b6e3d6142337859396b51" "ff" "ad03" "40302f6f74612f66696c652f6c6f7374"
    if q.encode().hex() != qhex:
        problems.append(f"查询丢失包的帧不符: {q.encode().hex()}")
    back = uapps.UappsMessage.decode(bytes.fromhex(qhex))
    if back.encode() != q.encode() or back.pre_options != [(1, b"tkn=aB3xY9kQ")] or back.rsl != "@0/ota/file/lost" \
            or back.options != [(10, b"@0/ota/file/lost")] or ota.tail_of(back.rsl) != ota.LOST:
        problems.append(f"查询丢失包的帧解码不互逆: {back.pre_options} {back.options} {back.rsl}")
    if ota.request_lines(back) != ["OTA 查询丢失包（广播升级用）: tkn=aB3xY9kQ"]:
        problems.append(f"查询丢失包的解读不符: {ota.request_lines(back)}")
    mask = ota.lost_mask(20, {0, 1, 2, 5, 9, 19})
    if mask.hex() != "270208" or ota.lost_blocks(mask, 20) != [3, 4, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18] \
            or ota.lost_blocks(b"\xff\xff") != [] or ota.lost_mask(3) != b"\x07":
        problems.append("丢失包位图的编解码不符")
    if ota.reply_lines(ota.LOST, mask)[0] != "丢失包位图: 3 字节（最多 24 包）；为 0 的包号共 18 个（末尾对齐位也算在内）: " \
            + ", ".join(str(b) for b in (3, 4, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18, 20, 21, 22, 23)):
        problems.append(f"丢失包位图的解读不符: {ota.reply_lines(ota.LOST, mask)}")
    for text, want_mac in (("", ""), ("4C:5A:00:11:E8:6D", "4c5a0011e86d")):
        if ota.target(text) != want_mac or ota.rsl_for(text, ota.UPDATE) != (f"@0.{want_mac}/ota/update" if want_mac else "@0/ota/update"):
            problems.append(f"目标 MAC / RSL 不符: {text!r}")
    for bad_mac in ("ffffffffffff", "F1:F2:1A", "xyz", "4C5A0011E86G"):
        try:
            ota.target(bad_mac)
            problems.append(f"不该接受的目标 MAC: {bad_mac}")
        except ota.OtaError:
            pass
    try:
        ota.check_blk_size(300)
        problems.append("不该接受的块大小 300")
    except ota.OtaError:
        pass

    image = bytearray((i * 197 + (i >> 3) * 31 + 7) & 0xFF for i in range(1850))      # 5 包整 + 100 字节
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as fh:
        fh.write(image)
        path = fh.name
    try:
        pl = ota.plan(path, old_ver="V0102", lost_ms=1000, tkn="aB3xY9kQ")
        if (uapps.PREAMBLE + pl["request"].encode()).hex() != "1b1b1b1b1b0a1b0a" "4203" "0100" "0001" "ff" "ad00" \
                "40302f6f74612f757064617465" "1100" "ff" "7b22746b6e223a226142337859396b51222c2273697a65223a313835302c22626c" \
                "6b53697a65223a3335302c226f6c64566572223a225630313032222c2266696c654c6f737444656c61794d73223a313030307d":
            problems.append(f"升级请求的帧不符: {(uapps.PREAMBLE + pl['request'].encode()).hex()}")
        rep = pl["report"]
        if (rep["size"], rep["blocks"], rep["last_size"]) != (1850, 6, 100) or [m.msg_id for m in pl["blocks"]] != [2, 3] \
                or [ota.parse_block(m.payload).block for m in pl["blocks"]] != [0, 5] \
                or ota.parse_block(pl["blocks"][1].payload).data != bytes(image[5 * 350:]):
            problems.append(f"升级计划（包数、首尾两包）不符: {rep}")
        if pl["report"]["sha256"] != __import__("hashlib").sha256(image).hexdigest():
            problems.append("文件的 SHA-256 不对")

        # ---- 在模拟固件上升级
        def run(mode, cancel_after=None, **kw):
            master, slave = pty.openpty()
            link = PlcpSerial(idle_gap=0.05)
            link.open(os.ttyname(slave), 115200)
            stop, seen, faults, events, progress = threading.Event(), [], [], [], []
            dev = threading.Thread(target=_ota_device, args=(master, stop, bytes(image), mode, seen, faults), daemon=True)
            dev.start()
            client = ota.OtaClient(link, on_event=lambda kind, text: events.append((kind, text)), **kw)
            cancel = threading.Event()

            def prog(done, total):
                progress.append(done)
                if cancel_after is not None and done >= cancel_after:
                    cancel.set()

            try:
                try:
                    res = client.upgrade(path, old_ver="V0102", lost_ms=1000, cancel=cancel, progress=prog)
                    outcome = ("ok", res)
                except ota.OtaError as ex:
                    outcome = (type(ex).__name__, str(ex))
                return outcome, link, seen, faults, events, progress
            finally:
                stop.set()
                link.close()
                dev.join(timeout=2)
                os.close(master)
                os.close(slave)

        outcome, link, seen, faults, events, progress = run("ok", ack_timeout=0.6)
        data_pkts = [m for m in seen if ota.tail_of(m.rsl) == ota.FILE]
        if outcome[0] != "ok" or outcome[1]["sent"] != 6 or outcome[1]["resends"] != 1 or faults:
            problems.append(f"模拟固件上的升级不符: {outcome} {faults}")
        if len(data_pkts) != 7 or [ota.parse_block(m.payload).block for m in data_pkts] != [0, 1, 1, 2, 3, 4, 5]:
            problems.append(f"设备收到的数据包序列不符（第 1 包应收到两次）: {[ota.parse_block(m.payload).block for m in data_pkts]}")
        if progress != [1, 2, 3, 4, 5, 6] or not link.timeouts:
            problems.append(f"进度 / 超时统计不符: {progress} {link.timeouts}")
        texts = [t for _, t in events]
        if ([k for k, _ in events].count("warn") != 1 or texts[2] != "第 2/6 包没有应答，重发（第 1 次，最多 9 次）"
                or not texts[-1].startswith("升级文件发送完毕: 6 包") or not texts[0].startswith("发送升级请求 → 本地设备（@0）: tkn=")
                or not texts[0].endswith("size=1850  blkSize=350  oldVer=V0102  fileLostDelayMs=1000（共 6 包）")
                or not texts[1].startswith("设备已应答升级请求: 2.05 Content")):
            problems.append(f"升级过程中的提示不符: {events}")
        # 重发的那一帧 (token, msg_id) 不变；不同的请求之间不能重复
        if ota.tail_of(seen[0].rsl) != ota.UPDATE or (seen[0].msg_id, seen[0].token) != (1, b"\x00\x01") or len(seen) != 8 \
                or len({m.msg_id for m in seen}) != 7 or len({(m.token, m.msg_id) for m in seen}) != 7:
            problems.append("各请求的 (token, msg_id) 应各不相同，重发的帧应原样不变")
        outcome, _, seen, faults, events, progress = run("ok", cancel_after=3, ack_timeout=0.6)
        if outcome[0] != "OtaCancelled" or progress != [1, 2, 3] or {ota.parse_block(m.payload).block for m in seen if ota.tail_of(m.rsl) == ota.FILE} != {0, 1, 2} or faults:
            problems.append(f"停止升级后不应再发数据包: {outcome} {len(seen)} {faults}")
        outcome, _, seen, faults, events, progress = run("error", ack_timeout=0.6)
        if not outcome[1].startswith("设备应答错误: 4.04 Not Found") or len(seen) != 1 or faults:
            problems.append(f"设备回错误码时应立即中止且不重发: {outcome} {len(seen)}")
        outcome, _, seen, faults, events, progress = run("mute", ack_timeout=0.15, max_sends=3)
        if "第 1/6 包连续 3 次没有应答" not in outcome[1] or len([m for m in seen if ota.tail_of(m.rsl) == ota.FILE]) != 3 or faults:
            problems.append(f"数据包一直没有应答时应在限定次数后中止: {outcome} {len(seen)}")

        # ---- 三个只读查询
        master, slave = pty.openpty()
        link = PlcpSerial(idle_gap=0.05)
        link.open(os.ttyname(slave), 115200)
        stop, seen, faults = threading.Event(), [], []
        dev = threading.Thread(target=_ota_device, args=(master, stop, bytes(image), "ok", seen, faults), daemon=True)
        dev.start()
        client = ota.OtaClient(link, on_event=lambda kind, text: events.append((kind, text)))
        try:
            out = {name: ota.OtaClient.reply_text(name, client.query(name)) for name in ("version", "did", "info")}
            if out != {"version": '{\n "ver": "V0102"\n}', "did": "1234（4660）", "info": "PLCLME_DEMO_LME4015B_PLH_S_V0102(20230303)"}:
                problems.append(f"只读查询的结果不符: {out}")
            if [(m.type_str(), m.rsl) for m in seen] != [("get.con", "@0/ota/res"), ("get.con", "@0/3/1"), ("get.con", "@0/0/_info?p")]:
                problems.append(f"只读查询发出的请求不符: {[(m.type_str(), m.rsl) for m in seen]}")
        finally:
            stop.set()
            link.close()
            dev.join(timeout=2)
            os.close(master)
            os.close(slave)
    finally:
        os.unlink(path)
    return problems


def tcp_link_test() -> list[str]:
    """网关 TCP 链路：本地搭一个“TCP ↔ 假串口”的中转（相当于网关上的 nc），走一遍和串口回环相同的收发；
    再看地址写法、对端断开能不能发现、断开后能不能重连。"""
    problems = []
    if [tcp_target(t) for t in ("192.168.77.37:9000", "tcp://192.168.77.37:9000", " plc.local:1 ", "tcp://[::1]:80")] != \
            [("192.168.77.37", 9000), ("192.168.77.37", 9000), ("plc.local", 1), ("::1", 80)]:
        problems.append("TCP 地址写法识别不符")
    if [tcp_target(t) for t in ("192.168.77.37", "1.2.3.4:70000", ":9000", "tcp://:9000", "/dev/ttyUSB0",
                                "F1:F2:1A:65:34:10", "COM3")] != [None] * 7:
        problems.append("不该当成 TCP 地址的写法被识别了")
    # 没人监听的端口（网关恢复常态以后就是这样）：报错里要说清是网关上没开中转，不能只有一句 connection refused
    dead = socket.socket()                # 只 bind 不 listen，连过去会被拒绝；占着这个端口，别的程序不会来监听
    dead.bind(("127.0.0.1", 0))
    probe = PlcpSerial()
    try:
        probe.open(f"127.0.0.1:{dead.getsockname()[1]}")
        problems.append("没人监听的端口竟然连上了")
    except ConnectionRefusedError as ex:
        if "没有开中转" not in str(ex):
            problems.append(f"连接被拒绝时的提示没有说明原因: {ex}")
    finally:
        probe.close()
        dead.close()

    a, b = socket.socketpair()            # a 是“串口”一端（假设备用），b 接在中转上
    stop = threading.Event()
    seen, got, closed = [], [], []
    replies = {(b"\xaa\xff", 1): uapps.UappsMessage(type=uapps.MsgType.ACK, code=0x45, msg_id=1, token=b"\xaa\xff",
                                                    payload=b"\x01\x02\x03"),
               (b"\xbb\xff", 2): uapps.UappsMessage(type=uapps.MsgType.ACK, code=0x44, msg_id=2, token=b"\xbb\xff")}
    threading.Thread(target=_device, args=(a.fileno(), stop, replies, seen), daemon=True).start()

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]
    conns = []
    threading.Thread(target=_tcp_bridge, args=(srv, b, stop, conns), daemon=True).start()

    link = PlcpSerial(on_frame=got.append, on_closed=lambda: closed.append(1), idle_gap=0.05)
    try:
        link.open(f"tcp://127.0.0.1:{port}")
        if not link.is_tcp or link.is_ble or link.tcp.address != f"127.0.0.1:{port}":
            problems.append("打开后链路类型不对")
        frames = link.request(uapps.UappsMessage.request("get.con", "@0/1", msg_id=1, token=b"\xaa\xff"), timeout=1.5)
        if not frames or frames[0].msg.code != 0x45 or frames[0].msg.payload != b"\x01\x02\x03":
            problems.append(f"TCP 回环 1：应答不符 {frames and frames[0].msg}")
        frames = link.request(uapps.UappsMessage.request("put.con", "@0/1/1", msg_id=2, token=b"\xbb\xff"), timeout=1.5)
        if not frames or frames[0].msg.code != 0x44:
            problems.append(f"TCP 回环 2：应答不符 {frames and frames[0].msg}")
        time.sleep(0.2)
        good = [f for f in got if not f.noise]
        if [f.msg.code for f in good] != [0x45, 0x44, 0x45] or good[2].msg.payload != b"evt":
            problems.append(f"TCP 收帧序列不符: {[(f.msg.code, f.msg.payload) for f in good]}")
        if [m.rsl for m in seen] != ["@0/1", "@0/1/1"]:
            problems.append(f"设备侧收到的 RSL 不符: {[m.rsl for m in seen]}")
        # 对端关掉连接：要当成链路断开报出来，不能一直当超时
        conns[0].shutdown(socket.SHUT_RDWR)
        deadline = time.monotonic() + 2.0
        while link.is_open and time.monotonic() < deadline:
            time.sleep(0.02)
        if link.is_open or not closed:
            problems.append("对端断开后链路没有报“已断开”")
        try:
            if link.request(uapps.UappsMessage.request("get.con", "@0/3", msg_id=3, token=b"\xcc\xff"), timeout=0.2):
                problems.append("TCP 链路断开后不该还能收到应答")
        except RuntimeError:
            pass                        # 链路已经断了，发不出去才对
        # 断开后重连：中转重新接受连接，照常收发
        link.close()
        replies[(b"\xaa\xff", 4)] = uapps.UappsMessage(type=uapps.MsgType.ACK, code=0x45, msg_id=4, token=b"\xaa\xff",
                                                        payload=b"again")
        link.open(f"127.0.0.1:{port}")
        frames = link.request(uapps.UappsMessage.request("get.con", "@0/4", msg_id=4, token=b"\xaa\xff"), timeout=1.5)
        if not frames or frames[0].msg.payload != b"again":
            problems.append(f"TCP 重连后应答不符 {frames and frames[0].msg}")
    except OSError as ex:
        problems.append(f"TCP 链路出错: {ex}")
    finally:
        stop.set()
        link.close()
        srv.close()
        a.close()
        b.close()
    return problems


def _tcp_bridge(srv: socket.socket, dev: socket.socket, stop: threading.Event, conns: list):
    """测试用的中转：每个 TCP 连接的两头分别接到“串口”上（网关上是 nc + 两个 FIFO）。断开后重新接受连接。

    “串口 → TCP”方向始终只有一个线程在读（相当于网关上那一个 cat），数据发给当前连着的那个连接。
    """
    current, lock = None, threading.Lock()

    def uplink():
        nonlocal current
        while True:
            try:
                data = dev.recv(4096)
            except OSError:
                break
            if not data:
                break
            with lock:
                conn = current
            if conn is not None:
                try:
                    conn.sendall(data)
                except OSError:
                    pass

    threading.Thread(target=uplink, daemon=True).start()
    while not stop.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        conns.append(conn)
        with lock:
            current = conn
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                dev.sendall(data)
        except OSError:
            pass
        with lock:
            if current is conn:
                current = None
        try:
            conn.close()
        except OSError:
            pass


ROUTE_SAMPLE = (                # /proc/net/route：默认路由、lo、掩码不连续的都不算直连网段
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "lo\t00000000\t0100C0A8\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
    "wlo1\t00000000\t014DA8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
    "wlo1\t004DA8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n"          # 192.168.77.0/24
    "eth9\t000012C6\t00000000\t0001\t0\t0\t0\tFCFFFFFF\t0\t0\t0\n"            # 198.18.0.0/30
    "tun7\t0000000A\t00000000\t0001\t0\t0\t0\tFEFFFFFF\t0\t0\t0\n"          # 10.0.0.0/31
    "bad\t0000000B\t00000000\t0001\t0\t0\t0\t00FFF0FFF\t0\t0\t0\n"
    "bad2\tzzzzzzzz\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n")
ARP_SAMPLE = (
    "IP address       HW type     Flags       HW address            Mask     Device\n"
    "192.168.77.1     0x1         0x2         8c:96:a5:f2:92:ce     *        wlo1\n"
    "192.168.77.37    0x1         0x2         4c:5a:00:1a:76:c9     *        wlo1\n"
    "192.168.77.150   0x1         0x0         00:00:00:00:00:00     *        wlo1\n")       # 还没解析出来的不算


def gateway_scan_test() -> list[str]:
    """找 PLC 网关：路由表、ARP 表的解析，按“23 端口开着 + MAC 以 4C5A00 开头”筛选，以及对本机端口的真实探测。"""
    problems = []
    if gateway.local_subnets(ROUTE_SAMPLE) != [("wlo1", "192.168.77.0", 24), ("eth9", "198.18.0.0", 30), ("tun7", "10.0.0.0", 31)]:
        problems.append(f"路由表解析不符: {gateway.local_subnets(ROUTE_SAMPLE)}")
    if gateway.arp_table(ARP_SAMPLE) != {"192.168.77.1": "8c:96:a5:f2:92:ce", "192.168.77.37": "4c:5a:00:1a:76:c9"}:
        problems.append(f"ARP 表解析不符: {gateway.arp_table(ARP_SAMPLE)}")
    if gateway.default_account() != (gateway.GW_USER, gateway.GW_PASSWORD):      # 写死的出厂账号
        problems.append(f"内置的网关账号不符: {gateway.default_account()}")
    os.environ["PLCP_GW_PASS"] = "from-env"
    try:
        if gateway.default_account() != (gateway.GW_USER, "from-env"):
            problems.append("环境变量 PLCP_GW_PASS 没有覆盖内置的网关密码")
    finally:
        del os.environ["PLCP_GW_PASS"]
    probed = []

    def sweep(hosts, port, timeout, on_progress=None):
        probed.append((list(hosts), port, timeout))
        if on_progress:
            on_progress(len(hosts), len(hosts))
        return [h for h in ("192.168.77.1", "192.168.77.37", "192.168.77.200") if h in hosts]    # .200 在线，但 ARP 表里没有

    res = gateway.scan_gateways(subnets=[("wlo1", "192.168.77.0", 24), ("docker0", "172.17.0.0", 16)], sweep=sweep,
                                arp=lambda: gateway.arp_table(ARP_SAMPLE),
                                listening=lambda ip, port: ip == "192.168.77.37")
    if res.gateways != [gateway.GatewayInfo("192.168.77.37", "4C:5A:00:1A:76:C9", "wlo1", True)]:
        problems.append(f"扫描结果不符: {res.gateways}")
    if res.others != [("192.168.77.1", "8C:96:A5:F2:92:CE")] or res.probed != 254:
        problems.append(f"其它主机 / 探测数量不符: {res.others} {res.probed}")
    if res.skipped != ["docker0 上的 172.17.0.0/16（65534 个地址）"]:
        problems.append(f"太大的网段没有被跳过: {res.skipped}")
    hosts, port, _ = probed[0]
    if port != gateway.TELNET_PORT or len(hosts) != 254 or hosts[0] != "192.168.77.1" or hosts[-1] != "192.168.77.254":
        problems.append(f"探测的地址清单不符: {port} {len(hosts)} {hosts[:2]} {hosts[-2:]}")
    # 真实的探测：本机一个在监听的端口、一个只 bind 没 listen 的端口、几个没人用的地址
    srv, shut = socket.socket(), socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    shut.bind(("127.0.0.1", 0))
    open_port, shut_port = srv.getsockname()[1], shut.getsockname()[1]
    try:
        if gateway.sweep_tcp(["127.0.0.1"] + [f"127.0.0.{i}" for i in range(2, 12)], open_port, timeout=0.5) != ["127.0.0.1"]:
            problems.append("端口探测：在监听的端口没有找出来，或者别的地址被误判")
        if gateway.sweep_tcp(["127.0.0.1", "127.0.0.2"], shut_port, timeout=0.5) != []:
            problems.append("端口探测：没在监听的端口被当成开着")
        if not gateway.bridge_listening("127.0.0.1", open_port) or gateway.bridge_listening("127.0.0.1", shut_port):
            problems.append("中转端口在不在监听的判断不对")
    finally:
        srv.close()
        shut.close()
    return problems


class _KeepDict(dict):
    """模拟设备的应答表：_device 每次回应答都 pop，这里不删，多次接管都能用。"""

    def pop(self, key, default=None):
        return self.get(key, default)


class _FakeGateway:
    """测试用的假 PLC 网关：一个像 busybox telnetd 的登录 + 只认本工具那几条命令的 shell，一个像 nc 的中转。

    状态只有三个：plcp_run、monitor 在不在运行，中转在不在监听。中转脚本里的看门狗也照着做：中转上连续 idle 秒
    没有客户端就自己恢复。fail_bridge=True 时中转起不来；vanish_after 设成一段文字以后，执行完含这段文字的命令
    网关就“失联”（断开 telnet、之后的 telnet 一连上就断）。
    """

    SUFFIX = ' ; echo "__PLC""P__:$?"'       # 本工具给每条命令加的结尾
    BANNER = b"\xff\xfd\x01\xff\xfd\x1f\xff\xfb\x01\xff\xfb\x03\r\r\n(none) login: "

    def __init__(self, password: str = "secret", idle: float = 2.0):
        self.password, self.idle = password, idle
        self.fail_bridge, self.vanish_after, self.offline = False, "", False
        self.plcp_run = self.monitor = True
        self.scripts: set[str] = set()         # /tmp 下写了哪些脚本（restore / bridge）
        self.bridge: socket.socket | None = None    # 在监听的中转端口；None 表示没有中转
        self.commands: list[str] = []          # 收到的命令（去掉结尾的 echo）
        self.logins: list[str] = []
        self.sessions = 0
        self.lock = threading.Lock()
        self._deadman: threading.Timer | None = None
        self._bstop = threading.Event()
        self._bthread: threading.Thread | None = None
        self._conns: list[socket.socket] = []
        self._pair = None                      # 中转后面的“串口”：(模块一端, 接在中转上的一端, 模块线程的停止事件)
        self.replies = _KeepDict({(b"\xaa\xff", 1): uapps.UappsMessage(type=uapps.MsgType.ACK, code=0x45, msg_id=1,
                                                                     token=b"\xaa\xff", payload=bytes.fromhex("4C5A001A76C9"))})
        self.seen: list = []
        probe = socket.socket()                # 先占住中转要用的端口，接管对象创建时就要知道它
        probe.bind(("127.0.0.1", 0))
        self.bridge_port = probe.getsockname()[1]
        probe.close()
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.srv.settimeout(0.2)
        self.telnet_port = self.srv.getsockname()[1]
        self._stop = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()
        threading.Thread(target=self._watch, daemon=True).start()

    def close(self):
        self._stop.set()
        self.offline = False
        self.restore()
        self.srv.close()

    # ---- telnet 这一侧
    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._session, args=(conn,), daemon=True).start()

    @staticmethod
    def _line(conn, buf: bytearray) -> str:
        """读一行；顺手丢掉客户端发来的 telnet 协商字节（真 telnetd 也不会把它们交给 login / shell）。"""
        while True:
            i = buf.find(b"\n")
            if i >= 0:
                line = bytes(buf[:i]).decode("utf-8", "replace").strip("\r")
                del buf[:i + 1]
                return line
            data = conn.recv(1024)
            if not data:
                return ""
            buf += data
            while True:
                i = buf.find(b"\xff")
                if i < 0 or len(buf) < i + 2:
                    break
                n = 3 if buf[i + 1] in (251, 252, 253, 254) else 2
                if len(buf) < i + n:
                    break
                del buf[i:i + n]

    def _session(self, conn: socket.socket):
        """像 telnetd + /bin/login + busybox ash：协商字节、登录提示、回显（按 80 列折行）、命令后面跟提示符。"""
        self.sessions += 1
        conn.settimeout(10)
        try:
            if self.offline:
                return
            conn.sendall(self.BANNER[:9])
            conn.sendall(self.BANNER[9:])                 # 协商字节被拆在两块里发
            buf = bytearray()
            user = self._line(conn, buf)
            conn.sendall(user.encode() + b"\r\nPassword: ")
            password = self._line(conn, buf)
            self.logins.append(f"{user}/{password}")
            if password != self.password:
                conn.sendall(b"\r\nLogin incorrect\r\n(none) login: ")
                return
            conn.sendall(b"\r\n~ # ")
            while True:
                line = self._line(conn, buf)
                if not line.endswith(self.SUFFIX):
                    return
                echoed = line.encode()
                conn.sendall(echoed[:77] + b"\r\r\n" + echoed[77:] + b"\r\n")
                rc, out = self._exec(line[:-len(self.SUFFIX)])
                if self.vanish_after and self.vanish_after in line:
                    self.offline = True                  # 命令执行了，但应答没送出去：本工具这边只看到连接断了
                    return
                conn.sendall(b"\xff\xf9")                # IAC GA、拆开的 IAC DO TTYPE：客户端要丢掉
                conn.sendall(b"\xff\xfd")
                conn.sendall(b"\x18")
                conn.sendall(out.encode() + b"\r\n" + f"__PLCP__:{rc}".encode() + b"\r\n~ # ")
        except OSError:
            pass
        finally:
            conn.close()

    def _exec(self, c: str) -> tuple[int, str]:
        """执行本工具发来的命令。只认它那几条，别的按没找到处理。"""
        self.commands.append(c)
        pid = lambda on: "4242" if on else ""    # noqa: E731
        if c.startswith("sleep "):
            return 0, ""
        if f"> {gateway.RESTORE_SH}" in c:
            self.scripts.add("restore")
            return 0, f"wrote {gateway.RESTORE_SH}:0"
        if f"> {gateway.BRIDGE_SH}" in c:
            self.scripts.add("bridge")
            return 0, f"wrote {gateway.BRIDGE_SH}:0"
        if c.startswith(f"[ -e {gateway.RESTORE_SH} ] && sh "):
            tag = "restore" if "echo restore:$?" in c else "clean"
            if "restore" not in self.scripts:
                return 1, f"{tag}:1"
            self.restore()
            return 0, f"{tag}:0"
        if gateway.DEADMAN_PID in c and "deadman-started" in c:
            m = re.search(r"sleep (\d+);", c)
            if "restore" in self.scripts:        # 兜底定时器要跑恢复脚本，脚本不存在就等于没有
                self._deadman = threading.Timer(int(m.group(1)), self.restore)
                self._deadman.daemon = True
                self._deadman.start()
            return 0, "deadman-started:0"
        if c.startswith("killall monitor"):
            self.monitor = self.plcp_run = False
            return 0, "left:"
        if c.startswith(f"sh -c 'nohup sh {gateway.BRIDGE_SH}"):
            if "bridge" in self.scripts and not self.fail_bridge:
                self._start_bridge()
            return 0, "bridge-started:0"
        if c.startswith("netstat -tln"):
            return (0, "1") if self.bridge is not None else (1, "0")
        if "deadman-cancelled" in c:
            if self._deadman is not None:
                self._deadman.cancel()
                self._deadman = None
            return 0, "deadman-cancelled:0"
        if c.startswith(f"rm -f {gateway.BRIDGE_SH} "):
            self.scripts.clear()
            return 0, "rm:0"
        if c.startswith("echo plcp_run:"):
            return 0, f"plcp_run:{pid(self.plcp_run)} monitor:{pid(self.monitor)}"
        return 127, f"sh: {c[:30]}: not found"

    # ---- 中转这一侧
    def _start_bridge(self):
        with self.lock:
            a, b = socket.socketpair()               # a 是网关里的“PLC 模块”，b 接在中转上
            stop = threading.Event()
            threading.Thread(target=_device, args=(a.fileno(), stop, self.replies, self.seen), daemon=True).start()
            srv = socket.socket()
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", self.bridge_port))
            srv.listen(4)
            srv.settimeout(0.2)
            self._bstop = threading.Event()
            self._conns = []
            self._pair = (a, b, stop)
            self.bridge = srv
            self._bthread = threading.Thread(target=_tcp_bridge, args=(srv, b, self._bstop, self._conns), daemon=True)
            self._bthread.start()

    def _clients(self) -> int:
        alive = 0
        for c in list(self._conns):
            try:
                if c.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT):    # 对端还没关
                    alive += 1
                else:
                    self._conns.remove(c)
            except BlockingIOError:
                alive += 1
            except OSError:
                pass
        return alive

    def _watch(self):
        """中转脚本里的看门狗。"""
        idle_since = None
        while not self._stop.is_set():
            if self.bridge is not None and not self._clients():
                idle_since = idle_since or time.monotonic()
                if time.monotonic() - idle_since >= self.idle:
                    self.restore()
                    idle_since = None
            else:
                idle_since = None
            time.sleep(0.05)

    def restore(self):
        """相当于执行 /tmp/plcp_restore.sh：关中转和兜底定时器，拉起 plcp_run、monitor。可以重复执行。"""
        with self.lock:
            if self._deadman is not None:
                self._deadman.cancel()
                self._deadman = None
            if self._pair is not None:
                self._bstop.set()
                for c in list(self._conns):
                    try:
                        c.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                # 先把阻塞在 accept() 里的中转线程叫醒、等它退出再关监听端口：否则内核里的 socket 要等它醒来才真正释放，
                # 这期间连过来会“连上”一个没人处理的端口（真机上 nc 被杀掉是立即释放的）
                self.bridge.close()
                self._bthread.join(2.0)
                self.bridge = None
                for s in self._pair[:2]:
                    s.close()
                self._pair = None
            self.scripts.discard("bridge")        # 恢复脚本最后会删掉中转脚本，恢复脚本自己留着
            self.plcp_run = self.monitor = True


def gateway_takeover_test() -> list[str]:
    """接管网关的整条流程，对着假网关走：登录 → 停程序 → 搭中转 → 连接收发 → 断开 → 恢复；
    再走密码不对、没给账号、中转起不来、接管到一半失联（兜底定时器）、本工具直接消失（看门狗）这几种情况。"""
    problems, notes = [], []
    gw = _FakeGateway()
    shut = socket.socket()                 # 一个没人监听的端口
    shut.bind(("127.0.0.1", 0))
    addr = f"tcp://127.0.0.1:{gw.bridge_port}"

    def account(password="secret", port=None):
        return gateway.Gateway("127.0.0.1", "root", password, telnet_port=gw.telnet_port,
                               bridge_port=gw.bridge_port if port is None else port)

    steps = [  # 接管时依次发出去的命令：((判断是不是这条命令, 名称))
        (lambda c: f"> {gateway.RESTORE_SH}" in c, "写恢复脚本"),
        (lambda c: c.startswith(f"[ -e {gateway.RESTORE_SH} ]") and "clean:$?" in c, "清掉上次的"),
        (lambda c: f"> {gateway.BRIDGE_SH}" in c, "写中转脚本"),
        (lambda c: "deadman-started" in c, "兜底定时器"),
        (lambda c: c.startswith("killall monitor"), "停程序"),
        (lambda c: c.startswith(f"sh -c 'nohup sh {gateway.BRIDGE_SH}"), "启动中转"),
        (lambda c: c.startswith("netstat -tln"), "确认监听"),
        (lambda c: "deadman-cancelled" in c, "取消兜底"),
    ]
    old_deadman = gateway.DEADMAN_SECONDS
    links = []
    try:
        # 1. 没给网关账号：中转不在就只是被拒绝，不去碰网关
        link = PlcpSerial(idle_gap=0.05, on_status=notes.append)
        links.append(link)
        try:
            link.open(addr)
            problems.append("中转不在时竟然连上了")
        except ConnectionRefusedError as ex:
            if "没有开中转" not in str(ex):
                problems.append(f"没给账号时的提示不符: {ex}")
        if gw.sessions or not gw.plcp_run:
            problems.append("没给账号时工具不该去登录网关")
        # 2. 密码不对：网关不能有任何改动
        try:
            link.open(addr, gateway=account("wrong"))
            problems.append("密码不对竟然接管成功")
        except gateway.GatewayError as ex:
            if "密码不对" not in str(ex):
                problems.append(f"密码不对时的报错不符: {ex}")
        if not (gw.plcp_run and gw.monitor) or gw.bridge is not None or gw.commands:
            problems.append("密码不对时网关的状态被改了")
        # 3. 正常接管 → 收发 → 断开 → 恢复
        g = account()
        link.open(addr, gateway=g)
        if not link.is_open or not link.is_tcp or link.gateway is not g or not g.taken_over:
            problems.append("接管以后的链路状态不对")
        if gw.plcp_run or gw.monitor or gw.bridge is None:
            problems.append("接管后网关上的程序没有停，或者中转没有起来")
        order = [next((name for match, name in steps if match(c)), c[:24]) for c in gw.commands]
        if order != [name for _, name in steps]:
            problems.append(f"接管时发的命令顺序不符: {order}")
        frames = link.request(uapps.UappsMessage.request("get.con", "@0/2", msg_id=1, token=b"\xaa\xff"), timeout=2)
        if not frames or frames[0].msg.payload != bytes.fromhex("4C5A001A76C9"):
            problems.append(f"接管后经中转读 MAC 不符: {frames and frames[0].msg}")
        if gw._deadman is not None and gw._deadman.is_alive():
            problems.append("中转可用以后兜底定时器没有取消")
        time.sleep(gw.idle + 1.0)          # 客户端一直连着，比看门狗的时间还长：网关不能被恢复
        if gw.plcp_run:
            problems.append("客户端还连着的时候看门狗把网关恢复了")
        link.close()
        g._restore_thread.join(5.0)
        if g.taken_over or link.gateway is not None:
            problems.append("恢复以后链路还认为网关是它接管的")
        if not (gw.plcp_run and gw.monitor) or gw.bridge is not None or gw.scripts:
            problems.append("断开以后网关没有恢复")
        tail = gw.commands[-4:]
        if not (tail[0].startswith(f"[ -e {gateway.RESTORE_SH} ]") and "restore:$?" in tail[0]
                and tail[1].startswith(f"rm -f {gateway.BRIDGE_SH} ") and tail[2] == "sleep 1"
                and tail[3].startswith("echo plcp_run:")):
            problems.append(f"恢复时发的命令不符: {tail}")
        if not any("已恢复" in n for n in notes):
            problems.append(f"恢复完成没有提示: {notes[-3:]}")
        # 4. 本工具直接消失（连接被硬关，没有人去恢复）：看门狗把网关恢复
        g = account()
        link = PlcpSerial(idle_gap=0.05)
        links.append(link)
        link.open(addr, gateway=g)
        link.tcp._sock.shutdown(socket.SHUT_RDWR)
        deadline = time.monotonic() + gw.idle + 6.0
        while time.monotonic() < deadline and not gw.plcp_run:
            time.sleep(0.05)
        if not (gw.plcp_run and gw.monitor) or gw.bridge is not None:
            problems.append("本工具消失以后看门狗没有把网关恢复")
        # 5. 中转起不来：接管报错，并且网关被恢复原样
        gw.fail_bridge = True
        g = account()
        link = PlcpSerial(idle_gap=0.05)
        links.append(link)
        try:
            link.open(addr, gateway=g)
            problems.append("中转起不来竟然接管成功")
        except gateway.GatewayError as ex:
            if "没有起来" not in str(ex):
                problems.append(f"中转起不来时的报错不符: {ex}")
        if not (gw.plcp_run and gw.monitor) or g.taken_over:
            problems.append("接管失败以后网关没有被恢复")
        gw.fail_bridge = False
        # 6. 接管到一半网关失联，恢复也做不了：兜底定时器到点把网关恢复
        gateway.DEADMAN_SECONDS = 1
        gw.vanish_after = "killall monitor"
        g = account()
        link = PlcpSerial(idle_gap=0.05)
        links.append(link)
        try:
            link.open(addr, gateway=g)
            problems.append("网关失联以后竟然接管成功")
        except gateway.GatewayError as ex:
            if "恢复网关也没有成功" not in str(ex):
                problems.append(f"网关失联时的报错不符: {ex}")
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline and not gw.plcp_run:
            time.sleep(0.05)
        if not gw.plcp_run:
            problems.append("兜底定时器到点没有把网关恢复")
        # 7. telnet 端口没人监听；地址里的端口和中转端口不一致
        try:
            gateway.Gateway("127.0.0.1", "root", "secret", telnet_port=shut.getsockname()[1]).start()
            problems.append("telnet 连不上竟然接管成功")
        except gateway.GatewayError as ex:
            if "连不上网关" not in str(ex):
                problems.append(f"telnet 连不上时的报错不符: {ex}")
        try:
            link.open(f"127.0.0.1:{shut.getsockname()[1]}", gateway=account())
            problems.append("端口填错了竟然接管成功")
        except ConnectionRefusedError as ex:
            if "地址请填" not in str(ex):
                problems.append(f"端口不一致时的提示不符: {ex}")
    except (OSError, RuntimeError) as ex:
        problems.append(f"接管流程出错: {ex!r}")
    finally:
        gateway.DEADMAN_SECONDS = old_deadman
        for link in links:
            link.close()
        gw.offline = False
        gw.close()
        shut.close()
    return problems


def reports() -> list[tuple[str, callable]]:
    """全部自检项：(名称, 返回问题列表的函数)。界面上的"协议自检"按钮也用这份清单。"""
    return [("uapps 编解码", uapps.self_test), ("模板与预置", template_test), ("虚拟串口回环", loopback_test),
            ("监控记录分帧", monitor_record_test), ("监控器回放", heartbeat_replay_test),
            ("厂商日志解析", vendor_log_test), ("日志表格单元格", vendor_cells_test),
            ("蓝牙地址与识别", bluetooth_test), ("蓝牙链路回环", ble_loopback_test),
            ("蓝牙设备被占用", bluetooth_busy_test), ("网关 TCP 链路", tcp_link_test),
            ("找 PLC 网关", gateway_scan_test), ("网关接管与恢复", gateway_takeover_test),
            ("固件升级 OTA", ota_test)]


def main() -> int:
    failed = 0
    for name, test in reports():
        problems = test()
        if problems:
            failed += 1
            print(f"[FAIL] {name}")
            for p in problems:
                print("   -", p)
        else:
            print(f"[ OK ] {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
