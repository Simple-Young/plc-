"""读取厂商监控软件（BPLCProtocol-HRF-LH.exe）的日志，还原成串口字节流。

日志是 GBK 文本，设备数据在形如下面的行里（方括号内是字节数，后面是十六进制）：

    [2025-11-25 15:05:55:535] RECV[243]:1B 1B 1B 1B 1B 0A 1B 0A 62 44 01 00 00 2D BF 58 …

这里只按文本把十六进制取出来，不执行、不解释日志里的任何其它内容。每行是一段分片（蓝牙一次通知），
记录可能跨多行，所以要把所有分片按顺序拼起来再交给 StreamParser 分帧。
"""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

# 时间戳可选：厂商日志每行都有，别处导出的纯 RECV 行也可以读
RECV_LINE = re.compile(rb"(?:\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}:\d{3})\]\s*)?RECV\[(\d+)\]:((?:[0-9A-Fa-f]{2} ?)+)")
LOG_SUFFIXES = (".log", ".txt")


def log_files(path) -> list[Path]:
    """path 是目录时取其中的 .log / .txt（如厂商软件的 "System log" 目录），否则就是单个文件。"""
    p = Path(path)
    if p.is_dir():
        return sorted(f for f in p.iterdir() if f.is_file() and f.suffix.lower() in LOG_SUFFIXES)
    return [p]


def _parse_time(text: bytes) -> datetime:
    """"2025-11-25 15:05:55:535"（毫秒）→ datetime。"""
    day, clock = text.decode("ascii").split(" ")
    t = datetime.strptime(f"{day} {clock[:8]}", "%Y-%m-%d %H:%M:%S")
    return t.replace(microsecond=int(clock[9:12].ljust(3, "0")) * 1000) if len(clock) > 9 else t


def iter_log_chunks(path):
    """按顺序产出单个日志文件里的 (时间或 None, 字节数声明, 数据)。"""
    for m in RECV_LINE.finditer(Path(path).read_bytes()):
        yield (_parse_time(m.group(1)) if m.group(1) else None), int(m.group(2)), bytes.fromhex(
            m.group(3).decode("ascii").replace(" ", ""))


def read_vendor_log(path) -> bytes:
    """整个日志（或目录）里的设备数据拼成一段字节流，没有时间信息。"""
    return b"".join(chunk for f in log_files(path) for _, _, chunk in iter_log_chunks(f))


def iter_log_frames(path):
    """把日志（文件或目录，按文件名排序）还原成一帧帧的 (时间戳, Frame, 文件)，到达顺序与设备送出时一致。

    分帧用的是与实时监听相同的 StreamParser。时间戳取自每行的 [YYYY-MM-DD HH:MM:SS:mmm]；没有时间信息的行
    按每段 20 ms 递增（每份文件从 0 开始）。没有时间戳时帧的 timestamp 不是墙上时钟，只能用来算相对间隔。
    """
    from .transport import StreamParser      # 延迟导入：串口层依赖 pyserial，只读日志文本时不必加载

    for f in log_files(path):
        sp = StreamParser(idle_gap=0.30)
        fake = last = None
        for when, _, chunk in iter_log_chunks(f):
            now = when.timestamp() if when else (fake or 0.0) + 0.02
            fake = last = now
            for frame in sp.feed(chunk, now):
                yield frame.timestamp, frame, f
        if last is not None:
            for frame in sp.flush(last + 10):
                yield frame.timestamp, frame, f
