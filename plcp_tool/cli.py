"""命令行版（不依赖 GTK）：脚本化收发、排查串口数据。

  python3 -m plcp_tool.cli ports
  python3 -m plcp_tool.cli info   --port /dev/ttyUSB0                 # 只读：模块信息 / MAC / SNID / 版本 / 节点信息
  python3 -m plcp_tool.cli send   --port /dev/ttyUSB0 --rsl @0/2      # 自定义收发（默认 get.con）
  python3 -m plcp_tool.cli monitor --port /dev/ttyUSB0 --seconds 10   # 只监听，打印收到的每一帧
  python3 -m plcp_tool.cli replay  "~/Downloads/xxx/System log" --summary   # 离线解析厂商监控软件的日志
  python3 -m plcp_tool.cli scan   --port /dev/ttyUSB0                 # 逐档波特率发只读查询，找能应答的波特率
  python3 -m plcp_tool.cli ble-scan                                     # 扫描附近的蓝牙设备，监控器带 ★
  python3 -m plcp_tool.cli ota plan firmware.bin                        # 固件升级：离线看升级报文；version / did / info 只读查询；send 需要加 --yes
  python3 -m plcp_tool.cli monitor --port F1:F2:1A:65:34:10 --monitor-mode --seconds 60   # 经蓝牙监控器监听电力线
  python3 -m plcp_tool.cli send --tcp 192.168.77.37:9000 --rsl @0/2        # 经 PLC 网关中转的串口收发
  python3 -m plcp_tool.cli gw-scan                                      # 在局域网里找 PLC 网关（23 端口 + MAC 以 4C5A00 开头）
  python3 -m plcp_tool.cli send --tcp 192.168.77.37:9000 --rsl @0/2   # 经 PLC 网关：没有中转时由工具用内置的 telnet 账号登录网关接管，用完恢复

--port 既可以是串口设备，也可以是蓝牙监控器的地址（名称以 ET07_ 开头，用 ble-scan 查），
还可以是网关中转的 地址:端口（或 tcp://地址:端口），等价于 --tcp 地址:端口。
"""
from __future__ import annotations

import argparse
import collections
import re
import sys
import time
from datetime import datetime

from . import bluetooth, gateway, ota, uapps
from .describe import decode_known_response, describe_message, describe_monitor, monitor_route, template_for_path
from .presets import TemplateLibrary, fill_noda, load_presets, normalize_mac, pdf_presets
from .transport import PlcpSerial, list_ports, tcp_target
from .vendorlog import iter_log_frames, log_files

INFO_COMMANDS = [("模块信息(旧式)", "@0/1"), ("MAC", "@0/2"), ("SNID", "@0/3/1"),
                 ("版本", "@0/_ver"), ("节点信息", "@0/_node")]      # 后两条是 V1.8 文档的路径，旧固件不应答
SCAN_RATES = ["1200", "2400", "4800", "9600", "19200", "38400", "57600", "115200", "230400", "460800"]
_PRESETS = load_presets() + pdf_presets()


def _hex(data: bytes) -> str:
    return uapps.hexstr(data)


def _clock(ts: float) -> str:
    t = datetime.fromtimestamp(ts)
    return f"{t:%H:%M:%S}.{t.microsecond // 1000:03d}"


def _print_frame(frame, templates, lookup_rsl=None, when: float | None = None) -> None:
    prefix = f"[{_clock(when)}] " if when is not None else ""
    if frame.noise:
        print(f"  {prefix}[{frame.error}，{len(frame.raw)} 字节" + ("，接在上一帧之后" if frame.continuation else "") + f"] {_hex(frame.raw)}")
        return
    print(f"  {prefix}收 ← {_hex(frame.raw)}")
    if frame.msg is None:
        print(f"        {frame.error}")
        return
    if frame.monitor is not None:
        print(f"        ⇄ {monitor_route(frame.monitor)}")
        for line in describe_monitor(frame.monitor):
            print(f"        {line}")
    for line in describe_message(frame.msg):
        print(f"        {line}")
    rsl = frame.msg.rsl if lookup_rsl is None else lookup_rsl
    lookup = lambda tail: template_for_path(_PRESETS, templates, tail)  # noqa: E731
    for line in decode_known_response(rsl, frame.msg.payload, lookup):
        if not frame.msg.is_response and line.startswith("设备文件:"):
            line = "请求里的设备文件参数:" + line[len("设备文件:"):]     # _load 请求的载荷与应答头同格式
        if not line.startswith(("JSON:", "心跳应答:", "文件 JSON:")):    # JSON 已由 describe_message 美化打印
            print(f"        ★ {line}")


def _open(args) -> PlcpSerial:
    link = PlcpSerial(on_status=lambda text: print(f"  · {text}", flush=True))
    link.open(args.port, args.baud, dtr=args.dtr, rts=args.rts, enter_monitor=args.monitor_mode, gateway=_gateway(args))
    return link


def _gateway(args) -> gateway.Gateway | None:
    """连的是网关时返回接管对象，带着网关 telnet 的账号（默认是 gateway.py 里写死的出厂密码）：网关上没有中转就由工具
    登录网关去搭，用完恢复。--gw-pass / --gw-user 或环境变量 PLCP_GW_PASS / PLCP_GW_USER 可以换账号。"""
    target = tcp_target(getattr(args, "port", "") or "")
    if target is None:
        return None
    user, password = gateway.default_account()
    return gateway.Gateway(target[0], getattr(args, "gw_user", "") or user, getattr(args, "gw_pass", "") or password,
                           on_status=lambda text: print(f"  · {text}", flush=True))


def _templates() -> TemplateLibrary:
    return TemplateLibrary().load()


def cmd_ports(args) -> int:
    for dev, desc in list_ports():
        print(f"{dev:20s} {desc}")
    return 0 if list_ports() else 1


def cmd_info(args) -> int:
    lib = _templates()
    link = _open(args)
    try:
        for i, (name, rsl) in enumerate(INFO_COMMANDS, 1):
            msg = uapps.UappsMessage.request("get.con", rsl, msg_id=i, token=link.next_token())
            print(f"{name}: GET {rsl}")
            print(f"  发 → {_hex(uapps.PREAMBLE + msg.encode())}")
            frames = link.request(msg, timeout=args.timeout / 1000.0)
            if not frames:
                print(f"        （{args.timeout} ms 内无应答）")
            for f in frames:
                _print_frame(f, lib, lookup_rsl=rsl)
    finally:
        link.close()
    return 0 if link.rx_frames else 1


def cmd_send(args) -> int:
    lib = _templates()
    link = _open(args)
    rsl = fill_noda(args.rsl, args.mac or "")
    payload = uapps.parse_hex(args.hex or "")
    try:
        for i in range(args.count):
            if i:
                time.sleep(args.interval / 1000.0)
            msg = uapps.UappsMessage.request(args.type, rsl, payload=payload, content=args.content,
                                             msg_id=(i + 1) & 0xFFFF, token=link.next_token())
            print(f"[{i + 1}/{args.count}] 发 → {_hex(uapps.PREAMBLE + msg.encode())}   ({args.type} {rsl})")
            frames = link.request(msg, timeout=args.timeout / 1000.0, collect_all=args.collect)
            if not frames:
                print(f"        （{args.timeout} ms 内无应答）")
            for f in frames:
                _print_frame(f, lib, lookup_rsl=rsl)
    finally:
        link.close()
    print(f"统计: 发送 {link.tx_frames} 帧，接收 {link.rx_frames} 帧，超时 {link.timeouts} 次")
    return 0 if link.rx_frames else 1


def cmd_monitor(args) -> int:
    """只监听：用来确认串口参数是否正确、设备是否主动上报。默认不发送任何命令；
    --monitor-mode 时连上后发“进入监控模式”、结束前发“退出监控模式”（与厂商上位机相同）。"""
    lib = _templates()

    def on_frame(frame):
        _print_frame(frame, lib)

    def on_error(text):
        print(f"  ! {text}")

    def on_status(text):
        print(f"  · {text}", flush=True)

    link = PlcpSerial(on_frame=on_frame, on_error=on_error, on_status=on_status)
    link.open(args.port, args.baud, enter_monitor=args.monitor_mode, gateway=_gateway(args))
    where = (f"蓝牙监控器 {link.ble.describe()}" if link.is_ble else
             f"网关中转 {link.tcp.address}" if link.is_tcp else f"{args.port} @ {args.baud}")
    print(f"监听 {where}，{args.seconds} 秒（Ctrl+C 提前结束）…")
    try:
        time.sleep(args.seconds)
    except KeyboardInterrupt:
        pass
    finally:
        link.close()
    print(f"统计: 接收 {link.rx_frames} 帧")
    return 0


def _ota_link(args) -> PlcpSerial:
    """OTA 用的链路：每个数据包几百字节，不逐字节打印，只打一行摘要。"""
    live = {"data": False}      # 正在升级：数据包只打摘要

    def on_tx(raw, msg):
        if msg is None:
            print(f"  发 → {_hex(raw)}", flush=True)
            return
        brief = ota.request_lines(msg)
        if live["data"] and brief and brief[0].startswith("OTA 数据包"):
            return
        print(f"  发 → {_hex(raw)}")
        for line in describe_message(msg):
            print(f"        {line}")

    def on_frame(frame):
        if frame.msg is None or frame.noise:
            return
        if live["data"] and frame.msg.is_response:
            return
        print(f"  收 ← {_hex(frame.raw)}")
        for line in describe_message(frame.msg):
            print(f"        {line}")

    link = PlcpSerial(on_tx=on_tx, on_frame=on_frame, on_status=lambda text: print(f"  · {text}", flush=True))
    link.open(args.port, args.baud, dtr=args.dtr, rts=args.rts, enter_monitor=args.monitor_mode, gateway=_gateway(args))
    link._ota_live = live
    return link


def _print_report(rep: dict) -> None:
    print(f"文件: {rep['name']}  {rep['size']} 字节；{rep['kind']}")
    print(f"      SHA-256 {rep['sha256']}   文件整体 CRC-16/XMODEM {rep['crc16']:04X}（升级协议里每个数据包各算各的 CRC，这两个只是文件的指纹）")


def cmd_ota(args) -> int:
    sub = args.ota_cmd
    mac = ota.target(args.mac) if getattr(args, "mac", "") else ""
    where = "本地设备（监控器自己，@0）" if not mac else f"节点 {mac.upper()}（经监控器转发）"
    if sub == "plan":
        pl = ota.plan(args.file, args.old_ver, args.blk_size, args.lost_ms, tkn=args.tkn, mac=mac,
                      msg_id=args.msg_id, token=bytes([0, args.token]))
        rep = pl["report"]
        _print_report(rep)
        print(f"      每包 {args.blk_size} 字节 → 共 {rep['blocks']} 包（最后一包 {rep['last_size']} 字节）")
        print(f"目标: {where}")
        print("第 1 步 升级请求（等应答 2.05，3 秒没有就重发，最多 10 次）:")
        raw = uapps.PREAMBLE + pl["request"].encode()
        print(f"  发 → {_hex(raw)}")
        for line in describe_message(pl["request"]):
            print(f"        {line}")
        for n, msg in enumerate(pl["blocks"], 1):
            print(f"第 2 步 数据包（首尾各举一例，{n}/{len(pl['blocks'])}）:")
            raw = uapps.PREAMBLE + msg.encode()
            print(f"  发 → {_hex(raw)}")
            for line in describe_message(msg):
                print(f"        {line}")
        print("之后逐包发送，每包等应答 2.05；全部得到应答后设备自行校验并重启。以上报文可以和厂商 OTA 上位机"
              "日志里的帧逐字节对照（--tkn / --msg-id / --token 填成和它一样的值）。")
        return 0
    if sub == "decode":
        raw = uapps.parse_hex(args.hex)
        msg = uapps.UappsMessage.decode(raw[len(uapps.PREAMBLE):] if raw.startswith(uapps.PREAMBLE) else raw)
        for line in describe_message(msg):
            print(line)
        for rsl in (msg.rsl, msg.from_ael):      # 应答的 RSL 可能在 #10 也可能在 #13
            if rsl and ota.reply_lines(ota.tail_of(rsl), msg.payload):
                for line in ota.reply_lines(ota.tail_of(rsl), msg.payload):
                    print(line)
                break
        return 0
    if sub in ota.QUERIES:
        title, path = ota.QUERIES[sub]
        link = _ota_link(args)
        try:
            client = ota.OtaClient(link, mac)
            print(f"{title}: GET {ota.rsl_for(client.mac, path)}   目标 {where}")
            resp = client.query(sub, timeout=args.timeout / 1000.0 if args.timeout else None)
        finally:
            link.close()
        if resp is None:
            print("        （没有应答）")
            return 1
        print(f"结果: {ota.OtaClient.reply_text(sub, resp)}")
        return 0
    # ---- 升级
    if not args.yes:
        print("升级会改写设备里的固件，这一步没有在真机上验证过：协议是从厂商 OTA 上位机的程序里静态分析出来的。\n"
              "先用 ota plan 核对文件和报文；确认目标、文件无误后在命令里加 --yes 才会真正发送。", file=sys.stderr)
        return 2
    rep = ota.file_report(args.file, args.blk_size)
    _print_report(rep)
    print(f"      每包 {args.blk_size} 字节 → 共 {rep['blocks']} 包    目标: {where}")
    link = _ota_link(args)
    live = link._ota_live
    last = [0.0]

    def on_event(kind, text):
        print(f"  {'!' if kind == 'warn' else '·'} {text}", flush=True)
        if text.startswith("设备已应答升级请求"):
            live["data"] = True

    def progress(done, total):
        now = time.monotonic()
        if done == total or now - last[0] >= 2.0:
            last[0] = now
            print(f"  {done}/{total} 包", flush=True)

    try:
        client = ota.OtaClient(link, mac, on_event=on_event)
        result = client.upgrade(args.file, args.old_ver, args.blk_size, args.lost_ms, progress=progress)
    except ota.OtaCancelled as ex:
        print(f"已停止: {ex}")
        return 1
    except KeyboardInterrupt:
        print("已中断。设备里只有一部分固件，重新执行升级即可从头再发")
        return 130
    finally:
        link.close()
    print(f"完成: {result['sent']}/{result['blocks']} 包，用时 {result['seconds']:.1f} s，重发 {result['resends']} 次")
    return 0


def cmd_ble_scan(args) -> int:
    """扫描附近的低功耗蓝牙设备，只收广播，不配对、不连接。"""
    found = bluetooth.scan(seconds=args.seconds, on_update=args._progress)
    args._progress(found, final=True)
    if not found:
        print("没有扫描到蓝牙设备：确认监控器已上电、电脑的蓝牙已打开")
        return 1
    return 0 if any(d["monitor"] for d in found) else 1


def cmd_gw_scan(args) -> int:
    """在局域网里找 PLC 网关：23 端口开着、MAC 以 4C5A00 开头。只探测，不登录。"""
    res = gateway.scan_gateways(timeout=args.timeout / 1000.0)
    for g in res.gateways:
        state = "中转已开，可以直接连接" if g.bridged else "未接管，连接时由工具接管"
        print(f"★ {g.ip:<16}{g.mac}  {g.iface:<8}  {state}")
    if res.others:
        print(f"另有 {len(res.others)} 台主机开着 23 端口、但 MAC 不是 {gateway.GATEWAY_MAC_PREFIX} 开头（没有列出）")
    if res.skipped:
        print("网段太大，没有逐个探测：" + "；".join(res.skipped))
    print(f"探测 {res.probed} 个地址，用时 {res.seconds:.1f} s")
    if not res.gateways:
        print("没有找到 PLC 网关：确认网关和本机在同一个局域网，并且是网线接入的（Wi-Fi 网卡的 MAC 不是 4C5A00 开头）")
    return 0 if res.gateways else 1


def _shape(rsl: str) -> str:
    """RSL 里的 MAC 换成 <mac>，便于按服务归类和过滤。"""
    return re.sub(r"[0-9a-f]{12}", "<mac>", rsl.lower())


def replay_frames(path, mac: str = "", rsl: str = "") -> list:
    """把厂商日志解析成 (时间, Frame, 文件) 列表，分帧和解读与实时监听用的是同一套代码。

    mac / rsl 是过滤条件：只留路由里含该 MAC 的记录，以及 RSL 含该子串的记录（应答按它对应的请求算）。
    过滤串里的 MAC 可以写成 <mac>，如 "@se0.<mac>/_load"。
    """
    mac = normalize_mac(mac).upper()
    want = rsl.lower()
    out = list(iter_log_frames(path))
    req_rsl = {}                    # (token, msgId) -> 请求的 RSL，应答靠它找到对应的服务
    kept = []
    for ts, f, path in out:
        if f.noise or f.msg is None:
            if not mac and not want:
                kept.append((ts, f, path))
            continue
        if f.msg.is_response:
            rsl_of = req_rsl.get(f.key, "")
        else:
            rsl_of = f.msg.rsl or ""
            req_rsl.setdefault(f.key, rsl_of)
        route = (f.monitor.source + f.monitor.last_hop + f.monitor.dest).hex().upper() if f.monitor else ""
        if (mac and mac not in route) or (want and want not in rsl_of.lower() and want not in _shape(rsl_of)):
            continue
        kept.append((ts, f, path))
    return kept


def _replay_summary(rows) -> None:
    """按服务汇总：请求多少、多少有应答、在电力线上被观测到多少步。"""
    services = collections.OrderedDict()      # (类型, 服务形状) -> [请求集合, 有应答的请求集合, 步数]
    nodes = {k: collections.Counter() for k in ("src", "hop", "dst")}
    req_rsl = {}                              # (token, msgId) -> (类型, 服务形状)
    orphan = 0                                # 找不到对应请求的应答
    for _, f, _ in rows:
        m = f.msg
        if f.noise or m is None:
            continue
        if f.monitor is not None:
            nodes["src"][f.monitor.source.hex().upper()] += 1
            nodes["dst"][f.monitor.dest.hex().upper()] += 1
            if f.monitor.relayed:
                nodes["hop"][f.monitor.last_hop.hex().upper()] += 1
        if m.is_response:
            if f.key not in req_rsl:
                orphan += 1
            else:
                services[req_rsl[f.key]][1].add(f.key)
            continue
        name = (m.type_str(), _shape(m.rsl or ""))
        req_rsl.setdefault(f.key, name)
        ent = services.setdefault(name, [set(), set(), 0])
        ent[0].add(f.key)
        ent[2] += 1
    noise = sum(1 for _, f, _ in rows if f.noise)
    bad = sum(1 for _, f, _ in rows if not f.noise and f.msg is None)
    monitored = sum(1 for _, f, _ in rows if f.monitor is not None)
    print(f"共 {len(rows)} 条：带网络信息的监控记录 {monitored} 条，无前导数据 {noise} 段，解析失败 {bad} 帧，"
          f"找不到对应请求的应答 {orphan} 条")
    print("按服务（请求按 token + msgId 去重；步数 = 这些请求在电力线上被观测到的发送 / 转发次数之和）：")
    print(f"  {'类型':<8} {'服务':<46} {'请求':>5} {'有应答':>6} {'步数':>6} {'平均步数':>8}")
    for (kind, shape), (reqs, acks, steps) in sorted(services.items(), key=lambda kv: (-len(kv[1][0]), kv[0])):
        print(f"  {kind:<8} {shape:<46} {len(reqs):>5} {len(acks):>6} {steps:>6} {steps / len(reqs):>8.1f}")
    if not any(nodes.values()):
        return
    print("节点（出现在监控记录的路由里，次数为记录条数）：")
    print(f"  {'MAC':<18} {'作为源':>7} {'经它转发':>8} {'作为目的':>8}")
    macs = sorted(set(nodes["src"]) | set(nodes["hop"]) | set(nodes["dst"]),
                  key=lambda m: -(nodes["src"][m] + nodes["hop"][m] + nodes["dst"][m]))
    for mac in macs:
        print(f"  {mac:<18} {nodes['src'][mac]:>7} {nodes['hop'][mac]:>8} {nodes['dst'][mac]:>8}")


def cmd_replay(args) -> int:
    """离线解析厂商监控软件的日志，不连串口。"""
    if not log_files(args.path):
        print(f"没有找到日志文件: {args.path}")
        return 2
    rows = replay_frames(args.path, args.mac, args.rsl)
    if args.summary:
        _replay_summary(rows)
        return 0
    lib = _templates()
    req_rsl = {}
    for n, (ts, f, path) in enumerate(rows):
        if args.limit and n >= args.limit:
            print(f"… 其余 {len(rows) - n} 条未列出（用 --limit 调整）")
            break
        print(f"{path.name} [{_clock(ts)}]")
        rsl = None
        if f.msg is not None:
            if f.msg.is_response:
                rsl = req_rsl.get(f.key)
            else:
                req_rsl[f.key] = f.msg.rsl
        _print_frame(f, lib, lookup_rsl=rsl, when=ts)
    return 0


def cmd_scan(args) -> int:
    """逐档波特率发送只读查询（默认 GET @0/2，读 MAC），找出设备能应答的波特率。

    即使波特率不对也统计收到的字节数：只要设备有回话，哪怕内容是乱码，也能看出它实际在哪一档。
    """
    if bluetooth.is_address(args.port):
        print("蓝牙链路没有波特率，不需要探测")
        return 2
    if tcp_target(args.port):
        print("网关 TCP 链路的波特率是网关那边设好的，不需要探测")
        return 2
    lib = _templates()
    rates = args.rates.split(",") if args.rates else SCAN_RATES
    rsl = fill_noda(args.rsl, args.mac or "")
    print(f"{'波特率':>8}  {'收到字节':>8}  {'应答':>4}  说明")
    hit = None
    for baud in rates:
        stat = {"bytes": 0, "frames": [], "errors": 0}

        def on_frame(frame, stat=stat):
            stat["bytes"] += len(frame.raw) - len(uapps.PREAMBLE)
            if frame.noise:
                stat["errors"] += 1
            else:
                stat["frames"].append(frame)

        link = PlcpSerial(on_frame=on_frame)
        note = ""
        try:
            link.open(args.port, int(baud), dtr=args.dtr, rts=args.rts)
            msg = uapps.UappsMessage.request(args.type, rsl, msg_id=1, token=link.next_token())
            link.request(msg, timeout=args.timeout / 1000.0)
        except (OSError, RuntimeError) as ex:
            note = f"打开失败: {ex}"
        finally:
            link.close()
        good = [f for f in stat["frames"] if f.msg is not None and f.msg.is_response]
        if stat["errors"] and not good:
            note = f"收到 {stat['errors']} 段无法解析的数据（波特率或校验位不匹配）"
        elif good:
            note = "  ".join(line for f in good for line in decode_known_response(
                rsl, f.msg.payload, lambda tail: template_for_path(_PRESETS, lib, tail)) if line.startswith(("MAC", "★")))
            hit = hit or baud
        print(f"{baud:>8}  {stat['bytes']:>8}  {len(good):>4}  {note}")
    print(f"结论: {'应答波特率 ' + hit if hit else '各档均无应答'}")
    return 0 if hit else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="plcp_tool.cli", description="PLCP / PLBUS 串口命令行工具")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("ports", help="列出串口")
    p.set_defaults(func=cmd_ports)

    def add_port(sp, monitor_mode: bool = False):
        sp.add_argument("--port", help="串口设备（如 /dev/ttyUSB0）、蓝牙监控器的地址（如 F1:F2:1A:65:34:10），"
                                       "或网关中转的 地址:端口（如 192.168.77.37:9000）")
        sp.add_argument("--tcp", metavar="ADDR:PORT", help="连接网关中转出来的 TCP 链路，等价于 --port tcp://ADDR:PORT")
        sp.add_argument("--gw-pass", default="", help="接管网关用的 telnet 密码。默认用工具里写死的出厂密码；网关改过密码时在这里给"
                                                     "（或放在环境变量 PLCP_GW_PASS 里）")
        sp.add_argument("--gw-user", default="", help="接管网关用的 telnet 用户名（默认 root；或环境变量 PLCP_GW_USER）")
        sp.add_argument("--baud", type=int, default=115200, help="串口波特率（蓝牙不用）")
        sp.add_argument("--dtr", action="store_true", help="打开时置位 DTR（默认不置位，与厂商工具一致）")
        sp.add_argument("--rts", action="store_true", help="打开时置位 RTS（默认不置位，与厂商工具一致）")
        if monitor_mode:
            sp.add_argument("--monitor-mode", action="store_true",
                            help="连上后发“进入监控模式”（PUT @0/11/1，载荷 01 00），断开前发退出命令（00 00）")
        else:
            sp.set_defaults(monitor_mode=False)

    p = sub.add_parser("info", help="只读查询：节点信息 / MAC / SNID")
    add_port(p)
    p.add_argument("--timeout", type=int, default=2000, help="应答超时 ms")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("send", help="发送一条指令并等待应答")
    add_port(p)
    p.add_argument("--rsl", required=True, help='如 @0/2、@0._noda/_state（_noda 会替换成 --mac）')
    p.add_argument("--mac", default="", help="目标节点 MAC（12 位十六进制），留空为本机")
    p.add_argument("--type", default="get.con", choices=[f"{m}.{t}" for m in ("get", "post", "put", "delete")
                                                        for t in ("con", "non")])
    p.add_argument("--hex", default="", help="载荷 HEX；留空表示无载荷")
    p.add_argument("--content", default=None, help="选项 #11 的值（HEX，如 00）；留空不带")
    p.add_argument("--count", type=int, default=1)
    p.add_argument("--interval", type=int, default=300, help="多次发送时的间隔 ms")
    p.add_argument("--timeout", type=int, default=5000, help="应答超时 ms（厂商帮助：查询会有 5 秒左右的等待）")
    p.add_argument("--collect", action="store_true", help="等满超时，收集全部应答（广播/搜索）")
    p.set_defaults(func=cmd_send)

    p = sub.add_parser("scan", help="逐档波特率发只读查询，探测设备波特率")
    add_port(p)
    p.add_argument("--rates", default="", help="逗号分隔的候选波特率，默认 1200 ~ 460800 共 10 档")
    p.add_argument("--rsl", default="@0/2", help="探测用的只读查询，默认 GET @0/2（读 MAC）")
    p.add_argument("--mac", default="", help="目标节点 MAC（12 位十六进制），留空为本机")
    p.add_argument("--type", default="get.con")
    p.add_argument("--timeout", type=int, default=1000, help="每档等待应答 ms")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("monitor", help="只监听（串口或蓝牙）；--monitor-mode 进入监控模式接收电力线上的收发")
    add_port(p, monitor_mode=True)
    p.add_argument("--seconds", type=float, default=10)
    p.set_defaults(func=cmd_monitor)

    p = sub.add_parser("gw-scan", help="在局域网里找 PLC 网关（23 端口开着、MAC 以 4C5A00 开头；只探测，不登录）")
    p.add_argument("--timeout", type=int, default=800, help="每个地址等 23 端口回应的时间 ms（/24 网段大约就用这么久）")
    p.set_defaults(func=cmd_gw_scan)

    p = sub.add_parser("ble-scan", help="扫描附近的蓝牙设备（只收广播，不连接）")
    p.add_argument("--seconds", type=float, default=5.0, help="扫描多少秒")
    p.set_defaults(func=cmd_ble_scan)

    def progress(found, final=False):
        if not final:
            return
        print(f"{'':2}{'名称':<24}{'地址':<20}{'信号':>7}  说明")
        for d in found:
            note = "监控器" + ("" if d.get("fresh", True) else "（本次没听到，可能是以前连过的）") if d["monitor"] else ""
            print(f"{'★ ' if d['monitor'] else '  '}{(d['name'] or '(无名)'):<24}{d['address']:<20}"
                  f"{(str(d['rssi']) + ' dBm') if isinstance(d['rssi'], int) else '?':>7}  {note}")
    p.set_defaults(_progress=progress)

    p = sub.add_parser("ota", help="固件升级与 OTA 查询（协议来自厂商 OTA 上位机的静态分析，没有在真机上验证过升级）")
    osp = p.add_subparsers(dest="ota_cmd", required=True)

    def add_file(sp):
        sp.add_argument("file", help="升级文件（厂商给的全量升级文件或固件 bin）")
        sp.add_argument("--old-ver", default="", help="升级请求里的 oldVer（厂商界面的“旧版本”框）")
        sp.add_argument("--blk-size", type=int, default=ota.BLK_SIZE, choices=ota.BLK_SIZES,
                        help="每包字节数：350 = 厂商默认；170 / 190 = 厂商“兼容3281旧版本”时节点 / 本地设备的取值")
        sp.add_argument("--lost-ms", type=int, default=1000, help="fileLostDelayMs（厂商界面的“补包延时”，单播时设备如何使用它未知）")

    sp = osp.add_parser("plan", help="离线算出升级请求和数据包的报文，不连设备")
    add_file(sp)
    sp.add_argument("--mac", default="", help="目标节点 MAC（12 位十六进制）；留空 = 监控器自己")
    sp.add_argument("--tkn", default=None, help="升级请求里的 tkn（8 位）；不填则随机")
    sp.add_argument("--msg-id", type=lambda x: int(x, 0), default=1, help="升级请求的 msgId")
    sp.add_argument("--token", type=lambda x: int(x, 0), default=1, help="升级请求的 token（第二个字节）")
    for name, (title, path) in ota.QUERIES.items():
        sp = osp.add_parser(name, help=f"只读查询：{title}（GET …{path}）")
        add_port(sp)
        sp.add_argument("--mac", default="", help="目标节点 MAC（12 位十六进制）；留空 = 监控器自己")
        sp.add_argument("--timeout", type=int, default=0, help="应答超时 ms；0 = 与厂商相同（本地 2 秒，节点 5 秒）")
    sp = osp.add_parser("send", help="升级：把文件逐包发给设备（会改写固件，需要 --yes）")
    add_port(sp)
    add_file(sp)
    sp.add_argument("--mac", default="", help="目标节点 MAC（12 位十六进制）；留空 = 监控器自己。不支持广播")
    sp.add_argument("--yes", action="store_true", help="确认执行升级")
    sp = osp.add_parser("decode", help="解读一帧 OTA 报文（HEX，带不带 8 字节前导都可以）")
    sp.add_argument("hex")
    p.set_defaults(func=cmd_ota)

    p = sub.add_parser("replay", help="离线解析厂商监控软件的日志（System log 目录或单个 .log），不连串口")
    p.add_argument("path", help="日志文件或所在目录")
    p.add_argument("--summary", action="store_true", help="只输出按服务和按节点的统计")
    p.add_argument("--mac", default="", help="只看路由里含该 MAC 的记录")
    p.add_argument("--rsl", default="", help="只看该服务的记录，子串匹配；MAC 可写成 <mac>，如 _load")
    p.add_argument("--limit", type=int, default=0, help="最多列出多少条（0 = 全部）")
    p.set_defaults(func=cmd_replay)

    args = ap.parse_args(argv)
    if getattr(args, "tcp", None):          # --tcp 只是 --port 的另一种写法，后面统一用 args.port
        if args.port:
            ap.error("--port 和 --tcp 只能二选一")
        if not tcp_target(args.tcp):
            ap.error(f"--tcp 的格式是 地址:端口，例如 192.168.77.37:9000（收到: {args.tcp}）")
        args.port = args.tcp
    elif getattr(args, "port", "port") is None:
        ap.error("需要 --port（串口设备 / 蓝牙地址 / 网关 地址:端口）或 --tcp 地址:端口")
    try:
        return args.func(args)
    except (OSError, RuntimeError, uapps.UappsError) as ex:
        print(f"错误: {ex}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
