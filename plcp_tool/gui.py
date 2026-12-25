"""PLCP / PLBUS 串口工具（GTK4）。运行: python3 plcp_gui.py  或  python3 -m plcp_tool"""
from __future__ import annotations

import contextlib
import csv
import io
import logging
import os
import queue
import re
import threading
import time

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("GLib", "2.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Pango", "1.0")
from gi.repository import Gdk, Gio, GLib, GObject, Gtk, Pango  # noqa: E402

from . import bluetooth  # noqa: E402
from . import gateway  # noqa: E402
from . import ota  # noqa: E402
from . import presets as pr  # noqa: E402
from . import uapps  # noqa: E402
from .describe import (EXT_COLUMNS, KIND_DIRECT, KIND_NOISE, MONITOR_COLUMNS, PAYLOAD_STYLES, frame_line,  # noqa: E402
                       decode_known_response, describe_message, describe_monitor, monitor_route, record_cells,
                       template_for_path)
from .transport import Frame, PlcpSerial, list_ports, tcp_target  # noqa: E402
from .vendorlog import iter_log_frames  # noqa: E402

log = logging.getLogger("plcp.gui")

BAUD_RATES = ["115200", "230400", "460800", "921600", "57600", "38400", "19200", "9600", "4800"]
PARITY = {"无校验": "N", "奇校验": "O", "偶校验": "E", "标记位": "M", "空格位": "S"}
DATA_TYPES = ["octets", "text", "json"]
CONTENT_TYPES = {"octets": 0x00, "text": 0x00, "json": 0x32}

# 日志模式的表格：表头与厂商监控软件的列表一致（39 列）。数据模型只存前 20 列——扩展域的列永远是空的，
# 不占模型列（每多一列，加一行就慢一点）；另有行对象、检索串各一列（不显示）
COL_TITLES = MONITOR_COLUMNS + EXT_COLUMNS
N_MODEL_COLS = len(MONITOR_COLUMNS)
COL_ROW = N_MODEL_COLS
COL_BLOB = N_MODEL_COLS + 1
COL_PAYLOAD = MONITOR_COLUMNS.index("应用层数据包")
MONO_COLS = [MONITOR_COLUMNS.index(c) for c in ("上一跳地址", "源地址", "目的地址", "应用层数据包", "uapps协议解析")]
RIGHT_COLS = [MONITOR_COLUMNS.index(c) for c in ("序号", "接收间隔(ms)", "信号强度", "上一跳地址类型", "源地址类型",
                                                "目的地址类型", "数据帧类型", "帧序号", "路由模式", "路由总跳数", "剩余跳数",
                                                "载荷数据长度")]
COL_WIDTHS = {"序号": 56, "接收时间": 190, "接收间隔(ms)": 96, "监控帧类型": 96, "上一跳地址类型": 108, "上一跳地址": 132,
              "源地址类型": 96, "源地址": 126, "目的地址类型": 108, "目的地址": 132, "应用层数据包": 460, "uapps协议解析": 420}
MAX_ROWS = 200000              # 列表里最多留这么多行，超了删掉最早的
MAX_RSL_CACHE = 20000          # 记住最近这么多条请求的 RSL，应答靠它找到对应的服务
IMPORT_BATCH = 400             # 导入日志时每轮主循环加到列表里的行数（约 40 ms，界面感觉不到）

CSS = """
window { }
.log { font-family: monospace; font-size: 10.5pt; }
.mono { font-family: monospace; }
.dim { opacity: 0.65; font-size: 9pt; }
.warn { color: #b45f06; }
.ok { color: #2e7d32; font-weight: bold; }
.bad { color: #c62828; font-weight: bold; }
frame > label { font-weight: bold; }
"""

COLOR_RELAY = "#b45f06"
COLOR_WRITE = "#b45f06"

# 预置指令树的各列：名称、类型或条数、Preset（分组行是 False——这一列读不出 None）、着色类别（read / write / danger / group）、
# 检索串、提示
PRESET_NAME, PRESET_TAG, PRESET_PRESET, PRESET_KIND, PRESET_BLOB, PRESET_TIP = range(6)
COLOR_NOISE = "#c62828"
COLOR_DIRECT = "#666666"


def buffer_text(buf: Gtk.TextBuffer) -> str:
    start, end = buf.get_bounds()
    return buf.get_text(start, end, False)


def _now() -> str:
    t = time.time()
    return time.strftime("%H:%M:%S", time.localtime(t)) + f".{int(t * 1000) % 1000:03d}"


def _stamp(wall: float) -> str:
    """墙上时钟 → 厂商列表“接收时间”列的写法：2025-11-25 15:05:55:535。"""
    t = time.localtime(wall)
    return time.strftime("%Y-%m-%d %H:%M:%S", t) + f":{int(wall * 1000) % 1000:03d}"


class _LogRow:
    """日志模式列表里的一行：这一帧、收到它的墙上时钟、应答对应的请求的 RSL（请求和杂散数据为 None）。"""
    __slots__ = ("frame", "wall", "rsl_of")

    def __init__(self, frame: Frame, wall: float, rsl_of: str | None):
        self.frame, self.wall, self.rsl_of = frame, wall, rsl_of


class Connection:
    """一个页面自己的连接：链路对象、连接栏上的控件、蓝牙扫描结果。日志模式和命令模式各有一个，互不相干：
    各自可以是串口或蓝牙，可以同时连着两台设备。

    改界面的方法都只在主循环里执行：链路的回调来自读线程，一律经 GLib.idle_add 过来。
    """

    def __init__(self, win, name: str, title: str, monitor_option: str):
        self.win = win
        self.name = name                # "log" / "cmd"；也是表格里区分“哪个连接发来的请求”的标记
        self.title = title              # "日志模式" / "命令模式"
        self.monitor_option = monitor_option   # "always"：串口和蓝牙都显示“连上后进入监控模式”；"ble"：只有蓝牙显示
        self.devices: list[dict] = []   # 最近一次蓝牙扫描的结果，与下拉列表的顺序一致
        self.gateways: list[gateway.GatewayInfo] = []   # 最近一次 PLC 网关扫描的结果，与弹出列表的顺序一致
        self.scanner: threading.Thread | None = None
        self.connecting = False         # 蓝牙正在连接
        self.port = ""                  # 串口方式下连着的设备
        self.link = PlcpSerial(on_frame=self._thread_frame, on_tx=self._thread_tx, on_error=self._thread_error,
                               on_status=self._thread_status, on_connected=self._thread_connected,
                               on_closed=self._thread_closed)
        self.widget = self._build()

    def _build(self) -> Gtk.Widget:
        frame = Gtk.Frame(label=f"{self.title}的连接")
        if self.name == "log":
            frame.set_tooltip_text("这条连接只用来记录：收到的数据都进日志模式的表格。与命令模式的连接互不相干，"
                                   "可以连另一台设备（串口或蓝牙）")
        else:
            frame.set_tooltip_text("命令模式收发指令用的连接。与日志模式的连接互不相干；只连一个设备时在这里连接，"
                                   "日志模式的表格会跟着记录它的收发")
        grid = Gtk.Grid(column_spacing=8, row_spacing=4)
        grid.set_margin_start(8); grid.set_margin_end(8); grid.set_margin_top(4); grid.set_margin_bottom(6)
        frame.set_child(grid)
        self.mode_dd = Gtk.DropDown.new_from_strings(["串口", "蓝牙", "网关 TCP"])
        self.mode_dd.set_tooltip_text("串口：经 USB 转串口连接。蓝牙：连接 BLE 监控器，用系统自带的 BlueZ，不需要配对。\n"
                                      "网关 TCP：连 PLC 网关上中转出来的串口。点“扫描”在局域网里找网关（23 端口开着、MAC 以 4C5A00 开头），"
                                      "点“连接”时由工具用内置的 telnet 账号登录网关、停掉占用串口的 plcp_run、把 /dev/ttyS3 中转成 TCP，断开后恢复。")
        self.mode_dd.connect("notify::selected", self._on_mode_changed)
        grid.attach(Gtk.Label(label="连接方式", halign=Gtk.Align.END), 0, 0, 1, 1)
        grid.attach(self.mode_dd, 1, 0, 1, 1)

        self.port_label = Gtk.Label(label="串口", halign=Gtk.Align.END)
        self.port_dd = Gtk.DropDown.new_from_strings(["(点击刷新)"])
        self.port_dd.set_hexpand(True)
        self.port_dd.set_size_request(360, -1)
        self.addr_entry = Gtk.Entry()          # 连接方式是“网关 TCP”时显示，与下拉列表占同一格
        self.addr_entry.set_placeholder_text("网关的 地址:端口，例如 192.168.77.37:9000")
        self.addr_entry.set_hexpand(True)
        self.addr_entry.set_size_request(360, -1)
        self.refresh_btn = Gtk.Button.new_with_label("刷新")
        self.refresh_btn.connect("clicked", lambda b: self.refresh_ports())
        grid.attach(self.port_label, 2, 0, 1, 1)
        grid.attach(self.port_dd, 3, 0, 1, 1)
        grid.attach(self.addr_entry, 3, 0, 1, 1)
        grid.attach(self.refresh_btn, 4, 0, 1, 1)

        # “网关 TCP”的扫描结果：从“扫描”按钮旁边弹出来的列表，点一台就填进地址框并连接
        self.gw_list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self.gw_list.connect("row-activated", self._on_gateway_picked)
        gw_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        for side in ("start", "end", "top", "bottom"):
            getattr(gw_box, f"set_margin_{side}")(8)
        gw_box.append(Gtk.Label(label="局域网里的 PLC 网关（点一台就连接）", halign=Gtk.Align.START))
        gw_box.append(self.gw_list)
        self.gw_popover = Gtk.Popover(has_arrow=False, halign=Gtk.Align.START)
        self.gw_popover.set_child(gw_box)
        self.gw_popover.set_parent(self.refresh_btn)

        # 串口参数（连接方式是蓝牙时不显示）
        self.baud_dd = Gtk.DropDown.new_from_strings(BAUD_RATES)
        self.baud_dd.set_selected(0)
        self.bits_dd = Gtk.DropDown.new_from_strings(["8", "7", "6", "5"])
        self.parity_dd = Gtk.DropDown.new_from_strings(list(PARITY))
        self.stop_dd = Gtk.DropDown.new_from_strings(["1", "2"])
        self.dtr_cb = Gtk.CheckButton.new_with_label("DTR")
        self.rts_cb = Gtk.CheckButton.new_with_label("RTS")
        for cb, line in ((self.dtr_cb, "DTR"), (self.rts_cb, "RTS")):
            cb.set_tooltip_text(f"打开串口时置位 {line}。默认不勾选：厂商工具不驱动 DTR/RTS，"
                                "只有在你的硬件确实需要时才勾选")
        self.serial_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        for label, widget in (("波特率", self.baud_dd), ("数据位", self.bits_dd), ("校验位", self.parity_dd),
                              ("停止位", self.stop_dd)):
            self.serial_box.append(Gtk.Label(label=label, halign=Gtk.Align.END))
            self.serial_box.append(widget)
        self.serial_box.append(self.dtr_cb)
        self.serial_box.append(self.rts_cb)
        grid.attach(self.serial_box, 5, 0, 1, 1)

        self.connect_btn = Gtk.Button.new_with_label("连接")
        self.connect_btn.add_css_class("suggested-action")
        self.connect_btn.connect("clicked", lambda b: self.toggle())
        self.conn_label = Gtk.Label(label="● 未连接")
        grid.attach(self.connect_btn, 6, 0, 1, 1)
        grid.attach(self.conn_label, 7, 0, 1, 1)

        # 这条连接的提示（扫描、连接过程、出错）就在连接栏里，日志模式没有文字日志，只能在这里看
        self.status_label = Gtk.Label(halign=Gtk.Align.START, hexpand=True)
        self.status_label.set_ellipsize(Pango.EllipsizeMode.END)
        grid.attach(self.status_label, 3, 1, 6, 1)

        # 连上后自动进入监控模式（与厂商上位机相同）
        self.monitor_cb = Gtk.CheckButton.new_with_label("连上后进入监控模式（断开时退出）")
        self.monitor_cb.set_active(True)
        self.monitor_cb.set_tooltip_text("与厂商上位机相同：连上后发 PUT @0/11/1（载荷 01 00），监控器开始把电力线上的收发"
                                         "转发过来；断开前再发 00 00 退出。不勾选就不自动发这两条命令。")
        grid.attach(self.monitor_cb, 2, 1, 1, 1)
        self._apply_mode()
        return frame

    @property
    def is_ble(self) -> bool:
        """连接栏里选的是不是“蓝牙”（与当前是否连着无关）。"""
        return self.mode_dd.get_selected() == 1

    @property
    def is_tcp(self) -> bool:
        """连接栏里选的是不是“网关 TCP”（与当前是否连着无关）。"""
        return self.mode_dd.get_selected() == 2

    def _apply_mode(self):
        ble, tcp = self.is_ble, self.is_tcp
        self.serial_box.set_visible(not ble and not tcp)
        self.addr_entry.set_visible(tcp)
        self.port_dd.set_visible(not tcp)
        self.port_label.set_text("蓝牙设备" if ble else "网关地址" if tcp else "串口")
        self.refresh_btn.set_label("扫描" if ble or tcp else "刷新")
        self.refresh_btn.set_tooltip_text("在局域网里找 PLC 网关：23 端口开着、MAC 以 4C5A00 开头的主机（网线接入的网关）" if tcp
                                          else "点“扫描”查找附近的蓝牙设备，再从列表里选监控器" if ble
                                          else "重新列出串口设备")
        self.port_dd.set_tooltip_text("点“扫描”查找附近的蓝牙设备，再从列表里选监控器" if ble else "串口设备，例如 /dev/ttyUSB0")
        self.addr_entry.set_tooltip_text("网关的 地址:端口，例如 192.168.77.37:9000。网关上没有中转时，点“连接”由工具用内置的 telnet "
                                         "账号登录网关、停掉 plcp_run、把串口中转成 TCP；断开后自动恢复" if tcp else "")
        self.monitor_cb.set_visible((ble or self.monitor_option == "always") and not tcp)
        if tcp:
            self.set_status("info", "网关 TCP：点“扫描”在局域网里找 PLC 网关，或直接填 地址:端口（如 192.168.77.37:9000）。"
                                    "连接时由工具接管网关的串口，断开后恢复")
        elif ble:
            self.set_status("info", "列表来自“扫描”；★ 是监控器（名称以 ET07_ 开头）")
        else:
            self.set_status("info", "串口：监控器默认 115200 / 8 数据位 / 无校验 / 1 停止位")

    def _on_mode_changed(self, *_):
        self._apply_mode()
        if self.is_tcp:
            return
        if self.is_ble:
            if self.devices:
                self._show_devices(self.devices, announce=False)
            else:
                self.port_dd.set_model(Gtk.StringList.new(["（点“扫描”查找附近的蓝牙设备）"]))
        else:
            self.refresh_ports()

    def set_status(self, kind: str, text: str):
        """连接栏里的提示。kind 为 info（灰色）或 bad（红色）。放不下时显示省略号，鼠标停上去有全文。"""
        self.status_label.set_text(text)
        self.status_label.set_tooltip_text(text)
        self.status_label.set_css_classes(["bad"] if kind == "bad" else ["dim"])

    def peer(self) -> str:
        """连着的设备：蓝牙是“名称 (地址)”，网关 TCP 是“网关 地址:端口”，串口是设备名。"""
        ble = self.link.ble
        if self.link.is_ble and ble is not None:
            return f"{ble.name} ({ble.address})" if ble.name else ble.address
        if self.link.is_tcp and self.link.tcp is not None:
            return f"网关 {self.link.tcp.address}"
        return self.port

    def _show_state(self):
        """按链路的状态刷新连接栏：按钮、状态标签；连接着的时候不许再改连接方式。"""
        link = self.link
        busy = self.connecting or link.is_open
        self.mode_dd.set_sensitive(not busy)
        if self.connecting:
            self.connect_btn.set_label("连接中…")
            self.connect_btn.set_sensitive(False)
            self.conn_label.set_text("● 连接中…")
            self.conn_label.set_css_classes(["dim"])
        elif link.is_open:
            self.connect_btn.set_label("断开")
            self.connect_btn.set_sensitive(True)
            self.conn_label.set_text(f"● 已连接 {self.peer()}")
            self.conn_label.set_css_classes(["ok"])
        else:
            self.connect_btn.set_label("连接")
            self.connect_btn.set_sensitive(True)
            self.conn_label.set_text("● 未连接")
            self.conn_label.set_css_classes(["bad"])
        if self.is_tcp:                 # 扫描按钮：连着、正在连接、正在扫描的时候都不能点
            self.refresh_btn.set_sensitive(not busy and not (self.scanner and self.scanner.is_alive()))
        self.win._link_state_changed(self)

    # ------------------------------------------------------------------ 扫描 / 刷新
    def refresh_ports(self):
        """连接方式是串口：刷新串口列表。是蓝牙：扫描附近的设备。是网关 TCP：在局域网里找 PLC 网关。
        扫描都在后台线程里做，结果出来以后再更新界面。"""
        if self.is_tcp:
            self._scan_gateways()
            return ""
        if self.is_ble:
            self._scan_ble()
            return ""
        ports = list_ports()
        current = ports[0][0] if ports else ""
        self.port_dd.set_model(Gtk.StringList.new([d for d, _ in ports] or ["(未发现串口)"]))
        for i, (d, _) in enumerate(ports):
            if "ttyUSB" in d or "ttyACM" in d:
                self.port_dd.set_selected(i)
                current = d
                break
        return current

    def _scan_ble(self):
        if self.scanner is not None and self.scanner.is_alive():
            self.note("info", "蓝牙正在扫描，请稍候")
            return
        self.refresh_btn.set_sensitive(False)
        self.port_dd.set_model(Gtk.StringList.new(["（正在扫描 5 秒…）"]))

        def worker():
            try:
                found = bluetooth.scan(seconds=5.0)
            except Exception as ex:
                GLib.idle_add(self._scan_failed, f"蓝牙扫描失败: {ex}")
                return
            GLib.idle_add(self._show_devices, found)

        self.scanner = threading.Thread(target=worker, daemon=True, name="plcp-blescan")
        self.scanner.start()
        self.note("info", "正在扫描附近的蓝牙设备（5 秒）…")

    def _scan_failed(self, text: str):
        self.refresh_btn.set_sensitive(True)
        self.note("bad", text)

    def _show_devices(self, found: list[dict], announce: bool = True):
        self.refresh_btn.set_sensitive(True)
        self.devices = list(found)
        labels = [bluetooth.device_label(d) for d in found] or ["（没有扫描到蓝牙设备：确认监控器已上电，再点“扫描”）"]
        self.port_dd.set_model(Gtk.StringList.new(labels))
        seen = [i for i, d in enumerate(found) if d["monitor"] and d.get("fresh", True)]
        if seen:
            self.port_dd.set_selected(seen[0])
        elif found:
            self.port_dd.set_selected(0)
        if found and announce:
            self.note("info", f"蓝牙扫描结束: {len(found)} 台设备，其中监控器 {sum(d['monitor'] for d in found)} 台（带 ★）")
        elif announce:
            self.note("bad", "没有扫描到蓝牙设备：确认监控器已上电、电脑的蓝牙已打开，再点“扫描”")

    def _scan_gateways(self):
        """在局域网里找 PLC 网关：23 端口开着、MAC 以 4C5A00 开头。只探测，不登录网关。"""
        if self.scanner is not None and self.scanner.is_alive():
            self.note("info", "正在扫描，请稍候")
            return
        self.refresh_btn.set_sensitive(False)
        self.scanner = threading.Thread(target=self._gw_scan_worker, daemon=True, name="plcp-gwscan")
        self.scanner.start()
        self.note("info", "正在扫描局域网里的 PLC 网关（23 端口开着、MAC 以 4C5A00 开头）…")

    def _gw_scan_worker(self):
        try:
            found = gateway.scan_gateways(on_progress=lambda done, total: GLib.idle_add(self._scan_progress, done, total))
        except Exception as ex:
            GLib.idle_add(self._scan_failed, f"扫描 PLC 网关失败: {ex}")
            return
        GLib.idle_add(self._show_gateways, found)

    def _scan_progress(self, done: int, total: int):
        if not self.refresh_btn.get_sensitive():      # 还在扫描
            self.set_status("info", f"正在扫描局域网里的 PLC 网关…（{done}/{total}）")

    def _show_gateways(self, found: gateway.ScanResult):
        self.refresh_btn.set_sensitive(True)
        self.gateways = list(found.gateways)
        while (row := self.gw_list.get_first_child()) is not None:
            self.gw_list.remove(row)
        for g in self.gateways:
            state = "中转已开，连上就能用" if g.bridged else "连接时由工具接管"
            self.gw_list.append(Gtk.ListBoxRow(child=Gtk.Label(label=f"{g.ip}    {g.mac}    {state}", halign=Gtk.Align.START)))
        if not self.gateways:
            where = "、".join(s.split(" 上的 ")[0] for s in found.skipped)
            self.note("bad", f"没有找到 PLC 网关：在 {found.probed} 个地址里查了 23 端口和 ARP 表"
                             + (f"（{where} 的网段太大，没有逐个探测）" if found.skipped else "")
                             + "。确认网关和本机在同一个局域网，并且是网线接入的（Wi-Fi 网卡的 MAC 不是 4C5A00 开头）")
            return
        self.addr_entry.set_text(f"{self.gateways[0].ip}:{gateway.BRIDGE_PORT}")
        text = f"找到 {len(self.gateways)} 台 PLC 网关：" + "、".join(str(g) for g in self.gateways)
        if found.others:
            text += f"；另有 {len(found.others)} 台主机开着 23 端口但 MAC 不是 4C5A00 开头（没列出）"
        self.note("info", text + "。点“连接”即可")
        if len(self.gateways) > 1:
            self.gw_popover.popup()

    def _on_gateway_picked(self, _list, row):
        self.gw_popover.popdown()
        g = self.gateways[row.get_index()]
        self.addr_entry.set_text(f"{g.ip}:{gateway.BRIDGE_PORT}")
        if not self.link.is_open and not self.connecting:
            self.connect()

    # ------------------------------------------------------------------ 连接 / 断开
    def toggle(self):
        if self.link.is_open:
            self.disconnect()
        else:
            self.connect()

    def selected(self) -> str:
        """下拉列表里选中的串口设备名或蓝牙地址，网关 TCP 时是填的 地址:端口；没有可用的返回空串。"""
        if self.is_tcp:
            text = self.addr_entry.get_text().strip()
            return text if tcp_target(text) else ""
        if self.is_ble:
            idx = self.port_dd.get_selected()
            dev = self.devices[idx] if idx is not None and 0 <= idx < len(self.devices) else None
            return dev["address"] if dev else ""
        item = self.port_dd.get_selected_item()
        port = item.get_string() if item else ""
        if not port or port.startswith("("):
            port = self.refresh_ports()
        return "" if (not port or port.startswith("(")) else port

    def uses(self, dev: str) -> bool:
        """这条连接是否正连着（或正在连）这个串口设备 / 蓝牙地址 / 网关 地址:端口。"""
        link = self.link
        target = tcp_target(dev)
        if link.is_tcp or target:          # dev 是“地址:端口”才可能是同一个网关中转
            return link.is_open and target is not None and link.tcp is not None \
                and link.tcp.address == f"{target[0]}:{target[1]}"
        if link.is_ble:                    # dev 是蓝牙地址才可能是这一台
            if link.ble is None or not bluetooth.is_address(dev) or not (link.is_open or self.connecting):
                return False
            return link.ble.address == bluetooth.normalize_address(dev)
        if bluetooth.is_address(dev):
            return False
        return link.is_open and link.ser is not None and link.ser.port == dev

    def enter_monitor(self) -> bool:
        """连上后要不要自动进入监控模式（选项看得见才算数）。"""
        return self.monitor_cb.get_visible() and self.monitor_cb.get_active()

    def connect(self):
        dev = self.selected()
        if not dev:
            self.fail("请先点“扫描”，再从列表里选一台蓝牙监控器" if self.is_ble
                      else "网关地址填“地址:端口”，例如 192.168.77.37:9000" if self.is_tcp
                      else "没有可用的串口设备（检查 USB 线和 dialout 权限后点“刷新”）")
            return
        other = self.win.other(self)
        if other.uses(dev):
            self.fail(f"{dev} 已经被{other.title}的连接占用。两个页面的连接各自独立；只用一个设备时在命令模式里连接，"
                      "日志模式的表格会跟着记录它的收发")
            return
        if self.is_tcp:
            # 连接、接管网关（登录 telnet、停程序、搭中转）都要几秒钟，放到后台线程里
            self.connecting = True
            self._show_state()
            threading.Thread(target=self._connect_gateway, args=(dev, tcp_target(dev), self.enter_monitor()),
                             daemon=True, name="plcp-gwconnect").start()
            return
        if self.is_ble:
            self.connecting = True
            self._show_state()
            try:
                self.link.open_ble(dev, enter_monitor=self.enter_monitor(), wait=False)
            except RuntimeError as ex:
                self.connecting = False
                self._show_state()
                self.fail(str(ex))
            return
        try:
            self.link.open(dev, baud=int(BAUD_RATES[self.baud_dd.get_selected()]),
                           bytesize=int(["8", "7", "6", "5"][self.bits_dd.get_selected()]),
                           parity=list(PARITY.values())[self.parity_dd.get_selected()],
                           stopbits=float(["1", "2"][self.stop_dd.get_selected()]),
                           dtr=self.dtr_cb.get_active(), rts=self.rts_cb.get_active(),
                           enter_monitor=self.enter_monitor())
        except (OSError, ValueError) as ex:
            self.fail(f"打开 {dev} 失败: {ex}")
            return
        self.port = dev
        self.note("info", f"串口 {dev} 已打开: {BAUD_RATES[self.baud_dd.get_selected()]} bps")
        self._show_state()

    def _connect_gateway(self, dev: str, target: tuple[str, int], monitor: bool):
        """后台线程：连网关上的中转。网关上还没有中转就用内置的 telnet 账号登录它、把串口接过来，再连；
        网关不认内置账号（改过密码）时才问一次。"""
        try:
            try:
                self.link.open(dev, enter_monitor=monitor)
            except ConnectionRefusedError:
                if target[1] != gateway.BRIDGE_PORT:      # 端口填错了就先说清楚
                    raise gateway.GatewayError(f"{target[0]}:{target[1]} 上没有中转在监听。本工具接管网关时中转固定在 "
                                               f"{gateway.BRIDGE_PORT} 端口，地址请填 {target[0]}:{gateway.BRIDGE_PORT}") from None
                gw = self.win.gateway_login(target[0])
                try:
                    self.link.open(dev, enter_monitor=monitor, gateway=gw)
                except gateway.GatewayError as ex:
                    if "密码不对" not in str(ex):
                        raise
                    gw = self.win.gateway_login(target[0], ask=True)      # 网关不认内置的账号：问一次
                    if gw is None:
                        raise gateway.GatewayError(f"{ex}；也没有给出别的账号，没有接管它的串口") from None
                    self.link.open(dev, enter_monitor=monitor, gateway=gw)
        except (OSError, RuntimeError) as ex:
            GLib.idle_add(self._gateway_failed, f"连接网关 {dev} 失败: {ex}")
            return
        GLib.idle_add(self._gateway_connected, dev)

    def _gateway_failed(self, text: str):
        self.connecting = False
        self._show_state()
        self.fail(text)

    def _gateway_connected(self, dev: str):
        self.connecting = False
        self.port = dev
        gw = self.link.gateway
        if gw is not None:
            if (gw.user, gw.password) != gateway.default_account():
                self.win.gateway_cred = (gw.user, gw.password)  # 用户填的账号能用：这次运行里不再问
            self.note("info", f"已接管网关并连上中转 {dev}。接管期间网关不连云端；断开后自动恢复")
        else:
            self.note("info", f"已连接网关中转 {dev}（网关上已经有中转在监听，断开后本工具不动它）")
        self._show_state()

    def disconnect(self):
        if self.name == "cmd":                # 发送线程用的是命令模式这条连接，先停下来
            self.win.worker_stop.set()
            if self.win.worker and self.win.worker.is_alive():
                self.win.worker.join(timeout=2.0)
        leaving = self.link.is_open and self.link.enters_monitor
        self.note("info", "正在断开" + ("（先退出监控模式）" if leaving else "") + "…")
        # 蓝牙断开要等“退出监控模式”的应答，再等 BlueZ 断开：放到后台去做，界面不卡
        self.connect_btn.set_sensitive(False)
        threading.Thread(target=self._close_link, daemon=True, name="plcp-close").start()

    def _close_link(self):
        self.link.close()
        GLib.idle_add(self._closed, True)

    def _closed(self, manual: bool = False):
        """链路断开后的界面状态：手动断开，或者线被拔了、蓝牙掉了。"""
        try:
            self.link.close()                 # 意外断开时链路还没收尾（读线程已经退出）
        except Exception:
            pass
        self.connecting = False
        self.port = ""
        self._show_state()
        gw = self.link.last_gateway
        restoring = f"；网关 {gw.host} 正在恢复…" if gw is not None and gw.taken_over else ""
        if manual:
            self.note("info", "已断开" + restoring)
        elif gw is not None and gw.taken_over:
            self.note("bad", "连接已断开" + restoring)

    def fail(self, text: str):
        self.note("bad", text)

    def note(self, kind: str, text: str):
        """一条与这条连接有关的提示：连接栏里显示，收发日志里也记一笔。"""
        self.set_status(kind, text)
        # 收发日志里两条连接的提示混在一起：日志模式那条带上前缀
        self.win.log(kind, f"[日志模式的连接] {text}" if self.name == "log" else text)

    # ------------------------------------------------------------------ 链路的回调（都在主循环里执行）
    def _thread_frame(self, frame: Frame):
        # 在读线程里记下墙上时钟：监控记录在最后一个字节到达时就切出，不带记录的报文要等线路空闲才切出，往前折算
        GLib.idle_add(self.win._log_frame, self.name, frame, time.time() - (time.monotonic() - frame.timestamp))

    def _thread_tx(self, raw, msg):
        GLib.idle_add(self.win._log_tx, self.name, raw, msg)

    def _thread_error(self, text):
        GLib.idle_add(self._error, text)

    def _error(self, text):
        self.note("bad", text)
        if self.connecting:                  # 蓝牙没连上：按钮恢复成“连接”
            self._closed()

    def _thread_status(self, text):
        GLib.idle_add(self.note, "info", text)

    def _thread_connected(self):
        GLib.idle_add(self._connected)

    def _connected(self):
        self.connecting = False
        self._show_state()

    def _thread_closed(self):
        GLib.idle_add(self._closed, False)


# ====================================================================== 界面
class PlcpWindow(Gtk.ApplicationWindow):
    def __init__(self, app: Gtk.Application):
        super().__init__(application=app, title="PLCP 串口工具（PLBUS Test Tool 兼容）",
                         default_width=1500, default_height=880)
        self.presets = pr.load_presets() + pr.pdf_presets()
        self.templates = pr.TemplateLibrary().load()
        # 两个页面各有一条自己的连接（串口或蓝牙），互不相干
        self.logc = Connection(self, "log", "日志模式", monitor_option="always")
        self.cmdc = Connection(self, "cmd", "命令模式", monitor_option="ble")
        self.req_meta: dict = {}            # (token, msg_id) -> {"rsl", "preset", "ts"}
        self.history: list[Frame] = []
        self.worker: threading.Thread | None = None
        self.worker_stop = threading.Event()
        self._building_form = False
        self._syncing_rsl = False
        self._template_fields: list[pr.TField] = []
        self._template = None
        # 日志模式的列表状态
        self.rsl_of: dict = {}             # (连接, token, msg_id) -> 请求的 RSL（本机发的和电力线上见到的都记）
        self.table_seq = 0                 # 已加入列表的行数（序号列）
        self.table_last: float | None = None   # 上一行的接收时间，用来算接收间隔
        self.filter_terms: list[str] = []
        self.importer: threading.Thread | None = None
        self._scroll_pending = False
        self._filter_timer = None
        self.ota_running = False            # 正在升级：收发日志里每个数据包只记一行
        self.preset_terms: list[str] = []       # 预置指令列表的搜索条件
        self.gateway_cred: tuple[str, str] | None = None   # 网关不认内置账号时用户填的 telnet 账号：这次运行里记住，不写盘
        self.ask_gateway_password = self._ask_gateway_password     # 测试里换成直接给账号的函数
        self._build_ui()
        for conn in (self.logc, self.cmdc):
            conn.refresh_ports()

    # ------------------------------------------------------------------ UI 构建
    def _build_ui(self):
        provider = Gtk.CssProvider()
        provider.load_from_data(CSS.encode())
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), provider,
                                                  Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        header = Gtk.HeaderBar.new()
        header.set_title_widget(Gtk.Label(label="PLCP 串口工具"))
        btn_selftest = Gtk.Button.new_with_label("协议自检")
        btn_selftest.set_tooltip_text("用手册中的真实帧和虚拟串口验证编解码与收发逻辑")
        btn_selftest.connect("clicked", lambda b: self._run_selftest())
        header.pack_start(btn_selftest)
        self.set_titlebar(header)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        root.set_margin_start(8); root.set_margin_end(8); root.set_margin_top(6); root.set_margin_bottom(6)
        self.set_child(root)

        # 两个页面在左边切换：日志模式 = 照厂商监控软件的列表；命令模式 = 指令收发 / 回环测试 + 收发日志
        main = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        main.set_hexpand(True); main.set_vexpand(True)
        root.append(main)
        self.stack = Gtk.Stack()
        self.stack.set_hexpand(True); self.stack.set_vexpand(True)
        self.stack.set_hhomogeneous(False); self.stack.set_vhomogeneous(False)
        self.stack.add_titled(self._page_log(), "log", "日志模式")
        self.stack.add_titled(self._page_command_mode(), "command", "命令模式")
        sidebar = Gtk.StackSidebar.new()
        sidebar.set_stack(self.stack)
        sidebar.set_vexpand(True)
        main.append(sidebar)
        main.append(self.stack)
        self.stack.connect("notify::visible-child", self._on_page_changed)

        self.stats_label = Gtk.Label(halign=Gtk.Align.START)
        self.stats_label.add_css_class("dim")
        root.append(self.stats_label)
        self.connect("close-request", self._on_close_request)

    def _page_command_mode(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.append(self.cmdc.widget)           # 命令模式自己的连接栏
        paned = Gtk.Paned.new(Gtk.Orientation.HORIZONTAL)
        paned.set_position(890)
        paned.set_hexpand(True); paned.set_vexpand(True)
        notebook = Gtk.Notebook()
        notebook.set_hexpand(True); notebook.set_vexpand(True)
        notebook.append_page(self._page_command(), Gtk.Label(label="指令收发"))
        notebook.append_page(self._page_loopback(), Gtk.Label(label="回环测试"))
        notebook.append_page(self._page_ota(), Gtk.Label(label="固件升级"))
        paned.set_start_child(notebook)
        paned.set_end_child(self._build_log_panel())
        box.append(paned)
        return box

    def _on_page_changed(self, *_):
        if self.stack.get_visible_child_name() == "log":
            self._table_autoscroll()

    # ------------------------------------------------------------------ 日志模式（表格）
    def _page_log(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.append(self.logc.widget)           # 日志模式自己的连接栏：这条连接收到的数据进下面的表

        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self.scroll_cb = Gtk.CheckButton.new_with_label("滚屏")
        self.scroll_cb.set_active(True)
        self.scroll_cb.set_tooltip_text("有新记录时自动滚到列表底部")
        btn_all = Gtk.Button.new_with_label("全选")
        btn_all.connect("clicked", lambda b: self.view.get_selection().select_all())
        btn_copy = Gtk.Button.new_with_label("复制")
        btn_copy.set_tooltip_text("把选中的行（没选中就是当前显示的全部行）以制表符分隔复制到剪贴板，可直接贴进表格软件")
        btn_copy.connect("clicked", lambda b: self._copy_rows())
        btn_clear = Gtk.Button.new_with_label("清空列表")
        btn_clear.connect("clicked", lambda b: self._table_clear())
        btn_save = Gtk.Button.new_with_label("保存列表")
        btn_save.set_tooltip_text("当前显示的行存成 CSV（UTF-8，带表头，Excel 可直接打开）")
        btn_save.connect("clicked", lambda b: self._save_text("plcp_list.csv", self._table_csv(), "utf-8-sig"))
        btn_import = Gtk.Button.new_with_label("导入记录")
        btn_import.set_tooltip_text("导入厂商上位机（BPLCProtocol-HRF-LH）的 System log：按日志里的接收时间列在表中")
        btn_import.connect("clicked", lambda b: self._import_logs())
        for w in (self.scroll_cb, btn_all, btn_copy, btn_clear, btn_save, btn_import):
            bar.append(w)
        self.table_count = Gtk.Label(halign=Gtk.Align.END, hexpand=True)
        self.table_count.add_css_class("dim")
        bar.append(self.table_count)
        box.append(bar)

        bar2 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        bar2.append(Gtk.Label(label="过滤", halign=Gtk.Align.END))
        self.filter_entry = Gtk.Entry()
        self.filter_entry.set_hexpand(True)
        self.filter_entry.set_placeholder_text("MAC / 服务名 / 帧序号…，多个条件用空格分隔（要同时满足）")
        self.filter_entry.set_tooltip_text("只显示各列里包含这些文字的行（不分大小写）。"
                                           "“转发”= 经代理节点转发的记录，“串口直收”= 设备对本机请求的应答")
        self.filter_entry.set_icon_from_icon_name(Gtk.EntryIconPosition.SECONDARY, "edit-clear-symbolic")
        self.filter_entry.connect("icon-release", lambda e, *_: e.set_text(""))
        self.filter_entry.connect("changed", self._on_filter_changed)
        bar2.append(self.filter_entry)
        bar2.append(Gtk.Label(label="应用层数据包", halign=Gtk.Align.END))
        self.payload_dd = Gtk.DropDown.new_from_strings(list(PAYLOAD_STYLES))
        self.payload_dd.set_tooltip_text("厂商软件显示为不带空格的小写 HEX（前导 + 报文）；也可以换成带空格的 HEX 或一行解读")
        self.payload_dd.connect("notify::selected", lambda *_: self._repaint_payload())
        bar2.append(self.payload_dd)
        self.ext_cb = Gtk.CheckButton.new_with_label("扩展域列")
        self.ext_cb.set_tooltip_text("厂商列表后面 19 列是扩展域报文才有的，这种报文没有见过样例，本工具不解码（留空）")
        self.ext_cb.connect("toggled", self._on_ext_toggled)
        bar2.append(self.ext_cb)
        # “显示列”：按需隐藏不关心的列（数据帧类型、路由模式、地址类型这些列的取值是恒定的）
        col_grid = Gtk.Grid(column_spacing=12, row_spacing=2)
        col_grid.set_margin_start(6); col_grid.set_margin_end(6); col_grid.set_margin_top(6); col_grid.set_margin_bottom(6)
        popover = Gtk.Popover.new()
        popover.set_child(col_grid)
        btn_cols = Gtk.MenuButton.new()
        btn_cols.set_label("显示列")
        btn_cols.set_always_show_arrow(True)
        btn_cols.set_tooltip_text("选择表格里显示哪些列（列宽和顺序可以直接在表头上拖动）")
        btn_cols.set_popover(popover)
        self.col_btn = btn_cols
        bar2.append(btn_cols)
        box.append(bar2)

        # ---- 列表
        self.store, self.filter = self._new_models()
        self.view = Gtk.TreeView.new_with_model(self.filter)
        self.view.set_grid_lines(Gtk.TreeViewGridLines.HORIZONTAL)
        self.view.set_reorderable(True)
        self.view.set_enable_search(False)
        self.view.set_fixed_height_mode(True)
        for i, title in enumerate(COL_TITLES):
            renderer = Gtk.CellRendererText()
            if i in MONO_COLS:
                renderer.set_property("family", "monospace")
            if i in RIGHT_COLS:
                renderer.set_property("xalign", 1.0)
            col = Gtk.TreeViewColumn.new()
            col.set_title(title)
            col.pack_start(renderer, True)
            if i < N_MODEL_COLS:
                col.add_attribute(renderer, "text", i)
            col.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
            col.set_fixed_width(COL_WIDTHS.get(title, 88))
            col.set_min_width(48)
            col.set_resizable(True)
            col.set_reorderable(True)
            if i in RIGHT_COLS:
                col.set_alignment(1.0)          # 数值列：表头和数字都靠右
            if i >= len(MONITOR_COLUMNS):
                col.set_visible(False)           # 扩展域的列默认不显示
            if title == "监控帧类型":
                col.set_cell_data_func(renderer, self._paint_kind)
            elif title == "上一跳地址":
                col.set_cell_data_func(renderer, self._paint_hop)
            self.view.append_column(col)
            if i < N_MODEL_COLS:
                cb = Gtk.CheckButton.new_with_label(title)
                cb.set_active(col.get_visible())
                cb.connect("toggled", lambda b, c=col: c.set_visible(b.get_active()))
                col_grid.attach(cb, (i + 1) % 2, (i + 1) // 2, 1, 1)     # 序号单独占第一行
        sel = self.view.get_selection()
        sel.set_mode(Gtk.SelectionMode.MULTIPLE)
        sel.connect("changed", self._on_table_selected)
        sw = Gtk.ScrolledWindow()
        sw.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        sw.set_child(self.view)
        sw.set_hexpand(True); sw.set_vexpand(True)

        f_detail = Gtk.Frame(label="选中记录详情")
        self.row_view = Gtk.TextView()
        self.row_view.set_monospace(True); self.row_view.set_editable(False); self.row_view.set_cursor_visible(False)
        self.row_view.add_css_class("log")
        self.row_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.row_view.set_left_margin(4)
        sw2 = Gtk.ScrolledWindow()
        sw2.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        sw2.set_child(self.row_view)
        sw2.set_size_request(-1, 120)
        sw2.set_hexpand(True); sw2.set_vexpand(True)
        f_detail.set_child(sw2)

        paned = Gtk.Paned.new(Gtk.Orientation.VERTICAL)
        paned.set_position(420)
        paned.set_start_child(sw)
        paned.set_end_child(f_detail)
        box.append(paned)
        self._update_table_count()
        return box

    def _paint_kind(self, _col, cell, model, iter, _data):
        kind = model.get_value(iter, 3)
        if kind == KIND_NOISE:
            cell.set_property("foreground", COLOR_NOISE)
        elif kind == KIND_DIRECT:
            cell.set_property("foreground", COLOR_DIRECT)
        else:
            cell.set_property("foreground-set", False)

    def _paint_hop(self, _col, cell, model, iter, _data):
        row = model.get_value(iter, COL_ROW)
        if row is not None and row.frame.monitor is not None and row.frame.monitor.relayed:
            cell.set_property("foreground", COLOR_RELAY)      # 经代理节点转发：上一跳不是源地址
        else:
            cell.set_property("foreground-set", False)

    def _selected_paths(self) -> list:
        """选中的各行（按列表顺序）。不用 get_selected_rows：GTK 4 的 Python 绑定把返回值的顺序反过来了。"""
        paths = []
        self.view.get_selection().selected_foreach(lambda model, path, _iter: paths.append(path.copy()))
        return paths

    def _on_table_selected(self, *_):
        paths = self._selected_paths()
        row = self.filter[paths[-1]][COL_ROW] if paths else None
        self._set_text(self.row_view, self._row_report(row) if row is not None else "")

    def _row_report(self, row: _LogRow) -> str:
        lines = [f"接收时间 {_stamp(row.wall)}"]
        if row.frame.msg is not None:
            lines.append(frame_line(row.frame, row.rsl_of))
        if row.frame.noise:
            what = (f"{row.frame.error}（{len(row.frame.raw)} 字节"
                    + ("，接在上一帧之后" if row.frame.continuation else "") + "）")
            return "\n".join(lines + [what, f"原始: {uapps.hexstr(row.frame.raw)}"]) + "\n"
        frame = row.frame
        if frame.monitor is not None:
            lines += describe_monitor(frame.monitor)
        if frame.msg is not None:
            lines += describe_message(frame.msg)
            rsl = row.rsl_of if frame.msg.is_response else frame.msg.rsl
            if self.auto_cb.get_active():
                lines += decode_known_response(rsl, frame.msg.payload, self._template_for_path)
        else:
            lines.append(frame.error or "")
        lines.append(f"原始（前导 + 报文，{len(frame.raw)} 字节）: {uapps.hexstr(frame.raw)}")
        return "\n".join(lines) + "\n"

    def _row_visible(self, model, iter, _data):
        if not self.filter_terms:
            return True
        blob = model.get_value(iter, COL_BLOB)
        return all(term in blob for term in self.filter_terms)

    def _on_filter_changed(self, *_):
        if self._filter_timer is not None:
            GLib.source_remove(self._filter_timer)
        self._filter_timer = GLib.timeout_add(200, self._apply_filter)

    def _apply_filter(self):
        self._filter_timer = None
        self.filter_terms = self.filter_entry.get_text().lower().split()
        self.filter.refilter()
        self._update_table_count()
        self._table_autoscroll()
        return False

    def _on_ext_toggled(self, cb):
        for col in self.view.get_columns()[len(MONITOR_COLUMNS):]:
            col.set_visible(cb.get_active())

    def payload_style(self) -> str:
        return PAYLOAD_STYLES[self.payload_dd.get_selected()]

    def _repaint_payload(self):
        for it in self.store:
            row = it[COL_ROW]
            self.store.set_value(it.iter, COL_PAYLOAD, record_cells(row.frame, self.payload_style(), row.rsl_of)[15])
        return False

    # ------------------------------------------------------------------ 日志模式：数据
    def _table_add(self, source: str, frame: Frame, wall: float):
        """收到的一帧加进列表。source 是来源（"log" / "cmd" / "import"）：两条连接各自的请求分开登记，
        应答按同一条连接的请求解读。序号、接收时间、接收间隔在这里算，其余各列取自 describe.record_cells。"""
        key = (source, *frame.key)
        rsl_of = None
        if frame.msg is not None:
            if frame.msg.is_response:
                rsl_of = self.rsl_of.get(key)
            else:
                self.rsl_of[key] = frame.msg.rsl
                if len(self.rsl_of) > MAX_RSL_CACHE:
                    self.rsl_of = dict(list(self.rsl_of.items())[MAX_RSL_CACHE // 2:])
        cells = record_cells(frame, self.payload_style(), rsl_of)
        gap = int(round((wall - self.table_last) * 1000)) if self.table_last is not None else 0
        self.table_last = wall
        self.table_seq += 1
        values = [str(self.table_seq), _stamp(wall), str(max(gap, 0))] + cells
        words = values + [rsl_of or ""]
        if frame.monitor is not None and frame.monitor.relayed:
            words.append("转发")
        blob = " ".join(w for w in words if w).lower()
        self.store.append(values + [_LogRow(frame, wall, rsl_of), blob])
        if len(self.store) > MAX_ROWS:
            with self._table_detached():           # 太多了：删掉最早的一批行
                for _ in range(max(len(self.store) - MAX_ROWS, 1000)):
                    self.store.remove(self.store.get_iter_first())

    def _new_models(self):
        store = Gtk.ListStore(*([str] * N_MODEL_COLS + [GObject.TYPE_PYOBJECT, str]))
        filt = store.filter_new(None)
        filt.set_visible_func(self._row_visible)
        return store, filt

    def _table_clear(self):
        # 不用 store.clear()：带着过滤模型逐行删，上万行要好几秒；直接换一套新的模型
        self.store, self.filter = self._new_models()
        self.view.set_model(self.filter)
        self.table_seq = 0
        self.table_last = None
        self._set_text(self.row_view, "")
        self._update_table_count()
        self.logc.note("info", "日志模式的列表已清空")

    def _update_table_count(self):
        shown = self.filter.iter_n_children(None)
        total = len(self.store)
        src = {"log": "日志模式的连接", "cmd": "命令模式的连接（日志模式没有连接）"}.get(self._table_source())
        self.table_count.set_text(f"{total} 条" + (f"，显示 {shown} 条" if shown != total else "")
                                  + (f" · 记录来自{src}" if src else ""))

    def _table_autoscroll(self, *_):
        if self._scroll_pending:
            return
        self._scroll_pending = True
        GLib.idle_add(self._scroll_table)

    def _scroll_table(self):
        self._scroll_pending = False
        if (self.scroll_cb.get_active() and self.view.get_mapped()
                and self.stack.get_visible_child_name() == "log"):
            n = self.filter.iter_n_children(None)
            if n:
                self.view.scroll_to_cell((n - 1,), None, False, 0.0, 0.0)
        return False

    def _visible_cols(self) -> list[int]:
        titles = [c.get_title() for c in self.view.get_columns() if c.get_visible()]
        return [COL_TITLES.index(t) for t in titles]

    @staticmethod
    def _cells(model, iter, cols) -> list[str]:
        return [model.get_value(iter, i) if i < N_MODEL_COLS else "" for i in cols]

    def _copy_rows(self):
        sel = self.view.get_selection()
        rows = self._selected_paths()
        if not rows:
            sel.select_all()
            rows = self._selected_paths()
        if not rows:
            self.logc.note("info", "日志模式的列表是空的")
            return
        cols = self._visible_cols()
        lines = ["\t".join(COL_TITLES[i] for i in cols)]
        for path in rows:
            lines.append("\t".join(self._cells(self.filter, self.filter.get_iter(path), cols)))
        self.get_clipboard().set_text("\n".join(lines))
        self.logc.note("info", f"已复制 {len(rows)} 行")

    def _table_csv(self) -> str:
        cols = self._visible_cols()
        out = io.StringIO()
        w = csv.writer(out, lineterminator="\n")
        w.writerow([COL_TITLES[i] for i in cols])
        for row in self.filter:
            w.writerow(self._cells(self.filter, row.iter, cols))
        return out.getvalue()

    def _import_logs(self):
        def done(dialog, result):
            try:
                files = dialog.open_multiple_finish(result)
            except Exception:
                return                       # 用户取消
            paths = sorted(f.get_path() for f in files)
            if paths:
                self._start_import(paths)
        dlg = Gtk.FileDialog.new()
        dlg.set_title("导入厂商上位机的日志（System log 目录下的 .log，可多选）")
        dlg.open_multiple(self, None, done)

    def _start_import(self, paths: list[str]):
        if self.importer is not None and self.importer.is_alive():
            self.logc.note("bad", "已有日志在导入，请等它结束")
            return
        self.logc.note("info", f"开始导入 {len(paths)} 个日志文件…")
        # 队列最多攒 2 批：解析线程一直跑的时候，主线程往表格里加行会慢一个数量级（两边抢 GIL），
        # 让它攒够就停下等着，主线程加行时基本不受影响
        batches = queue.Queue(maxsize=2)
        self.import_stats = (0, 0)

        def worker():
            n = bad = 0
            batch = []
            try:
                for path in paths:
                    try:
                        for _, frame, _ in iter_log_frames(path):
                            batch.append((frame, frame.timestamp))
                            n += 1
                            bad += frame.noise or frame.msg is None
                            if len(batch) >= IMPORT_BATCH:
                                batches.put(batch)
                                batch = []
                    except OSError as ex:
                        GLib.idle_add(self.logc.note, "bad", f"读取 {path} 失败: {ex}")
            except Exception as ex:              # 不能让主循环一直等结束标记
                GLib.idle_add(self.logc.note, "bad", f"导入中断: {ex!r}")
            finally:
                self.import_stats = (n, bad)
                batches.put(batch)
                batches.put(None)                 # 结束标记

        self.importer = threading.Thread(target=worker, daemon=True, name="plcp-import")
        self.importer.start()
        GLib.idle_add(self._import_drain, batches)

    def _import_drain(self, batches: queue.Queue):
        """每轮主循环只往列表里加一批（几百行，几十毫秒），加完把自己排到下一轮，期间界面照常响应。

        解析线程只往队列里放数据；不要让它直接 idle_add 每一批——同一轮主循环会把手头就绪的回调连续执行完，
        几批叠在一起界面就卡住几秒。
        """
        if self.importer is not None and self.importer.is_alive() and batches.empty():
            GLib.timeout_add(20, self._import_drain, batches)     # 解析还没跟上，稍后再来
            return False
        batch = batches.get_nowait() if not batches.empty() else None
        if batch is None:
            n, bad = self.import_stats
            self.logc.note("info", f"导入结束: {n} 帧" + (f"，其中无法解析 {bad} 段" if bad else ""))
            return False
        self._table_extend(batch)
        GLib.idle_add(self._import_drain, batches)
        return False

    @contextlib.contextmanager
    def _table_detached(self):
        """批量删行期间把表格从数据上断开，删完再接上（加行不用：接回来时过滤模型要整个重建一遍）。"""
        self.view.set_model(None)
        try:
            yield
        finally:
            self.view.set_model(self.filter)

    def _table_extend(self, batch):
        for frame, wall in batch:
            self._table_add("import", frame, wall)
        self._update_table_count()
        self._table_autoscroll()

    @staticmethod
    def _grid_row(grid: Gtk.Grid, row: int, items, label_width=7):
        col = 0
        for label, widget in items:
            if label:
                gl = Gtk.Label(label=label, halign=Gtk.Align.END)
                grid.attach(gl, col, row, 1, 1)
                col += 1
            grid.attach(widget, col, row, 1, 1)
            col += 1

    def _entry(self, width_chars: int, text="", mono=True, placeholder=None, tooltip=None) -> Gtk.Entry:
        e = Gtk.Entry()
        e.set_width_chars(width_chars)          # GTK 的 Entry 默认最小宽度约 150px，显式收窄以免撑破布局
        if text:
            e.set_text(text)
        if mono:
            e.add_css_class("mono")
        if placeholder:
            e.set_placeholder_text(placeholder)
        if tooltip:
            e.set_tooltip_text(tooltip)
        return e

    @staticmethod
    def _drop(strings, tooltip=None) -> Gtk.DropDown:
        dd = Gtk.DropDown.new_from_strings(strings)
        if tooltip:
            dd.set_tooltip_text(tooltip)
        return dd

    def _page_command(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_margin_start(4); box.set_margin_end(4)
        # 窗口不够宽时表单可以横向滚动（变量型模板的表单大约需要 600 px）
        sw = Gtk.ScrolledWindow(); sw.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        sw.set_child(box); sw.set_hexpand(True); sw.set_vexpand(True)

        # ---- 指令
        f_cmd = Gtk.Frame(label="指令")
        grid = Gtk.Grid(column_spacing=8, row_spacing=5)
        grid.set_margin_start(8); grid.set_margin_end(8); grid.set_margin_top(4); grid.set_margin_bottom(6)
        f_cmd.set_child(grid); box.append(f_cmd)
        self.method_dd = Gtk.DropDown.new_from_strings(["GET", "POST", "PUT", "DELETE"])
        self.mtype_dd = self._drop(["CON", "NON"], "CON: 需要应答确认；NON: 不需要确认")
        self._row(grid, 0, "方法 / 类型", self.method_dd, self.mtype_dd)

        self.mac_entry = self._entry(14, placeholder="留空 = 本地模块；ffffffffffff = 广播",
                                     tooltip="远端节点 MAC（12 位十六进制，分隔符可有可无）。留空表示监控器自身的节点。")
        btn_bcast = Gtk.Button.new_with_label("广播")
        btn_bcast.set_tooltip_text("填入广播地址 ffffffffffff")
        btn_bcast.connect("clicked", lambda b: self.mac_entry.set_text("ffffffffffff"))
        self._row(grid, 1, "目标 MAC", self.mac_entry, btn_bcast)

        self.aei_entry = self._entry(4, placeholder="可空")
        self.se_entry = self._entry(3, text="0", tooltip="服务端点：0=管理端口 MSE，1=通用控制，200/201/202=组/场景等")
        self.path_entry = self._entry(12, text="/1", placeholder="/1、/_state、/104/4 …", tooltip="资源路径（含 rsi），例如 /1、/3/1、/_config")
        for w in (self.aei_entry, self.se_entry, self.path_entry):
            w.connect("changed", self._on_fields_changed)
        self._row(grid, 2, "AEI / SEn / 路径", self.aei_entry, self.se_entry, self.path_entry)

        self.rsl_entry = self._entry(20, text="@0/1", tooltip="最终发送的 RSL；含 _noda 时在发送时替换为目标 MAC")
        self.rsl_entry.connect("changed", self._on_rsl_changed)
        self._row(grid, 3, "RSL", self.rsl_entry)

        self.dtype_dd = self._drop(["octets", "text", "json"], "octets: 载荷按 HEX 输入；text/json: 载荷按原文发送")
        self.content_entry = self._entry(3, text="00", tooltip="选项 #11 的值（HEX），留空则不带该选项。工具请求 octets 时为 00")
        self._row(grid, 4, "数据类型 / 选项#11", self.dtype_dd, self.content_entry)

        self.payload_entry = self._entry(20, placeholder="HEX，例如 3131 或 0C00；留空表示无载荷")
        self._row(grid, 5, "载荷 HEX", self.payload_entry)

        self.form_label = Gtk.Label(halign=Gtk.Align.START)
        self.form_label.add_css_class("dim")
        self.form_label.set_wrap(True)
        self.form_grid = Gtk.Grid(column_spacing=8, row_spacing=4)
        self.form_grid.set_hexpand(True)
        self.msb_cb = Gtk.CheckButton.new_with_label("标志位低位在前（变量型模板默认按高位在前，未经真实帧核对，请与厂商工具比对）")
        self.msb_cb.set_visible(False)
        self.msb_cb.connect("toggled", lambda b: self._encode_form())
        grid.attach(self.form_label, 0, 6, 2, 1)
        grid.attach(self.form_grid, 0, 7, 2, 1)
        grid.attach(self.msb_cb, 0, 8, 2, 1)

        # ---- 发送
        f_send = Gtk.Frame(label="发送")
        send = Gtk.Grid(column_spacing=8, row_spacing=5)
        send.set_margin_start(8); send.set_margin_end(8); send.set_margin_top(4); send.set_margin_bottom(6)
        f_send.set_child(send); box.append(f_send)
        self.count_spin = Gtk.SpinButton.new_with_range(1, 100000, 1)
        self.interval_spin = Gtk.SpinButton.new_with_range(0, 60000, 50); self.interval_spin.set_value(300)
        self.timeout_spin = Gtk.SpinButton.new_with_range(100, 60000, 100); self.timeout_spin.set_value(5000)
        self._row(send, 0, "次数 / 间隔 ms", self.count_spin, self.interval_spin)
        self.collect_cb = Gtk.CheckButton.new_with_label("收集全部应答（广播/搜索）")
        self.collect_cb.set_tooltip_text("一直等到超时，把收到的所有应答都记下来")
        self._row(send, 1, "超时 ms", self.timeout_spin, self.collect_cb)
        self.send_btn = Gtk.Button.new_with_label("发送")
        self.send_btn.add_css_class("suggested-action")
        self.send_btn.connect("clicked", lambda b: self.start_send())
        self.stop_btn = Gtk.Button.new_with_label("停止")
        self.stop_btn.set_sensitive(False)
        self.stop_btn.connect("clicked", lambda b: self.worker_stop.set())
        buttons = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        buttons.append(self.send_btn); buttons.append(self.stop_btn)
        self._row(send, 2, "", buttons)

        # ---- 原始帧
        f_raw = Gtk.Frame(label="原始帧")
        raw = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        raw.set_margin_start(8); raw.set_margin_end(8); raw.set_margin_top(4); raw.set_margin_bottom(6)
        f_raw.set_child(raw); box.append(f_raw)
        self.raw_entry = self._entry(20, placeholder="不含 8 字节前导的 HEX，例如 420100000029FFA440302F31")
        btn_raw_send = Gtk.Button.new_with_label("发送")
        btn_raw_send.set_tooltip_text("自动加 1B 1B 1B 1B 1B 0A 1B 0A 前导后写入串口")
        btn_raw_send.connect("clicked", lambda b: self.send_raw())
        btn_raw_decode = Gtk.Button.new_with_label("解析")
        btn_raw_decode.set_tooltip_text("按 Uapps 格式解析这段 HEX，结果显示在右侧")
        btn_raw_decode.connect("clicked", lambda b: self.decode_raw())
        raw.append(self.raw_entry); raw.append(btn_raw_send); raw.append(btn_raw_decode)

        # 左边是分层的预置指令列表，右边是这条指令的表单
        paned = Gtk.Paned.new(Gtk.Orientation.HORIZONTAL)
        paned.set_position(270)
        paned.set_start_child(self._build_preset_tree())
        paned.set_end_child(sw)
        return paned

    def _row(self, grid: Gtk.Grid, row: int, label: str, *widgets):
        """一行：右侧对齐的标签 + 若干控件（首个控件横向撑满）。"""
        lbl = Gtk.Label(label=label, halign=Gtk.Align.END, margin_top=6 if len(widgets) > 1 and isinstance(widgets[0], Gtk.Entry) else 0)
        grid.attach(lbl, 0, row, 1, 1)
        if len(widgets) == 1:
            widgets[0].set_hexpand(True)
            grid.attach(widgets[0], 1, row, 1, 1)
            return
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        for w in widgets:
            box.append(w)
        widgets[0].set_hexpand(True)
        grid.attach(box, 1, row, 1, 1)

    def _chip(self, label: str, widget: Gtk.Widget) -> Gtk.Box:
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        box.append(Gtk.Label(label=label))
        box.append(widget)
        return box

    def _page_loopback(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_margin_start(4); box.set_margin_end(4); box.set_margin_top(4)
        f = Gtk.Frame(label="回环测试：PUT @SEn.<mac>/104/4，应答 2.05 并原样带回载荷")
        grid = Gtk.Grid(column_spacing=8, row_spacing=6)
        grid.set_margin_start(8); grid.set_margin_end(8); grid.set_margin_top(4); grid.set_margin_bottom(6)
        f.set_child(grid); f.set_hexpand(True); box.append(f)
        self.loop_macs = Gtk.TextView(); self.loop_macs.set_monospace(True)
        self.loop_macs.set_tooltip_text("每行一个 12 位 MAC")
        sw = Gtk.ScrolledWindow(); sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC); sw.set_child(self.loop_macs)
        sw.set_size_request(-1, 140); sw.set_hexpand(True)
        grid.attach(sw, 0, 0, 3, 1)
        self.loop_count = Gtk.SpinButton.new_with_range(1, 100000, 1); self.loop_count.set_value(10)
        self.loop_timeout = Gtk.SpinButton.new_with_range(100, 60000, 100); self.loop_timeout.set_value(6000)
        self.loop_interval = Gtk.SpinButton.new_with_range(0, 60000, 50); self.loop_interval.set_value(300)
        self.loop_se = self._entry(3, text="0")
        self.loop_payload = self._entry(10, text="31")
        for sp in (self.loop_count, self.loop_timeout, self.loop_interval):
            sp.set_width_chars(7)
        self._row(grid, 1, "每地址次数", self.loop_count)
        self._row(grid, 2, "超时 / 间隔 ms", self.loop_timeout, self.loop_interval)
        self._row(grid, 3, "SEn / 载荷 HEX", self.loop_se, self.loop_payload)
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.loop_btn = Gtk.Button.new_with_label("开始测试"); self.loop_btn.add_css_class("suggested-action")
        self.loop_btn.connect("clicked", lambda b: self.start_loopback())
        self.loop_stop = Gtk.Button.new_with_label("停止"); self.loop_stop.set_sensitive(False)
        self.loop_stop.connect("clicked", lambda b: self.worker_stop.set())
        btn_csv = Gtk.Button.new_with_label("导出 CSV")
        btn_csv.connect("clicked", lambda b: self._save_text("plcp_loop.csv", self.loop_csv_text()))
        self.loop_progress = Gtk.Label(halign=Gtk.Align.START, hexpand=True)
        for w in (self.loop_btn, self.loop_stop, btn_csv, self.loop_progress):
            row.append(w)
        grid.attach(row, 0, 4, 3, 1)
        self.loop_result = Gtk.TextView(); self.loop_result.set_monospace(True); self.loop_result.set_editable(False)
        sw2 = Gtk.ScrolledWindow(); sw2.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC); sw2.set_child(self.loop_result)
        sw2.set_hexpand(True); sw2.set_vexpand(True)
        box.append(sw2)
        self.loop_rows: list[tuple] = []
        return box

    # ------------------------------------------------------------------ 固件升级
    def _page_ota(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_margin_start(4); box.set_margin_end(4); box.set_margin_top(4)
        sw = Gtk.ScrolledWindow(); sw.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        sw.set_child(box); sw.set_hexpand(True); sw.set_vexpand(True)

        f = Gtk.Frame(label="升级对象与文件（走“命令模式的连接”，与厂商 OTA 上位机的“开始下载”相同）")
        grid = Gtk.Grid(column_spacing=8, row_spacing=5)
        grid.set_margin_start(8); grid.set_margin_end(8); grid.set_margin_top(4); grid.set_margin_bottom(6)
        f.set_child(grid); f.set_hexpand(True); box.append(f)
        self.ota_target_dd = self._drop(["本地设备（监控器自己）", "电力线上的节点（经监控器转发）"],
                                        "本地设备：RSL 写成 @0/…；节点：@0.<MAC>/…，由监控器转发。不支持广播升级")
        self.ota_target_dd.connect("notify::selected", lambda *_: self._on_ota_changed())
        self.ota_mac = self._entry(14, placeholder="12 位十六进制，如 4C5A0011E86D",
                                   tooltip="要升级的那个节点的 MAC（电力线上的设备），监控器负责转发。分隔符可有可无")
        self._row(grid, 0, "升级对象", self.ota_target_dd, self.ota_mac)
        self.ota_target_dd.set_hexpand(False)       # 横向撑满的是 MAC 框，下拉框不用那么宽
        self.ota_target_dd.set_size_request(300, -1)
        self.ota_mac.set_hexpand(True)
        self.ota_file = self._entry(30, placeholder="升级文件：厂商给的全量升级文件，或固件 bin",
                                    tooltip="文件原样按“每包字节数”切片后逐包发送")
        self.ota_file.connect("changed", lambda *_: self._ota_show_file())
        btn_pick = Gtk.Button.new_with_label("选择…")
        btn_pick.connect("clicked", lambda b: self._ota_pick_file())
        self._row(grid, 1, "升级文件", self.ota_file, btn_pick)
        self.ota_file_label = Gtk.Label(halign=Gtk.Align.START)
        self.ota_file_label.add_css_class("dim"); self.ota_file_label.set_wrap(True); self.ota_file_label.set_max_width_chars(110)
        grid.attach(self.ota_file_label, 0, 2, 2, 1)
        self.ota_old = self._entry(10, placeholder="可空", tooltip="升级请求 JSON 里的 oldVer（厂商界面的“旧版本”框）")
        self.ota_blk_dd = self._drop(["每包 350 字节（厂商默认）", "每包 170 字节（兼容 3281 旧版本：节点）",
                                      "每包 190 字节（兼容 3281 旧版本：本地设备）"])
        self.ota_blk_dd.connect("notify::selected", lambda *_: self._ota_show_file())
        self.ota_lost = Gtk.SpinButton.new_with_range(0, 60000, 100)
        self.ota_lost.set_value(1000); self.ota_lost.set_width_chars(7)
        self.ota_lost.set_tooltip_text("fileLostDelayMs：厂商界面的“补包延时”。广播升级时是等设备回位图的时间；单播时设备怎么用它不清楚，照厂商默认填 1000")
        self._row(grid, 3, "旧版本 / 每包 / 补包延时 ms", self.ota_old, self.ota_blk_dd, self.ota_lost)

        f = Gtk.Frame(label="只读查询（厂商 OTA 界面的三个按钮，不改设备）")
        q = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        q.set_margin_start(8); q.set_margin_end(8); q.set_margin_top(4); q.set_margin_bottom(6)
        f.set_child(q); f.set_hexpand(True); box.append(f)
        self.ota_query_btns = {}
        for key, (title, path) in ota.QUERIES.items():
            b = Gtk.Button.new_with_label(title)
            b.set_tooltip_text(f"GET …{path}（目标同上）")
            b.connect("clicked", lambda btn, k=key: self.start_ota_query(k))
            q.append(b)
            self.ota_query_btns[key] = b
        self.ota_reply = Gtk.Label(halign=Gtk.Align.START)
        self.ota_reply.set_wrap(True); self.ota_reply.set_selectable(True); self.ota_reply.set_hexpand(True)
        q.append(self.ota_reply)

        f = Gtk.Frame(label="升级")
        u = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        u.set_margin_start(8); u.set_margin_end(8); u.set_margin_top(4); u.set_margin_bottom(6)
        f.set_child(u); f.set_hexpand(True); box.append(f)
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.ota_btn = Gtk.Button.new_with_label("开始升级…")
        self.ota_btn.add_css_class("suggested-action")
        self.ota_btn.connect("clicked", lambda b: self.start_ota())
        self.ota_stop = Gtk.Button.new_with_label("停止")
        self.ota_stop.set_sensitive(False)
        self.ota_stop.connect("clicked", lambda b: self.worker_stop.set())
        self.ota_bar = Gtk.ProgressBar()
        self.ota_bar.set_hexpand(True)
        self.ota_bar.set_tooltip_text("已得到设备应答的包数")
        self.ota_progress = Gtk.Label(halign=Gtk.Align.START)
        row.append(self.ota_btn); row.append(self.ota_stop); row.append(self.ota_bar); row.append(self.ota_progress)
        u.append(row)
        warn = Gtk.Label(halign=Gtk.Align.START)
        warn.add_css_class("dim"); warn.set_wrap(True); warn.set_max_width_chars(110)
        warn.set_text("注意：升级协议是从厂商 OTA 上位机（LME4015B OTA 蓝牙本地版 V1.4）的程序里静态分析出来的，本工具没有在真机上验证过升级，"
                      "只在模拟设备上跑通。升级过程中不要断电、不要断开连接；文件发完后设备自行校验并重启，这期间也不要断电。"
                      "拿不准时先用命令行 python3 -m plcp_tool.cli ota plan <文件> 核对报文。")
        u.append(warn)
        self._on_ota_changed()
        return sw

    def _ota_blk_size(self) -> int:
        return ota.BLK_SIZES[self.ota_blk_dd.get_selected()]

    def _ota_mac(self) -> str:
        """界面上填的升级对象：本地设备为空串。格式不对时抛 OtaError。"""
        return ota.target(self.ota_mac.get_text()) if self.ota_target_dd.get_selected() == 1 else ""

    def _on_ota_changed(self, *_):
        self.ota_mac.set_sensitive(self.ota_target_dd.get_selected() == 1)
        self._ota_show_file()

    def _ota_show_file(self):
        path = self.ota_file.get_text().strip()
        self.ota_file_label.set_text("")
        if not path:
            return
        blk = self._ota_blk_size()
        try:
            rep = ota.file_report(path, blk)
        except OSError as ex:
            self.ota_file_label.set_text(f"读不了文件: {ex}")
            return
        self.ota_file_label.set_text(f"{rep['name']}：{rep['size']} 字节，{rep['kind']}；每包 {blk} 字节 → 共 {rep['blocks']} 包"
                                     f"（最后一包 {rep['last_size']} 字节）；SHA-256 {rep['sha256'][:16]}…")

    def _ota_pick_file(self):
        def done(dialog, result):
            try:
                f = dialog.open_finish(result)
            except Exception:
                return                       # 用户取消
            if f is not None and f.get_path():
                self.ota_file.set_text(f.get_path())
        dlg = Gtk.FileDialog.new()
        dlg.set_title("选择升级文件")
        dlg.open(self, None, done)

    def _ota_params(self, need_file: bool = True) -> dict | None:
        """从界面读出参数；有问题时在收发日志里说明并返回 None。"""
        try:
            mac = self._ota_mac()
        except ota.OtaError as ex:
            self.log("bad", f"升级对象不对: {ex}")
            return None
        if not need_file:
            return {"mac": mac}
        path = self.ota_file.get_text().strip()
        if not path:
            self.log("bad", "还没有选升级文件")
            return None
        try:
            rep = ota.file_report(path, self._ota_blk_size())
        except OSError as ex:
            self.log("bad", f"读不了升级文件: {ex}")
            return None
        if not rep["size"]:
            self.log("bad", "升级文件是空的")
            return None
        return {"mac": mac, "path": path, "old_ver": self.ota_old.get_text().strip(), "blk_size": self._ota_blk_size(),
                "lost_ms": int(self.ota_lost.get_value()), "report": rep}

    def start_ota_query(self, which: str):
        """获取版本 / 获取DID / 获取设备信息：只读。"""
        if not self._require_port():
            return
        params = self._ota_params(need_file=False)
        if params is None or not self._spawn(self._ota_query_worker, which, params["mac"]):
            return
        title, path = ota.QUERIES[which]
        where = "本地设备" if not params["mac"] else f"节点 {params['mac'].upper()}"
        self.ota_reply.set_text(f"{title}（GET …{path} → {where}）：等待应答…")
        self._set_busy(True, ota=True)

    def _ota_query_worker(self, which: str, mac: str):
        title, path = ota.QUERIES[which]
        resp = None
        try:
            resp = ota.OtaClient(self.cmdc.link, mac).query(which)
            text = ota.OtaClient.reply_text(which, resp)
        except (ota.OtaError, RuntimeError, OSError) as ex:
            text = f"失败: {ex}"
        finally:
            GLib.idle_add(self._ota_query_done, title, path, text)

    def _ota_query_done(self, title: str, path: str, text: str):
        self.ota_reply.set_text(f"{title}（GET …{path}）: {text}")
        self.log("bad" if text.startswith("失败") else "info", f"{title}: {text}")
        self._set_busy(False, ota=True)

    def start_ota(self):
        """“开始升级…”：检查参数，弹确认框，确认后才真正发送。"""
        if not self._require_port():
            return
        if self.worker and self.worker.is_alive():
            self.log("bad", "已有任务在运行，请先停止")
            return
        params = self._ota_params()
        if params is None:
            return
        rep = params["report"]
        where = "本地设备（监控器自己）" if not params["mac"] else f"节点 {params['mac'].upper()}"
        dlg = Gtk.AlertDialog()
        dlg.set_modal(True)
        dlg.set_message("开始升级？")
        dlg.set_detail(f"目标：{where}\n文件：{rep['name']}（{rep['size']} 字节，共 {rep['blocks']} 包）\n"
                       f"SHA-256 {rep['sha256'][:16]}…\n\n"
                       "升级协议来自对厂商 OTA 上位机程序的静态分析，本工具没有在真机上验证过升级。\n"
                       "升级过程中不要断电、不要断开连接；文件发完后设备自行校验并重启。")
        dlg.set_buttons(["取消", "继续，开始升级"])
        dlg.set_cancel_button(0)
        dlg.set_default_button(1)

        def done(dialog, result):
            try:
                chosen = dialog.choose_finish(result)
            except Exception:
                return                       # 关掉了对话框
            if chosen == 1:
                self._ota_run(params)
        dlg.choose(self, None, done)

    def _ota_run(self, params: dict):
        """不再确认，直接开始（确认框的“继续”走到这里）。"""
        if not self._spawn(self._ota_worker, params):
            return
        self.ota_running = True
        self.ota_bar.set_fraction(0.0)
        self.ota_progress.set_text(f"0 / {params['report']['blocks']} 包")
        self._set_busy(True, ota=True)

    def _ota_worker(self, params: dict):
        def on_event(kind, text):
            GLib.idle_add(self.log, "bad" if kind == "warn" else "info", f"OTA {text}")

        def progress(done, total):
            GLib.idle_add(self._ota_set_progress, done, total)

        try:
            client = ota.OtaClient(self.cmdc.link, params["mac"], on_event=on_event)
            client.upgrade(params["path"], params["old_ver"], params["blk_size"], params["lost_ms"],
                           cancel=self.worker_stop, progress=progress)
        except ota.OtaCancelled:
            GLib.idle_add(self.log, "info", "OTA 升级已停止：设备里只收到了一部分文件。重新升级会从头再发")
        except (ota.OtaError, RuntimeError, OSError, uapps.UappsError) as ex:
            GLib.idle_add(self.log, "bad", f"OTA 升级失败: {ex}")
        finally:
            GLib.idle_add(self._ota_done)

    def _ota_set_progress(self, done: int, total: int):
        self.ota_bar.set_fraction(done / total)
        self.ota_progress.set_text(f"{done} / {total} 包")

    def _ota_done(self):
        self.ota_running = False
        self._set_busy(False, ota=True)

    def _build_log_panel(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        f_log = Gtk.Frame(label="收发日志")
        vb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        vb.set_margin_start(6); vb.set_margin_end(6); vb.set_margin_top(4); vb.set_margin_bottom(6)
        f_log.set_child(vb)
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self.auto_cb = Gtk.CheckButton.new_with_label("自动解析应答")
        self.auto_cb.set_active(True)
        self.auto_cb.set_tooltip_text("按请求的 RSL / 载荷模板解读应答内容（MAC、SNID、模板字段等）")
        btn_clear = Gtk.Button.new_with_label("清空")
        btn_clear.connect("clicked", lambda b: self._clear_logs())
        btn_save = Gtk.Button.new_with_label("保存日志")
        btn_save.connect("clicked", lambda b: self._save_log())
        btn_copy = Gtk.Button.new_with_label("复制最新应答载荷")
        btn_copy.set_tooltip_text("把最近一次应答的载荷 HEX 复制到剪贴板")
        btn_copy.connect("clicked", lambda b: self._copy_payload())
        bar.append(self.auto_cb); bar.append(btn_clear); bar.append(btn_save); bar.append(btn_copy)
        vb.append(bar)
        self.log_view = Gtk.TextView(); self.log_view.set_monospace(True); self.log_view.set_editable(False)
        self.log_view.set_cursor_visible(False); self.log_view.add_css_class("log")
        self.log_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.log_view.set_left_margin(4); self.log_view.set_right_margin(4)
        self.log_buffer = self.log_view.get_buffer()
        self.tag_tx = self.log_buffer.create_tag("tx", foreground="#1a4fa0")
        self.tag_rx = self.log_buffer.create_tag("rx", foreground="#1f7a33")
        self.tag_bad = self.log_buffer.create_tag("bad", foreground="#c62828", weight=700)
        self.tag_dim = self.log_buffer.create_tag("dim", foreground="#777777")
        sw = Gtk.ScrolledWindow(); sw.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        sw.set_child(self.log_view); sw.set_hexpand(True); sw.set_vexpand(True)
        vb.append(sw)
        box.append(f_log)

        f_detail = Gtk.Frame(label="最新应答解析")
        self.detail_view = Gtk.TextView(); self.detail_view.set_monospace(True); self.detail_view.set_editable(False)
        self.detail_view.set_cursor_visible(False); self.detail_view.add_css_class("log")
        self.detail_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.detail_view.set_left_margin(4)
        sw2 = Gtk.ScrolledWindow(); sw2.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        sw2.set_child(self.detail_view)
        sw2.set_size_request(-1, 190); sw2.set_hexpand(True)
        f_detail.set_child(sw2)
        box.append(f_detail)
        return box

    # ------------------------------------------------------------------ 预置指令（分层列表）
    def _build_preset_tree(self) -> Gtk.Widget:
        """指令页左边的预置指令列表：来源 → 分类（→ 子分类）→ 指令，可以搜索。选中一条，右边的表单随之填好。"""
        self.preset_store = Gtk.TreeStore(str, str, GObject.TYPE_PYOBJECT, str, str, str)
        self._fill_presets()
        self.preset_filter = self.preset_store.filter_new(None)
        self.preset_filter.set_visible_func(self._preset_visible)
        self.preset_view = Gtk.TreeView.new_with_model(self.preset_filter)
        self.preset_view.set_headers_visible(False)
        self.preset_view.set_enable_tree_lines(True)
        self.preset_view.set_enable_search(False)
        col = Gtk.TreeViewColumn.new()
        name = Gtk.CellRendererText(ellipsize=Pango.EllipsizeMode.END)
        col.pack_start(name, True)
        col.add_attribute(name, "text", PRESET_NAME)
        col.set_cell_data_func(name, self._paint_preset)
        col.set_expand(True)                      # 名称列吃掉剩余宽度：不设的话多出来的宽度全给了最后一列，名称被挤成一两个字
        self.preset_view.append_column(col)
        col_tag = Gtk.TreeViewColumn.new()
        tag = Gtk.CellRendererText()
        tag.set_property("family", "monospace")
        col_tag.pack_start(tag, False)
        col_tag.add_attribute(tag, "text", PRESET_TAG)
        col_tag.set_cell_data_func(tag, self._paint_preset_tag)
        col_tag.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
        col_tag.set_fixed_width(60)
        self.preset_view.append_column(col_tag)
        self.preset_view.set_expander_column(col)
        self.preset_view.set_tooltip_column(PRESET_TIP)      # 名称放不下时用省略号，鼠标停上去有完整提示
        self.preset_view.get_selection().connect("changed", self._on_preset_selected)
        self.preset_view.expand_all()

        self.preset_search = Gtk.Entry()
        self.preset_search.set_placeholder_text("搜索：名称 / 路径，如 心跳、/_load")
        self.preset_search.set_tooltip_text("只列出名称、分类或 RSL 里包含这些文字的指令（不分大小写，多个条件用空格分隔）")
        self.preset_search.set_icon_from_icon_name(Gtk.EntryIconPosition.SECONDARY, "edit-clear-symbolic")
        self.preset_search.connect("icon-release", lambda e, *_: e.set_text(""))
        self.preset_search.connect("changed", self._apply_preset_filter)
        sw = Gtk.ScrolledWindow()
        sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        sw.set_child(self.preset_view)
        sw.set_size_request(230, -1)
        sw.set_hexpand(True); sw.set_vexpand(True)
        legend = Gtk.Label(halign=Gtk.Align.START)
        legend.set_markup(f"<span foreground='{COLOR_WRITE}'>橙</span>：写入类    "
                          f"<span foreground='{COLOR_NOISE}'>红</span>：复位 / 删除等")
        legend.set_tooltip_text("按名称和请求方法粗分，仅供参考：红色的大多不可逆，发送前请确认")
        vb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        vb.set_margin_start(6); vb.set_margin_end(6); vb.set_margin_top(4); vb.set_margin_bottom(6)
        vb.append(self.preset_search); vb.append(sw); vb.append(legend)
        frame = Gtk.Frame(label="预置指令")
        frame.set_child(vb)
        return frame

    def _fill_presets(self):
        store = self.preset_store
        nodes = {}                                      # 分组路径 -> 该行的 iter
        for p in self.presets:
            path = pr.preset_path(p)
            parent = None
            for depth in range(len(path)):
                key = path[:depth + 1]
                it = nodes.get(key)
                if it is None:
                    it = store.append(parent, [key[-1], "", False, "group", "", ""])
                    nodes[key] = it
                parent = it
            risk = pr.preset_risk(p)
            tip = f"{p.display()}\n{p.msg_type}  {p.rsl}"
            if risk == "danger":
                tip += "\n不可逆的操作（复位 / 删除 / 恢复出厂 / 离网等），发送前请确认"
            elif risk == "write":
                tip += "\n写入类指令：会改动设备里的设置"
            store.append(parent, [p.name, p.method.lower(), p, risk,
                                  " ".join((*path, p.name, p.rsl, p.msg_type)).lower(), tip])

        def fill(it):
            """分组行：条数、检索串（含全部子项）、提示。返回 (条数, 检索串)。"""
            n, blob = 0, store.get_value(it, PRESET_NAME).lower()
            child = store.iter_children(it)
            while child:
                if store.iter_has_child(child):
                    cnt, text = fill(child)
                else:
                    cnt, text = 1, store.get_value(child, PRESET_BLOB)
                n += cnt
                blob += " " + text
                child = store.iter_next(child)
            label = store.get_value(it, PRESET_NAME)
            store.set_value(it, PRESET_TAG, str(n))
            store.set_value(it, PRESET_BLOB, blob)
            store.set_value(it, PRESET_TIP, f"{label}：{n} 条")
            return n, blob

        it = store.get_iter_first()
        while it:
            fill(it)
            it = store.iter_next(it)

    def _preset_visible(self, model, iter, _data):
        blob = model.get_value(iter, PRESET_BLOB)
        return all(term in blob for term in self.preset_terms)

    def _apply_preset_filter(self, *_):
        self.preset_terms = self.preset_search.get_text().lower().split()
        self.preset_filter.refilter()
        self.preset_view.expand_all()

    def _paint_preset(self, _col, cell, model, iter, _data):
        cell.set_property("foreground-set", False)
        kind = model.get_value(iter, PRESET_KIND)
        cell.set_property("weight-set", kind == "group")
        if kind == "group":
            cell.set_property("weight", 700)
        elif self.preset_view.get_selection().path_is_selected(model.get_path(iter)):
            return                                  # 选中的行用高亮色，再叠颜色就看不清了
        elif kind == "write":
            cell.set_property("foreground", COLOR_WRITE)
        elif kind == "danger":
            cell.set_property("foreground", COLOR_NOISE)

    @staticmethod
    def _paint_preset_tag(_col, cell, _model, _iter, _data):
        cell.set_property("foreground", COLOR_DIRECT)

    def _on_preset_selected(self, selection):
        picked = []
        selection.selected_foreach(lambda model, path, iter: picked.append(model.get_value(iter, PRESET_PRESET)))
        if picked and picked[0]:
            self._apply_preset(picked[0])

    def select_preset(self, fragment: str) -> bool:
        """选中名称里含 fragment 的第一条预置指令并填进表单（测试和脚本里用）。没找到返回 False。"""
        def walk(it):
            while it:
                yield it
                child = self.preset_store.iter_children(it)
                if child is not None:
                    yield from walk(child)
                it = self.preset_store.iter_next(it)
        for it in walk(self.preset_store.get_iter_first()):
            p = self.preset_store.get_value(it, PRESET_PRESET)
            if not p or fragment not in p.display():
                continue
            self.preset_search.set_text("")
            path = self.preset_store.get_path(it)
            self.preset_view.expand_to_path(path)
            selection = self.preset_view.get_selection()
            if selection.path_is_selected(path):
                self._apply_preset(p)
            else:
                selection.select_path(path)
            self.preset_view.scroll_to_cell(path, None, False, 0.5, 0.0)
            return True
        return False

    def _apply_preset(self, p: pr.Preset):
        method, _, mtype = p.msg_type.lower().partition(".")
        self.method_dd.set_selected(["get", "post", "put", "delete"].index(method) if method in ("get", "post", "put", "delete") else 0)
        self.mtype_dd.set_selected(0 if mtype != "non" else 1)
        self.dtype_dd.set_selected(DATA_TYPES.index(p.data_type) if p.data_type in DATA_TYPES else 0)
        self.content_entry.set_text("" if p.data_type == "none" else f"{CONTENT_TYPES.get(p.data_type, 0):02X}")
        self.rsl_entry.set_text(p.rsl)
        self._on_rsl_changed()          # 把 AEI / SEn / 路径 / MAC 同步到各字段
        if p.template_ref:
            tpl = self.templates.get(p.template_ref)
            self._set_template(tpl, p.template_ref[1])
            if tpl is None:
                self.payload_entry.set_text("")
        else:
            self._set_template(None)
            data = p.data.strip()
            self.payload_entry.set_text(data if re.fullmatch(r"[0-9a-fA-F\s]*", data) else "")
        if p.ack_timeout:
            self.timeout_spin.set_value(min(60000, max(100, p.ack_timeout)))
        self.interval_spin.set_value(min(60000, p.send_interval))
        self.log("info", f"已载入预置指令: {p.display()}  ({p.msg_type} {p.rsl})")

    # ------------------------------------------------------------------ 模板表单
    def _set_template(self, tpl, name=None):
        self._template = tpl
        self._template_fields = []
        for child in list(self.form_grid.observe_children()):
            self.form_grid.remove(child)
        if tpl is None:
            self.form_label.set_text("")
            self.msb_cb.set_visible(False)
            return
        self.form_label.set_text(f"载荷模板「{name}」— 按字段填写，自动生成 HEX（可再手工修改）")
        if tpl.is_variable:
            self.msb_cb.set_visible(True)
            for col, fl in enumerate(tpl.variable.flags):
                lbl = Gtk.Label(label=fl.tip or fl.name, halign=Gtk.Align.END, tooltip_text=fl.name)
                dd = Gtk.DropDown.new_from_strings([f"{t} [{v}]" for t, v in fl.choices] or [fl.name])
                dd.set_selected(0)
                dd._field, dd._kind = fl.name, "flag"
                dd.connect("notify::selected", self._on_form_changed)
                self.form_grid.attach(lbl, (col % 2) * 2, col // 2, 1, 1)
                self.form_grid.attach(dd, (col % 2) * 2 + 1, col // 2, 1, 1)
        else:
            self.msb_cb.set_visible(False)
            self._template_fields = tpl.leaves
            self._add_field_rows(self._template_fields, {})
        self._encode_form()

    def _add_field_rows(self, fields, values, row0=0):
        row = row0
        for f in fields:
            lbl = Gtk.Label(label=f.label, halign=Gtk.Align.END)
            lbl.set_tooltip_text(f"{f.name}  ({f.length} 字节{'，HEX' if f.type == pr.T_HEX else ''})" + (f"\n{f.tip}" if f.tip else ""))
            widget = self._field_widget(f, values.get(f.name, f.default))
            self.form_grid.attach(lbl, 0, row, 1, 1)
            self.form_grid.attach(widget, 1, row, 1, 1)
            row += 1
        return row

    def _field_widget(self, f: pr.TField, value) -> Gtk.Widget:
        if f.kind == "combo":
            w = Gtk.DropDown.new_from_strings([f"{t} [{v}]" for t, v in f.choices])
            idx = next((i for i, (t, v) in enumerate(f.choices) if v == str(value) or t == str(value)), 0)
            w.set_selected(idx)
            w.connect("notify::selected", self._on_form_changed)
        else:
            w = Gtk.Entry()
            w.add_css_class("mono")
            w.set_width_chars(max(4, f.input_length))
            w.set_text(str(value))
            hint = f"{f.length} 字节" if f.type != pr.T_STRING else f"最多 {f.length} 字节"
            if f.vmin is not None:
                hint += f"，范围 {f.vmin}~{f.vmax}"
            w.set_placeholder_text(hint)
            w.connect("changed", self._on_form_changed)
        w._field = f.name
        return w

    def _form_values(self) -> tuple[dict, dict, dict]:
        """返回 (固定字段值, 标志取值, 数据取值)。"""
        values, flags, data = {}, {}, {}
        kids = list(self.form_grid.observe_children())
        for w in kids:
            fname = getattr(w, "_field", None)
            if fname is None:
                continue
            if isinstance(w, Gtk.DropDown):
                text = w.get_selected_item().get_string() if w.get_selected_item() else ""
                val = re.search(r"\[([^\[\]]*)\]\s*$", text)
                val = val.group(1) if val else text
            else:
                val = w.get_text()
            kind = getattr(w, "_kind", "field")
            if kind == "flag":
                flags[fname] = val
            elif kind == "data":
                flag, idx = fname.split("\x1f")
                data[(flag, int(idx))] = val
            else:
                values[fname] = val
        return values, flags, data

    def _on_form_changed(self, widget, *_):
        if self._building_form:
            return
        # 只有标志下拉变化才改变"需要填哪些数据"，此时重建数据输入区；
        # 数据输入框自身的 changed 不能重建，否则刚输入的值会被默认值冲掉
        if getattr(widget, "_kind", "") == "flag":
            self._rebuild_variable_data()
        self._encode_form()

    def _rebuild_variable_data(self):
        self._building_form = True
        try:
            kids = list(self.form_grid.observe_children())
            _, flags, _ = self._form_values()
            for w in kids:
                if getattr(w, "_kind", "") == "data":
                    self.form_grid.remove(w)
            row = (len(self._template.variable.flags) + 1) // 2
            for d in self._template.variable.active_data(flags):
                for i, f in enumerate(d.values):
                    lbl = Gtk.Label(label=f"{f.label} ({d.flag_name}={d.flag_value})", halign=Gtk.Align.END)
                    if f.tip:
                        lbl.set_tooltip_text(f.tip)
                    w = self._field_widget(f, f.default)
                    w._field = f"{d.flag_name}\x1f{i}"
                    w._kind = "data"
                    self.form_grid.attach(lbl, 0, row, 1, 1)
                    self.form_grid.attach(w, 1, row, 1, 1)
                    row += 1
        finally:
            self._building_form = False

    def _encode_form(self):
        tpl = self._template
        if tpl is None:
            return
        values, flags, data = self._form_values()
        try:
            if tpl.is_variable:
                payload = pr.encode_variable(tpl.variable, flags, data, not self.msb_cb.get_active())
            else:
                payload = pr.encode_fields(tpl.fields, values)
        except (pr.TemplateValueError, ValueError) as ex:
            self.form_label.set_text(f"载荷模板: {ex}")
            self.form_label.add_css_class("warn")
            return
        self.form_label.remove_css_class("warn")
        if self.payload_entry.get_text().replace(" ", "").upper() != payload.hex().upper():
            self.payload_entry.set_text(payload.hex().upper())

    # ------------------------------------------------------------------ RSL 同步
    def _on_fields_changed(self, *_):
        if self._syncing_rsl:
            return
        mac = pr.normalize_mac(self.mac_entry.get_text())
        cur = self.rsl_entry.get_text()
        rsl = pr.build_rsl(self.aei_entry.get_text(), self.se_entry.get_text(), mac, self.path_entry.get_text())
        if pr.NODA_PLACEHOLDER.search(cur) and not mac:
            # _noda 表示"发送时用目标 MAC 替换"（MAC 为空即本机）：改字段时保留这个占位符
            rsl = re.sub(r"^([^@]*@\d+)", r"\1._noda", rsl, count=1)
        if cur != rsl:
            self.rsl_entry.set_text(rsl)

    def _on_rsl_changed(self, *_):
        if self._syncing_rsl:
            return
        text = self.rsl_entry.get_text().strip()
        try:
            r = uapps.RSL.parse(text)
            noda = r.noda
        except uapps.UappsError:
            # 厂商脚本的写法 @0._noda/_state：占位符不是合法 MAC，去掉后再拆，MAC 字段清空（发送时替换）
            try:
                r = uapps.RSL.parse(pr.fill_noda(text, ""))
            except uapps.UappsError:
                return
            noda = None
        self._syncing_rsl = True
        try:
            for entry, val in ((self.aei_entry, r.aei), (self.se_entry, r.se), (self.path_entry, r.path)):
                if entry.get_text() != val:
                    entry.set_text(val)
            self.mac_entry.set_text("" if noda is None or pr.NODA_PLACEHOLDER.search(noda) else noda)
        finally:
            self._syncing_rsl = False

    def effective_rsl(self) -> str:
        rsl = self.rsl_entry.get_text().strip()
        mac = pr.normalize_mac(self.mac_entry.get_text())
        if pr.NODA_PLACEHOLDER.search(rsl):
            return pr.fill_noda(rsl, mac)
        try:
            r = uapps.RSL.parse(rsl)
        except uapps.UappsError:
            return rsl
        if mac and r.noda.lower() != mac:
            return pr.build_rsl(r.aei, r.se, mac, r.path)
        return rsl

    # ------------------------------------------------------------------ 发送
    def read_command(self) -> dict:
        """在主线程里读取界面参数，得到发送所需的全部数据。"""
        content_text = self.content_entry.get_text().strip()
        content = int(uapps.parse_hex(content_text)[0]) if content_text else None
        return {
            "mtype": f"{['get', 'post', 'put', 'delete'][self.method_dd.get_selected()]}.{['con', 'non'][self.mtype_dd.get_selected()]}",
            "rsl": self.effective_rsl(),
            "payload": self.payload_bytes(),
            "content": content,
        }

    @staticmethod
    def make_message(spec: dict, msg_id: int, token: bytes) -> uapps.UappsMessage:
        if not spec["rsl"]:
            raise ValueError("RSL 不能为空")
        return uapps.UappsMessage.request(spec["mtype"], spec["rsl"], payload=spec["payload"],
                                          content=spec["content"], msg_id=msg_id, token=token)

    def payload_bytes(self) -> bytes:
        text = self.payload_entry.get_text()
        dtype = DATA_TYPES[self.dtype_dd.get_selected()]
        if dtype == "octets":
            return uapps.parse_hex(text)
        return text.encode("utf-8")

    def _spawn(self, target, *args):
        if self.worker and self.worker.is_alive():
            self.log("bad", "已有任务在运行，请先停止")
            return False
        self.worker_stop.clear()
        self.worker = threading.Thread(target=target, args=args, daemon=True, name="plcp-worker")
        self.worker.start()
        return True

    def start_send(self):
        if not self._require_port():
            return
        try:
            spec = self.read_command()
            self.make_message(spec, 0, b"\x00\xff")
        except (ValueError, uapps.UappsError) as ex:
            self.log("bad", f"指令参数错误: {ex}")
            return
        spec["count"] = int(self.count_spin.get_value())
        spec["interval"] = self.interval_spin.get_value() / 1000.0
        spec["timeout"] = self.timeout_spin.get_value() / 1000.0
        spec["collect"] = self.collect_cb.get_active() or ".ffffffffffff" in spec["rsl"].lower()
        spec["template"] = self._template
        if spec["collect"] and spec["count"] > 1:
            self.log("info", "收集全部应答模式下每次发送都会等满超时时间")
        if self._spawn(self._send_loop, spec):
            self._set_busy(True)

    def _send_loop(self, spec: dict):
        ok = fail = 0
        rtts = []
        for i in range(spec["count"]):
            if self.worker_stop.is_set():
                break
            msg = self.make_message(spec, (i + 1) & 0xFFFF, self.cmdc.link.next_token())
            self.req_meta[(msg.token, msg.msg_id)] = {"rsl": msg.rsl, "ts": time.monotonic(), "template": spec["template"]}
            try:
                frames = self.cmdc.link.request(msg, timeout=spec["timeout"], collect_all=spec["collect"])
            except (RuntimeError, OSError, ValueError) as ex:
                GLib.idle_add(self.log, "bad", f"发送失败: {ex}")
                break
            if frames:
                ok += 1
                rtts.extend(f.rtt_ms(self.req_meta[(msg.token, msg.msg_id)]["ts"]) for f in frames)
            else:
                fail += 1
            if i + 1 < spec["count"]:
                self.worker_stop.wait(spec["interval"])
        GLib.idle_add(self._set_busy, False)
        if spec["count"] > 1 or fail:
            summary = f"发送结束: 成功 {ok} 失败 {fail}" + (f"，平均往返 {sum(rtts) / len(rtts):.1f} ms" if rtts else "")
            GLib.idle_add(self.log, "info", summary)

    def send_raw(self):
        if not self._require_port():
            return
        try:
            raw = uapps.parse_hex(self.raw_entry.get_text())
        except uapps.UappsError as ex:
            self.log("bad", str(ex))
            return
        if not raw:
            self.log("bad", "原始帧为空")
            return
        try:
            self.cmdc.link.send(raw=raw)
        except (RuntimeError, OSError) as ex:
            self.log("bad", f"发送失败: {ex}")

    def decode_raw(self):
        try:
            msg = uapps.UappsMessage.decode(uapps.parse_hex(self.raw_entry.get_text()))
        except (uapps.UappsError, IndexError) as ex:
            self.log("bad", f"解析失败: {ex}")
            return
        self._show_detail(["(手工解析的报文)"] + describe_message(msg))

    # ------------------------------------------------------------------ 回环测试
    def start_loopback(self):
        if not self._require_port():
            return
        macs = []
        for line in buffer_text(self.loop_macs.get_buffer()).splitlines():
            m = pr.normalize_mac(line)
            if m and m not in macs:
                macs.append(m)
        if not macs:
            self.log("bad", "请先在回环测试页填写至少一个 MAC 地址")
            return
        try:
            payload = uapps.parse_hex(self.loop_payload.get_text() or "")
        except uapps.UappsError as ex:
            self.log("bad", str(ex))
            return
        params = dict(macs=macs, count=int(self.loop_count.get_value()), timeout=self.loop_timeout.get_value() / 1000,
                      interval=self.loop_interval.get_value() / 1000, se=self.loop_se.get_text() or "0", payload=payload)
        if self._spawn(self._loop_worker, params):
            self.loop_rows = []
            self._set_busy(True, loop=True)
            self._set_text(self.loop_result, "")

    def _loop_worker(self, p):
        stop = self.worker_stop
        for mi, mac in enumerate(p["macs"]):
            rsl = pr.build_rsl("", p["se"], mac, "/104/4")
            ok, rtts, mismatch, i = 0, [], 0, -1
            for i in range(p["count"]):
                if stop.is_set():
                    break
                msg = uapps.UappsMessage.request("put.con", rsl, payload=p["payload"], content=0x00,
                                                 msg_id=(i + 1) & 0xFFFF, token=self.cmdc.link.next_token())
                meta_ts = time.monotonic()
                self.req_meta[(msg.token, msg.msg_id)] = {"rsl": rsl, "ts": meta_ts, "template": None}
                try:
                    frames = self.cmdc.link.request(msg, timeout=p["timeout"])
                except (RuntimeError, OSError) as ex:
                    GLib.idle_add(self.log, "bad", f"回环测试中断: {ex}")
                    return
                if frames and frames[0].msg is not None:
                    ok += 1
                    if frames[0].msg.payload != p["payload"]:
                        mismatch += 1
                    rtts.append(frames[0].rtt_ms(meta_ts))
                if i + 1 < p["count"]:
                    stop.wait(p["interval"])
            sent = i + 1
            row = (mac, ok, sent, mismatch, min(rtts) if rtts else None, sum(rtts) / len(rtts) if rtts else None, max(rtts) if rtts else None)
            self.loop_rows.append(row)
            GLib.idle_add(self._loop_progress, row, mi + 1, len(p["macs"]))
            if stop.is_set():
                break
        GLib.idle_add(self._set_busy, False, True)

    def _loop_progress(self, row, done, total):
        self.loop_progress.set_text(f"{done}/{total} 个地址")
        text = self._render_loop_rows()
        self._set_text(self.loop_result, text)

    def _render_loop_rows(self) -> str:
        def fmt(v):
            return f"{v:.1f}" if v is not None else "-"
        lines = [f"{'MAC':14s} {'成功/次数':>10s} {'载荷不符':>8s} {'最小ms':>9s} {'平均ms':>9s} {'最大ms':>9s} {'成功率':>8s}"]
        for mac, ok, sent, mism, mn, avg, mx in self.loop_rows:
            rate = f"{100.0 * ok / sent:.1f}%" if sent else "-"
            lines.append(f"{mac.upper():14s} {ok:>5d}/{sent:<5d} {mism:>8d} {fmt(mn):>9s} {fmt(avg):>9s} {fmt(mx):>9s} {rate:>8s}")
        return "\n".join(lines)

    def loop_csv_text(self) -> str:
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["MAC", "成功", "次数", "载荷不符", "最小延时ms", "平均延时ms", "最大延时ms", "成功率"])
        for mac, ok, sent, mism, mn, avg, mx in self.loop_rows:
            w.writerow([mac.upper(), ok, sent, mism, mn, avg, mx, f"{100.0 * ok / sent:.1f}%" if sent else ""])
        return out.getvalue()

    # ------------------------------------------------------------------ 线程回调 → 主循环
    def _log_tx(self, source: str, raw, msg):
        brief = ota.request_lines(msg) if (msg is not None and not msg.is_response) else []
        if source == "cmd":                  # 命令模式的收发写进收发日志；日志模式那条连接只往表格里记
            if self.ota_running and brief and brief[0].startswith("OTA 数据包"):
                self._append_log("tx", f"[{_now()}] {brief[0]}\n", "dim")     # 升级中：固件内容不逐字节打印
            else:
                self._append_log("tx", f"[{_now()}] 发送 ({len(raw)} 字节): {uapps.hexstr(raw)}\n", "dim")
                if msg is not None:
                    self._append_log("tx", f"    ↳ {msg.type_str()}  id={msg.msg_id}  rsl={msg.rsl}" +
                                     (f"  载荷={uapps.hexstr(msg.payload)}" if msg.payload else "") + "\n", None)
                    for line in brief:      # OTA 的请求：参数写明白，便于和厂商工具的日志对照
                        self._append_log("tx", f"    ★ {line}\n", None)
        if msg is not None and not msg.is_response:
            self.rsl_of[(source, msg.token, msg.msg_id)] = msg.rsl      # 日志模式的表格里解读应答时要用
            if source == "cmd":
                # 指令收发由 _send_loop 登记；升级和只读查询的请求在这里登记，应答才能对上请求、算往返时间
                self.req_meta.setdefault((msg.token, msg.msg_id), {"rsl": msg.rsl, "ts": time.monotonic(), "template": None,
                                                                   "brief": brief[0] if brief else ""})

    def _table_source(self) -> str:
        """表格现在记录哪条连接的数据（见 _log_frame）。"""
        return "log" if self.logc.link.is_open else "cmd"

    def _log_frame(self, source: str, frame: Frame, wall: float | None = None):
        """一条连接收到了一帧。表格记日志模式那条连接的数据；日志模式没有连接时，记命令模式的收发
        （只连一个设备时，切到日志模式就能看到）。命令模式的收发另外写进收发日志。"""
        if source == self._table_source():
            self._table_add(source, frame, time.time() if wall is None else wall)
            self._update_table_count()
            self._table_autoscroll()
        if source != "cmd":
            return
        self.history.append(frame)
        if frame.noise:
            what = f"{frame.error}（{len(frame.raw)} 字节" + ("，接在上一帧之后" if frame.continuation else "") + "）"
            self._append_log("bad", f"[{_now()}] {what}: {uapps.hexstr(frame.raw)}\n", "dim")
            return
        meta = self.req_meta.get(frame.key) if frame.msg is not None else None
        if self.ota_running and meta and frame.msg is not None and frame.msg.is_response and meta.get("brief", "").startswith("OTA 数据包"):
            # 升级中的数据包应答：一行一条
            self._append_log("rx", f"[{_now()}] {frame.msg.describe_code()}  ← {meta['brief']}  往返 {frame.rtt_ms(meta['ts']):.1f} ms\n", None)
            self._update_stats()
            return
        rtt = f"  往返 {frame.rtt_ms(meta['ts']):.1f} ms" if meta else ""
        self._append_log("rx", f"[{_now()}] 接收 ({len(frame.raw)} 字节): {uapps.hexstr(frame.raw)}{rtt}\n", "dim")
        if frame.msg is None:
            self._append_log("bad", f"    ↳ {frame.error}\n", "bad")
            return
        kind = (f"{frame.msg.describe_code()} [{frame.msg.type_str()}]" if frame.msg.is_response
                else frame.msg.type_str())
        self._append_log("rx", f"    ↳ {kind}  id={frame.msg.msg_id}" +
                         (f"  rsl={frame.msg.rsl}" if not frame.msg.is_response and frame.msg.rsl else "") +
                         (f"  来源={frame.msg.from_ael}" if frame.msg.from_ael else "") +
                         (f"  载荷={uapps.hexstr(frame.msg.payload)}" if frame.msg.payload else "") +
                         ("  （载荷前没有 FF 标记）" if frame.msg.unmarked_payload else "") + "\n", None)
        lines = describe_message(frame.msg)
        if frame.monitor is not None:
            # 监控记录：电力线网络层给出的这一步收发的路由
            self._append_log("rx", f"    ⇄ {monitor_route(frame.monitor)}\n", None)
            lines = describe_monitor(frame.monitor) + lines
        if self.auto_cb.get_active():
            for extra in decode_known_response(meta.get("rsl") if meta else None, frame.msg.payload,
                                               self._template_for_path):
                if "; " in extra and extra.startswith(("载荷解析", "节点信息", "设备描述")):
                    head, _, rest = extra.partition(": ")
                    lines += [head + ":"] + [f"    {item}" for item in rest.split("; ")]
                else:
                    lines.append(extra)
                self._append_log("rx", f"    ★ {extra}\n", None)
        self._show_detail(lines)
        self._update_stats()

    def _template_for_path(self, tail: str):
        return template_for_path(self.presets, self.templates, tail)

    def _show_detail(self, lines):
        self._set_text(self.detail_view, "\n".join(lines) + "\n")

    def log(self, kind: str, text: str):
        self._append_log(kind if kind in ("tx", "rx", "bad") else "dim", f"[{_now()}] {text}\n", None)

    def _append_log(self, kind: str, text: str, tag):
        buf = self.log_buffer
        end = buf.get_end_iter()
        tags = [getattr(self, f"tag_{t}") for t in (kind, tag) if t] if (kind or tag) else []
        buf.insert_with_tags(end, text, *tags)
        GLib.idle_add(self._scroll_log)

    def _scroll_log(self):
        self.log_view.scroll_to_mark(self.log_buffer.create_mark(None, self.log_buffer.get_end_iter(), False), 0.0, False, 0.0, 0.0)
        return False

    def _set_text(self, view: Gtk.TextView, text: str):
        view.get_buffer().set_text(text)

    def _update_stats(self):
        s = self.cmdc.link                 # 底部的统计说的是命令模式那条连接
        self.stats_label.set_text(f"命令模式：发送帧 {s.tx_frames}    接收帧 {s.rx_frames}    超时 {s.timeouts}    "
                                  f"链路 {'已连接' if s.is_open else '未连接'}"
                                  + ("（蓝牙）" if s.is_ble else "（网关 TCP）" if s.is_tcp else ""))

    def gateway_login(self, host: str, ask: bool = False) -> gateway.Gateway | None:
        """接管网关要登录它的 telnet。默认用 gateway.py 里写死的账号；ask=True（网关不认那个账号时）才在主循环里问用户
        （ask_gateway_password），问到的账号只记在内存里。用户取消返回 None。在后台线程里调用，会一直等到用户答完。"""
        if not ask:
            return gateway.Gateway(host, *gateway.default_account())
        if self.gateway_cred:
            return gateway.Gateway(host, *self.gateway_cred)
        answer, done = {}, threading.Event()

        def ask():
            try:
                self.ask_gateway_password(host, lambda cred: (answer.__setitem__("cred", cred), done.set()))
            except Exception as ex:               # 对话框没弹出来：别让后台线程一直等
                log.warning("网关登录对话框出错: %r", ex)
                done.set()

        GLib.idle_add(ask)
        done.wait()
        cred = answer.get("cred")
        return gateway.Gateway(host, cred[0], cred[1]) if cred else None

    def _ask_gateway_password(self, host: str, done) -> None:
        """网关不认内置账号时弹“登录 PLC 网关”的对话框；用户答完以后调 done((用户名, 密码))，取消或没填全调 done(None)。
        在主循环里调用。"""
        dlg = Gtk.Dialog(title="登录 PLC 网关", transient_for=self, modal=True)
        dlg.add_button("取消", Gtk.ResponseType.CANCEL)
        dlg.add_button("登录并接管", Gtk.ResponseType.OK)
        dlg.set_default_response(Gtk.ResponseType.OK)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for side in ("margin_start", "margin_end", "margin_top", "margin_bottom"):
            getattr(box, f"set_{side}")(12)
        box.append(Gtk.Label(halign=Gtk.Align.START, wrap=True, max_width_chars=52, label=(
            f"网关 {host} 不认工具内置的 telnet 账号（用户名 {gateway.GW_USER}）。这台网关如果改过密码，在这里填："
            "填了以后由工具登录网关、停掉 plcp_run、把串口中转成 TCP。\n接管期间网关不连云端（App 里看不到它），"
            "断开后自动恢复。\n填的账号只在这次运行里记住，不写入任何文件。")))
        user = Gtk.Entry(text=self.gateway_cred[0] if self.gateway_cred else gateway.GW_USER, hexpand=True)
        pw = Gtk.PasswordEntry(hexpand=True)
        pw.connect("activate", lambda e: dlg.response(Gtk.ResponseType.OK))
        grid = Gtk.Grid(column_spacing=8, row_spacing=6)
        grid.attach(Gtk.Label(label="用户名", halign=Gtk.Align.END), 0, 0, 1, 1)
        grid.attach(user, 1, 0, 1, 1)
        grid.attach(Gtk.Label(label="密码", halign=Gtk.Align.END), 0, 1, 1, 1)
        grid.attach(pw, 1, 1, 1, 1)
        box.append(grid)
        dlg.get_content_area().append(box)

        def answered(_dlg, res):
            cred = (user.get_text().strip(), pw.get_text()) if res == Gtk.ResponseType.OK else None
            dlg.destroy()
            done(cred if cred and cred[0] and cred[1] else None)

        dlg.connect("response", answered)
        dlg.present()

    def other(self, conn: "Connection") -> "Connection":
        """另一个页面的连接。"""
        return self.cmdc if conn is self.logc else self.logc

    def _link_state_changed(self, conn: "Connection"):
        """任一条连接的状态变了：底部的统计和表格的来源说明跟着更新。"""
        self._update_stats()
        self._update_table_count()

    def _require_port(self) -> bool:
        if not self.cmdc.link.is_open:
            self.log("bad", "命令模式还没有连接设备：在“命令模式的连接”里选串口、蓝牙或网关 TCP，点“连接”"
                            "（日志模式的连接是独立的，只用来记录）")
            return False
        return True

    def _set_busy(self, busy: bool, loop: bool = False, ota: bool = False):
        """ota=True：忙的是固件升级（或它的只读查询），只有“固件升级”页里的“停止”可点。"""
        self.send_btn.set_sensitive(not busy)
        self.loop_btn.set_sensitive(not busy)
        self.ota_btn.set_sensitive(not busy)
        for b in self.ota_query_btns.values():
            b.set_sensitive(not busy)
        self.stop_btn.set_sensitive(busy and not ota)
        self.loop_stop.set_sensitive(busy and not ota)
        self.ota_stop.set_sensitive(busy and ota)
        if not busy:
            self.worker_stop.set()

    # ------------------------------------------------------------------ 其它
    def _clear_logs(self):
        self.log_buffer.set_text("")
        self.history.clear()

    def _copy_payload(self):
        last = next((f for f in reversed(self.history) if f.msg and f.msg.is_response and f.msg.payload), None)
        if last is None:
            self.log("info", "还没有收到带载荷的应答")
            return
        self.get_clipboard().set_text(last.msg.payload.hex().upper())
        self.log("info", f"已复制载荷 HEX: {uapps.hexstr(last.msg.payload)}")

    def _save_log(self):
        self._save_text("plcp_log.txt", buffer_text(self.log_buffer))

    def _save_text(self, initial_name: str, text: str, encoding: str = "utf-8"):
        def done(dialog, result):
            try:
                f = dialog.save_finish(result)
            except Exception:
                return                       # 用户取消
            if f is None or not f.get_path():
                return
            try:
                with open(f.get_path(), "w", encoding=encoding, newline="") as fh:
                    fh.write(text)
            except OSError as ex:
                self.log("bad", f"保存失败: {ex}")
                return
            self.log("info", f"已保存到 {f.get_path()}")
        dlg = Gtk.FileDialog.new()
        dlg.set_initial_name(initial_name)
        dlg.save(self, None, done)

    def _run_selftest(self):
        from . import selftest
        self.log("info", "开始协议自检（真实帧回归 / 模板 / 虚拟串口回环 / 监控记录分帧 / 厂商日志）…")

        def worker():                       # 虚拟串口测试要几秒，放在后台线程里跑
            for name, test in selftest.reports():
                try:
                    problems = test()
                except Exception as ex:      # 自检自己出错也要报出来
                    problems = [f"自检异常: {ex!r}"]
                text = f"[FAIL] {name}: " + "; ".join(problems) if problems else f"[ OK ] {name}"
                GLib.idle_add(self.log, "bad" if problems else "info", text)

        threading.Thread(target=worker, daemon=True, name="plcp-selftest").start()

    def _on_close_request(self, *_):
        self.worker_stop.set()
        if self.worker and self.worker.is_alive():
            self.worker.join(timeout=2.0)
        # 两条连接各自断开（蓝牙断开要等“退出监控模式”的应答）：同时进行
        closer = threading.Thread(target=self.logc.link.close, daemon=True, name="plcp-close-log")
        closer.start()
        self.cmdc.link.close()
        closer.join(timeout=6.0)
        return False


def _snapshot(win: Gtk.Widget, path: str) -> bool:
    """把窗口渲染成 PNG（供无头调试: PLCP_SNAPSHOT=/path.png）。窗口还没画出内容时返回 False，调用方可重试。"""
    paintable = Gtk.WidgetPaintable.new(win)
    snap = Gtk.Snapshot()
    w, h = win.get_width(), win.get_height()
    paintable.snapshot(snap, w, h)
    node = snap.to_node()
    if node is None:
        return False
    texture = win.get_renderer().render_texture(node, None)
    texture.save_to_png(path)
    return True


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    app = Gtk.Application(application_id="org.atlantz.plcp-tool", flags=Gio.ApplicationFlags.NON_UNIQUE)
    shot = os.environ.get("PLCP_SNAPSHOT")

    def activate(application):
        win = PlcpWindow(application)
        win.present()
        if shot:
            state = {"tries": 0}

            def take():
                state["tries"] += 1
                if not (win.get_mapped() and win.get_width() > 100 and win.get_renderer()):
                    return state["tries"] < 40       # 窗口尚未在屏幕上就绪，稍后重试
                if not _snapshot(win, shot):
                    return state["tries"] < 40
                print("snapshot saved:", shot)
                if os.environ.get("PLCP_SNAPSHOT_EXIT"):
                    application.quit()
                return False
            GLib.timeout_add(500, take)

    app.connect("activate", activate)
    return app.run(None)


if __name__ == "__main__":
    raise SystemExit(main())
