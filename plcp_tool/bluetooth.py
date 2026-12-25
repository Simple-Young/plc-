"""蓝牙 BLE 监控器的连接：经 D-Bus 使用系统里的 BlueZ（bluetoothd），不需要额外的 Python 依赖。

监控器里的 BLE 模块提供一个串口透传服务，UUID 与厂商上位机（BLEComm.dll）用的相同，并在一台
ET07_BLE653410 上连接核对过（只读，没有发送任何命令）：

    服务 FFE1
      FFE2  read / notify / indicate    监控器 → 上位机，每次通知最多 MTU−3 字节（MTU 247）
      FFE3  write-without-response      上位机 → 监控器
      FFE4  write-without-response      厂商软件不用

厂商软件扫描时只认名称以“ET07_”开头的设备，连上后自动往 FFE3 写“进入监控模式”的命令，断开前再写退出命令。
数据与串口完全相同（前导 + 报文，或带长度前缀的监控记录），只是被切成一段段通知，所以收到的字节直接交给 StreamParser。

BlueZ 的通知经由 GLib 主循环送来，所以 BleSerial 的 open() / read() 必须在同一个线程里调用（工具里是链路的读线程），
那个线程用自己的 GLib.MainContext。write() 可以从任何线程调用。
"""
from __future__ import annotations

import re
import threading
import time

from gi.repository import Gio, GLib

BLUEZ = "org.bluez"
BASE_UUID = "-0000-1000-8000-00805f9b34fb"
BLE_SERVICE = "0000ffe1" + BASE_UUID       # 串口透传服务
BLE_NOTIFY = "0000ffe2" + BASE_UUID        # 监控器 → 上位机
BLE_WRITE = "0000ffe3" + BASE_UUID         # 上位机 → 监控器
MONITOR_PREFIX = "ET07_"                   # 厂商软件扫描时用的名称前缀
CONNECT_ATTEMPTS = 4                       # 偶发“le-connection-abort-by-local”，隔一会儿重试就能连上
CONNECT_RETRY_WAIT = 0.5                      # 重试不用等太久：失败都是 0.4 秒左右就被中止
DISCOVER_WAIT = 8.0                        # 等设备重新出现在扫描结果里
RESOLVE_WAIT = 10.0                        # 等 BlueZ 把 GATT 的服务和特征找全
DISCONNECT_WAIT = 5.0                      # 等上一次断开收尾：实测 bluetoothd 的 Disconnect 要 2.3 秒左右才回话
DISCONNECT_TIMEOUT_MS = 500                # 发出 Disconnect 后最多等它这么久（命令已经交给 bluetoothd，会继续断完）
_TICK_MS = 20                              # 读线程的 read() 最多阻塞这么久就返回一次

_ADDRESS = re.compile(r"^(?:[0-9a-f]{2}[:-]?){6}$", re.I)
_LEAVING: dict[str, float] = {}        # 本程序刚对哪些设备发过 Disconnect：地址 → 发出的时刻


def is_address(text: str) -> bool:
    """像不像一个蓝牙地址：F1:F2:1A:65:34:10（分隔符也可以是 - 或者不写）。"""
    return bool(_ADDRESS.match(text.strip()))


def normalize_address(text: str) -> str:
    text = text.strip().replace(":", "").replace("-", "").upper()
    if not re.fullmatch(r"[0-9A-F]{12}", text):
        raise ValueError(f"不是蓝牙地址：{text!r}（应形如 F1:F2:1A:65:34:10）")
    return ":".join(text[i:i + 2] for i in range(0, 12, 2))


def short_uuid(uuid: str) -> str:
    """0000ffe1-0000-1000-8000-00805f9b34fb → FFE1；其它 UUID 原样大写。"""
    m = re.match(r"^0000([0-9a-f]{4})" + re.escape(BASE_UUID) + r"$", uuid.lower())
    return m.group(1).upper() if m else uuid.upper()


def is_monitor(info: dict) -> bool:
    """按厂商软件的办法（名称前缀）判断，另外把广播了透传服务的也算上。"""
    return info["name"].upper().startswith(MONITOR_PREFIX) or short_uuid(BLE_SERVICE) in info["uuids"]


# ------------------------------------------------------------------ BlueZ 的 D-Bus 调用
def _proxy(bus: Gio.DBusConnection, path: str, iface: str) -> Gio.DBusProxy:
    return Gio.DBusProxy.new_sync(bus, Gio.DBusProxyFlags.NONE, None, BLUEZ, path, iface, None)


def _call(proxy: Gio.DBusProxy | None, method: str, variant=None, timeout_ms: int = -1):
    return proxy.call_sync(method, variant, Gio.DBusCallFlags.NONE, timeout_ms, None)


def _get(proxy: Gio.DBusProxy, iface: str, name: str):
    return _call(proxy, "org.freedesktop.DBus.Properties.Get", GLib.Variant("(ss)", (iface, name))).unpack()[0]


def error_text(ex) -> str:
    """D-Bus 的错误信息只留最后一段，并把见过的两种说成人话。"""
    text = str(getattr(ex, "message", ex))
    name = text.split(":")[-1].strip()
    if "le-connection-abort-by-local" in name:
        return "本机蓝牙适配器中止了这次连接（偶发，重试即可）"
    if "not discoverable" in name or "UnknownObject" in text:
        return f"bluetoothd 里没有这个设备（{name}）"
    return name or text


def system_bus() -> Gio.DBusConnection:
    return Gio.bus_get_sync(Gio.BusType.SYSTEM, None)


def objects(bus: Gio.DBusConnection) -> dict:
    """BlueZ 管理的全部对象：路径 → {接口: {属性: 值}}。"""
    return _call(_proxy(bus, "/", "org.freedesktop.DBus.ObjectManager"), "GetManagedObjects").unpack()[0]


def find_adapter(bus: Gio.DBusConnection) -> tuple[str, dict]:
    """第一个蓝牙适配器（有 hci0 就用它）。没有就抛 RuntimeError。"""
    found = []
    for path, ifaces in objects(bus).items():
        props = ifaces.get(f"{BLUEZ}.Adapter1")
        if props is not None:
            found.append((path, props))
    if not found:
        raise RuntimeError("没有找到蓝牙适配器（bluetoothd 在运行吗？）")
    found.sort(key=lambda item: (not item[0].endswith("hci0"), item[0]))
    path, props = found[0]
    if not props.get("Powered"):
        raise RuntimeError(f"蓝牙适配器 {props.get('Address', path)} 没有打开")
    return path, props


def device_info(props: dict) -> dict:
    uuids = [short_uuid(u) for u in props.get("UUIDs", [])]
    info = {"address": props.get("Address", ""), "type": props.get("AddressType", ""),
            "name": props.get("Alias") or props.get("Name") or "", "rssi": props.get("RSSI"),
            "uuids": uuids, "paired": bool(props.get("Paired")), "connected": bool(props.get("Connected"))}
    info["monitor"] = is_monitor(info)
    return info


def devices(bus: Gio.DBusConnection | None = None) -> list[dict]:
    """BlueZ 目前记得的 BLE 设备（扫描到或连过的）。"""
    bus = bus or system_bus()
    out = []
    for path, ifaces in objects(bus).items():
        props = ifaces.get(f"{BLUEZ}.Device1")
        if props is not None:
            out.append(device_info(props))
    return out


def _rank(info: dict):
    return (not info["monitor"], not info.get("fresh", True),
            -(info["rssi"] if isinstance(info["rssi"], int) else -999), info["name"])


def scan(seconds: float = 5.0, bus: Gio.DBusConnection | None = None, on_update=None, stop: threading.Event | None = None,
         transport: str = "le") -> list[dict]:
    """扫描 seconds 秒（阻塞），返回这段时间里见到的 BLE 设备：监控器在前，本次扫描里信号强度有更新的在前。只监听广播，不配对、不连接。

    BlueZ 会一直记着配对过或连过的设备，信号强度是最后一次扫描时的；本次没听到的标为 fresh=False 排在后面。
    on_update(list) 每半秒被调用一次，带上到目前为止的结果。stop 被置位时提前结束。
    """
    bus = bus or system_bus()
    adapter_path, _ = find_adapter(bus)
    adapter = _proxy(bus, adapter_path, f"{BLUEZ}.Adapter1")
    out: dict[str, dict] = {}
    stale = {d["address"]: d["rssi"] for d in devices(bus)}
    try:
        _call(adapter, "SetDiscoveryFilter", GLib.Variant("(a{sv})", ({"Transport": GLib.Variant("s", transport)},)))
        _call(adapter, "StartDiscovery")
    except GLib.Error as ex:
        raise RuntimeError(f"无法开始扫描：{ex.message}") from ex
    try:
        end = time.monotonic() + seconds
        while True:
            for info in devices(bus):
                if info["type"] in ("public", "random"):
                    old = out.get(info["address"])
                    if old is None or isinstance(info["rssi"], int) or not isinstance(old["rssi"], int):
                        info["fresh"] = info["address"] not in stale or info["rssi"] != stale[info["address"]]
                        out[info["address"]] = info
            result = sorted(out.values(), key=_rank)
            if on_update:
                on_update(result)
            left = end - time.monotonic()
            if left <= 0 or (stop is not None and stop.is_set()):
                return result
            time.sleep(min(0.5, left))
    finally:
        try:
            _call(adapter, "StopDiscovery", None, 5000)
        except GLib.Error:
            pass


def device_label(info: dict) -> str:
    """下拉列表里的一行：★ 名称 (地址) 信号强度。"""
    mark = "★ " if info["monitor"] else ""
    rssi = f"  {info['rssi']} dBm" if isinstance(info["rssi"], int) else ""
    stale = "" if info.get("fresh", True) else "  （本次没听到）"
    return f"{mark}{info['name'] or '(无名)'} ({info['address']}){rssi}{stale}"


# ------------------------------------------------------------------ 链路
class BleSerial:
    """蓝牙监控器的串口链路。对外和 pyserial 的串口一样有 read / write / flush / close / is_open，
    另加 open()：连接、找到收发用的两个特征、订阅通知。"""

    def __init__(self, address: str, on_status=None, service: str = BLE_SERVICE, notify: str = BLE_NOTIFY,
                 write: str = BLE_WRITE):
        self.address = normalize_address(address)
        self.on_status = on_status          # 回调 (str)，在读线程里执行
        self.service, self.notify_uuid, self.write_uuid = service.lower(), notify.lower(), write.lower()
        self.name = ""
        self.mtu = 0
        self._ctx: GLib.MainContext | None = None
        self._tick = None
        self._bus = None
        self._device = self._notify = self._write = None
        self._write_type = "command"
        self._buf = bytearray()
        self._stop = threading.Event()
        self._opened = False
        self._dropped = False
        self._owns = False                # 这条连接是本程序建立的（收尾时才去断开它）

    # ------------------------------------------------------------ 属性
    @property
    def is_open(self) -> bool:
        return self._opened and not self._dropped and not self._stop.is_set()

    @property
    def dropped(self) -> bool:
        """连上之后连接断了（BlueZ 报告 Connected=false）。"""
        return self._dropped

    def describe(self) -> str:
        return (f"{self.name or '蓝牙设备'} ({self.address})  服务 {short_uuid(self.service)}："
                f"{short_uuid(self.notify_uuid)} 接收 / {short_uuid(self.write_uuid)} 发送  MTU {self.mtu}")

    def _say(self, text: str):
        if self.on_status:
            try:
                self.on_status(text)
            except Exception:            # 状态提示出错不能影响连接
                pass

    # ------------------------------------------------------------ 打开
    def open(self, connect_timeout: float = 30.0):
        """连接并订阅通知。之后必须在同一线程里调用 read()。失败抛 RuntimeError。"""
        self._ctx = GLib.MainContext.new()
        self._bus = system_bus()
        self._ctx.push_thread_default()
        try:
            self._connect(connect_timeout)
            self._subscribe()
            # 一个什么都不做的定时器：让 read() 里的 iteration() 每隔几十毫秒返回一次
            self._tick = GLib.timeout_source_new(_TICK_MS)
            self._tick.set_callback(lambda *_: True)
            self._tick.attach(self._ctx)
            self._opened = True
        except Exception:
            self._release()
            raise
        self._say(f"蓝牙已连接：{self.describe()}")

    def _adapter_path(self) -> str:
        path, _ = find_adapter(self._bus)
        return path

    @property
    def _path(self) -> str:
        return getattr(self, "_adapter", "/org/bluez/hci0") + "/dev_" + self.address.replace(":", "_")

    def _known(self) -> bool:
        return self._path in objects(self._bus)

    def _discover(self):
        # bluetoothd 会清掉扫描到但从没连过的临时设备：连之前先扫描，等它重新出现
        self._say(f"正在查找 {self.address} …")
        adapter = _proxy(self._bus, self._adapter, f"{BLUEZ}.Adapter1")
        _call(adapter, "SetDiscoveryFilter", GLib.Variant("(a{sv})", ({"Transport": GLib.Variant("s", "le")},)))
        _call(adapter, "StartDiscovery")
        try:
            end = time.monotonic() + DISCOVER_WAIT
            while not self._known():
                if self._stop.is_set():
                    raise RuntimeError("已取消")
                if time.monotonic() > end:
                    raise RuntimeError(f"扫描 {DISCOVER_WAIT:.0f} 秒没有发现 {self.address}（监控器上电了吗？）")
                time.sleep(0.3)
        finally:
            try:
                _call(adapter, "StopDiscovery", None, 5000)
            except GLib.Error:
                pass

    def _connect(self, connect_timeout: float):
        self._adapter = self._adapter_path()
        last = None
        for attempt in range(1, CONNECT_ATTEMPTS + 1):
            if self._stop.is_set():
                raise RuntimeError("已取消")
            if not self._known():
                self._discover()
            self._device = _proxy(self._bus, self._path, f"{BLUEZ}.Device1")
            if _get(self._device, f"{BLUEZ}.Device1", "Connected"):
                # 已经连着。是本程序刚断开的（上一次断开还没收尾，实测 bluetoothd 要 2 秒多）就等它真的断开；
                # 否则是别的程序在用（比如另一个 PLCP 串口工具的窗口）——不能沿用：那样断开时会把人家的连接一起断掉。
                left = DISCONNECT_WAIT - (time.monotonic() - _LEAVING.pop(self.address, float("-inf")))
                if left > 0:
                    self._say("等待上一次断开完成 …")
                    end = time.monotonic() + left
                    while (not self._stop.is_set() and time.monotonic() < end
                           and _get(self._device, f"{BLUEZ}.Device1", "Connected")):
                        time.sleep(0.1)
                if _get(self._device, f"{BLUEZ}.Device1", "Connected"):
                    raise RuntimeError(f"{self.address} 已经连着别的程序（比如另一个 PLCP 串口工具的窗口）。"
                                       "一台蓝牙设备同一时间只能给一个程序用：请先在那边断开再连接（刚关掉那个程序的话等两三秒）；"
                                       "找不到是谁在用时，给监控器重新上电即可")
            try:
                self._say(f"正在连接 {self.address}" + (f"（第 {attempt} 次）" if attempt > 1 else "") + " …")
                _call(self._device, "Connect", None, int(connect_timeout * 1000))
                self._owns = True
                break
            except GLib.Error as ex:
                last = ex
                if "AlreadyConnected" in ex.message:
                    self._owns = True
                    break
                self._say(f"第 {attempt} 次没有连上：{error_text(ex)}" + ("，重试 …" if attempt < CONNECT_ATTEMPTS else ""))
                time.sleep(CONNECT_RETRY_WAIT)
        else:
            raise RuntimeError(f"连接不上 {self.address}：{error_text(last)}")
        end = time.monotonic() + RESOLVE_WAIT
        while not _get(self._device, f"{BLUEZ}.Device1", "ServicesResolved"):
            if (not _get(self._device, f"{BLUEZ}.Device1", "Connected") or time.monotonic() > end
                    or self._stop.is_set()):
                raise RuntimeError(f"连上了 {self.address}，但没能读出它的 GATT 服务")
            time.sleep(0.1)
        self.name = _get(self._device, f"{BLUEZ}.Device1", "Alias") or ""

    def _subscribe(self):
        objs = objects(self._bus)
        prefix = self._path + "/"
        svc = next((p for p, ifaces in objs.items() if p.startswith(prefix)
                    and ifaces.get(f"{BLUEZ}.GattService1", {}).get("UUID", "").lower() == self.service), None)
        if svc is None:
            raise RuntimeError(f"{self.name or self.address} 没有串口透传服务 {short_uuid(self.service)}")
        found = {}
        for p, ifaces in objs.items():
            ch = ifaces.get(f"{BLUEZ}.GattCharacteristic1")
            if ch is not None and p.startswith(svc + "/"):
                found[ch["UUID"].lower()] = (p, list(ch.get("Flags", [])))
        notify, write = found.get(self.notify_uuid), found.get(self.write_uuid)
        if notify is None or not ({"notify", "indicate"} & set(notify[1])):
            raise RuntimeError(f"{self.name or self.address} 的 {short_uuid(self.notify_uuid)} 不能接收通知")
        if write is None or not ({"write", "write-without-response"} & set(write[1])):
            raise RuntimeError(f"{self.name or self.address} 的 {short_uuid(self.write_uuid)} 不能写入")
        self._notify = _proxy(self._bus, notify[0], f"{BLUEZ}.GattCharacteristic1")
        self._write = _proxy(self._bus, write[0], f"{BLUEZ}.GattCharacteristic1")
        self._write_type = "request" if "write" in write[1] else "command"
        self._notify.connect("g-properties-changed", self._on_notify)
        self._device.connect("g-properties-changed", self._on_device)
        try:
            _call(self._notify, "StartNotify", None, 10000)
        except GLib.Error as ex:
            raise RuntimeError(f"订阅 {short_uuid(self.notify_uuid)} 失败：{ex.message}") from ex
        self._ctx.iteration(False)        # 让 MTU 等缓存属性更新一遍
        mtu = self._notify.get_cached_property("MTU")
        self.mtu = int(mtu.unpack()) if mtu is not None else 0

    # ------------------------------------------------------------ 读写
    def _on_notify(self, _proxy, changed, _invalidated):
        value = changed.lookup_value("Value", GLib.VariantType("ay"))
        if value is not None:
            self._buf += bytes(value.unpack())

    def _on_device(self, _proxy, changed, _invalidated):
        connected = changed.lookup_value("Connected", GLib.VariantType("b"))
        if connected is not None and not connected.unpack():
            self._dropped = True
            self._say("蓝牙连接已断开")

    def _take(self, size: int) -> bytes:
        data = bytes(self._buf[:size])
        del self._buf[:size]
        return data

    def read(self, size: int = 4096) -> bytes:
        """读到有数据就返回；没有数据时最多等几十毫秒。连接断了抛 OSError，close() 之后返回空。"""
        if self._buf:
            return self._take(size)
        if self._dropped:
            raise OSError("蓝牙连接已断开")
        if not self.is_open:
            return b""
        self._ctx.iteration(True)
        if self._buf:
            return self._take(size)
        if self._dropped:
            raise OSError("蓝牙连接已断开")
        return b""

    def write(self, data: bytes):
        """往监控器写。一次写入不能超过 MTU−3 字节，长了就分段。"""
        if not self.is_open:
            raise OSError("蓝牙没有连接")
        step = max(20, self.mtu - 3) if self.mtu else 20
        for i in range(0, len(data), step):
            _call(self._write, "WriteValue",
                  GLib.Variant("(aya{sv})", (data[i:i + step], {"type": GLib.Variant("s", self._write_type)})), 5000)

    def flush(self):
        pass

    def wakeup(self):
        """把阻塞在 read() 里的线程叫醒（关闭时用）。"""
        if self._ctx is not None:
            self._ctx.wakeup()

    def wakeup_safe(self):
        try:
            self.wakeup()
        except Exception:
            pass

    # ------------------------------------------------------------ 关闭
    def close(self):
        """可以从任何线程调用。真正的收尾（取消订阅、断开）由 open() 所在的线程在 _release() 里做。"""
        self._stop.set()
        self.wakeup_safe()

    def shutdown(self):
        """读线程退出前调用：断开连接、释放这个线程的主循环。"""
        self._stop.set()
        self._release()

    def _release(self):
        if self._tick is not None:
            self._tick.destroy()
            self._tick = None
        if self._notify is not None:
            try:
                _call(self._notify, "StopNotify", None, 3000)
            except GLib.Error:
                pass
        if self._device is not None and self._owns:      # 只断开本程序建立的连接
            try:
                _call(self._device, "Disconnect", None, DISCONNECT_TIMEOUT_MS)
            except GLib.Error:
                pass              # 超时也没关系：Disconnect 已经交给 bluetoothd，它会继续把连接断完
            _LEAVING[self.address] = time.monotonic()
        self._notify = self._write = self._device = None
        self._opened = False
        if self._ctx is not None and GLib.MainContext.get_thread_default() is self._ctx:
            self._ctx.pop_thread_default()
