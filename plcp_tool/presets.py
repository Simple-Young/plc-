"""预置指令（厂商 CommandsList）与载荷模板（PayloadTemplate）的加载与编解码。

指令脚本格式（与 PLBUS Test Tool 相同）::

    {"test_msgs": [{"ctrl_para": {...}, "req_msg": {"msgType": "put.con", "rsl": "@0._noda/1/1",
                   "dataType": "octets", "data": ""}, "ack_msg": {...}}]}

data 若形如 template='file=PayloadTemplate\\通用服务\\通用服务.template?name=串口配置'，
则由对应模板的字段定义生成表单并编码为二进制载荷。模板有两种：

  * 固定结构（"struct"）：字段依次排列，支持整数 / HEX / 字符串 / 下拉 / 动态列表。
  * 变量结构（"variable"）：先是一组按 bit 计的标志位，再按"标志=取值"条件追加数据。
    位序默认按高位在前（MSB-first），可用 msb_first=False 切换。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import uapps

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
COMMANDS_DIR = DATA_DIR / "CommandsList"
TEMPLATES_DIR = DATA_DIR / "PayloadTemplate"

TEMPLATE_REF = re.compile(r"^template='file=PayloadTemplate\\(?P<file>.+?)\.template\?name=(?P<name>.+?)'\s*$", re.S)
NODA_PLACEHOLDER = re.compile(r"_noda|_mac|_devMac", re.I)
# 预置指令的出处：分层列表的最高一层
SOURCE_VENDOR = "厂商测试工具"
SOURCE_PDF = "PLCP 文档"
SOURCE_HOST = "上位机 / 监控器"

# 字段类型（模板 "type"）
T_UINT, T_HEX, T_STRING = 0, 2, 3


class TemplateValueError(ValueError):
    pass


@dataclass
class Preset:
    category: str
    name: str
    msg_type: str
    rsl: str
    data_type: str = "octets"
    data: str = ""
    ack_data: str = ""
    send_interval: int = 300
    ack_timeout: int = 5000
    max_retries: int = 1
    repeat_num: int = 1
    template_ref: tuple | None = None      # (模板文件, 模板名)
    source: str = SOURCE_VENDOR            # 出自哪里：分层列表的最高一层

    @property
    def method(self) -> str:
        return self.msg_type.partition(".")[0].upper()

    def display(self) -> str:
        return f"{self.category} / {self.name}"


DANGEROUS = re.compile(r"复位|恢复出厂|离网|清空|删除|重建路由|设置\s*MAC")


def preset_path(preset: Preset) -> tuple[str, ...]:
    """预置指令在分层列表里的位置：来源 / 分类 /（子分类）。名称不算在内。"""
    groups = preset.category.split("/")
    if groups[0] == "PLCP":                  # 分类名里的"PLCP"与来源重复
        groups = groups[1:]
    if groups[0] == "通用服务":
        # 厂商把串口、PWM、IO 三组指令放在同一个脚本文件里（文件名 05_通用服务_串口PWM_IO），按名称拆开
        groups = ["通用服务", next((k for k in ("串口", "PWM", "IO") if k in preset.name), "其它")]
    return (preset.source, *groups)


def preset_risk(preset: Preset) -> str:
    """read = 只读查询；write = 写入类；danger = 复位、恢复出厂、删除、清空、离网这类不可逆的操作。按名称判断。"""
    if preset.method.lower() == "get":
        return "read"
    return "danger" if DANGEROUS.search(preset.name) else "write"


def load_presets(commands_dir: Path = COMMANDS_DIR) -> list[Preset]:
    presets = []
    for fn in sorted(commands_dir.glob("*.json")):
        category = re.sub(r"^\d+_", "", fn.stem).replace("_", "/")
        try:
            doc = json.loads(fn.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        for m in doc.get("test_msgs", []):
            req, ctrl = m.get("req_msg", {}), m.get("ctrl_para", {})
            data = str(req.get("data", "") or "")
            ref = TEMPLATE_REF.match(data)
            presets.append(Preset(
                category=category, name=ctrl.get("testName", req.get("rsl", "?")),
                msg_type=req.get("msgType", "get.con"), rsl=str(req.get("rsl", "")),
                data_type=str(req.get("dataType", "octets") or "octets"), data=data,
                ack_data=str(m.get("ack_msg", {}).get("data", "") or ""),
                send_interval=int(ctrl.get("send_interval", 300)), ack_timeout=int(ctrl.get("ack_timeout", 5000)),
                max_retries=int(ctrl.get("maxRetries", 1)), repeat_num=int(ctrl.get("repeat_num", 1)),
                template_ref=(ref["file"], ref["name"]) if ref else None, source=SOURCE_VENDOR))
    return presets


# ---------------------------------------------------------------- 固定结构模板
@dataclass
class TField:
    name: str
    label: str
    type: int = T_UINT
    length: int = 1
    little_endian: bool = True
    kind: str = "edit"                     # edit / combo / dynamic / container
    tip: str = ""
    vmin: int | None = None
    vmax: int | None = None
    default: str = ""
    choices: list = field(default_factory=list)     # [(text, value)]
    children: list = field(default_factory=list)
    element: "TField | None" = None

    @property
    def leaves(self) -> list["TField"]:
        out = []
        for c in self.children:
            out.extend(c.leaves if c.kind == "container" else [c])
        return out

    @property
    def input_length(self) -> int:
        """界面输入框的提示长度（HEX 字段按字符数，动态列表为单个元素）。"""
        if self.kind == "dynamic":
            return self.element.length * 2
        return self.length * 2 if self.type == T_HEX else self.length


def _json_list(text):
    if isinstance(text, list):
        return text
    try:
        return json.loads(text) if isinstance(text, str) and text.strip() else []
    except ValueError:
        return []


def _range(text: str):
    m = re.match(r"\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]", str(text or ""))
    return (int(m[1]), int(m[2])) if m else (None, None)


def _parse_field(d: dict, name_hint: str = "") -> TField:
    sub = _json_list(d.get("stuct"))
    endian = int(d.get("endian", 0) or 0)
    f = TField(name=str(d.get("name") or name_hint), label=str(d.get("label") or d.get("name") or name_hint),
               type=int(d.get("type", T_UINT)), length=int(d.get("len", 1) or 0),
               little_endian=(endian == 0))
    dyn = d.get("panelDynamics")
    if isinstance(dyn, dict):
        f.kind = "dynamic"
        f.element = _parse_field(dyn, f.name)
    elif sub:
        f.kind = "container"
        f.children = [_parse_field(x) for x in sub if isinstance(x, dict)]
    elif int(d.get("panelType", 1) or 0) == 0:
        f.kind = "combo"
        f.choices = [(str(c.get("text", "")), str(c.get("userData", ""))) for c in d.get("panelCombo", [])]
    else:
        f.kind = "edit"
        edit = d.get("panelEdit", {}) or {}
        f.tip = str(edit.get("tip", ""))
        f.default = str(edit.get("defaultValue", "") or "")
        f.vmin, f.vmax = _range(edit.get("range"))
    return f


def _value_field(d: dict, name: str) -> TField:
    """变量模板 data 段里的取值定义（没有 name/label/stuct 外层）。"""
    f = TField(name=name, label=str((d.get("panelEdit") or {}).get("label") or name),
               type=int(d.get("type", T_UINT)), length=int(d.get("len", 1) or 0),
               little_endian=(int(d.get("endian", 0) or 0) == 0))
    container = d.get("panelContainer")
    if container:
        items = container.get("struct", []) if isinstance(container, dict) else container
        f.kind = "container"
        f.children = [_parse_field(x) for x in items if isinstance(x, dict)]
    elif int(d.get("panelType", 1) or 0) == 0:
        f.kind = "combo"
        f.choices = [(str(c.get("text", "")), str(c.get("userData", ""))) for c in d.get("panelCombo", [])]
    else:
        edit = d.get("panelEdit", {}) or {}
        f.tip = str(edit.get("tip", ""))
        f.default = str(edit.get("defaultValue", "") or "")
        f.vmin, f.vmax = _range(edit.get("range"))
    return f


# ---------------------------------------------------------------- 变量结构模板
@dataclass
class VFlag:
    name: str
    tip: str
    bits: int
    choices: list = field(default_factory=list)   # [(text, value)]


@dataclass
class VData:
    flag_name: str
    flag_value: str
    values: list = field(default_factory=list)    # [TField]


@dataclass
class VTemplate:
    name: str
    flags: list = field(default_factory=list)     # [VFlag]
    data: list = field(default_factory=list)      # [VData]

    def active_data(self, flag_values: dict) -> list["VData"]:
        return [d for d in self.data if str(flag_values.get(d.flag_name, "")) == str(d.flag_value)]


def _parse_variable(t: dict) -> VTemplate:
    v = t.get("variable", {}) or {}
    vt = VTemplate(name=t.get("name", ""))
    for fl in v.get("flag", []):
        val = fl.get("value", {}) or {}
        bits = int(val.get("len", 1) or 1) * (8 if int(val.get("lenUnit", 0) or 0) else 1)
        vt.flags.append(VFlag(name=str(fl.get("name", "")), tip=str(fl.get("tip", "")), bits=bits,
                              choices=[(str(c.get("text", "")), str(c.get("userData", "")))
                                       for c in val.get("panelCombo", [])]))
    for d in v.get("data", []):
        vt.data.append(VData(flag_name=str(d.get("flagName", "")), flag_value=str(d.get("flagValue", "")),
                             values=[_value_field(x, f"{d.get('flagName', '')}#{i}")
                                     for i, x in enumerate(d.get("values", []))]))
    return vt


class Template:
    """一个载荷模板：固定结构为 fields，变量结构为 variable。"""

    def __init__(self, name: str, fields: list[TField] | None = None, variable: VTemplate | None = None):
        self.name = name
        self.fields = fields or []
        self.variable = variable

    @property
    def leaves(self) -> list[TField]:
        out = []
        for f in self.fields:
            out.extend(f.leaves if f.kind == "container" else [f])
        return out

    @property
    def is_variable(self) -> bool:
        return self.variable is not None


class TemplateLibrary:
    def __init__(self, templates_dir: Path = TEMPLATES_DIR):
        self.dir = templates_dir
        self.by_key: dict[tuple, Template] = {}
        self.by_name: dict[str, Template] = {}

    def load(self):
        self.by_key.clear()
        self.by_name.clear()
        for fn in sorted(self.dir.glob("*.template.json")):
            label = fn.name[: -len(".template.json")]
            try:
                doc = json.loads(fn.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                continue
            for t in doc.get("templates", []):
                if "variable" in t:
                    tpl = Template(t.get("name", ""), variable=_parse_variable(t))
                else:
                    tpl = Template(t.get("name", ""), fields=[_parse_field(x) for x in t.get("struct", [])
                                                              if isinstance(x, dict)])
                self.by_key[(label, t.get("name"))] = tpl
                self.by_name.setdefault(t.get("name"), tpl)
        return self

    def get(self, ref: tuple) -> Template | None:
        # 引用里带目录（如 "灯驱\\普通照明"），库里的键只取文件名部分
        file_label, name = ref
        label = re.split(r"[\\/]", file_label)[-1]
        return self.by_key.get((label, name)) or self.by_name.get(name)


# ---------------------------------------------------------------- 编码 / 解码
def _int_value(text: str) -> int:
    s = str(text).strip()
    if re.fullmatch(r"[0-9a-fA-F]+", s) and re.search(r"[a-fA-F]", s):
        return int(s, 16)
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    return int(float(s)) if re.fullmatch(r"-?\d+(\.\d+)?", s) else int(s, 0)


def _combo_value(f: TField, text: str) -> str:
    # 既接受 userData 值，也接受显示文本；留空时取第一个下拉项
    by_value = {v: v for _, v in f.choices}
    by_text = {t: v for t, v in f.choices}
    if text in by_value:
        return by_value[text]
    if text in by_text:
        return by_text[text]
    if not text and f.choices:
        return f.choices[0][1]
    raise TemplateValueError(f"{f.label}: 请从下拉项中选择")


def encode_field(f: TField, value) -> bytes:
    endian = "little" if f.little_endian else "big"
    if f.kind == "dynamic":
        items = value if isinstance(value, (list, tuple)) else ([value] if value not in ("", None) else [])
        return b"".join(encode_field(f.element, v) for v in items)
    if f.kind == "container":
        return encode_fields(f.children, value if isinstance(value, dict) else {})
    text = "" if value is None else str(value).strip()
    if f.kind == "combo":
        text = _combo_value(f, text)
    if f.type in (T_UINT, 1):
        n = _int_value(text or "0")
        if f.vmin is not None and not (f.vmin <= n <= f.vmax):
            raise TemplateValueError(f"{f.label}: 取值应在 [{f.vmin}, {f.vmax}] 内")
        size = max(f.length, 1)
        if not (-(1 << (8 * size - 1))) <= n < (1 << (8 * size)):
            raise TemplateValueError(f"{f.label}: 数值 {n} 超出 {f.length} 字节范围")
        return (n & ((1 << (8 * size)) - 1)).to_bytes(size, endian)
    if f.type == T_HEX:
        cleaned = re.sub(r"[\s,:\-]", "", text)
        if cleaned and not re.fullmatch(r"[0-9a-fA-F]*", cleaned):
            raise TemplateValueError(f"{f.label}: 需要 HEX 字符串")
        if not f.length:
            return bytes.fromhex(cleaned) if cleaned else b""
        cleaned = cleaned.zfill(2 * f.length)[: 2 * f.length]
        return bytes.fromhex(cleaned)
    if f.type == T_STRING:
        raw = text.encode("utf-8")
        return raw[: f.length].ljust(f.length, b"\x00") if f.length else raw
    raise TemplateValueError(f"{f.label}: 不支持的字段类型 {f.type}")


def encode_fields(fields: list[TField], values: dict) -> bytes:
    """values: {字段 name: 值}。容器按子字段依次拼接。"""
    out = bytearray()
    for f in fields:
        if f.kind == "container":
            out += encode_fields(f.children, values)
        else:
            out += encode_field(f, values.get(f.name, f.default))
    return bytes(out)


def decode_field(f: TField, data: bytes, offset: int) -> tuple[str, int]:
    """返回 (显示值, 消耗字节数)。"""
    endian = "little" if f.little_endian else "big"
    if f.kind == "dynamic":
        el = f.element
        size = el.length or 1
        items, pos = [], offset
        while pos + size <= len(data):
            items.append(decode_field(el, data, pos)[0])
            pos += size
        return ", ".join(items), pos - offset
    if f.kind == "container":
        pos, parts = offset, []
        for c in f.children:
            text, used = decode_field(c, data, pos)
            parts.append(f"{c.label}={text}")
            pos += used
        return "; ".join(parts), pos - offset
    size = f.length if f.length else len(data) - offset
    chunk = data[offset: offset + size]
    if f.type in (T_UINT, 1):
        n = int.from_bytes(chunk, endian)
        text = f"{n}"
        for t, v in f.choices:
            try:
                if n == _int_value(v):
                    text = f"{t} ({n})"
                    break
            except ValueError:
                continue
        return text, len(chunk)
    if f.type == T_HEX:
        hexval = chunk.hex().upper()
        for t, v in f.choices:
            if re.sub(r"[^0-9a-fA-F]", "", v).upper().zfill(len(hexval)) == hexval:
                return f"{t} ({hexval})", len(chunk)
        return hexval, len(chunk)
    return chunk.rstrip(b"\x00").decode("utf-8", "replace"), len(chunk)


def decode_fields(fields: list[TField], payload: bytes, partial: bool = False) -> list[tuple[str, str]]:
    """按固定结构模板解析载荷，返回 [(标签, 值)]。

    partial=True 时载荷比模板短不报错，解析到哪个字段为止（应答常比请求模板少一两个字段，如串口配置查询）。
    """
    out, pos = [], 0
    try:
        for f in fields:
            need = f.length if f.length and f.kind != "dynamic" else 0
            if pos + need > len(payload):
                if partial:
                    out.append(("(注意)", f"应答比模板短 {len(fields) - len(out)} 个字段（从 {f.label} 起），"
                                          "上面各字段的对应关系未经厂商工具核对"))
                    return out
                raise TemplateValueError(f"载荷过短，缺少字段 {f.label}（需要 {need} 字节，只剩 {len(payload) - pos} 字节）")
            text, used = decode_field(f, payload, pos)
            out.append((f.label, text))
            pos += used
    except TemplateValueError:
        raise
    except Exception as ex:
        raise TemplateValueError(f"解析 {f.label} 失败: {ex}") from ex
    if pos != len(payload):
        out.append(("(未解析字节)", payload[pos:].hex().upper()))
    return out


def _flag_ints(vt: VTemplate, flag_values: dict) -> list[int]:
    vals = []
    for fl in vt.flags:
        val = _int_value(_combo_value(
            TField(name=fl.name, choices=fl.choices, label=fl.tip or fl.name), str(flag_values.get(fl.name, "") or "")))
        if val >= (1 << fl.bits):
            raise TemplateValueError(f"标志 {fl.name} 的取值 {val} 超出 {fl.bits} 位")
        vals.append(val)
    return vals


def _pack_bits(flags: list[VFlag], vals: list[int], msb_first: bool) -> bytes:
    """标志位域按字节依次填充：msb_first 时每字节从 bit7 往下，否则从 bit0 往上。"""
    total = sum(fl.bits for fl in flags)
    out, pos = bytearray((total + 7) // 8), 0
    for fl, val in zip(flags, vals):
        for k in range(fl.bits):
            bit = (val >> (fl.bits - 1 - k)) & 1 if msb_first else (val >> k) & 1
            out[pos // 8] |= bit << (7 - pos % 8 if msb_first else pos % 8)
            pos += 1
    return bytes(out)


def _unpack_bits(flags: list[VFlag], data: bytes, msb_first: bool) -> list[int]:
    vals, pos = [], 0
    for fl in flags:
        val = 0
        for k in range(fl.bits):
            bit = (data[pos // 8] >> (7 - pos % 8 if msb_first else pos % 8)) & 1
            val = (val << 1) | bit if msb_first else val | (bit << k)
            pos += 1
        vals.append(val)
    return vals


def encode_variable(vt: VTemplate, flag_values: dict, data_values: dict, msb_first: bool = True) -> bytes:
    """变量模板编码。flag_values: {标志名: 取值}；data_values: {(标志名, 序号): 值}。"""
    out = bytearray(_pack_bits(vt.flags, _flag_ints(vt, flag_values), msb_first))
    for d in vt.active_data(flag_values):
        for i, f in enumerate(d.values):
            out += encode_field(f, data_values.get((d.flag_name, i), f.default))
    return bytes(out)


def decode_variable(vt: VTemplate, payload: bytes, msb_first: bool = True) -> list[tuple[str, str]]:
    """变量模板解析，返回 [(标签, 值)]。"""
    nbits = sum(fl.bits for fl in vt.flags)
    nbytes = (nbits + 7) // 8
    if len(payload) < nbytes:
        raise TemplateValueError("载荷过短，放不下标志位")
    out, flag_values, pos = [], {}, nbytes
    for fl, val in zip(vt.flags, _unpack_bits(vt.flags, payload[:nbytes], msb_first)):
        flag_values[fl.name] = str(val)
        text = str(val)
        for t, v in fl.choices:
            try:
                if _int_value(v) == val:
                    text = f"{t} ({val})"
                    break
            except ValueError:
                continue
        out.append((f"[标志] {fl.tip or fl.name}", text))
    for d in vt.active_data(flag_values):
        for f in d.values:
            if pos >= len(payload):
                raise TemplateValueError(f"载荷缺少 {f.label} 的数据")
            text, used = decode_field(f, payload, pos)
            out.append((f.label, text))
            pos += used
    if pos != len(payload):
        out.append(("(未解析字节)", payload[pos:].hex().upper()))
    return out


def fill_noda(rsl: str, mac: str) -> str:
    """把脚本里的 _noda / _mac 通配符替换成真实目标 MAC（小写 12 位）。

    目标 MAC 为空表示本地模块：连同前面的 "." 一起去掉，@0._noda/1 → @0/1（与厂商工具一致）。
    """
    mac = re.sub(r"[^0-9a-fA-F]", "", mac or "").lower()
    if mac:
        return NODA_PLACEHOLDER.sub(mac, rsl)
    return re.sub(r"\.?" + NODA_PLACEHOLDER.pattern, "", rsl, flags=re.I)


def normalize_mac(mac: str) -> str:
    """去掉分隔符并转小写；空串表示本地模块。"""
    return re.sub(r"[^0-9a-fA-F]", "", mac or "").strip().lower()


def build_rsl(aei: str, se: str, mac: str, path: str) -> str:
    """按工具在线路上的写法拼 RSL：@SE[.mac]/path，例如 @0/1、@0.4c5a00123a0b/104/4。"""
    aei = (aei or "").strip()
    se = ((se or "0").strip().upper().removeprefix("SE")) or "0"
    mac = normalize_mac(mac)
    path = path.strip()
    if path and not path.startswith("/"):
        path = "/" + path
    return f"{aei}@{se}{('.' + mac) if mac else ''}{path}"


# PLCP 文档（V1.8）里的通用服务，作为厂商脚本之外的补充
PDF_PRESETS = [
    ("PLCP/通用管理", "读取设备信息 /_info", "get.con", "@0._noda/_info"),
    ("PLCP/通用管理", "读取节点信息 /_info?n", "get.con", "@0._noda/_info?n"),
    ("PLCP/通用管理", "读取产品信息 /_info?p", "get.con", "@0._noda/_info?p"),
    ("PLCP/通用管理", "读取节点信息 /_node", "get.con", "@0._noda/_node"),
    ("PLCP/通用管理", "读取 MAC 地址 /_mac", "get.con", "@0._noda/_mac"),
    ("PLCP/通用管理", "读取软件版本 /_ver", "get.con", "@0._noda/_ver"),
    ("PLCP/通用管理", "读取设备描述 /_desc", "get.con", "@0._noda/_desc"),
    ("PLCP/通用管理", "搜索节点(广播) /_srch", "get.con", "@0.ffffffffffff/_srch"),
    ("PLCP/通用管理", "配置节点 NID /_reg", "put.con", "@0._noda/_reg"),
    ("PLCP/通用管理", "复位 /_rst", "put.con", "@0._noda/_rst"),
    ("PLCP/通用管理", "恢复出厂设置 /_factory", "put.con", "@0._noda/_factory"),
    ("PLCP/状态控制", "开 /_on", "put.con", "@0._noda/_on"),
    ("PLCP/状态控制", "关 /_off", "put.con", "@0._noda/_off"),
    ("PLCP/状态控制", "读取状态 /_state", "get.con", "@0._noda/_state"),
    ("PLCP/状态控制", "读取配置 /_config", "get.con", "@0._noda/_config"),
    ("PLCP/场景", "加入场景 /s/_join", "put.con", "@0._noda/s/_join"),
    ("PLCP/场景", "退出场景 /s/_quit", "put.con", "@0._noda/s/_quit"),
    ("PLCP/场景", "场景列表 /s/_list", "get.con", "@0._noda/s/_list"),
    ("PLCP/场景", "进入场景(广播) /_on", "put.con", "_scene@202.ffffffffffff/_on"),
    ("PLCP/分组", "加入组 /g/_join", "put.con", "@0._noda/g/_join"),
    ("PLCP/分组", "退出组 /g/_quit", "put.con", "@0._noda/g/_quit"),
    ("PLCP/分组", "组列表 /g/_list", "get.con", "@0._noda/g/_list"),
]


# 厂商"上位机查询 / 监控"软件（BPLCProtocol-HRF-LH.exe）实际在用、上面没有的指令。
# 监控模式的开关是 PUT @0/11/1：载荷 01 00 开始把电力线上的收发转发到串口 / 蓝牙，00 00 停止。这是从程序
# 内嵌的命令帧和它的日志里读出来的，协议文档没有这一项，本工具也没有在真机上发过。
# data_type 为 none 表示不带选项 #11（厂商的这几条帧都没有）。
EXTRA_PRESETS = [
    ("监控器", "切换监控器模式（开始转发）", "put.con", "@0/11/1", "none", "0100"),
    ("监控器", "退出监控器模式（停止转发）", "put.con", "@0/11/1", "none", "0000"),
    ("PLCP/设备文件", "读取设备文件 /_load（载荷是设备文件参数，示例取自厂商日志，需按实际文件修改）", "get.con",
     "@0._noda/_load", "octets", "030100EA010000000000005E01FEFEFEFEDDDD"),
    ("PLCP/通用管理", "心跳 /_hbt", "put.con", "@0._noda/_hbt", "none", ""),
]


def pdf_presets() -> list[Preset]:
    return ([Preset(category=c, name=n, msg_type=t, rsl=r, source=SOURCE_PDF) for c, n, t, r in PDF_PRESETS]
            + [Preset(category=c, name=n, msg_type=t, rsl=r, data_type=d, data=data, source=SOURCE_HOST)
               for c, n, t, r, d, data in EXTRA_PRESETS])


def monitor_switch(start: bool) -> uapps.UappsMessage:
    """厂商监控软件进入 / 退出监控模式的那一帧：PUT @0/11/1，载荷 01 00 开始转发，00 00 停止。"""
    return uapps.UappsMessage.request("put.con", "@0/11/1", payload=b"\x01\x00" if start else b"\x00\x00",
                                      content=None, msg_id=1, token=b"\x00\x2d")
