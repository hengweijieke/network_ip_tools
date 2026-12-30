#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""局域网 IP 探测工具（仅使用 Python 标准库）。

功能：
1. 自动列出本机网卡，或直接使用 --subnet 指定网段；
2. 用 ICMP、常用 TCP 端口和 ARP 缓存发现局域网中的在线设备；
3. 列出在线 IP，并列出本次探测中未发现响应的地址；
4. 可将结果保存为 CSV 和 TXT 报告。

“未响应”不等于“一定空闲”，请在分配 IP 前结合 DHCP、交换机等信息再次确认。
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import ctypes
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

VERSION = "2.1.0"
IS_WINDOWS = os.name == "nt"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
DEFAULT_PORTS = "445,139,3389,80,443,22"


def _executable_dir() -> Path:
    """源码运行时是脚本目录；打包成 exe 后是 exe 所在目录。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


SCRIPT_DIR = _executable_dir()
REPORTS_DIR = SCRIPT_DIR / "reports"


class ScannerError(Exception):
    """可以直接展示给用户的错误。"""


class ScanCancelled(Exception):
    """用户主动停止扫描。"""


@dataclass
class Interface:
    """一个可用 IPv4 网卡地址。"""

    name: str
    ip: str
    prefix: int
    gateway: str = ""
    mac: str = ""
    description: str = ""

    @property
    def cidr(self) -> str:
        return f"{self.ip}/{self.prefix}"

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_interface(self.cidr).network


@dataclass
class HostResult:
    """单个 IP 的探测结果。"""

    ip: str
    is_local: bool = False
    online: bool = False
    latency_ms: float | None = None
    mac: str = ""
    hostname: str = ""
    methods: list[str] = field(default_factory=list)


@dataclass
class ScanMeta:
    """一次扫描的基本信息。"""

    network: ipaddress.IPv4Network
    interface_name: str
    local_ip_text: str
    ports: list[int]
    ping_timeout: float
    tcp_timeout: float
    workers: int
    started_at: datetime
    elapsed_seconds: float = 0.0


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

def _run_command(
    command: list[str],
    *,
    timeout: float,
    encoding: str | None = None,
    cancel_event: threading.Event | None = None,
) -> subprocess.CompletedProcess[str]:
    """运行外部命令并隐藏 Windows 控制台窗口。

    传入 cancel_event 时使用 Popen 轮询，用户点击“停止”后可立即结束
    正在运行的 ping 子进程，而不是等待完整的超时时间。
    """
    kwargs: dict[str, object] = {
        "text": True,
        "errors": "ignore",
    }
    if encoding is not None:
        kwargs["encoding"] = encoding
    if IS_WINDOWS and CREATE_NO_WINDOW:
        kwargs["creationflags"] = CREATE_NO_WINDOW

    if cancel_event is None:
        return subprocess.run(
            command, capture_output=True, timeout=timeout, **kwargs
        )
    if cancel_event.is_set():
        raise ScanCancelled()

    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **kwargs,
    )
    deadline = time.monotonic() + timeout
    try:
        while True:
            if cancel_event.is_set():
                process.kill()
                try:
                    process.communicate(timeout=1)
                except subprocess.TimeoutExpired:
                    pass
                raise ScanCancelled()

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.kill()
                try:
                    process.communicate(timeout=1)
                except subprocess.TimeoutExpired:
                    pass
                raise subprocess.TimeoutExpired(command, timeout)

            try:
                stdout, stderr = process.communicate(timeout=min(0.1, remaining))
            except subprocess.TimeoutExpired:
                continue
            return subprocess.CompletedProcess(
                command, process.returncode, stdout, stderr
            )
    except BaseException:
        if process.poll() is None:
            process.kill()
            try:
                process.communicate(timeout=1)
            except subprocess.TimeoutExpired:
                pass
        raise


def _normalise_mac(value: str) -> str:
    """把 00-11-22-33-44-55 / 00:11:... 统一成大写冒号格式。"""
    hex_chars = re.sub(r"[^0-9a-fA-F]", "", value or "")
    if len(hex_chars) != 12:
        return ""
    return ":".join(hex_chars[i : i + 2] for i in range(0, 12, 2)).upper()


def _usable_ipv4(text: str) -> ipaddress.IPv4Address | None:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if not isinstance(address, ipaddress.IPv4Address):
        return None
    if address.is_loopback or address.is_link_local or address.is_unspecified:
        return None
    if address.is_multicast or address.is_reserved:
        return None
    return address


def _default_route_ip() -> str:
    """通过 UDP connect 获取系统默认出口 IP，不会真正发送数据包。"""
    for target in ("8.8.8.8", "1.1.1.1", "223.5.5.5"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((target, 80))
            address = sock.getsockname()[0]
        except OSError:
            continue
        finally:
            sock.close()
        if _usable_ipv4(address) is not None:
            return address
    return ""


# ---------------------------------------------------------------------------
# 网卡发现与选择
# ---------------------------------------------------------------------------

if IS_WINDOWS:
    import ctypes.wintypes as _wintypes

    class _NativeSockaddrIn(ctypes.Structure):
        _fields_ = [
            ("sin_family", _wintypes.USHORT),
            ("sin_port", _wintypes.USHORT),
            ("sin_addr", ctypes.c_ubyte * 4),
            ("sin_zero", ctypes.c_ubyte * 8),
        ]

    class _NativeSocketAddress(ctypes.Structure):
        _fields_ = [
            ("lpSockaddr", ctypes.c_void_p),
            ("iSockaddrLength", ctypes.c_int),
        ]

    class _NativeUnicastAddress(ctypes.Structure):
        pass

    _NativeUnicastAddress._fields_ = [
        ("Length", _wintypes.ULONG),
        ("Flags", _wintypes.DWORD),
        ("Next", ctypes.POINTER(_NativeUnicastAddress)),
        ("Address", _NativeSocketAddress),
        ("PrefixOrigin", ctypes.c_int),
        ("SuffixOrigin", ctypes.c_int),
        ("DadState", ctypes.c_int),
        ("ValidLifetime", _wintypes.ULONG),
        ("PreferredLifetime", _wintypes.ULONG),
        ("LeaseLifetime", _wintypes.ULONG),
        ("OnLinkPrefixLength", ctypes.c_ubyte),
    ]

    class _NativeGatewayAddress(ctypes.Structure):
        pass

    _NativeGatewayAddress._fields_ = [
        ("Length", _wintypes.ULONG),
        ("Flags", _wintypes.DWORD),
        ("Next", ctypes.POINTER(_NativeGatewayAddress)),
        ("Address", _NativeSocketAddress),
    ]

    class _NativeAdapterAddresses(ctypes.Structure):
        pass

    # 只声明用到的字段；Prefix 字段的布局与 Windows SDK 一致。
    _NativeAdapterAddresses._fields_ = [
        ("Length", _wintypes.ULONG),
        ("IfIndex", _wintypes.ULONG),
        ("Next", ctypes.POINTER(_NativeAdapterAddresses)),
        ("AdapterName", ctypes.c_void_p),
        ("FirstUnicastAddress", ctypes.POINTER(_NativeUnicastAddress)),
        ("FirstAnycastAddress", ctypes.c_void_p),
        ("FirstMulticastAddress", ctypes.c_void_p),
        ("FirstDnsServerAddress", ctypes.c_void_p),
        ("DnsSuffix", ctypes.c_wchar_p),
        ("Description", ctypes.c_wchar_p),
        ("FriendlyName", ctypes.c_wchar_p),
        ("PhysicalAddress", ctypes.c_ubyte * 8),
        ("PhysicalAddressLength", _wintypes.ULONG),
        ("Flags", _wintypes.ULONG),
        ("Mtu", _wintypes.ULONG),
        ("IfType", _wintypes.DWORD),
        ("OperStatus", ctypes.c_int),
        ("Ipv6IfIndex", _wintypes.ULONG),
        ("ZoneIndices", _wintypes.ULONG * 16),
        ("FirstPrefix", ctypes.c_void_p),
        ("TransmitLinkSpeed", ctypes.c_ulonglong),
        ("ReceiveLinkSpeed", ctypes.c_ulonglong),
        ("FirstWinsServerAddress", ctypes.c_void_p),
        ("FirstGatewayAddress", ctypes.POINTER(_NativeGatewayAddress)),
    ]

    _iphlpapi = None
    _get_adapters_addresses = None


def _native_sockaddr_ipv4(sockaddr: int | None, length: int) -> str:
    if not sockaddr or length < 8:
        return ""
    try:
        sockaddr_in = ctypes.cast(
            sockaddr, ctypes.POINTER(_NativeSockaddrIn)
        ).contents
    except (ctypes.ArgumentError, ValueError):
        return ""
    if sockaddr_in.sin_family != socket.AF_INET:
        return ""
    return socket.inet_ntoa(bytes(sockaddr_in.sin_addr))


def _windows_interfaces_native() -> list[Interface] | None:
    """用 Windows IP Helper API 直接读网卡（毫秒级，不启动 PowerShell）。"""
    global _iphlpapi, _get_adapters_addresses

    if not IS_WINDOWS:
        return None

    try:
        if _get_adapters_addresses is None:
            _iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
            _get_adapters_addresses = _iphlpapi.GetAdaptersAddresses
            _get_adapters_addresses.argtypes = [
                _wintypes.ULONG,
                _wintypes.ULONG,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(_wintypes.ULONG),
            ]
            _get_adapters_addresses.restype = _wintypes.ULONG

        flags = 0x0010 | 0x0080  # GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS
        size = _wintypes.ULONG(16384)
        buffer = None
        for _ in range(5):
            buffer = ctypes.create_string_buffer(size.value)
            result = _get_adapters_addresses(
                socket.AF_INET,
                flags,
                None,
                ctypes.cast(buffer, ctypes.c_void_p),
                ctypes.byref(size),
            )
            if result == 0:
                break
            if result != 111:  # ERROR_BUFFER_OVERFLOW
                return None
        else:
            return None
    except (AttributeError, OSError, ctypes.ArgumentError):
        return None

    if buffer is None:
        return []

    interfaces: list[Interface] = []
    try:
        adapter = ctypes.cast(
            buffer, ctypes.POINTER(_NativeAdapterAddresses)
        )
        while adapter:
            info = adapter.contents
            if info.OperStatus == 1:  # IfOperStatusUp
                name = str(info.FriendlyName) if info.FriendlyName else "未知网卡"
                description = str(info.Description) if info.Description else ""
                mac_length = min(int(info.PhysicalAddressLength), 8)
                mac = (
                    _normalise_mac(
                        bytes(info.PhysicalAddress[:mac_length]).hex()
                    )
                    if mac_length
                    else ""
                )

                gateway = ""
                gateway_ptr = info.FirstGatewayAddress
                while gateway_ptr:
                    gateway_info = gateway_ptr.contents
                    candidate = _native_sockaddr_ipv4(
                        gateway_info.Address.lpSockaddr,
                        gateway_info.Address.iSockaddrLength,
                    )
                    usable = _usable_ipv4(candidate)
                    if usable is not None:
                        gateway = str(usable)
                        break
                    gateway_ptr = gateway_info.Next

                address_ptr = info.FirstUnicastAddress
                while address_ptr:
                    address_info = address_ptr.contents
                    candidate = _native_sockaddr_ipv4(
                        address_info.Address.lpSockaddr,
                        address_info.Address.iSockaddrLength,
                    )
                    usable = _usable_ipv4(candidate)
                    prefix = int(address_info.OnLinkPrefixLength)
                    if usable is not None and 0 <= prefix <= 32:
                        interfaces.append(
                            Interface(
                                name=name,
                                ip=str(usable),
                                prefix=prefix,
                                gateway=gateway,
                                mac=mac,
                                description=description,
                            )
                        )
                    address_ptr = address_info.Next

            adapter = info.Next
    except (ValueError, OSError):
        return None

    return _deduplicate_interfaces(interfaces)


def _windows_interfaces_powershell() -> list[Interface]:
    """通过 PowerShell 读取网卡的 IPv4、前缀、网关和 MAC。"""
    shell = shutil.which("powershell") or shutil.which("pwsh")
    if not shell:
        return []

    script = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$rows = @(Get-NetIPConfiguration | Where-Object {
    $_.NetAdapter.Status -eq 'Up' -and $_.IPv4Address
} | ForEach-Object {
    [pscustomobject]@{
        name = [string]$_.InterfaceAlias
        description = [string]$_.NetAdapter.InterfaceDescription
        mac = [string]$_.NetAdapter.MacAddress
        addresses = @($_.IPv4Address | ForEach-Object {
            [pscustomobject]@{
                ip = [string]$_.IPAddress
                prefix = [int]$_.PrefixLength
            }
        })
        gateways = @($_.IPv4DefaultGateway | ForEach-Object { [string]$_.NextHop })
    }
})
ConvertTo-Json -InputObject @{ interfaces = $rows } -Depth 6 -Compress
"""
    try:
        completed = _run_command(
            [shell, "-NoProfile", "-NonInteractive", "-Command", script],
            timeout=20,
            encoding="utf-8",
        )
    except (OSError, subprocess.TimeoutExpired):
        return []

    if completed.returncode != 0:
        return []
    text = (completed.stdout or "").lstrip("\ufeff").strip()
    if not text:
        return []

    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return []

    rows = payload.get("interfaces", []) if isinstance(payload, dict) else []
    if isinstance(rows, dict):
        rows = [rows]

    interfaces: list[Interface] = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or "").strip()
        description = str(row.get("description") or "").strip()
        mac = _normalise_mac(str(row.get("mac") or ""))
        gateways = row.get("gateways") or []
        if isinstance(gateways, str):
            gateways = [gateways]
        gateway = ""
        for item in gateways:
            candidate = _usable_ipv4(str(item))
            if candidate is not None:
                gateway = str(candidate)
                break

        addresses = row.get("addresses") or []
        if isinstance(addresses, dict):
            addresses = [addresses]
        for address_info in addresses:
            if not isinstance(address_info, dict):
                continue
            ip_text = str(address_info.get("ip") or "")
            address = _usable_ipv4(ip_text)
            if address is None:
                continue
            try:
                prefix = int(address_info.get("prefix"))
            except (TypeError, ValueError):
                continue
            if not 0 <= prefix <= 32:
                continue
            interfaces.append(
                Interface(
                    name=name or "未知网卡",
                    ip=str(address),
                    prefix=prefix,
                    gateway=gateway,
                    mac=mac,
                    description=description,
                )
            )
    return _deduplicate_interfaces(interfaces)


def _windows_interfaces() -> list[Interface]:
    """优先使用原生 API，失败时再退回 PowerShell 读取。"""
    native = _windows_interfaces_native()
    if native is not None:
        return native
    return _windows_interfaces_powershell()


def _linux_interfaces() -> list[Interface]:
    """在 Linux 上尝试使用 iproute2（ip -j）读取网卡信息。"""
    ip_command = shutil.which("ip")
    if not ip_command:
        return []

    try:
        addr_result = _run_command(
            [ip_command, "-j", "-4", "addr", "show"], timeout=5, encoding="utf-8"
        )
        route_result = _run_command(
            [ip_command, "-j", "-4", "route", "show", "default"],
            timeout=5,
            encoding="utf-8",
        )
    except (OSError, subprocess.TimeoutExpired):
        return []

    if addr_result.returncode != 0:
        return []

    try:
        address_rows = json.loads(addr_result.stdout or "[]")
    except json.JSONDecodeError:
        return []

    gateways_by_device: dict[str, str] = {}
    if route_result.returncode == 0:
        try:
            route_rows = json.loads(route_result.stdout or "[]")
        except json.JSONDecodeError:
            route_rows = []
        for route in route_rows or []:
            if not isinstance(route, dict):
                continue
            device = str(route.get("dev") or "")
            gateway = str(route.get("gateway") or "")
            if device and gateway and device not in gateways_by_device:
                gateways_by_device[device] = gateway

    interfaces: list[Interface] = []
    if isinstance(address_rows, dict):
        address_rows = [address_rows]
    for row in address_rows or []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("ifname") or "")
        mac = _normalise_mac(str(row.get("address") or ""))
        for info in row.get("addr_info") or []:
            if not isinstance(info, dict):
                continue
            address = _usable_ipv4(str(info.get("local") or ""))
            if address is None:
                continue
            try:
                prefix = int(info.get("prefixlen"))
            except (TypeError, ValueError):
                continue
            if not 0 <= prefix <= 32:
                continue
            interfaces.append(
                Interface(
                    name=name or "未知网卡",
                    ip=str(address),
                    prefix=prefix,
                    gateway=gateways_by_device.get(name, ""),
                    mac=mac,
                )
            )
    return _deduplicate_interfaces(interfaces)


def _deduplicate_interfaces(interfaces: list[Interface]) -> list[Interface]:
    unique: dict[tuple[str, str, int], Interface] = {}
    for interface in interfaces:
        key = (interface.name, interface.ip, interface.prefix)
        unique.setdefault(key, interface)
    # 有默认网关的网卡排在前面，通常也是主要使用的局域网网卡。
    return sorted(
        unique.values(),
        key=lambda item: (not bool(item.gateway), item.name.casefold(), item.ip),
    )


def discover_interfaces() -> list[Interface]:
    interfaces: list[Interface] = []
    if IS_WINDOWS:
        interfaces = _windows_interfaces()
    elif sys.platform.startswith("linux"):
        interfaces = _linux_interfaces()

    if interfaces:
        return interfaces

    # 最后的兜底：使用默认出口 IP 和 /24 推断一个网卡。
    default_ip = _default_route_ip()
    if default_ip:
        return [
            Interface(
                name="默认网卡（自动推断）",
                ip=default_ip,
                prefix=24,
                description="未能读取真实前缀长度，按 /24 处理",
            )
        ]

    try:
        _, _, host_ips = socket.gethostbyname_ex(socket.gethostname())
    except OSError:
        return []
    fallback: list[Interface] = []
    for address in host_ips:
        if _usable_ipv4(address) is not None:
            fallback.append(Interface(name="本机网卡（自动推断）", ip=address, prefix=24))
    return _deduplicate_interfaces(fallback)


def _interface_lines(
    interfaces: list[Interface], default_ip: str
) -> list[str]:
    lines: list[str] = []
    for index, interface in enumerate(interfaces, start=1):
        recommended = "  <- 系统默认出口" if interface.ip == default_ip else ""
        lines.append(f"  [{index}] {interface.name}{recommended}")
        gateway = interface.gateway or "-"
        lines.append(
            f"      IP: {interface.ip}/{interface.prefix}    "
            f"网段: {interface.network}    网关: {gateway}"
        )
        if interface.description:
            lines.append(f"      型号: {interface.description}")
    return lines


def _find_interface(interfaces: list[Interface], selector: str) -> Interface:
    text = selector.strip()
    if not text:
        raise ScannerError("--interface 不能为空。")

    if text.isdigit():
        index = int(text)
        if 1 <= index <= len(interfaces):
            return interfaces[index - 1]
        raise ScannerError(f"网卡编号 {index} 超出范围（1-{len(interfaces)}）。")

    exact = [
        item
        for item in interfaces
        if item.name.casefold() == text.casefold() or item.ip == text
    ]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        raise ScannerError(f"网卡“{text}”对应多个地址，请改用编号或 IP 指定。")

    partial = [
        item
        for item in interfaces
        if text.casefold() in item.name.casefold()
        or text.casefold() in item.description.casefold()
    ]
    if len(partial) == 1:
        return partial[0]
    if len(partial) > 1:
        raise ScannerError(f"网卡“{text}”匹配到多个结果，请用 --list-interfaces 查看后指定编号。")

    raise ScannerError(f"找不到网卡“{text}”，请用 --list-interfaces 查看可用网卡。")


def choose_interface(
    interfaces: list[Interface], default_ip: str, selector: str | None
) -> Interface:
    if selector is not None:
        return _find_interface(interfaces, selector)

    if not interfaces:
        raise ScannerError(
            "未检测到可用的 IPv4 网卡。请确认网络已连接，或使用 "
            "--subnet 192.168.1.0/24 直接指定网段。"
        )
    if len(interfaces) == 1:
        return interfaces[0]

    with_gateway = [item for item in interfaces if item.gateway]
    if len(with_gateway) == 1:
        return with_gateway[0]

    default_index = 1
    for index, item in enumerate(interfaces, start=1):
        if item.ip == default_ip:
            default_index = index
            break

    if not sys.stdin.isatty():
        listing = "\n".join(_interface_lines(interfaces, default_ip))
        raise ScannerError(
            "检测到多个可用网卡，当前不是交互式终端，无法询问选择。\n"
            f"{listing}\n"
            "请添加 --interface 编号 或 --subnet CIDR 后重新运行。"
        )

    print("检测到多个可用网卡：")
    print("\n".join(_interface_lines(interfaces, default_ip)))
    print()
    while True:
        try:
            answer = input(
                f"请选择要探测的网卡 [1-{len(interfaces)}]"
                f"（直接回车选择 {default_index}）: "
            ).strip()
        except EOFError:
            print()
            raise ScannerError(
                "未读取到网卡选择。请在交互式终端运行，或使用 "
                "--interface 编号 / --subnet CIDR 指定。"
            ) from None
        if not answer:
            return interfaces[default_index - 1]
        if answer.isdigit():
            index = int(answer)
            if 1 <= index <= len(interfaces):
                return interfaces[index - 1]
        print("输入无效，请输入列表中的编号。")


# ---------------------------------------------------------------------------
# 单机探测
# ---------------------------------------------------------------------------

def _probe_ping(
    ip: str,
    timeout: float,
    cancel_event: threading.Event | None = None,
) -> tuple[bool, float | None]:
    """执行一次 ICMP ping，返回是否收到响应和延迟（毫秒）。"""
    if IS_WINDOWS:
        command = ["ping", "-n", "1", "-w", str(max(1, int(timeout * 1000))), ip]
    elif sys.platform == "darwin":
        command = [
            "ping",
            "-n",
            "-c",
            "1",
            "-W",
            str(max(1, int(timeout * 1000))),
            ip,
        ]
    else:
        command = [
            "ping",
            "-n",
            "-c",
            "1",
            "-W",
            str(max(1, math.ceil(timeout))),
            ip,
        ]

    try:
        completed = _run_command(
            command, timeout=timeout + 1.5, cancel_event=cancel_event
        )
    except (OSError, subprocess.TimeoutExpired):
        return False, None

    output = f"{completed.stdout or ''}\n{completed.stderr or ''}"
    # 有些系统在“目标不可达”时退出码仍可能为 0，用 TTL 判断更可靠。
    if not re.search(r"\bTTL[=:]\s*\d+", output, re.IGNORECASE):
        return False, None

    # 不依赖 “time/时间” 这类本地化标签，直接在含 TTL 的回复行中找毫秒数，
    # 这样即使系统输出编码与代码页不一致也能正确解析。
    latency: float | None = None
    for line in output.splitlines():
        if not re.search(r"\bTTL[=:]\s*\d+", line, re.IGNORECASE):
            continue
        match = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*ms\b", line, re.IGNORECASE)
        if match:
            try:
                latency = float(match.group(1))
            except ValueError:
                latency = None
        break
    return True, latency


def _probe_tcp(
    ip: str,
    ports: list[int],
    timeout: float,
    cancel_event: threading.Event | None = None,
) -> int | None:
    """依次尝试 TCP 端口，返回第一个可以连接的端口。"""
    for port in ports:
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelled()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((ip, port))
        except OSError:
            continue
        else:
            if cancel_event is not None and cancel_event.is_set():
                raise ScanCancelled()
            return port
        finally:
            sock.close()
    return None


def probe_host(
    ip: str,
    ports: list[int],
    ping_timeout: float,
    tcp_timeout: float,
    cancel_event: threading.Event | None = None,
) -> tuple[bool, float | None, int | None]:
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelled()
    ping_ok, latency = _probe_ping(ip, ping_timeout, cancel_event=cancel_event)
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelled()
    tcp_port = (
        _probe_tcp(ip, ports, tcp_timeout, cancel_event=cancel_event)
        if ports
        else None
    )
    return ping_ok, latency, tcp_port


# ---------------------------------------------------------------------------
# ARP 与主机名
# ---------------------------------------------------------------------------

def read_arp_table() -> dict[str, str]:
    """读取系统 ARP 缓存，返回 {IP: MAC}。"""
    commands: list[list[str]] = []
    if IS_WINDOWS:
        commands.append(["arp", "-a"])
    else:
        ip_command = shutil.which("ip")
        if ip_command:
            commands.append([ip_command, "neigh", "show"])
        commands.append(["arp", "-n"])

    for command in commands:
        try:
            completed = _run_command(command, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if completed.returncode != 0:
            continue
        output = completed.stdout or ""
        if not output.strip():
            continue

        table: dict[str, str] = {}
        for line in output.splitlines():
            ip_match = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
            mac_match = re.search(
                r"\b[0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5}\b", line
            )
            if not ip_match or not mac_match:
                continue
            try:
                address = ipaddress.ip_address(ip_match.group(1))
            except ValueError:
                continue
            if not isinstance(address, ipaddress.IPv4Address):
                continue
            mac = _normalise_mac(mac_match.group(0))
            if mac:
                table[str(address)] = mac
        if table:
            return table
    return {}


def resolve_hostnames(results: dict[str, HostResult], timeout: float) -> None:
    """可选的反向 DNS 查询。默认不开启，避免拖慢扫描。"""
    ips = [
        ip
        for ip, result in results.items()
        if result.online and not result.is_local
    ]
    if not ips:
        return

    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        workers = min(32, len(ips))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {
                executor.submit(socket.gethostbyaddr, ip): ip for ip in ips
            }
            for future in concurrent.futures.as_completed(futures):
                ip = futures[future]
                try:
                    hostname = future.result()[0]
                except (OSError, socket.herror, socket.gaierror):
                    continue
                except Exception:
                    continue
                if hostname:
                    results[ip].hostname = hostname
    finally:
        socket.setdefaulttimeout(old_timeout)


# ---------------------------------------------------------------------------
# 扫描主流程
# ---------------------------------------------------------------------------

def _progress_line(done: int, total: int, online: int) -> None:
    stream = sys.stderr
    if stream is None or not stream.isatty():
        return
    width = 26
    ratio = done / total if total else 1.0
    filled = int(width * ratio)
    bar = "#" * filled + "-" * (width - filled)
    stream.write(
        f"\r探测进度 [{bar}] {done}/{total}  已发现 {online} 台"
    )
    stream.flush()


def _clear_progress_line() -> None:
    stream = sys.stderr
    if stream is not None and stream.isatty():
        stream.write("\r" + " " * 80 + "\r")
        stream.flush()


def scan_hosts(
    hosts: list[str],
    local_ips: set[str],
    local_macs: dict[str, str],
    ports: list[int],
    ping_timeout: float,
    tcp_timeout: float,
    workers: int,
    resolve_dns: bool,
    progress_callback: Callable[[int, int, int], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, HostResult]:
    results: dict[str, HostResult] = {}
    for ip in hosts:
        results[ip] = HostResult(ip=ip, is_local=ip in local_ips)

    pending: list[str] = []
    for ip in hosts:
        result = results[ip]
        if result.is_local:
            result.online = True
            result.methods.append("本机")
            result.mac = local_macs.get(ip, "")
        else:
            pending.append(ip)

    online_count = sum(1 for result in results.values() if result.online)
    total = len(pending)
    done = 0
    emit = progress_callback or _progress_line
    if pending:
        emit(0, total, online_count)
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
        futures = {
            executor.submit(
                probe_host,
                ip,
                ports,
                ping_timeout,
                tcp_timeout,
                cancel_event,
            ): ip
            for ip in pending
        }
        try:
            for future in concurrent.futures.as_completed(futures):
                if cancel_event is not None and cancel_event.is_set():
                    raise ScanCancelled()
                ip = futures[future]
                try:
                    ping_ok, latency, tcp_port = future.result()
                except Exception:
                    ping_ok, latency, tcp_port = False, None, None
                result = results[ip]
                was_online = result.online
                if ping_ok:
                    result.online = True
                    if latency is not None:
                        result.latency_ms = latency
                    result.methods.append("ICMP")
                if tcp_port is not None:
                    result.online = True
                    result.methods.append(f"TCP/{tcp_port}")
                if result.online and not was_online:
                    online_count += 1
                done += 1
                emit(done, total, online_count)
        except ScanCancelled:
            for future in futures:
                future.cancel()
            # 等待正在执行的一小批任务结束，避免旧线程影响下一次扫描。
            executor.shutdown(wait=True, cancel_futures=True)
            raise
        except BaseException:
            # Ctrl+C 时取消尚未开始的任务，避免大网段还要等所有队列跑完。
            for future in futures:
                future.cancel()
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        else:
            executor.shutdown(wait=True)
        finally:
            if progress_callback is None:
                _clear_progress_line()

    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelled()

    # ARP 缓存：既能补充 MAC，也能发现只响应 ARP 的主机。
    arp_table = read_arp_table()
    for ip, mac in arp_table.items():
        result = results.get(ip)
        if result is None:
            continue
        if mac and not result.mac:
            result.mac = mac
        if not result.online:
            result.online = True
            result.methods.append("ARP 缓存")

    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelled()

    if resolve_dns:
        resolve_hostnames(results, timeout=min(1.0, max(0.2, ping_timeout)))

    return results


# ---------------------------------------------------------------------------
# 结果渲染与保存
# ---------------------------------------------------------------------------

def _display_width(text: str) -> int:
    width = 0
    for char in text:
        if unicodedata.combining(char):
            continue
        width += 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
    return width


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _display_width(text))


def _table_lines(headers: list[str], rows: list[list[str]]) -> list[str]:
    if not rows:
        return ["  （无）"]
    widths = [
        max(_display_width(headers[i]), *(_display_width(row[i]) for row in rows))
        for i in range(len(headers))
    ]
    lines = [
        "  " + "  ".join(_pad(headers[i], widths[i]) for i in range(len(headers))),
        "  " + "  ".join("-" * width for width in widths),
    ]
    for row in rows:
        lines.append(
            "  " + "  ".join(_pad(row[i], widths[i]) for i in range(len(headers)))
        )
    return lines


def _format_latency(result: HostResult) -> str:
    if result.is_local:
        return "-"
    if result.latency_ms is None:
        return "-"
    value = result.latency_ms
    if value < 1:
        return f"{value:g} ms"
    if float(value).is_integer():
        return f"{int(value)} ms"
    return f"{value:.1f} ms"


def online_rows(
    results: dict[str, HostResult], online: list[str], include_hostname: bool
) -> list[list[str]]:
    rows: list[list[str]] = []
    for ip in online:
        result = results[ip]
        methods = " / ".join(result.methods) or "-"
        row = [
            ip,
            _format_latency(result),
            result.mac or "-",
            methods,
        ]
        if include_hostname:
            row.append(result.hostname or "-")
        rows.append(row)
    return rows


def online_headers(include_hostname: bool) -> list[str]:
    headers = ["IP 地址", "延迟", "MAC 地址", "探测方式"]
    if include_hostname:
        headers.append("主机名")
    return headers


def scan_method_text(meta: ScanMeta) -> str:
    if meta.ports:
        port_text = ",".join(str(port) for port in meta.ports)
        return f"ICMP ping + TCP 端口 {port_text} + ARP 缓存"
    return "ICMP ping + ARP 缓存（TCP 探测已关闭）"


def meta_lines(meta: ScanMeta, *, include_elapsed: bool = True) -> list[str]:
    lines = [
        f"网卡      : {meta.interface_name}",
        f"本机地址  : {meta.local_ip_text}",
        f"探测网段  : {meta.network}",
        f"探测方式  : {scan_method_text(meta)}",
        f"超时/并发 : ping {meta.ping_timeout:g}s，TCP {meta.tcp_timeout:g}s，"
        f"{meta.workers} 个并发",
        f"开始时间  : {meta.started_at.strftime('%Y-%m-%d %H:%M:%S')}",
    ]
    if include_elapsed:
        lines.append(f"扫描耗时  : {meta.elapsed_seconds:.1f} 秒")
    return lines


def note_lines() -> list[str]:
    return [
        "说明：",
        "  1. “疑似未使用”仅表示本次未通过 ICMP、TCP 或 ARP 发现响应，不代表地址一定空闲。",
        "  2. 部分设备会禁用 ICMP 和常见端口，ARP 缓存也可能有短暂残留；分配前请在 DHCP",
        "     服务器、交换机或路由器上再次确认，并避开 DHCP 地址池、静态保留地址和网关。",
        "  3. 网络地址、广播地址已自动排除；本机地址若在扫描范围内，始终显示为在线。",
        "  4. 本工具只做只读连通性探测，不修改本机或局域网配置。",
    ]


def result_sections(
    results: dict[str, HostResult],
    online: list[str],
    unused: list[str],
    include_hostname: bool,
) -> str:
    lines: list[str] = []
    local_online = sum(1 for ip in online if results[ip].is_local)
    title = f"一、在线 IP（{len(online)} 个"
    if local_online:
        title += f"，含本机 {local_online} 个"
    title += "）"
    lines.append(title)
    lines.extend(
        _table_lines(
            online_headers(include_hostname),
            online_rows(results, online, include_hostname),
        )
    )
    lines.append("")
    lines.append(
        f"二、疑似未使用 IP（未发现响应，可尝试分配，共 {len(unused)} 个）"
    )
    if unused:
        for ip in unused:
            lines.append(f"  {ip}")
    else:
        lines.append("  （无）")
    lines.append("")
    lines.extend(note_lines())
    return "\n".join(lines)


def render_report(
    meta: ScanMeta,
    results: dict[str, HostResult],
    online: list[str],
    unused: list[str],
    include_hostname: bool,
) -> str:
    return "\n".join(
        [
            *meta_lines(meta),
            "",
            result_sections(results, online, unused, include_hostname),
        ]
    )


def save_reports(
    meta: ScanMeta,
    results: dict[str, HostResult],
    online: list[str],
    unused: list[str],
    include_hostname: bool,
    report_text: str,
    output_dir: Path,
) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = meta.started_at.strftime("%Y%m%d_%H%M%S")
    network_slug = str(meta.network).replace("/", "_")
    base_name = f"lan_scan_{network_slug}_{stamp}"
    csv_path = output_dir / f"{base_name}.csv"
    txt_path = output_dir / f"{base_name}.txt"

    headers = ["IP 地址", "状态", "是否本机", "延迟(ms)", "MAC 地址", "探测方式", "主机名"]
    with csv_path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(headers)
        for ip in online + unused:
            result = results[ip]
            status = "在线" if result.online else "疑似未使用（未响应，可尝试分配）"
            latency = ""
            if result.latency_ms is not None and not result.is_local:
                latency = f"{result.latency_ms:g}"
            writer.writerow(
                [
                    ip,
                    status,
                    "是" if result.is_local else "否",
                    latency,
                    result.mac,
                    " / ".join(result.methods),
                    result.hostname,
                ]
            )

    header = "局域网 IP 探测报告"
    txt_path.write_text(
        f"{header}\n{'=' * 68}\n{report_text}\n",
        encoding="utf-8-sig",
    )
    return csv_path, txt_path


# ---------------------------------------------------------------------------
# 命令行
# ---------------------------------------------------------------------------

def parse_ports(value: str) -> list[int]:
    text = value.strip()
    if not text:
        return []
    ports: list[int] = []
    seen: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            port = int(part)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(
                f"端口“{part}”不是整数。请使用逗号分隔，例如 80,443,445。"
            ) from exc
        if not 1 <= port <= 65535:
            raise argparse.ArgumentTypeError(f"端口 {port} 超出范围（1-65535）。")
        if port not in seen:
            seen.add(port)
            ports.append(port)
    return ports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lan_ip_scanner.py",
        description=(
            "局域网 IP 探测工具：发现网段内的在线 IP，并列出本次探测中"
            "未发现响应的地址，供分配 IP 时参考。"
        ),
        epilog=(
            "示例：\n"
            "  python lan_ip_scanner.py\n"
            "  python lan_ip_scanner.py --list-interfaces\n"
            "  python lan_ip_scanner.py --subnet 192.168.1.0/24\n"
            "  python lan_ip_scanner.py --subnet 192.168.1.0/24 --ports 80,443,445\n"
            "  python lan_ip_scanner.py --interface 1 --resolve\n"
            "  python lan_ip_scanner.py --subnet 192.168.1.0/24 --no-save\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--subnet",
        metavar="CIDR",
        help="直接指定要探测的 IPv4 网段，例如 192.168.1.0/24",
    )
    parser.add_argument(
        "--interface",
        metavar="编号/名称/IP",
        help="指定网卡，可用 --list-interfaces 查看（与 --subnet 二选一）",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="列出所有可用 IPv4 网卡后退出",
    )
    parser.add_argument(
        "--ports",
        type=parse_ports,
        default=parse_ports(DEFAULT_PORTS),
        metavar="端口列表",
        help=(
            "TCP 探测端口，逗号分隔；传空字符串可关闭。"
            f"默认 {DEFAULT_PORTS}"
        ),
    )
    parser.add_argument(
        "--no-tcp",
        action="store_true",
        help="关闭 TCP 端口探测，仅使用 ICMP 和 ARP",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0.8,
        metavar="秒",
        help="每个地址的 ping 超时秒数，默认 0.8",
    )
    parser.add_argument(
        "--tcp-timeout",
        type=float,
        default=0.25,
        metavar="秒",
        help="TCP 单端口连接超时秒数，默认 0.25",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=64,
        metavar="数量",
        help="并发探测线程数，默认 64",
    )
    parser.add_argument(
        "--resolve",
        action="store_true",
        help="对在线 IP 做反向 DNS 查询（可能较慢）",
    )
    parser.add_argument(
        "--max-hosts",
        type=int,
        default=8192,
        metavar="数量",
        help="允许的最大扫描地址数，默认 8192（/19 及更小网段可扫）",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=REPORTS_DIR,
        metavar="目录",
        help=f"报告保存目录，默认 {REPORTS_DIR}",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="只在屏幕输出，不保存 CSV/TXT 报告",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


def _validate_args(args: argparse.Namespace) -> None:
    if args.interface is not None and args.subnet is not None:
        raise ScannerError("--interface 和 --subnet 只能同时使用一个。")
    if not 0.05 <= args.timeout <= 30:
        raise ScannerError("--timeout 应在 0.05 到 30 秒之间。")
    if not 0.05 <= args.tcp_timeout <= 10:
        raise ScannerError("--tcp-timeout 应在 0.05 到 10 秒之间。")
    if not 1 <= args.workers <= 512:
        raise ScannerError("--workers 应在 1 到 512 之间。")
    if args.max_hosts < 1:
        raise ScannerError("--max-hosts 必须大于 0。")


def _host_count(network: ipaddress.IPv4Network) -> int:
    if network.prefixlen <= 30:
        return network.num_addresses - 2
    return network.num_addresses


def _scan_target(
    args: argparse.Namespace,
    interfaces: list[Interface],
    default_ip: str,
) -> tuple[ipaddress.IPv4Network, Interface | None]:
    if args.subnet is not None:
        subnet_text = args.subnet.strip()
        if "/" not in subnet_text:
            raise ScannerError("--subnet 需要使用 CIDR 格式，例如 192.168.1.0/24。")
        try:
            network = ipaddress.ip_network(subnet_text, strict=False)
        except ValueError as exc:
            raise ScannerError(f"网段格式不正确：{subnet_text}（示例：192.168.1.0/24）") from exc
        if network.version != 4:
            raise ScannerError("当前只支持 IPv4 网段。")
        if network.prefixlen < 8:
            raise ScannerError("网段过大，请指定 /8 或更小的范围。")
        count = _host_count(network)
        if count > args.max_hosts:
            raise ScannerError(
                f"网段 {network} 包含 {count} 个可探测地址，超过 --max-hosts="
                f"{args.max_hosts}。请缩小网段，或确认后调大 --max-hosts。"
            )
        if not network.is_private:
            print(
                "[提示] 该网段不是 RFC1918 私有网段，请确认它确实是你的局域网。",
                file=sys.stderr,
            )
        return network, None

    interface = choose_interface(interfaces, default_ip, args.interface)
    network = interface.network
    count = _host_count(network)
    if count > args.max_hosts:
        raise ScannerError(
            f"网卡 {interface.name} 所在网段 {network} 包含 {count} 个地址，"
            f"超过 --max-hosts={args.max_hosts}。请用 --subnet 缩小范围，或调大上限。"
        )
    return network, interface


def _local_ip_text(
    network: ipaddress.IPv4Network,
    interface: Interface | None,
    interfaces: list[Interface],
) -> str:
    if interface is not None:
        return interface.cidr
    local_in_scope = [
        item for item in interfaces if ipaddress.ip_address(item.ip) in network
    ]
    if local_in_scope:
        return "，".join(f"{item.ip}/{item.prefix}" for item in local_in_scope)
    return "本网段内未发现本机地址"


def _linked_interface_warning(
    network: ipaddress.IPv4Network, interfaces: list[Interface]
) -> str | None:
    if not interfaces:
        return None
    for item in interfaces:
        if network.overlaps(item.network):
            return None
    return (
        "[提示] 目标网段不在本机任何直连网卡上，探测可能经过路由；"
        "在线/空闲判断的可靠性会降低。"
    )


def run(args: argparse.Namespace) -> int:
    _validate_args(args)
    started_at = datetime.now()
    interfaces = discover_interfaces()
    default_ip = _default_route_ip()

    if args.list_interfaces:
        if not interfaces:
            print("未检测到可用的 IPv4 网卡。")
            return 0
        print("可用 IPv4 网卡：")
        print("\n".join(_interface_lines(interfaces, default_ip)))
        return 0

    network, interface = _scan_target(args, interfaces, default_ip)
    warning = _linked_interface_warning(network, interfaces)
    if warning:
        print(warning, file=sys.stderr)

    if args.no_tcp:
        ports: list[int] = []
    else:
        ports = list(args.ports)

    local_ips = {item.ip for item in interfaces}
    if default_ip:
        local_ips.add(default_ip)
    local_macs: dict[str, str] = {}
    for item in interfaces:
        if item.mac and item.ip not in local_macs:
            local_macs[item.ip] = item.mac

    hosts = [str(address) for address in network.hosts()]
    interface_name = (
        interface.name
        if interface is not None
        else "由 --subnet 指定（自动识别本机地址）"
    )
    local_text = _local_ip_text(network, interface, interfaces)

    meta = ScanMeta(
        network=network,
        interface_name=interface_name,
        local_ip_text=local_text,
        ports=ports,
        ping_timeout=args.timeout,
        tcp_timeout=args.tcp_timeout,
        workers=args.workers,
        started_at=started_at,
    )

    print("=" * 68)
    print(f"局域网 IP 探测工具 v{VERSION}")
    print("=" * 68)
    print("\n".join(meta_lines(meta, include_elapsed=False)))
    print()
    if len(hosts) > 1024:
        print(
            f"[提示] 本次将探测 {len(hosts)} 个地址，耗时可能较长；"
            "如只需排查常见 /24 网段，可用 --subnet 缩小范围。",
            file=sys.stderr,
        )
    print(f"正在探测 {len(hosts)} 个地址，请稍候...", flush=True)
    scan_started = time.monotonic()

    results = scan_hosts(
        hosts=hosts,
        local_ips=local_ips,
        local_macs=local_macs,
        ports=ports,
        ping_timeout=args.timeout,
        tcp_timeout=args.tcp_timeout,
        workers=args.workers,
        resolve_dns=args.resolve,
    )
    meta.elapsed_seconds = time.monotonic() - scan_started
    online = [ip for ip in hosts if results[ip].online]
    unused = [ip for ip in hosts if not results[ip].online]

    print(f"探测完成，用时 {meta.elapsed_seconds:.1f} 秒。")
    print()
    print(result_sections(results, online, unused, args.resolve))

    if not args.no_save:
        report_text = render_report(meta, results, online, unused, args.resolve)
        try:
            csv_path, txt_path = save_reports(
                meta=meta,
                results=results,
                online=online,
                unused=unused,
                include_hostname=args.resolve,
                report_text=report_text,
                output_dir=args.output_dir,
            )
        except OSError as exc:
            raise ScannerError(f"报告保存失败：{exc}") from exc
        print()
        print("报告已保存：")
        print(f"  CSV: {csv_path}")
        print(f"  TXT: {txt_path}")
    else:
        print()
        print("已按 --no-save 跳过保存报告。")

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except ScannerError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
