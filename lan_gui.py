#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""局域网 IP 探测工具（Tkinter 图形界面）。

双击 exe 后无需命令行即可使用：
- 自动读取网卡和默认出口；
- 点击“开始扫描”列出在线设备与疑似未使用 IP；
- 扫描完成后自动保存 CSV / TXT 报告。

实际探测逻辑复用 lan_ip_scanner.py。
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
import queue
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk

import lan_ip_scanner as backend


APP_TITLE = "局域网 IP 探测工具"
APP_VERSION = backend.VERSION
MAX_HOSTS = 8192
LARGE_SCAN_THRESHOLD = 1024
FALLBACK_REPORT_DIR = Path.home() / "Documents" / "局域网IP探测报告"

# 配色
BG = "#F2F6FB"
CARD = "#FFFFFF"
NAVY = "#0B2340"
NAVY_SOFT = "#143C61"
TEXT = "#1F2937"
MUTED = "#64748B"
BORDER = "#DCE6F2"
BLUE = "#2563EB"
BLUE_HOVER = "#1D4ED8"
BLUE_DISABLED = "#AFC0D8"
GREEN = "#059669"
GREEN_SOFT = "#E8F7F1"
INDIGO = "#4F46E5"
INDIGO_SOFT = "#EEF0FF"
SLATE = "#64748B"
SLATE_SOFT = "#F1F5F9"
AMBER = "#B45309"
AMBER_SOFT = "#FFF6E5"
RED = "#B91C1C"
RED_SOFT = "#FEE2E2"


def _asset_path(name: str) -> Path:
    """兼容源码运行和 PyInstaller onefile 运行的资源路径。"""
    if getattr(sys, "frozen", False):
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    else:
        base = Path(__file__).resolve().parent
    return base / "assets" / name


def _enable_dpi_awareness() -> None:
    """让 Tk 界面在高 DPI 屏幕上保持清晰。"""
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


class LanScannerApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_TITLE} v{APP_VERSION}")
        self.configure(bg=BG)

        # 按系统 DPI 缩放像素尺寸；字体本身由 Tk 按 point 缩放。
        try:
            self.ui_scale = max(1.0, min(2.5, self.winfo_fpixels("1i") / 96.0))
        except tk.TclError:
            self.ui_scale = 1.0
        self.font_family = self._pick_font_family()

        self.interfaces: list[backend.Interface] = []
        self.interface_by_label: dict[str, backend.Interface] = {}
        self.default_ip = ""
        self.loading_interfaces = True
        self.scanning = False
        self._closing = False

        self.event_queue: queue.Queue[tuple[object, ...]] = queue.Queue()
        self.cancel_event = threading.Event()
        # 与界面构建并行读取网卡，窗口出现时网卡列表通常已经就绪。
        threading.Thread(target=self._load_interfaces_worker, daemon=True).start()

        self.results: dict[str, backend.HostResult] = {}
        self.online_ips: list[str] = []
        self.unused_ips: list[str] = []
        self.last_report_dir: Path | None = None
        self.last_report_paths: tuple[Path, Path] | None = None

        # 绑定变量
        self.interface_var = tk.StringVar()
        self.custom_var = tk.BooleanVar(value=False)
        self.cidr_var = tk.StringVar()
        # 轻量默认：只做 ICMP + ARP，需要时再勾选 TCP 端口探测。
        self.tcp_var = tk.BooleanVar(value=False)
        self.ports_var = tk.StringVar(value=backend.DEFAULT_PORTS)
        self.timeout_var = tk.StringVar(value="0.8")
        self.workers_var = tk.StringVar(value="64")

        self.online_card_var = tk.StringVar(value="—")
        self.unused_card_var = tk.StringVar(value="—")
        self.scanned_card_var = tk.StringVar(value="—")
        self.elapsed_card_var = tk.StringVar(value="—")
        self.status_var = tk.StringVar(value="正在读取网卡信息...")

        self._style = ttk.Style(self)
        self._setup_style()
        self._load_window_icon()
        self._build_ui()
        self._bind_events()
        self._center_window()
        self._update_controls()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.report_callback_exception = self._handle_tk_exception
        # 成功读取的结果可以在窗口显示前直接应用；错误提示仍留到主循环。
        self._apply_pending_interfaces()
        self.after(0, self._poll_queue)

    # ------------------------------------------------------------------
    # 样式与窗口
    # ------------------------------------------------------------------
    def _pick_font_family(self) -> str:
        try:
            families = set(tkfont.families(self))
        except tk.TclError:
            families = set()
        for candidate in (
            "Microsoft YaHei UI",
            "Microsoft YaHei",
            "微软雅黑",
            "Segoe UI",
            "Arial",
        ):
            if candidate in families:
                return candidate
        return "TkDefaultFont"

    def _px(self, value: float) -> int:
        return max(1, int(round(value * self.ui_scale)))

    def _font(self, size: int, weight: str = "normal") -> tuple[str, int, str]:
        font = (self.font_family, size)
        if weight != "normal":
            font = (self.font_family, size, weight)
        return font

    def _setup_style(self) -> None:
        style = self._style
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        base = self._font(10)
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=TEXT, font=base)
        style.configure("TButton", font=self._font(10, "bold"), borderwidth=0, focuscolor=CARD)

        # 白色卡片内的控件
        style.configure(
            "Card.TCheckbutton",
            background=CARD,
            foreground=TEXT,
            font=base,
            focuscolor=CARD,
            padding=(0, self._px(2)),
        )
        style.map(
            "Card.TCheckbutton",
            background=[("active", CARD)],
            foreground=[("disabled", "#9CA3AF")],
        )
        style.configure(
            "CardMuted.TLabel",
            background=CARD,
            foreground=MUTED,
            font=self._font(9),
        )
        style.configure(
            "CardLabel.TLabel",
            background=CARD,
            foreground=TEXT,
            font=base,
        )
        style.configure(
            "Field.TEntry",
            fieldbackground=CARD,
            foreground=TEXT,
            insertcolor=NAVY,
            bordercolor=BORDER,
            lightcolor=BORDER,
            darkcolor=BORDER,
            padding=(self._px(7), self._px(5)),
            font=base,
        )
        style.map(
            "Field.TEntry",
            fieldbackground=[("disabled", "#F4F7FB")],
            foreground=[("disabled", "#94A3B8")],
        )
        style.configure(
            "Field.TCombobox",
            fieldbackground=CARD,
            background=CARD,
            foreground=TEXT,
            arrowcolor=NAVY,
            bordercolor=BORDER,
            lightcolor=BORDER,
            darkcolor=BORDER,
            padding=(self._px(7), self._px(4)),
            font=base,
        )
        style.map(
            "Field.TCombobox",
            fieldbackground=[("readonly", CARD), ("disabled", "#F4F7FB")],
            foreground=[("disabled", "#94A3B8")],
            selectbackground=[("readonly", CARD)],
            selectforeground=[("readonly", TEXT)],
        )
        style.configure(
            "Field.TSpinbox",
            fieldbackground=CARD,
            background=CARD,
            foreground=TEXT,
            arrowcolor=NAVY,
            bordercolor=BORDER,
            lightcolor=BORDER,
            darkcolor=BORDER,
            padding=(self._px(5), self._px(4)),
            font=base,
        )
        style.map(
            "Field.TSpinbox",
            fieldbackground=[("disabled", "#F4F7FB")],
            foreground=[("disabled", "#94A3B8")],
        )

        # 按钮
        button_pad = (self._px(15), self._px(7))
        style.configure(
            "Primary.TButton",
            background=BLUE,
            foreground="#FFFFFF",
            font=self._font(10, "bold"),
            padding=button_pad,
            borderwidth=0,
            focuscolor=BLUE,
        )
        style.map(
            "Primary.TButton",
            background=[
                ("disabled", BLUE_DISABLED),
                ("pressed", "#1E40AF"),
                ("active", BLUE_HOVER),
            ],
            foreground=[("disabled", "#F5F8FD")],
        )
        style.configure(
            "Secondary.TButton",
            background="#E8EFF8",
            foreground=NAVY,
            font=self._font(10, "bold"),
            padding=button_pad,
            borderwidth=0,
            focuscolor="#E8EFF8",
        )
        style.map(
            "Secondary.TButton",
            background=[
                ("disabled", "#F1F5F9"),
                ("pressed", "#CBDCEE"),
                ("active", "#DCE8F5"),
            ],
            foreground=[("disabled", "#A0AEBD")],
        )
        style.configure(
            "Stop.TButton",
            background=RED_SOFT,
            foreground=RED,
            font=self._font(10, "bold"),
            padding=button_pad,
            borderwidth=0,
            focuscolor=RED_SOFT,
        )
        style.map(
            "Stop.TButton",
            background=[
                ("disabled", "#F3F4F6"),
                ("pressed", "#FECACA"),
                ("active", "#FECACA"),
            ],
            foreground=[("disabled", "#A8A8A8")],
        )

        # 结果表格
        style.configure(
            "Treeview",
            background=CARD,
            fieldbackground=CARD,
            foreground=TEXT,
            font=base,
            rowheight=self._px(30),
            borderwidth=0,
            relief="flat",
        )
        style.map(
            "Treeview",
            background=[("selected", "#DBEAFE")],
            foreground=[("selected", NAVY)],
        )
        style.configure(
            "Treeview.Heading",
            background="#EDF3FB",
            foreground="#27435F",
            font=self._font(10, "bold"),
            padding=(self._px(8), self._px(7)),
            relief="flat",
            borderwidth=0,
        )
        style.map("Treeview.Heading", background=[("active", "#E2ECF8")])
        style.configure(
            "Scan.Horizontal.TProgressbar",
            background=BLUE,
            troughcolor="#E2EAF5",
            bordercolor="#E2EAF5",
            lightcolor=BLUE,
            darkcolor=BLUE,
        )
        style.configure("TPanedwindow", background=BG)
        style.configure(
            "Vertical.TScrollbar",
            background="#CAD8E8",
            troughcolor="#F1F5FA",
            bordercolor="#F1F5FA",
            arrowcolor=NAVY,
        )

        # Combobox 下拉列表颜色
        self.option_add("*TCombobox*Listbox.font", base)
        self.option_add("*TCombobox*Listbox.background", CARD)
        self.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.option_add("*TCombobox*Listbox.selectBackground", "#DBEAFE")
        self.option_add("*TCombobox*Listbox.selectForeground", NAVY)

    def _load_window_icon(self) -> None:
        ico = _asset_path("app_icon.ico")
        try:
            if ico.exists():
                self.iconbitmap(str(ico))
        except tk.TclError:
            pass
        try:
            png = _asset_path("app_icon.png")
            if png.exists():
                self._window_icon = tk.PhotoImage(file=str(png))
                self.iconphoto(True, self._window_icon)
        except tk.TclError:
            pass

    def _center_window(self) -> None:
        screen_w = self.winfo_screenwidth()
        screen_h = self.winfo_screenheight()
        # 预留任务栏、标题栏和窗口边框，避免底部控件被任务栏遮住；
        # 小屏幕或高缩放场景下也保证窗口本身不超出屏幕。
        available_w = max(1, screen_w - self._px(50))
        available_h = max(1, screen_h - self._px(150))
        width = max(self._px(760), min(self._px(1260), available_w))
        height = max(self._px(420), min(self._px(840), available_h))
        min_w = min(self._px(900), width)
        min_h = min(self._px(560), height)
        self.minsize(min_w, min_h)
        x = max(0, (screen_w - width) // 2)
        y = max(0, (screen_h - height) // 2 - self._px(20))
        self.geometry(f"{width}x{height}+{x}+{y}")

    # ------------------------------------------------------------------
    # 界面构建
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        self._build_header()

        self.content = tk.Frame(self, bg=BG)
        self.content.pack(fill=tk.BOTH, expand=True, padx=self._px(18), pady=(self._px(13), self._px(9)))
        self.content.columnconfigure(0, weight=1)
        self.content.rowconfigure(2, weight=1)

        self._build_settings_card()
        self._build_stat_cards()
        self._build_results_panels()
        self._build_action_bar()
        self._build_status_bar()

    def _build_header(self) -> None:
        header = tk.Frame(self, bg=NAVY)
        header.pack(fill=tk.X)

        inner = tk.Frame(header, bg=NAVY)
        inner.pack(fill=tk.X, padx=self._px(22), pady=self._px(12))

        logo_name = "logo_96.png" if self.ui_scale >= 1.35 else "logo_64.png"
        logo_path = _asset_path(logo_name)
        try:
            self.header_logo = tk.PhotoImage(file=str(logo_path))
            logo = tk.Label(inner, image=self.header_logo, bg=NAVY, bd=0)
            logo.pack(side=tk.LEFT, padx=(0, self._px(14)))
        except tk.TclError:
            self.header_logo = None

        text_frame = tk.Frame(inner, bg=NAVY)
        text_frame.pack(side=tk.LEFT, fill=tk.Y)
        tk.Label(
            text_frame,
            text=APP_TITLE,
            bg=NAVY,
            fg="#FFFFFF",
            font=self._font(20, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            text_frame,
            text="发现局域网在线设备  ·  筛选可用 IP  ·  一键生成报告",
            bg=NAVY,
            fg="#AFC6DF",
            font=self._font(10),
            anchor="w",
        ).pack(anchor="w", pady=(self._px(2), 0))

        badge = tk.Label(
            inner,
            text="只读探测  ·  无需管理员权限",
            bg=NAVY_SOFT,
            fg="#C2D9EF",
            font=self._font(9),
            padx=self._px(11),
            pady=self._px(5),
        )
        badge.pack(side=tk.RIGHT, padx=(self._px(12), 0))

        tk.Frame(self, bg=BLUE, height=self._px(3)).pack(fill=tk.X)

    def _build_settings_card(self) -> None:
        card = tk.Frame(
            self.content,
            bg=CARD,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        card.grid(row=0, column=0, sticky="ew")
        card.columnconfigure(0, weight=1)

        body = tk.Frame(card, bg=CARD)
        body.pack(fill=tk.X, padx=self._px(14), pady=self._px(10))
        body.columnconfigure(0, weight=1)

        title_row = tk.Frame(body, bg=CARD)
        title_row.grid(row=0, column=0, sticky="ew")
        tk.Frame(title_row, bg=BLUE, width=self._px(4), height=self._px(17)).pack(
            side=tk.LEFT, padx=(0, self._px(8))
        )
        tk.Label(
            title_row,
            text="扫描设置",
            bg=CARD,
            fg=NAVY,
            font=self._font(11, "bold"),
        ).pack(side=tk.LEFT)

        target_row = tk.Frame(body, bg=CARD)
        target_row.grid(row=1, column=0, sticky="ew", pady=(self._px(9), 0))
        target_row.columnconfigure(1, weight=1)

        ttk.Label(target_row, text="扫描网卡", style="CardLabel.TLabel").grid(
            row=0, column=0, sticky="w", padx=(0, self._px(8))
        )
        self.interface_combo = ttk.Combobox(
            target_row,
            textvariable=self.interface_var,
            style="Field.TCombobox",
            state="disabled",
        )
        self.interface_combo.grid(row=0, column=1, sticky="ew")

        self.refresh_btn = ttk.Button(
            target_row,
            text="刷新",
            command=self.load_interfaces,
            style="Secondary.TButton",
            width=5,
            cursor="hand2",
        )
        self.refresh_btn.grid(row=0, column=2, padx=(self._px(8), self._px(16)))

        self.custom_check = ttk.Checkbutton(
            target_row,
            text="自定义网段",
            variable=self.custom_var,
            command=self._on_custom_toggle,
            style="Card.TCheckbutton",
        )
        self.custom_check.grid(row=0, column=3, padx=(0, self._px(8)))

        self.cidr_entry = ttk.Entry(
            target_row,
            textvariable=self.cidr_var,
            style="Field.TEntry",
            width=19,
        )
        self.cidr_entry.grid(row=0, column=4, sticky="ew")

        options_row = tk.Frame(body, bg=CARD)
        options_row.grid(row=2, column=0, sticky="ew", pady=(self._px(10), 0))

        buttons_frame = tk.Frame(options_row, bg=CARD)
        buttons_frame.pack(side=tk.RIGHT)

        self.start_btn = ttk.Button(
            buttons_frame,
            text="开始扫描",
            command=self.start_scan,
            style="Primary.TButton",
            cursor="hand2",
        )
        self.start_btn.pack(side=tk.LEFT, padx=(0, self._px(8)))

        self.stop_btn = ttk.Button(
            buttons_frame,
            text="停止",
            command=self.stop_scan,
            style="Stop.TButton",
            cursor="hand2",
        )
        self.stop_btn.pack(side=tk.LEFT)

        options = tk.Frame(options_row, bg=CARD)
        options.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.tcp_check = ttk.Checkbutton(
            options,
            text="TCP 端口探测",
            variable=self.tcp_var,
            command=self._update_controls,
            style="Card.TCheckbutton",
        )
        self.tcp_check.pack(side=tk.LEFT)

        self.ports_entry = ttk.Entry(
            options,
            textvariable=self.ports_var,
            style="Field.TEntry",
            width=22,
        )
        self.ports_entry.pack(side=tk.LEFT, padx=(self._px(6), self._px(14)))

        ttk.Label(options, text="ping 超时", style="CardMuted.TLabel").pack(
            side=tk.LEFT, padx=(0, self._px(4))
        )
        self.timeout_spin = ttk.Spinbox(
            options,
            from_=0.2,
            to=5.0,
            increment=0.1,
            textvariable=self.timeout_var,
            width=5,
            style="Field.TSpinbox",
        )
        self.timeout_spin.pack(side=tk.LEFT)
        ttk.Label(options, text="秒", style="CardMuted.TLabel").pack(
            side=tk.LEFT, padx=(self._px(4), self._px(14))
        )

        ttk.Label(options, text="并发", style="CardMuted.TLabel").pack(
            side=tk.LEFT, padx=(0, self._px(4))
        )
        self.workers_spin = ttk.Spinbox(
            options,
            from_=1,
            to=512,
            increment=8,
            textvariable=self.workers_var,
            width=5,
            style="Field.TSpinbox",
        )
        self.workers_spin.pack(side=tk.LEFT)

    def _build_stat_cards(self) -> None:
        cards = tk.Frame(self.content, bg=BG)
        cards.grid(row=1, column=0, sticky="ew", pady=(self._px(11), 0))
        for index in range(4):
            cards.columnconfigure(index, weight=1)

        self._make_stat_card(
            cards, 0, "在线设备", self.online_card_var, GREEN, GREEN_SOFT
        )
        self._make_stat_card(
            cards, 1, "疑似未使用", self.unused_card_var, INDIGO, INDIGO_SOFT
        )
        self._make_stat_card(
            cards, 2, "网段地址", self.scanned_card_var, SLATE, SLATE_SOFT
        )
        self._make_stat_card(
            cards, 3, "耗时", self.elapsed_card_var, AMBER, AMBER_SOFT
        )

    def _make_stat_card(
        self,
        parent: tk.Frame,
        column: int,
        title: str,
        variable: tk.StringVar,
        accent: str,
        soft_color: str,
    ) -> None:
        card = tk.Frame(
            parent,
            bg=CARD,
            highlightbackground=BORDER,
            highlightthickness=1,
        )
        card.grid(
            row=0,
            column=column,
            sticky="nsew",
            padx=(0 if column == 0 else self._px(10), 0),
        )
        card.columnconfigure(1, weight=1)
        tk.Frame(card, bg=accent, width=self._px(4)).grid(
            row=0, column=0, sticky="ns"
        )
        inner = tk.Frame(card, bg=CARD)
        inner.grid(row=0, column=1, sticky="nsew", padx=self._px(12), pady=self._px(7))
        tk.Label(
            inner,
            text=title,
            bg=CARD,
            fg=MUTED,
            font=self._font(9),
            anchor="w",
        ).pack(anchor="w")
        value_row = tk.Frame(inner, bg=CARD)
        value_row.pack(anchor="w", pady=(self._px(1), 0))
        tk.Label(
            value_row,
            textvariable=variable,
            bg=CARD,
            fg=accent,
            font=self._font(20, "bold"),
            anchor="w",
        ).pack(side=tk.LEFT)

    def _build_results_panels(self) -> None:
        self.paned = ttk.Panedwindow(self.content, orient=tk.HORIZONTAL)
        self.paned.grid(row=2, column=0, sticky="nsew", pady=(self._px(11), 0))

        online_panel, self.online_tree, self.online_count_label = self._make_table_panel(
            title="在线设备",
            subtitle="本机 · ICMP · TCP · ARP",
            accent=GREEN,
            soft_color=GREEN_SOFT,
            columns=("ip", "latency", "mac", "method"),
        )
        unused_panel, self.unused_tree, self.unused_count_label = self._make_table_panel(
            title="疑似未使用 IP",
            subtitle="未发现响应，分配前请复核",
            accent=INDIGO,
            soft_color=INDIGO_SOFT,
            columns=("ip",),
        )

        self.paned.add(online_panel, weight=3)
        self.paned.add(unused_panel, weight=2)

        # 在线设备表格列
        self.online_tree.heading("ip", text="IP 地址", anchor="w")
        self.online_tree.heading("latency", text="延迟", anchor="center")
        self.online_tree.heading("mac", text="MAC 地址", anchor="w")
        self.online_tree.heading("method", text="探测方式", anchor="w")
        self.online_tree.column(
            "ip", width=self._px(132), minwidth=self._px(110), anchor="w", stretch=True
        )
        self.online_tree.column(
            "latency", width=self._px(72), minwidth=self._px(60), anchor="center", stretch=False
        )
        self.online_tree.column(
            "mac", width=self._px(155), minwidth=self._px(130), anchor="w", stretch=True
        )
        self.online_tree.column(
            "method", width=self._px(165), minwidth=self._px(120), anchor="w", stretch=True
        )

        # 未使用 IP 表格列
        self.unused_tree.heading("ip", text="IP 地址", anchor="w")
        self.unused_tree.column(
            "ip", width=self._px(180), minwidth=self._px(140), anchor="w", stretch=True
        )

        self.online_tree.tag_configure("local", foreground="#1D4ED8")
        self.online_tree.tag_configure("arp", foreground=AMBER)
        self.online_tree.tag_configure("odd", background="#F8FAFD")
        self.unused_tree.tag_configure("odd", background="#F8FAFD")

    def _make_table_panel(
        self,
        title: str,
        subtitle: str,
        accent: str,
        soft_color: str,
        columns: tuple[str, ...],
    ) -> tuple[tk.Frame, ttk.Treeview, tk.Label]:
        panel = tk.Frame(
            self.paned,
            bg=CARD,
            highlightbackground=BORDER,
            highlightthickness=1,
        )

        header = tk.Frame(panel, bg=CARD)
        header.pack(fill=tk.X, padx=self._px(12), pady=(self._px(9), self._px(7)))
        tk.Label(
            header,
            text="●",
            bg=CARD,
            fg=accent,
            font=self._font(10),
        ).pack(side=tk.LEFT)
        tk.Label(
            header,
            text=title,
            bg=CARD,
            fg=NAVY,
            font=self._font(11, "bold"),
        ).pack(side=tk.LEFT, padx=(self._px(6), self._px(7)))
        tk.Label(
            header,
            text=subtitle,
            bg=CARD,
            fg=MUTED,
            font=self._font(9),
        ).pack(side=tk.LEFT)

        count_label = tk.Label(
            header,
            text="0 个",
            bg=soft_color,
            fg=accent,
            font=self._font(9, "bold"),
            padx=self._px(8),
            pady=self._px(2),
        )
        count_label.pack(side=tk.RIGHT)

        tk.Frame(panel, bg=BORDER, height=1).pack(fill=tk.X)

        table_frame = tk.Frame(panel, bg=CARD)
        table_frame.pack(fill=tk.BOTH, expand=True, padx=self._px(8), pady=(self._px(6), self._px(8)))

        tree = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            style="Treeview",
            selectmode="browse",
        )
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=tree.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        tree.configure(yscrollcommand=scrollbar.set)
        return panel, tree, count_label

    def _build_action_bar(self) -> None:
        actions = tk.Frame(self.content, bg=BG)
        actions.grid(row=3, column=0, sticky="ew", pady=(self._px(8), 0))

        tk.Label(
            actions,
            text="注意：未响应不等于空闲，分配前请核对 DHCP 和静态保留。",
            bg=BG,
            fg=MUTED,
            font=self._font(9),
            anchor="w",
        ).pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.open_btn = ttk.Button(
            actions,
            text="打开报告目录",
            command=self.open_reports,
            style="Secondary.TButton",
            cursor="hand2",
        )
        self.open_btn.pack(side=tk.RIGHT)

        self.copy_btn = ttk.Button(
            actions,
            text="复制未使用 IP",
            command=self.copy_unused,
            style="Secondary.TButton",
            cursor="hand2",
        )
        self.copy_btn.pack(side=tk.RIGHT, padx=(0, self._px(8)))

    def _build_status_bar(self) -> None:
        status = tk.Frame(self.content, bg=BG)
        status.grid(row=4, column=0, sticky="ew", pady=(self._px(7), 0))

        self.progress = ttk.Progressbar(
            status,
            orient=tk.HORIZONTAL,
            mode="determinate",
            style="Scan.Horizontal.TProgressbar",
            length=self._px(220),
            maximum=100,
            value=0,
        )
        self.progress.pack(side=tk.RIGHT, padx=(self._px(14), 0))

        tk.Label(
            status,
            textvariable=self.status_var,
            bg=BG,
            fg=MUTED,
            font=self._font(9),
            anchor="w",
        ).pack(side=tk.LEFT, fill=tk.X, expand=True)

    # ------------------------------------------------------------------
    # 事件与网卡加载
    # ------------------------------------------------------------------
    def _bind_events(self) -> None:
        self.interface_combo.bind("<<ComboboxSelected>>", self._on_interface_change)
        self.cidr_entry.bind("<KeyRelease>", self._on_cidr_changed)
        self.online_tree.bind("<Double-1>", self._on_tree_double_click)
        self.unused_tree.bind("<Double-1>", self._on_tree_double_click)
        self.bind("<F5>", self._on_f5)
        self.bind("<Escape>", self._on_escape)
        self.bind("<Control-r>", self._on_refresh_shortcut)

    def _on_f5(self, _event: tk.Event) -> str:
        self.start_scan()
        return "break"

    def _on_escape(self, _event: tk.Event) -> str:
        if self.scanning:
            self.stop_scan()
            return "break"
        return ""

    def _on_refresh_shortcut(self, _event: tk.Event) -> str:
        self.load_interfaces()
        return "break"

    def _apply_pending_interfaces(self) -> None:
        """界面已建好且网卡线程已完成时，直接套用结果，避免首帧等待。"""
        try:
            event = self.event_queue.get_nowait()
        except queue.Empty:
            return
        if event and event[0] == "ifaces":
            self._handle_event(event)
        else:
            self.event_queue.put(event)

    def load_interfaces(self) -> None:
        if self.scanning:
            return
        if self.loading_interfaces:
            return
        self.loading_interfaces = True
        self._update_controls()
        self.set_status("正在读取网卡信息...")
        threading.Thread(target=self._load_interfaces_worker, daemon=True).start()

    def _load_interfaces_worker(self) -> None:
        try:
            interfaces = backend.discover_interfaces()
            default_ip = backend._default_route_ip()
        except Exception as exc:
            self.event_queue.put(("iface_error", str(exc)))
        else:
            self.event_queue.put(("ifaces", interfaces, default_ip))

    def _handle_interfaces(self, interfaces: list[backend.Interface], default_ip: str) -> None:
        previous = self._selected_interface()
        self.interfaces = interfaces
        self.default_ip = default_ip
        self.interface_by_label = {}
        labels: list[str] = []
        default_index = 0

        for index, interface in enumerate(interfaces):
            suffix = "  ·  默认出口" if interface.ip == default_ip else ""
            label = f"{interface.name}  ·  {interface.ip}/{interface.prefix}{suffix}"
            # 极少数情况下同一 name/ip/prefix 会重复，保证显示唯一。
            if label in self.interface_by_label:
                label = f"{label}  ·  #{index + 1}"
            self.interface_by_label[label] = interface
            labels.append(label)
            if interface.ip == default_ip:
                default_index = index

        self.loading_interfaces = False
        self.interface_combo.configure(values=labels)

        chosen_index: int | None = None
        if previous is not None:
            for index, interface in enumerate(interfaces):
                if (
                    interface.name == previous.name
                    and interface.ip == previous.ip
                    and interface.prefix == previous.prefix
                ):
                    chosen_index = index
                    break
        if chosen_index is None and labels:
            chosen_index = default_index
            if not (0 <= default_index < len(labels)):
                chosen_index = 0

        if labels and chosen_index is not None:
            self.interface_combo.current(chosen_index)
            if not self.custom_var.get():
                self.cidr_var.set(str(interfaces[chosen_index].network))
        else:
            self.interface_var.set("")
            self.custom_var.set(True)

        if labels:
            self.set_status(
                f"就绪：已检测到 {len(labels)} 个网卡，点击“开始扫描”或按 F5。"
            )
        else:
            self.set_status("未检测到可用网卡，请填写“自定义网段”后扫描。")
        self._update_controls()

    def _handle_iface_error(self, message: str) -> None:
        self.loading_interfaces = False
        self.interfaces = []
        self.interface_by_label = {}
        self.interface_combo.configure(values=[])
        self.interface_var.set("")
        self.custom_var.set(True)
        self._update_controls()
        self.set_status("读取网卡失败，已切换到自定义网段。")
        messagebox.showwarning(
            "读取网卡失败",
            f"未能读取网卡信息：\n{message}\n\n已切换到自定义网段模式，可继续填写 CIDR，例如 192.168.1.0/24。",
            parent=self,
        )

    def _selected_interface(self) -> backend.Interface | None:
        return self.interface_by_label.get(self.interface_var.get())

    def _on_interface_change(self, _event: tk.Event | None = None) -> None:
        if self.custom_var.get():
            return
        interface = self._selected_interface()
        if interface is not None:
            self.cidr_var.set(str(interface.network))
            self._invalidate_results("网卡已切换，请重新扫描。")

    def _on_custom_toggle(self) -> None:
        interface = self._selected_interface()
        if self.custom_var.get():
            if not self.cidr_var.get().strip() and interface is not None:
                self.cidr_var.set(str(interface.network))
        else:
            if interface is not None:
                self.cidr_var.set(str(interface.network))
        self._invalidate_results("扫描方式已更改，请重新扫描。")
        self._update_controls()

    def _on_cidr_changed(self, _event: tk.Event | None = None) -> None:
        if self.custom_var.get():
            self._invalidate_results("网段已修改，请重新扫描。")

    def _invalidate_results(self, message: str) -> None:
        """目标网段变化后清空旧结果，避免把旧结果误当成新网段的结果。"""
        if self.scanning:
            return
        if not self.results and not self.online_ips and not self.unused_ips:
            return
        self.results = {}
        self.online_ips = []
        self.unused_ips = []
        self.last_report_paths = None
        self._clear_tables()
        self.online_card_var.set("—")
        self.unused_card_var.set("—")
        self.scanned_card_var.set("—")
        self.elapsed_card_var.set("—")
        self.progress.configure(maximum=100, value=0)
        self.set_status(message)

    def _update_controls(self) -> None:
        busy = self.scanning or self.loading_interfaces
        custom = self.custom_var.get()
        has_interface = self._selected_interface() is not None

        if busy:
            self.interface_combo.configure(state="disabled")
            self.custom_check.state(["disabled"])
            self.cidr_entry.configure(state="disabled")
            self.refresh_btn.state(["disabled"])
            self.tcp_check.state(["disabled"])
            self.ports_entry.configure(state="disabled")
            self.timeout_spin.configure(state="disabled")
            self.workers_spin.configure(state="disabled")
            self.start_btn.state(["disabled"])
            if self.scanning:
                self.stop_btn.state(["!disabled"])
            else:
                self.stop_btn.state(["disabled"])
        else:
            self.interface_combo.configure(
                state="disabled" if custom or not self.interfaces else "readonly"
            )
            self.custom_check.state(["!disabled"])
            self.cidr_entry.configure(state="normal" if custom else "disabled")
            self.refresh_btn.state(["!disabled"])
            self.tcp_check.state(["!disabled"])
            self.ports_entry.configure(
                state="normal" if self.tcp_var.get() else "disabled"
            )
            self.timeout_spin.configure(state="normal")
            self.workers_spin.configure(state="normal")
            if custom or has_interface:
                self.start_btn.state(["!disabled"])
            else:
                self.start_btn.state(["disabled"])
            self.stop_btn.state(["disabled"])

        if self.unused_ips and not busy:
            self.copy_btn.state(["!disabled"])
        else:
            self.copy_btn.state(["disabled"])

    # ------------------------------------------------------------------
    # 扫描
    # ------------------------------------------------------------------
    def _parse_scan_parameters(self) -> tuple[list[int], float, int] | None:
        try:
            ping_timeout = float(self.timeout_var.get().strip())
        except ValueError:
            messagebox.showerror("参数错误", "ping 超时必须是数字，例如 0.8。", parent=self)
            return None
        if not 0.05 <= ping_timeout <= 5:
            messagebox.showerror("参数错误", "ping 超时应设置在 0.05 到 5 秒之间。", parent=self)
            return None

        try:
            workers = int(self.workers_var.get().strip())
        except ValueError:
            messagebox.showerror("参数错误", "并发数必须是整数，例如 64。", parent=self)
            return None
        if not 1 <= workers <= 512:
            messagebox.showerror("参数错误", "并发数应设置在 1 到 512 之间。", parent=self)
            return None

        if self.tcp_var.get():
            port_text = self.ports_var.get().strip()
            if not port_text:
                messagebox.showerror(
                    "参数错误",
                    "已勾选 TCP 端口探测，请输入端口，例如 80,443,445。",
                    parent=self,
                )
                return None
            try:
                ports = backend.parse_ports(port_text)
            except Exception as exc:
                messagebox.showerror("参数错误", str(exc), parent=self)
                return None
            if not ports:
                messagebox.showerror("参数错误", "请至少填写一个 TCP 端口。", parent=self)
                return None
        else:
            ports = []
        return ports, ping_timeout, workers

    def _parse_target(
        self,
    ) -> tuple[ipaddress.IPv4Network, backend.Interface | None] | None:
        interface: backend.Interface | None = None
        if self.custom_var.get():
            cidr_text = self.cidr_var.get().strip()
            if not cidr_text:
                messagebox.showwarning("缺少网段", "请填写自定义网段，例如 192.168.1.0/24。", parent=self)
                return None
            if "/" not in cidr_text:
                messagebox.showwarning("网段格式错误", "请使用 CIDR 格式，例如 192.168.1.0/24。", parent=self)
                return None
            try:
                network = ipaddress.ip_network(cidr_text, strict=False)
            except ValueError:
                messagebox.showwarning("网段格式错误", f"“{cidr_text}”不是有效的 IPv4 网段。", parent=self)
                return None
            if network.version != 4:
                messagebox.showwarning("网段格式错误", "当前只支持 IPv4 网段。", parent=self)
                return None
            if network.prefixlen < 8:
                messagebox.showwarning("网段过大", "请指定 /8 或更小的网段范围。", parent=self)
                return None
        else:
            interface = self._selected_interface()
            if interface is None:
                messagebox.showwarning("未选择网卡", "请先选择一个网卡，或勾选“自定义网段”。", parent=self)
                return None
            network = interface.network

        count = self._host_count(network)
        if count > MAX_HOSTS:
            messagebox.showerror(
                "网段过大",
                f"网段 {network} 包含 {count} 个地址，超过上限 {MAX_HOSTS}。\n"
                "请缩小网段，或改用更小的范围。",
                parent=self,
            )
            return None

        warnings: list[str] = []
        if not network.is_private:
            warnings.append("该网段不是 RFC1918 私有局域网段，请确认扫描已获得授权。")
        if self.interfaces and backend._linked_interface_warning(network, self.interfaces):
            warnings.append(
                "目标网段不在本机任何直连网卡上，扫描可能经过路由，结果可靠性会降低。"
            )
        if count > LARGE_SCAN_THRESHOLD:
            warnings.append(
                f"本次需要探测 {count} 个地址，预计耗时较长，可使用“停止”随时中止。"
            )
        if warnings:
            if not messagebox.askyesno(
                "确认扫描",
                "\n\n".join(warnings) + "\n\n是否继续？",
                parent=self,
            ):
                return None

        return network, interface

    def _host_count(self, network: ipaddress.IPv4Network) -> int:
        if network.prefixlen <= 30:
            return network.num_addresses - 2
        return network.num_addresses

    def start_scan(self) -> None:
        if self.scanning or self.loading_interfaces:
            return

        params = self._parse_scan_parameters()
        if params is None:
            return
        target = self._parse_target()
        if target is None:
            return
        network, interface = target
        ports, ping_timeout, workers = params

        count = self._host_count(network)
        hosts = [str(address) for address in network.hosts()]
        local_ips = {item.ip for item in self.interfaces}
        if self.default_ip:
            local_ips.add(self.default_ip)
        local_macs: dict[str, str] = {}
        for item in self.interfaces:
            if item.mac and item.ip not in local_macs:
                local_macs[item.ip] = item.mac

        self.scanning = True
        self.cancel_event = threading.Event()
        self.results = {}
        self.online_ips = []
        self.unused_ips = []
        self.last_report_paths = None
        self._clear_tables()
        self.online_count_label.configure(text="扫描中")
        self.unused_count_label.configure(text="—")
        self.online_card_var.set("0")
        self.unused_card_var.set("—")
        self.scanned_card_var.set(str(count))
        self.elapsed_card_var.set("—")
        self.progress.configure(maximum=max(1, count), value=0)
        self.set_status(f"正在扫描 {network}，共 {count} 个地址...")
        self._update_controls()

        args = (
            network,
            interface,
            list(self.interfaces),
            hosts,
            local_ips,
            local_macs,
            ports,
            ping_timeout,
            workers,
        )
        threading.Thread(
            target=self._scan_worker,
            args=args,
            daemon=True,
        ).start()

    def _scan_worker(
        self,
        network: ipaddress.IPv4Network,
        interface: backend.Interface | None,
        interfaces: list[backend.Interface],
        hosts: list[str],
        local_ips: set[str],
        local_macs: dict[str, str],
        ports: list[int],
        ping_timeout: float,
        workers: int,
    ) -> None:
        started_at = datetime.now()
        started = time.monotonic()
        last_progress = [0.0]

        def progress_callback(done: int, total: int, online: int) -> None:
            now = time.monotonic()
            if done in (0, total) or now - last_progress[0] >= 0.08:
                last_progress[0] = now
                self.event_queue.put(("progress", str(done), str(total), str(online)))

        try:
            results = backend.scan_hosts(
                hosts=hosts,
                local_ips=local_ips,
                local_macs=local_macs,
                ports=ports,
                ping_timeout=ping_timeout,
                tcp_timeout=0.25,
                workers=workers,
                resolve_dns=False,
                progress_callback=progress_callback,
                cancel_event=self.cancel_event,
            )
            if self.cancel_event.is_set():
                raise backend.ScanCancelled()

            online = [ip for ip in hosts if results[ip].online]
            unused = [ip for ip in hosts if not results[ip].online]
            elapsed = time.monotonic() - started
            meta = backend.ScanMeta(
                network=network,
                interface_name=interface.name if interface is not None else "自定义网段",
                local_ip_text=backend._local_ip_text(network, interface, interfaces),
                ports=ports,
                ping_timeout=ping_timeout,
                tcp_timeout=0.25,
                workers=workers,
                started_at=started_at,
                elapsed_seconds=elapsed,
            )
            report_text = backend.render_report(
                meta, results, online, unused, include_hostname=False
            )

            csv_path: Path | None = None
            txt_path: Path | None = None
            report_dir: Path | None = None
            save_error = ""
            report_note = ""
            try:
                csv_path, txt_path = backend.save_reports(
                    meta=meta,
                    results=results,
                    online=online,
                    unused=unused,
                    include_hostname=False,
                    report_text=report_text,
                    output_dir=backend.REPORTS_DIR,
                )
                report_dir = backend.REPORTS_DIR
            except OSError as first_error:
                try:
                    csv_path, txt_path = backend.save_reports(
                        meta=meta,
                        results=results,
                        online=online,
                        unused=unused,
                        include_hostname=False,
                        report_text=report_text,
                        output_dir=FALLBACK_REPORT_DIR,
                    )
                    report_dir = FALLBACK_REPORT_DIR
                    report_note = f"程序目录不可写，报告已改存到：{FALLBACK_REPORT_DIR}"
                except OSError:
                    save_error = str(first_error)

            self.event_queue.put(
                (
                    "done",
                    results,
                    online,
                    unused,
                    str(float(elapsed)),
                    str(csv_path) if csv_path else "",
                    str(txt_path) if txt_path else "",
                    str(report_dir) if report_dir else "",
                    save_error,
                    report_note,
                )
            )
        except backend.ScanCancelled:
            self.event_queue.put(("cancelled",))
        except Exception as exc:
            self.event_queue.put(("error", str(exc)))

    def stop_scan(self) -> None:
        if not self.scanning:
            return
        self.cancel_event.set()
        self.stop_btn.state(["disabled"])
        self.set_status("正在停止扫描，请稍候...")

    # ------------------------------------------------------------------
    # 事件循环与结果更新
    # ------------------------------------------------------------------
    def _poll_queue(self) -> None:
        if self._closing:
            return
        for _ in range(160):
            try:
                event = self.event_queue.get_nowait()
            except queue.Empty:
                break
            self._handle_event(event)
        if not self._closing:
            self.after(60, self._poll_queue)

    def _handle_event(self, event: tuple[object, ...]) -> None:
        kind = event[0]
        if kind == "ifaces":
            self._handle_interfaces(event[1], event[2])
        elif kind == "iface_error":
            self._handle_iface_error(event[1])
        elif kind == "progress":
            self._handle_progress(int(event[1]), int(event[2]), int(event[3]))
        elif kind == "done":
            self._handle_done(event)
        elif kind == "cancelled":
            self._handle_cancelled()
        elif kind == "error":
            self._handle_scan_error(event[1])
        else:
            pass

    def _handle_progress(self, done: int, total: int, online: int) -> None:
        if not self.scanning or self.cancel_event.is_set():
            return
        self.progress.configure(maximum=max(1, total), value=done)
        self.online_card_var.set(str(online))
        self.set_status(
            f"正在探测 {done} / {total}，已发现 {online} 台设备..."
        )

    def _clear_tables(self) -> None:
        self.online_tree.delete(*self.online_tree.get_children())
        self.unused_tree.delete(*self.unused_tree.get_children())
        self.online_count_label.configure(text="0 个")
        self.unused_count_label.configure(text="0 个")
        self.copy_btn.state(["disabled"])

    def _handle_done(self, event: tuple[object, ...]) -> None:
        (
            _,
            results,
            online,
            unused,
            elapsed_text,
            csv_text,
            txt_text,
            report_dir_text,
            save_error,
            report_note,
        ) = event
        self.results = results  # type: ignore[assignment]
        self.online_ips = online  # type: ignore[assignment]
        self.unused_ips = unused  # type: ignore[assignment]
        self.scanning = False
        self.last_report_paths = (
            (Path(csv_text), Path(txt_text))
            if csv_text and txt_text
            else None
        )
        self.last_report_dir = Path(report_dir_text) if report_dir_text else None

        self._populate_results()
        elapsed_value = float(elapsed_text)
        self.online_card_var.set(str(len(self.online_ips)))
        self.unused_card_var.set(str(len(self.unused_ips)))
        self.scanned_card_var.set(str(len(self.results)))
        self.elapsed_card_var.set(f"{elapsed_value:.1f} 秒")
        self.progress.configure(maximum=max(1, len(self.results)), value=len(self.results))
        self._update_controls()

        if save_error:
            self.set_status("扫描完成，但报告保存失败。")
            messagebox.showwarning(
                "报告保存失败",
                f"扫描结果已显示在界面中，但报告未能保存。\n\n{save_error}",
                parent=self,
            )
        elif report_note:
            self.set_status("扫描完成；报告已改存到“文档”目录。")
            messagebox.showinfo("报告已保存", report_note, parent=self)
        else:
            self.set_status(
                f"扫描完成：在线 {len(self.online_ips)} 台，疑似未使用 {len(self.unused_ips)} 个，"
                f"用时 {elapsed_value:.1f} 秒；报告已保存。"
            )

    def _populate_results(self) -> None:
        self._clear_tables()
        self.configure(cursor="watch")
        self.update_idletasks()
        try:
            for index, ip in enumerate(self.online_ips):
                result = self.results[ip]
                tags: list[str] = []
                if index % 2:
                    tags.append("odd")
                if result.is_local:
                    tags.append("local")
                elif "ARP 缓存" in result.methods:
                    tags.append("arp")
                self.online_tree.insert(
                    "",
                    "end",
                    values=(
                        ip,
                        backend._format_latency(result),
                        result.mac or "-",
                        " / ".join(result.methods) or "-",
                    ),
                    tags=tuple(tags),
                )
            for index, ip in enumerate(self.unused_ips):
                self.unused_tree.insert(
                    "",
                    "end",
                    values=(ip,),
                    tags=("odd",) if index % 2 else (),
                )
        finally:
            self.configure(cursor="")
        self.online_count_label.configure(text=f"{len(self.online_ips)} 台")
        self.unused_count_label.configure(text=f"{len(self.unused_ips)} 个")

    def _handle_cancelled(self) -> None:
        self.scanning = False
        self.results = {}
        self.online_ips = []
        self.unused_ips = []
        self._clear_tables()
        self.online_card_var.set("—")
        self.unused_card_var.set("—")
        self.scanned_card_var.set("—")
        self.elapsed_card_var.set("—")
        self.progress.configure(maximum=100, value=0)
        self._update_controls()
        self.set_status("扫描已停止，未显示结果。")

    def _handle_scan_error(self, message: str) -> None:
        self.scanning = False
        self._clear_tables()
        self.online_card_var.set("—")
        self.unused_card_var.set("—")
        self.scanned_card_var.set("—")
        self.elapsed_card_var.set("—")
        self.progress.configure(maximum=100, value=0)
        self._update_controls()
        self.set_status("扫描失败。")
        messagebox.showerror("扫描失败", message, parent=self)

    def _handle_tk_exception(self, exc_type, exc_value, _traceback) -> None:
        self.set_status("界面发生异常。")
        messagebox.showerror(
            "界面异常",
            f"{exc_type.__name__}: {exc_value}",
            parent=self,
        )

    # ------------------------------------------------------------------
    # 复制、打开报告、关闭
    # ------------------------------------------------------------------
    def _on_tree_double_click(self, event: tk.Event) -> None:
        tree = event.widget
        if not isinstance(tree, ttk.Treeview):
            return
        selection = tree.selection()
        if not selection:
            return
        values = tree.item(selection[0], "values")
        if not values:
            return
        ip = str(values[0])
        self._set_clipboard(ip)
        self.set_status(f"已复制 IP：{ip}")

    def _set_clipboard(self, text: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update_idletasks()

    def copy_unused(self) -> None:
        if self.scanning:
            return
        if not self.unused_ips:
            messagebox.showinfo("没有可复制内容", "本次扫描没有疑似未使用的 IP。", parent=self)
            return
        self._set_clipboard("\r\n".join(self.unused_ips))
        self.set_status(f"已复制 {len(self.unused_ips)} 个疑似未使用 IP。")

    def open_reports(self) -> None:
        directory = self.last_report_dir or backend.REPORTS_DIR
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            messagebox.showerror("打开失败", f"无法创建报告目录：\n{exc}", parent=self)
            return
        try:
            if hasattr(os, "startfile"):
                os.startfile(str(directory))  # type: ignore[attr-defined]
            else:
                import subprocess

                subprocess.Popen(["xdg-open", str(directory)])
        except OSError as exc:
            messagebox.showerror("打开失败", f"无法打开报告目录：\n{exc}", parent=self)

    def set_status(self, text: str) -> None:
        self.status_var.set(text)

    def _on_close(self) -> None:
        if self.scanning:
            if not messagebox.askyesno(
                "退出",
                "扫描仍在进行，确定要退出吗？",
                parent=self,
            ):
                return
            self.cancel_event.set()
        self._closing = True
        self.destroy()


def main() -> int:
    _enable_dpi_awareness()
    app = LanScannerApp()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
