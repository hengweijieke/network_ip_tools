<div align="center">
  <img src="assets/banner.png" alt="局域网 IP 探测工具 · LAN IP Sentinel" width="100%">
</div>

<h1 align="center">局域网 IP 探测工具</h1>

<p align="center"><strong>LAN IP SENTINEL</strong> · 深蓝之下，信号浮现。</p>

<p align="center">
  <a href="../../releases/latest"><img alt="Version 2.1.0" src="https://img.shields.io/badge/version-2.1.0-39C6FF?style=for-the-badge&labelColor=071524"></a>
  <img alt="Windows 10 / 11" src="https://img.shields.io/badge/Windows-10%20%7C%2011-38BDF8?style=for-the-badge&logo=windows11&logoColor=white&labelColor=071524">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white&labelColor=071524">
  <img alt="GUI: Tkinter" src="https://img.shields.io/badge/GUI-Tkinter-60A5FA?style=for-the-badge&labelColor=071524">
</p>

<p align="center">
  <a href="./局域网IP探测工具.exe"><img alt="Download single-file EXE" src="https://img.shields.io/badge/Download-%E5%8D%95%E6%96%87%E4%BB%B6%20EXE-42EAA6?style=for-the-badge&logo=windows&logoColor=white&labelColor=071524"></a>
  <a href="../../releases/latest"><img alt="Latest release" src="https://img.shields.io/badge/Releases-%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC-39C6FF?style=for-the-badge&labelColor=071524"></a>
</p>

> **深蓝之下，信号浮现。**  
> 一次轻点，看清局域网里在线的设备，也看清那些暂时沉默的地址。

**LAN IP Sentinel** 是一个为 Windows 10 / 11 打造的单文件局域网 IP 探测工具。它把 Windows 原生网卡识别、ICMP、ARP 缓存和可选 TCP 端口探测收进一个 Tkinter GUI：扫描完成后，在线设备与疑似未使用的 IPv4 地址一目了然，并自动生成 CSV / TXT 报告。

> **EN** · LAN IP Sentinel is a lightweight, single-file Windows GUI for discovering online LAN hosts and estimating unused IPv4 addresses. It combines native Windows adapter discovery, ICMP/ARP probing, optional TCP checks and clean CSV/TXT reports.

<p align="center"><sub>当前版本 v2.1.0　·　<a href="CHANGELOG.md">更新日志</a></sub></p>

## ◈ 界面预览

<p align="center">
  <a href="assets/preview-raw.png" title="点击查看原尺寸截图">
    <img src="assets/preview.png" alt="局域网 IP 探测工具界面预览，图中为演示数据">
  </a>
</p>

<p align="center"><sub>界面预览 · 图中 IP 与 MAC 均为演示数据，非真实扫描结果</sub></p>

## ◈ 一分钟上手

1. 下载 [局域网IP探测工具.exe](./局域网IP探测工具.exe)（或从 [Releases](../../releases/latest) 下载最新版本）。
2. 双击运行。程序会自动识别网卡，并选中带“默认出口”标记的那一块。
3. **默认只做 ICMP + ARP**，按 `F5` 或点击 **开始扫描** 即可；想提高对“禁 ping 设备”的发现率，再勾选 **TCP 端口探测**。
4. 扫描结束后查看两张表：左边是在线设备，右边是疑似未使用 IP。报告会自动保存到 exe 同目录的 `reports\` 中。

> 不需要安装 Python，不需要管理员权限。单文件 exe 已内置 Python 运行时、Tkinter 和界面资源。  
> 本程序没有商业代码签名；如果 Windows SmartScreen 提示“未知发布者”，确认文件来源可信后选择 **仍要运行**。

## ◈ 主要能力

- **深蓝轻量，启动更快** — 通过 Windows IP Helper API `GetAdaptersAddresses` 直接读取网卡，不再启动 PowerShell；网卡读取与界面构建并行进行。
- **默认轻探测** — GUI 默认关闭 TCP 端口探测，只走 ICMP ping + ARP 缓存，减少额外连接开销。
- **三路发现** — ICMP 延迟、可选 TCP 端口连接、系统 ARP 缓存相互补充；只禁 ping 但开了端口的设备也能被发现。
- **清楚的结果呈现** — 在线设备 / 疑似未使用 IP 双表，实时在线计数与进度条，展示 IP、延迟、MAC 和探测方式。
- **完整可控** — 支持自定义 IPv4 CIDR、停止扫描、参数校验、大网段确认；本机地址会单独标记。
- **报告与复制** — 自动生成 CSV + TXT 报告；双击表格行复制 IP，一键复制全部疑似未使用 IP。
- **单文件绿色版** — 一个 exe 即可带走；报告、分析与数据都留在本地。

## ◈ 为什么轻、为什么快

上一版的网卡读取方式是：后台启动 PowerShell，执行 `Get-NetIPConfiguration`，再把输出序列化成 JSON 交给 Python 解析。仅这一步在本机就需要约 **5.5 秒**。

v2.1.0 的启动路径：

| 环节  | 做法  |
| --- | --- |
| 网卡识别 | `ctypes` 调用 `iphlpapi.GetAdaptersAddresses`，直接读取 IPv4、前缀长度、网关、MAC、网卡名 |
| 默认出口 | UDP socket `connect` 推断默认路由 IP，不发送实际数据包 |
| 启动调度 | 网卡读取线程与 Tk 界面构建并行；界面建好时列表通常已经就绪 |
| 失败兜底 | 原生 API 不可用时才回退到 PowerShell，然后再回退到默认路由推断 |
| 默认扫描 | GUI 默认只做 ICMP + ARP；TCP 端口探测为可选项 |

本机实测（Windows 11 / Python 3.14）：

| 动作  | 耗时  |
| --- | --- |
| 双击 exe → 窗口出现 | 约 0.8 秒 |
| 网卡列表就绪 | 约 1.1 秒内 |
| 默认 `/24` 扫描 | 约 11 秒（开启 TCP 时约 17 秒） |

<sub>实际耗时随网段大小、在线设备、ping 超时、端口数量、并发度和网络环境变化。</sub>

## ◈ 工作方式

```mermaid
flowchart LR
    A["01 · 原生网卡识别GetAdaptersAddresses"] --> B["02 · 展开目标地址"]
    B --> C["03 · ICMP ping + ARP"]
    C --> D{"TCP 端口探测可选"}
    D -->|开启| E["TCP connect"]
    D -->|关闭（默认）| F["跳过"]
    E --> G["04 · CSV / TXT 报告"]
    F --> G
    classDef dark fill:#071524,stroke:#39c6ff,color:#dbeafe,stroke-width:1.2px;
    class A,B,C,D,E,F,G dark;
```

1. **原生识别网卡**：程序优先通过 `GetAdaptersAddresses` 获取处于 Up 状态的 IPv4 网卡；每条地址都会保留前缀、网关、MAC 与描述。
2. **展开目标**：从所选网卡的 CIDR 或用户填写的自定义网段中枚举可用主机地址，并识别本机地址。
3. **第一层探测**：对每个地址执行一次 ICMP ping（默认超时 `0.8s`），解析 TTL 行得到延迟。
4. **第二层探测（可选）**：若开启 TCP 端口探测，则按端口列表依次 `connect`，默认端口为 `445,139,3389,80,443,22`，单端口超时 `0.25s`。
5. **ARP 收尾**：扫描后读取系统 ARP 缓存，补充 MAC，并把只有 ARP 记录的主机纳入在线结果（标记为 `ARP 缓存`）。
6. **并发与汇总**：`ThreadPoolExecutor` 默认 `64` 线程；结果汇总为在线 / 疑似未使用两个列表，同时生成报告。

## ◈ 参数与规则

### 扫描设置

| 控件  | 说明  |
| --- | --- |
| 扫描网卡 | 选择要扫描的网卡；带“默认出口”标记的是系统当前默认路由所在网卡 |
| 刷新  | 重新读取网卡列表 |
| 自定义网段 | 勾选后不再使用所选网卡网段，改为手动填写 IPv4 CIDR |
| TCP 端口探测 | 是否用 TCP 连接辅助发现设备；GUI 默认关闭，只用 ICMP + ARP 更快 |
| 端口列表 | 勾选 TCP 后使用；默认 `445,139,3389,80,443,22`，可用英文逗号分隔 |
| ping 超时 | 每个地址等待 ICMP 响应的秒数，GUI 范围 `0.05 ~ 5`，默认 `0.8` |
| 并发  | 同时探测的线程数，范围 `1 ~ 512`，默认 `64` |

点击“开始扫描”前会检查参数。以下情况会弹出确认或错误提示：

- 自定义网段格式错误、不是 IPv4、前缀小于 `/8`；
- 目标地址数超过 `8192`；
- 目标地址数超过 `1024`（会提示预计耗时较长）；
- 目标网段不在本机任何直连网卡上（提示结果可靠性降低）；
- 目标不是 RFC1918 私有局域网段（提示确认扫描授权）。

### 在线判定与“探测方式”

| 标签  | 含义  |
| --- | --- |
| `本机` | 当前电脑自己的地址，始终计入在线设备 |
| `ICMP` | ping 收到响应 |
| `TCP/端口` | 该端口可以建立 TCP 连接 |
| `ARP 缓存` | 没有 ping/TCP 响应，但系统 ARP 表中存在对应 MAC；可能在线，也可能只是缓存残留 |

> **“疑似未使用”不等于“一定空闲”。** 它只说明本次扫描没有通过本机、ICMP、TCP 或 ARP 发现响应或缓存记录。目标可能被 DHCP 保留、被静态分配但当前离线，或只是禁用了所有探测方式。正式分配前请在 DHCP 服务器、交换机或路由器上再次确认，并避开网关、DHCP 池和静态保留地址。

## ◈ 报告

每次扫描完成后默认生成两个文件，保存在 exe 同目录的 `reports\` 文件夹：

| 文件  | 内容  |
| --- | --- |
| `lan_scan_<网段>_<时间>.csv` | 所有扫描地址的完整结果，UTF-8 带 BOM，可直接用 Excel 打开 |
| `lan_scan_<网段>_<时间>.txt` | 适合直接阅读的文本报告 |

CSV 字段包括：IP 地址、状态、是否本机、延迟、MAC 地址、探测方式、主机名。GUI 默认不做反向 DNS 查询，因此“主机名”一列通常为空。

如果 exe 所在目录没有写入权限，程序会改存到“文档”目录下的 `局域网IP探测报告`，并弹窗提示。扫描被“停止”时不会生成报告。

## ◈ 快捷键与操作

| 操作  | 效果  |
| --- | --- |
| `F5` | 开始扫描 |
| `Esc` | 停止正在进行的扫描 |
| 双击任意结果行 | 复制该行 IP |
| 复制未使用 IP | 将当前“疑似未使用 IP”列表按行复制到剪贴板 |
| 打开报告目录 | 打开最近一次报告所在目录；还没有报告时打开默认报告目录 |

## ◈ 命令行（可选）

exe 不需要 Python；如果本机装有 Python，也可以使用源码命令行版：

```bat
:: 自动选择网卡并探测
python lan_ip_scanner.py

:: 查看可用网卡和编号
python lan_ip_scanner.py --list-interfaces

:: 直接指定网段
python lan_ip_scanner.py --subnet 192.168.1.0/24

:: 按编号指定网卡
python lan_ip_scanner.py --interface 2

:: 只探测指定端口
python lan_ip_scanner.py --subnet 192.168.1.0/24 --ports 80,443,445

:: 关闭 TCP 探测，只使用 ICMP + ARP；并尝试解析主机名
python lan_ip_scanner.py --subnet 192.168.1.0/24 --no-tcp --resolve

:: 只在屏幕显示，不保存报告
python lan_ip_scanner.py --subnet 192.168.1.0/24 --no-save
```

也可以直接运行 GUI 源码：

```bat
python lan_gui.py
```

> 命令行版仍默认开启 TCP 端口探测；不需要时加上 `--no-tcp`。GUI 版默认关闭。

### 常用参数

| 参数  | 说明  | 默认值 |
| --- | --- | --- |
| `--subnet CIDR` | 指定 IPv4 网段，如 `192.168.1.0/24`；与 `--interface` 二选一 | 自动取所选网卡所在网段 |
| `--interface 编号/名称/IP` | 指定网卡，可用 `--list-interfaces` 查看 | 交互选择或自动选择 |
| `--list-interfaces` | 列出所有可用 IPv4 网卡后退出 | -   |
| `--ports 端口列表` | TCP 探测端口，逗号分隔；传空字符串可关闭 | `445,139,3389,80,443,22` |
| `--no-tcp` | 关闭 TCP 探测，仅使用 ICMP 和 ARP | 关闭  |
| `--timeout 秒` | 每个地址的 ping 超时 | `0.8` |
| `--tcp-timeout 秒` | TCP 单端口连接超时 | `0.25` |
| `--workers 数量` | 并发探测线程数 | `64` |
| `--resolve` | 对在线 IP 做反向 DNS 解析 | 关闭  |
| `--max-hosts 数量` | 单次允许的最大扫描地址数 | `8192`（可扫描 `/19`） |
| `--output-dir 目录` | 报告保存目录 | 脚本旁的 `reports` |
| `--no-save` | 不保存报告 | 关闭  |
| `--version` | 显示版本号 | -   |

## ◈ 常见问题

### 为什么有些设备在线，却被列在“疑似未使用”里？

可能是设备禁用了 ICMP，常用端口没有开放，ARP 缓存中也恰好没有记录。可以尝试：

1. 在“端口列表”中补充设备实际开放的端口，并勾选 TCP 探测；
2. 确认自己和目标在同一层局域网，中间没有隔离；
3. 在目标设备上暂时允许 ping 后重新扫描；
4. 最终以 DHCP 服务器、交换机端口表或 ARP 表人工确认为准。

### 扫描速度由什么决定？

主要取决于地址数量、ping 超时、端口数量、TCP 超时和并发数。GUI 默认关闭 TCP 端口探测，速度更快；需要更高发现率时再勾选 TCP。减小超时、减少端口或调整并发也能影响速度，但同样会影响发现率。一般建议先扫描 `/24`。

### 需要安装什么依赖？

直接使用 exe 不需要安装任何东西，Windows 10 / 11 64 位即可。  
从源码运行需要 Python 3.10 或更新版本；探测和界面只使用 Python 标准库，打包时才需要 PyInstaller。

### exe 能被复制到别的电脑用吗？

可以。exe 已经内置 Python 运行时、Tkinter 和界面资源，单独复制这一个文件即可。报告会自动生成在 exe 所在目录的 `reports\` 下。

### Windows 提示“未知发布者”怎么办？

本程序没有商业代码签名。确认文件来源可信后，在 SmartScreen 提示中选择“仍要运行”。程序本身不修改系统配置，只进行只读网络探测。

## ◈ 从源码运行与打包

```bat
:: 运行 GUI（需要 Python 3.10+）
python lan_gui.py

:: 安装打包工具
python -m pip install pyinstaller
```

在项目目录执行以下命令重新生成单文件 exe：

```bat
python -m PyInstaller --noconfirm --clean --onefile --windowed ^
  --name "局域网IP探测工具" ^
  --icon "assets\app_icon.ico" ^
  --add-data "assets;assets" ^
  --version-file "version_info.txt" ^
  --paths "." ^
  lan_gui.py
```

生成文件位于 `dist\局域网IP探测工具.exe`。当前仓库中的 exe 为 v2.1.0，Windows 10 / 11 x64。

## ◈ 项目结构

```text
.
├─ 局域网IP探测工具.exe      # 可直接运行的单文件 GUI 程序
├─ lan_gui.py                # Tkinter GUI
├─ lan_ip_scanner.py         # 探测引擎与命令行版
├─ assets/                   # 图标、Logo、GitHub banner 与界面预览
├─ version_info.txt          # Windows 文件版本信息
├─ 启动探测.bat              # 命令行版双击入口（需 Python）
├─ README.md
├─ CHANGELOG.md
└─ GITHUB_PUBLISH.md         # 仓库标题 / 描述 / topics / 发布文案
```

`reports/` 是扫描完成后生成的目录，已通过 `.gitignore` 排除，不随仓库提交。  
`build/`、`dist/`、`__pycache__/`、`*.spec` 同样不会进入版本控制。

## ◈ 使用边界

- 只扫描你有权限管理的网络；
- 只做连通性与端口状态探测，不修改本机或局域网配置，不进行漏洞利用；
- “在线”表示本次通过本机、ICMP、TCP 或 ARP 发现了响应或缓存记录；
- “疑似未使用”只表示本次未发现响应，不构成地址一定空闲的保证；
- 请自行确认所在地区关于网络扫描的适用法律法规与组织规定。

## 反馈

遇到问题，请附上 **Windows 版本、程序版本、所选网段和复现步骤** 提交 Issue。  
如果这个工具帮到了你，欢迎 Star 或分享给同样在折腾局域网的人。

<p align="center"><sub>Made with Python · Tkinter · PyInstaller　|　LAN IP SENTINEL</sub></p>
