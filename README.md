# pcap-analyzer —— 基于 Qt 的 pcap 抓包分析工具

用 C++ / Qt 从零实现的一个抓包分析工具：**打开任意 `.pcap` 文件**逐包查看协议分层，
或者**直接抓本机网卡上的实时流量**。协议解析、十六进制视图、字段高亮全部自己实现。

> 仓库名是 `pcap-analyzer`，工程文件仍是 `NPC.pro`，编译出来的程序是 `NPC.exe`。
> 除了实时抓包用到 Npcap 的 `wpcap.dll` 外，pcap 文件格式、以太网/IP/TCP/UDP/DNS 的解析都是自己写的。

📄 **原理说明**：[pcap 文件格式详解（字节布局 → 逐层解析）](docs/pcap-format.md) ｜ 同步发布于 [CSDN](https://blog.csdn.net/kamenrider___/article/details/166494218)

## 界面截图

![界面截图](docs/screenshot.png)

---

## 功能

### 离线分析

- **打开任意 pcap 文件**：点「打开文件」按钮选文件，或者直接把文件**拖进窗口**
- 数据包列表：序号 / 时间(秒) / 长度 / 源地址 / 目的地址 / 协议
- 地址带端口：`192.168.1.5:52344 → 8.8.8.8:53`
- 协议分层树（点表格某一行，右侧显示）：

  | 层 | 解析内容 |
  |---|---|
  | 以太网 II | 目的 MAC、源 MAC、类型（IPv4 / ARP）|
  | IPv4 | 版本、首部长度、总长度、TTL、协议号、源 IP、目的 IP |
  | TCP | 源/目的端口、序号、标志位（FIN/SYN/RST/PSH/ACK/URG）、窗口 |
  | UDP | 源/目的端口 |
  | ICMP / ARP | 识别并显示 |
  | **DNS**（UDP 53）| 事务 ID、标志（查询/响应）、问题数、回答数、查询名、回答记录（A 记录 IP、别名、TTL），支持**域名压缩指针**和**多条回答** |

- 十六进制视图：偏移 + 16 字节十六进制 + ASCII 三栏（Wireshark 风格）
- **点协议树上的任意字段 → 十六进制视图里对应的字节变黄高亮**

### 实时抓包

- 顶部下拉框列出所有网络接口，**自动选中真实网卡**（跳过虚拟机/蓝牙/回环等虚拟接口）
- 点「开始抓包」开始，再点一次停止；抓包过程中界面不假死
- **BPF 过滤**：抓包前填过滤表达式，**抓包过程中也可以改，按回车立即生效**
- 支持简写：`dns`（= `port 53`）、`http`（= `tcp port 80`）、`https`（= `tcp port 443`）、
  `dhcp`、`ssh`；填简写时标签会同时显示对应的 BPF 真实写法
- 每秒更新统计：`已抓 N 包，驱动丢包 M 个（丢包率 X%）`
- 抓包过程中同样可以点表格行 → 查看协议树 + 十六进制视图

---

## 编译运行

**环境**

| 项 | 版本 |
|---|---|
| Qt | 5.8.0（MinGW 5.3 32-bit 套件）|
| 驱动（运行实时抓包才需要）| Npcap（安装时勾 **WinPcap API-compatible Mode**）|
| SDK（编译需要）| Npcap SDK 1.17（提供 `pcap.h` / `wpcap.lib`）|

**配置 SDK 路径**

打开 `NPC.pro`，找到这一行，改成你解压 SDK 的位置：

```qmake
NPCAP_SDK = E:/Npcap/npcap-sdk-1.17
```

> ⚠️ 32 位 MinGW 必须用 `Lib/wpcap.lib`（**不是** `Lib/x64/wpcap.lib`）。
> 改完 `.pro` 一定要在 Qt Creator 里执行一次 **构建 → 执行 qmake**。

**Qt Creator**：打开 `NPC.pro` → 构建 → 运行（启动时会自动读 `samples/sample.pcap`）

**命令行**：

```bash
qmake NPC.pro "CONFIG+=release" "CONFIG-=debug_and_release"
mingw32-make -j4
```

**样例文件**：

- `samples/sample.pcap` —— 7 个包（ARP 广播 / DNS 查询 / DNS 响应 / TCP 握手等），启动时自动加载
- `samples/sample-100k.pcap` —— 10 万个包（10.4 MB），用 `sample.pcap` 的 7 个包循环拼接而成，用来压测打开速度

---

## 目录结构

| 文件 | 说明 |
|---|---|
| `main.cpp` | 程序入口 |
| `widget.h` / `widget.cpp` | 主窗口：界面、读文件扫包、填表、协议树、十六进制、高亮、抓包接线 |
| `captureworker.h` / `captureworker.cpp` | 实时抓包线程：`pcap_next_ex` 循环，按 100ms / 4MB 攒批投递给界面 |
| `NPC.pro` | qmake 工程文件（含样例目录和 Npcap SDK 的路径定义）|
| `samples/` | 样例抓包文件（7 包 + 10 万包压测文件）|
| `docs/pcap-format.md` | pcap 文件格式详解（CSDN 同步过来的理论文章）|

---

## 过滤表达式速查

| 过滤框填什么 | 含义 |
|---|---|
| `tcp` / `udp` / `icmp` / `arp` / `ip` | 按协议过滤（BPF 关键字**必须小写**；程序会自动转小写）|
| `port 53` | 端口 53 |
| `tcp port 443` | TCP 443 |
| `host 8.8.8.8` | 某个 IP |
| `ip and tcp` | 只看 **IPv4** 的 TCP（`ip6 and tcp` 则只看 IPv6 的 TCP）|
| `dns` / `http` / `https` / `dhcp` / `ssh` | **简写**，程序会翻译成对应的 BPF 写法（见下方表格）|

| 简写 | 等价 BPF |
|---|---|
| `dns` | `port 53` |
| `http` | `tcp port 80` |
| `https` | `tcp port 443` |
| `dhcp` | `udp port 67 or udp port 68` |
| `ssh` | `tcp port 22` |

> 简写在标签上会同时显示真实写法（例如 `抓包中…（过滤：port 53 —— 你填的 dns 是简写）`），方便记住 BPF 语法。

---

## 实现要点

1. **两种字节序**：pcap 文件头/记录头跟着**文件自己的**字节序（由魔数判断）；包内字段一律**大端（网络字节序）**。
2. **位运算取字段**：IP 首部长度 = 首字节 `& 0x0F` 再 ×4；TCP 标志位 = 偏移 12 的 2 字节 `& 0x00FF`；
   IP 版本 = 首字节 `>> 4`；DNS 查询/响应 = `& 0x8000`。
3. **DNS 压缩指针**：`c0 0c` 高 2 位为 `11` 表示指针，低 14 位是相对 **DNS 报文开头**的偏移；
   解析时加上报文基址换算，并限制跳转次数（8 次）防恶意包死循环。
4. **字段 → 字节的坐标换算**：`hexPosOfByte()` 把"包内第几个字节"换算成十六进制视图里的字符位置；
   字段跨行时按字节逐段选中，避免把换行符选进去导致整行高亮。
5. **文件名/偏移分离**：界面用**包内偏移**（从包数据开头数），读文件用**文件偏移**，两者靠 `pktStart` 互相换算。
6. **实时抓包不改解析代码**：采集线程把新包追加到 `m_data` 末尾并记下 `m_packetStarts/m_packetLens`，
   `onTableClicked` 一行不用改就能解析实时包。
7. **线程模型**：`CaptureWorker` move 到 `QThread`；信号跨线程自动排队；`PacketBatch` 用 `qRegisterMetaType` 注册；
   停止顺序 `stop() → quit() → wait(2000)`；`pcap_setfilter` 只在采集线程里调用。
8. **界面不卡**：批量插行时 `setUpdatesEnabled(false)` 包住整批；固定列宽 + `setWordWrap(false)`，不用按内容自适应列宽；
   表格行数封顶 20000 行（超出的只计数）。

---

## 性能测试数据

| 文件 | 包数 | 大小 | 打开耗时 |
|---|---:|---:|---:|
| `samples/sample.pcap` | 7 | 0.8 KB | < 10 ms |
| `samples/sample-100k.pcap` | 100,000 | 10.4 MB | **约 0.8 秒** |

> 10 万包打开耗时中位数约 805 ms（三次 802 / 822 / 805）。
> 对比：重构前"读文件+扫包"全写在构造函数里并每行自适应列宽，是 944 ms；拆分并固定列宽后降到 ~810 ms。
> 实时抓包方面：一次 4 秒的回环抓包可入表 9700+ 个包，界面不卡。

---

## 已知限制

- 只支持经典 `pcap` 格式，**不支持 `pcapng`**
- 只解析 **IPv4**；IPv6（以太网类型 `0x86dd`）的包能被抓到/过滤到，但**不解析其头部**，协议列会显示 `0x86dd`
- 不处理 **VLAN**（`0x8100`）标签，只解析第一层封装
- 不做 TCP 流重组（不还原分片/乱序的数据流）
- 没有保存成 pcap/导出 CSV 的功能

---

## 开发过程

| 阶段 | 内容 |
|---|---|
| 1 | 读 pcap 文件：判断字节序、读版本号、数出包的数量 |
| 2 | 用表格显示每个包的时间/长度 |
| 3 | 解析以太网头 + IPv4 头，表格显示真实 MAC / IP |
| 4 | 加协议列，解析 IP 首部长度与 TCP/UDP 端口 |
| 5 | 信号槽联动：点表格一行 → 右侧显示完整协议分层树 |
| 6 | DNS 解析：头部字段、查询名、压缩指针、A 记录、多条回答 |
| 7 | 十六进制视图 + 点字段高亮对应字节 |
| 8 | 离线版重构：抽出 `fillRow` / `loadPcap` / `resetData`、打开文件按钮 + 拖拽、固定列宽性能优化 |
| 9 | 实时抓包：Npcap + 采集线程 `CaptureWorker` + 批量入表 + BPF 过滤（含抓包中改过滤）|

每一步都是一个独立的 git 提交，带 tag：`v0.9`（离线版）、`v1.0`（实时抓包 + 过滤）。
