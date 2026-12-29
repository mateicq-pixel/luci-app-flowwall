# FlowWall · 流控防火墙 (`luci-app-flowwall`)

**FlowWall（流控防火墙）** 是面向现代 **OpenWrt / Kwrt** 软路由打造的一体化、**零内核 `.ko` 模块、零外部依赖**应用识别（DPI）、行为动作分析、流控与边界安全防护系统。

只需安装**单个 `.ipk` 安装包**，即可同时获得：**高精度应用识别与时长/流量统计 + 五元组动作级行为分析 + 单应用/单终端一键禁网 + 内置原生威胁情报封禁 / 蜜罐诱饵 / SSH 暴破防护 / 防端口扫描**，无需再额外安装 OAF、banIP 或 Gately。

---

## 核心特性

### 1. 四大无上限 DPI 识别引擎（零 OAF 依赖、零内核崩溃风险）
- **分组/分类数量无上限**：动态字符串分类字典，无传统 16/64 分类硬限制。
- **应用数量无上限**：动态哈希索引存储，已内置/支持数千款应用与 30,000+ 条特征。
- **单条特征长度无上限**：支持任意长度字节序列 / Hex / 混合特征（无 31 字节截断）。
- **单应用特征条数无上限**：基于字节级 **Aho-Corasick 自动机** 与双栈 **Radix CIDR 前缀树**，单应用加载 10,000+ 条特征依然在 `O(报文长度)` 单次扫描内完成。
- **反跨应用误判机制**：
  - 专属业务端口优先于宽泛云网段（如 `Cloudflare Tunnel:7844`、`华为智慧生活:5683` 不被大网段吞并）；
  - 大桶/云厂商应用（如 `Google服务`、`Cloudflare`、`华为云`、`字节监控`）自动按具体 SNI/域名二次细化到真实子应用；
  - **多应用共享 JA3 自动驱逐**（`shared_ja3s`）与 **多应用共享 `/24` 自动驱逐**，杜绝 A 应用劫持成 B 应用；
  - 拒绝使用笼统的 `HTTPS` / `TLS` / `HTTP` 作为兜底应用名；支持一键开启「严格零域名模式」。

### 2. 五元组包长与时序动作级分析
基于 `nf_conntrack` 双方向包数与字节增量实时计算均包长、持续时长、对称度、突发度与窗口速率，精准拆分同一应用内的细粒度动作：
`语音/视频通话`、`AI对话/请求`、`即时聊天`、`发送/接收文件`、`视频/直播`、`音乐/音频`、`上传/做种`、`DHT/信令`、`上传/传文件`、`下载`、`保活/心跳`、`网页/API`。

### 3. 单包内置原生安全防护（免装 banIP / Gately）
全部规则运行在完全隔离的 `table inet flowwall`（绝不修改 `fw4`）：
- **威胁情报自动封禁**：内置 Spamhaus DROP、Abuse.ch Feodo Tracker、Blocklist.de SSH、FireHOL Level 1、EmergingThreats 开源情报源，一键拉取并编译为 `nftables` 高速集合。
- **蜜罐诱饵端口捕获**：默认监控 `23, 1433, 2323, 3389, 5900, 6379` 等高危端口的外部新连接（`ct state new` + 纯 `SYN`），命中即日志告警、丢包并自动封禁。
- **SSH 暴破自动防护**：实时监听系统日志中的 SSH 认证失败事件，5 分钟内超阈值自动拉黑攻击源。
- **高频端口扫描 / SYN 泛洪拦截**：基于 `nftables meter` 限速拦截纯外部 `SYN` 扫描。
- **多重防自锁保护**：`input` / `forward` 链置顶放行 **`ct state established,related accept`** 与全部 RFC1918 内网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`127.0.0.0/8`），绝不会误封本机管理终端或代理回程连接。

### 4. 多屏 & 移动端自适应 LuCI 管理面板
- 全面适配 **23 / 24 寸（1080p）、27 寸（2K）、32 寸（4K）显示器与手机移动端**。
- **首页概览**：滚动识别率窗口切换（`实时 / 1小时 / 3小时 / 24H / 7天 / 31天`）、1 秒级活跃应用图标条（悬停显示五元组详情）、三合一环形饼图（时长分布 + 流量分布 + 识别分层）、底部三栏一排（Top 10 排行 + 识别分层 + 动作分布）。
- **特征库**：在线更新上游特征库、本地多轨自学习、上传 `.pcap / .pcapng` 离线提取 JA3/JA4/ALPN/UA 特征、自定义改名/域名/无限字节特征、历史快照一键回滚与自动化日志。
- **应用动作与流控**：查看各终端正在使用的 APP、各 APP 动作拆解/时长/流量，支持全网或单终端**一键拉黑阻止联网**及按动作/时段精细流控。
- **防火墙**：原生安全防护控制中心（一键开关、自定义蜜罐端口、立即更新威胁情报库）、攻击监控面板与手动隔离黑名单。

---

## 安装与使用指南

### 1. 环境要求与硬件建议
- OpenWrt 23.05+ / 24.10+ / Kwrt（`nftables` / `fw4` 架构）
- **硬件建议**：推荐 x86_64 软路由或高性能 ARM64（内存 ≥ 512MB，建议 ≥ 1GB）；`v2.2.0+` 内置**自动硬件性能档位**（低配路由自动切换轻量节能档 + 零 Python 启动 `live` 接口），同时**全自动适配亮色与暗黑 LuCI 主题**（Argon Dark / Kucat Dark / OpenWrt 24.10 Dark / Vantage）。
- 依赖包：`python3-light`、`python3-sqlite3`、`curl`、`nftables`、`luci-base`（无需 `python3-ctypes`）

### 2. 一键安装
从 [Releases](../../releases) 或 `dist/` 下载最新安装包 `luci-app-flowwall_2.0.0-2_all.ipk`，上传至路由器 `/tmp/` 后执行：

```sh
opkg update
opkg install python3-light python3-sqlite3 curl
opkg install /tmp/luci-app-flowwall_2.0.0-2_all.ipk
```

安装完成后服务会自动启用并启动。刷新 LuCI 管理后台，点击顶部菜单 **`服务 → 流控防火墙`** 即可使用。

### 3. 首次使用建议
1. 进入 **`防火墙`** 标签页，点击 **`立即更新威胁情报库`** 拉取最新外部恶意 IP 集合；按需调整蜜罐诱饵端口与 SSH 失败阈值后点击 **`保存并热生效原生防护策略`**。
2. 进入 **`特征库`** 标签页，可开启定期在线更新与每 10 分钟本地自学习，也可随时上传 `.pcap` 抓包文件学习自定义应用特征。
3. 进入 **`应用动作与流控`** 标签页，点击任意终端卡片可按设备筛选，点击应用右侧 **`拉黑阻止联网`** 即可秒级阻断该应用外网访问。

### 4. 常用命令行工具 (`flowwall-ctl`)
```sh
/etc/init.d/flowwall status          # 查看守护进程状态
/etc/init.d/flowwall restart         # 重启 FlowWall
flowwall-ctl learn-now               # 立即执行一次本地多轨自学习
flowwall-ctl update-online           # 立即在线同步上游特征库
nft list table inet flowwall         # 查看隔离防火墙实时规则与拦截计数
```

### 5. 干净卸载
```sh
opkg remove luci-app-flowwall
```
卸载时 `prerm` 脚本会自动停止守护进程并清理 `table inet flowwall`，不影响系统原有防火墙。

---

## 目录结构

```text
flowwall/
├── Makefile                        # OpenWrt SDK 编译定义
├── flowwall/                       # 核心 Python 引擎
│   ├── matcher.py                  # Aho-Corasick 自动机 + 双栈 Radix CIDR + 域名后缀/通配符树
│   ├── l7_inspector.py             # TLS JA3/JA4/ALPN、BT/DHT、STUN/RTP、WireGuard、HTTP 与 PCAP 解析
│   ├── sniffer.py                  # 旁路 AF_PACKET 实时 TLS SNI / JA3 嗅探器
│   ├── sigdb.py                    # 无上限特征编译器、防误判大桶细化、快照与回滚
│   ├── behavior.py                 # 五元组包长时序动作引擎 + 共享 /24 冲突免疫对端图
│   ├── learner.py                  # 多轨持续自学习（CIDR / L7 / CNAME 溯源 / 在线同步）
│   ├── security_engine.py          # 原生集成安全防护引擎（威胁情报 / 蜜罐 / SSH 暴破 / 防扫描）
│   ├── security_logs.py            # 安全事件聚合与地理归属分析
│   ├── enforcer.py                 # table inet flowwall 隔离策略执行器（Fail-Open + 防自锁）
│   └── daemon.py                   # flowwalld 主守护进程
├── luci-app-flowwall/              # LuCI 前端视图、RPCD 后端、ACL、菜单与内置特征库
├── scripts/                        # 独立打包脚本与本地安装脚本
├── tests/                          # 单元测试与 10,000 特征编译/扫描压测
└── dist/                           # 预编译安装包 (.ipk)
```

---

## 出处说明、开源引用与致谢 (References & Acknowledgements)

本项目核心识别引擎（Aho-Corasick 自动机、双栈 Radix CIDR、包长时序行为引擎、防跨应用误判机制）、隔离式 `nftables` 原生安全防护引擎及 LuCI 前端 SVG 图表与响应式界面**均为从零独立原创编写**，不包含任何商业闭源或第三方内核模块代码。

本项目的开发、生态兼容与公开特征/威胁情报数据源引用并致谢以下开源项目与社区标准：

### 1. 基础平台与协议标准
- **[OpenWrt](https://openwrt.org/) & [LuCI](https://github.com/openwrt/luci)** — 开源路由器操作系统、LuCI Web 框架、RPCD / ubus 与 `nftables` 网络架构。
- **[JA3 (Salesforce)](https://github.com/salesforce/ja3) & [JA4 (FoxIO)](https://github.com/FoxIO-LLC/ja4)** — TLS ClientHello 密码学指纹算法规范参考。
- **Aho-Corasick 多模式字符串匹配算法** — 经典 `O(n)` 字节流多特征扫描算法基础。

### 2. 公开特征库与可选旁路协议
- **[Loyalsoldier / v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)** — 在线特征同步功能引用的开源 GeoSite 社区域名分类数据。
- **[nDPI / ntopng (ntop)](https://github.com/ntop/nDPI)** — 支持可选对接本地 ntopng/nDPI 旁路七层协议识别标签。

### 3. 原生防火墙引用的开源威胁情报源
- **[Spamhaus DROP / EDROP](https://www.spamhaus.org/drop/)** — 恶意劫持网段情报。
- **[Abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/)** — 僵尸网络 C2 恶意 IP 列表。
- **[Blocklist.de](https://www.blocklist.de/)** — 开源 SSH 暴力破解攻击源情报。
- **[FireHOL IP Lists](https://iplists.firehol.org/)** — 开源综合恶意 IP 聚合列表。
- **[Emerging Threats](https://rules.emergingthreats.net/)** — 失陷主机与已知威胁 IP 列表。

### 4. 设计启发与社区致谢
- 特别致谢 **[OpenAppFilter (destan19/OpenAppFilter)](https://github.com/destan19/OpenAppFilter)**、**[banIP (openwrt/packages - dibdot)](https://github.com/openwrt/packages/tree/master/net/banip)** 与 **Gately** 在 OpenWrt 应用识别与边界安全防护领域的长期开源探索与设计启发；
- 致谢 **[traffic-analyzer (wang12339/traffic-analyzer)](https://github.com/wang12339/traffic-analyzer)**（启发了本项目的 RFC 9001 QUIC Initial 包解密提取 SNI/JA3 与多维设备指纹思路）与 **[LANScope (wxshenchang/lanscope)](https://github.com/wxshenchang/lanscope)**（启发了设备类型自动识别、办公/娱乐时长画像与新设备/流量突增告警设计）；
- FlowWall 在吸收社区优秀实践的基础上，以纯用户态零外部服务器架构独立重写，旨在为用户提供单包开箱即用的路由器一体化方案。

---

## 联系方式与反馈 (Contact)

- **Telegram**：[@DsFirewall](https://t.me/DsFirewall)
- 欢迎通过 Telegram 或 GitHub Issues 反馈使用问题、提交新的应用特征或交流优化建议！

---

## 许可证 (License)

本项目采用 **GPL-3.0-or-later** 许可证开源，详见 [LICENSE](LICENSE)。
