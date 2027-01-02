# 更新日志 (Changelog)

本文件记录 **FlowWall (`luci-app-flowwall`)** 的每一次优化、功能新增与问题修复，便于后续每隔几天发版时直接整理为 GitHub Release 更新说明。

---

## [Unreleased]（待发布更新）

### ✨ 新增 (Added)
- （后续新增功能将自动记录于此）

### ⚡ 优化 (Improved)
- （后续识别率、性能与界面优化将自动记录于此）

### 🐛 修复 (Fixed)
- （后续问题修复将自动记录于此）

---

## [v2.5.11-1] - 2027-01-03

### ✨ 新增 (Added)
- **首页环形图「其他应用」悬停浮层明细**（`icons.js`）：鼠标移到环形图或图例中的「其他应用」时，自动弹出包含图标、流量/时长与占比的前 12 项明细及总项数。
- **「HTTPS服务」全站可点击下钻近 30 天访问地址明细**（`daemon.py`、`rpcd_backend.py`、`luci.flowwall`、`index.js`）：
  - 新增 `hourly_https_sites` 表自动记录归属 `HTTPS服务` 的每个域名/IP、访问终端、上下行流量与最近访问时间，系统自动仅保留最近 **30 天** 记录（超时自动清理，重置统计同步清空）；
  - 首页「活跃应用」、首页「时长/流量排行」、应用管控「终端卡片」与「应用明细表」中的 **`HTTPS服务`** 均可直接点击弹出明细窗口，支持按域名/IP/终端筛选，并支持将任意地址一键拆分为独立应用。

### ⚡ 优化 (Improved)
- **大幅降低守护进程内存占用（平铺哈希域索引 + 前缀分桶 CIDR 索引）**（`matcher.py`）：将 `ReversedDomainTrie` 多层嵌套字典树重构为单层平铺哈希表（单归属域名直接存 2 元组），将 `RadixCIDRMatcher` 32/128 层逐位二叉树重构为前缀长度分桶整数哈希表；在保持 100% 相同最长匹配与优先级语义的前提下大幅降低路由器常驻内存（RSS）并提升查询速度。
- **首页「应用时长排行 / 应用流量排行」改为全量可滚动列表**（`index.js`）：移除 `Top 10` 硬截断，展示当前周期全部应用（标题显示「共 N 项」），卡片内 `max-height: 540px` 平滑滚动并自动保持刷新时的滚动位置。
- **重构「特征库」页模块排序与未识别列表滚动交互**（`index.js`）：
  - 将 **🤖 AI 智能学习补全** 提前至总览 KPI 正下方，按高频动线排列：**总览 KPI → AI 智能学习 → 未识别流量（默认 10 行可视高度 + 卡片内平滑下滑查看全部 + 已有应用联想与回车归类）→ 日常规则管理 → 在线更新与自动化策略 → PCAP 抓包 → 历史快照与日志**。
- **区分「真正应用」与「HTTPS服务」，大幅减少碎片化应用数**（`ai_learner.py`、`sigdb.py`、`icons.js`）：
  - 升级 DeepSeek AI 学习提示词：主流应用/平台/AI/知名 Web App（如 `X`、`Google Gemini`、`ChatGPT`、`DeepSeek`、`GitHub` 等）继续独立归属；普通企业官网/资讯小站/静态组件与常规 HTTPS 接口（如 `www.cictci.com`）统一归入 **`HTTPS服务`**，不再为每个小网站单独建应用；
  - 合并现有碎片网站与重复应用（`DeepSeek AI`→`DeepSeek`、`必应`→`Bing搜索`、`VPN/隧道`→`VPN/内网穿透`、`DNS查询`→`DNS服务`、`抖音商城/电商`→`抖音`、`Google 用户内容服务/Firebase`→`Google服务`、`字节跳动 TCC/APM`→`火山云`、14 个普通网站/组件→`HTTPS服务`）。
- **字节系基础服务统一归入「火山云」并支持上下文智能归属**（`sigdb.py`、`daemon.py`、`icons.js`）：将 `字节基础服务 / 字节监控 / 火山引擎` 统一归入 **`火山云`**；同时当同一终端在 120 秒内正在使用具体字节系应用（如 `抖音 / 豆包 / 汽水音乐 / 飞书 / 今日头条 / 西瓜视频 / 红果短剧 / 番茄小说 / 剪映`）时，伴随产生的底层流量自动归入当前最活跃的具体应用，无具体应用活跃时统一显示为 **`火山云`**。

### 🐛 修复 (Fixed)
- **修复汽水音乐加载 `douyinpic.com` 封面图被误判为「抖音」并清洗自学习共享 CDN 域名**（`daemon.py`、`learner.py`）：
  - 将字节系共享图片/静态 CDN 域名（`douyinpic.com / byteimg.com / pstatp.com / douyincdn.com`）纳入同终端 120s 上下文会话关联：电脑仅听汽水音乐时封面图自动归入 **`汽水音乐`**，不再误触发「正在使用抖音」；
  - 扩充 `CDN_HOST_KEYWORDS` 拦截阿里云/七牛/直播/共享 GSLB 域名自动固化，并从路由器 `auto_learned.json` 清除 `抖音` 下 6 条可疑共享域名。
- **加固 AI 自动学习权限边界并清洗毒规则与影子分类**（`ai_learner.py`、`enforcer.py`、`l7_inspector.py`）：
  - `ai_learner.py` 锁定固定标准分类映射表（`CANONICAL_CAT_MAP`），彻底禁止自造 `ai_*` 影子分类；接入全 6 库跨库查重与别名归一化防止重复建应用；严格限制只接收本批次实际观测到的主机名/父域，杜绝模型幻觉编造或跨后缀乱补全；
  - `enforcer.py` 新增 `nft -c -f -` 预校验，规则加载失败时保留当前生效的旧防护表，不再调用 `teardown_table()` 导致防护丢失；
  - `l7_inspector.py` 修复 QUIC 缺少 ALPN 或解包失败时不再强填 `h3`；
  - 清洗路由器 `auto_learned.json` 中 `chat.baidu.com` 误挂在 `ChatGPT`/`Google` 下的毒规则，并清洗 `ai_learned.json` 的 6 个 `ai_*` 影子分类、`cictci.com` 错标机构名与跨库冗余条目。
- **根治自学习 CIDR 污染（64 个公共 IP 被钉死为 OpenClash）与 `auto_learned` 分类被覆写为「购物」的双重缺陷**（`learner.py`、`daemon.py`）：
  - `learner.py` 新增 `NO_CIDR_LEARN_APPS`（禁止对 `OpenClash / VPN / DNS / HTTPS服务` 学习静态 CIDR）与 `PUBLIC_DNS_BLOCKLIST`（屏蔽主流公共 DNS IP）；`shared_cidrs` 达上限后拒绝新增而非挤掉旧共享标记；
  - `daemon.py` 收紧 `router_out` 兜底仅在命中真实代理节点 IP/端口时标记 `OpenClash`，且 `can_learn` 排除 `router_out / wan_vpn` 防止兜底标签回流自学习；
  - 修复 `cats["auto_learned"]` 被单条应用分类覆写为「购物」导致 16 个应用错标并跨分类切碎的缺陷，改为优先复用编译引擎中该应用的标准分类且锁定 `auto_learned` 显示名为「自学习特征」。
- **修复 AI 自动学习纯中文应用名 `app_id` 全部碰撞为 `"ai_"` 导致相互覆盖的严重 Bug**（`ai_learner.py`）：此前生成 `aid = "ai_" + slug` 后误判 `aid == "ai"`（实际为 `"ai_"`），导致 `豆包 / 火绒安全 / 必应 / 中国检验认证集团 / 仪器信息网` 全部共享同一个 `id="ai_"` 并被最后一条覆盖（连带使 `wss100-normal.doubao.com` 误判为 `HTTPS服务`）。现改用确定性 MD5 哈希生成唯一 ID，并自动修复既有 `ai_learned.json`。

---

## [v2.5.10-1] - 2027-01-02

### ⚡ 优化 (Improved)
- **精简首页 WAN 汇总条展示**（`index.js`）：移除 `应用总流量` 后冗余的「已确认代理附加 / 应用未识别（含于原始采样内）/ 出口待核实差额」文案，仅保留核心的 `WAN 实际出口`、`上下行明细`、`内网纯出网（LAN应用吻合）` 与 `应用总流量`。
- **内置应用名智能合并与历史自动归并**（`sigdb.py`、`daemon.py`）：
  - 将 `字节视频` → `抖音`（保留 `字节基础服务` 独立避免豆包/飞书/汽水音乐串台）、`拼多多服务` → `拼多多`、`DuckDNS 动态域名` → `DDNS服务`，以及 `京东服务 / 淘宝服务 / 抖音服务 / 微信服务 / 支付宝服务 / 网易服务` 统一规范合并，并在窗口统计聚合时自动归并历史记录。

### 🐛 修复 (Fixed)
- **修复「OpenClash 加密」拉低全局识别率（从 99.6% 跌至 ~89%）的问题**（`daemon.py`、`index.js`）：将已确认的代理附加流量 `OpenClash 加密` 正常计入已识别口径（不再仅放分母却被当作未识别扣除），24h 实时识别率恢复为真实值（约 99.6%~99.7%）。
- **修复首页 8 秒定时轮询 `ReferenceError: data is not defined` 静默崩溃及切换终端时「活跃应用」不立即刷新/数量过少的问题**（`index.js`、`daemon.py`）：修复轮询回调变量引用错误；切换终端下拉框时立即发起 `callLive()` 实时重绘；将「活跃应用」判定窗口由 `20s` 放宽至 `120s`，避免手机等移动端保活间隔（30~90s）被漏显。

---

## [v2.5.9-1] - 2027-01-02

### ✨ 新增 (Added)
- **首页新增「重置统计」一键按钮与完整清零 RPC**（`index.js`、`rpcd_backend.py`）：一键同步清空 `hourly_flow`、`hourly_unknown`、`hourly_proxy_ledger`、`hourly_lan_acct`、`table inet flowwall_acct` 及 `/tmp/vt-flow/.wan_base.json` / `.wan_hourly.json` 隐藏基线文件（同时保留特征库、策略与 AI 配置，不删除手动溯源历史库）。

### ⚡ 优化 (Improved)
- **大幅优化守护进程与页面响应速度**（`daemon.py`）：
  - 用零依赖 Python 原生 `socket` HTTP 直连替代每 3 秒 `fork+exec` 调用 `curl` 拉取 OpenClash 连接（完美兼容 `python3-light` 且提速 10×）；
  - 用纯 Python `/proc/<pid>/comm` 60 秒缓存替代每 3 秒 `subprocess.run(pgrep)` 检测 `nlbwmon`；
  - 后台 `clash`/`mihomo` 套接字扫描周期提速至 20 秒且完全异步非阻塞。
- **面向未来的路由器本机流量全覆盖 + 零双计**（`daemon.py`）：
  - 移除会引发双计的 `_pending_clash_self` 猜测逻辑，不再按端口号盲目过滤 `router_out`；
  - 仅按确凿证据隔离 `clash` 代理外层节点与 `DIRECT` 代连，路由器本机现有及未来新增的任意软件（GeoIP/GeoSite 自动更新、流媒体检测、Docker、Tailscale、aria2、opkg 等）均可 100% 捕获且绝不双计。

### 🐛 修复 (Fixed)
- **修复路由器本机流媒体解锁检测、OpenClash GeoIP/GeoSite/规则数据库自动更新漏采问题**（`daemon.py`）：
  - 放行非代理外层、非 `DIRECT` 代连的路由器本机独立出站流（覆盖 `openclash_geo.sh` 数据库自动更新、直连流媒体检测、系统与在线更新）；
  - 对 OpenClash 自身发起（`sourceIP == ""` 且非 `Inner` 链式外层）的短生命周期流媒体检测与规则拉取（`< 20 MiB`），首次捕获即入账不再丢弃。
- **修复 `nlbwmon` 冲突导致 `conntrack` 每 30 秒被清零、应用流量漏计 15%~30% 的根因问题**（`daemon.py`、`lan_acct.py`、`index.js`）：
  - 在首页新增 `nlbwmon` 运行冲突自动检测与一键关闭命令提示；
  - 将 OpenClash `DIRECT` 流（如 Spotify）同样纳入 `c_bytes` 累计水位线兜底；
  - `table inet flowwall_acct` 重启时自动复用已有内核计数器，不再丢失当前小时统计。
  - 新增 10 分钟连接级代理记忆（`_clash_proxy_lan_seen`）与 30 分钟纯 IP 代理目标记忆（`_clash_proxy_dst_ips`），修复直连纯 IP 但命中 OpenClash `Final`/代理规则的流在前 0~3 秒和 `NFCT_DESTROY` 尾包时漏计入内层账本的问题；
  - 严格区分「已确认代理附加」与「内外层异常待核实」：出现负偏差（`< -64 KiB`）或单向超比例差额（`> 25%` 且 `> 2 MiB`）时，绝不强行归入 `OpenClash 加密` 重复加回总流量，而是保留真实有符号正负偏差并标黄待核实。
- **修复内网应用吻合度口径（消除 `100.4%`）**（`daemon.py`）：`LAN_KERNEL` 仅对照纯 LAN 终端应用总和（剔除 `路由器本机`），分子分母 100% 同口径。
- **统一前端字节单位与有符号偏差文案**（`index.js`）：全页统一使用 `B / KiB / MiB / GiB / TiB`（消除 `MB`/`MiB` 混用），修复代理负偏差丢失正负号（移除 `Math.abs()`），首页汇总条清晰呈现 `WAN 实际出口`、`原始应用采样`、`应用未识别（含于原始采样内）` 与 `出口待核实差额`。

---

## [v2.5.8-1] - 2027-01-02

### ✨ 新增 (Added)
- **OpenClash 双账本 + 窗口总账减法「OpenClash 加密」对账与五项防错机制**（`daemon.py`、`index.js`）：
  - 每 60 秒在后台线程自动扫描 OpenClash YAML 节点（含域名解析）与 `clash`/`mihomo` 进程实时套接字，构建完整的 `(IP, port, proto)` 代理节点三元组（覆盖动态 DNS 轮询中转节点，仅存内存不污染特征库）；
  - 新增 `hourly_proxy_ledger` 独立双账本（上下行分离记录外层节点与内层代理字节，严格排除 `DIRECT` 分流、纳入内层未识别代理流、与 `hourly_flow` 窗口完全对齐）；
  - 按整段窗口做总账减法生成 **`OpenClash 加密`**（Clash 小猫咪图标，悬停提示「代理隧道附加流量及暂未归属的代理差额」），参与流量排行与饼图展示但**不计入具体应用识别率**；同时完整保留原始账本与有符号正负偏差，外层小于内层时明确标黄提示异常而不静默归零。
- **Linux 原生 `AF_NETLINK` 连接终结事件（`NFCT_DESTROY`）+ `nftables` 内核级内网纯出网总账**（`ct_events.py`、`lan_acct.py`、`daemon.py`、`index.js`）：
  - 监听内核 `NETLINK_NETFILTER` 销毁事件，每条短连接结束瞬间精确补齐最终字节，彻底消除 0.4s 轮询间隔导致的短连接/尾包漏采；
  - 新增隔离表 `table inet flowwall_acct` 在 `prerouting`/`postrouting` 统计内核级内网纯出网总账（严格排除局域网互访、路由管理与组播广播），首页实时展示「内网纯出网」及应用吻合度（实测 99.8%~100%）。
- **支持路由器本机加密 DNS 统计**（`daemon.py`）：放行路由器 `wan_ip` 发出的 DoT（`853`）与主流公共 DNS DoH（`443`）流量并归入 `DNS服务`。

### 🐛 修复 (Fixed)
- **彻底根治 1 秒 `conntrack` 与 3 秒 OpenClash 轮询频率错位导致的单连接 1.6×~3× 超采 Bug**（`daemon.py`）：改为单连接**累计水位线算法**（`wm = max(ubytes, clash_total)`，`delta = max(0, wm - booked)`），从数学上保证任意连接绝对不重计一字节。
- **修复 OpenClash 链式代理（`dialer-proxy` / `type == "Inner"`）外层隧道被重复计入 `OpenClash` 的双计 Bug**（`daemon.py`）。
- **修复异步节点扫描完成后，重启前已存在的旧长连接在首次命中外层账本或 `NFCT_DESTROY` 时将多天历史字节一次性入账的尖峰 Bug**（`daemon.py`）。

---

## [v2.5.7-1] - 2026-12-31

### 🐛 修复 (Fixed)
- **修复 `v2.5.5-1` / `v2.5.6-1` 打包遗漏完整特征库文件导致未识别域名暴增的严重问题**（`scripts/build-ipk.sh`、`etc/flowwall/signatures/`）：
  - **根因**：此前打包时本地 `root/etc/flowwall/signatures/` 缺少 `learned.json`（1.49 MB）与 `private_imported.json`（289 KB），导致 `opkg` 升级后仅剩 `builtin.json`（417 条域名规则）；
  - **修复**：已将完整特征库（`2,727` 应用 / `41,280` 条特征 / `31,445` 条域名规则）重新固化进仓库与安装包，并在 `scripts/build-ipk.sh` 中增加强制打包校验，杜绝后续版本遗漏特征库。

---

## [v2.5.6-1] - 2026-12-31

### 🐛 修复 (Fixed)
- **彻底消除 OpenClash DIRECT 代连与代理外层隧道引发的“采样超出 WAN”双重统计**（`daemon.py`）：
  - **根因 1**：OpenClash 转发 `DIRECT` 流量时，LAN 终端侧（`PC -> Fake-IP`）和路由器侧（`wan_ip -> 目标 IP`）同时出现在 `conntrack`，旧逻辑未排除 `DIRECT` 目标 IP，导致直连流被重复计入「路由器本机」；
  - **根因 2**：按单次轮询 tick 做 `max(0, 外层VPS - 内层应用)` 在 3 秒轮询时间错位下会只累计正差，造成外层与内层先后各记一次（采样超出 WAN 54.92 MiB）；
  - **修复**：同时跟踪 OpenClash `proxy` 与 `DIRECT` 目标 IP 集合（30 分钟滚动缓存），OpenClash 运行时路由器 `wan_ip` 出站仅统计纯本机原生服务（SSH/DNS/NTP/WireGuard），绝不重复叠加代理外层与 DIRECT 代连；仅将 OpenClash 自身无 LAN 终端的内部连接（`sourceIP == ""`）按连接 ID 增量精准归入 `OpenClash`（零双计）。
- **对齐 WAN 流量对账有符号差额与比值展示**（`daemon.py`、`index.js`）：
  - 保留真实「采样与 WAN 比值」（超过 100% 不再封顶掩盖），正差显示「待核实差额」、负差明确标黄提示「采样超出」，且不再隐藏采样识别率。

---

## [v2.5.5-1] - 2026-12-31

### ✨ 新增 (Added)
- **OpenClash VPS 代理隧道「净差额对账」与 Clash 小猫咪图标**（`daemon.py`、`icons.js`）：
  - 对命中的 OpenClash VPS 代理节点建立 30 分钟动态内存缓存（不写入公开特征库，避免污染其他用户）；
  - 采用净差额公式 $\Delta_{\text{OpenClash}} = \max(0, T_{\text{vps}} - A_{\text{clash}})$，仅将加密封装开销、短连接漏采与节点自检/多路复用等净差额归入 `OpenClash`，**彻底杜绝“明文应用 + 加密隧道”双重统计**，同时让各应用流量之和与总流量对齐；
  - 为 `OpenClash` 新增专属蓝紫渐变 **Clash 小猫咪 SVG 图标**。
- **全页面底部版本号状态栏**（`daemon.py`、`index.js`）：`status.json` 动态读取真实已安装版本号（替代旧硬编码 `2.2.0`），并在所有标签页（首页概览 / 特征库 / 应用管控 / 防火墙）底部统一展示 `FlowWall v版本号 · 统一流控防火墙` 与联系链接。

### 🐛 修复 (Fixed)
- **修复 PPPoE 拨号接口下 `_detect_wan_ipv4()` 正则匹配失败导致 `router_out` / `wan_vpn` 未生效、产生大量“未采集”差额的 Bug**（`daemon.py`）：
  - **根因**：PPPoE 接口的 `ip -4 -o addr show` 输出格式为 `inet <ip> peer <gw>/32`（IP 后无 `/`），旧正则 `\binet\s+(\d+...)/` 匹配返回空字符串，导致路由器本机出站与 WAN 隧道流全部未进入统计。
  - **修复**：改为兼容 PPPoE 与 DHCP/静态的 `\binet\s+(\d+\.\d+\.\d+\.\d+)(?:/|\s+)`，实测实时采集覆盖率立即恢复至 **100%**（1h/24h 覆盖率迅速回升至 92.8%+）。
- **修复首页环形图中心总流量与应用求和不一致、以及 `wan_mismatch` 导致识别率显示 `—` 的前端问题**（`index.js`）：
  - 环形图中心固定展示「应用总流量」，确保所有应用切片求和与中心总流量 100% 一致；
  - 移除 `wan_mismatch` 对 KPI 识别率和环形图识别率的 `—` 屏蔽（局域网/NAS 流量略高于 WAN 时不再隐藏识别率）；
  - 精简 WAN 汇总条，移除旧版容易误导的 `已采集未识别 + 未采集` 文案，清晰展示 `WAN 总流量`、`应用总流量`、`WAN 覆盖率` 与 `未识别`。

---

## [v2.5.4-1] - 2026-12-31

### ⚡ 优化 (Improved)
- **应用总流量与 WAN 出口流量全面对齐（零双计 + 补齐 OpenClash 下行与路由器本机非代理出站）**（`daemon.py`、`index.js`、`icons.js`）：
  - `poll_clash_sidecar()` 采集非直连代理节点 IP 集合与每条代理连接的真实 `upload/download` 字节：对内网 Fake-IP 连接取 `max(conntrack 增量, OpenClash 连接增量)` 补齐 TPROXY/TUN 下行差额且绝不双计；
  - 对路由器本机出站流（`src == wan_ip`）精准跳过已由内网计过的代理节点 IP，将其余路由器本机真实流量（OpenClash 链式/探测隧道、DDNS、系统更新等）归入「路由器本机」并识别归类（`路由器/代理隧道` 等）；
  - 当内层解密 LAN 入站流（如 `远程桌面RDP`）活跃时自动跳过外层 `wan_vpn` 封装流，彻底消除 WireGuard + RDP 内外层双计；
  - 首页 KPI 清晰并列展示「采样识别率」与「WAN 采集覆盖率（采样 / WAN）」，并将默认全量快照发布间隔优化为 `3` 秒以降低 CPU/写盘开销。
- **第三方测速节点全自动识别加强**（`matcher.py`）：对 ≥9 字符超长专属关键词（如 `speedtest`）放开位置限制，`mtelspeedtest2.cyberpig.tech` 等任意命名测速节点均可准确命中 `Speedtest`。

---

## [v2.5.3-1] - 2026-12-31

### ✨ 新增 (Added)
- **DeepSeek / OpenAI 兼容 AI 自动学习补全规则模块**（`flowwall/ai_learner.py`、`sigdb.py`、`learner.py`、`flowwall-ctl`、`rpcd_backend.py`、`luci.flowwall`、`luci-app-flowwall.json`、`index.js`）：
  - 在「特征库」页新增「🤖 AI 智能学习补全」面板，支持任意用户填入自己的 DeepSeek 或 OpenAI 兼容 API Key（仅存本机 `/etc/flowwall/ai_config.json` `0600` 权限，绝不打包外泄）；
  - 支持 **每 24 小时自动定时学习**（`flowwall-ctl ai-learn`）与 **页面一键手动运行**，自动分析最近 24h 未识别域名并创建应用/补全高置信度特征写入 `ai_learned.json`（内置防幻觉与共享 CDN 护栏 + 更新前自动快照 + 秒级热重载）。
- **全球 Speedtest / 测速节点全自动识别**（`builtin.json`、`matcher.py`、`sigdb.py`）：支持全球任意运营商托管测速节点（如 `ookla-speedtest.hgconair.hgc.com.hk`、`speedtest.three.com.hk`、`speedtest.dropmail.icu`、`*.ooklaserver.net`、`cdn.ziffstatic.com`、`speed.cloudflare.com` 及 Ookla TCP/8080 载荷特征），并统一归一为 `Speedtest`。

### 🐛 修复 (Fixed)
- **补齐 LuCI RPCD ACL 权限白名单**（`luci-app-flowwall.json`）：新增 `lookup_app_sigs`、`get_ai_config`、`save_ai_config`、`run_ai_learn` 权限声明，彻底解决网页端调用「自动联网获取特征」与「AI 自动学习」被 `rpcd` 拦截的问题。
- **未识别历史明细实时自动消隐**（`daemon.py`）：新增规则或 AI 学习入库后，历史未识别明细中已命中新规则的域名立刻自动隐藏，无需手动重置统计。

---

## [v2.5.2-1] - 2026-12-31

### ✨ 新增 (Added)
- **添加应用向导（手动添加 + 自动联网获取特征并回显）**（`flowwall/app_lookup.py`、`rpcd_backend.py`、`luci.flowwall`、`index.js`）：
  - 在「特征库 → 3. 添加应用」输入任意中英文应用名或域名（如 `小红书`、`Steam`、`哔哩哔哩`、`剪映` 等），点击 **「🔍 自动联网获取特征」** 即可自动从开源规则库（`v2fly/domain-list-community` + `blackmatrix7/ios_rule_script`，支持 GitHub 直连与国内镜像回退）及本机 DNS 历史检索特征；
  - 获取结果按 **精确域名 / 后缀域名 / IP 网段** 分类标签可视化回显并填入可编辑框，支持自由增删后一键保存至 `custom.json` 秒级热生效。
- **补齐外网/VPN 入站流量与路由器 WAN 隧道采集识别**（`daemon.py`、`sigdb.py`、`icons.js`）：
  - 外网/VPN 连入内网设备（如远程桌面 `3389`、SSH `22`、NAS 服务）自动归属对应终端并统一识别为 `远程桌面RDP`（配微软官方风格红底双箭头矢量图标）/ `SSH远程连接` / `VPN/内网穿透`；
  - 公网直连路由器 WAN 口的 UDP/VPN 隧道自动归属「路由器本机」并识别为 `VPN/隧道`，不与 OpenClash 代理节点重复计数；
  - 统一 `动态DNS` / `DDNS` / `DuckDNS` / `Dynu` 归类为 `DDNS服务` 并配置专属地球图标。
- **「全部未识别流量明细」SQLite 持久化与全窗口对齐**（`daemon.py`、`rpcd_backend.py`、`index.js`）：
  - 新增 `hourly_unknown` 数据表按小时持久化记录全部未识别目标，重启不丢失，随首页 `1h / 24h / 7d / 31d` 窗口全量展示并自适应撑满卡片底部滚动。
- **新增固定离线回放基准测试集**（`tests/benchmark_replay.py`），量化校验准确率、识别率、字节覆盖率、误判率与资源占用。

### ⚡ 优化 (Improved)
- **域名匹配算法升级为严格「全匹配 > 通配符 > 最长后缀 > 优先级」**（`matcher.py`、`daemon.py`），杜绝宽泛父域名抢走更具体的子应用流量。
- **DPI 引擎与前端交互多项加固**（`voter.py`、`daemon.py`、`sniffer.py`、`icons.js`、`index.js`）：
  - `voter.py` 启用分档置信度下限（单个泛化弱证据 `tls_alpn` 无法误定具体应用）；
  - `daemon.py` 将连接级 TLS/QUIC 握手 SNI 提到 DNS 缓存之前，升级 300s 多候选防覆盖表，重构 OpenClash 完整 5 元组防冲突索引，单终端补齐独立 `duration_apps` 与有界 `OrderedDict`；
  - `sniffer.py` 提升 `MAX_PAYLOAD` 至 `2048` 并新增有界 2-包 TLS ClientHello/证书链拼接（最坏内存 `< 256 KB`）；
  - `index.js` 优化「应用管控」中文输入法原地搜索不掉焦点、修复环形图 360° 闭合精度、强化悬停暂停刷新与 `_viewEpoch` 防竞态，并保留 WAN 出口总量参考对照。

### 🐛 修复 (Fixed)
- **修复多引擎平票时把明确可识别应用（如 `login.live.com`、`cn.bing.com`、`飞牛NAS` 端口）直接判成「未识别」的严重 Bug**（`voter.py`），平票时按强证据优先级自动胜出。
- **修复客户端随机源端口 (`sport`) 误撞服务端端口规则的 Bug**（`voter.py`），改为仅匹配目的服务端端口 `dport`。
- **修复粗粒度 nDPI `l7_proto`（如 `TLS.QQ`）误覆盖具体子应用（如 NAS 微信 `aewebpodproxy.weixin.qq.com`）的问题**（`daemon.py`）。
- **修复内网访问路由器本机管理 IP 误入未识别、以及「活跃应用」条混入「未识别」图标的问题**（`daemon.py`、`index.js`）。

---

## [v2.5.1-1] - 2026-12-31

### ⚡ 优化 (Improved)
- **L7 抓包网卡自动适配所有 OpenWrt 拓扑**（`daemon.py`、`sniffer.py`）：不再写死 `br-lan`，自动探测 `br-lan` / `network.lan.device` 并在不存在时自动回退至 `AF_PACKET` 全网卡监听，彻底解决旁路由/自定义网桥环境下 L7 抓包静默退出导致无法自学习的问题。

### 🐛 修复 (Fixed)
- **彻底修复长连接流量被虚高统计 15×～100× 的严重 Bug**（`daemon.py`）：
  - **根因**：Linux 内核 `/proc/net/nf_conntrack` 在高频读取时存在无锁 `seq_file` 哈希表遍历竞态，导致长连接偶发漏读后被误判为“新连接”，反复重复累加整条长连接的累计字节。
  - **修复**：为 `self._prev_ct` 增加 **45 秒连接记忆宽限期 + 启动 2 轮预热采样**，彻底根治重复累加；同时在 `ja4_ctx` 自学习中严格过滤 `198.18.0.0/15`（OpenClash Fake-IP）与私有网段。
- **彻底修复部分外部用户「特征库 → 本地持续自学习」长期显示 `0` 的问题**（`daemon.py`、`learner.py`、`sniffer.py`）：
  - 启动后首轮自学习等待时间由 **10 分钟缩短至 45 秒**；
  - `maybe_learn_l7fp()` 每 60 秒写入新 JA3/JA4/JA4_CTX 指纹后立即同步刷新 `learn_state.json`，且 `load_state()` 实时叠加磁盘特征数；
  - 结合上述网卡自动探测与 `status.json` 兜底候选源，任何干净 OpenWrt 路由器（含旁路由）安装后约 1 分钟内即可看到真实的非零自学习增长。
- **彻底修复「未识别列表」残留已识别应用的问题**（`daemon.py`）：
  - 当流在后续数据包/轮询中被识别后，立即从 `_unknown_flows` 实时剔除；并在生成 `unknown_top` 时自动清理已命中特征库域名、超过 1 小时过期以及路由器本机/回环的残留条目。
- **彻底修复 OpenClash 代理节点 IP 污染 `real_dst` 导致大流量误判的 Bug**（`daemon.py`）：仅 `DIRECT` 直连流量解包 `remoteDestination`，走代理节点的流量仅保留真实域名 `host`，杜绝代理节点 IP 劫持其他应用流量。
- **修复 IPv6 过滤缺失导致出现 `::1` 与路由器本机 IPv6 伪终端的 Bug**（`daemon.py`）：自动剔除回环与路由器本机 IPv6，并修复 `pending_db` 时长小数问题。

---

## [v2.5.0-1] - 2026-12-30

### ✨ 新增 (Added)
- **软件在线检查更新 + 手动/自动双模式升级**（`flowwall/updater.py`、`rpcd_backend.py`、`flowwall-ctl`、`luci.flowwall`、`index.js`）：
  - 在「特征库」页新增「软件版本与在线更新」面板，支持自由切换 **手动更新（默认，按需点击）** 或 **自动更新（每天 04:50 静默拉取升级）**。
  - 支持 GitHub 直连 + 国内加速镜像（`ghfast.top` / `gh-proxy.com`）自动回退，100% 适配 `python3-light`（零 `urllib/ssl` 依赖），下载后严格校验 `.ipk` 包体结构（`debian-binary` / `control.tar.gz` / `data.tar.gz`）防残包覆盖，并在后台独立会话安全安装重启。

### ⚡ 优化 (Improved)
- **底层 DPI 引擎稳定性与精准度全面加固**（`sniffer.py`、`voter.py`、`sigdb.py`、`enforcer.py`、`learner.py`、`daemon.py`）：
  - `sniffer.py` 新增 `merge_l7_meta()` 增量合并后续报文解出的 TLS 证书/SPLT/具体协议字段，避免泛化协议标签覆盖具体协议。
  - `voter.py` 对 `l7_proto` 投票去重，并在共享域名多候选冲突时优先采信 `payload_ac / http_ua / l7_proto` 强证据；`daemon.py` 禁止共享域名反杀已确认的具体应用。
  - `sigdb.py` 将 `ja4_prefix_map` 按前缀长度倒序匹配（最长前缀优先）并优先命中精确 `ja4_map`。
  - `enforcer.py` 单机限速补齐 **IPv6 (`ip6 saddr/daddr`)** 支持，为 `nft` 命令增加超时异常保护，并对 `_applied_endpoints` 增加 `4096` 上限与过期淘汰防内存增长。
  - `learner.py` 移除与守护进程并发冲突的重复 `flowwall-learn` cron 任务。

### 🐛 修复 (Fixed)
- **修复华为云广州 `110.41.0.0/16` UDP 流量被旧版 nDPI 误判为 `Hamachi` 的问题**（`builtin.json`），并将 `turns.goog` 从 `实时音视频通话 (RTC)` 修正归入 `Google服务`。

---

## [v2.4.0-1] - 2026-12-30

### 🐛 修复 (Fixed)
- **彻底修复干净 OpenWrt 路由器上「本地自学习始终 +0 条」的问题**（`daemon.py`、`learner.py`）：
  - **根因**：此前 `AutoLearner` 的 3 条学习轨道分别依赖 `ntopng`、`OpenClash` 和 `/tmp/dnsq.log / AdGuardHome`，普通未装这些插件的干净路由器一运行就全是 `+0 条`，且统计漏算了 `l7fp_learned.json`（JA3/JA4/JA4_CTX）。
  - **修复**：新增 **Track 0 原生自学习轨道** —— 守护进程直接导出 FlowWall 内置 `AF_PACKET` 七层抓包确认的专属公网 `/32` IP（`/tmp/flowwall/native_learn_candidates.json`），零外部插件依赖即可全自动自学习；同时将 `l7fp_learned.json` 计入自学习总规模，并把 JA4 / `ja4_ctx` 学习周期优化至 60 秒（纯度仍严格 ≥95%）。

### ✨ 新增 (Added)
- **「应用管控」页（原「应用动作与流控」）新增「全库 2,300+ 应用实时搜索与一键管控」**（`daemon.py`、`luci.flowwall`、`index.js`）：新增零 Python 8ms `app_catalog` 目录接口，输入任意应用名即可实时检索整个特征库，哪怕当天未产生流量也能提前对全网或指定终端一键禁网/恢复。
- **重绘官方风格矢量图标**（`icons.js`）：为 `Google Play`（四色官方三角棱镜）、`Emby / Jellyfin 影音`（官方绿色菱形播放标）、`华为智慧生活`（官方蓝色智慧家居屋顶+Wi-Fi标）、`Hamachi`（官方蓝色三节点三角标）、`WebSocket通信`（双向全双工箭头）与 `重庆本地服务` 升级高辨识度矢量图标。
- **顶部状态栏新增作者 Telegram 联系方式胶囊**（`index.js`）：在「flowwalld 引擎运行中」左侧展示带纸飞机 SVG 图标的 `@DsFirewall` 快捷链接（亮/暗主题自适应）。
- **新增「WorkBuddy」AI 助手特征与图标**（`builtin.json`、`icons.js`），并补充 `rt.turns.goog` 与 `ttplayer` User-Agent 特征。
- **Nginx `Cache-Control: no-cache` 防浏览器旧缓存机制 + 升级自动清理残留**（`build-ipk.sh`、`postinst`）：打包全局归一化 `755/644` 权限（零 `600/700` 权限），升级时自动清理旧 `.bak*`、`__pycache__` 和 LuCI 缓存，并自动配置 nginx `no-cache` 彻底避免 Edge/Chrome 卡旧版 JS。

### ⚡ 优化 (Improved)
- **重构「应用管控」终端监控布局为「单卡片 + 终端下拉切换器」**（`index.js`），并升级首页第 4 张 KPI 卡片为 **`安全防线（拦截 / 封禁 / 威胁库）`** 斜杠分项展示。
- **全库重复与大小写碎片应用名大清洗**（`sigdb.py`）：统一归并 Google（14 项 → `Google服务`）、Microsoft（`Microsoft / Microsoft 365 / Azure云服务 → Microsoft / M365`、`windows更新 → Windows更新`、`微软Bing → Bing搜索`、`MSN → MSN资讯`、`Teams/Skype → Microsoft Teams`）、GitHub、华为云、Apple、阿里/腾讯/百度/字节/Cloudflare 等 55+ 项重复马甲，保留全部核心独立应用。

---

## [v2.3.0-1] - 2026-12-30

### ✨ 新增 (Added)
- **企业级加密流量 DPI 四件套升级（借鉴 nDPI 5.0 / Cisco Mercury / 深信服 / 华为 / Palo Alto）**：
  - **nDPI 5.0 统一指纹 + 被动 TLS 服务端证书提取**（`l7_inspector.py`、`sniffer.py`、`sigdb.py`、`voter.py`）：标准 FoxIO `JA4`（TCP `t...` / QUIC `q...` 双支持）+ 旁路被动解析服务端证书 SHA-1 与 SAN 域名（纯 Python 零 OpenSSL 依赖，DoH/无 DNS 也能识别）+ TCP 栈指纹（TTL/Window）。
  - **Cisco Mercury 目标上下文复合指纹 `ja4_ctx`**（`sigdb.py`、`voter.py`、`daemon.py`）：支持 `(JA4 + 目标 /24 或 /16 网段)` 联合匹配与高纯度自学习，彻底解决共享 CDN 上同厂多应用仅靠 IP/域名无法区分的难题。
  - **深信服 / 华为 / 飞塔同款 SPLT 包长序列引擎**（`l7_inspector.py`、`sniffer.py`、`voter.py`）：记录每条加密流前 16 个包的带方向载荷包长与到达间隔（IAT），毫秒级识别纯加密实时通话（`realtime_rtc`）、高频游戏小包（`game_udp`）、无损音频流、视频流与大文件下载。
  - **65 款主流国内外应用开箱即用通用七层特征库**（`builtin.json`）：内置微信 MMTLS 字节偏移、QQ OICQ、SMB2/3、MQTT、RTSP、OpenVPN、Tailscale、Emby/Jellyfin、RDP、钉钉、企业微信、哔哩哔哩、快手、小红书、爱奇艺、腾讯视频、优酷、网易云音乐、QQ音乐、酷狗、Spotify、YouTube、Netflix、百度网盘、阿里云盘、夸克、迅雷、淘宝、京东、拼多多、支付宝、美团、Discord、Zoom、WhatsApp、原神、王者荣耀、暴雪战网、Minecraft、华为应用市场、华为音乐等跨设备通用七层特征（AC 字节魔数 / HTTP UA / 专属端口 / 行为画像）。
- **华为音乐内置特征与专属图标**（`builtin.json`、`icons.js`）：新增 `huawei_music`（优先级 `170`，高于通用华为云），覆盖 `music.hicloud.com`、`himusic.hicloud.com`、`tingmall.com`、`music.dbankcloud.cn`、`music.dbankcdn.cn`、`*music*.hicloud.com`、`*audio*.dbankcdn.cn` 及 `HiMusic/`、`HuaweiMusic/`、`com.huawei.music`、`com.android.mediacenter` User-Agent；同步将 `cdnhwc1/3.com`、`dbankcdn.cn/com` 加入共享 CDN 防串台保护。

### ⚡ 优化 (Improved)
- **秒开页面优化（零功能缩水，打开速度提升 50~100 倍）**（`daemon.py`、`luci.flowwall`、`rpcd_backend.py`、`index.js`）：
  - `luci.flowwall` 的 `status` 接口升级为零 Python 纯 Shell 极速直出（直接读取守护进程热态输出的 `/tmp/flowwall/status_rpc.json`，耗时从 **513 ms → ~4 ms**，写操作自动失效缓存保证即时生效）。
  - `get_logs` 移除冗余的 3.4 万条特征库全量重编译，耗时从 **412 ms → ~20 ms**。
  - 前端首屏 `load()` 改为仅拉取极速 `status` 立即渲染「首页概览」，350ms 后在后台静默预取「特征库 / 防火墙」数据，彻底消除进入页面前 4 个 Python 进程并发卡顿。
- **Palo Alto App-ID 同款七层握手直提与 DNS 反查拆层**（`voter.py`）：调高 `http_ua / tls_ja4 / tls_cert / tls_ja3 / l7_proto` 归属权重，并将从实时 TLS ClientHello / QUIC Initial 报文里直接解出的握手特征独立于 `dnsmasq` DNS 缓存反查（`domain_opt`），大幅提升跨设备通用纯特征识别率；同步修复 `ua_ac` 大小写敏感导致混写 `User-Agent` 漏匹配的问题。
- **完全原生跟随路由器 LuCI 主题（支持亮/暗实时无刷新切换）**（`index.js`）：
  - 直接绑定 Vantage（`--card-bg-color / --text / --text-2 / --border-color`）、OpenWrt Bootstrap（`--background-color-high / --text-color-highest / --border-color-medium`）及 Argon/Material/FastNet/iStore 主题变量，新增 `MutationObserver` 实时监听主题切换按钮实现无刷新同步变色。
  - 修复暗色主题下 KPI 大数字、悬停弹窗、模态框与状态徽章对比度问题，SVG 饼图中心文字自动跟随 `currentColor`；前端指纹标签统一更新为 **TLS JA4 / 证书 / ALPN 指纹**。
- **彻底根治「番茄小说」抢占字节系其他应用（抖音 / 红果短剧 / 豆包 / 飞书）流量**（`daemon.py`、`learner.py`、特征库清理）：
  - 将字节全系共用穿山甲广告与埋点域（`zijieapi.com`、`pglstatp-toutiao.com`）纳入共享 CDN 保护名单，禁止 `ja4_ctx` 在共享 CDN 网段上学习归属。
  - 清理 `番茄小说` 规则中混入的 7 条字节全系通用广告域名（`ads3/5-normal*.zijieapi.com`、`p3/6/9-ad-sign.byteimg.com`）及误学的 `42.236.83.0/24` 上下文指纹。

---

## [v2.2.0-1] - 2026-12-29

### ✨ 新增 (Added)
- **全自动亮色 / 暗黑主题无缝适配（`detectDarkMode` + CSS 变量）**：自动检测 Argon Dark / Kucat Dark / OpenWrt 24.10 暗黑主题与 Vantage 亮色主题背景亮度，自动切换卡片背景、边框、文字、按钮与 SVG 环形图配色，彻底解决暗黑主题下“白底白字看不见”的问题。
- **自动硬件性能档位（高性能 / 均衡 / 轻量节能）+ 零 Python 启动 `live` 接口**：
  - 将 `/usr/libexec/rpcd/luci.flowwall` 升级为纯 `sh` 极速分发器，`list` 注册与高频 `live` 轮询均在 `~1ms` 内完成、零 Python 解释器启动开销（CPU 占用直降 **90%+**）；
  - 启动自动检测 CPU 架构与内存，x86 / ≥1GB 路由默认高性能 `350ms` 刷新，512MB 低配 ARM 路由自动切入轻量节能档流畅运行。
- **「当前未识别流量 Top 15」+ 一键归类入库**：在「特征库」页直接展示未识别目标 IP、端口、抓到的 Host/UA 与流量，一键归类立即热生效。
- **FlowWall 原生安全监控主面板 + 自动封禁一键解封 + 威胁情报每日定时更新**：卸载 Gately / banIP 后自动隐藏无数据的旧面板，集中展示原生蜜罐、威胁情报、自动封禁列表（支持一键解封）及异常事件，并在凌晨 04:45 自动更新威胁情报库。
- **终端手动改名 / 改类型 + 单设备限速（Mbps）**：在「应用动作与流控」终端卡片点击「备注/限速」即可自定义设备别名、纠正设备类型并下发 `nftables` 单机上下行限速。
- **公共发版自动剥离私人规则 + GitHub Actions CI**：打包公开 `.ipk` 时自动过滤私人端口规则，新增自动化语法与单元测试 CI。

### ⚡ 优化 (Improved)
- **彻底根治字节系应用串台（红果短剧 ↔ 番茄小说、汽水音乐 ↔ 抖音）与多引擎投票引擎升级**：
  - 保留并整合 CNAME 中段窗口匹配（`matcher.py` `_lookup_window`）、完整 DNS 标签关键词匹配与 L7 SNI 自动回填；
  - 重构 `flowwall/voter.py` 为单次加权投票（消除双重扫描 CPU 开销），取消 `sni + domain_opt` 同域名重复计分，增加大桶应用降权保护（防止 `Cloudflare` 压死 `Cloudflare Tunnel:7844`），并输出真实底层命中层（消除前端无法识别的 `"vote"` 隐身层）；
  - 在 `builtin.json` 为 `汽水音乐`（`*-luna*.douyinvod.com` 等）与 `红果短剧`（`*hongguo*` / `*dragon*` / `*novel*.douyinvod.com` / `fqnovelvod.com`）补充高优先级通配符；
  - 禁止将字节共享 CDN 域名 IP 固着到单应用，并在 `fqnovel.com` 共享域加入「持续大包视频流 → 红果短剧 / 小包文本 → 番茄小说」行为仲裁。

## [v2.1.1-1] - 2026-12-29

### 🐛 修复 (Fixed)
- **修复其他网段路由器（如 `192.168.1.x` / `192.168.x.x` / `10.0.0.x`）安装后识别不到流量的问题**：移除 `DEFAULT_CONFIG` 中硬编码的 `10.172.100.` 网段，改为启动时通过 `br-lan` / `uci` 全自动探测当前路由器 LAN 网段与 WAN 口，并默认支持所有 RFC1918 内网段开箱即用。
- **修复纯净版 OpenWrt（仅装 `python3-light`）安装后 LuCI 报 `RPC call to luci.flowwall/status failed with error -32000: Object not found` 的致命兼容性问题**：
  - 将 `security_logs.py` 中的 `ctypes` 与 `l7_inspector.py` 中的 `gzip` 改为可选延迟/容错导入（OpenWrt `python3-light` 默认不含 `python3-ctypes`）；
  - 优化 `luci.flowwall` 的 `list` 注册流程，确保 `rpcd` 在任何精简 Python 环境下都能稳定注册接口。
- **彻底修复首页三环形图左侧下沉不齐的问题**：锁定三图标题栏统一固定高度 `height: 32px`、显式压制主题全局按钮高度（`height: 24px; min-height: 0`）并垂直居中对齐环形图与图例。

---

## [v2.1.0-1] - 2026-12-29

### ✨ 新增 (Added)
- **纯 Python 零依赖 QUIC v1/v2 Initial 包解密引擎（`flowwall/quic_parser.py`）**：按 RFC 9001 / RFC 9369 规范原生解密 UDP/443 QUIC 首个 Initial 包并重组 `CRYPTO` 帧，直接提取内嵌 TLS 1.3 ClientHello（真实 SNI、ALPN、JA3/JA4），不依赖 DNS 即可精准识别 YouTube / Google / 抖音 / 飞书等 QUIC 加密流量。
- **多维设备指纹识别与异常行为告警（`flowwall/device_fp.py`）**：结合 MAC OUI 厂商库 + 主机名 + 活跃应用特征自动识别终端类型（💻电脑 / 📱手机 / 🖥️NAS / 📡路由器 / 🏠智能家居），并在终端卡片展示设备类型徽章与「办公/工具 vs 娱乐」时长占比；自动检测新设备首次接入与单设备 24H 流量突增告警。
- **新增 `luci.flowwall.reset_stats` 统计一键重置接口**：支持清空 FlowWall 历史流量与时长统计并热重置守护进程内存计数（同时联动重置路由器首页 `vt-flow` 统计）。

### ⚡ 优化 (Improved)
- **大幅提升纯特征 / 非域名识别率（零准确率损失）**：
  - 新增**实时单应用专属服务端 IP（`/32`）自动固着 + 冲突免疫机制**：具体非大桶应用的独享公网 IP 自动晋升为 `ip_cidr` 非域名特征；一旦同一 IP 出现 ≥2 个不同具体应用立即驱逐进 `_shared_ips`，确保零 A→B 误判；
  - 保护高置信非域名层（`port`、`payload_ac`、`payload_regex`、`http_ua`）不再被域名层倒退覆盖，修复 `华为智慧生活 (tcp/5683, 5685)` 被倒退回 `domain_opt` 的问题。
- **真正 15 秒实时识别率滑动窗口 & 350ms 毫秒级活跃应用刷新**：
  - 守护进程新增环形实时采样缓冲 `_rt_ring` 与高频轻量 `/tmp/flowwall/live.json`，首页「综合识别率」切到 **`实时`** 时显示真正最近 15 秒的实时滑动识别率与实时流量，并按 `350ms` 局部动态刷新；
  - 活跃应用栏升级为 **`350ms` 毫秒级局部刷新**，标题精简为 `活跃应用 (N)`（去除「秒级刷新」字样），并新增**鼠标悬停暂停刷新**防跳动（移出后自动恢复），同时修复 `luci.flowwall.live` 接口缺陷。
- **首页环形图区升级为三图一排**：
  - 图 1（合二为一，标签切换 `流量消耗 | 使用时长`）：应用流量消耗分布 / 应用使用时长分布；
  - 图 2（独立一格）：仪表盘同款 **「全量应用识别」大环形图**（正中大字显示实时流量识别率，完整展示全部已识别应用 + 红色未识别）；
  - 图 3（独立一格）：**「识别分层流量占比」** 独立拆出并排展示。

### 🐛 修复 (Fixed)
- **彻底修复路由器首页「流量识别 → 重置」按钮超时卡死与未清零的问题**：卸载 OAF 后首页重置按钮已切换至 `luci.flowwall.reset_stats`，并将停服务→WAL 截断清空 `flowwall.db` 与 `/etc/local-sec/flow.db`（`flow` / `wan_flow` / `app_dur`）→清理 `/tmp` 缓存→重启服务改为独立后台会话执行，避免 `rpcd` 超时中断导致 `flowwalld` / `vt-flow` 停服或数据延迟。

---

## [v2.0.0-2] - 2026-12-29

### ✨ 新增 (Added)
- **单包原生集成安全防护引擎（`flowwall/security_engine.py`）**：免安装 banIP / Gately，内置开源威胁情报订阅（Spamhaus DROP / Feodo C2 / Blocklist.de SSH / FireHOL L1 / EmergingThreats）、蜜罐诱饵端口捕获、SSH 暴破自动封禁、高频端口扫描 / SYN 泛洪拦截，并在「防火墙」标签页提供可视化一键开关与热生效控制中心。
- **识别率滚动时间窗**：首页「综合识别率」支持 `实时 / 1小时 / 3小时 / 24H / 7天 / 31天` 六档切换。
- **全功能独立安装包**：打包输出 `luci-app-flowwall_2.0.0-2_all.ipk`（内置 959 应用图标、33,000+ 特征库与原生安全引擎），支持单包即装即用。
- **开源文档与致谢**：完善 `README.md`、安装/卸载指南、开源协议与引用致谢、Telegram 联系方式 `@DsFirewall`，并正式发布至 GitHub。

### ⚡ 优化 (Improved)
- **防 A→B 跨应用误判**：
  - 专属业务端口（如 `Cloudflare Tunnel:7844`、`华为智慧生活:5683`）优先于宽泛云网段匹配；
  - 扩充大桶/共享云应用列表（`Google服务`、`Cloudflare`、`华为云`、`阿里云`、`腾讯云`、`字节监控` 等），存在具体 SNI/域名时自动二次细化到真实子应用；
  - 新增多应用共享 JA3 自动驱逐（`shared_ja3s`）与多应用共享 `/24` 自动驱逐，杜绝单指纹/同网段跨应用劫持；
  - `host_keyword` 增加泛词过滤与短词标签边界约束。
- **动作级行为精准化**：
  - 修正非视频类应用（如 `Microsoft 365`、`飞牛NAS`、`联想服务`、`华为应用市场`）大文件拉取被误判为 `视频/直播` 的问题，统一归类为 `下载`；
  - 新增 `音乐/音频` 动作分类，并将 `Qwen/千问/元宝/Grok/Cursor` 纳入 `AI_APPS`。
- **多屏与移动端响应式适配**：
  - 全面适配 **23/24 寸（1080p）、27 寸（2K）、32 寸（4K）显示器**与**手机移动端**；
  - 首页保留三合一环形饼图（时长分布 + 流量分布 + 识别分层）与 1 秒级活跃应用图标条；
  - 首页底部重构为三栏一排（Top 10 排行 + 识别引擎命中分层 + 全网动作级流量分布），Top 10 采用双行紧凑布局避免徽章竖排与长 IPv6 挤压；
  - 清理顶部状态栏冗余字样（`● flowwalld 引擎运行中`）。
- **路由器首页状态栏无缝切换**：路由器原有首页「流量识别」与「安全监控」已全面切换为读取 FlowWall 数据源，安全卸载 OAF、智能流量识别、动作与 DPI、Gately、banIP 后状态栏持续正常展示。

### 🐛 修复 (Fixed)
- **修复原生防扫描误封代理节点/外网回程的问题**：在 `table inet flowwall` 的 `input` 与 `forward` 链置顶放行 `ct state established,related accept`，并将蜜罐与防扫描规则严格限定为 `ct state new` + `tcp flags & (fin|syn|rst|ack) == syn`，彻底避免把外网/中转节点返回的 `SYN+ACK` 回程包误判为端口扫描。
- **修复大威胁情报集加载超时**：将 `nft -f -` 执行超时由 `8s` 调整为 `30s`，确保 7,000+ 条威胁情报网段稳定加载。
- **修复未识别流量动作写入 `None` 的边界情况**：增加动作非空兜底。
