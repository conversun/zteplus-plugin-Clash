# 岚路验证记录

## v0.3.3 修订号 14 · Telegram 手机客户端联调

2026-12-26，在 BE6800 Pro+ 和 ZTEPlus 2.3.2 上使用已安装的未签名开发版及一台已登录的手机。对照用户操作与岚路的活动连接，按手机来源、接入方式和 Telegram 官方 IPv4 网段核对流量。下文较早的隔离测试保留各自当时的验证范围。

| 场景 | 设置 | 客户端与路由器观察 |
| --- | --- | --- |
| 应用内 SOCKS5 | 全屋分流关闭，手动代理仅允许测试手机 | 手机可加载新内容。3 条 TCP 443 连接显示为 SOCKS5 手动代理，同一批连接在 17 秒内新增下载 41,402 字节。 |
| 自动分流 | 社区模式，内置规则开启，手动入口、应用内代理和手机 VPN 均关闭 | 新消息和图片加载成功。13 秒内从 3 条增加到 9 条「Telegram IP · 默认出口」连接，新增 6 条共下载 695,138 字节，无活跃手动代理连接。 |

两轮观察中代理接入失败和满槽拒绝计数均为 0。自动分流期间 Telegram 直连历史失败计数保持 22，未新增。两组数据是连接快照，不能据此推算带宽或长期稳定性。

没有核对设备上开发包的文件哈希，也未进行签名包覆盖升级、首次登录、主动发送消息、通话或原生 IPv6 接管测试。证书报错反馈仍需在对应服务商线路上复测。

## v0.3.3 修订号 14 · 发布前复审回归

2026-12-26，详见 [修复前证据与决策](MAINTENANCE.md)。下文各节为本次复审之前的记录，QUIC 超时和回收以本节为准。

### 新增回归测试

- TestQUICSingleAddressCancellation 在同一地址保留八条流，每轮交替普通失败、取消后返回关闭错误与迟到成功。复用时保持调用方的 10 秒截止时间，始终只创建一份适配器。此处验证拨号预算，协议自身的握手限制仍生效。TestQUICConcurrentCancel 同时取消 32 次进行中的拨号，保留原流与首选端点。
- TestQUICFailureLimitWithLongStreams 覆盖连续三次失败后的替换、三份旧端点带流时保留最后一份、成功清零与关闭回收。TestCachedQUICFailsOverWithActiveStream 检查多地址首次最多 4 秒、同一次调用重查并切换、旧流释放后关闭。TestQUICLoopback 使用真实 Hysteria2、TUIC 回环握手，注入一次失败后验证新旧流回显和 UDP 套接字释放。取消及连续失败由测试适配器模拟。
- TestManualConnectAuthority 验证三种 Host 写法。TestManualUploadRejection 先发送状态行、再令上传写入失败，观察到半关闭后发送余下响应，401、413 与正文均完整。无响应时用 40 毫秒代替生产的 5 秒等待，确认返回 502 并回收。
- TestEventsPauseAndDirectFailure 模拟暂停保存失败和五次直连超时，详细模式只有一条暂停错误，直连单计，正常暂停有一条成功消息。TestPinHTTPOptions 验证旧本地绑定加载、相同参数更新、路径变更及移除参数拒绝。TestSingBoxDisabledTLS 验证明文 HTTP 的空字段和错误类型、有效安全设置、必须加密的协议。

### 本机与 BE6800 Pro+ 真机结果

- Windows 和 Linux ARM64 的 go vet（integration）通过。Windows 运行 `go test -mod=readonly -race -tags integration -count=3 -timeout 120s ./...` 通过。两套宿主 SDK 的 Chromium 面板测试、规则校验、两个版本的 Go 和 Python 包验证器通过。ARM64 未签名包 6,532,096 字节，SHA-256 为 `83aa2030d229a90126fbffe6604de469c97eb3f6222f1c474a03e6f5b6163a04`。
- ZTEPlus 2.3.1，按下文方法比对归档、编译测试程序，在 tmpfs 以低权限执行。完整套件 98 项顶层和 25 项子测试通过，另有局域网程序 TestLabDevice 单独运行。QUIC、sing-box、手动入口、Telegram、证书、诊断等 38 项重复三轮，共 114 项顶层和 66 项子测试通过。每次退出均确认临时目录清理。
- 局域网单独联调通过。标准档 160 槽，28 MiB Go 软目标。隔离 SOCKS 出口验证手动 HTTP、CONNECT、SOCKS5、认证换密、受限目标及 HTTPS 204。接满 160 条后额外拒绝 8 条，原有连接各回显 4 KiB。连续生成和核对十份满日志报告后，原有连接再次回显成功，轮换 16 条补满后仍全部通过。暂停后监听消失，计数及占槽归零。测试进程峰值 RSS 39,157,760 字节，包含测试出口和报告解码。
- 运行前后四项宿主检查正常。插件分区可用空间两次采样分别为 20,504,576 和 20,480,000 字节，差异 24 KiB，无法据此判断具体来源。未安装、签名或发布，未修改宿主 DNS、防火墙或电脑 FlClash。没有验证真实服务商、Telegram 登录、正式宿主全屋接管和长期负载。

## v0.3.3 修订号 14 · 日志与诊断导出

2026-12-26，BE6800 Pro+，ZTEPlus 2.3.1。本节覆盖新增功能后的工作树，前一节为该功能加入前的对照。设计依据见 [维护记录](MAINTENANCE.md)。

### 可复现的本地验证

- 在仓库根目录运行 `go vet -mod=readonly -tags integration ./...`、`go test -mod=readonly -race -tags integration -count=1 ./...` 和 `node --check package/assets/app.js`，均通过。用 `go test -v -count=1 -run '^Test(Events|Support)' .` 单独运行新增六项。覆盖 500 条环形覆盖、模拟十分钟到期、计数增量、清空与并发、主备切换、配置失效、清空时未结束的检测、满槽及报告拥塞时暂停。用合成敏感值检查来源、地址、设备、凭据、策略、错误和连接信息不会出现在报告或事件中。
- `node smoke.cjs` 分别使用默认 SDK 和通过 ZTEPLUS_SOURCE 指向的 2.3.1 宿主源码。两轮 Chromium 自动化都通过。核对 320 像素宽度及深色模式，确认筛选、临时详细记录与清空，实际下载 Markdown 和 JSON 并逐字对比预览。模拟 iframe 挂载也下载了 Markdown。旧 SDK 显示未知，2.3.1 测试使用合成上下文，只采纳版本号。截图为演示数据。
- `python -B build.py --source-zip`、基线和 2.3.1 的 Go 及 Python 验证器通过。未签名 ARM64 包 6,524,928 字节，较前次增长 23,040 字节。SHA-256 为 `93ce948dabbd6befa9596f165d3cfa2b4e807742b496ff1bf190cc4f14cab6b4`。

### 真机隔离验证

按下节所列交叉编译方法从比对过的归档构建测试程序，并附加仅供本机联调的 TestLabDevice。路由器 tmpfs 低权限运行。完整套件 90 项顶层测试和 22 项子测试通过。22 项专项重复 3 轮，共 66 项顶层测试和 51 项子测试通过。TestLabDevice 在自动套件跳过，另起两轮局域网联调均通过。

- ARM64 事件结构体连同固定数组为 32,120 字节，不包括引用的数据、临时快照和网络缓冲。500 条示例事件序列化为 44,554 字节。独立单测 TestSupportFull 使用 64 个模拟槽，不能当作标准档 160 条真实连接结果。
- 两轮局域网联调都使用标准档 160 槽、28 MiB Go 软目标和隔离 SOCKS 出口。检查 HTTP、CONNECT、SOCKS5、认证和换密、受限目标及 HTTPS 204。填满 160 条 TCP 后额外 8 条连接被拒绝，事件汇总为 8 次。补入 499 条模拟警告，连续导出 10 份报告，检查事件数、占槽数及敏感字段。清空日志后累计拒绝数仍为 8。原有 160 条连接均再次成功回显 4096 字节，释放 16 条后可补满，暂停后全部回收且监听消失。
- 第一轮含测试端通用 JSON 解码、再编码与内容检查，10 次合计 328.34 毫秒，测试进程峰值 RSS 39,473,152 字节。第二轮仅调用服务端 HTTP 处理器，使用 httptest 记录响应并做字节检查，每份约 46,753 字节，10 次共 44.03 毫秒。该区间进程累计分配 1,250,856 字节，GC 增量为 0，RSS 从 31,064,064 增至 32,096,256 字节。均为一次采样，包含测试程序和模拟出口，不代表生产内存上限、下载耗时或公网吞吐。
- 测试前后四项宿主健康检查正常，插件分区可用 20,504,576 字节，临时目录已清理。未覆盖正式签名升级、真实面板安装下载、手机浏览器下载策略、服务商订阅及全屋接管，未修改宿主 DNS、防火墙或电脑 FlClash。

## v0.3.3 修订号 14 · 三项修复后复测

2026-12-26，BE6800 Pro+，ZTEPlus 2.3.1。参见[修改前判断和上游依据](MAINTENANCE.md)。本节记录加入 Telegram IP、独立手动出口和节点证书绑定之后的版本。后面的早期结果供对照。

### 复现步骤与检查结果

1. Windows 上运行 `go vet -mod=readonly -tags integration ./...`、`go test -mod=readonly -race -tags integration -count=1 ./...`、`node --check package/assets/app.js`。均通过。运行 `node smoke.cjs` 分别加载构建基线与 2.3.1 的 SDK，两轮通过。覆盖 320 像素宽的证书编辑器、无效值保留表单、保存和清除、规则匹配、手动出口、重载与嵌入主题。
2. 用 `python build.py --source-zip` 构建。固定工具链及 2.3.1 的 Go 和 Python 验证器均通过。ARM64 未签名包 6,501,888 字节，SHA-256 为 `f927544b13bf8a6b9ea61b8cadb96fd35f23136aaa1c3599ed487671054ffb93`。这项检查未覆盖签名升级和插件中心安装。
3. 解压并逐文件比对后，以 `GOOS=linux GOARCH=arm64 CGO_ENABLED=0` 和 `go test -c -tags=integration -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w"` 编译测试程序。路由器 tmpfs 低权限运行，完整套件 84 项顶层测试和 22 个子测试通过。另附的局域网程序 TestLabDevice 在此步骤跳过，单独联调通过。手动代理、Telegram、证书等 16 项另跑 3 轮，共 48 项顶层测试及 51 个子测试通过。
4. 运行前后宿主时钟、WAN、DNS 和过滤存储四项均正常，插件分区可用 20,504,576 字节不变。测试目录已清理。未安装插件，未修改宿主 DNS、防火墙或电脑 FlClash。

### 各项证据与限制

- **#1 Telegram**　`TestTelegramRanges` 检查 9 个 IPv4 网段的边界和相邻地址。`TestTelegramRouting` 用真实回环 TCP 和模拟出站，检查默认、专组、旧版、社交、直连例外、关闭、暂停、无配置、设备、代理失败和仅手动共 11 种情况。核对实际目标 IP、端口、预览结果、计量和结束回收。代理失败没有自动改为直连。未调用真实宿主 REDIRECT，也未向 Telegram 发包，登录、通话和宿主 UDP 443 行为仍需单独联调。
- **#2 独立手动出口**　`TestManualIndependentExit` 检查跨来源同名节点、删除保护、重启、恢复跟随以及订阅下载保持默认出口。另用 Windows 有线客户端连接路由器 LAN 的 7890，只有指定的第二来源接入隔离 SOCKS5 测试节点。普通 HTTP、CONNECT、SOCKS5、认证、私网拒绝、换密及断连通过。路由器取得出站连接 28 ms，访问 www.gstatic.com 返回 HTTPS 204 总计 172 ms，Windows 经 CONNECT 也验证证书并收到 204。仅该站点通过测试节点直连，其他目标回环回显。
- **资源**　160 个共享槽位，Go 软目标 28 MiB。满载后 8 个新接入均被拒，原有 160 条各完成 4 KiB 双向回显，释放 16 条后补满再测通过。暂停后活跃数和槽位归零，监听关闭。两轮测试进程含隔离节点，峰值 RSS 分别为 31,719,424 和 31,567,872 字节。不能据此推断服务商吞吐或正式宿主内存上限。
- **#3 TLS**　`TestPinHandshake` 以临时 HTTPS 代理验证未信任、正确绑定、错误绑定和名称兼容。`TestQUICLoopback` 验证 Hysteria2、TUIC 正确指纹可握手，错误指纹在证书已受信任时仍被拒绝。`TestPinLifecycle` 验证同名隔离、端点变化拦截、重启、手动与自动更新、写盘失败和清除恢复。其他协议未逐一完成正确与错误绑定的真实握手对照。未使用问题报告者的服务商，尚不能确定其证书链问题的根因。

## v0.3.3 修订号 14 · 早期 BE6800 Pro+ 真机验证

2026-12-26，ZTEPlus 2.3.1，ARM64，MemTotal 422,496 KiB。将本版源码编译为 Linux ARM64 测试程序，在路由器的 tmpfs 中以 nobody 运行。没有安装 RPKG，没有启用宿主转发钩子或修改 DNS、防火墙。测试前后宿主的时钟、WAN、DNS、广告过滤与存储检查均正常，插件分区可用空间保持 20,504,576 字节。测试进程已退出，临时目录已清理。

- 带 integration 标签的 77 项顶层测试和 11 个子测试全部通过。另将 6 项手动代理和 3 项证书相关测试连续运行 3 轮，全部通过。回环用例包括备用出口、配置重载、端口冲突、三阶段 TLS 诊断、Hysteria2 和 TUIC 握手及故障切换。
- 局域网实测使用额外测试程序调用本版手动入口和 Mihomo SOCKS5 出站。Windows 有线客户端连接路由器的 TCP 7890，保留客户端本机 FlClash 的回环监听。出站适配器连接路由器上的隔离 SOCKS5 测试节点。普通 HTTP、CONNECT、SOCKS5、错误密码、私网目标拒绝、换密中断旧会话和新密码重连均符合预期。IPv4、IPv6 和域名目标由测试节点核对后回显，没有向 Telegram 连接。
- 路由器以低权限读取宿主 CA 文件，经测试节点访问真实 www.gstatic.com，校验证书并取得 204，耗时 120 ms。Windows 客户端经手动 CONNECT 入口访问同一站点，也通过证书校验并取得 204。测试节点只对该站点使用路由器直连，未使用服务商订阅或用户节点。
- 标准档 160 个槽位，Go 内存软目标 28 MiB，GOMAXPROCS=1。接满 160 条 SOCKS5 隧道后新增 8 条均被拒，原有 160 条逐条完成 4 KiB 双向回显。释放 16 条再补满，第二轮 160 条回显全部成功。暂停后 160 条连接全部关闭，活跃数、占用槽位和监听均归零。含测试节点的进程峰值 RSS 为 31,301,632 字节，不能据此推算正式安装后的内存上限或公网吞吐量。

本轮未验证插件中心安装和宿主管理的重启、全屋透明接管、真实服务商节点或 Telegram 客户端登录。原始证书问题仍需在对应服务商链路复核。

## v0.3.3 修订号 14 · 早期本地验证

在 Windows 上使用独立的回环地址、临时配置、测试节点和临时证书。未向公网目标发包。以下结果不代表真机、实际服务商出口或 Telegram 客户端已通过验证。

- `manual_test.go` 覆盖 SOCKS5、HTTP CONNECT、普通 HTTP、双栈公网目标与域名、单设备限制、认证、私网目标拒绝、密码重置与暂停、重启及端口冲突回退。用真实 Mihomo SOCKS5 出站适配器将 IP 请求转到本地测试服务，核对目标及双向数据。单槽测试覆盖手动入口的满额拒绝、旧连接继续传输、断开及释放后重新接入。
- `probe_test.go` 在回环 HTTPS 服务上验证订阅和测速站证书错误，使用 HTTP、SOCKS5、Trojan、VMess、VLESS、AnyTLS 出站适配器验证节点证书不受信任时的提示。加载测试根证书后，订阅和 204 请求成功。另验证错误脱敏、证书文件路径、导入提示与重启恢复。
- `smoke.cjs` 使用本地管理 API 进行开关、换密和暂停测试，模拟批量测速失败并检查逐条提示。分别载入构建工具链和 ZTEPlus 2.3.1 的宿主 SDK 静态资源，验证面板嵌入与移动布局。截图仅含模拟数据。

## v0.3.2 验证记录

修订号 13。正式发行基线为 v0.3.1（修订号 5），1.1.3（修订号 12）为前一份内部审查快照。

## BE6800 Pro+ 隔离回环实测

ZTEPlus 2.0.5，系统报告总内存 422,496 KiB。启动时以 19 MiB 软目标进入 Go 运行时，读取 MemTotal 后使用生产代码自动选档。三组均验证标准档 160 槽、28 MiB 软目标、GOMAXPROCS=1。GOGC 为 60。未知或低于 360 MiB 的系统保持 64 槽、19 MiB。TestResourceTiers 覆盖分档边界和运行时实际软目标。

| 协议 | 接满耗时 | 16 条轮换 P95 | 160 条同时收发 P95 | 满载阶段 GC 次数 | 转发进程峰值 RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| SOCKS5 | 0.46 秒 | 14.0 毫秒 | 80.6 毫秒 | 0 | 29.55 MiB |
| XHTTP 复用 | 4.07 秒 | 83.9 毫秒 | 478.7 毫秒 | 4 | 44.26 MiB |
| XHTTP 无复用 | 8.25 秒 | 157.8 毫秒 | 1092.7 毫秒 | 27 | 49.86 MiB |

每组均接满 160 条，额外 48 条按预期拒绝。每次回显 4 KiB，16 条轮换 20 轮，全部连接同时收发 6 轮。释放 16 条后补满，再次全部收发成功。最终活跃连接和已占槽位均归零。满载阶段 GC 只统计 6 轮全部收发期间。无复用 XHTTP 在高并发下仍有明显的处理开销。

独立 ARM64 测试程序仅替换原始目的地址获取和节点拨号以限定本机回环，使用合成节点和本地服务端。使用独立临时目录、低优先级和非特权用户，测试后清理。没有安装新包、改变全屋 DNS 或接管真实流量。原插件仍运行，崩溃计数为 0。以上为单轮短时测量，无法推算家庭高峰命中上限的概率、外网速度或长期稳定性。RSS 与宿主 cgroup 记账范围不同，Go 软目标也不限制总 RSS。

## 构建、回归与升级

- Windows 上通过 go vet、带 integration 标签的竞态测试（68 个顶层测试，含子测试共 73 个）和 Chromium 面板测试。涵盖旧配置、订阅、策略、双栈、协议、资源指标、移动布局及 512 节点列表。
- Linux ARM64 正式包 6,470,656 字节，解压后程序 23,658,656 字节。采样时宿主报告可安装 8,994,816 字节，运行目录可用 31,502,336 字节。安装前仍需核对实时空间。
- 使用 2.0.4 工具链构建并签名，另用 2.0.5 工具校验。0.3.1 和 0.3.2 的公钥一致。未签名 1.1.3 仅作修订号对照，新包签名单独核验。
- 使用 2.0.5 的 rpkghost.Manager.Install 在 Windows 临时目录分别安装旧包，再导入新包及公钥。两条路径均得到 verified、版本 0.3.2、修订号 13，合成 routes.json 原样保留。测试禁用进程启动、停止和 cgroup，空间按真机采样值模拟。尚未在正式服务上执行热升级或回滚。

## 历史审查记录与回归用例

以下 1.x 编号为内部审查快照。本节的基准数据来自旧快照。

### 相对 1.1.0 的复审重点

1. 在旧快照中只给影音指定节点，确认 steampowered.com、steamcontent.com、steamserver.net、epicgames.com、xboxlive.com、playstation.com、nintendo.net、battle.net、ea.com、ubisoft.com 均被错误归入影音组。1.1.1 的 TestMediaExcludesGameDownloads 逐项检查三种社区模式及内置列表开关，结果必须与未配置影音组时一致。此测试只验证域名分类，不能衡量实际流量。
2. 「跟随默认」取决于规则。store.steampowered.com 单独命中 proxy.mrs。TestDirectGamesPolicy 和 smoke.cjs 覆盖游戏直连开关、显式覆盖和持久化。开关默认关闭。检查指定游戏节点时直连开关是否优先，自定义代理例外是否仍有效。
3. 对照 geosite/lock.json、loadRuleCatalog、selectSets、decodeSet 和 TestLazyRuleLoads。状态、旧版、停用后载入配置均不解码。独立应用组按需引入分类与排除集。已用索引由每个文件自己的 sync.OnceValues 持有至进程结束。完整性失败时对应策略不可用，禁止把国内库缺失当成全部走代理。
4. TestCommunityLegacyCoverage 遍历全部旧版后缀及其 www 子域名。当前快照恢复 24 个遗漏的根域名，兼容层排在自定义、国内、应用和精简列表之后。pypi.org 在 0.3.1 里没有，选用开发组时会命中。不会默认启用整个开发分类。

## 沿用 1.1.0 的复审项

1. [来源清单](geosite/README.md) 记录 OpenClash、ShellCrash 的参考位置和 MetaCubeX 的固定提交。核对 sync_rules.py、geosite/lock.json、geosite.go。MRS 输入仅来自离线嵌入数据，解析前检查摘要、大小、版本、类型、计数和数组边界。升级快照时仍需信任并审查上游。
2. 核对 routes.go 的 classify 和 strategy.go 的 compile、group。新安装预选 community，分流关闭。旧配置缺少 Mode 时沿用旧规则。「试用社区规则」只改表单。已指定 outside 和 global 的审查版用户会采用新分类，覆盖范围可能变化。配置后再次测试应用与设备策略。
3. 对照 geosite_test.go、review_test.go 和 smoke.cjs。检查保留与私有域名保护、自定义精确覆盖、国内直连、六类应用重叠顺序和模式默认结果。历史 236 项作为回归样本，outside 为本次快照缺失的 11 项保留直连。按域名决定接管后，设备仍可优先选择直连。
4. 索引只读并可跨策略共享。DNS 与 TCP 会分别核对当前策略，切换后客户端缓存的旧合成地址可能短暂不可用。

## 1.0.1 保留的复审项

1. 对照 review_test.go 的 TestProxyDownloadUsesHostname。模拟出口将订阅域名连接到本地 HTTPS 服务，含重定向、证书和 SNI 检查。本地 DNS 被设置为不可用，确认没有触发查询。远端解析结果及地址族不受本地控制，字面 IP 仍受检查。只有启用 Via 才会委托出口解析。节点自身的域名仍需路由器解析。
2. 在 quic.go 检查拨号、流关闭、端点退役、服务退出的引用计数。每个节点最多缓存两个可复用端点，含退役端点总计最多四个。极端情况下新地址可能暂时无法创建，现有流保留到关闭或整个适配器退出。首次尝试已缓存的域名地址时最多用 4 秒或剩余时间的一半，失败后重新解析并试一个不同地址。单个字面 IP 没有备用地址。此逻辑处理拨号失败，不能迁移已断开的流。
3. 对照 TestLargeIndentlessAndDocumentBoundary、TestMACAPINormalizationAndCollisions、TestPauseWarningClearsOnSuccessfulSave、TestShutdownIncludesDraining。裸短横线是合法列表项，顶层三短横线是文档分隔符，只读取第一个文档。旧面板已规范化 MAC，本次后端也接受常见格式，拒绝归一化后重复的设备。
4. 1.0.1 的国内列表已移入回归测试，复核结果见上节。
5. 对照 traffic.go 和 routes.go。Linux 进程 RSS、常驻峰值来自 /proc/self/status，读取不到则显示空值。网络统计与 GC 计数随进程重启清零。DNS 只复用只读客户端配置，UDP/TCP 每次请求仍独立建连。

## 审查入口

请优先判断哪些场景会影响全屋联网、写坏配置或错选出口。建议每条结论附文件、函数、触发条件、可重复的本地用例和可观察的结果。把代码中已确认的问题与需要真机测量的推测分开。无需接触真实订阅、家庭网络或发布密钥。

| 主题 | 入口 | 可核对的行为 |
| --- | --- | --- |
| 管理请求 | main.go 的 action、networkAction 和 sources.go 的 preview、scheduled | 慢请求在锁外运行。一次只允许一个前台慢请求。配置版本变化后不得提交旧预览。暂停不依赖节点重建，写盘失败会提示。 |
| 连接生命周期 | lifecycle.go、strategy.go 的 build、watch 和 routes.go 的 relay | 连接持有出口引用。旧监测停止，存量转发最多保留两代旧出口。流量双向都停止约 10 分钟才回收。 |
| DNS 与 Fake-IP | routes.go 的 rules、answer、pool 和 strategy.go 的 compile | 精确匹配先于最长后缀。活跃连接固定映射，释放后继续保护 60 秒，普通容量 4096，硬上限 5120。上游 UDP 出错、截断或 SERVFAIL 时尝试 TCP。总预算 1350 毫秒，宿主限时 1500 毫秒。 |
| 导入与持久化 | import.go、nodes.go、sources.go、trust.go | 验证标准及 URL 安全 Base64、重名、无名、超限、跳过原因与更新失败。配置上限 512 KiB。仅元数据变化时复用旧出口。订阅更新按名称维持选择，服务商调整同名节点会改变实际出口。 |
| 双栈与出站 | dial.go、quic.go、nodes.go | 节点服务器和直连下载在路由器上解析并筛选公网地址。TCP 最多并行两次拨号，另一地址延迟 250 毫秒或在失败时提前启动。QUIC 首次最多顺序尝试两个地址，复用成功端点，缓存端点失败在本次请求中重试其他地址。每个端点单独跟踪 UDP 套接字。 |
| 策略与设备 | strategy.go、device.go、traffic.go | 先按域名决定是否接管，再依次应用 MAC、IPv4、应用策略、默认出口。MAC 依赖有效 ARP 记录，缓存 5 秒。内存分档依据 MemTotal，无法读取时选 64 槽。 |
| 面板与构建 | package/assets、smoke.cjs、package/bin/run.sh、build.py | 用模拟数据检查暂停、批量测试、草稿、移动端与 512 节点列表。核对清单、页面版本、解压校验、冷启动和缓存复用。 |

## 本地复现

使用 Go 1.27.5、Python 3、Node.js 和 Git Bash。依赖以 go.mod 与 go.sum 为准。宿主源码为 MiohalationM/zteplus v2.0.4，提交 374ea90080f820ccd57a701039c206c0da0a1baa，放在同级目录 zteplus。浏览器测试还使用同级 zteplus/site 的 Playwright、已安装的 Chromium 和宿主 SDK。请确保本机回环端口 9187、1157、17943 可用。构建脚本可单独通过 ZTEPLUS_SOURCE 指定宿主路径。以下命令从插件根目录执行。

```sh
python -I sync_rules.py
gofmt -l .
go vet -mod=readonly -tags integration ./...
go test -mod=readonly -race -tags integration -count=5 -timeout 100s ./...
go test -mod=readonly -tags integration -run TestQUICLoopback -count=8 -timeout 60s ./...
go test -mod=readonly -cpu 1 -run TestSnapshotInspect -bench BenchmarkCommunityMatch -benchtime 200ms -benchmem -v
go test -mod=readonly -p 1 -cpu 1 -run TestConstrainedResourceCycles -count=1 -v
go test -mod=readonly -run '^$' -bench BenchmarkRelayBuffers -cpu 1 -benchtime 200ms -benchmem -count=3
bash -n package/bin/run.sh
node --check package/assets/app.js
node smoke.cjs
python build.py --source-zip
```

- 本地 Windows amd64 上，含 integration 的一轮测试有 60 个顶层测试，计入子测试共 65 项。完整竞态检测连续 5 轮通过。浏览器检查使用本机服务与模拟数据。面板截图中的流量、节点及额度均为演示值。
- quic_integration_test.go 使用临时 TLS 证书和本机 UDP 监听器，分别运行 Hysteria2 和 TUIC 的握手、TCP 回显和套接字回收。模拟两个公网地址并映射到本机监听器。首选端点的第二次拨号人为返回失败，然后对备用端点执行真实握手。新旧两条连接都要成功回显并释放各自的 UDP 套接字。没有通过外网服务商测速，也未验证运营商 IPv6、NAT 或 UDP 质量。
- TestSnapshotInspect 单线程测试中，各场景分别构造新的规则清单。查看元数据解码 0 份，累计分配 107,880 字节。无独立应用时全域名模式加载 1 份、累计分配 49,616 字节，国内直连加载 2 份、累计分配 3,311,464 字节，社区默认加载 3 份、累计分配 3,671,040 字节，默认场景强制回收后堆增加 1,135,632 字节。启用全部组加载 13 份、累计分配 4,381,952 字节。先后运行共享 Go 运行时缓存，数值不能相减推导单份开销，也不代表瞬时峰值。
- BenchmarkCommunityMatch 测试 video.douyinvod.com、github.com 和 example.org，默认及指定全部六个应用组两种情况下，六组采样均为 0 B/op，耗时约 409 至 1,332 ns/op。仅包含已规范化域名的分类函数。
- TestConstrainedResourceCycles 在单个 Go 逻辑处理器下设置 19 MiB Go 内存软目标、GOGC 60。使用 1,666,722 字节合成 YAML、512 个节点、5120 个映射及 160 对 8 KiB 缓冲，交替使用社区代理列表和国内域名直连，执行 12 轮导入和配置切换。一次运行中，逐轮采样的最大堆为 11,840,184 字节，强制回收后为 7,855,240 字节，期间计入 8 次 GC。结果随机器和调度变化。
- BenchmarkRelayBuffers 在单个 Go 逻辑处理器、4 KiB 内存载荷与 io.Discard 下比较单向转发。本轮原始方式为 8240 B/op 和 3 次分配，复用后为 48 B/op 和 2 次分配。sync.Pool 随时可能被回收，同时活跃的连接仍各自需要缓冲区。该基准不衡量真实网络吞吐。
- 上述采样不包含完整进程 RSS、内核缓冲、解压缓存和真实并发会话的开销，无法证明 64 MiB 预算下的吞吐或峰值。以上 19 MiB 数据沿用审查快照，当前标准档参数和实测见本文开头。
- build.py 交叉构建 Linux ARM64，检查 ELF、XZ 往返、清单和版本，用宿主 Go 与 Python 工具分别校验包。没有发布密钥时只产生未签名包。仅凭版本、架构和修订号检查不能证明已签名版本能直接升级。

## 已知边界与待验事项

1. LAN 入口只支持经路由器 DNS 命中的 IPv4 TCP。原生 IPv6、直接 IP、客户端加密 DNS 和通用 UDP 可能绕过或失败。没有 TUN。Hysteria2 仅固定端口。QUIC 节点需要路由器具备可用的 UDP 出站。
2. 社区域名库可能漏收或误判，未使用 GeoIP。全域名模式应显式补齐自建内网域名的直连规则。ARP 未学习、非标准桥接、二级路由和随机 MAC 会影响识别。
3. 订阅及筛选后的节点字段保存在 routes.json，未额外加密。仅在可信局域网使用。面板仍有字符串模板和转义逻辑，建议持续把动态文本迁移到 DOM 文本节点。清单保留 mcp.expose_status=false，未开放额外状态接口。
4. 未导入外部 proxy-providers、原订阅策略组及脚本。大型 YAML 仅处理独立顶层 proxies 段。订阅经出口下载时，路由器看不到出口的 DNS 应答，需信任该出口。严格检查 TLS，忽略 skip-cert-verify。
5. 满槽时拒绝新增连接，映射池满且没有可安全回收的记录时，新代理域名可能临时解析失败。连续切换超过两代时，最老出口的连接可能被中断。

## 尚待验证的实际部署场景

- [ ] 使用独立测试设备和备份，先核对发布公钥与签名。测试旧配置加载、正式升级、重启、恢复备份。勿用本地未签名包覆盖已签名版本。
- [ ] 限定一台终端，确认宿主 DNS 与 TCP 接入范围一致。分别验证直连、合成 A 记录、例外规则、应用策略、切换节点和暂停恢复。
- [ ] 分别验证 IPv4、双栈、仅 IPv6 节点与订阅，验证当前默认出口下载、可信跳转、失败重试、主备切换及节点消失时保留原配置。
- [ ] 检查 DHCP 续租和随机 MAC、非标准 LAN 桥接。验证连续切换、测速中暂停、长下载与息屏后回收。
- [ ] 记录空闲与多设备并发时的 RSS、CPU、GC、吞吐、连接拒绝、DNS 错误及临时目录空间。观察至少一个自动更新周期，测试重启、停止、卸载及网络恢复。
- [ ] 完成目标机测试后，再分别验证其他完整 ARM64 机型。尚无跨机型兼容结论。
