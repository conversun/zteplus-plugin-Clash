# 岚路 v0.3.2 验证记录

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
