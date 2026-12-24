# iStoreOS 版 Blank VPN & Proxy

[English](README.md) · [简体中文](README.zh-CN.md) · [最新版本](https://github.com/BlankNetworks/BlankiStoreOS/releases/latest)

在 iStoreOS 的 LuCI 页面中，为指定设备、整个局域网或指定域名和 IP 选择 VPN、代理或 Tor 出口。支持软件包、内置代理核心、Tor 组件和中国规则的页面内更新。项目以 [OPNsense 版 Blank VPN & Proxy](https://github.com/BlankNetworks/OPNSenseBlankVPN) 为功能和界面参考；底层实现使用 OpenWrt 的 LuCI、rpcd、procd、firewall4 和 Linux 策略路由。

点击 **Test** 前，测试结果栏保持空白；测试完成后才显示结果。

在 **Proxy Login** 中，每个已保存代理的 **Client DNS** 栏会显示当前选择。点击可选择自动、仅 Quad9、仅 Google、阿里巴巴或自定义 DNS-over-HTTPS。自动模式优先使用代理或订阅提供的兼容 DNS；未提供时通过所选代理使用 Quad9 和 Google。提供普通 IPv4 DNS 地址时，经所选代理用 TCP 查询。只有用户手动选择或代理、订阅明确提供阿里巴巴 DNS 时才会使用它。自定义设置接受 DNS-over-HTTPS URL，或支持该协议的 IPv4 地址。此设置不影响 WireGuard VPN 的 DNS。

**Proxy Login** 中每个已保存代理的 **Test**、**Edit** 和 **Remove** 操作在窄屏和桌面上都保持为紧凑的单行。

0.2.0-59 的 DNS 继承与代理稳定性检查已通过 Python 配置测试和 LuCI 浏览器测试；尚未在 iStoreOS 路由器上验证实际代理 DNS 流量。

**URnetwork：**在 **VPN Login → URnetwork** 保存 API 密钥，搜索城市或使用 Best Available，然后填写 **New connection name**。如果已有托管连接，可在 **Use connection** 中选择。免费账户可通过 **Add to Proxies → HTTPS → Save proxy** 添加一个 HTTPS 代理；托管 WireGuard VPN 与 SOCKS5 需要 UR Pro。免费账户只能有一个活动托管连接，包括在 UR.io 网站创建、但未导入 Blank VPN 的连接；要腾出名额，先在 UR.io 删除旧连接。保存多个真实托管节点需要相应套餐容量。免费版原生 App VPN 使用另一种协议。托管连接不提供原生 App 的端到端后量子加密。参见[官方托管代理说明](https://ur.io/docs/hosted-proxies)。

已保存的 URnetwork HTTPS 代理显示为 **HTTPS**；Mihomo 底层使用开启 TLS 的 HTTP 代理配置。所有服务器选择菜单都把它们放在 **URnetwork** 分组，并在连接名称后标注 **(Proxy)**。界面会隐藏包含访问令牌的托管代理主机名。未分配代理的 **Test** 检查客户端 DNS 和两次 HTTPS 请求，但不能证明所选地区可访问所有网站或设备路由正常。将代理分配给设备后，请测试实际要使用的网站。未提供专用 DNS 的 URnetwork 托管代理会通过所选代理使用 Quad9 和 Google；需要时可手动选择阿里巴巴。

**URnetwork 节点托管：**进入 **VPN 登录 → URnetwork → Host**，安装经 SHA-256 校验的官方节点程序，输入独立的节点授权码，再开启托管。节点身份保存在路由器持久存储中，procd 服务会在重启后启动，并在故障后重启进程。ARM64 程序已在 iStoreOS 测试路由器上运行；x86-64 程序已校验，但仍需硬件测试。自动端口映射已关闭。托管会将其他 URnetwork 用户的流量从本路由器 WAN 发出；连接 API 密钥不能用于节点授权。

**0.2.0-36 更新修复：** 若路由器普通 DNS 无法解析 GitHub，应用及核心更新会通过经 HTTPS 证书验证的 DNS 重试，校验发布文件的 SHA-256，并重试暂时失败的传输。已有原生依赖时，APK 升级离线安装已校验的本地文件，无需再次访问软件源；手动安装器现在会核对并显示实际安装版本。缺少原生依赖的旧安装仍须从已签名的 iStoreOS 软件源安装依赖。测试用树莓派 4 已通过该更新后端从 r14 升级到 r35，应用和核心均为 r35，私有设置哈希不变，安装后的页面更新检查显示已是最新版。

首次安装时预选局域网接口和 Mullvad VPN 服务；本地路由、Tailscale 路由及 Tor 均保持关闭，默认连接为本地运营商网络。Multi-Path 默认显示 China Rules、Youtube + (TV & Music)、Apple 和 Google，但不会自动指定出口。保存的默认连接（包括 Multi-Path）写入路由器持久设置，升级和重启后保留。新设备及仅保存名称的设备继承默认连接；明确选择的设备路由优先。在 VPN 服务或代理服务器标题旁点击 **（选择路由）** 可打开本地网络页面。本地网络和 Tailscale 网络使用相同的设备表格；点击带下划线的 **种子模式** 或 **断线保护** 标题可查看隧道故障和绕过规则的说明。

本地网络和 Tailscale 网络设备表格中的 **设置** 标题现在居中对齐相应的操作按钮。此调整只影响页面布局，不修改已保存的路由。

Multi-Path 顶部固定显示 **China Rules**、**Youtube + (TV & Music)**、**Apple** 和 **Google**。四者可选择出口，并提供 **Test**、**Edit**、**Download** 和规则详情；四者均提供 **Update**。YouTube 包含原有域名与用户提供的 34,257 个 IP 网段。仓库快照经过校验；地址可能共用或过期，请验证客户端实际路由。

四项均保留仓库基础清单；Apple 和 Google 首次使用软件包内置清单，也可通过 **Update** 从 OPNsense 仓库拉取校验后的更新；四项均可通过 **Edit** 添加或排除准确条目。编辑会在 **Update**、重启和设置备份/恢复后保留。**Download** 导出实际生效的清单。每个固定清单最多添加 1,000 条、排除 1,000 条，每个输入栏最多 128 KiB。**Netflix 现为普通自定义清单**：升级时保留已有条目和出口，新安装不会自动创建。可直接编辑或删除，不再自动更新。

China Rules 从 OPNsense 项目下载同一份过滤后的快照。`apple.com`、`aaplimg.com`、`apple-mapkit.com`、`cdn-apple.com`、`mzstatic.com` 等通用 Apple 域名已排除，可在独立 Apple 清单中选择出口；`apple.cn`、`apple.com.cn`、`icloud.com.cn` 仍保留。Apple 和 Google 随软件包提供，可增补或排除条目；升级时保留原有 Apple 和 Google Services 的出口，新安装默认不指定出口。点击任一内置清单的 **Update**，即可加载仓库中校验后的基础清单。[可下载的自定义清单](https://github.com/BlankNetworks/OPNSenseBlankVPN/tree/main/data/streaming-lists)提供 British Streaming（BBC iPlayer、ITVX、Channel 4）、Netflix 和 USA Streaming（Hulu、Peacock、Paramount+、Max、Prime Video 及 Disney 账号端点）。

自定义列表预设仅有 **Hulu** 和 **WhatsApp**；WeChat 已包含在 China Rules 中。WhatsApp 预设包含 `whatsapp.com`、`whatsapp.net` 和 `wa.me`，Multi-Path 会学习这些域名当前解析得到的 IP。WhatsApp 与其他 Meta 服务共用网段，因此不内置宽泛的静态 Meta IP 网段。使用其他域名或直接 IP 的通话及客户端可能需要补充规则，请在客户端核实实际路由。

新启动的 VPN 或代理出口可能需要短暂建立连接；首次受保护测试会进行一次重试，已运行但故障的出口仍会尽快报告失败。保存路由会等待路由器完成应用，较大的状态页面随后在后台刷新。这些调整已通过软件包测试，仍需在 iStoreOS 实机上验证。

若保存 Multi-Path 出口时提示规则重叠，请展开错误中的 **Details**，查看当前条目、冲突清单及其匹配条目。像 `.uk` 这样的宽泛后缀可能匹配其他清单中的网站；缩小条目范围后再保存。被拒绝的保存不会改变现有路由。

**检查服务路由：**域名列表需要客户端 DNS 查询及当前解析结果。客户端缓存或加密 DNS 可能绕过地址学习；CDN 的 CNAME 也可能指向清单之外的最终主机名。必要时加入准确的最终主机名，或有依据的实际 IP，然后核对客户端连接的真实路由。只有服务范围包含本地和 Tailscale 时，两类客户端才共用该服务。[OPNsense 英国电视实测](https://github.com/BlankNetworks/OPNSenseBlankVPN/blob/main/VALIDATION.md#british-tv-multi-path-live-routing-2026-12-07)展示了排查方法，但不能作为 iStoreOS 的实机验证。

全流量及全流量加多路径模式会优先经所选基础隧道路由常见 STUN/TURN 端口（3478、5349、19302–19309），隧道不可用时阻断；目前的纯 IPv4 出口会阻断这些端口的公网 IPv6。仍需在客户端检查浏览器 WebRTC 的本地候选地址和其他端口。

## 下载

请先确认路由器报告的 **固件版本和软件包架构**。设备名称仅供参考，同一设备安装不同固件时可能报告不同架构。[iStoreOS 固件列表](https://site.istoreos.com/firmware/)包含 x86、NanoPi R4S/R5S、树莓派 4/5。

| 设备与软件包架构 | iStoreOS 25.12.x | iStoreOS 24.10.x |
| --- | --- | --- |
| x86-64 PC / 虚拟机 `x86_64` | [下载 x86-64](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-59/blankvpn-0.2.0-59-istoreos-25.12-x86_64.run) | [下载 x86-64](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-59/blankvpn-0.2.0-59-istoreos-24.10-x86_64.run) |
| NanoPi R4S / R5S `aarch64_generic` | [下载 R4S/R5S](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-59/blankvpn-0.2.0-59-istoreos-25.12-aarch64_generic.run) | [下载 R4S/R5S](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-59/blankvpn-0.2.0-59-istoreos-24.10-aarch64_generic.run) |
| 树莓派 4 `aarch64_cortex-a72` | [下载树莓派 4](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-59/blankvpn-0.2.0-59-istoreos-25.12-aarch64_cortex-a72.run) | [下载树莓派 4](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-59/blankvpn-0.2.0-59-istoreos-24.10-aarch64_cortex-a72.run) |
| 树莓派 5 `aarch64_cortex-a76` | [下载树莓派 5](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-59/blankvpn-0.2.0-59-istoreos-25.12-aarch64_cortex-a76.run) | [下载树莓派 5](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-59/blankvpn-0.2.0-59-istoreos-24.10-aarch64_cortex-a76.run) |
| 其他报告 `aarch64_cortex-a53` 的 ARM64 固件 | [下载 Cortex-A53](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-59/blankvpn-0.2.0-59-istoreos-25.12-aarch64_cortex-a53.run) | [下载 Cortex-A53](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-59/blankvpn-0.2.0-59-istoreos-24.10-aarch64_cortex-a53.run) |

## 安装与升级

1. 在路由器的 SSH 中运行下列命令，确认固件系列、软件包架构及可用空间：

   ```sh
   cat /etc/openwrt_release
   if command -v apk >/dev/null; then grep DISTRIB_ARCH /etc/openwrt_release; else opkg print-architecture; fi
   df -h /tmp /overlay
   ```

2. 从上表下载匹配的 `.run`，在 **iStore → 手动安装** 中上传。安装程序会校验固件系列、架构和可用空间，并从路由器已配置的软件源安装原生依赖。初次安装不会自动启用路由、Tor 或公共 Tor 出口中继。
3. 打开 **服务 → Blank VPN & Proxy**。使用现有的路由器管理员账户登录 LuCI；输入 VPN 凭据时请使用 HTTPS。
4. 以后在页面顶端点 **更新应用与核心**，或进入 **系统设置 → 软件包更新**，检查并安装新版。路由器按固件系列和架构从 BlankiStoreOS 的最新 GitHub 发布版下载应用及四个内置核心，校验 `SHA256SUMS` 和软件包元数据后升级。无需每次重新下载 `.run`；已有私有设置会保留。

也可以从电脑经 SSH 安装或升级（用路由器局域网地址替换 `ROUTER`）：

```sh
ssh root@ROUTER 'wget -O /tmp/blankvpn-install.sh https://raw.githubusercontent.com/BlankNetworks/BlankiStoreOS/v0.2.0-59/scripts/install.sh && sh /tmp/blankvpn-install.sh'
```

若路由器普通 DNS 不可用，但时钟正确且已安装 `curl`，可通过 HTTPS DNS 下载安装助手。助手会核对发布文件的 SHA-256 后安装：

```sh
ssh root@ROUTER 'curl -q -fsSL --doh-url https://1.1.1.1/dns-query https://raw.githubusercontent.com/BlankNetworks/BlankiStoreOS/v0.2.0-59/scripts/install.sh -o /tmp/blankvpn-install.sh && sh /tmp/blankvpn-install.sh'
```

**TOR Login** 集中管理 Tor 客户端、SOCKS5 接入、组件更新与独立的公共出口中继托管。公共出口托管默认关闭。Snowflake 是协助受审查用户接入 Tor 的志愿代理，不是 Tor 出口中继；目前尚未在本路由器平台验证其原生软件包及 WebRTC/NAT 连通性，因此不提供 Snowflake 开关。

## 快速使用

1. 在 **VPN 登录** 中登录服务商或导入 WireGuard/OpenVPN 配置。也可在 **代理登录** 中添加服务器，或在 **TOR 登录** 中启用 Tor。
2. 对已保存的出口点 **测试**。账户登录、隧道握手与经出口访问 HTTPS 是不同的检查。
3. 在 **本地网络** 中选择局域网/VLAN 和“仅所选设备”，刷新设备列表并为设备分配出口。需要断线时停止上网的设备可启用 **断线保护**。
4. 保存并启用路由，在该设备上检查公网 IP，同时确认未分配设备仍可正常上网。若要覆盖所选局域网中的所有设备，请改用“所选局域网的每台设备”。

**Torrent Mode（种子模式）：**在本地网络或 Tailscale 网络中，为设备选择“全部流量”并指定 VPN 或代理，然后在设备行勾选 Torrent Mode 并保存。两个设备表格的 Torrent Mode 和 Kill Switch 列都与相应的控制项对齐，也可直接在设备行更改 Kill Switch。此模式同时开启断线保护，并仅对该设备忽略直连 Bypass 清单（包括中国规则中的目的地址）；中国规则清单本身不变。Multi-Path 不能启用此模式。目前仅支持 IPv4 种子流量；公网 IPv6 已阻止，未来更新计划支持 IPv6。使用前应在每台实际设备上核对 DNS、IPv4、IPv6 阻断和隧道断开时的行为。

## 页面与更新来源

| 页面 | 用途 |
| --- | --- |
| VPN 登录 | 16 个服务按字母排序；AzireVPN、IVPN、Mullvad、Mysterium VPN、NordVPN、PIA 提供账户或令牌流程。也可导入服务商配置，或连接现有隧道。IVPN 账户 WireGuard 密钥目前不会自动续期；长期使用建议导入最新的 IVPN OpenVPN 配置，用户名填写区分大小写的账户 ID，密码填写任意非空值。 |
| 代理登录 | 添加链接或手动服务器，导入 Clash YAML、Base64 列表或 HTTPS 订阅；已保存订阅在开机恢复路由策略后刷新一次，也可按需刷新或启用每六小时自动刷新；失败后间隔 30 分钟重试，旧节点保留。**通过隧道订阅**可按服务商分组选取任何已启用的 VPN 或代理服务器，包括尚未分配给设备的 URnetwork 和导入代理；勾选“启用”并保存。未分配的代理会在下载期间临时运行；只有订阅下载和 DNS 使用所选隧道，设备路由不变。隧道不可用时刷新失败，旧节点保留；目前需要公网 IPv4 订阅地址。已保存的服务器显示“测试、编辑、移除”；“编辑”修改显示名称，连接参数需要重新导入配置。内置 Mihomo、Xray、sing-box 和 tun2socks。 |
| TOR 登录 | **启用 TOR** 控制 Tor 路由和受限的 SOCKS5 访问；**测试状态** 显示启动进度和出口验证。Tor 原生软件包从路由器已配置并签名的软件源检查和更新。公共出口中继需另行启用。 |
| 服务器组 | 按顺序组织 VPN 或代理出口。已分配给设备或多路径清单的服务器仍可加入组，组也可作为多路径目的地。健康检查会保持可用成员，故障后按顺序切换；所有成员均不可用时，受保护流量会被阻断。运行中的成员会占用路由器内存。 |
| 多路径设置 | China Rules、Youtube + (TV & Music)、Apple 和 Google 固定显示在顶部，提供 Test、Edit、Download 和 Details；四者均有 Update。Netflix 为普通可编辑清单。仓库快照更新失败时保留旧数据。 |
| 本地网络 | 设置局域网范围、设备规则、直连/阻止、多路径和断线保护。**Default Connection** 为新设备及仅保存名称的设备提供默认出口；明确保存的设备路由优先。 |
| Tailscale 网络 | 使用已有的 Tailscale 服务配置路由器出口节点和 tailnet 设备规则；客户端还需单独选择并批准出口节点。 |
| 系统设置 | 选择日间、夜间或跟随系统外观，更新应用和核心，管理备份与恢复。 |

**更新来源：** 应用及四个内置核心来自 [BlankiStoreOS 发布版](https://github.com/BlankNetworks/BlankiStoreOS/releases/latest)；Tor 客户端、中继和 GeoIP 来自路由器的 `apk`/`opkg` 软件源；中国规则来自 [OPNSenseBlankVPN 的数据目录](https://github.com/BlankNetworks/OPNSenseBlankVPN/tree/main/data/china-rules)；代理订阅来自用户保存的 HTTPS 地址；VPN 服务器目录来自各服务商。检查失败不会替换已验证的中国规则。软件包及 Tor 更新需要路由器能访问相应软件源；中国规则在路由器 DNS 失败时可经已登录的浏览器下载后交由路由器校验。

**DNS 与断线保护：** 已分配的服务使用所选出口对应的 DNS 监听器；代理客户端的 DNS 经代理使用 DNS-over-HTTPS。启用路由前请关闭软件和硬件流量卸载。基于域名的规则需要支持 nftset 的 dnsmasq（通常为 `dnsmasq-full`）；客户端自带加密 DNS 或缓存可能绕过域名识别。IPv4 专用出口应配合断线保护，并在客户端检查 IPv6。首次测试全网路由时保持第二条本地管理连接。

**保存路由后：** 路由器清除受影响的连接跟踪状态及 Blank VPN 管理的 DNS 缓存。它不能清除手机或应用内的 DNS、连接缓存；如仍使用旧地址，请重新打开应用。客户端加密 DNS 也可能使路由器无法学习目标地址。

**重启后的多路径规则：** 路由器会将正在使用的域名列表已学习到的公网地址保存到有容量限制的磁盘快照，并在启动时将仍有效、且与当前列表匹配的地址恢复到防火墙规则。本地网络和 Tailscale 共用这些地址。如果客户端通过加密 DNS 获取地址，而路由器从未看到该地址，则无法恢复；需要所有目标都走指定出口时，请设置基础 VPN。

如果电视等设备上的应用继续使用路由器尚未学习到的地址，可为该设备选择“带基础 VPN 或群组的多路径”。未匹配其他目标列表的互联网流量会走基础出口；这也会改变该设备其他应用的路径。若关闭断线保护，基础出口故障时仍可能回退到 WAN。

**设置与差异：** 私有设置存放在 `/etc/blankvpn/`，可能包含凭据；备份经过加密并绑定当前安装。iStoreOS 可以重新导入 VPN 配置和代理订阅，但不能直接恢复 OPNsense 的配置 XML 或私有备份。OPNsense 的 GeoSite 关键词/正则匹配和闲置时关闭 WireGuard 尚未移植。完整验证记录、源码构建命令和已知限制请见 [英文 README](README.md)。

仪表板现提供英文和简体中文界面；其他 OpenWrt 语言目前使用 LuCI 已翻译的文字或英文回退。欢迎为新增语言提供词条。

## 硬件验证

树莓派 4（iStoreOS 25.12.6）已使用校验后的正式发布安装包从 r13 升级到 **r14**。10 项已安装服务与核心检查，以及隔离环境中的 WireGuard、OpenVPN、直连和按设备路由、DNS 覆盖、多路径和两种断线保护结果均通过。使用模拟 IVPN 配置在已安装软件中验证了 `-persist-remote-ip` 导入和默认 DNS `10.0.254.1`。私有设置的 SHA-256 和 `br-lan` 管理路由未变。本次路由器 DNS 能解析 GitHub；真实订阅源、IVPN 凭据与 WireGuard 密钥续期、Tailscale 出口及公共 Tor 连通性仍需要相应服务或另一台客户端。[r14 发布版](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-14) · [CI 记录](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47604221964)

树莓派 4（iStoreOS 25.12.6）已从 r12 升级到 **r13**。实际 Opera LuCI 页面中，代理服务器仅显示 **测试、编辑、移除** 三个操作；中国规则和更新按钮位于“多路径设置”，系统设置中不再重复显示快照。私有设置的 SHA-256 和 `br-lan` 管理路由未变。完整硬件复测有 9 项服务/核心通过、1 项路由器 DNS 跳过、0 项失败；隔离环境中的 WireGuard、OpenVPN、按设备路由、DNS 和断线保护均通过。首次路由测试遇到一秒 curl 超时，复测通过。在线更新仍依赖路由器的稳定 DNS；真实服务商登录、Tailscale 出口和公共 Tor 连通性需要凭据或另一个客户端。[r13 发布版](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-13) · [CI 记录](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47487519451)

树莓派 4（iStoreOS 25.12.6）已从 r11 升级到 **r12**。该版本修正了 LuCI 翻译模块的构造器错误；实际 Opera 浏览器中的 LuCI 页面在刷新后正常显示。私有设置的 SHA-256 和 `br-lan` 管理路由未变。10 项已安装服务与核心检查，以及隔离环境中的 WireGuard、OpenVPN、按设备路由、DNS 和断线保护测试全部通过。[r12 发布版](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-12) · [CI 记录](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47486800394)

树莓派 4（iStoreOS 25.12.6）已从 r10 升级到 **r11**。应用、四个代理核心、Tor 本地监听、中国规则、隔离环境中的 WireGuard/OpenVPN、按设备路由、DNS 覆盖和断线保护均通过检查。配置文件的 SHA-256 未变，管理路由仍走 `br-lan`。首次代理回环测试漏检 HTTP 标记，完整复测通过（9 项通过，1 项路由器 DNS 跳过，0 项失败）。路由器的 DNS 偶尔无法解析 GitHub，页面内在线更新仍需稳定的路由器 DNS。Tailscale 出口、真实服务商登录和公共 Tor 可达性需要另外的客户端、凭据或外部节点。[r11 发布版](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-11) · [CI 记录](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47485843357)
