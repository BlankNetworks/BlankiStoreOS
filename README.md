# Blank VPN & Proxy for iStoreOS

[English](README.md) · [简体中文](README.zh-CN.md) · [Latest release](https://github.com/BlankNetworks/BlankiStoreOS/releases/latest)

Route selected devices, whole LANs, or destinations through VPN, proxy and Tor exits from iStoreOS LuCI. The dashboard includes package, bundled core, Tor and China Rules update controls.

Test result cells stay empty until you press **Test**; the result then appears beside the server or list.

Saved proxies show their current **Client DNS** choice in Proxy Login. Select it to use Automatic, Quad9, Google, Alibaba, or a custom DNS-over-HTTPS endpoint. Automatic uses a provider or subscription resolver when supplied; otherwise it uses Quad9 and Google through the selected proxy. A supplied plain IPv4 DNS address uses TCP through the proxy so TCP-only exits can use it. Alibaba is a manual choice unless the chosen proxy or subscription supplies it. Custom accepts a DNS-over-HTTPS URL or an IPv4 address whose server supports DNS-over-HTTPS. URnetwork proxies offer the same choice when added. This setting does not change a saved WireGuard VPN's DNS.

Proxy Login keeps each saved proxy's **Test**, **Edit**, and **Remove** actions on one compact line, including on narrow screens.

The 0.2.0-60 DNS selection passed Python configuration tests and the LuCI browser fixture. Live DNS traffic through an iStoreOS proxy has not yet been checked on a router.

Fresh installs select the LAN interface and Mullvad in VPN Login. Local routing, Tailscale routing, and Tor stay off; Default Connection is local ISP. China Rules, Youtube + (TV & Music), Apple, and Google appear in Multi-Path without assigned exits. Saved Default Connection choices, including Multi-Path, are stored in the router's durable settings and survive package upgrades and restarts. New devices and devices saved only with a name inherit Default Connection; choosing a device route overrides it. Select **(Choose routing)** beside VPN Service or Proxies to open Local Network. The Local and Tailscale device tables use the same columns; select the underlined **Torrent Mode** or **Kill Switch** heading to read how tunnel failure and Bypass work.

**0.2.0-36 update repair:** the Raspberry Pi 4 remained on 0.2.0-r14 after a manual upload. Its router DNS could not resolve GitHub, its clock had stopped synchronizing, and 0.2.0-r33 added a native `conntrack` dependency absent on that installation. The clock and dependency were corrected on the test Pi. The updater now retries GitHub over certificate-verified HTTPS DNS, checks published SHA-256 hashes, retries transient transfers, and installs verified APKs offline when native dependencies are present. The installer also retries release downloads over HTTPS DNS and reports the versions actually installed. A missing native dependency still needs a working signed iStoreOS package feed or a one-time native dependency install. The Pi upgraded from r14 to r35 through this update backend; both packages reported r35, the private settings hash was unchanged, and the installed app's update check reported current.

Full and Full + Multi-Path routes send common STUN/TURN ports (3478, 5349, 19302–19309) through the selected base exit before a broad direct list. They block when that exit is unavailable; public IPv6 on these ports is blocked on current IPv4-only exits. Browser WebRTC still needs an actual client test for local candidates and other ports.

# Managed Multi-Path services

**China Rules**, **Youtube + (TV & Music)**, **Apple**, and **Google** are fixed services at the top of Multi-Path. Assign a destination and use **Test**, **Edit**, **Download**, or **Details** on each row; All four also have **Update**. YouTube has its previous domains and 34,257 user supplied IPv4/IPv6 CIDRs. Repository snapshots are checksum verified. Shared or stale addresses may route other traffic, so verify actual client routing.

Each built-in list keeps a repository-backed base. Apple and Google start with bundled files and can pull verified updates from the OPNsense repository. **Edit** adds entries or excludes exact entries from any fixed list. Edits persist after **Update**, reboot, and backup/restore. **Download** exports the effective list. Each fixed list accepts up to 1,000 additions and 1,000 exclusions, with 128 KiB per field. **Netflix is now a normal custom list**: existing entries and the selected exit are preserved on upgrade, while fresh installs do not create it. Use **Edit** to change its entries or **Remove** to delete it. It does not update automatically.

China Rules downloads the same filtered snapshot as OPNsense. Generic Apple domains such as `apple.com`, `aaplimg.com`, `apple-mapkit.com`, `cdn-apple.com`, and `mzstatic.com` are omitted; `apple.cn`, `apple.com.cn`, and `icloud.com.cn` remain. Apple and Google are bundled defaults with editable additions and exclusions. Existing Apple and Google Services exit assignments migrate on upgrade. Fresh installs leave them unassigned. Press **Update** on any built-in list to pull its verified repository base. [Downloadable custom lists](https://github.com/BlankNetworks/OPNSenseBlankVPN/tree/main/data/streaming-lists) provide British Streaming (BBC iPlayer, ITVX, Channel 4), Netflix, and USA Streaming (Hulu, Peacock, Paramount+, Max, Prime Video, and Disney account endpoints).

The custom list presets are **Hulu** and **WhatsApp**. WeChat is already covered by China Rules. The WhatsApp preset includes `whatsapp.com`, `whatsapp.net`, and `wa.me`; Multi-Path learns current resolved IP addresses for those domains. WhatsApp shares network space with other Meta services, so the preset does not bundle broad static Meta IP ranges. Calls and clients using other hostnames or direct IPs may need additional rules; verify the actual route on a client.

A newly started VPN or proxy may need a brief first connection warmup. Test retries that first protected check once. A proxy Test also requires client DNS and repeats a successful HTTPS check; one pass followed by failure is reported as unstable. Bulk proxy tests run two at a time to reduce provider pressure. Saving a route waits for the router to apply it, then refreshes the larger dashboard in the background. Live iStoreOS router behavior still needs verification.

**URnetwork:** In **VPN Login → URnetwork**, save an API key, search for a city or use Best Available, then enter **New connection name**. If an existing hosted connection is available, select **Use connection**. On Free, **Add to Proxies → HTTPS → Save proxy** works; hosted WireGuard via **Add to VPN Servers** and SOCKS5 require UR Pro. Free allows one active hosted connection, including one created outside Blank VPN. Remove it at UR.io to free the slot. Saving multiple real hosted endpoints requires plan capacity. The free native app VPN uses a different protocol. A new WireGuard config for an existing hosted connection can retire its previous config after 30 days. Hosted connections do not include native app post-quantum encryption. Account-backed VPN traffic tests remain open. [Hosted proxies](https://ur.io/docs/hosted-proxies).

Saved URnetwork HTTPS proxies display **HTTPS** even though Mihomo stores their transport as HTTP with TLS enabled. All server selectors group these exits under **URnetwork** and label them with **(Proxy)** after the connection name. The dashboard hides the hosted proxy's token-bearing endpoint hostname. A passing unassigned Test checks client DNS and two HTTPS requests; assign the proxy and test your intended sites and device route. URnetwork hosted proxies without a supplied DNS resolver use Quad9 and Google through the selected proxy. Alibaba remains available for exits that need it.

**URnetwork hosting:** Open **VPN Login → URnetwork → Host**. Install the SHA-256 verified provider binary, enter a separate host authorization code from your account, then enable hosting. The host identity is stored in persistent router storage; a procd service restarts it and starts it at boot. The official ARM64 binary executed on an iStoreOS test router; x86-64 has a pinned official build but still needs hardware validation. Automatic router port mapping is disabled, so provider connectivity depends on the network path. Hosting shares your WAN connection with URnetwork users. The connection API key does not sign in a host. [Provider releases](https://github.com/urnetwork/build/releases).

If saving a Multi-Path destination reports an overlap, open **Details** in the error. It names your entry, the other routed list, and its matching entry. Narrow a broad suffix such as `.uk` if it claims a site in another list. A rejected save leaves current routes unchanged.

**Checking a service route:** A domain list needs the client's DNS query and its current resolved address. Cached or encrypted DNS can bypass address learning; a CDN CNAME may resolve to a final hostname outside a narrow list. Add the exact final hostname or an observed, justified IP when needed, then verify the client's actual routed connection. Local and Tailscale clients use the same service only when its scope includes both. The [OPNsense British TV test](https://github.com/BlankNetworks/OPNSenseBlankVPN/blob/main/VALIDATION.md#british-tv-multi-path-live-routing-2026-12-07) illustrates this diagnosis; it is not an iStoreOS live test.


## Download here

Choose the **firmware series and package architecture reported by your router**. The device names below are guides: a different image can report a different architecture. [iStoreOS lists x86, R4S, R5S, Raspberry Pi 4 and Raspberry Pi 5 firmware](https://site.istoreos.com/firmware/).

| Device and package architecture | iStoreOS 25.12.x | iStoreOS 24.10.x |
| --- | --- | --- |
| x86-64 PC or VM · `x86_64` | [Download x86-64](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-60/blankvpn-0.2.0-60-istoreos-25.12-x86_64.run) | [Download x86-64](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-60/blankvpn-0.2.0-60-istoreos-24.10-x86_64.run) |
| NanoPi R4S / R5S · `aarch64_generic` | [Download R4S / R5S](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-60/blankvpn-0.2.0-60-istoreos-25.12-aarch64_generic.run) | [Download R4S / R5S](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-60/blankvpn-0.2.0-60-istoreos-24.10-aarch64_generic.run) |
| Raspberry Pi 4 · `aarch64_cortex-a72` | [Download Pi 4](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-60/blankvpn-0.2.0-60-istoreos-25.12-aarch64_cortex-a72.run) | [Download Pi 4](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-60/blankvpn-0.2.0-60-istoreos-24.10-aarch64_cortex-a72.run) |
| Raspberry Pi 5 · `aarch64_cortex-a76` | [Download Pi 5](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-60/blankvpn-0.2.0-60-istoreos-25.12-aarch64_cortex-a76.run) | [Download Pi 5](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-60/blankvpn-0.2.0-60-istoreos-24.10-aarch64_cortex-a76.run) |
| Other ARM64 image reporting `aarch64_cortex-a53` | [Download Cortex-A53](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-60/blankvpn-0.2.0-60-istoreos-25.12-aarch64_cortex-a53.run) | [Download Cortex-A53](https://github.com/BlankNetworks/BlankiStoreOS/releases/download/v0.2.0-60/blankvpn-0.2.0-60-istoreos-24.10-aarch64_cortex-a53.run) |

**First installation:** upload the matching `.run` in **iStore → Manual Install**, then open **Services → Blank VPN & Proxy**. **Later updates:** use **Update app & cores** in the dashboard header or **System Settings → Package updates**. The router checks the latest BlankiStoreOS release, verifies checksums and package metadata, and installs the app and bundled cores without another manual `.run` download. If normal router DNS fails, the package update retries through HTTPS DNS; native dependencies and Tor components still require the router's signed iStoreOS feeds. A failed install keeps the prior package version; check the version shown in Package updates instead of relying on a finished `.run` message.

## Install

1. On the router, check the firmware series and **package architecture** with the commands below. The package architecture can differ between ARM boards running the same instruction set.
2. Download the matching `.run` from [Download here](#download-here). In **iStore → Manual Install**, upload the file. The installer includes the dashboard and four Linux cores. The router needs enough free space in both its temporary filesystem and writable overlay, plus working package feeds for native dependencies such as Python, PHP, WireGuard, OpenVPN and Tor.
3. Open **Services → Blank VPN & Proxy** in LuCI using your existing administrator login. Use HTTPS when entering provider credentials. Installing the package leaves routing, the Tor client and the public Tor exit relay off.

| Installed iStoreOS | Architecture command | Installer suffix |
| --- | --- | --- |
| 24.10.x | `opkg print-architecture` | `istoreos-24.10-ARCH.run` |
| 25.12.x | `grep DISTRIB_ARCH /etc/openwrt_release` | `istoreos-25.12-ARCH.run` |

For `ARCH`, use the reported `x86_64`, `aarch64_generic`, `aarch64_cortex-a53`, `aarch64_cortex-a72`, or `aarch64_cortex-a76`. For a NanoPi R4S or R5S, check the board's installed image. The installer checks the firmware series and architecture before installing.

```sh
cat /etc/openwrt_release
if command -v apk >/dev/null; then grep DISTRIB_ARCH /etc/openwrt_release; else opkg print-architecture; fi
df -h /tmp /overlay
```

### SSH install or upgrade

Run this from your computer, replacing `ROUTER` with the router's LAN address. The helper selects the installer for the running router and verifies it against the release checksum. An upgrade preserves private settings.

```sh
ssh root@ROUTER 'wget -O /tmp/blankvpn-install.sh https://raw.githubusercontent.com/BlankNetworks/BlankiStoreOS/v0.2.0-60/scripts/install.sh && sh /tmp/blankvpn-install.sh'
```

If router DNS is unavailable but its clock is correct, use the installed `curl` with HTTPS DNS to fetch the helper. The helper verifies the `.run` against the release checksum and retries its own downloads the same way:

```sh
ssh root@ROUTER 'curl -q -fsSL --doh-url https://1.1.1.1/dns-query https://raw.githubusercontent.com/BlankNetworks/BlankiStoreOS/v0.2.0-60/scripts/install.sh -o /tmp/blankvpn-install.sh && sh /tmp/blankvpn-install.sh'
```

### Test a Raspberry Pi 4 over SSH

From a local checkout on your Mac or Linux computer, run the command below with the Pi’s address. It verifies the board and package architecture, installs the checksum-verified release if needed, and keeps the app installed. The command prints each result and saves the report under `dist/hardware-reports/`.

```sh
bash scripts/test-rpi4.sh root@ROUTER
```

If the Pi cannot reach GitHub, download its installer and `SHA256SUMS` on your computer into `dist/pi4-input/<version>/` before running the same command. The runner checks the file on both ends and can upgrade over SSH using the dependencies already installed on the Pi.

The checks exercise LuCI’s backend, the installed worker, device and domain-list edits on temporary settings, and local proxy traffic. WireGuard, OpenVPN, Tor listeners, Multi-Path and kill-switch traffic tests use isolated networks when the router kernel supports them. Read each `SKIP` line for coverage. Verifying a paid VPN exit or a Tailscale exit node requires a configured account and a client.

## Set up one device

1. In **VPN Login**, sign in to a supported provider or import a WireGuard or OpenVPN profile. Alternatively, add a server in **Proxy Login** or configure **TOR Login**.
2. Select **Test** for the saved server. Provider authentication, a tunnel handshake, and an HTTPS request through the exit are separate checks.
3. In **Local Network**, select your LAN or VLAN and **Selected devices only**. Refresh the device list, select the device and assign a saved exit. Turn on its **Kill Switch** if internet traffic should stop when the exit is unavailable.
4. Save and enable routing. On that client, check its public IP. Check a second, unassigned client to confirm its normal connection still works. Switch to **Every device on selected LANs** when the entire chosen interface should use the policy.

**Torrent Mode:** On Local Network or Tailscale Network, assign a device to **All traffic** through one VPN or proxy, then check **Torrent Mode** in its device row and save. Both device tables place Torrent Mode and Kill Switch beside their controls, and Kill Switch can be changed in the same row. Torrent Mode enables Kill Switch and ignores direct Bypass lists for that device, including China Rules destinations; the China Rules list itself is unchanged. Torrent Mode is unavailable for Multi-Path. It currently supports IPv4 torrent traffic only; public IPv6 is blocked, with IPv6 support planned for a future update. Check actual DNS, IPv4, IPv6 blocking, and tunnel-outage behavior on each device before relying on it.

## Routing and exits

| Page | Operations |
| --- | --- |
| VPN Login | Mullvad opens by default. The selector lists all 16 services alphabetically. AzireVPN, IVPN, Mullvad, Mysterium VPN, NordVPN and Private Internet Access support account or token sign-in. IVPN account WireGuard keys are not yet renewed automatically; for a long-running router use a current IVPN OpenVPN export with the case-sensitive Account ID and any nonempty VPN password. Import provider-issued WireGuard or OpenVPN clients, configure OpenVPN manually or attach a compatible existing tunnel. Proton uses exported profiles as in upstream 0.8.129. |
| Proxy Login | Add a single URI or manual server, import supported Clash YAML or base64 lists, subscribe to an HTTPS feed, and test saved exits. Saved rows show Test, Edit and Remove; Edit changes the display name, while connection parameters are changed by reimporting the profile. Package bundles contain Mihomo, sing-box, Xray and tun2socks. |
| TOR Login | **Enable TOR** starts the saved Tor exit and its LAN-restricted SOCKS5 listener. When Tailscale is connected, Blank VPN owns a private tailnet forward on port 19050 without replacing another Serve service or exposing it through Funnel. **Test Status** shows bootstrap and access endpoints and, once ready, verifies the Tor exit IP. Tor component updates are on this page. Public Tor exit hosting is a separate opt-in on the same page, with contact, bandwidth limit, relay port, and status; hosting stays off unless explicitly enabled. Tor routes carry TCP. |
| Group Lists | Give an ordered set of VPN or proxy exits one name. A server already assigned to a device or Multi-Path list can join a group, and that group can be selected as a Multi-Path destination. The health monitor keeps a working member and advances to the next saved member after failure; protected traffic blocks if none works. Running members consume router memory. |
| Multi-Path Settings | Add a list at the top, then manage saved lists below. Each destination menu assigns a saved exit, group or the local ISP. China Rules, Youtube + (TV & Music), Apple, and Google have permanent rows with Test, Edit, Download, and Details. China and YouTube also have Update. Netflix is an ordinary editable list. If router DNS cannot reach GitHub for China Rules, the dashboard can download that snapshot through the browser for the router to verify. A failed update keeps the previous verified rules. |
| Local Network | Choose selected devices or every device on selected LANs. Default Connection gives new and name-only Local devices a saved fallback; explicit device rules take priority. IP/MAC discovery, direct, blocked, Multi-Path and Kill Switch controls are grouped by purpose. |
| Tailscale Network | Inspect the existing Tailscale service, advertise this router as an exit node and assign peer policies to the tailscale0 ingress. Tailscale is optional. Install and sign in separately, approve the exit node in the tailnet and select it on the client. |
| System Settings | Choose the OPNsense-matched day, night or system appearance; check and install application and bundled core updates; export routing or encrypted private backups and preview same-router restores. |

Snowflake is a volunteer bridge proxy that helps censored users connect to Tor; it is not a public Tor exit relay. Tor Project documents a [standalone FreeBSD setup](https://community.torproject.org/relay/setup/snowflake/standalone/freebsd/) and [standalone operation](https://community.torproject.org/relay/setup/snowflake/standalone/). Blank VPN does not currently install or manage Snowflake on iStoreOS; current native package availability, service persistence and WebRTC/NAT connectivity need verification before an enable switch can work reliably.

The TOR Login layout is covered by the LuCI dashboard fixture. No public exit relay or Snowflake proxy was enabled on iStoreOS hardware during this change, so reachability remains a live operator check.


### Update sources

| Component | Update source and check |
| --- | --- |
| Application and Mihomo, Xray, sing-box, tun2socks | The latest [BlankiStoreOS release](https://github.com/BlankNetworks/BlankiStoreOS/releases/latest). System Settings selects only packages matching the router's firmware series and architecture, verifies `SHA256SUMS` and package metadata, then upgrades the app and core package together or only the older component. |
| Tor client, public relay binary and Tor GeoIP | The router's configured, signed iStoreOS `apk` or `opkg` feeds. **Check for updates** on TOR Login refreshes the feed and previews changes; **Install Tor update** accepts only a plan that changes the installed Tor variant and Tor GeoIP. An active Blank Tor client restarts with the new binary, and an enabled public relay restarts after the upgrade. |
| China Rules | `manifest.json` and `current.json.gz` from [OPNSenseBlankVPN main](https://github.com/BlankNetworks/OPNSenseBlankVPN/tree/main/data/china-rules). The router downloads them from `raw.githubusercontent.com`; if router DNS fails, the browser requests both files at one pinned upstream commit through `api.github.com`. The router verifies the compressed file's size, hashes, contents and counts before replacing the saved snapshot. |
| Proxy subscriptions | The HTTPS URL saved for each subscription under Proxy Login. Each saved feed refreshes once after boot, after routing policy is restored; an optional six-hour automatic refresh and manual refresh remain available. Failed attempts retry after 30 minutes without replacing saved nodes. |
| Subscribe through tunnel | In Proxy Login, choose any enabled saved VPN or proxy, including unassigned URnetwork and imported proxies, check Enable, and Save. An unassigned proxy runs temporarily for the download. Only subscription DNS and HTTPS downloads use that exit; device routing stays as configured. New, manual, periodic, and startup refreshes fail closed when the selected exit is unavailable, leaving the previous nodes saved. This mode currently requires a public IPv4 subscription origin. The choice is included in the encrypted private backup. |
| VPN provider catalogs | Each provider's official API, refreshed from VPN Login. Imported VPN profiles remain under the provider's control. |

Router DNS and HTTPS access must reach update sources for package and Tor upgrades. China Rules can use the logged-in browser as a fallback when router DNS fails. A failed check leaves installed packages and the previous China Rules snapshot in place. The installer checks temporary and writable overlay space; large custom lists are compressed and checked for free overlay space before saving.

**Firewall and DNS.** Each assigned service suffix uses the DNS listener for its selected exit and network scope (Local or Tailscale). Proxy client DNS uses the selected proxy path. Automatic uses supported subscription or provider DNS when supplied, otherwise Quad9 and Google DoH. A supplied plain IPv4 resolver uses TCP through the proxy. Proxy health checks require a DNS response and HTTPS egress. Turn off both software and hardware flow offloading before enabling routing. DNS-learned domain rules require a dnsmasq build with nftset support, commonly `dnsmasq-full`. Check with `dnsmasq --version`. Domain classification uses DNS queries visible to the router. Client-side encrypted DNS and cached answers can prevent a name from being learned. IPv4-only exits need a Kill Switch to prevent an unintended fallback. Review IPv6 behavior and actual egress on the client. Keep a second local management session available for your first whole-network test.

**Saved route changes.** Saving a device route, Default Connection, or destination list resets affected connection tracking entries and clears the managed dnsmasq listener caches. A client app’s DNS and socket caches cannot be cleared by the router; restart the app if it keeps using an old address. Client encrypted DNS may still bypass learning.

**Multi-Path after reboot.** The router keeps a bounded disk snapshot of recent public addresses learned for active domain lists and restores matching, unexpired addresses in the firewall transaction at startup. The same recovered list serves Local and Tailscale policies. This covers addresses a client cached before the reboot, provided the router had seen them. Addresses obtained only through client-side encrypted DNS remain unknown to the router; use a base VPN when every destination must use the selected exit.

For a streaming device whose app uses destinations the router has not learned, assign **Multi-Path with a base VPN or group** to that device. Its unmatched internet traffic then follows the base while saved destination overrides remain available. This also changes the path for the device's other apps; with the Kill Switch off, a failed base may fall back to WAN.

**Private state.** Settings live under `/etc/blankvpn/`. Login records and configuration files can contain live credentials. The dashboard exposes a public status projection, and administrative changes go through a write-restricted rpcd method. LuCI private backups are encrypted and bound to this installation. Use the iStoreOS system backup for full router recovery.

### Differences from the OPNsense package

- VPN profiles and proxy feeds can be imported again on iStoreOS. OPNsense configuration XML and OPNsense private-backup files cannot be restored into this port.
- Multi-Path accepts domain suffixes, wildcard suffixes and IP/CIDR lists. The OPNsense GeoSite keyword/regex evaluator and idle-time WireGuard shutdown are outside this release.
- Use the router’s LuCI address for local administration and the router’s Tailscale IP or MagicDNS name for remote administration. Live tailnet permissions, provider account limits and public Tor reachability depend on the configured account and network.
- Package dependencies come from the router’s own feeds and must match its running kernel. On older point releases a feed can reference a kernel module that is no longer built for that release. The installer reports the dependency error before the app can be enabled.

## Disable or remove

Use **Local Network** to disable local routing, and **Tailscale Network** to disable tailnet routing if configured. Turn off public relay hosting separately if enabled. To remove the packages from an SSH session, use the command for your package manager.

```sh
# iStoreOS 24.10
opkg remove luci-app-blankvpn blankvpn-cores

# iStoreOS 25.12
apk del luci-app-blankvpn blankvpn-cores
```

## Verified installations

**0.2.0-18 validation:** Default Connection and saved-route DNS/connection reset passed 92 Python tests locally (seven platform skips), the CI browser dashboard check, five architecture package builds, and release publication. This feature has not yet been installed or exercised on iStoreOS hardware; its live onboarding and route priority remain to be checked. [CI run](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47747137266) · [Release](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-18).

**Physical Raspberry Pi 4 Model B Rev 1.2** running **iStoreOS 25.12.6 (2026110611)** upgraded from r13 to **r14** using the checksum-verified published installer. All 10 installed service and core checks passed, as did isolated WireGuard, OpenVPN, direct and per-device routing, DNS overrides, Multi-Path, and both kill-switch outcomes. A synthetic IVPN OpenVPN export with `-persist-remote-ip` imported on the installed Pi and selected IVPN DNS `10.0.254.1`. The private settings SHA-256 and `br-lan` management route remained unchanged. Router DNS resolved GitHub in this run; live subscription endpoints, IVPN credentials and WireGuard key rotation, Tailscale exit traffic, and public Tor reachability still need a configured service or separate client. [Release](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-14) · [Package and release CI](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47604221964)

**Physical Raspberry Pi 4 Model B Rev 1.2** running **iStoreOS 25.12.6 (2026110611)** upgraded from r12 to **r13** using the checksum-verified release. In live Opera LuCI, Proxy rows showed **Test, Edit, Remove** without a Disable button; China Rules and its Update action appeared in Multi-Path, with no duplicate snapshot in System Settings. The private settings SHA-256 and `br-lan` management route remained unchanged. The complete hardware repeat passed nine service/core checks with one router-DNS skip and no failures, plus isolated WireGuard, OpenVPN, per-device routing, DNS and kill-switch traffic tests. The first isolated routing fixture hit a one-second curl timeout; it passed on repeat. CI published all x86 and ARM64 packages after a clean rerun of an x86 opkg database check. Online pulls still depend on the Pi's intermittent router DNS; provider logins, Tailscale exit traffic and public Tor reachability require live credentials or another client. [Release](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-13) · [Package and release CI](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47487519451)

**Physical Raspberry Pi 4 Model B Rev 1.2** running **iStoreOS 25.12.6 (2026110611)** upgraded from r11 to **r12** using the checksum-verified release. r12 corrected the LuCI locale module constructor; the dashboard rendered in the live Opera LuCI session after a reload. The private settings SHA-256 and `br-lan` management route remained unchanged. All 10 installed service and core checks passed, followed by isolated WireGuard, OpenVPN, per-device routing, DNS and kill-switch traffic tests. Provider logins, Tailscale exit traffic and public Tor reachability still require live credentials or another client. [Release](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-12) · [Package and release CI](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47486800394)

**Physical Raspberry Pi 4 Model B Rev 1.2** running **iStoreOS 25.12.6 (2026110611)** upgraded from 0.2.0-r10 to **0.2.0-r11** using the checksum-verified 25.12 Cortex-A72 release. The app and four bundled cores registered at r11, including sing-box 1.14.7; the private settings retained their exact SHA-256 hash and the management route remained on `br-lan`. The complete repeat passed with nine service and core checks, one router-DNS skip and no failures. Mihomo, Xray, sing-box, tun2socks, local Tor control and SOCKS listeners, China Rules assignment, isolated WireGuard/OpenVPN, per-device routing, DNS overrides and both kill-switch outcomes passed. The first proxy loopback fixture missed its HTTP marker; it passed on repeat. Router DNS resolved GitHub on the first run but timed out on repeat and on a separate online package-update check, so the in-dashboard online update path still needs reliable router DNS. Tailscale requires a client; provider sign-ins and public Tor reachability require live credentials or a separate peer. [Release](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-11) · [Package and release CI](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47485843357)

**Physical Raspberry Pi 4 Model B Rev 1.2** running **iStoreOS 25.12.6 (2026110611)** upgraded from 0.2.0-r9 to **0.2.0-r10** using the checksum-verified 25.12 Cortex-A72 release. The Argon theme applied its full-width blue `header::after` bar over the dashboard title; the installed view now uses a theme-neutral title container. The app and cores registered at r10, the private settings retained their exact SHA-256 hash, and the management route remained on `br-lan`. All 10 installed service and core checks passed, including router DNS, the installed worker, China Rules, proxy cores and local Tor listeners. Isolated WireGuard, OpenVPN, per-device routing, DNS, Multi-Path and kill-switch tests passed. Tailscale access needs the client installed; provider logins and public Tor reachability need live credentials or a separate peer. [Release](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-10) · [Package and release CI](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47463036145)

**Physical Raspberry Pi 4 Model B Rev 1.2** running **iStoreOS 25.12.6 (2026110611)** upgraded from 0.2.0-r8 to **0.2.0-r9** using the checksum-verified 25.12 Cortex-A72 release. The app and cores registered at r9; private settings retained their exact SHA-256 hash, and the management route remained on `br-lan`. The installed worker saved and disabled the unified Tor switch in disposable settings, imported the 110,288-domain and 9,778-range China Rules snapshot, and changed its saved destination. Native Tor packages, three proxy cores, tun2socks, local Tor listeners, isolated WireGuard and OpenVPN, per-device routing, DNS, Multi-Path, and kill switches passed. The complete repeat passed with 9 service and core checks, 0 failures; the first run timed out because the disposable test worker had no supervisor to acknowledge the Tor save. Router DNS through `127.0.0.1` could not resolve GitHub on the repeat, so live online pulls still need a network check. Tailscale access needs the client installed; provider sign-ins and public Tor reachability need live credentials or a separate peer. [Release](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-9) · [Package and release CI](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47438230492)

**Physical Raspberry Pi 4 Model B Rev 1.2** running **iStoreOS 25.12.6 (2026110611)** upgraded from 0.2.0-r7 to **0.2.0-r8** using the checksum-verified 25.12 Cortex-A72 release. The app and cores registered at r8, private settings retained their exact SHA-256 hash, and the management route stayed on `br-lan`. The installed LuCI view showed the combined Local Network device table and a live China Rules update completed, clearing the prior update error. Installed group failover order, China snapshot import and assignment, core listeners, Tor control, isolated WireGuard and OpenVPN, per-device routing, DNS, Multi-Path, and kill switches passed. The first sing-box loopback check missed its fixture marker; the full repeat passed with 9 service and core checks, 0 failures. Router DNS to GitHub was intermittent across the two runs. Live provider sign-ins, Tailscale exit traffic, and public Tor connectivity need credentials or a separate client. [Release](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-8) · [Package and release CI](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47382429376)

**Physical Raspberry Pi 4 Model B Rev 1.2** running **iStoreOS 25.12.6 (2026110611)** upgraded from 0.2.0-r5 to **0.2.0-r6** using the checksum-verified release installer transferred over SSH. The app and four core binaries registered, and the private settings file kept its exact SHA-256 hash. The LuCI and rpcd status, six VPN account handlers, managed China Rules assignments, three proxy cores, tun2socks, and local Tor listeners passed. Isolated WireGuard, OpenVPN, per-device routing and blocking, DNS, Multi-Path and both kill-switch outcomes passed. A separate on-device check confirmed that the installed China updater saves source metadata and retains the prior verified snapshot with an error detail after a failed pull. The first proxy smoke attempt failed its HTTP marker check; the complete repeat passed. Router DNS to GitHub was intermittent, so the installer and China fixture were staged from the SSH client. Live provider sign-ins, Tailscale exit traffic and public Tor connectivity still need credentials or a separate client. [Release](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-6) · [Package and release CI](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47275741285)

**Physical Raspberry Pi 4 Model B Rev 1.2** running **iStoreOS 25.12.6 (2026110611)** upgraded to **0.2.0-4** from 0.2.0-3. The app and four proxy cores registered at 0.2.0-r4, and the private settings file retained its exact SHA-256 hash. The installed LuCI status, rpcd ACL, six VPN account status handlers, temporary device and Multi-Path edits, China Rules assignment, three proxy cores, tun2socks, and local Tor listeners passed. Isolated WireGuard, OpenVPN, DNS, per-device routing and blocking, Multi-Path, and kill-switch traffic also passed. The China Rules check used the checksum-verified upstream snapshot staged from the SSH client. Live router DNS to its configured upstream timed out, so online update access needs a separate network check. Tailscale exit traffic, live provider sign-ins and public Tor connectivity still need their respective clients or credentials. [Release](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-4) · [Package and release CI](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47267243289)

**Physical Raspberry Pi 4 Model B Rev 1.2** running **iStoreOS 25.12.6 (2026110611)** passed the upgrade to **0.2.0-3**. The first live LuCI status returned the managed China Rules row. In temporary settings the installed worker assigned its 110,288 domains and 9,778 IP ranges to a saved proxy, switched them to the local ISP, and cleared the assignment. All six VPN account status handlers responded.

All ten service and core checks passed. The Pi passed traffic through WireGuard, OpenVPN, Mihomo, Xray, sing-box and tun2socks using isolated peers. It also passed local Tor listener and control checks, per-device routing and blocking, Multi-Path DNS and CIDR routing, and kill-switch tests. Live provider sign-ins, Tailscale exit traffic and public Tor connectivity were outside the hardware run. [Release](https://github.com/BlankNetworks/BlankiStoreOS/releases/tag/v0.2.0-3) · [Firmware validation](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47264477836/job/144811640348)

Version 0.2.0-2 passed a clean APK installation, RPC registration, device-rule save and removal in the official Raspberry Pi 4 firmware userspace, **iStoreOS 25.12.6 (2026110611)**. The installed worker also assigned and cleared the downloaded China Rules snapshot and returned status for all six VPN account providers. [Firmware test log](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47262889012/job/144806431837)

Version 0.1.0-2 installed on a physical **Raspberry Pi 4 Model B Rev 1.2**, iStoreOS **25.12.6 (2026110611)**. Its LuCI backend, worker, loopback SOCKS forwarding through Mihomo, Xray and sing-box, WireGuard tunnel traffic, per-device blocking, Multi-Path, and kill-switch behavior were exercised on the board. The OpenVPN hook on this version failed to locate `ip` after TLS negotiation. The [matching firmware userspace job](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47254655522/job/144778772254) also verified a fresh install and removal.

Version 0.1.0-1 passed fresh installation, LuCI backend registration, device-rule save/delete, and removal in the official **iStoreOS 25.12.6 (2026102312)** userspaces for [NanoPi R5S, aarch64_generic](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47141051229/job/144376341531) and [x86-64 EFI](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47140163572/job/144373149031). These tests extracted the vendor filesystems and ran them on native CPU runners. Physical board, NIC, tailnet and paid-provider tests remain separate.

[Release CI](https://github.com/BlankNetworks/BlankiStoreOS/actions/runs/47140163680) tested 24.10 IPKs and 25.12 APKs, all four Linux cores, real WireGuard and OpenVPN tunnels, per-device DNS/routing and kill-switch behavior, and the LuCI dashboard in Chrome.

## Source and build

The reference is [BlankNetworks/OPNSenseBlankVPN 0.8.145](https://github.com/BlankNetworks/OPNSenseBlankVPN/tree/176c44821e337c421abe318fd5d130411f0b569c). This port reuses the upstream provider and proxy-import logic. It replaces OPNsense MVC, configd, PF and FreeBSD interface management with LuCI, rpcd, procd, firewall4, nftables and Linux policy routing. OPNsense package updates and backup files are platform-specific.

```sh
make test
make app
make package ARCH=x86_64
make package ARCH=aarch64_generic
make package ARCH=aarch64_cortex-a53
make package ARCH=aarch64_cortex-a72
make package ARCH=aarch64_cortex-a76
```

`make app` builds the architecture-independent IPK. `make package` adds locked Linux core binaries and the iStoreOS 24.10 installer for the selected architecture. The release workflow builds the native APKs and iStoreOS 25.12 installers as well. Mihomo, Xray and tun2socks use SHA-256-pinned upstream binaries. The build compiles sing-box from a pinned source commit with CGO disabled for iStoreOS. Versions and integrity pins are recorded in `packaging/cores.json`. To reproduce the full release, see the [package workflow](.github/workflows/packages.yml). The workflow includes core execution, package manager checks and isolated Linux networking tests. Hardware validation, internet-provider credentials and public Tor relay reachability require a configured router.

[iStoreOS source](https://github.com/istoreos/istoreos) · [iStoreOS wiki](https://github.com/istoreos/istoreos/wiki) · [iStore manual-install reference packages](https://github.com/AUK9527/Are-u-ok) · [iStore software directory](https://site.istoreos.com/en/software?tag=net)
