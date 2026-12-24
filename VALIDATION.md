## Proxy DNS failure diagnosis, 0.2.0-60

Python fixtures check that a failed client DNS probe still runs a verified HTTPS probe and reports whether HTTPS works independently. Live iStoreOS proxy behavior remains unverified on hardware.

## Proxy test stability and automatic client DNS, 0.2.0-59

The Python fixtures check provider and subscription DNS precedence, reject unsupported resolver formats, retain or remove supplied DNS on subscription refresh, and mark one passing HTTPS check followed by failure as unstable. The LuCI browser fixture passes at 320, 390, 900, 1280, and 1440 px with two simultaneous proxy tests and later rows still checked after one request fails. Live iStoreOS proxy DNS, repeatability, and client routing remain unverified on hardware.

## Independent bulk server tests, 0.2.0-56

The LuCI dashboard fixture passes with four concurrent test requests, one failed request, and later servers still receiving independent results. All 132 Python tests pass (7 skipped). iStoreOS serializes proxy runtime operations on hardware; live bulk latency and provider results on the test router remain unverified.

## Multi-Path group selection and save, 0.2.0-55

The iStoreOS control fixtures confirm that an assigned server can join a group and that the group can be selected for a Multi-Path list. A Mysterium proxy group fixture checks ordered failover and retention of the working node. Destination-only saves now expand only lists that shared the prior exit when that could introduce an overlap; the fixture checks that a new overlap is still rejected. The complete Python and LuCI browser fixtures pass. Live iStoreOS provider failover and save-time measurement remain unverified.

## Full saved-tunnel selection, 0.2.0-54

The LuCI subscription selector now reads the current saved VPN and proxy catalog, independent of protocol or whether a server is assigned to a device. The browser fixture checks provider labels, URnetwork, and a catalog with 1,031 saved servers. The selected-tunnel backend already supports a temporary proxy worker for unassigned servers. A live selected-proxy subscription refresh on iStoreOS hardware remains unverified.

## Subscription-only tunnel selection, 0.2.0-53

The LuCI browser fixture covers provider-grouped server choices and saving a selected proxy for subscription downloads. Python fixtures cover saved selection, public-address rejection in protected DNS, and installing the VPN-specific deny rule before the pinned route. The downloader uses the selected proxy's SOCKS listener or a Linux socket bound to the selected VPN interface. It does not alter device routing. A failed download keeps saved subscription nodes. The iStoreOS test router has the feature installed but has not run a live selected-tunnel subscription refresh. The OPNsense R86S completed a New York WireGuard subscription add with 21 ZHS nodes, DNS and HTTPS observed on `wg1`, and zero packets in the fallback block. iStoreOS hardware behavior remains unverified.

## Torrent Mode and Kill Switch release acceptance

The owner closed the feature checks using OPNsense R86S hardware results from a WireGuard NAS torrent outage and a protected URnetwork HTTPS proxy route on Justin iPad. The iStoreOS implementation has matching routing guards and passing Python/browser fixtures; the iStoreOS test router was upgraded from r47 to r51 with both packages verified, but no live iStoreOS Torrent Mode outage or leak capture was performed. Provider support for a BitTorrent transfer is separate from the no-bypass routing requirement.

## URnetwork routing selector, 0.2.0-51

URnetwork HTTPS proxies now carry an explicit provider tag in saved server data and the routing selectors, including existing entries recognized by their hostname. The dashboard response masks the token-bearing hostname. Python and browser fixtures cover the classification. OPNsense R86S 0.8.181 routed Justin iPad through a working hosted New York proxy, but iStoreOS hardware traffic with this release is not yet verified.

## Proxy Login web reachability, 0.2.0-50

The proxy **Test** now needs a successful HTTPS web response. A DNS-only success cannot mark the proxy usable; the probes include Google, Example, and Baidu to cover international and China exits. Python fixtures verify that DNS endpoints do not count. The OPNsense R86S confirmed a URnetwork Linfen proxy could answer Alibaba DNS while ordinary sites failed. iStoreOS hardware behavior remains unverified.

## URnetwork HTTPS proxy display and China DNS, 0.2.0-49

Existing TLS-enabled HTTP proxy entries now display **HTTPS** without changing their stored Mihomo transport (`type: http`, `tls: true`). The iStoreOS proxy runtime includes Alibaba's RFC 8484 resolver through the selected proxy and changes its format version so saved workers restart on upgrade. Python and browser fixtures cover the display and DNS configuration. The matching OPNsense R86S observed Alibaba reachable through a China exit while its earlier client DNS servers failed; iStoreOS hardware traffic remains unverified.

## Assigned proxy test consistency, 0.2.0-48

Proxy Login now checks the assigned runtime when a proxy is used directly or as a group member. If that runtime is down, the test reports failure without starting a separate temporary worker. It also checks that the proxy DNS listener answers before reporting HTTPS reachability. Unassigned nodes retain temporary tests. Python fixtures cover stopped-runtime selection, DNS rejection, and assigned-test dispatch. The iStoreOS test router still has 0.2.0-r46 at the time of this change, so hardware behavior remains unverified until it is updated.

## URnetwork proxy fail-closed routing, 0.2.0-47

- The generated Mihomo policy now rejects traffic the selected proxy cannot carry, including UDP sent to an HTTPS-only URnetwork proxy. The proxy format changed so an active exit is rebuilt on update.
- Python configuration checks and the browser dashboard fixture pass. Hardware UDP egress validation on iStoreOS remains open.

# Validation

## URnetwork free account and naming, 0.2.0-46

The form separates an editable new connection name from the existing-connection picker. Account inventory provides the full hosted count for free-plan limits; new hosted WireGuard and SOCKS5 require Pro. Browser and backend fixtures cover the flow. The live HTTPS account create was tested on OPNsense, not iStoreOS; iStoreOS account traffic remains unverified.

## URnetwork city selection, 0.2.0-45

The signed-in form is a compact vertical flow. Search selects the matching city and new-connection choice; an existing free-plan hosted connection shows why a second one cannot be added. Browser fixtures cover the picker. A live URnetwork account connection remains untested.

## URnetwork connection picker, 0.2.0-44

VPN Login → URnetwork now shares a location and hosted connection picker for VPN and proxy actions. Add to Proxies reveals HTTPS or SOCKS5. The backend checks the shared free account cap and Pro feature enforcement before creating a connection, supports an existing WireGuard connection, and saves SOCKS5 credentials as a proxy. Browser and Python fixtures plus package CI cover the flow. No live hosted connection was created or deleted for validation; account route testing remains open.

## URnetwork signed-out layout, 0.2.0-43

VPN Login → URnetwork shows VPN tunnel, HTTPS proxy, and Host sections before the API key is saved. The first two sections guide sign-in; connection controls appear after sign-in. Browser fixtures cover both states. Live account traffic and host authorization remain open.

## URnetwork page layout, 0.2.0-42

VPN Login → URnetwork now separates VPN tunnel, HTTPS proxy and Host into visible sections. The account and location picker are shared. Browser fixture and Python checks cover the actions; a live URnetwork account and host sign-in remain open.


## URnetwork VPN and provider host, 0.2.0-41

The official 2026.12.8 provider ARM64 archive matched its published SHA-256, and its binary executed `--help` and `status --json` on the iStoreOS ARM64 test router. The x86-64 archive was downloaded and SHA-256 pinned but not executed on x86 hardware. The built-in provider service uses systemd, so Blank VPN uses a separate procd service with persistent identity storage, boot enablement, and respawn. Python and browser fixtures cover VPN versus proxy choices, host status privacy, and sign-in gating. No URnetwork account API key or host authorization code was supplied, so a live tunnel handshake, hosted proxy traffic, signed-in host, and reboot recovery remain unverified.

## URnetwork and LuCI, 0.2.0-40

- The URnetwork Operator API documents Best Available and Auto, Web (quality), and Streaming (speed) hosted proxy modes. The Linux bridge now sends these when creating an HTTPS proxy. Local Python and browser fixtures check dispatch and UI behavior. A live API key, proxy route, and traffic check on iStoreOS hardware remain open.
- The r38 LuCI dashboard loaded updated JavaScript but reused a cached r36 stylesheet in Opera, leaving flat controls. The r39 dashboard appends a per-page cache key to the stylesheet URL and the r40 package carries it forward. The browser fixture checks the URL, layout, day and night colors, navigation, device assignment, and controls. Live Opera verification of r40 remains open.
- The OpenWrt 24.10 Pi 4 package job installed r39 successfully, then the in-app updater's architecture probe failed while opkg was busy during first boot. The updater now retries that probe, and a unit test simulates the transient lock. All five r40 native opkg and apk package jobs passed, including the Pi 4.
- URnetwork publishes both Linux ARM64 and x86-64 provider binaries. Neither is bundled or started by this package. Public hosting requires separate authorization, a supervised process, private credentials, inbound-port handling, and OpenWrt musl validation on each architecture.
