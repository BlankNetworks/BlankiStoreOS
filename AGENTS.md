# Cross-platform Blank VPN work

The matching OPNsense project is [BlankNetworks/OPNSenseBlankVPN](https://github.com/BlankNetworks/OPNSenseBlankVPN). For a shared VPN, proxy, Tor, Multi-Path, routing, or dashboard feature, inspect both projects and implement equivalent behavior in both when supported. Keep separate platform implementations: this project uses Linux, nftables, firewall4, LuCI, and procd; OPNsense uses FreeBSD, PF, MVC, and configd.

Run the relevant checks in each project and publish their releases independently. Record which behavior was verified on hardware and which remains fixture-only. If an iStoreOS port cannot be completed, state the specific blocker and continue the OPNsense update. Do not claim parity based only on matching interface wording.
