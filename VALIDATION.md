# Validation

## URnetwork and LuCI, 0.2.0-40

- The URnetwork Operator API documents Best Available and Auto, Web (quality), and Streaming (speed) hosted proxy modes. The Linux bridge now sends these when creating an HTTPS proxy. Local Python and browser fixtures check dispatch and UI behavior. A live API key, proxy route, and traffic check on iStoreOS hardware remain open.
- The r38 LuCI dashboard loaded updated JavaScript but reused a cached r36 stylesheet in Opera, leaving flat controls. The r39 dashboard appends a per-page cache key to the stylesheet URL and the r40 package carries it forward. The browser fixture checks the URL, layout, day and night colors, navigation, device assignment, and controls. Live Opera verification of r40 remains open.
- The OpenWrt 24.10 Pi 4 package job installed r39 successfully, then the in-app updater's architecture probe failed while opkg was busy during first boot. The updater now retries that probe, and a unit test simulates the transient lock. Native opkg and apk install jobs must pass before publishing this release.
- URnetwork publishes both Linux ARM64 and x86-64 provider binaries. Neither is bundled or started by this package. Public hosting requires separate authorization, a supervised process, private credentials, inbound-port handling, and OpenWrt musl validation on each architecture.
