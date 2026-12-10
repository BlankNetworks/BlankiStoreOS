# Validation

## URnetwork and LuCI, 0.2.0-39

- The URnetwork Operator API documents Best Available and Auto, Web (quality), and Streaming (speed) hosted proxy modes. The Linux bridge now sends these when creating an HTTPS proxy. Local Python and browser fixtures check dispatch and UI behavior. A live API key, proxy route, and traffic check on iStoreOS hardware remain open.
- The r38 LuCI dashboard loaded updated JavaScript but reused a cached r36 stylesheet in Opera, leaving flat controls. r39 appends a per-page cache key to the stylesheet URL. The browser fixture checks the URL, layout, day and night colors, navigation, device assignment, and controls. Live Opera verification of r39 remains open.
- OpenWrt 24.10 ARM64 package jobs encountered brief opkg lock contention after a successful install. The updater retries package database reads, and the isolated install test waits for the lock before cleanup. Native opkg and apk install jobs must pass before publishing this release.
- URnetwork publishes both Linux ARM64 and x86-64 provider binaries. Neither is bundled or started by this package. Public hosting requires separate authorization, a supervised process, private credentials, inbound-port handling, and OpenWrt musl validation on each architecture.
