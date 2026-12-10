# Validation

## URnetwork and LuCI, 0.2.0-38

- The URnetwork Operator API documents Best Available and Auto, Web (quality), and Streaming (speed) hosted proxy modes. The Linux bridge now sends these when creating an HTTPS proxy. Local Python and browser fixtures check dispatch and UI behavior. A live API key, proxy route, and traffic check on iStoreOS hardware remain open.
- The LuCI dashboard loads its stylesheet in the document head and uses OPNsense colors, panels, controls, and navigation. The browser fixture checks layout, day and night colors, navigation, device assignment, and controls; live Opera inspection of the installed version remains open.
- OpenWrt 24.10 ARM64 package jobs encountered brief opkg lock contention after a successful install. The updater retries package database reads, and the isolated install test waits for the lock before cleanup. Native opkg and apk install jobs must pass before publishing this release.
- URnetwork's Linux provider binaries are not part of this package. Public hosting requires separate authorization, a supervised process, private credentials, inbound-port handling, and OpenWrt musl validation. No public exit is started.
