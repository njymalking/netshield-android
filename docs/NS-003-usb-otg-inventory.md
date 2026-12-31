# NS-003 — USB OTG inventory and permission

This stage introduces Android USB Host descriptor inventory and an Arabic Compose card within the acquisition screen. Host support is optional, preserving installation on non-host devices. The card refreshes the inventory while its lifecycle is started; no manifest attachment handler or automatic permission request is installed.

An explicit per-device user action requests permission only for a currently attached mass-storage SCSI-transparent BOT candidate with one bulk-in and one bulk-out endpoint. UAS-only, unsupported storage and non-storage devices are identified separately. The permission callback is package-scoped, one-shot and immutable; the dynamically registered receiver is non-exported, checks the request token and re-queries UsbManager rather than trusting broadcast permission extras. The request is cleared on detach, response, timeout or disposal. IDs are connection-local and not stable evidence identifiers.

Descriptor classification is not validated media compatibility. No device connection is opened, interface claimed, endpoint transfer issued, file read, or raw image created. Android itself may mount or modify attached media; a hardware write blocker and authorization remain necessary for sensitive evidence.

Six JVM tests cover the descriptor classifier. Android USB permission and lifecycle behavior require on-device testing on supported hardware, including grant, deny, detach, reconnect and non-USB-host devices. CI must run all existing tests and build the APK. No privileged access or broad storage permission is added.
