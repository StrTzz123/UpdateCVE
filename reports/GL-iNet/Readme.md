# GL.iNet GL-AR300M16, GL-MT300N-V2, GL-XE300 — Improper Verification of Cryptographic Signature in Firmware Updates (CWE-347)

| | |
| --- | --- |
| **Submission Date** | 2026.10.21 |
| **Vendor** | GL.iNet |
| **Product** | GL-AR300M16 / GL-MT300N-V2 / GL-XE300 |
| **Version** | 4.3.25 / 4.3.18 / 4.3.25 |
| **Firmware** | GL-AR300M16 only · `openwrt-ar300m16-4.3.25-0331-1743424534.bin` (15,467,426 bytes, OpenWrt 22.03.4) |
| **Firmware hash** | GL-AR300M16 only · md5 `28bf277f57b89f0199acbf348e2ef93b` · sha256 `759b0263128754d0dbdd86ff20b9f6d9a200fa293e784ab397ada41b525d21e1` |
| **Download Link** | https://dl.gl-inet.com/ |
| **Vendor status** | Product support status not verified. |

## Vulnerability Description

GL.iNet GL-AR300M16 firmware 4.3.25, GL-MT300N-V2 firmware 4.3.18, and GL-XE300 firmware 4.3.25 (all OpenWrt 22.03.4) contain an improper verification of cryptographic signature in the local firmware upgrade path. All three firmware images ship without `/usr/bin/ucert`, and `REQUIRE_IMAGE_SIGNATURE` is never set to 1 anywhere in their root filesystems.

In `lib/upgrade/fwtool.sh`, `fwtool_check_signature()` tests for `/usr/bin/ucert` first. When the binary is absent and `REQUIRE_IMAGE_SIGNATURE` is not 1, it returns 0 immediately without invoking `fwtool` or `usign`; the actual signature-verification code remains unreachable. In `lib/upgrade/platform.sh`, `platform_check_image()` is an empty `return 0`. The caller `/usr/libexec/validate_firmware_image` records the zero return from `fwtool_check_signature()` as `fwtool_signature: true`; the separate `fwtool_check_image()` metadata/device-match check still runs and can set `valid: 0`.

A second path has the same problem: `oui-httpd`'s `upgrade.so` runs `usign -V` for the local upgrade API. When `usign` fails, `check_firmware_local()` records error 9 but still returns 0; `upgrade_local()` does not inspect that status and runs `/sbin/sysupgrade` without `-F`.

As a result, the signature gate reports success without validating a signature. The fwtool metadata/device-match check (`fwtool_check_image`) still runs and requires a matching plaintext metadata trailer, but that check is not a signature check. A QEMU run on the GL-AR300M16 rootfs confirmed that `fwtool_check_signature` and `platform_check_image` both return 0 with `ucert` absent. An authenticated administrator can therefore supply an unsigned or modified image (with a matching metadata trailer) through the local upgrade API; the image is not authenticated by the device's signing key.

## Affected Component

| | |
| --- | --- |
| **Firmware component** | `lib/upgrade/fwtool.sh`, `lib/upgrade/platform.sh`, `/usr/libexec/validate_firmware_image`, `usr/lib/oui-httpd/rpc/upgrade.so`, `/sbin/sysupgrade` |
| **Signature gate** | `fwtool_check_signature()` in `lib/upgrade/fwtool.sh` |
| **Device gate** | `platform_check_image()` in `lib/upgrade/platform.sh` (empty `return 0`) |
| **RPC checks** | `check_firmware_local()` and `upgrade_local()` in `oui-httpd/rpc/upgrade.so` |
| **Remaining metadata check** | `fwtool_check_image()` with `REQUIRE_IMAGE_METADATA=1` (plaintext metadata, not signed) |

## Root Cause Analysis

The signature verification fails open at two layers:

1. **RPC layer.** `check_firmware_local()` runs `usign -V -p /etc/key-build.pub` on the uploaded image. On failure it records error 9 but returns 0. `upgrade_local()` ignores that status and invokes `/sbin/sysupgrade` without `-F`.
2. **sysupgrade layer.** `/sbin/sysupgrade` calls `/usr/libexec/validate_firmware_image`, which calls `fwtool_check_signature()`. Because `ucert` is absent and `REQUIRE_IMAGE_SIGNATURE` is not 1, the function returns 0 before opening the image or invoking `usign`. `platform_check_image()` is an empty `return 0`.
3. `validate_firmware_image` records the signature return as passed. The separate `fwtool_check_image()` metadata/device check still runs and can independently invalidate the image.

```text
Authenticated administrator (local upgrade API)
  -> oui-httpd /rpc upgrade_local()
     check_firmware_local() runs usign -V -p /etc/key-build.pub
       on failure: stores error 9, still returns 0
     upgrade_local() ignores the status and runs:
       /sbin/sysupgrade <keep-config> <keep-pkgs> /tmp/firmware.img   // no -F
  -> /sbin/sysupgrade -> /usr/libexec/validate_firmware_image
     fwtool_check_signature "$1"     -> returns 0 when ucert absent, flag unset
     fwtool_check_image "$1"         -> plaintext metadata/device match
     platform_check_image "$1"       -> empty return 0
  -> json: fwtool_signature=true; fwtool_check_image result determines valid
  -> sysupgrade proceeds only if the metadata check passes
```

The security requirement is that the image must carry a signature accepted by the device key, or the upgrade must be refused. The code instead treats "the signature checker is unavailable" as success. The metadata check does not repair this: it only matches an unsigned metadata trailer against the device name.

## Static Analysis

The figure is a verbatim excerpt from the firmware script `lib/upgrade/fwtool.sh` (not an IDA decompilation).

![fwtool_check_signature](../../screenshots/ida_box_uc-002_shell.png)

**Figure 1 — `fwtool_check_signature()` in `lib/upgrade/fwtool.sh`.** When `/usr/bin/ucert` is not executable and `REQUIRE_IMAGE_SIGNATURE` is not 1, the boxed condition takes the `return 0` branch. The later `fwtool`/`ucert`/`usign` verification code at the bottom of the function is never reached on these firmware images. The missing-`ucert` state is independently visible in the QEMU console (`ucert: ABSENT`, Figure 2).

## Dynamic Verification

QEMU full-system emulation was run on the GL-AR300M16 real rootfs (OpenWrt 22.03.4, big-endian MIPS, `qemu-system-mips -M malta`). The real `fwtool_check_signature` and `platform_check_image` functions were invoked with `ucert` absent.

![QEMU verification](../../screenshots/qemu_raw_uc-002.png)

**Figure 2 — QEMU console output on the GL-AR300M16 rootfs.** The log prints `[precondition] ucert: ABSENT`, then `fwtool_check_signature(/tmp/unsigned.img) -> EXIT=0` and `platform_check_image(/tmp/unsigned.img) -> EXIT=0`. The emulated `/tmp` was read-only, so the unsigned file creation failed; `fwtool_check_signature` returns before opening the image and `platform_check_image` ignores the file, so the return codes reflect the missing-`ucert` branch. Lines 149–167 of `logs/boot_uc-002_glinet.log` are the preserved excerpt.

## Proof of Concept

The PoC demonstrates the signature-gate failure with an unsigned file in a writable rootfs. It does not flash an image.

On the GL-AR300M16 rootfs (or QEMU with `/tmp` mounted as tmpfs):

```sh
printf 'GLINET-ATTACKER-UNSIGNED-IMAGE' > /tmp/unsigned.img
. /lib/upgrade/fwtool.sh
. /lib/upgrade/platform.sh
v() { :; }

fwtool_check_signature /tmp/unsigned.img
echo "fwtool_check_signature EXIT=$?"

platform_check_image /tmp/unsigned.img
echo "platform_check_image EXIT=$?"
```

Expected output:

```text
fwtool_check_signature EXIT=0
platform_check_image EXIT=0
```

In the lab QEMU environment the boot command was:

```sh
qemu-system-mips -M malta -cpu 24Kf -m 256 -nographic \
  -kernel kernel-be-vmlinux.elf \
  -hda gl_rootfs.ext2 \
  -append "root=/dev/sda rw rootwait console=ttyS0 init=/demo_init.sh"
```

A minimal demonstration script for the emulated rootfs is:

```sh
#!/bin/sh
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
mount -t tmpfs tmpfs /tmp 2>/dev/null
printf 'GLINET-ATTACKER-UNSIGNED-IMAGE' > /tmp/unsigned.img

. /lib/upgrade/fwtool.sh
. /lib/upgrade/platform.sh
v() { :; }

fwtool_check_signature /tmp/unsigned.img
echo "fwtool_check_signature EXIT=$?"
platform_check_image /tmp/unsigned.img
echo "platform_check_image EXIT=$?"
poweroff -f
```

The test demonstrates the signature-gate and platform-gate return codes. `validate_firmware_image` also calls `fwtool_check_image()`, which requires a matching plaintext metadata trailer; that metadata is not signed and is not an authenticity control.

## Impact

An authenticated administrator using the local upgrade API can supply an unsigned or modified image that passes the device's signature gate. Because `check_firmware_local()` ignores the `usign` failure and `fwtool_check_signature()` returns success when `ucert` is unavailable, the image is forwarded to the `sysupgrade` path without cryptographic authentication. The remaining fwtool metadata check constrains the device match but does not verify the image signature.

The same defect is present statically in the GL-AR300M16, GL-MT300N-V2, and GL-XE300 images; the GL-AR300M16 case was exercised in QEMU. Physical flashing was not performed.

Researcher CVSS 3.1 estimate: `CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` (6.8), assuming the management interface is accessible on the local network and the attacker has an administrator session.

## Suggested Fix

- Set `REQUIRE_IMAGE_SIGNATURE=1` on all affected images and install the signature-checking binary that `fwtool_check_signature()` expects.
- Make `fwtool_check_signature()` fail closed when the signature checker is missing; do not return 0 on that path.
- Make `check_firmware_local()` return a failure status and make `upgrade_local()` abort when `usign` fails.
- Ensure the image bytes that are validated are the bytes passed to the upgrade/write step.

## Verification Notes

- Static analysis covered `upgrade.so`, `lib/upgrade/fwtool.sh`, `lib/upgrade/platform.sh`, `/usr/libexec/validate_firmware_image`, and the three root filesystems. The `check_firmware_local`/`upgrade_local` behaviour and the empty `platform_check_image` body were established statically.
- QEMU booted only GL-AR300M16 4.3.25; GL-MT300N-V2 and GL-XE300 were not executed dynamically. In the preserved run shown in Figure 2, `/tmp` was read-only, so the test file was not created; the signature function returns before reading it. The PoC script mounts `/tmp` as tmpfs, creates the unsigned file, and both functions return 0.
- The fwtool metadata/device match (`fwtool_check_image`) still runs at the sysupgrade layer. This report concerns the signature gate, not the absence of every check.
- No device was flashed and no hardware installation was performed.

## Disclosure Timeline

| Date | Event |
| --- | --- |
| 2026.10.21 | The research team reports that it contacted GL.iNet and has received no reply. |
| 2026.10.21 | QEMU full-system verification completed |

*Coordinate with the product security team at GL.iNet before any public disclosure.*
