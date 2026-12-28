# GL.iNet • Three models — Firmware update report

[VulDB submission form](https://vuldb.com/vuln/add)  ·  [中文工作稿](glinet-firmware-upgrade-signature.zh.md)  ·  UC-002

## Form fields

| Field | Value |
| --- | --- |
| Vendor | GL.iNet |
| Product | GL-AR300M16 / GL-MT300N-V2 / GL-XE300 |
| Version or Commit | 4.3.25 / 4.3.18 / 4.3.25 |
| Vulnerability Class | Improper Verification of Cryptographic Signature |

**Model and version pairs**

| Model | Firmware version |
| --- | --- |
| GL-AR300M16 | 4.3.25 |
| GL-MT300N-V2 | 4.3.18 |
| GL-XE300 | 4.3.25 |

The original report cites CWE-347. Enter the four values separately. Use only the class name in the vulnerability class field. The products and versions appear in matching order. The description pairs each model with its version.

## Description

Copy only the plain text inside the block below after completing the checks in this document.

```text
On GL.iNet GL-AR300M16 firmware 4.3.25, GL-MT300N-V2 firmware 4.3.18, and GL-XE300 firmware 4.3.25 (all OpenWrt 22.03.4), the local upgrade path can install an image that usign did not accept.

check_firmware_local() in usr/lib/oui-httpd/rpc/upgrade.so runs usign -V -p /etc/key-build.pub and, when that command does not print 0, stores error code 9. The function still returns 0. upgrade_local() in the same file does not read that error code. It runs /sbin/sysupgrade on /tmp/firmware.img with no -F.

/sbin/sysupgrade accepts the image when /usr/libexec/validate_firmware_image reports valid 1. That script calls fwtool_check_signature(). On these three images /usr/bin/ucert is absent, and REQUIRE_IMAGE_SIGNATURE is never set to 1, so fwtool_check_signature() returns 0 when it cannot run ucert. platform_check_image() returns 0 on all three images. REQUIRE_IMAGE_METADATA=1, so a missing or mismatched fwtool metadata trailer still fails the check. The metadata trailer is not signed, because the signature check has already returned success.

After that, the image file is written:

- GL-AR300M (glinet,gl-ar300m-nand / glinet,gl-ar300m-nor): uImage magic 27051956 goes through default_do_upgrade (get_image | mtd write). Any other file goes through nand_do_upgrade.
- GL-MT300N-V2 (glinet,gl-mt300n-v2): default_do_upgrade writes the whole file.
- GL-XE300 (glinet,gl-xe300): platform_do_upgrade() has no case for this board and calls nand_do_upgrade.

get_image() is cat or zcat. It does not remove a fwtool trailer. The RPC is the admin upgrade API. This is not an unauthenticated remote code execution. Researcher estimate, for scoring only: CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H (6.8).

We assessed the three listed firmware images using static analysis, and additionally reproduced the GL-AR300M16 4.3.25 case in QEMU full-system emulation: running the device's real rootfs (big-endian MIPS, OpenWrt 22.03.4) and its real shell scripts, `fwtool_check_signature` and `platform_check_image` both return 0 for an unsigned image, matching the static finding. We did not flash a device or compare later firmware versions.

upgrade.so SHA-256 prefix 4fb40666b4fadf12 is the same file on GL-AR300M16 and GL-XE300. GL-MT300N-V2 is f0200172a497d649 and contains the same command strings.

Countermeasure: set REQUIRE_IMAGE_SIGNATURE=1, install the signature checker the install path actually calls, and do not run sysupgrade when usign fails.

We contacted the vendor and have not yet received a response. Please coordinate with GL.iNet before publication.
```

## Before submission

- The draft records no assigned CVE and no previous request to another CNA. Recheck both before selecting Request a CVE.
- File one issue per submission. Verify that the description contains supporting evidence or provide an approved, publicly accessible disclosure link.
- The link field may be left blank when evidence is included. Keep personal contact details and private repository links out of the form.

---

## Internal appendix

Original version records and supporting material for internal review. Keep this appendix separate from the form text.

The original report groups three models. Check that all three refer to one issue before filing. No installable upgrade package is included.

### Original report title

GL.iNet GL-AR300M16 4.3.25 / GL-MT300N-V2 4.3.18 / GL-XE300 4.3.25 CWE-347 Improper Verification of Cryptographic Signature

### Version records

Vendor: GL.iNet

Versions read from `/etc/glversion` and `/etc/openwrt_release` on the tested images:

- GL-AR300M16 4.3.25, OpenWrt 22.03.4 r20123-38ccc47687, `DISTRIB_TARGET=ath79/nand`
- GL-MT300N-V2 4.3.18, OpenWrt 22.03.4 r20123-38ccc47687, `DISTRIB_TARGET=ramips/mt76x8`
- GL-XE300 4.3.25, OpenWrt 22.03.4 r20123-38ccc47687, `DISTRIB_TARGET=ath79/nand`

Only these three versions were tested. Earlier and later firmware was not compared.

## Evidence

`lib/upgrade/fwtool.sh`, signature check. With no `ucert` binary and `REQUIRE_IMAGE_SIGNATURE` unset, the function returns 0:

```sh
fwtool_check_signature() {
	[ $# -gt 1 ] && return 1

	[ ! -x /usr/bin/ucert ] && {
		if [ "$REQUIRE_IMAGE_SIGNATURE" = 1 ]; then
			return 1
		else
			return 0
		fi
	}
	# present signature is passed to ucert; that branch is not reached here
}
```

`/usr/libexec/validate_firmware_image` treats that 0 as a passed test, then calls `platform_check_image()`:

```sh
fwtool_check_signature "$1" >&2
FWTOOL_SIGNATURE=$?
[ "$FWTOOL_SIGNATURE" -ne 0 ] && notify_firmware_invalid

platform_check_image "$1" >&2 || notify_firmware_invalid
```

`lib/upgrade/platform.sh` on GL-AR300M16 and GL-XE300:

```sh
platform_check_image() {
	return 0
}
```

GL-MT300N-V2 `platform_check_image()` is the same `return 0`. Its `platform_do_upgrade()` calls `default_do_upgrade` for this board. GL-XE300 falls through to `nand_do_upgrade`. GL-AR300M matches `glinet,gl-ar300m-nand` / `glinet,gl-ar300m-nor` and calls `glinet_nand_nor_do_upgrade()`.

`sbin/sysupgrade` stops only when `valid` is 0, and the web command does not pass `--force`:

```sh
json_load "$(/usr/libexec/validate_firmware_image "$IMAGE")" || {
	echo "Failed to check image"
	exit 1
}
json_get_var valid "valid"
[ "$valid" -eq 0 ] && {
	if [ $FORCE -eq 1 ]; then
		echo "Image check failed but --force given - will update anyway!" >&2
	else
		echo "Image check failed." >&2
		exit 1
	fi
}
```

`upgrade.so` `check_firmware_local()` runs `usign -V -p /etc/key-build.pub -x /tmp/firmware.sig -m /tmp/firmware.img -q;echo $?`. If the first character is not `0` and no earlier error was stored, it sets status 9, then returns 0. `upgrade_local()` does not read status 9. It formats:

```text
sleep 3; killall dropbear;/etc/init.d/oui-httpd stop; /sbin/sysupgrade %s %s %s
```

The three substitutions are the keep-config flag, the keep-package flag (`-k` or a space), and `/tmp/firmware.img`. `-F` is not among them.

## Verification

1. On each image, confirm `/etc/glversion` (4.3.25, 4.3.18, 4.3.25) and `/etc/openwrt_release` (`OpenWrt 22.03.4`).
2. Confirm `/usr/bin/ucert` is absent and `/usr/bin/usign` and `/etc/key-build.pub` are present.
3. In `lib/upgrade/fwtool.sh`, confirm the missing-`ucert` branch returns 0 unless `REQUIRE_IMAGE_SIGNATURE` is 1. Search the root filesystem: that variable is not assigned 1.
4. In `platform.sh`, confirm `platform_check_image()` returns 0, and confirm the board case used above.
5. In `upgrade.so`, confirm `check_firmware_local` records usign status 9 and still returns 0, and confirm `upgrade_local` launches `sysupgrade` without `-F` and without reading status 9.
