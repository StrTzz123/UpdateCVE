# GL.iNet GL-AR300M / GL-MT300N-V2 / GL-XE300 local upgrade does not require the firmware signature

Paste **Title** into the VulDB title field. Paste from **Affected version** through **Verification** into the description field. Form: <https://vuldb.com/?id.add>. Leave Source empty until this report is public. Replace the credit line with your name and email.

The three products share one defect. Submit them together. No installable upgrade package is included.

Chinese working copy: `glinet-firmware-upgrade-signature.zh.md`.

## Title

GL.iNet GL-AR300M16 4.3.25 / GL-MT300N-V2 4.3.18 / GL-XE300 4.3.25 CWE-347 Improper Verification of Cryptographic Signature

## Affected version

Vendor: GL.iNet

Versions read from `/etc/glversion` and `/etc/openwrt_release` on the tested images:

- GL-AR300M16 4.3.25, OpenWrt 22.03.4 r20123-38ccc47687, `DISTRIB_TARGET=ath79/nand`
- GL-MT300N-V2 4.3.18, OpenWrt 22.03.4 r20123-38ccc47687, `DISTRIB_TARGET=ramips/mt76x8`
- GL-XE300 4.3.25, OpenWrt 22.03.4 r20123-38ccc47687, `DISTRIB_TARGET=ath79/nand`

Only these three versions were tested. Earlier and later firmware was not compared.

## Description

On GL.iNet GL-AR300M16 firmware 4.3.25, GL-MT300N-V2 firmware 4.3.18, and GL-XE300 firmware 4.3.25 (all OpenWrt 22.03.4), the local upgrade path can install an image that `usign` did not accept.

`check_firmware_local()` in `usr/lib/oui-httpd/rpc/upgrade.so` runs `usign -V -p /etc/key-build.pub` and, when that command does not print `0`, stores error code 9. The function still returns 0. `upgrade_local()` in the same file does not read that error code. It runs `/sbin/sysupgrade` on `/tmp/firmware.img` with no `-F`.

`/sbin/sysupgrade` accepts the image when `/usr/libexec/validate_firmware_image` reports `valid` 1. That script calls `fwtool_check_signature()`. On these three images `/usr/bin/ucert` is absent, and `REQUIRE_IMAGE_SIGNATURE` is never set to 1, so `fwtool_check_signature()` returns 0 when it cannot run `ucert`. `platform_check_image()` returns 0 on all three images. `REQUIRE_IMAGE_METADATA=1`, so a missing or mismatched fwtool metadata trailer still fails the check. The metadata trailer is not signed, because the signature check has already returned success.

After that, the image file is written:

- GL-AR300M (`glinet,gl-ar300m-nand` / `glinet,gl-ar300m-nor`): uImage magic `27051956` goes through `default_do_upgrade` (`get_image | mtd write`). Any other file goes through `nand_do_upgrade`.
- GL-MT300N-V2 (`glinet,gl-mt300n-v2`): `default_do_upgrade` writes the whole file.
- GL-XE300 (`glinet,gl-xe300`): `platform_do_upgrade()` has no case for this board and calls `nand_do_upgrade`.

`get_image()` is `cat` or `zcat`. It does not remove a fwtool trailer. The RPC is the admin upgrade API. This is not an unauthenticated remote code execution. Researcher estimate, for scoring only: `CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` (6.8).

Confirmed by static analysis of the three extracted images. No device was flashed. Later firmware was not compared. No CVE is assigned. No other CNA has been asked. The vendor has not been contacted. Please coordinate with GL.iNet before publication.

`upgrade.so` SHA-256 prefix `4fb40666b4fadf12` is the same file on GL-AR300M16 and GL-XE300. GL-MT300N-V2 is `f0200172a497d649` and contains the same command strings.

Countermeasure: set `REQUIRE_IMAGE_SIGNATURE=1`, install the signature checker the install path actually calls, and do not run `sysupgrade` when `usign` fails.

Credit: [name], [email].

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

## Coordination

The vendor has not been contacted. Please coordinate with GL.iNet before publication.
