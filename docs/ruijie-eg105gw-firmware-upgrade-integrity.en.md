# Vulnerability Report

On Ruijie EG105GW, the integrity check used for a local firmware upgrade does not cover the firmware that is installed and selected for the next boot.

This report follows the GitHub Security Lab layout and includes the severity, analysis, and remediation sections used by the OpenSSF vulnerability report, the risk fields used by ZephrFish, and an embargo draft in the form used by the Google coordinated-disclosure notification. Disclosure is coordinated: publication occurs when a fix is released or 90 days after the first delivery to the vendor, whichever comes first.

If you are not the right contact, please forward this report to Ruijie PSIRT and tell the reporter. Fill in the reporter name and email at the end before sending.

Chinese version: `ruijie-eg105gw-firmware-upgrade-integrity.zh.md`.

## Summary

Ruijie EG105GW running ReyeeOS 1.55.1915 (`EG_3.0(1)B11P55, Release(08191501)`) treats a return value of 0 from `platform_check_image` as permission to install firmware. That check MD5s only the tar members named by `*.md5`. `platform_do_upgrade_eap201` never reads that list. It selects the single archive member whose name contains `.bin`, writes that member or the output of `rg-upgrade-crypto dec` to the inactive firmware partition, and updates `bootpart`.

The check can therefore succeed while the firmware that runs on the next boot was not covered by that MD5. The local web upgrade requires an administrator session. This is not unauthenticated remote code execution, and the MD5 calculation itself is not wrong. The manifest is unsigned. The defect reported here is that a successful check does not constrain the member that is installed.

## Product

- Vendor: Ruijie Networks
- Product: RG-EG105GW
- Component: local firmware upgrade, `/sbin/sysupgrade` and `lib/upgrade/platform.sh`
- Sample: root filesystem extracted from `Ruijie_EG105GW.bin`
- Root: `extracted/Ruijie_EG105GW/rootfs/decrypted_fixed.bin.extracted/14BC26/squashfs-root/`
- Target: `DISTRIB_TARGET=ar71xx/eg105gw`

The same `platform_do_upgrade` branch also names `eap101`, `eap202`, `eap201`, `eg105g`, and `eac105`. Those models were not sampled and are outside the confirmed scope.

## Tested Version

From `etc/openwrt_release` and `etc/openwrt_version`:

- `ReyeeOS 1.55.1915`
- `EG_3.0(1)B11P55, Release(08191501)`
- `DISTRIB_REVISION=3.0(1)B11P55`
- `DISTRIB_DESCRIPTION=OpenWrt Attitude Adjustment ReyeeOS 1.55.1915;EG_3.0(1)B11P55,Release(08191501)`

Scripts in releases after `EG_3.0(1)B11P55` were not compared. The vendor needs to confirm whether later versions still contain this logic.

## Severity

| Item | Assessment |
| --- | --- |
| Risk | Medium-high. The installed image is the operating system selected for the next boot |
| Difficulty | Low. Breaking MD5 or possessing a vendor private key is not required. The caller must be able to submit an upgrade package |
| Authentication | Yes. The web path inherits `api.sysauth = "admin"` |
| User interaction | No. After an administrator session submits the upgrade, the device writes flash and changes the boot slot |
| Suggested CVSS 3.1 | 6.8 / Medium |
| Vector | `CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` |

The vector assumes the management interface is on an adjacent network (the LAN address in the product documentation is `192.168.110.1`). If that interface is reachable beyond the adjacent network, the attack vector becomes `AV:N` and the score is about 7.2. This is a researcher estimate, not a vendor or NVD score.

Basis: the bytes that pass the check and the bytes that are written and selected for the next boot can be different members. The caller can already open the upgrade function. The check is the integrity control the product places in front of flashing. That control does not cover the installed firmware, so it fails. Putting the `.bin` name onto the manifest would not restore vendor authentication, because the manifest is unsigned. That fact is recorded separately and is not part of the precondition for this issue.

## Details

The local upgrade file is stored as `/tmp/firmware.img`. On confirm, `upgradeConfirm` in `usr/lib/lua/luci/modules/system.lua` runs `/sbin/sysupgrade` unless a whole-network upgrade was requested. The command does not pass `-F`.

`sbin/sysupgrade` sets the image check to `platform_check_image`. A failed check executes `exit 1`, unless `--force` (`-F`) was passed. The web command does not pass `-F`. After a successful check the script switches to a ramfs and runs `do_upgrade`.

For board name `eg105gw`, `platform_check_image` in `lib/upgrade/platform.sh` requires the outer file to start with the gzip bytes `1f8b`, then calls `default_check_pkg` and returns its status.

Success of `default_check_pkg` in `lib/upgrade/common.sh` means only three things:

1. The text of `*.support_pids` contains `/tmp/sysinfo/board_name`, and the whole text is not the string `EG105G`.
2. Splitting `*.md5` on whitespace yields an even number of words. The original comment describes the format as an MD5 followed by the file name being checked.
3. Each named member, when extracted, has an `md5sum` equal to the value on the manifest.

Before returning 0, the function does not enumerate the other archive members and does not require the member that will be written to appear on the manifest. There is no usign, ucert, or RSA verification under `lib/upgrade`.

When the board is `eg105gw`, `platform_do_upgrade` calls `platform_do_upgrade_eap201`. That function does not read `*.md5`. If `firmware2` exists, it selects the slot that is not current and prepares the matching `bootargs`. For a gzip outer image, member selection is:

```sh
local bin=$(tar -ztf $image 2>/dev/null | grep -F .bin)
```

After splitting on whitespace, the result must be exactly one word. The function then looks only at the first 4 bytes of that member. On this sample `/usr/sbin/rg-upgrade-crypto` exists. If those bytes are `27051956`, the member is passed to `mtd write` unchanged. Otherwise it is passed to `rg-upgrade-crypto dec -in -`, and that standard output is passed to `mtd write`. The pipeline is followed by `fw_setenv bootargs`, which stores `bootpart`.

The two stages share only the path of the upgrade package. Names used by the check come from the manifest. The name used by the write comes from `grep -F .bin`. Every member on the manifest can match while the member that is written and booted next is absent from the manifest. The bytes of that member were not passed to `md5sum`, so they cannot make the check fail.

When `isEstAll` is true, confirm instead runs `rg_tipc_client_upgrade upgrade_req`. That program was not analyzed and is outside this issue.

## Analysis

The code below is from the root filesystem named above. Comments in `common.sh` were GBK in the image and are shown decoded.

Line 116 of `sbin/sysupgrade` sets the check to `platform_check_image`. Failure exits. Flashing happens only after success:

```sh
sysupgrade_image_check="platform_check_image"
```

```sh
for check in $sysupgrade_image_check; do
	( eval "$check \"\$ARGV\"" ) || {
		if [ $FORCE -eq 1 ]; then
			echo "Image check '$check' failed but --force given - will update anyway!"
			break
		else
			echo "Image check '$check' failed."
			exit 1
		fi
	}
done
```

```sh
if [ -n "$(rootfs_type)" ]; then
	v "Switching to ramdisk..."
	run_ramfs '. /lib/functions.sh; include /lib/upgrade; do_upgrade'
else
	do_upgrade
fi
```

`platform_check_image` in `lib/upgrade/platform.sh`:

```sh
platform_check_image() {
	local board=$(ar71xx_board_name)
	local magic="$(get_magic_word "$1" "cat")"
	local magic_long="$(get_magic_long "$1" "cat")"

	[ "$ARGC" -gt 1 ] && return 1

	case "$board" in
	eac100 | \
	eap101 | \
	eap201 | \
	eap202 | \
	eg105g | \
	eg105gw | \
	eac105)
		if [ "$magic" != "1f8b" ]; then
			echo "Invalid image type,please use <image>.tar.gz to upgrade"
			return 1
		fi
		download_image "$1"
		local image=$(get_local_image "$1")
		if [ "$magic" = "1f8b" ]; then
			# 校验压缩包
			default_check_pkg "$image"
			return $?
		fi
		return 1
		;;
	esac

	echo "Sysupgrade is not yet supported on $board."
	return 1
}
```

`default_check_pkg` in `lib/upgrade/common.sh`. Success is the return after the loop. Nothing there ties the result to the member that will be written:

```sh
default_check_pkg() {
	local image=$1
	local md5_img=""
	local img=""
	local j=0

	# 判断压缩包中所支持的产品是否和当前产品一致
	local pid_list=$(tar -zxf "$image" *.support_pids 2>/dev/null -O)
	if [ -z "$pid_list" ] || [ $(echo "$pid_list" | grep -wci "$(cat /tmp/sysinfo/board_name 2>/dev/null)") -eq 0 ]; then
		# 产品列表文件缺失或者产品不一致，升级失败
		echo "Invalid image, product not match, mine $(cat /tmp/sysinfo/board_name 2>/dev/null) required $pid_list"
		return 1
	fi

	if [ "$pid_list" = "EG105G" ]; then
		# 产品列表为RG-NBR800G的产品列表，升级失败
		echo "Invalid image, support_pids not match."
		return 1
	fi

	# 获取md5文件
	local md5_list=$(tar -zxf "$image" *.md5 2>/dev/null -O)
	if [ -z "$md5_list" ]; then
		echo "Invalid image, md5 checksum file missing"
		return 1
	fi
	# md5 文件格式为 "md5校验和  校验的文件名"
	local words=$(echo "$md5_list" | wc -w)
	if [ $words -eq 0 ] || [ `expr $words % 2` -ne 0 ]; then
		echo "Invalid image, md5 checksum file abnormal"
		return 1
	fi
	# 遍历计算文件md5值
	for i in $md5_list; do
		if [ `expr $j % 2` -eq 0 ]; then
			md5_img=$i
		else
			img=$i
			echo "checking img=$img"
			local md5_chk=$(tar -zxf "$image" "$img" 2>/dev/null -O | md5sum); md5_chk=${md5_chk%% *}
			if [ -z "$md5_img" ] || [ -z "$md5_chk" ] || [ "$md5_img" != "$md5_chk" ]; then
				echo "Invalid image. Contents do not match checksum(md5_img=$md5_img, md5_chk=$md5_chk)"
				return 1
			fi
			md5_img=""
			img=""
		fi
		j=$((j + 1))
	done

	# 校验成功
	return 0
}
```

Start of `lib/upgrade/platform.sh`:

```sh
PART_NAME=firmware
PART_NAME2=firmware2
```

Dispatch and write. The full body of `platform_do_upgrade_eap201` follows. It does not mention `*.md5` and does not call `default_check_pkg`:

```sh
platform_do_upgrade() {
	local board=$(ar71xx_board_name)

	case "$board" in
	eac100)
		platform_do_upgrade_eac100 "$ARGV"
		;;
	eap101  |\
	eap202  |\
	eap201  |\
	eg105g  |\
	eg105gw | \
	eac105)
		platform_do_upgrade_eap201 "$ARGV"
		;;
	*)
		default_do_upgrade "$ARGV"
		;;
	esac
}
```

```sh
platform_do_upgrade_eap201() {
	sync
	local image=$(get_local_image "$1")
	local magic="$(get_magic_long "$image" "cat")"
	local magic_word="$(get_magic_word "$image" "cat")"
	local upgradepart=""
	local bootargs=""

	if [ -n "$(cat /proc/mtd 2>/dev/null | grep $PART_NAME2)" ]; then
		# support dual image
		echo "have firmware2"
		local cpart=$(fw_printenv -n bootargs 2>/dev/null | awk -F 'bootpart=' '{print $2}' | awk '{print $1}' | tr -d '\n')
		if [ -z "$cpart" ] || [ "$cpart" = "$PART_NAME" ]; then
			echo "current is $PART_NAME, upgraded to $PART_NAME2"
			bootargs="bootaddr=0x1000000 bootpart=$PART_NAME2"
		else
			echo "current is $PART_NAME2, upgraded to $PART_NAME"
			bootargs="bootaddr=0x200000 bootpart=$PART_NAME"
		fi
		upgradepart="$PART_NAME2"
	else
		# maybe this is 8m flash
		echo "have not firmware2"
		upgradepart="$PART_NAME"
	fi
	echo "bootargs is $bootargs"

	if [ "$magic" = "27051956" ]; then
		# uImage, mtd write directly
		echo "Upgrading $image directly ..."
		if [ "$SAVE_CONFIG" -eq 1 ]; then
			get_image "$image" | mtd $MTD_CONFIG_ARGS -j "$CONF_TAR" write - "${upgradepart:-image}"
		else
			get_image "$image" | mtd write - "${upgradepart:-image}"
		fi
		[ -n "$bootargs" ] && fw_setenv bootargs "$bootargs"
	elif [ "$magic_word" = "1f8b" ];  then
		# gzip, extract and mtd write
		local bin=$(tar -ztf $image 2>/dev/null | grep -F .bin)
		if [ -z "$bin" ] || [ $(echo $bin | wc -w) -ne 1 ]; then
			echo "Invalid image number"
			return
		fi
		local magic_bin=$(tar -zxf $image $bin 2>/dev/null -O | dd bs=4 count=1 2>/dev/null | hexdump -v -n 4 -e '1/1 "%02x"')
		need_descypto=0
		if [ -x /usr/sbin/rg-upgrade-crypto ];then
			need_descypto=1
			if [ $magic_bin == "27051956" ]; then
				need_descypto=0
			fi

		else
			if [ $magic_bin != "27051956" ]; then
				echo "Invalid image type"
				return
			fi
		fi
		echo "Extract and upgrading $bin ..."
		if [ "$need_descypto" == "1" ];then
			echo "upgrade descrypto..."
			if [ "$SAVE_CONFIG" -eq 1 ]; then
				tar -zxf $image $bin 2>/dev/null -O | rg-upgrade-crypto dec -in - | mtd $MTD_CONFIG_ARGS -j "$CONF_TAR" write - "${upgradepart:-image}"
			else
				tar -zxf $image $bin 2>/dev/null -O | rg-upgrade-crypto dec -in - | mtd write - "${upgradepart:-image}"
			fi
		else
			if [ "$SAVE_CONFIG" -eq 1 ]; then
				tar -zxf $image $bin 2>/dev/null -O | mtd $MTD_CONFIG_ARGS -j "$CONF_TAR" write - "${upgradepart:-image}"
			else
				tar -zxf $image $bin 2>/dev/null -O | mtd write - "${upgradepart:-image}"
			fi
		fi
		[ -n "$bootargs" ] && fw_setenv bootargs "$bootargs"
	fi
}
```

The direct-write branch for an outer magic of `27051956` is not reached by the normal web path, because `platform_check_image` already requires gzip.

Web entry. `usr/lib/lua/luci/controller/eweb/api.lua` sets `api.sysauth = "admin"`. `api/upload/upgradeLocal` does not set `sysauth` to false, and the dispatcher merges parent attributes along the path. `upgradeConfirm`:

```lua
local _keepExec = _isPersist and "" or "-n"
local _shell =
    _isEstAll and "rg_tipc_client_upgrade upgrade_req" or
    "killall dropbear; sleep 2; /sbin/sysupgrade %s %q" % {_keepExec, params.path}
```

The decrypt program does not read the manifest and does not authenticate the bytes it writes. In `usr/sbin/rg-upgrade-crypto`, `sub_401544` clears the flag when it sees `dec`, calls `sub_401078`, and ignores that function's return value:

```c
if ( strcmp(*v8, "dec") != 0 )
    /* parse enc / -in / -out / -skip_offset */
else
    v5 = 0;          /* dec */
/* enc sets v5 = 1 */
sub_401078(v3, v4, v6, v5);
return 0;
```

When the fourth argument is 0, `sub_401078` takes the decrypt path. It reads 22 bytes and then transforms and writes the rest. It does not compare those 22 bytes with the embedded marker `upgrade_crypt_v1!@2021`, and it does not compute an MD5 or verify a signature:

```c
if ( a4 != 0 ) {
    /* enc: write the 22-byte marker, then transform the remaining input */
} else if ( read(v7, v11, 22) == 22 ) {
    v9 -= 22;
    goto LABEL_35;   /* the 22 bytes just read are not compared */
}
/* LABEL_35: sub_400AD4 transforms the remaining input, then write() sends it out */
```

`sub_400AD4` is a per-byte transform with no digest. Its implementation is not included in this report. BusyBox ash uses the exit status of the last pipeline stage as the pipeline status, so a failure inside `rg-upgrade-crypto` does not by itself stop the following `fw_setenv`.

When the same member is both on the manifest and the only name containing `.bin`, the MD5 covers the raw archived bytes. If the first 4 bytes are not `27051956`, the partition receives the decrypted output of those bytes. When the name is not on the manifest, that correspondence does not exist.

## PoC

This report does not include an installable upgrade package and does not describe how to lay out archive members. The vendor can confirm the selector mismatch with the read-only steps below. They use the extracted root filesystem and do not flash a device.

1. Open `etc/openwrt_release` and confirm the version is `ReyeeOS 1.55.1915` / `EG_3.0(1)B11P55` and `DISTRIB_TARGET=ar71xx/eg105gw`.
2. Confirm that `usr/sbin/rg-upgrade-crypto` exists and is executable. It does on this sample.
3. In `default_check_pkg` in `lib/upgrade/common.sh`, search for `md5`, `.bin`, and `mtd`. The function extracts only `*.support_pids` and `*.md5`, runs `md5sum` only on names from the manifest, and returns 0 on success. The function body contains neither `.bin` nor `mtd`.
4. In `platform_do_upgrade_eap201` in `lib/upgrade/platform.sh`, search for `md5`, `default_check_pkg`, `.bin`, `mtd`, and `fw_setenv`. The function does not call `default_check_pkg` and does not read `*.md5`. The gzip branch selects a member with `tar -ztf | grep -F .bin`, then calls `mtd write`, then `fw_setenv bootargs`.
5. In `sbin/sysupgrade`, confirm `sysupgrade_image_check="platform_check_image"`. A failed check runs `exit 1`. `do_upgrade` runs only after that. `do_upgrade` calls `platform_do_upgrade`, and `eg105gw` enters the writer from the previous step.
6. Compare the inputs of the two stages. The names required for a successful check are the second column of `*.md5`. The name required for the write is the result of `grep -F .bin`. The source does not pass the first set to the second, and it does not assert that they are equal.

Expected observation: a package state exists in which the function from step 3 returns 0 while the member selected in step 4 was not one of the names hashed in step 3. Step 5 still proceeds to flashing. No upgrade was run on a device, so there is no serial log or partition dump as runtime evidence.

## Impact

A caller who is logged into the management interface, or who can already run `/sbin/sysupgrade`, can make the integrity check return success while the device writes firmware that did not take part in that MD5 into the inactive partition and switches `bootpart`. The next boot runs that written system. The effect is replacement of the device operating system with an image the check did not cover, which affects confidentiality, integrity, and availability on that device.

The caller must be able to submit an upgrade package. The confirmed web path requires an administrator session. An unauthenticated remote attacker does not gain the ability to flash solely from this defect.

No device was flashed. The script determines the partition write and the `bootpart` change. Whether the bootloader rejects an image that cannot boot was not tested. The Ruijie file in the data set is a device firmware image, not a vendor upgrade tar, so the names actually listed by a factory `*.md5` were not measured. The code does not require the written member to appear on the manifest.

### Attack scenario

An administrator session starts a local upgrade. The device runs `default_check_pkg`. The members named on the manifest match the MD5 values on the manifest, the function returns 0, and `sysupgrade` continues. The write stage selects the member whose name contains `.bin` by a different rule. That member can be absent from the manifest. The device writes that member, or its decrypted output, to the inactive slot and changes `bootpart`. After reboot, the running system is not the set of files covered by that MD5.

## Remediation

These are suggestions. The vendor may have a better fix.

1. Before `mtd write`, require `$bin` to be one of the names already accepted by `default_check_pkg`, and require the digest to cover the bytes that will be written. If decryption is used, the digest must constrain the decrypted output, not only some other member that is never written.
2. Sign the manifest, or the whole package, with the vendor private key. On verification failure, do not write and do not run `fw_setenv`.
3. Check the exit status of `rg-upgrade-crypto` and of `mtd`. If any pipeline stage fails, abort the upgrade and keep the previous `bootpart`.
4. `sub_401544` should return the status of `sub_401078` instead of always returning 0.

Until a fix is released, limiting local upgrade to a trusted management network does not replace the code changes above.

## References

- CWE-354, Improper Validation of Integrity Check Value. The integrity check value does not constrain the data that is ultimately used.
- This sample is older than the public issues below, and the defect is different. Do not fold this report into those identifiers.
- [CVE-2023-34644](https://nvd.nist.gov/vuln/detail/CVE-2023-34644): unauthenticated POST to `/cgi-bin/luci/api/auth`. Listed for `RG-EG105GW(T)` firmware `EG_3.0(1)B11P216`.
- [CVE-2023-48849](https://nvd.nist.gov/vuln/detail/CVE-2023-48849): unauthenticated remote code execution on `EG_3.0(1)B11P216` and earlier.
- CVE-2024-47547, CVE-2024-42494, CVE-2024-51727, CVE-2024-47043, CVE-2024-45722, CVE-2024-47791, CVE-2024-46874, CVE-2024-48874, CVE-2024-52324, and CVE-2024-47146: cloud and MQTT issues. The CISA advisory is [ICSA-24-338-01](https://www.cisa.gov/news-events/ics-advisories/icsa-24-338-01). Claroty Team82 described `rg-upgrade-crypto` as the upgrade decryptor in December 2024. Those CVE descriptions do not describe the mismatch between `*.md5` selection and `.bin` selection.
- Ruijie security bulletin index: <https://www.ruijie.com/en-global/support/securityBulletins>

A search of those sources found no CVE that describes this defect. Failure to find one does not prove that an unpublished identifier, or a report that exists only in another database, is absent.

## Credit

- Researcher: [name]
- Method: static analysis of the root filesystem extracted from `Ruijie_EG105GW.bin`, and decompilation of `rg-upgrade-crypto`. A dedicated vulnerability scanner was not the source of the finding.

## Contact

- Reporter email: [email]
- Suggested vendor intake: Ruijie PSIRT. The bulletin index is in the previous section. Confirm the current address with the vendor before sending.
- If you are not the right contact, please reply with the correct contact and do not publish this report.

## Disclosure Policy

Disclosure is coordinated. The report goes to the vendor first. Publication happens when the vendor releases a fix, or 90 days after first delivery, whichever comes first. If the vendor needs more time to ship a usable fix, an extension can be discussed. A single extension should be no more than 30 days.

What may be published is the vulnerability description, the affected version, and the remediation advice in this report. Before the window ends, the report will not be forwarded to other parties, a public CVE record will not be requested, and an installable upgrade package will not be published.

Please treat this work as good-faith security research. Its purpose is to determine whether the upgrade check covers the firmware that is installed. This report does not provide a method for unauthorized access to a device. Please do not pursue the reporter for this good-faith disclosure before the issue is assessed. This paragraph is a disclosure request, not the vendor's own vulnerability disclosure policy.

Planned publication date: 2027-01-27, which is 90 days after 2026-10-29. The report has not been sent to the vendor. The clock starts on the day of first delivery. Rewrite the date in this section after delivery.

## Timeline

| Date | Event |
| --- | --- |
| 2026-10-29 | Static analysis finished and this report written. Vendor not yet contacted |
|  | First delivery to Ruijie PSIRT |
|  | Vendor confirmation or dispute |
|  | Fixed release published |
| 2027-01-27 | Planned publication. If delivery is later than 2026-10-29, move publication 90 days after delivery |
|  | If still unfixed, hold the detailed material for another 30 days and notify the vendor |

## Embargoed notification

The draft below is the note to send. Fill in the name, email, and actual delivery date first. Keep it confidential until the publication date.

---

This is a confidential vulnerability notification about firmware upgrade on Ruijie RG-EG105GW, so the vendor can assess it and prepare a fix. Before the publication date, please do not forward this notice to unrelated parties and do not publish a patch note or a customer advisory. If the publication date needs to change, reply directly.

### Summary

Local upgrade on RG-EG105GW ReyeeOS 1.55.1915 (`EG_3.0(1)B11P55`) treats success of `default_check_pkg` as permission to install. That function checks only the members named by `*.md5`. `platform_do_upgrade_eap201` does not read that list. It writes the single member whose name contains `.bin` to the inactive partition and updates `bootpart`. The check can succeed while the next-boot firmware did not take part in that MD5.

###### CVE: not assigned

###### Affected versions: ReyeeOS 1.55.1915; EG_3.0(1)B11P55, Release(08191501). Later versions were not compared.

### Severity

Medium. Researcher estimate `CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`, score 6.8. An administrator session is required. The inactive firmware slot and the next boot slot can be replaced with an image the check did not cover.

### Proof of Concept

See the PoC section of this report. It is a read-only comparison of `default_check_pkg` and `platform_do_upgrade_eap201`. No upgrade package is attached.

### Remediation and Mitigation

See the Remediation section. The vendor fills in the fixed version and the patch link.

### Further Analysis

See the Analysis section. No in-the-wild exploitation was observed. That statement covers only this static analysis. It is not the result of exploitation monitoring.

### Timeline

__Date reported__: not yet sent

__Date fixed__: to be determined

__Date to be disclosed__: 90 days after first delivery

***Public disclosure date: 2027-01-27. If first delivery is later than 2026-10-29, use the delivery date plus 90 days.***

---

## Short form

Issue description

- What: the tar members accepted by the upgrade check and the `.bin` member that is written and selected for boot are chosen by different rules.
- Who: RG-EG105GW devices on the tested version that allow an authenticated administrator to run a local upgrade.
- Where: `default_check_pkg` in `lib/upgrade/common.sh`, and `platform_do_upgrade_eap201` in `lib/upgrade/platform.sh`.
- Why it matters: `sysupgrade` uses the return value of the first function to decide whether to install, and the second function installs a different set of members.
- How it is reached: an administrator session starts a local upgrade. The check hashes only members named by the manifest. The writer separately selects the member whose name contains `.bin`. Construction details are not in this short form.

Affected area

- Product and version: RG-EG105GW, `ReyeeOS 1.55.1915` / `EG_3.0(1)B11P55`
- Entry: upload through `/cgi-bin/luci/api/upload`, then `upgradeConfirm` runs `/sbin/sysupgrade`
- Authentication: an administrator session is required

Proof of concept

Follow the six read-only steps in the PoC section.

Recommendation

Before writing, bind the selected member to a digest that has already passed, and have the vendor sign the manifest. If verification or flashing fails, do not change `bootpart`.
