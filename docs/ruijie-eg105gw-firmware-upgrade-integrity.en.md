# Ruijie RG-EG105GW — Firmware update report

[VulDB submission form](https://vuldb.com/vuln/add)  ·  [中文工作稿](ruijie-eg105gw-firmware-upgrade-integrity.zh.md)  ·  UC-004

## Form fields

| Field | Value |
| --- | --- |
| Vendor | Ruijie |
| Product | RG-EG105GW |
| Version or Commit | EG_3.0(1)B11P55 |
| Vulnerability Class | Improper Validation of Integrity Check Value |

The original report cites CWE-354. Enter the four values separately. Use only the class name in the vulnerability class field.

## Description

Copy only the plain text inside the block below after completing the checks in this document.

```text
During the local firmware update of Ruijie RG-EG105GW, firmware EG_3.0(1)B11P55 (ReyeeOS 1.55.1915, Release(08191501), DISTRIB_TARGET=ar71xx/eg105gw), platform_check_image() can succeed while the image written to flash and selected for the next boot was not covered by that check.

The check is default_check_pkg() in lib/upgrade/common.sh. It returns 0 when *.support_pids contains /tmp/sysinfo/board_name (and is not exactly the string EG105G) and every md5 filename pair in the unsigned *.md5 list matches md5sum of that tar member. The MD5 comparison of each listed name is correct. The function does not require a .bin member and does not call mtd.

The write is platform_do_upgrade_eap201() in lib/upgrade/platform.sh, called from platform_do_upgrade() for board eg105gw. It does not read *.md5. On the gzip package used by the web path it runs tar -ztf | grep -F .bin, requires exactly one name, and writes that member to the inactive firmware or firmware2 partition (PART_NAME / PART_NAME2). If /usr/sbin/rg-upgrade-crypto exists and the member does not start with 27051956, the pipeline is tar | rg-upgrade-crypto dec -in - | mtd write. fw_setenv bootargs then stores the new bootpart. Nothing passes the manifest names into the writer, and the writer does not call default_check_pkg() again.

upgradeConfirm() in usr/lib/lua/luci/modules/system.lua runs /sbin/sysupgrade without -F. usr/lib/lua/luci/controller/eweb/api.lua sets api.sysauth = "admin", and the upload entry does not clear it, so the path requires an administrator session. sbin/sysupgrade sets sysupgrade_image_check="platform_check_image" and exits 1 when that check fails, unless --force is set. The web command does not pass --force. The whole-network branch isEstAll calls rg_tipc_client_upgrade and was not analyzed.

lib/upgrade has no usign, ucert, or RSA check. The manifest is unsigned, so an administrator who controls the package can also put the installed member on the list. The defect reported here is that the check can succeed when the installed member is absent from the list. rg-upgrade-crypto (sub_401544, sub_401078) reads 22 bytes on decrypt and does not compare them with the embedded marker [literal omitted]. It has no MD5. sub_401544() returns 0 without using the status of sub_401078(). BusyBox ash uses the last pipeline stage as the pipeline status, so a decrypt failure does not by itself stop fw_setenv. The transform in sub_400AD4() is omitted.

Impact is replacement of the inactive firmware partition and a change of bootpart. The next boot can run an image the MD5 list did not cover. Researcher estimate, for scoring only: CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H (6.8). The management UI in the product notes is on the LAN at [private address omitted]. Use AV:N only if that UI is exposed beyond the LAN. If the class list has no CWE-354 entry that fits a check which is arithmetically correct for the names it receives, CWE-345 matches the unbound installed image.

The assessment used static analysis of one extracted image, and additionally reproduced the finding in QEMU full-system emulation: on the device's real rootfs (big-endian MIPS) and real shell scripts, `default_check_pkg` returns 0 for a crafted package (whose manifest covers only `dummy`, not `evil.bin`), after which `platform_do_upgrade_eap201` still writes the uncovered `evil.bin` to flash (`mtd write`). No device was flashed. Firmware after B11P55 was not compared. The same case also names eap101, eap202, eap201, eg105g, and eac105. Those boards were not sampled.

Countermeasure: before mtd write, require the selected .bin name to be a member default_check_pkg() already accepted, and apply the digest to the bytes written to flash. Do not call fw_setenv when rg-upgrade-crypto or mtd fails. sub_401544() should return the status of sub_401078().

We contacted the vendor and have not yet received a response. Please coordinate with Ruijie PSIRT before publication.
```

## Before submission

- The draft records no assigned CVE and no previous request to another CNA. Recheck both before selecting Request a CVE.
- File one issue per submission. Verify that the description contains supporting evidence or provide an approved, publicly accessible disclosure link.
- The link field may be left blank when evidence is included. Keep personal contact details and private repository links out of the form.
- Some values are redacted in the description. Retain the redactions. Keep the appendix private.
- The appendix lists other CVE records for internal comparison only.

---

## Internal appendix

Original version records and supporting material for internal review. Keep this appendix separate from the form text.

No installable upgrade package is included.

### Original report title

Ruijie RG-EG105GW EG_3.0(1)B11P55 CWE-354 Improper Validation of Integrity Check Value

### Version records

Vendor: Ruijie
Product: RG-EG105GW
Version: EG_3.0(1)B11P55

Taken from `etc/openwrt_release` on the tested image: ReyeeOS 1.55.1915, Release(08191501), `DISTRIB_REVISION=3.0(1)B11P55`, `DISTRIB_TARGET=ar71xx/eg105gw`. Only this version was tested. Earlier and later firmware was not compared.

### Other CVE records cited for comparison

The records below describe different defects: CVE-2023-34644 (unauthenticated POST `/cgi-bin/luci/api/auth` on RG-EG105GW(T) EG_3.0(1)B11P216), CVE-2023-48849 (unauthenticated remote code execution on EG_3.0(1)B11P216 and earlier), and the Claroty Team82 cloud/MQTT issues in CISA ICSA-24-338-01 (CVE-2024-47547, CVE-2024-42494, CVE-2024-51727, CVE-2024-47043, CVE-2024-45722, CVE-2024-47791, CVE-2024-46874, CVE-2024-48874, CVE-2024-52324, CVE-2024-47146). Claroty described `rg-upgrade-crypto` as a decryptor. Those records do not describe `*.md5` versus the `.bin` member this writer installs. Vendor bulletin index: <https://www.ruijie.com/en-global/support/securityBulletins>.

## Evidence

Root filesystem used below:

`extracted/Ruijie_EG105GW/rootfs/decrypted_fixed.bin.extracted/14BC26/squashfs-root/`

Comments in `common.sh` are GBK in the image and are shown decoded. `PART_NAME=firmware` and `PART_NAME2=firmware2`.

`sbin/sysupgrade`:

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

`lib/upgrade/platform.sh`, `platform_check_image()`:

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

`lib/upgrade/common.sh`, `default_check_pkg()`. Success is the final `return 0`. The loop never receives the name chosen by the writer:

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

`lib/upgrade/platform.sh`, dispatch and writer. `platform_do_upgrade_eap201()` does not read `*.md5`:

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

The outer-magic `27051956` branch is not reached by the normal web path, because `platform_check_image()` already rejected anything that is not gzip.

`usr/lib/lua/luci/controller/eweb/api.lua` sets `api.sysauth = "admin"`. `api/upload/upgradeLocal` does not set `sysauth` to false. `upgradeConfirm()`:

```lua
local _keepExec = _isPersist and "" or "-n"
local _shell =
    _isEstAll and "rg_tipc_client_upgrade upgrade_req" or
    "killall dropbear; sleep 2; /sbin/sysupgrade %s %q" % {_keepExec, params.path}
```

`usr/sbin/rg-upgrade-crypto`: `sub_401544()` sets the flag to 0 for `dec`, calls `sub_401078()`, and returns 0 without using that function's status. On the decrypt path, `sub_401078()` reads 22 bytes and does not compare them with the embedded marker `upgrade_crypt_v1!@2021`. It then calls `sub_400AD4()` and writes the result. There is no MD5 or signature check in this program. The transform in `sub_400AD4()` is omitted here. BusyBox ash uses the last pipeline stage as the pipeline status, so a decrypt failure does not by itself stop `fw_setenv`.

```c
if ( strcmp(*v8, "dec") != 0 )
    /* parse enc / -in / -out / -skip_offset */
else
    v5 = 0;          /* dec */
/* enc sets v5 = 1 */
sub_401078(v3, v4, v6, v5);
return 0;
```

```c
if ( a4 != 0 ) {
    /* enc: write the 22-byte marker, then transform the remaining input */
} else if ( read(v7, v11, 22) == 22 ) {
    v9 -= 22;
    goto LABEL_35;   /* the 22 bytes just read are not compared */
}
/* LABEL_35: sub_400AD4 transforms the remaining input, then write() sends it out */
```

If the unique `.bin` member is also named on the manifest, the MD5 covers the archived bytes. When those bytes do not start with `27051956`, flash receives their decrypted output. When the name is not on the manifest, the written bytes were not hashed.


## Verification

A moderator can confirm the gap from the source above, without flashing and without an upgrade package.

1. In `etc/openwrt_release`, confirm `ReyeeOS 1.55.1915`, `EG_3.0(1)B11P55`, and `DISTRIB_TARGET=ar71xx/eg105gw`.
2. Confirm `usr/sbin/rg-upgrade-crypto` is present and executable.
3. In `default_check_pkg()`, the success path hashes only names from `*.md5` and ends at `return 0`. The function does not mention `.bin` or `mtd`.
4. In `platform_do_upgrade_eap201()`, the gzip branch selects one `.bin` name, writes it, and updates `bootargs`. The function does not read `*.md5` and does not call `default_check_pkg()`.
5. In `sbin/sysupgrade`, a failed `platform_check_image` executes `exit 1`. `do_upgrade` runs only after that check.
6. The names required for success in step 3 are the second column of `*.md5`. The name required in step 4 is the output of `grep -F .bin`. The source does not pass one set to the other.

`firmware/Ruijie_EG105GW.bin` is the unpacked device image, not a vendor upgrade tar, so a factory `*.md5` member list was not measured. The writer still has no requirement that its selected member appear on that list.
