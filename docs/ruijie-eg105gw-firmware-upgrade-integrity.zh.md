# Ruijie RG-EG105GW · 固件更新报告

[英文稿](ruijie-eg105gw-firmware-upgrade-integrity.en.md)  ·  [VulDB 申报表](https://vuldb.com/vuln/add)  ·  UC-004  ·  中文工作稿

## 表单字段

| 字段 | 内容 |
| --- | --- |
| Vendor | Ruijie |
| Product | RG-EG105GW |
| Version or Commit | EG_3.0(1)B11P55 |
| Vulnerability Class | Improper Validation of Integrity Check Value |

原稿分类为 CWE-354。各字段分别填写，类别栏只填类别名称。

## 中文正文

本节供核对。填表时使用英文稿的 Description 正文。

```text
锐捷 RG-EG105GW 固件 EG_3.0(1)B11P55（ReyeeOS 1.55.1915，Release(08191501)，DISTRIB_TARGET=ar71xx/eg105gw）在本地升级时，platform_check_image() 可以返回成功，但写进 flash、并被选为下次启动的镜像，没有出现在这次检查里。

检查函数是 lib/upgrade/common.sh 的 default_check_pkg()。*.support_pids 含有 /tmp/sysinfo/board_name（且整份内容不是字符串 EG105G），并且未签名的 *.md5 清单里每一对「md5、文件名」都与该成员的 md5sum 一致时，它返回 0。清单里点到的名字，MD5 对得上。它不要求有 .bin 成员，也不调用 mtd。

写入函数是 lib/upgrade/platform.sh 的 platform_do_upgrade_eap201()。板名 eg105gw 时，platform_do_upgrade() 调用它。它不读 *.md5。网页路径送来的是 gzip 包。它执行 tar -ztf | grep -F .bin，按空白切开后必须恰好一个名字，然后把该成员写入当前未使用的 firmware 或 firmware2（PART_NAME / PART_NAME2）。/usr/sbin/rg-upgrade-crypto 存在，且该成员不是以 27051956 开头时，管道是 tar | rg-upgrade-crypto dec -in - | mtd write。随后 fw_setenv bootargs 写入新的 bootpart。清单里的文件名没有交给写入函数，写入函数也不再调用 default_check_pkg()。

usr/lib/lua/luci/modules/system.lua 的 upgradeConfirm() 执行 /sbin/sysupgrade，不带 -F。usr/lib/lua/luci/controller/eweb/api.lua 设置 api.sysauth = "admin"，上传入口没有把它清掉，所以要有管理员会话。sbin/sysupgrade 把 sysupgrade_image_check 设为 platform_check_image，检查失败就 exit 1，除非带了 --force。网页命令不传 --force。全网升级分支 isEstAll 调用 rg_tipc_client_upgrade，未分析。

lib/upgrade 下没有 usign、ucert 或 RSA。清单没有签名，能改包的管理员也可以把被安装的成员自己写进清单。本报告的问题是：被安装的成员不在清单上时，检查仍然可以通过。rg-upgrade-crypto（sub_401544、sub_401078）在解密路径读入 22 字节，不与内嵌标记 [已隐去常量值] 比较，也没有 MD5。sub_401544() 不使用 sub_401078() 的状态，直接返回 0。busybox ash 用管道最后一段的退出码作为整条管道的退出码，解密失败本身挡不住后面的 fw_setenv。sub_400AD4() 的变换不放进报告。

影响是备用固件分区被换掉，bootpart 被改掉。下次启动的镜像可以是这份 MD5 清单没有覆盖的内容。评分只用研究员估算：CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H（6.8）。产品说明里的管理地址在局域网 [已隐去内网地址]。只有这个界面暴露到局域网以外时才用 AV:N。若分类列表里没有和「MD5 算术正确、但没覆盖被安装成员」对应的 CWE-354，CWE-345 对得上这份未被绑定的安装镜像。

只对这一份解出的镜像做了静态分析,并在 QEMU 全系统仿真中复核:在设备真实 rootfs(大端 MIPS)与真实 shell 脚本上,对构造的升级包执行 `default_check_pkg` 返回 0(清单只覆盖 `dummy`、未覆盖 `evil.bin`),随后 `platform_do_upgrade_eap201` 仍把未被清单覆盖的 `evil.bin` 写入 flash(`mtd write`)。没有在实机刷写。B11P55 之后的固件没有对比。同一个 case 里还有 eap101、eap202、eap201、eg105g、eac105，这些板没有取样。

修复：mtd write 之前，要求选中的 .bin 名字是 default_check_pkg() 已经接受的成员，并且摘要覆盖写入 flash 的字节。rg-upgrade-crypto 或 mtd 失败时不要调用 fw_setenv。sub_401544() 应返回 sub_401078() 的状态。

已联系厂商，截至本稿更新时尚未收到回复。公开之前请先与锐捷 PSIRT 协调。
```

## 提交前核对

- 原稿记载暂无 CVE 编号，且未向其他编号机构申请。勾选申请选项前请复核两项状态。
- 每次只提交一个问题。核对正文是否含有足够的证明材料，或在链接栏填写已获准公开且无需登录的披露地址。
- 链接栏可留空。请勿填写私人邮箱、内部仓库地址或其他不能公开的信息。
- 正文已隐去部分原始值。请保留脱敏标记，内部附件请勿公开。
- 历史编号仅供内部查重，原始对照记录见附件。

---

## 内部附件

保留原始版本记录、证据和核对资料。请勿整段粘贴到网页。

本文件是中文工作稿。不附带可安装的升级包。

### 原稿标题

Ruijie RG-EG105GW EG_3.0(1)B11P55 CWE-354 Improper Validation of Integrity Check Value

### 版本记录

厂商：Ruijie
产品：RG-EG105GW
版本：EG_3.0(1)B11P55

取自被测镜像的 `etc/openwrt_release`：ReyeeOS 1.55.1915，Release(08191501)，`DISTRIB_REVISION=3.0(1)B11P55`，`DISTRIB_TARGET=ar71xx/eg105gw`。只测了这一版。更早和更高的固件没有对比。

### 历史编号对照

下面这些记录是别的问题：CVE-2023-34644（未登录向 `/cgi-bin/luci/api/auth` 发 POST，RG-EG105GW(T) 的 EG_3.0(1)B11P216），CVE-2023-48849（EG_3.0(1)B11P216 及更早版本上的未登录远程代码执行），以及 CISA ICSA-24-338-01 里 Claroty Team82 的云端和 MQTT 问题（CVE-2024-47547、CVE-2024-42494、CVE-2024-51727、CVE-2024-47043、CVE-2024-45722、CVE-2024-47791、CVE-2024-46874、CVE-2024-48874、CVE-2024-52324、CVE-2024-47146）。Claroty 把 `rg-upgrade-crypto` 写成解密程序。这些记录没有描述 `*.md5` 和本写入函数所安装的 `.bin` 成员。厂商公告索引：<https://www.ruijie.com/en-global/support/securityBulletins>。

## 证据

下面代码所在的根文件系统：

`extracted/Ruijie_EG105GW/rootfs/decrypted_fixed.bin.extracted/14BC26/squashfs-root/`

`common.sh` 的注释在镜像里是 GBK，这里按 GBK 解码。`PART_NAME=firmware`，`PART_NAME2=firmware2`。

`sbin/sysupgrade`：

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

`lib/upgrade/platform.sh`，`platform_check_image()`：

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

`lib/upgrade/common.sh`，`default_check_pkg()`。成功就是最后的 `return 0`。循环拿不到写入函数选中的文件名：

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

`lib/upgrade/platform.sh` 的分发和写入。`platform_do_upgrade_eap201()` 不读 `*.md5`：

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

外层魔数是 `27051956` 的分支，正常网页路径到不了，因为 `platform_check_image()` 已经拒绝了非 gzip 文件。

`usr/lib/lua/luci/controller/eweb/api.lua` 设置 `api.sysauth = "admin"`。`api/upload/upgradeLocal` 没有把 `sysauth` 设为 false。`upgradeConfirm()`：

```lua
local _keepExec = _isPersist and "" or "-n"
local _shell =
    _isEstAll and "rg_tipc_client_upgrade upgrade_req" or
    "killall dropbear; sleep 2; /sbin/sysupgrade %s %q" % {_keepExec, params.path}
```

`usr/sbin/rg-upgrade-crypto`：`sub_401544()` 见到 `dec` 时把标志清成 0，调用 `sub_401078()`，然后不看它的返回值，自己返回 0。解密路径上，`sub_401078()` 读入 22 字节，不和程序内的标记 `upgrade_crypt_v1!@2021` 比较，再调用 `sub_400AD4()` 并写出结果。这个程序没有 MD5，也没有签名验证。`sub_400AD4()` 的变换实现不放在这里。busybox ash 用管道最后一段的退出码作为整条管道的退出码，所以解密失败本身挡不住后面的 `fw_setenv`。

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

如果唯一的 `.bin` 成员也写在清单上，MD5 覆盖的是归档字节。这些字节不是以 `27051956` 开头时，分区里是它们的解密输出。名字不在清单上时，被写入的字节没有被哈希。


## 核对

审核员对照上面的源码即可确认这个缺口，不用刷机，也不用升级包。

1. 在 `etc/openwrt_release` 里确认 `ReyeeOS 1.55.1915`、`EG_3.0(1)B11P55`，以及 `DISTRIB_TARGET=ar71xx/eg105gw`。
2. 确认 `usr/sbin/rg-upgrade-crypto` 存在且可执行。
3. `default_check_pkg()` 的成功路径只哈希 `*.md5` 里的文件名，最后 `return 0`。函数里没有 `.bin`，也没有 `mtd`。
4. `platform_do_upgrade_eap201()` 的 gzip 分支选中一个 `.bin` 名字，写入，再更新 `bootargs`。函数不读 `*.md5`，也不调用 `default_check_pkg()`。
5. 在 `sbin/sysupgrade` 里，`platform_check_image` 失败会执行 `exit 1`。`do_upgrade` 只在这次检查之后运行。
6. 第 3 步成功所依赖的名字是 `*.md5` 的第二列。第 4 步所依赖的名字是 `grep -F .bin` 的结果。源码没有把一组交给另一组。

`firmware/Ruijie_EG105GW.bin` 是被解包的设备镜像，不是厂商升级 tar，因此没有量过出厂包的 `*.md5` 点了哪些名字。写入函数仍然不要求它选中的成员出现在那份清单上。
