# Vulnerability Report

Ruijie EG105GW 本地固件升级的完整性检查与实际安装的固件不是同一份数据。

本报告按 GitHub Security Lab 的报告结构书写，并纳入 OpenSSF 漏洞报告中的严重性、证明、分析和修复建议，ZephrFish 报告中的风险项，以及 Google 协调披露通知的 embargo 草稿。披露方式采用协调披露：厂商修复或 90 天窗口到期后公开，以先到者为准。

如果收件人不是锐捷产品安全的对接人，请转发到 PSIRT，并告知发件人。联系方式见文末，发送前填上研究员姓名和邮箱。

## Summary

锐捷 EG105GW 在 `ReyeeOS 1.55.1915`（`EG_3.0(1)B11P55, Release(08191501)`）上，把 `platform_check_image` 返回 0 当作可以安装固件。该检查只对 `*.md5` 点名的 tar 成员做 MD5。随后 `platform_do_upgrade_eap201` 不再读取这份清单，而是选中全包中唯一一个名字含 `.bin` 的成员，将其原始内容或 `rg-upgrade-crypto dec` 的输出写入备用固件分区，并修改 `bootpart`。

因此检查可以返回成功，下次启动的固件却没有参加这次 MD5。网页本地升级需要管理会话。这不是未登录远程代码执行，也不是 MD5 算法算错。清单本身没有签名；本报告所报的缺陷是检查结论没有约束被安装的成员。

Ruijie EG105GW running ReyeeOS 1.55.1915 (EG_3.0(1)B11P55) treats a successful `platform_check_image` as permission to install firmware. The check hashes only tar members named by an unsigned `*.md5` list. `platform_do_upgrade_eap201` never reads that list. It selects the single member whose name contains `.bin`, writes that member or its decrypted stream to the inactive firmware partition, and updates `bootpart`. The integrity gate can succeed while the firmware selected for the next boot was not covered by the gate. The local web upgrade requires an administrator session.

## Product

- 厂商：Ruijie Networks（锐捷）
- 产品：RG-EG105GW
- 组件：本地固件升级，`/sbin/sysupgrade` 与 `lib/upgrade/platform.sh`
- 分析样本：`Ruijie_EG105GW.bin` 解出的根文件系统
- 根文件系统：`extracted/Ruijie_EG105GW/rootfs/decrypted_fixed.bin.extracted/14BC26/squashfs-root/`
- 目标：`DISTRIB_TARGET=ar71xx/eg105gw`

同一份 `platform_do_upgrade` 的分支还列出 `eap101`、`eap202`、`eap201`、`eg105g`、`eac105`。这些型号没有单独取样，不在本次确认范围内。

## Tested Version

来自 `etc/openwrt_release` 与 `etc/openwrt_version`：

- `ReyeeOS 1.55.1915`
- `EG_3.0(1)B11P55, Release(08191501)`
- `DISTRIB_REVISION=3.0(1)B11P55`
- `DISTRIB_DESCRIPTION=OpenWrt Attitude Adjustment ReyeeOS 1.55.1915;EG_3.0(1)B11P55,Release(08191501)`

`EG_3.0(1)B11P55` 之后的版本没有做脚本对比。更高版本是否仍包含这段逻辑，需要厂商确认。

## Severity

| 项 | 评估 |
| --- | --- |
| 风险 | 中高。安装并切换的是下次启动的操作系统 |
| 利用难度 | 低。不需要打破 MD5，也不需要厂商私钥；前提是能够提交升级包 |
| 需要认证 | 是。网页路径继承 `api.sysauth = "admin"` |
| 需要用户交互 | 否。管理会话提交升级后，设备自行刷写并改启动槽 |
| 建议 CVSS 3.1 | 6.8 / Medium |
| 向量 | `CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` |

向量按管理界面位于相邻网络（设备局域网，文档中的地址是 `192.168.110.1`）计算。若该界面可从非相邻网络访问，攻击向量改为 `AV:N`，分数约为 7.2。这是研究员估算，不是厂商或 NVD 的正式评分。

严重性依据：通过检查的数据与被写入、被设为下次启动的数据可以不是同一成员。调用者已经能打开升级功能，但这道检查是产品放在刷写前面的完整性控制。控制没有覆盖被安装的固件，所以失效。只把 `.bin` 补进清单并不能恢复厂商认证，因为清单没有签名；该事实另记，不并入这一条的利用前提。

## Details

本地升级的文件先保存为 `/tmp/firmware.img`。确认升级时，`usr/lib/lua/luci/modules/system.lua` 的 `upgradeConfirm` 在非全网升级时执行 `/sbin/sysupgrade`，不带 `-F`。

`sbin/sysupgrade` 把镜像检查设为 `platform_check_image`。检查失败则 `exit 1`，除非传入 `--force`（即 `-F`）。网页命令不传 `-F`。检查通过后进入 ramfs，执行 `do_upgrade`。

`lib/upgrade/platform.sh` 的 `platform_check_image` 在板名为 `eg105gw` 时要求外层前两字节为 gzip（`1f8b`），然后调用 `default_check_pkg` 并返回它的状态。

`lib/upgrade/common.sh` 的 `default_check_pkg` 成功只表示三件事：

1. `*.support_pids` 的文本里出现 `/tmp/sysinfo/board_name`，且整份内容不是字符串 `EG105G`。
2. `*.md5` 按空白切开后单词数为偶数。原文注释写明格式是「MD5、被校验的文件名」。
3. 每一个被点名的成员抽出后，`md5sum` 与清单上的值一致。

函数返回 0 之前不枚举包内其他成员，也不要求稍后写入的成员出现在清单中。`lib/upgrade` 下没有 usign、ucert 或 RSA。

`platform_do_upgrade` 见到 `eg105gw` 时调用 `platform_do_upgrade_eap201`。该函数不读取 `*.md5`。存在 `firmware2` 时，它选择当前未启动的槽，并准备对应的 `bootargs`。外层是 gzip 时，成员选择是：

```sh
local bin=$(tar -ztf $image 2>/dev/null | grep -F .bin)
```

结果按空白切开后必须恰好一个词。然后只看这个成员的前 4 字节。本样本中 `/usr/sbin/rg-upgrade-crypto` 存在：前 4 字节为 `27051956` 时原样 `mtd write`；否则把该成员交给 `rg-upgrade-crypto dec -in -`，标准输出再 `mtd write`。流水线之后执行 `fw_setenv bootargs`，写入 `bootpart`。

两段逻辑只共享升级包路径。检查用的文件名来自清单。写入用的文件名来自 `grep -F .bin`。清单中的成员可以全部匹配，被写入并在下次启动的成员可以不在清单中。后者的字节没有参加 `md5sum`，所以不会使检查失败。

`isEstAll` 为真时，确认阶段改为 `rg_tipc_client_upgrade upgrade_req`。该程序未分析，不在本条范围内。

## Analysis

以下代码均来自上述根文件系统。`common.sh` 的注释原文为 GBK，此处按 GBK 解码。

`sbin/sysupgrade` 第 116 行把检查函数设为 `platform_check_image`。失败即退出，通过后才刷写：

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

`lib/upgrade/platform.sh`，`platform_check_image`：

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

`lib/upgrade/common.sh`，`default_check_pkg`。校验成功的位置在遍历结束之后，没有把结果与稍后要写入的成员联系起来：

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

`lib/upgrade/platform.sh` 开头：

```sh
PART_NAME=firmware
PART_NAME2=firmware2
```

分发与写入。`platform_do_upgrade_eap201` 全文如下。其中没有 `*.md5`，也没有调用 `default_check_pkg`：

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

外层魔数为 `27051956` 的直接写入分支，在正常网页路径上到不了，因为 `platform_check_image` 已经要求外层是 gzip。

网页入口。`usr/lib/lua/luci/controller/eweb/api.lua` 设置 `api.sysauth = "admin"`。`api/upload/upgradeLocal` 没有把 `sysauth` 设为 false，dispatcher 会沿路径合并父节点属性。`upgradeConfirm`：

```lua
local _keepExec = _isPersist and "" or "-n"
local _shell =
    _isEstAll and "rg_tipc_client_upgrade upgrade_req" or
    "killall dropbear; sleep 2; /sbin/sysupgrade %s %q" % {_keepExec, params.path}
```

解密程序不读取清单，也不验证被写出的字节。`usr/sbin/rg-upgrade-crypto` 的 `sub_401544` 见到 `dec` 时把标志清零，调用 `sub_401078`，并忽略其返回值：

```c
if ( strcmp(*v8, "dec") != 0 )
    /* 解析 enc / -in / -out / -skip_offset */
else
    v5 = 0;          /* dec */
/* enc 时 v5 = 1 */
sub_401078(v3, v4, v6, v5);
return 0;
```

`sub_401078` 在第四个参数为 0 时走解密。它读入 22 字节后进入变换和写出，不把这 22 字节与程序内的 `upgrade_crypt_v1!@2021` 比较，也没有 MD5 或签名验证：

```c
if ( a4 != 0 ) {
    /* enc：先写出 22 字节标记，再变换剩余输入 */
} else if ( read(v7, v11, 22) == 22 ) {
    v9 -= 22;
    goto LABEL_35;   /* 不比较刚读到的 22 字节 */
}
/* LABEL_35：对剩余输入调用 sub_400AD4，再 write 到输出 */
```

`sub_400AD4` 是逐字节变换，没有摘要。变换实现不包含在本报告中。busybox ash 默认以管道最后一段的退出码作为整条管道的退出码，因此 `rg-upgrade-crypto` 失败本身不会阻止后面的 `fw_setenv`。

同一个成员既在清单中、又是唯一含 `.bin` 的名字时，MD5 覆盖的是归档里的原始字节。前 4 字节不是 `27051956` 时，分区中是这些字节的解密输出。名字不在清单中时，不存在这层对应。

## PoC

本报告不附带可安装的升级包，也不给出包内成员的构造方法。厂商可以用下面的只读步骤复核选择规则不一致。步骤在已解出的根文件系统上完成，不需要刷写设备。

1. 打开 `etc/openwrt_release`，确认版本为 `ReyeeOS 1.55.1915` / `EG_3.0(1)B11P55`，且 `DISTRIB_TARGET=ar71xx/eg105gw`。
2. 确认 `usr/sbin/rg-upgrade-crypto` 存在且可执行。本样本中该文件存在。
3. 在 `lib/upgrade/common.sh` 的 `default_check_pkg` 中检索 `md5`、`.bin`、`mtd`。函数只抽取 `*.support_pids` 和 `*.md5`，只对清单中的文件名做 `md5sum`，成功时 `return 0`。函数体内没有 `.bin`，也没有 `mtd`。
4. 在 `lib/upgrade/platform.sh` 的 `platform_do_upgrade_eap201` 中检索 `md5`、`default_check_pkg`、`.bin`、`mtd`、`fw_setenv`。函数不调用 `default_check_pkg`，不读取 `*.md5`。gzip 分支用 `tar -ztf | grep -F .bin` 选择成员，然后 `mtd write`，再 `fw_setenv bootargs`。
5. 在 `sbin/sysupgrade` 中确认 `sysupgrade_image_check="platform_check_image"`，检查命令失败时 `exit 1`，其后才 `do_upgrade`。`do_upgrade` 会调用 `platform_do_upgrade`，而 `eg105gw` 进入上一步的写入函数。
6. 对照两段代码的输入。检查成功所依赖的文件名集合是 `*.md5` 的第二列。写入所依赖的文件名集合是 `grep -F .bin` 的结果。源码中没有把前者传递给后者，也没有断言二者相等。

预期观察：存在一种包状态，使第 3 步的函数返回 0，同时第 4 步选中的成员不在第 3 步计算过的名字中。设备仍会因为第 5 步而进入刷写。未在实机上执行升级，所以没有串口或分区转储作为运行时证据。

## Impact

已登录管理接口、或已能执行 `/sbin/sysupgrade` 的调用者，可以让完整性检查返回成功，同时使设备把没有参加这次 MD5 的固件写入备用分区并切换 `bootpart`。下次启动运行的是这次写入的系统。影响是设备操作系统被换成检查没有覆盖的镜像，从而影响该设备上的保密性、完整性和可用性。

前提是调用者能够提交升级包。已确认的网页路径要求管理会话。未登录的远程攻击者不因本缺陷直接获得刷写能力。

尚未在设备上刷写。脚本可以确定分区写入和 `bootpart` 修改；引导程序是否拒绝无法启动的镜像，没有实测。数据集中的锐捷文件是设备固件，不是厂商升级 tar，出厂包的 `*.md5` 实际点名没有测量。代码不要求被写入成员出现在清单中。

### Attack scenario

管理员会话调用本地升级。设备先运行 `default_check_pkg`。清单里被点名的成员与清单上的 MD5 一致，函数返回 0，`sysupgrade` 继续。写入阶段按另一个文件名规则选择含 `.bin` 的成员。该成员可以不在清单内。设备把该成员（或它的解密输出）写入备用槽并修改 `bootpart`。设备重启后运行的系统不是这次 MD5 覆盖的那些文件。

## Remediation

以下是建议，厂商可以采用更合适的修法。

1. 在 `mtd write` 之前要求 `$bin` 属于 `default_check_pkg` 已经校验通过的文件名，并且摘要覆盖的是即将写入分区的字节。解密时，摘要必须约束解密输出，而不能只约束另一份未被写入的成员。
2. 用厂商私钥对清单或整包签名。验证失败时不得写入，不得执行 `fw_setenv`。
3. 检查 `rg-upgrade-crypto` 和 `mtd` 的退出状态。管道中任一段失败都中止刷写，并保留原来的 `bootpart`。
4. `sub_401544` 应返回 `sub_401078` 的状态，而不是固定返回 0。

在修复发布前，把本地升级限制在受信任的管理网络内，不能代替上述代码修改。

## References

- CWE-354 Improper Validation of Integrity Check Value。完整性校验值没有约束最终使用的数据。
- 本样本版本早于下列已公开问题，且缺陷不同。不要把本条并入这些编号。
- [CVE-2023-34644](https://nvd.nist.gov/vuln/detail/CVE-2023-34644)：未登录向 `/cgi-bin/luci/api/auth` 发送 POST。挂到 `RG-EG105GW(T)` 固件 `EG_3.0(1)B11P216`。
- [CVE-2023-48849](https://nvd.nist.gov/vuln/detail/CVE-2023-48849)：`EG_3.0(1)B11P216` 及更早版本上的未登录远程代码执行。
- CVE-2024-47547、CVE-2024-42494、CVE-2024-51727、CVE-2024-47043、CVE-2024-45722、CVE-2024-47791、CVE-2024-46874、CVE-2024-48874、CVE-2024-52324、CVE-2024-47146：云端与 MQTT。CISA 公告为 [ICSA-24-338-01](https://www.cisa.gov/news-events/ics-advisories/icsa-24-338-01)。Claroty Team82 在 2024 年 12 月描述过 `rg-upgrade-crypto` 用于解密升级包，正式编号没有描述 `*.md5` 与 `.bin` 选择不一致。
- 锐捷安全公告入口：<https://www.ruijie.com/en-global/support/securityBulletins>

检索上述来源时，没有找到描述本缺陷的 CVE。没检索到不等于不存在未公开编号或仅登记在其他库中的报告。

## Credit

- 研究员：[姓名]
- 方式：对 `Ruijie_EG105GW.bin` 解出的根文件系统做静态分析，并对 `rg-upgrade-crypto` 做反编译。未使用专门的漏洞扫描器作为发现来源。

## Contact

- 报告人邮箱：[email]
- 建议厂商入口：锐捷 PSIRT。公告索引见上一节的安全公告页面。发送前向厂商确认当前收件地址。
- 若收件人不是对接人，请回复正确联系人，不要公开本报告。

## Disclosure Policy

采用协调披露。报告先只发给厂商。公开条件是厂商发布修复，或自首次送达起满 90 天，以先到者为准。若厂商说明需要更长时间做出可用的修复，可以协商延长，一次延长建议不超过 30 天。

公开内容包括本报告中的漏洞描述、受影响版本和修复建议。在窗口结束前不向其他方转发、不申请公开 CVE 记录、不发布可直接安装的升级包。

请将本次研究视为善意安全研究：目的是确认升级检查是否覆盖被安装的固件。本报告不提供未授权访问设备的方法。请在问题确认前不要对报告人采取针对善意披露的追责。这是披露请求，不是厂商漏洞披露政策本身。

计划公开日：2027-01-27（自 2026-10-29 起 90 天）。尚未发送给厂商。实际起算日以首次送达厂商之日为准，送达后应改写本节日期。

## Timeline

| 日期 | 事件 |
| --- | --- |
| 2026-10-29 | 完成本地静态分析，写成本报告。尚未联系厂商 |
|  | 首次送达锐捷 PSIRT |
|  | 厂商确认或争议 |
|  | 修复版本发布 |
| 2027-01-27 | 计划公开日。若送达日晚于 2026-10-29，公开日相应后移 90 天 |
|  | 若届时未修复，详细材料再延 30 天，并通知厂商 |

## Embargoed notification

下面是按协调披露通知改写的发送稿。填好姓名、邮箱和实际送达日期后再发。在公开日之前保持机密。

---

这是关于锐捷 RG-EG105GW 固件升级的机密漏洞通知，供厂商评估和准备修复。在公开日之前，请不要把本通知转给无关方，不要发布公开补丁说明或用户公告。若公开日需要调整，请直接回复。

### Summary

RG-EG105GW `ReyeeOS 1.55.1915`（`EG_3.0(1)B11P55`）的本地升级把 `default_check_pkg` 的成功当作安装许可。该函数只校验 `*.md5` 点名的成员。`platform_do_upgrade_eap201` 不读取这份清单，按名字含 `.bin` 的唯一成员写入备用分区并修改 `bootpart`。检查可以成功，而下次启动的固件没有参加这次 MD5。

###### CVE: 未分配

###### Affected versions: ReyeeOS 1.55.1915; EG_3.0(1)B11P55, Release(08191501)。更高版本未对比。

### Severity

Medium，研究员估算 `CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`，6.8。需要管理会话。影响是备用固件槽和下一启动槽可以被换成检查没有覆盖的镜像。

### Proof of Concept

见本报告 PoC 一节。只读对照 `default_check_pkg` 与 `platform_do_upgrade_eap201`。不附带升级包。

### Remediation and Mitigation

见本报告 Remediation 一节。修复版本和补丁链接由厂商填写。

### Further Analysis

见本报告 Analysis 一节。未观察到在野利用。该结论只覆盖这次静态分析，不是在野监测结果。

### Timeline

__Date reported__：尚未发送

__Date fixed__：待定

__Date to be disclosed__：首次送达后 90 天

***Public disclosure date: 2027-01-27。若首次送达晚于 2026-10-29，改为送达日加 90 天。***

---

## Short form

Issue description

- 发现了什么：升级检查通过的 tar 成员和实际写入并切换启动的 `.bin` 成员不是同一选择规则。
- 影响谁：安装了所述版本、并允许已认证管理员做本地升级的 RG-EG105GW。
- 在哪里：`lib/upgrade/common.sh` 的 `default_check_pkg`，以及 `lib/upgrade/platform.sh` 的 `platform_do_upgrade_eap201`。
- 为什么是问题：`sysupgrade` 用前者的返回值决定是否安装，后者安装的是另一组成员。
- 如何触发：管理会话执行本地升级。检查只哈希清单点名的成员；写入函数另选含 `.bin` 的成员。构造细节不写入本短表。

Affected area

- 产品与版本：RG-EG105GW，`ReyeeOS 1.55.1915` / `EG_3.0(1)B11P55`
- 入口：`/cgi-bin/luci/api/upload` 上传，`upgradeConfirm` 调用 `/sbin/sysupgrade`
- 认证：要管理会话

Proof of concept

对照 PoC 一节的 6 个只读步骤。

Recommendation

写入前把选中的成员绑定到已经通过的摘要，并对清单做厂商签名。验证或刷写失败时不要修改 `bootpart`。
