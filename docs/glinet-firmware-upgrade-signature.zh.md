# GL.iNet 三台本地升级不强制固件签名（VulDB 投稿稿）

投稿页是 <https://vuldb.com/?id.add>。表单用英文稿 `glinet-firmware-upgrade-signature.en.md`。Title 贴英文标题那一行。Description 从英文稿的 Affected version 贴到 Verification。Source 先空着。Credit 换成你的姓名和邮箱。

这三台是同一个缺陷，合成一份交。不附带可安装的升级包。

## 填进 Title 的英文

GL.iNet GL-AR300M16 4.3.25 / GL-MT300N-V2 4.3.18 / GL-XE300 4.3.25 CWE-347 Improper Verification of Cryptographic Signature

## 受影响版本

厂商：GL.iNet。版本取自被测镜像的 `/etc/glversion` 和 `/etc/openwrt_release`：

- GL-AR300M16 4.3.25，OpenWrt 22.03.4 r20123-38ccc47687，`ath79/nand`
- GL-MT300N-V2 4.3.18，OpenWrt 22.03.4 r20123-38ccc47687，`ramips/mt76x8`
- GL-XE300 4.3.25，OpenWrt 22.03.4 r20123-38ccc47687，`ath79/nand`

只测了这三版。更早和更高的固件没有对比。

## 描述在说什么

GL-AR300M16 固件 4.3.25、GL-MT300N-V2 固件 4.3.18、GL-XE300 固件 4.3.25（都是 OpenWrt 22.03.4）的本地升级，可以装上 `usign` 没有接受的镜像。

`usr/lib/oui-httpd/rpc/upgrade.so` 里的 `check_firmware_local()` 会跑 `usign -V -p /etc/key-build.pub`。输出不是 `0` 时，它把错误码记成 9，函数本身仍返回 0。同文件的 `upgrade_local()` 不读这个错误码，直接对 `/tmp/firmware.img` 执行 `/sbin/sysupgrade`，不带 `-F`。

`/sbin/sysupgrade` 在 `/usr/libexec/validate_firmware_image` 报 `valid` 为 1 时接受镜像。该脚本调用 `fwtool_check_signature()`。这三份镜像都没有 `/usr/bin/ucert`，`REQUIRE_IMAGE_SIGNATURE` 也没有被设成 1，所以跑不了 `ucert` 时该函数返回 0。三台的 `platform_check_image()` 都是直接 `return 0`。`REQUIRE_IMAGE_METADATA=1`，fwtool 元数据缺失或机型不匹配仍然会失败。元数据尾部没有被签名，因为签名检查在这之前已经返回成功。

通过之后写入整份文件：

- GL-AR300M（`glinet,gl-ar300m-nand` / `glinet,gl-ar300m-nor`）：uImage 魔数 `27051956` 走 `default_do_upgrade`（`get_image | mtd write`）。其他文件走 `nand_do_upgrade`。
- GL-MT300N-V2（`glinet,gl-mt300n-v2`）：`default_do_upgrade` 写整份文件。
- GL-XE300（`glinet,gl-xe300`）：`platform_do_upgrade()` 没有这个板名，落到 `nand_do_upgrade`。

`get_image()` 是 `cat` 或 `zcat`，不会去掉 fwtool 尾部。入口是管理员升级接口。这不是未登录远程代码执行。评分只用研究员估算：`CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`（6.8）。

只做了这三份解包镜像的静态分析。没有刷机。更高版本没有对比。没有 CVE 编号。没有向其他 CNA 提交过。还没有联系厂商。公开之前请先与 GL.iNet 协调。

GL-AR300M16 和 GL-XE300 的 `upgrade.so` SHA-256 前缀同为 `4fb40666b4fadf12`。GL-MT300N-V2 是 `f0200172a497d649`，命令字符串相同。

修复：把 `REQUIRE_IMAGE_SIGNATURE` 设为 1，让真正执行刷写的路径调用签名检查，并且 `usign` 失败时不要执行 `sysupgrade`。

署名：[姓名]，[邮箱]。

## 证据

`lib/upgrade/fwtool.sh`。没有 `ucert`，且 `REQUIRE_IMAGE_SIGNATURE` 不是 1 时，函数返回 0：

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
	# 签名存在时才会交给 ucert。这三份镜像走不到那个分支
}
```

`/usr/libexec/validate_firmware_image` 把这个 0 当成通过，再调用 `platform_check_image()`：

```sh
fwtool_check_signature "$1" >&2
FWTOOL_SIGNATURE=$?
[ "$FWTOOL_SIGNATURE" -ne 0 ] && notify_firmware_invalid

platform_check_image "$1" >&2 || notify_firmware_invalid
```

GL-AR300M16 和 GL-XE300 的 `lib/upgrade/platform.sh`：

```sh
platform_check_image() {
	return 0
}
```

GL-MT300N-V2 的 `platform_check_image()` 同样是 `return 0`，`platform_do_upgrade()` 对本机调用 `default_do_upgrade`。GL-XE300 落到 `nand_do_upgrade`。GL-AR300M 命中 `glinet,gl-ar300m-nand` / `glinet,gl-ar300m-nor`，调用 `glinet_nand_nor_do_upgrade()`。

`sbin/sysupgrade` 只在 `valid` 为 0 时停止。升级命令不带 `--force`：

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

`upgrade.so` 的 `check_firmware_local()` 执行 `usign -V -p /etc/key-build.pub -x /tmp/firmware.sig -m /tmp/firmware.img -q;echo $?`。首字符不是 `0`，且前面没有别的错误时，状态记为 9，然后函数返回 0。`upgrade_local()` 不读状态 9。它拼出的命令是：

```text
sleep 3; killall dropbear;/etc/init.d/oui-httpd stop; /sbin/sysupgrade %s %s %s
```

三个替换项是保留配置的标志、保留软件包的标志（`-k` 或一个空格），以及 `/tmp/firmware.img`。其中没有 `-F`。

## 核对

1. 三份镜像分别确认 `/etc/glversion`（4.3.25、4.3.18、4.3.25）和 `/etc/openwrt_release`（`OpenWrt 22.03.4`）。
2. 确认没有 `/usr/bin/ucert`，有 `/usr/bin/usign` 和 `/etc/key-build.pub`。
3. 在 `lib/upgrade/fwtool.sh` 里确认缺少 `ucert` 时返回 0，除非 `REQUIRE_IMAGE_SIGNATURE` 为 1。在根文件系统里搜这个变量，没有把它赋成 1。
4. 在 `platform.sh` 里确认 `platform_check_image()` 返回 0，并确认上面的板名分支。
5. 在 `upgrade.so` 里确认 `check_firmware_local` 把 usign 失败记成 9 仍返回 0，并确认 `upgrade_local` 启动 `sysupgrade` 时不带 `-F`，也不读状态 9。
