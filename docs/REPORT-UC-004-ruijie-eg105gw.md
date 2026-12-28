# UC-004 · Ruijie RG-EG105GW — 完整性检查未覆盖被写入的固件成员

## 元数据

| 字段 | 内容 |
| --- | --- |
| Vendor | Ruijie |
| Product | RG-EG105GW |
| Version | EG_3.0(1)B11P55(ReyeeOS 1.55.1915) |
| Vulnerability Class | CWE-354 Improper Validation of Integrity Check Value |

## 漏洞概述

本地升级时,`platform_check_image()` 可以返回成功,但随后写进 flash、并被选为下次启动的镜像,**没有出现在这次检查里**:

- 检查函数 `default_check_pkg()`(`lib/upgrade/common.sh`)只校验 `*.support_pids`(含板名)和未签名 `*.md5` 清单里点名的成员(逐对 md5),最后 `return 0`。它**不要求有 `.bin` 成员,也不调用 mtd**;
- 写入函数 `platform_do_upgrade_eap201()`(`lib/upgrade/platform.sh`)用 `tar -ztf | grep -F .bin` 选中**唯一** `.bin` 成员写入 flash,**不读 `*.md5`、不重跑检查**;
- `rg-upgrade-crypto` 的 `sub_401544` 在 `dec` 路径上不检查 `sub_401078` 的解密状态,直接返回 0;busybox ash 管道取最后一段的退出码,解密失败也挡不住随后的 `fw_setenv`。

结果:构造一个 `*.md5` 只覆盖 `dummy`(不含 `.bin` 的成员)、同时内含 `evil.bin` 的 tar.gz,检查返回 0,而 `evil.bin` 被写入备用分区并切换 bootpart。

## English Description

> On Ruijie RG-EG105GW EG_3.0(1)B11P55, platform_check_image() can return success while the image that is subsequently written to flash and selected as the next boot image was never covered by this check. default_check_pkg() (lib/upgrade/common.sh) only verifies *.support_pids (contains the board name) and the members named in the unsigned *.md5 manifest (per-pair md5), then returns 0; it does not require a .bin member and never touches mtd. platform_do_upgrade_eap201() (lib/upgrade/platform.sh) picks the single .bin member via `tar -ztf | grep -F .bin` and writes it to flash without reading *.md5 and without re-running the check. Additionally, rg-upgrade-crypto sub_401544 ignores the decryption state of sub_401078 and returns 0, and the busybox ash pipeline uses the last command's exit code, so a decryption failure does not stop the subsequent fw_setenv. A crafted tar.gz whose *.md5 covers only a non-.bin member (e.g. dummy) while containing evil.bin passes the check (return 0), and evil.bin is written to the inactive partition and bootpart is switched.

## QEMU 全系统仿真验证

在 QEMU 全系统仿真中(真实 rootfs、真实 shell 脚本、真实 busybox tar/md5sum),`default_check_pkg` 返回 0(只验了 `dummy`),`platform_do_upgrade_eap201` 把未被清单覆盖的 `evil.bin` 经 `mtd write` 写入 flash(写入字节与 evil.bin 一致):

![QEMU verification](../screenshots/qemu_uc-004.png)

## 关键代码(IDA 反编译)

`rg-upgrade-crypto sub_401544 @ 0x401544`——`dec` 路径不检查解密状态,直接返回 0:

![sub_401544 decompiled](../screenshots/ida_uc-004.png)

## 影响与评分

备用固件分区被换掉、bootpart 被改,下次启动可运行 MD5 清单未覆盖的镜像。研究者估算 CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H = **6.8**。

## 修复建议

1. `mtd write` 之前,要求选中的 `.bin` 名字是 `default_check_pkg()` 已接受的成员,并且摘要覆盖写入 flash 的字节;
2. `rg-upgrade-crypto` 或 `mtd` 失败时不要调用 `fw_setenv`;
3. `sub_401544()` 应返回 `sub_401078()` 的状态。
