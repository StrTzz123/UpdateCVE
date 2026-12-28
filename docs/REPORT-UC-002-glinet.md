# UC-002 · GL.iNet — 签名检查是无操作(无 ucert 时直接返回 0)

## 元数据

| 字段 | 内容 |
| --- | --- |
| Vendor | GL.iNet |
| Product | GL-AR300M16 / GL-MT300N-V2 / GL-XE300 |
| Version | 4.3.25 / 4.3.18 / 4.3.25(OpenWrt 22.03.4) |
| Vulnerability Class | CWE-347 Improper Verification of Cryptographic Signature |

## 漏洞概述

三份镜像都没有 `/usr/bin/ucert`,且 `REQUIRE_IMAGE_SIGNATURE` 从未被置 1。`lib/upgrade/fwtool.sh` 的 `fwtool_check_signature()` 在 `[ ! -x /usr/bin/ucert ]` 时**直接 `return 0`**,根本不会调用 `fwtool`/`usign` 验签。`lib/upgrade/platform.sh` 的 `platform_check_image()` 直接 `return 0`。因此 `/usr/libexec/validate_firmware_image` 会把 `fwtool_signature` 记为 true;但独立的 `fwtool_check_image()` metadata/机型检查仍会运行,metadata 不匹配时 `valid` 仍为 0。另一方面,`oui-httpd` 的 `upgrade.so` 也会运行 `usign -V`,失败时记录错误 9 但仍返回 0,`upgrade_local()` 随后在不带 `-F` 的情况下调用 `sysupgrade`。

## English Description

> The GL.iNet firmware images GL-AR300M16 4.3.25, GL-MT300N-V2 4.3.18 and GL-XE300 4.3.25 (all OpenWrt 22.03.4) ship without /usr/bin/ucert, and REQUIRE_IMAGE_SIGNATURE is never set to 1. fwtool_check_signature() in lib/upgrade/fwtool.sh returns 0 immediately when /usr/bin/ucert is absent, without ever invoking fwtool/usign signature verification; platform_check_image() in lib/upgrade/platform.sh is a bare return 0. /usr/libexec/validate_firmware_image records fwtool_signature as true, but the separate fwtool_check_image() metadata/device-match check still runs and can set valid to 0. Separately, oui-httpd's upgrade.so runs usign -V, records error 9 on failure but still returns 0, and upgrade_local() then runs sysupgrade without -F.

## QEMU 全系统仿真验证

在 QEMU 全系统仿真中(真实 rootfs、真实 shell 脚本、真实 busybox),对**未签名**镜像执行真实 `fwtool_check_signature` 与 `platform_check_image`,均返回 0:

![QEMU verification](../screenshots/qemu_uc-002.png)

## 关键代码

`/lib/upgrade/fwtool.sh` 的 `fwtool_check_signature()`(无 ucert 时第 4-10 行直接 `return 0`)与 `/lib/upgrade/platform.sh` 的 `platform_check_image()`:

![fwtool_check_signature](../screenshots/shell_uc-002.png)

## 影响与评分

未签名镜像可通过本地升级接口刷入。研究者估算 CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H = **6.8**。

## 修复建议

1. 把 `REQUIRE_IMAGE_SIGNATURE` 设为 1,让真正执行刷写的路径强制验签;
2. `upgrade.so` 中 usign 失败时不要执行 `sysupgrade`(`check_firmware_local` 记 9 后仍返回 0,`upgrade_local` 不读该状态)。
