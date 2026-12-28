# UC-006 · TP-Link TL-IPC42A-4 — 非 CN 语言时跳过 RSA 验签

## 元数据

| 字段 | 内容 |
| --- | --- |
| Vendor | TP-Link |
| Product | TL-IPC42A-4 |
| Version | 1.0.16 Build 211227 Rel.60441n |
| Vulnerability Class | CWE-347 Improper Verification of Cryptographic Signature |

## 漏洞概述

`sbin/slpupgrade` 的 `sub_10BB0`(Thumb)读取语言、`vendor_id` 与 `zone_code`。只有设备语言是字符串 `CN` 时才对升级镜像做 RSA(`rsaVerifySignByBase64EncodePublicKeyBlob`);语言是其他值时,**这次 RSA 调用被跳过**,程序在做完身份比较(HwID、vendor、zone、固件 id,均为明文比对)后仍然经 `/dev/slp_flash_chrdev` 的 ioctl `0x4001DF06` 写入镜像。CN 路径下 RSA 失败会在任何刷写之前返回;非 CN 路径则没有这条防线。

## English Description

> TP-Link TL-IPC42A-4 firmware 1.0.16 Build 211227 Rel.60441n, sbin/slpupgrade sub_10BB0 reads the language, vendor_id and zone_code. Only when the device language is the string "CN" does it perform RSA verification on the upgrade image (rsaVerifySignByBase64EncodePublicKeyBlob). For any other language the RSA call is skipped, and after the plaintext identity comparisons (HwID, vendor, zone, firmware id) the program still writes the image through ioctl 0x4001DF06 on /dev/slp_flash_chrdev. On the CN path an RSA failure returns before any write; on the non-CN path that line of defense does not exist.

## 验证情况(如实说明)

- **静态分析**:`slpupgrade` 内字符串 `language`、`CN`、`RSA signiture check failed`、`rsaVerifySignByBase64EncodePublicKeyBlob` 及 `sub_10BB0` 的控制流(非 CN → 跳过 RSA → 仍达 ioctl)与上述一致;
- **QEMU 全系统仿真(部分)**:`slpupgrade` 在真实 rootfs 中可执行,升级路径确实经 `/dev/slp_flash_chrdev` 的 ioctl(实测 `readPartitionLength call ioctl failed`——QEMU 中无该 flash 驱动)。RSA 跳过分支的**动态复现未完成**(依赖设备 ioctl 与 nvram),本报告的证明以静态分析为准,不夸大。

## 影响与评分

非 CN 语言设备上的固件升级可绕过 RSA。研究者估算 CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H = **6.8**(调用者能执行 slpupgrade 为前提)。

## 修复建议

不论语言都执行 RSA 验签,失败时在 ioctl 写入之前返回。
