# UC-001 · ASUS BRT-AC828 — 手动固件上传路径绕过 RSA 验签

## 元数据

| 字段 | 内容 |
| --- | --- |
| Vendor | ASUS |
| Product | BRT-AC828 |
| Version | 3.0.0.4.382_70348-gb917269 |
| Vulnerability Class | CWE-347 Improper Verification of Cryptographic Signature |

## 漏洞概述

BRT-AC828 固件有两条固件写入路径:

- **OTA 路径**(`webs_upgrade.sh`):写入前执行 `firmware_check` **和** `rsasign_check`,两者都返回 1 才触发刷写;
- **Web 手动上传路径**(`httpd sub_2881C`):只做 64 字节 uImage 头校验(`check_imageheader`)和整包 CRC32(`check_imagefile`,即 `libshared.so` 的 `checkcrc`),**不调用 `rsasign_check`**。

`check_imageheader` 只校验:uImage 魔数 `27051956`、64 字节头的 CRC32(hcrc)、productid 与 nvram 一致、长度字段。`checkcrc` 再校验 TRX 结构和 `[64, 64+len)` 的 CRC32。全部是可计算、可伪造的完整性检查,**没有任何 RSA 签名验证**。设备虽具备 RSA-2048 验签能力(`rc` 的 `rsasign_check` 服务,`sub_338D8`/`sub_33510`),但该服务只由服务表分发,手动上传分支不调用它。

## English Description

> ASUS BRT-AC828 firmware 3.0.0.4.382_70348-gb917269 has two firmware write paths. The OTA path (webs_upgrade.sh) runs both firmware_check and rsasign_check before flashing. The web manual upload path (httpd sub_2881C) only performs a 64-byte uImage header check (check_imageheader) and a whole-image CRC32 (check_imagefile / libshared.so checkcrc), and never calls rsasign_check. check_imageheader verifies only the uImage magic 0x27051956, the 64-byte header CRC32 (hcrc), a productid match against nvram, and the length field; checkcrc additionally verifies the TRX structure and the CRC32 over [64, 64+len). All of these are attacker-computable integrity checks; no RSA signature is verified on this path, even though the device has RSA-2048 verification capability (rc rsasign_check service, sub_338D8/sub_33510), which is only reachable through the service table and is not called by the manual upload branch. An authenticated attacker can therefore craft an image that passes the manual upload check and is written to flash.

## QEMU 全系统仿真验证

在 QEMU 全系统仿真中(真实 rootfs、真实 `/sbin/firmware_check`、真实 `libshared.so`),构造镜像(productid 置空以匹配无 nvram 环境的默认值、payload 翻转一个字节、hcrc 与 payload CRC32 按公开格式重算)通过全部检查;坏 CRC 的对照被 `Bad Data CRC` 拒绝,证明该检查真实存在但只是 CRC32——全程无 RSA:

![QEMU verification](../screenshots/qemu_uc-001.png)

## 关键代码(IDA 反编译)

`libshared.so checkcrc @ 0x3AB48`——手动上传路径的整包检查:头 + TRX + CRC32,无任何 RSA 调用:

![checkcrc decompiled](../screenshots/ida_uc-001.png)

## 影响与评分

备用固件镜像可被替换为攻击者构造的任意镜像。研究者估算 CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H = **6.8**(管理界面在局域网、攻击者已具备管理员会话)。

## 修复建议

1. 把 `rsasign_check` 移到 `rc start_upgrade` / mtd 写入之前,所有入口共用;
2. 验证后保持同一文件描述符,或把哈希绑定到待写入的文件;
3. `/tmp/linux.trx` 打开模式从 `a+`(追加)改为截断;
4. 不要用 nvram 标志传递"已验证"状态。
