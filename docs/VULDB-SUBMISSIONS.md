# VulDB 提交稿(UC-001 ~ UC-006)

> 使用方式:每次提交一个,把对应分块的字段复制进 vuldb.com/vuln/add 表单。
> 截图与复现记录不进表单(链接栏可留空),留给厂商 PSIRT 或日后公开披露。

---

## UC-001 · ASUS BRT-AC828

**表单字段**

| 字段 | 内容 |
| --- | --- |
| Vendor | ASUS |
| Product | BRT-AC828 |
| Version or Commit | 3.0.0.4.382_70348-gb917269 |
| Vulnerability Class | Improper Verification of Cryptographic Signature (CWE-347) |

**Description(正文)**

> ASUS BRT-AC828 firmware 3.0.0.4.382_70348-gb917269 does not verify the RSA signature of firmware images uploaded through the manual web upload path. The OTA path runs both firmware_check and rsasign_check before flashing, but the manual upload handler (httpd) only validates the uImage magic, the 64-byte header CRC32, the productid string and a whole-image CRC32 via libshared.so checkcrc, and never invokes rsasign_check. An attacker with an administrator session can therefore craft a firmware image that passes this check and is written to flash, even though the device has RSA verification capability that this path never uses.

**修复建议**

> Perform rsasign_check on every entry point before writing to flash; bind the verification to the file actually written.

**证据(留档,不提交)**:QEMU 全系统验证截图 `screenshots/qemu_uc-001.png`;checkcrc 反编译截图 `screenshots/ida_uc-001.png`;复现 `../tmp/cve-verify/qemu/QEMU_VERIFICATION.md`。

---

## UC-002 · GL.iNet(三型号)

**表单字段**

| 字段 | 内容 |
| --- | --- |
| Vendor | GL.iNet |
| Product | GL-AR300M16 / GL-MT300N-V2 / GL-XE300 |
| Version or Commit | 4.3.25 / 4.3.18 / 4.3.25 |
| Vulnerability Class | Improper Verification of Cryptographic Signature (CWE-347) |

**Description(正文)**

> GL.iNet GL-AR300M16 4.3.25, GL-MT300N-V2 4.3.18 and GL-XE300 4.3.25 (all OpenWrt 22.03.4) ship without the ucert binary and with REQUIRE_IMAGE_SIGNATURE unset, so fwtool_check_signature() in lib/upgrade/fwtool.sh returns 0 without performing signature verification, and platform_check_image() is an empty return 0. /usr/libexec/validate_firmware_image records fwtool_signature=true, but the separate fwtool_check_image() metadata/device-match check still runs and can set valid=false. Separately, oui-httpd's upgrade.so runs usign -V, records error 9 on failure but still returns 0, and upgrade_local() runs sysupgrade without -F.

**修复建议**

> Set REQUIRE_IMAGE_SIGNATURE to 1 so the flash path always verifies the signature, and do not run sysupgrade when usign fails.

**证据(留档,不提交)**:QEMU 验证截图 `screenshots/qemu_uc-002.png`;fwtool_check_signature 代码截图 `screenshots/shell_uc-002.png`。

---

## UC-003 · Linksys EA3500

**表单字段**

| 字段 | 内容 |
| --- | --- |
| Vendor | Linksys |
| Product | EA3500 |
| Version or Commit | 1.1.40.162464 |
| Vulnerability Class | Improper Certificate Validation (CWE-295) |

**Description(正文)**

> Linksys EA3500 firmware 1.1.40.162464 disables TLS certificate verification in the OTA firmware update mechanism: the download thread in fwupd sets CURLOPT_SSL_VERIFYPEER to 0. After the download, only verify_linksys_header runs, which checks only the ".LINKSYS." trailer magic and a POSIX cksum of the first len-256 bytes; the sign_type and signer fields are never compared and the server-provided Checksum is not used. An attacker in the download path can return an arbitrary .img with a self-computed trailer and the device flashes it.

**修复建议**

> Enable CURLOPT_SSL_VERIFYPEER and CURLOPT_SSL_VERIFYHOST in the download thread; verify a real signature of the downloaded image instead of a cksum; bind the server Checksum to the bytes actually written.

**证据(留档,不提交)**:QEMU 验证截图 `screenshots/qemu_uc-003.png`;start_routine 反编译截图 `screenshots/ida_uc-003.png`。

---

## UC-004 · Ruijie RG-EG105GW

**表单字段**

| 字段 | 内容 |
| --- | --- |
| Vendor | Ruijie |
| Product | RG-EG105GW |
| Version or Commit | EG_3.0(1)B11P55 |
| Vulnerability Class | Improper Validation of Integrity Check Value (CWE-354) |

**Description(正文)**

> Ruijie RG-EG105GW firmware EG_3.0(1)B11P55 checks only the members named in the unsigned *.md5 manifest during local firmware upgrade: default_check_pkg() verifies each listed pair and returns 0 without requiring or covering the .bin member, while platform_do_upgrade_eap201() writes the single .bin member selected by grep to flash without re-running the check. A crafted tar.gz whose manifest covers only a non-.bin member therefore passes the check while the uncovered .bin member is written to the inactive partition and bootpart is switched.

**修复建议**

> Before mtd write, require the selected .bin name to be a member already accepted by default_check_pkg() and apply the digest to the bytes written to flash; do not call fw_setenv when the write or decryption fails.

**证据(留档,不提交)**:QEMU 验证截图 `screenshots/qemu_uc-004.png`;sub_401544 反编译截图 `screenshots/ida_uc-004.png`。

---

## UC-005 · TP-Link Archer AX11000 v1

**表单字段**

| 字段 | 内容 |
| --- | --- |
| Vendor | TP-Link |
| Product | Archer AX11000 v1 |
| Version or Commit | 1.0.5 P2 (20200216 rel72186) |
| Vulnerability Class | Improper Verification of Cryptographic Signature (CWE-347) |

**Description(正文)**

> TP-Link Archer AX11000 v1 firmware 1.0.5 P2 (20200216 rel72186) selects the firmware verification method from the fw-type field of the image at offset 0x14: only the value "Cloud" selects the RSA path, and any other value falls into an MD5 channel that compares the 16-byte digest field against an MD5 computed with a hard-coded magic value inside the binary. An attacker can change fw-type to a non-"Cloud" value and recompute the MD5 to make both nvrammanager -c and -u accept and write an arbitrary image, bypassing RSA verification.

**修复建议**

> Do not select the verifier from an input field; enforce RSA for all fw-type values; verify the signature before parsing fw-type; remove the hard-coded magic and the MD5 fallback channel.

**证据(留档,不提交)**:QEMU 验证截图 `screenshots/qemu_uc-005.png`;sub_172BC / sub_16F88 反编译截图 `screenshots/ida_uc-005.png`、`screenshots/ida_uc-005_rsa.png`。

---

## UC-006 · TP-Link TL-IPC42A-4

**表单字段**

| 字段 | 内容 |
| --- | --- |
| Vendor | TP-Link |
| Product | TL-IPC42A-4 |
| Version or Commit | 1.0.16 Build 211227 Rel.60441n |
| Vulnerability Class | Improper Verification of Cryptographic Signature (CWE-347) |

**Description(正文)**

> TP-Link TL-IPC42A-4 firmware 1.0.16 Build 211227 Rel.60441n performs RSA verification of the upgrade image in sbin/slpupgrade only when the device language is "CN". For any other language the RSA call is skipped, and after plaintext identity comparisons the image is still written through ioctl on /dev/slp_flash_chrdev. On non-CN devices the RSA failure path, which would abort before writing, does not exist.

**修复建议**

> Perform RSA verification regardless of the language, and return before the ioctl write when verification fails.

**证据(留档,不提交)**:静态分析(控制流)为准;QEMU 全系统仿真确认 slpupgrade 可执行、写入路径经 /dev/slp_flash_chrdev ioctl(该驱动在 QEMU 中不可用,故未做动态刷写复现)。如实说明,不夸大。

---

## 提交前统一核对

- 原稿记载暂无 CVE 编号,未向其他编号机构申请;如需 VulDB 代申请 CVE,勾选对应选项前复核。
- 每次只提交一个问题;六个问题属不同厂商,分别提交。
- 链接栏留空(证据未公开);不填私人邮箱、内部仓库地址。
- 已联系厂商未收到回复的,公开前先与各厂商 PSIRT 协调。
