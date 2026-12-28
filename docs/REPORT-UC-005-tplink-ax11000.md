# UC-005 · TP-Link Archer AX11000 v1 — fw-type 输入可把验证器降级到 MD5 通道

## 元数据

| 字段 | 内容 |
| --- | --- |
| Vendor | TP-Link |
| Product | Archer AX11000 v1 |
| Version | 1.0.5 P2 (20200216 rel72186) |
| Vulnerability Class | CWE-347 Improper Verification of Cryptographic Signature |

## 漏洞概述

升级验证器 `nvrammanager` 的检查(`sub_172BC`)和升级(`sub_17050`)两条路径结构相同:先读文件 0x14 处的 `fw-type` 字符串,再查表 `off_302EC` 决定用哪套验证。表里只有一项:`"Cloud"` / mode 2 / RSA 函数 `sub_16F88`。若 `fw-type` 不等于 `"Cloud"`,查表不命中,进入 **MD5 通道**:保存文件 0x04..0x14 的 16 字节摘要,把该区域覆盖成二进制内的硬编码魔数(0x1E8AD,攻击者可见),计算 MD5 后与保存值比较。魔数不是密钥,攻击者可以自己算。RSA 路径本身正确,但只有在 `fw-type` 恰好为 `"Cloud"` 时才会被选中。support-list/soft-version 检查(`sub_12FCC`)是明文比对,没有签名兜底。

## English Description

> The TP-Link Archer AX11000 v1 upgrade verifier nvrammanager implements both check (sub_172BC) and upgrade (sub_17050) identically: it reads the fw-type string at file offset 0x14 and looks it up in the table off_302EC to select a verification method. The table contains a single entry: "Cloud" / mode 2 / RSA function sub_16F88. When fw-type is not "Cloud", the lookup misses and the MD5 channel is taken: the 16-byte digest at 0x04..0x14 is saved, that area is overwritten with a hard-coded magic value inside the binary (0x1E8AD, visible to the attacker), the MD5 is computed and compared to the saved value. The magic is not a secret, so an attacker can compute it. The RSA path is itself correct but is only selected when fw-type is exactly "Cloud". The support-list/soft-version check (sub_12FCC) is a plaintext comparison with no signature fallback. An attacker changes fw-type to any non-"Cloud" value, recomputes the MD5 with the magic rule and both nvrammanager -c and -u accept and write the image.

## QEMU 全系统仿真验证

在 QEMU 全系统仿真中(真实 rootfs、真实 `nvrammanager`),把官方固件 `.bin` 的 `fw-type` 从 `Cloud` 改为 `Xloud`、按魔数规则重算 MD5 摘要后,`nvrammanager -c` 打印 `md5 verify ok!` 并返回 0(MD5 通道,绕过 RSA):

![QEMU verification](../screenshots/qemu_uc-005.png)

## 关键代码(IDA 反编译)

`nvrammanager sub_172BC @ 0x172BC`——fw-type 查表分发,不命中进 MD5 通道:

![sub_172BC decompiled](../screenshots/ida_uc-005.png)

`sub_16F88 @ 0x16F88`——RSA 路径(仅 fw-type="Cloud" 时被选中):

![sub_16F88 decompiled](../screenshots/ida_uc-005_rsa.png)

## 影响与评分

认证后的验证器可被输入自身降级,任意镜像可写入 flash。研究者估算 CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H = **6.8**。

## 修复建议

1. 不要用输入字段选择验证器,所有 fw-type 都必须过 RSA;
2. 删除 MD5 兼容通道,或把它降级为预检查、RSA 始终强制执行;
3. 先验签再解析/信任 fw-type;移除硬编码魔数;
4. support-list/soft-version 纳入签名覆盖或独立签名清单。
