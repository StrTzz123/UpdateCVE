# TP-Link Archer AX11000 v1 · 固件更新报告

[英文稿](tplink-archer-ax11000-fwtype-downgrade.en.md)  ·  [VulDB 申报表](https://vuldb.com/vuln/add)  ·  UC-005  ·  中文工作稿

## 表单字段

| 字段 | 内容 |
| --- | --- |
| Vendor | TP-Link |
| Product | Archer AX11000 v1 |
| Version or Commit | 1.0.5 P2 (20200216 rel72186) |
| Vulnerability Class | Improper Verification of Cryptographic Signature |

原稿分类为 CWE-347。各字段分别填写，类别栏只填类别名称。

## 中文正文

本节供核对。填表时使用英文稿的 Description 正文。

```text
TP-Link Archer AX11000 v1 的升级验证器是 nvrammanager。/sbin/sysupgrade 用 nvrammanager -c $ARGV 做检查，platform_do_upgrade 用 nvrammanager -u $@ 做写入；两条路径最终分别进入 sub_172BC（检查）和 sub_17050（升级），两者结构相同，都先读文件 0x14 处的 fw-type 字符串，再查表 off_302EC 决定用哪套验证。

表里只有一项："Cloud" / mode 2 / RSA 函数 sub_16F88。如果 fw-type 不等于 "Cloud"，查表不命中，dword_302E8 被设为 1，进入 MD5 通道。MD5 通道先保存文件 0x04..0x14 的 16 字节摘要，把该区域覆盖成硬编码魔数 [已隐去常量值]，再计算 [已隐去常量值] 并与保存值比较。魔数就在二进制里，不是密钥，攻击者可以自己算。

RSA 路径本身是正确的：sub_16F88 备份并清零 0x130 的 128 字节签名区，对 file[0x14:] 做 MD5 得到 16 字节摘要，再交给 sub_1843C 用内嵌 RSA1 PUBLICKEYBLOB（base64 @0x3021C，RSA-1024/e=65537）做 PKCS#1 v1.5 校验。官方样本的签名可以本地复算通过。但这条路径只有在 fw-type 恰好等于 "Cloud" 时才会被选中。

攻击者把 fw-type:Cloud 改成任意非 "Cloud" 值（例如 fw-type:Xloud），清零 0x130 的签名区，按上面的魔数规则重算 MD5 并写回 0x04..0x14，保持 0x1014 的 support-list 为目标机型，即可让 nvrammanager -c 和 -u 都走 MD5 通道并写入 flash。sub_12FCC 的 support-list/soft-version 检查是明文比对，没有签名兜底。

本报告不声称存在未登录入口。上传需要已认证的 Web/云端会话；本报告只说明认证后的验证器可被输入自身降级。没有在设备上刷机。

只对 nvrammanager、/sbin/sysupgrade 和 lib/upgrade/platform.sh 做了静态分析和反编译，并对官方样本的 RSA 签名做了本地复算；并在 QEMU 全系统仿真中复核：对 fw-type 改为 Xloud、重算 MD5 的镜像执行真实 `nvrammanager -c` 返回 0（打印 "md5 verify ok!"，走 MD5 通道绕过 RSA）。更高版本没有对比。

评分只用研究员估算：CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H（6.8），前提是管理界面在局域网，且调用者已有管理员会话。

修复：不要用输入字段选择验证器；所有 fw-type 都必须过 RSA；删除 MD5 兼容通道，或把它降级为预检查、RSA 始终强制执行；先验签再解析/信任 fw-type；移除硬编码魔数；support-list/soft-version 纳入签名覆盖或独立签名清单。

已联系厂商，截至本稿更新时尚未收到回复。公开之前请先与 TP-Link PSIRT 协调。
```

## 提交前核对

- 原稿记载暂无 CVE 编号，且未向其他编号机构申请。勾选申请选项前请复核两项状态。
- 每次只提交一个问题。核对正文是否含有足够的证明材料，或在链接栏填写已获准公开且无需登录的披露地址。
- 链接栏可留空。请勿填写私人邮箱、内部仓库地址或其他不能公开的信息。
- 正文已隐去部分原始值。请保留脱敏标记，内部附件请勿公开。

---

## 内部附件

保留原始版本记录、证据和核对资料。请勿整段粘贴到网页。

不附带可安装的升级包。RSA 公钥材料不放进报告。

### 原稿标题

TP-Link Archer AX11000 v1 1.0.5 Build 20200216 Rel.72186 CWE-347 Improper Verification of Cryptographic Signature

### 版本记录

厂商：TP-Link
产品：Archer AX11000 v1
版本：1.0.5 P2 (20200216 rel72186)

被测镜像：`ax11000v1-up-ver1-0-5-P2[20200216-rel72186]_sign_2020-02-17_09.05.56.bin`（41,292,224 字节，md5 `bf12ce61a48394a2de4c4787511af4c9`），来自厂商 zip `00245_Archer_AX11000_US__V1_200216.zip`（35,668,771 字节，md5 `b81cc45978dae73b7d612e77f79d0b18`）。只测了这一版。更早和更高的固件没有对比。

## 证据

被测固件：

```
00245_Archer_AX11000_US__V1_200216.zip
  35,668,771 字节
  md5 b81cc45978dae73b7d612e77f79d0b18
  sha256 ac584bd4c1f03ad095f461c11bcbefaebb21e0de1cf271b0fdfd279a2a6f773d

ax11000v1-up-ver1-0-5-P2[20200216-rel72186]_sign_2020-02-17_09.05.56.bin
  41,292,224 字节
  md5 bf12ce61a48394a2de4c4787511af4c9
  sha256 49c1cdfc65fd3631e8b5d8d6a7f1cc9e91e4da2caf12a1a9720b1345c0d751f1
```

容器：

```
0x00  u32 BE file_len = 41,292,224
0x04  16B 摘要域 = 7ab3b132b3ffb2b5e74d0a0b71e5c44e
0x14  "fw-type:Cloud\n"
0x130 128B RSA-1024 签名区（官方样本非零 128/128）
0x1014 fwup-ptn 分段表
```

查表：

```text
off_302EC:
  .word 0x1E985   → "Cloud"
  .word 2         → mode
  .word 0x16F88   → RSA wrapper
  .word 0         → 结束
```

MD5 魔数：

```text
0x1E8AD: 7a 2b 15 ed 9b 98 59 6d e5 04 ab 44 ac 2a 9f 4e
```

`sub_17050` / `sub_172BC` 的分发与 MD5 通道：

```c
sscanf(file + 0x14, "fw-type:%[^\"\t\r\n]", name);

v12 = &off_302EC;
while (1) {
    if (*v12 == NULL) { dword_302E8 = 1; goto MD5; }
    if (strcmp(*v12, name) == 0) break;
    v12 += 3;
}
sub_17030(v12[1]);               // mode = 2 → RSA

MD5:
if (dword_302E8 == 1) {
    memcpy(saved, file + 4, 16);
    memcpy(file + 4, magic_1E8AD, 16);
    ok = sub_13530(saved, file + 4, len - 4);  // MD5(file[4:len]) == saved
    memcpy(file + 4, saved, 16);
    if (!ok) { "md5 verify error!"; return 18005; }
} else {
    if (v12[2](file, len) == 0) { "Verify error!"; return 18005; }
}
```

RSA 路径：

```c
bool sub_16F88(int file, int len)
{
    memcpy(sig, file + 0x130, 0x80);
    memset(file + 0x130, 0, 0x80);
    sub_134F0(digest16, file + 0x14, len - 0x14);  // MD5(file[0x14:])
    v6 = sub_1843C(pubkey_b64@0x3021C, digest16, sig);
    memcpy(file + 0x130, sig, 0x80);
    return v6;
}
```

`sub_1843C` 的 PKCS#1 v1.5 比较表在文件 `0xF100`（VA `0x1F100`），16 字节为：

```
00 30 21 30 09 06 05 2B 0E 03 02 1A 05 00 04 14
```

其中 OID `2B 0E 03 02 1A` 是 **SHA-1**（1.3.14.3.2.26），不是 RIPEMD-160。RSA 实现本身正确；本报告的问题在控制流，不在密码学。

## 核对

1. 解 zip，确认内层 `.bin` 和 md5。
2. 在 `nvrammanager` 中确认 `sub_17050`/`sub_172BC` 先 `sscanf` `fw-type`，再查 `off_302EC`。
3. 确认表中只有 `"Cloud"` 一项，mode=2，函数指针 `0x16F88`。
4. 确认 `fw-type` 不匹配时 `dword_302E8=1`，进入 `sub_13530` 的 MD5 通道。
5. 确认魔数 `7a2b15ed9b98596de504ab44ac2a9f4e` 在 `0x1E8AD`。
6. 确认 `/sbin/sysupgrade` 的 `-c` 和 `platform_do_upgrade` 的 `-u` 都调用 `nvrammanager`，且两套函数结构相同。
