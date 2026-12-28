# TP-Link TL-IPC42A-4 · 固件更新报告

[英文稿](tplink-tl-ipc42a-4-firmware-upgrade-rsa.en.md)  ·  [VulDB 申报表](https://vuldb.com/vuln/add)  ·  UC-006  ·  中文工作稿

## 表单字段

| 字段 | 内容 |
| --- | --- |
| Vendor | TP-Link |
| Product | TL-IPC42A-4 |
| Version or Commit | 1.0.16 Build 211227 Rel.60441n |
| Vulnerability Class | Improper Verification of Cryptographic Signature |

原稿分类为 CWE-347。各字段分别填写，类别栏只填类别名称。

## 中文正文

本节供核对。填表时使用英文稿的 Description 正文。

```text
TP-Link TL-IPC42A-4 固件 1.0.16 Build 211227 Rel.60441n（镜像里还有字符串 TL-IPC42A-4_6.0）的 sbin/slpupgrade，只在设备语言是字符串 CN 时对升级镜像做 RSA。语言是其他值时，这次 RSA 调用被跳过，程序仍然写入镜像。

sub_10BB0 读取语言、vendor_id 和 zone_code。语言与 CN 的 strcmp 不为 0 时，执行流跳过 rsaVerifySignByBase64EncodePublicKeyBlob。语言是 CN 时，128 字节签名槽在做 MD5 前被清零，然后做 RSA。RSA 失败会在任何刷写之前返回。非 CN 路径仍会做后面的身份比较，然后进入写入。写入使用 /dev/slp_flash_chrdev 上的 ioctl 0x4001DF06。用户态不传长度，长度由驱动读取。同一函数在 bootloader 或 kernel/romfs 的哈希与 flash 上现有内容一致时，可以不重写那一段。这个比较不是 RSA。

这份根文件系统里的 shell 脚本没有调用 slpupgrade。它是升级实现本身。本报告不声称存在未登录的远程入口。CN 路径是另一件事：RSA 失败不会写。这次投稿只包括非 CN 时跳过 RSA。

同一文件里还有字符串 TL-IPC42AN-4_1.0、TL-IPC42C-4_4.0、TL-IPC42CE-4_3.0。这些型号没有单独解包。不要仅凭这份样本把它们标成受影响。

评分只用研究员估算：CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H（6.8）。前提是管理界面在局域网，并且调用者已经能够执行 slpupgrade。如果后来确定了调用者的权限，再改 PR。

只对 sbin/slpupgrade 做了静态分析和反编译。没有刷机。更高版本没有对比。

修复：不论语言都做 RSA，失败时在 ioctl 之前返回。

已联系厂商，截至本稿更新时尚未收到回复。公开之前请先与 TP-Link 协调。
```

## 提交前核对

- 原稿记载暂无 CVE 编号，且未向其他编号机构申请。勾选申请选项前请复核两项状态。
- 每次只提交一个问题。核对正文是否含有足够的证明材料，或在链接栏填写已获准公开且无需登录的披露地址。
- 链接栏可留空。请勿填写私人邮箱、内部仓库地址或其他不能公开的信息。

---

## 内部附件

保留原始版本记录、证据和核对资料。请勿整段粘贴到网页。

不附带可安装的升级包。RSA 公钥材料不放进报告。

### 原稿标题

TP-Link TL-IPC42A-4 1.0.16 Build 211227 Rel.60441n CWE-347 Improper Verification of Cryptographic Signature

### 版本记录

厂商：TP-Link
产品：TL-IPC42A-4
版本：1.0.16 Build 211227 Rel.60441n

被测镜像里还有型号字符串 `TL-IPC42A-4_6.0`。它不另算一个固件版本。只测了 `1.0.16 Build 211227 Rel.60441n`。更早和更高的固件没有对比。

## 证据

`sbin/slpupgrade` 里按出现顺序有这些字符串：`vendor_id`、`zone_code`、`language`、`CN`、`RSA signiture check failed`、`firmware RSA signiture check OK`、`rsaVerifySignByBase64EncodePublicKeyBlob`、`MD5_Init`、`MD5_Update`、`MD5_Final`。

`sub_10BB0` 的控制流，来自反编译：

```text
读取 language、vendor_id、zone_code
若 language 不是 "CN"：
    跳过 rsaVerifySignByBase64EncodePublicKeyBlob
否则：
    把 128 字节签名槽清零后对映射进来的镜像做 MD5
    做 RSA
    失败：记下 RSA 错误并返回，不写 flash
身份比较（HwID、vendor、zone、固件 id）
然后经 ioctl 0x4001DF06 写 /dev/slp_flash_chrdev
```

二进制里的公钥不放在这里。

## 核对

1. 在 `TP-LINK_TL-IPC42A-4.bin` 里确认字符串 `1.0.16 Build 211227 Rel.60441n` 和 `TL-IPC42A-4_6.0`。
2. 在 `sbin/slpupgrade` 里确认字符串 `language`、`CN`、`rsaVerifySignByBase64EncodePublicKeyBlob`、`RSA signiture check failed`。
3. 在 `sub_10BB0` 里确认语言与 `CN` 的比较会跳过 RSA 调用，并确认 RSA 失败的路径在 ioctl 之前返回。
4. 确认非 CN 路径在身份比较之后仍然到达 ioctl。
5. 这份根文件系统的 shell 脚本没有引用 `slpupgrade`。调用者没有找到。
