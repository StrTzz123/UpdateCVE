# UC-003 · Linksys EA3500 — OTA 下载校验可被自算镜像绕过

## 元数据

| 字段 | 内容 |
| --- | --- |
| Vendor | Linksys |
| Product | EA3500 |
| Version | 1.1.40.162464 |
| Vulnerability Class | CWE-295 Improper Certificate Validation |

## 漏洞概述

OTA 实现在 `fwupd`。下载线程(`start_routine @ 0x1B19C`)设置 `CURLOPT_SSL_VERIFYPEER = 0`,**关闭了 TLS 证书校验**。下载完成后只调用 `verify_linksys_header`(`service_autofwup.sh`):它只做两件事——末 256 字节以 `.LINKSYS.` 开头、前 `len-256` 字节的 POSIX `cksum` 与尾头字段一致。`sign_type`、`signer` 字段被读出但**从未参与判断**;服务器响应的 `Checksum` 也没有参与本地校验。通过即刷写。攻击者只要在下载路径上做中间人,就可以返回任意 `.img`(自算尾头 magic + cksum),设备照常刷写。

## English Description

> Linksys EA3500 firmware 1.1.40.162464 implements OTA in fwupd. The download thread (start_routine @ 0x1B19C) sets CURLOPT_SSL_VERIFYPEER = 0, disabling TLS certificate verification. After the download, only verify_linksys_header (service_autofwup.sh) runs, which checks exactly two things: the last 256 bytes start with ".LINKSYS." and the POSIX cksum of the first len-256 bytes matches a field in that trailer. The sign_type and signer fields are read but never compared, and the Checksum from the server response is never used for local verification. If it passes, the image is flashed. An attacker who can intercept the download path can therefore return an arbitrary .img with a self-computed trailer (magic + cksum) and the device flashes it.

## QEMU 全系统仿真验证

在 QEMU 全系统仿真中(真实 rootfs、真实 `verify_linksys_header` 脚本),对构造的非 Linksys 镜像(自算 `.LINKSYS.` 尾头 + cksum)执行真实校验,返回 0(接受):

![QEMU verification](../screenshots/qemu_uc-003.png)

## 关键代码(IDA 反编译)

`fwupd start_routine @ 0x1B19C` 第 69 行:`curl_easy_setopt(v4, 64, 0)` = `CURLOPT_SSL_VERIFYPEER = 0`:

![start_routine decompiled](../screenshots/ida_uc-003.png)

## 影响与评分

下载路径被 MITM 后可刷任意镜像。研究者估算 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H = **8.1**(攻击者位于下载路径上;仅局域网拦截时为 AV:A = 7.5)。

## 修复建议

1. 下载线程开启 `CURLOPT_SSL_VERIFYPEER` 与 `CURLOPT_SSL_VERIFYHOST`;
2. 对下载的 `.img` 做真正的签名校验(而不是 cksum);
3. 把服务器 `Checksum` 绑定到实际写入的字节;
4. `sign_type`/`signer` 读出后必须参与判断,否则删除。
