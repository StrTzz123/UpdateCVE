# Linksys EA3500 · 固件更新报告

[英文稿](linksys-ea3500-firmware-upgrade-download-tls.en.md)  ·  [VulDB 申报表](https://vuldb.com/vuln/add)  ·  UC-003  ·  中文工作稿

## 表单字段

| 字段 | 内容 |
| --- | --- |
| Vendor | Linksys |
| Product | EA3500 |
| Version or Commit | 1.1.40.162464 |
| Vulnerability Class | Improper Certificate Validation |

原稿分类为 CWE-295。各字段分别填写，类别栏只填类别名称。

## 中文正文

本节供核对。填表时使用英文稿的 Description 正文。

```text
Linksys EA3500 固件 1.1.40.162464 的 OTA 实现在 fwupd。JNAP StartFirmwareUpdate（sub_15400）调用 FwUpdChecker::check（sub_19CA0），后者用 SOAP/XML 向更新服务器查询，CA 路径是 /etc/certs/root。响应解析（sub_19A0C / sub_188A8）取出 UUID、Version、Revision、ReleaseDate、DownloadURI、Checksum，并检查 DownloadURI 的文件名是否含 .img。

下载阶段的 CURLOPT_SSL_VERIFYPEER=0 关闭了 TLS 证书校验。下载完成后，verify_linksys_header 只做两件事：从 FILE_LENGTH-256 读最后 256 字节，要求开头是 .LINKSYS.；再用 cksum 计算前 FILE_LENGTH-256 字节，和尾头字段比较。通过即刷写，失败即 ERROR: Verifying image。

fwupd 的导入表里没有 MD5/SHA 符号（imports_query 为空）；服务器响应里的 Checksum 被解析、打印、传进任务对象，但下载线程没有用它做本地校验。verify_linksys_header 里的 sign_type、signer 也只是被 cut 出来，从未参与判断。

结果是：攻击者只要能在下载连接上做中间人，就可以返回任意 .img，在末尾放一个 256 字节的 .LINKSYS. 尾头并自算 cksum；设备通过 verify_linksys_header 后刷写该镜像。由于 SSL_VERIFYPEER=0，HTTPS 也不提供保护；如果 DownloadURI 本身是 HTTP，连 TLS 都没有。

.SSA 网站的包是另一层东西：它是“内层旧格式镜像（尾头在 len-655）+ 外层 399 字节 Cisco/Viper 签名块”。把 399 字节去掉后，内层镜像的尾头正好在 len-256，magic 和 cksum 都能通过（E8B3A7CB）。但 OTA 代码检查的是 DownloadURI 里的 .img，设备实际下载/校验的不是这个 .SSA 包装；399 字节外层签名不在 OTA 调用链里，rootfs 里也没有解析它的组件。这一点解释了为什么把整个 .SSA 直接喂给 verify_linksys 会失败，而官方 OTA 仍能工作。

本报告不声称存在未登录的 Web 入口。攻击前提是能在设备与更新服务器之间拦截下载（同 LAN、DNS、上游路由，或更新 URL 使用 HTTP）。没有在设备上刷机，没有做动态 MITM 测试。

只对 fwupd、service_autofwup.sh 和 .SSA 容器做了静态分析和反编译,并在 QEMU 全系统仿真中复核:在设备真实 rootfs 上,对构造的非 Linksys 镜像执行真实 `verify_linksys_header` 返回 0(尾头 magic + cksum 自洽即被接受)。没有在实机刷写。更高版本没有对比。

评分只用研究员估算：CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H（8.1），前提是攻击者位于下载路径上。若只能从局域网拦截，改为 AV:A（7.5）。

修复：下载线程开启 CURLOPT_SSL_VERIFYPEER 和 CURLOPT_SSL_VERIFYHOST；对下载的 .img 做真正的签名校验（不是 cksum）；把服务器 Checksum 绑定到实际写入的字节；不要用 sign_type/signer 读取后不判断。

已联系厂商，截至本稿更新时尚未收到回复。公开之前请先与 Linksys PSIRT 协调。
```

## 提交前核对

- 原稿记载暂无 CVE 编号，且未向其他编号机构申请。勾选申请选项前请复核两项状态。
- 每次只提交一个问题。核对正文是否含有足够的证明材料，或在链接栏填写已获准公开且无需登录的披露地址。
- 链接栏可留空。请勿填写私人邮箱、内部仓库地址或其他不能公开的信息。
- 原稿中的代码摘录保留在内部附件。

---

## 内部附件

保留原始版本记录、证据和核对资料。请勿整段粘贴到网页。

不附带可安装的升级包。签名/公钥材料不放进报告。

### 原稿标题

Linksys EA3500 1.1.40.162464 CWE-295 Improper Certificate Validation

### 版本记录

厂商：Linksys
产品：EA3500
版本：1.1.40.162464

被测镜像：`FW_EA3500_1.1.40.162464_prod.SSA`（20,269,091 字节，md5 `1cad864b59db18fc39e3173cec8dde98`），来自厂商 zip `00362_FW_EA3500_1.1.40.162464_prod.zip`（19,560,830 字节，md5 `14279e52b66b4f36262a65fce2737011`）。只测了这一版。更早和更高的固件没有对比。

### 原稿中的摘录

随后 `FwUpdDownloader::perform`（`sub_1A288`）拼出本地完整路径，创建下载任务；`RealDownloadManager::addJob`（`sub_1BD0C`）经 `sub_1B804` 起线程 `start_routine`（`0x1B19C`）。线程里：

```c
curl_easy_setopt(handle, 64, 0);   // CURLOPT_SSL_VERIFYPEER = 0
curl_easy_setopt(handle, 13, 600); // timeout
...
curl_easy_perform(handle);         // 下载 DownloadURI
...
snprintf(cmd, "%s %s > /dev/null",
         "/etc/init.d/service_autofwup.sh verify_linksys", path);
system(cmd);
```

## 证据

被测固件：

```
FW_EA3500_1.1.40.162464_prod.SSA
  20,269,091 字节
  md5 1cad864b59db18fc39e3173cec8dde98
  sha256 06106e63e6a4ddc339a9eab0e3ff8aa9ee1795f590250ed7ca769d73d377bcdb
```

根文件系统：`.../FW_EA3500_1.1.40.162464_prod.SSA.extracted/290000/jffs2-root/`。`fwupd` 是 ARM，base `0x8000`。

调用链（`fwupd`）：

```text
StartFirmwareUpdate            sub_15400 @ 0x15400
  FwUpdChecker::check          sub_19CA0 @ 0x19CA0   SOAP, CA=/etc/certs/root
    parse response             sub_19A0C @ 0x19A0C
      extract fields           sub_188A8 @ 0x188A8   UUID/Version/Revision/DownloadURI/Checksum
        FwUpdDownloader::perform sub_1A288 @ 0x1A288
          RealDownloadManager::addJob sub_1BD0C @ 0x1BD0C
            state machine      sub_1B804 @ 0x1B804
              pthread start_routine @ 0x1B19C
                curl (SSL_VERIFYPEER=0)
                system("service_autofwup.sh verify_linksys <file>")
```

`start_routine` 的关键行：

```c
curl_easy_setopt(v4, 64, 0);          // CURLOPT_SSL_VERIFYPEER = 0
curl_easy_setopt(v4, 13, 600);
curl_easy_setopt(v4, 43, 0);
...
v11 = curl_easy_perform(v4);
...
snprintf(s, 0x100, "%s %s > /dev/null",
         "/etc/init.d/service_autofwup.sh verify_linksys",
         *((const char **)a1 + 1));
v15 = system(s);
```

`verify_linksys_header` 的关键行：

```sh
FILE_LENGTH=`stat -c%s "$1"`
IMAGE_LENTGH=`expr "$FILE_LENGTH" - 256`
dd if="$1" of="$LINKSYS_HDR" skip="$IMAGE_LENTGH" bs=1 count=256 > /dev/console
magic_string="`cat $LINKSYS_HDR | cut -b 1-9`"
img_cksum="`cat $LINKSYS_HDR | cut -b 33-40`"
sign_type="`cat $LINKSYS_HDR | cut -b 41`"
signer="`cat $LINKSYS_HDR | cut -b 42-48`"

if [ "$magic_string" != ".LINKSYS." ]; then exit 1; fi

crc1=`dd if="$1" bs="$IMAGE_LENTGH" count=1| cksum | cut -d' ' -f1`
hex_cksum=`printf "%08X" "$crc1"`
if [ "$img_cksum" != "$hex_cksum" ]; then exit 1; fi
```

`.SSA` 的布局与剥离测试：

```text
len = 20,269,091
.LINKSYS. 尾头 @ 20,268,436 = len-655
尾头 256B 结束 @ 20,268,692
399B 签名块 @ 20,268,692..len

去掉 399B 后：len' = 20,268,692
  len'-256 = 20,268,436 = 尾头起点
  magic = .LINKSYS.
  cksum([0,20,268,436)) = E8B3A7CB = 尾头字段
```

399B 块的 TLV：tag `0x0B` 长度 0x100（256 字节 RSA 签名），tag `0x03` 含 `CN=CiscoSystems;OU=Viper;O=CiscoSystems`，tag `0x05` 序列号 `53D6B568`。`fwupd` 和 rootfs 中没有解析该块的代码。

`fwupd` 导入表中没有 MD5/SHA/CRC 符号；`sub_188A8` 只把 `Checksum` 存进任务对象，`sub_1A288` 只打印 `checksum_ : %s`，`start_routine` 不使用它。

## 核对

1. 解 zip，确认 `FW_EA3500_1.1.40.162464_prod.SSA` 和 md5。
2. 在 `fwupd` 中确认 `start_routine @ 0x1B19C` 在 `curl_easy_perform` 前设置 `curl_easy_setopt(handle, 64, 0)`。
3. 确认 `start_routine` 调 `system("/etc/init.d/service_autofwup.sh verify_linksys <file>")`。
4. 在 `service_autofwup.sh` 中确认 `verify_linksys_header` 只检查 EOF-256 的 magic 和 cksum，`sign_type`/`signer` 未被使用。
5. 确认 `sub_188A8` 解析 `DownloadURI`/`Checksum` 并检查 `.img`；`fwupd` 导入表无 MD5/SHA。
6. 可选：去掉 `.SSA` 末尾 399B，确认内层镜像在 EOF-256 处 magic/cksum 通过，说明 399B 不在 OTA 路径。
