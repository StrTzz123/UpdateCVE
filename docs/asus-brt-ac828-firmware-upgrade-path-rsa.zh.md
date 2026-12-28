# ASUS BRT-AC828 · 固件更新报告

[英文稿](asus-brt-ac828-firmware-upgrade-path-rsa.en.md)  ·  [VulDB 申报表](https://vuldb.com/vuln/add)  ·  UC-001  ·  中文工作稿

## 表单字段

| 字段 | 内容 |
| --- | --- |
| Vendor | ASUS |
| Product | BRT-AC828 |
| Version or Commit | 3.0.0.4.382_70348-gb917269 |
| Vulnerability Class | Improper Verification of Cryptographic Signature |

原稿分类为 CWE-347。各字段分别填写，类别栏只填类别名称。

## 中文正文

本节供核对。填表时使用英文稿的 Description 正文。

```text
ASUS BRT-AC828 固件 3.0.0.4.382_70348-gb917269 有两条固件写入路径。OTA（webs_upgrade.sh）在写入前执行 firmware_check 和 rsasign_check，两者都返回 1 才调用 rc rc_service restart_upgrade。Web 手动上传走 httpd 的 sub_2881C，只做 64 字节 uImage 头检查和整包 CRC32，然后调用 notify_rc("start_upgrade") 进入同一个 rc 写入路径。手动路径没有调用 rsasign_check。

sub_2881C 把 multipart 的 name="file" 内容写入 /tmp/linux.trx，打开模式是 a+（追加，不截断）。累计到 64 字节时调用 check_imageheader，上传结束后调用 check_imagefile（libshared.so 的 checkcrc）。

check_imageheader 位于 libshared.so 的 0x3A884：要求 uImage magic 0x27051956，复制 64 字节头、把 hcrc 字段清零后算 CRC32，与头中 hcrc 比较；再要求头内 +0x24 的 productid 字符串等于 nvram productid；长度取头内 +0x0C 加 64。调用点以非零表示通过。

checkcrc 位于 0x3AB48：先调用 check_imageheader，再调用 check_trx 检查 TRX 结构，然后对 [64, 64+len) 算 CRC32，与头内 +0x18 比较。返回 0 表示通过。

通过后 sub_2B64C 调用 sub_40F90("start", ...)。sub_40F90 用 snprintf("%s_upgrade", ...) 组成 start_upgrade，调用 notify_rc，并设置 nvram fwpath=1。rc 的 start_upgrade 分支把 /tmp/linux.trx 写到 flash。rc 二进制里有独立的 rsasign_check 服务 sub_338D8（它调用 sub_33510 做验签并设置 nvram rsasign_check），但该服务只由服务表 0x95804 分发；手动上传进入的 start_upgrade 分支没有调用 sub_338D8/sub_33510。

结果是：设备具备 RSA-2048 验签能力，但手动上传路径的“验证”只建立完整性（CRC32）、机型（productid）和容器结构（TRX）；它不建立“镜像由 ASUS 签名”。攻击者只要能触发这个上传处理（管理员会话），就可以自算 64B 头 CRC、productid 和 payload CRC，写入任意 kernel/rootfs。

本报告不声称存在未登录的远程入口。上传处理在管理员会话下可用；CSRF、会话劫持、XSS 或其他 httpd 漏洞是否能触达没有做动态测试。也没有在设备上刷机。

00009（RT-AC1200 V2，MIPS）的 httpd sub_420BF0 与 00001 结构相同，但本报告只把 00001 作为测试样本，不据此把 00009 或其他型号列为受影响。

评分只用研究员估算：CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H（6.8）。前提是管理界面在局域网，并且调用者已有管理员会话。若上传入口能未登录触达，再改 PR 和 AV。

只对 httpd、libshared.so、rc 和 webs_upgrade.sh 做了静态分析和反编译,并在 QEMU 全系统仿真中复核:在设备真实 rootfs 上,对构造的 TRX 镜像(productid 置空、payload 改动、hcrc 与 payload CRC32 按公开格式重算)执行真实 /sbin/firmware_check,头校验与整包 CRC 均通过(输出 "Verifying Checksum" 后无 "Bad Data CRC");坏 CRC 的对照被 "Bad Data CRC" 拒绝。整个检查不含 RSA。没有在实机刷写。更高版本没有对比。

修复：把 rsasign_check 移到 rc start_upgrade / mtd-write 之前，所有入口共用；验证后保持同一个文件描述符或把 hash 绑定到待写文件；把 /tmp/linux.trx 的 a+ 改为截断模式；不要用 nvram 标志传递“已验证”。

已联系厂商，截至本稿更新时尚未收到回复。公开之前请先与 ASUS PSIRT 协调。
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

ASUS BRT-AC828 3.0.0.4.382_70348 CWE-347 Improper Verification of Cryptographic Signature

### 版本记录

厂商：ASUS
产品：BRT-AC828
版本：3.0.0.4.382_70348-gb917269

被测镜像：`BRT-AC828_3.0.0.4_382_70348-gb917269.trx`（45,463,389 字节，md5 `84b401c177f890794287a47fc181d917`），由厂商 zip `FW_BRT_AC828_300438270348.zip`（md5 `74bee1061617e2b29ea8098018658e3c`）解出。只测了这一版。更早和更高的固件没有对比。

## 证据

被测固件：

```
firmware/ASUS_BRT-AC828_3.0.0.4.382_70348.zip
  md5 74bee1061617e2b29ea8098018658e3c
  sha256 fa0545aab27413577120b69f124f1388cd831d28ea9ae434bf8e1c917a4e3e5d

BRT-AC828_3.0.0.4_382_70348-gb917269.trx
  45,463,389 字节
  md5 84b401c177f890794287a47fc181d917
```

根文件系统：`unpacked/asus/00001_FW_BRT_AC828_300438270348/.../squashfs-root/`。`httpd` 是 ARM，base `0x8000`；`libshared.so` 的 base 是 `0`；`rc` 是 ARM，base `0x8000`。

`httpd sub_2881C @ 0x2881C` 的关键路径：

```c
v18 = "/tmp/linux.trx";
...
v27 = fopen(filename, "a+");          // 追加，不截断
...
v36 = fread(&v44[v30], 1, v35, a2);
if (v31 == 0) {
    v37 = v36 + v30;
    if (v37 > 63) {                   // 累计到 64B
        if (check_imageheader(v44, &v48) == 0)
            goto LABEL_57;            // 失败
        v30 = 0; v31 = 1;
    }
}
fwrite(v44, 1, v37, v27);
...
dword_99C5C = check_imagefile(filename);   // 唯一的整包检查
```

`libshared.so check_imageheader @ 0x3A884`：

```c
if (bswap32(*(u32 *)a1) == 0x27051956) {        // uImage magic
    memcpy(v19, a1, 64);
    v19[1] = 0;                                  // 清零 hcrc
    v16 = crc_calc(0, v19, 64);                  // CRC32 over 64B
    if (v16 == bswap32(((u32 *)a1)[1])) {        // hcrc
        const char *pid = nvram_get("productid");
        if (!pid) pid = "";
        if (strcmp(a1 + 36, pid) == 0) {         // +0x24
            *a2 = bswap32(((u32 *)a1)[3]) + 64;  // +0x0C + 64
        }
    }
}
```

`libshared.so checkcrc @ 0x3AB48`：

```c
check_imageheader(buf, &len);
if (!ok) { printf("Check image heaer fail !!!\n"); return -1; }

if (check_trx(buf) == 0) { printf("check trx fail!!\n"); return 2; }
if (buf.st_size < len + 64) { ... return -1; }

printf("Verifying Checksum ... ");
if (crc_calc(0, buf + 64, len) != bswap32(*(u32 *)(buf + 24))) {
    printf("Bad Data CRC\n");
    return -1;
}
return 0;                                        // 0 = 通过
```

`httpd sub_2B64C` 与 `sub_40F90`：

```c
if (dword_99C5C != 0) {
    // UpdateError.asp
} else {
    sub_2B514(v3, "Updating.asp");
    sub_40F90("start", autoreboot, reset, 60);   // 进入刷写
}
```

```c
snprintf(cmd, sizeof(cmd), "%s_upgrade", a1);   // "start_upgrade"
notify_rc(cmd);
nvram_set("fwpath", "1");
```

`webs_upgrade.sh` 的 OTA 对照：

```sh
nvram set firmware_check=0
firmware_check $firmware_path
nvram set rsasign_check=0
rsasign_check $firmware_path

firmware_check_ret=`nvram get firmware_check`
rsasign_check_ret=`nvram get rsasign_check`

if [ "$firmware_check_ret" == "1" ] && [ "$rsasign_check_ret" == "1" ]; then
    /sbin/ejusb -1 0
    nvram set fwpath=2
    nvram commit
    rc rc_service restart_upgrade
else
    rm -f $firmware_path
fi
```

`rc` 里的验签服务：

```c
int sub_338D8(int a1, int a2)          // 服务名 rsasign_check
{
    if (a1 != 2)
        return -1;
    cprintf("rsa fw: %s\n", *(const char **)(a2 + 4));
    if (sub_33510(*(const char **)(a2 + 4)) != 0) {
        cprintf("rsasign check FW OK\n");
        nvram_set("rsasign_check", "1");
    } else {
        cprintf("rsasign check FW Fail\n");
        nvram_set("rsasign_check", "0");
    }
    return 0;
}
```

`sub_338D8` 的交叉引用只有服务表 `0x95804`；`sub_33510` 的代码引用只有 `sub_337D0`、`sub_33854`、`sub_338D8`，都不在 `start_upgrade` 的刷写分支里。

## 核对

1. 解 zip，确认 `BRT-AC828_3.0.0.4_382_70348-gb917269.trx` 和版本字符串。
2. 在 `httpd` 里确认 `sub_2881C` 打开 `/tmp/linux.trx` 用 `a+`，64 字节后调用 `check_imageheader`，上传结束调用 `check_imagefile`，并且整个函数没有 `rsasign` 调用。
3. 在 `libshared.so` 里确认 `check_imageheader @ 0x3A884` 只检查 magic、64B hcrc、productid、长度。
4. 确认 `checkcrc @ 0x3AB48` 只检查 header、TRX、payload CRC32，返回 0 通过。
5. 在 `webs_upgrade.sh` 里确认 OTA 的 `firmware_check` + `rsasign_check` 双条件。
6. 在 `rc` 里确认 `rsasign_check` 服务只由服务表分发，手动 `start_upgrade` 分支没有调用它。
