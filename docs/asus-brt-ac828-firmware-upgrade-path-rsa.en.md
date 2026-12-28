# ASUS BRT-AC828 — Firmware update report

[VulDB submission form](https://vuldb.com/vuln/add)  ·  [中文工作稿](asus-brt-ac828-firmware-upgrade-path-rsa.zh.md)  ·  UC-001

## Form fields

| Field | Value |
| --- | --- |
| Vendor | ASUS |
| Product | BRT-AC828 |
| Version or Commit | 3.0.0.4.382_70348-gb917269 |
| Vulnerability Class | Improper Verification of Cryptographic Signature |

The original report cites CWE-347. Enter the four values separately. Use only the class name in the vulnerability class field.

## Description

Copy only the plain text inside the block below after completing the checks in this document.

```text
ASUS BRT-AC828 firmware 3.0.0.4.382_70348-gb917269 has two firmware write paths. OTA (webs_upgrade.sh) runs firmware_check and rsasign_check before writing; only when both return 1 does it call rc rc_service restart_upgrade. Manual Web upload goes through httpd function sub_2881C, which performs only a 64-byte uImage header check and a whole-image CRC32, then calls notify_rc("start_upgrade") and enters the same rc write path. The manual path does not call rsasign_check.

sub_2881C writes the multipart name="file" body to /tmp/linux.trx with fopen(..., "a+") (append, no truncation). When 64 bytes have accumulated it calls check_imageheader; after the upload it calls check_imagefile (checkcrc in libshared.so).

check_imageheader is at libshared.so:0x3A884. It requires the uImage magic 0x27051956, copies the 64-byte header, zeroes the hcrc field and computes CRC32 over the 64 bytes, and compares that with the hcrc field. It then requires the productid string at +0x24 to equal nvram productid, and takes the length from +0x0C plus 64. The call site treats a non-zero return as success.

checkcrc is at 0x3AB48. It calls check_imageheader, then check_trx for the TRX structure, then computes CRC32 over [64, 64+len) and compares it with the field at +0x18. It returns 0 on success.

On success sub_2B64C calls sub_40F90("start", ...). sub_40F90 builds start_upgrade with snprintf("%s_upgrade", ...), calls notify_rc, and sets nvram fwpath=1. The rc start_upgrade branch writes /tmp/linux.trx to flash. The rc binary contains a separate rsasign_check service, sub_338D8 (it calls sub_33510 for verification and sets nvram rsasign_check), but that service is dispatched only from the service table at 0x95804; the manual start_upgrade branch does not call sub_338D8 or sub_33510.

The result: the device has RSA-2048 verification, but the manual upload path's checks establish only integrity (CRC32), model (productid), and container structure (TRX). They do not establish that the image was signed by ASUS. Anyone who can reach this upload handler (with an administrator session) can compute the 64-byte header CRC, productid, and payload CRC and write an arbitrary kernel/rootfs.

This report does not claim a pre-authentication remote entry. The upload handler is available with an administrator session. Whether CSRF, session hijacking, XSS, or another httpd bug can reach it was not tested dynamically. No device was flashed.

00009 (RT-AC1200 V2, MIPS) has a structurally identical httpd sub_420BF0, but this report uses 00001 as the test sample only and does not mark 00009 or other models affected from it.

Researcher estimate, for scoring only: CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H (6.8), assuming the management interface is on the local network and the caller already has an administrator session. If the upload entry is reachable without login, change PR and AV.

Static analysis and decompilation covered httpd, libshared.so, rc, and webs_upgrade.sh only, and the finding was additionally reproduced in QEMU full-system emulation: on the device's real rootfs, a crafted TRX image (empty productid, modified payload, hcrc and payload CRC32 recomputed with the public format) passes the real /sbin/firmware_check (header and full-image CRC checks; no "Bad Data CRC" after "Verifying Checksum"), while a control with a stale payload CRC is rejected with "Bad Data CRC". The check involves no RSA. No device was flashed. Later firmware was not compared.

Countermeasure: move rsasign_check before rc start_upgrade / mtd-write and share it across all entry points; keep the same file descriptor or bind a hash to the file that is written; change the /tmp/linux.trx a+ open to a truncating mode; do not carry "verified" in an nvram flag.

We contacted the vendor and have not yet received a response. Please coordinate with ASUS PSIRT before publication.
```

## Before submission

- The draft records no assigned CVE and no previous request to another CNA. Recheck both before selecting Request a CVE.
- File one issue per submission. Verify that the description contains supporting evidence or provide an approved, publicly accessible disclosure link.
- The link field may be left blank when evidence is included. Keep personal contact details and private repository links out of the form.

---

## Internal appendix

Original version records and supporting material for internal review. Keep this appendix separate from the form text.

No installable upgrade package is included. The RSA public key material is omitted.

### Original report title

ASUS BRT-AC828 3.0.0.4.382_70348 CWE-347 Improper Verification of Cryptographic Signature

### Version records

Vendor: ASUS
Product: BRT-AC828
Version: 3.0.0.4.382_70348-gb917269

Tested image: `BRT-AC828_3.0.0.4_382_70348-gb917269.trx` (45,463,389 bytes, md5 `84b401c177f890794287a47fc181d917`), extracted from the vendor zip `FW_BRT_AC828_300438270348.zip` (md5 `74bee1061617e2b29ea8098018658e3c`). Only this version was tested. Earlier and later firmware was not compared.

## Evidence

Tested firmware:

```
firmware/ASUS_BRT-AC828_3.0.0.4.382_70348.zip
  md5 74bee1061617e2b29ea8098018658e3c
  sha256 fa0545aab27413577120b69f124f1388cd831d28ea9ae434bf8e1c917a4e3e5d

BRT-AC828_3.0.0.4_382_70348-gb917269.trx
  45,463,389 bytes
  md5 84b401c177f890794287a47fc181d917
```

Root filesystem: `unpacked/asus/00001_FW_BRT_AC828_300438270348/.../squashfs-root/`. `httpd` is ARM, base `0x8000`; `libshared.so` base is `0`; `rc` is ARM, base `0x8000`.

Key path in `httpd sub_2881C @ 0x2881C`:

```c
v18 = "/tmp/linux.trx";
...
v27 = fopen(filename, "a+");          // append, no truncation
...
v36 = fread(&v44[v30], 1, v35, a2);
if (v31 == 0) {
    v37 = v36 + v30;
    if (v37 > 63) {                   // 64 bytes accumulated
        if (check_imageheader(v44, &v48) == 0)
            goto LABEL_57;            // failure
        v30 = 0; v31 = 1;
    }
}
fwrite(v44, 1, v37, v27);
...
dword_99C5C = check_imagefile(filename);   // the only whole-image check
```

`libshared.so check_imageheader @ 0x3A884`:

```c
if (bswap32(*(u32 *)a1) == 0x27051956) {        // uImage magic
    memcpy(v19, a1, 64);
    v19[1] = 0;                                  // zero hcrc
    v16 = crc_calc(0, v19, 64);                  // CRC32 over 64 bytes
    if (v16 == bswap32(((u32 *)a1)[1])) {        // hcrc
        const char *pid = nvram_get("productid");
        if (!pid) pid = "";
        if (strcmp(a1 + 36, pid) == 0) {         // +0x24
            *a2 = bswap32(((u32 *)a1)[3]) + 64;  // +0x0C + 64
        }
    }
}
```

`libshared.so checkcrc @ 0x3AB48`:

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
return 0;                                        // 0 = success
```

`httpd sub_2B64C` and `sub_40F90`:

```c
if (dword_99C5C != 0) {
    // UpdateError.asp
} else {
    sub_2B514(v3, "Updating.asp");
    sub_40F90("start", autoreboot, reset, 60);   // enter flashing
}
```

```c
snprintf(cmd, sizeof(cmd), "%s_upgrade", a1);   // "start_upgrade"
notify_rc(cmd);
nvram_set("fwpath", "1");
```

OTA contrast in `webs_upgrade.sh`:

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

Verification service in `rc`:

```c
int sub_338D8(int a1, int a2)          // service name rsasign_check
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

Cross-references to `sub_338D8` come only from the service table at `0x95804`; code references to `sub_33510` come only from `sub_337D0`, `sub_33854`, and `sub_338D8`, none of which is in the `start_upgrade` flashing branch.

## Verification

1. Extract the zip and confirm `BRT-AC828_3.0.0.4_382_70348-gb917269.trx` and the version string.
2. In `httpd`, confirm `sub_2881C` opens `/tmp/linux.trx` with `a+`, calls `check_imageheader` after 64 bytes, calls `check_imagefile` at the end, and contains no `rsasign` call.
3. In `libshared.so`, confirm `check_imageheader @ 0x3A884` checks only magic, 64-byte hcrc, productid, and length.
4. Confirm `checkcrc @ 0x3AB48` checks only the header, TRX, and payload CRC32 and returns 0 on success.
5. In `webs_upgrade.sh`, confirm the OTA dual condition `firmware_check` + `rsasign_check`.
6. In `rc`, confirm the `rsasign_check` service is dispatched only from the service table and is not called by the manual `start_upgrade` branch.
