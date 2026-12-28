# TP-Link Archer AX11000 v1 — Firmware update report

[VulDB submission form](https://vuldb.com/vuln/add)  ·  [中文工作稿](tplink-archer-ax11000-fwtype-downgrade.zh.md)  ·  UC-005

## Form fields

| Field | Value |
| --- | --- |
| Vendor | TP-Link |
| Product | Archer AX11000 v1 |
| Version or Commit | 1.0.5 P2 (20200216 rel72186) |
| Vulnerability Class | Improper Verification of Cryptographic Signature |

The original report cites CWE-347. Enter the four values separately. Use only the class name in the vulnerability class field.

## Description

Copy only the plain text inside the block below after completing the checks in this document.

```text
The upgrade verifier on TP-Link Archer AX11000 v1 is nvrammanager. /sbin/sysupgrade runs nvrammanager -c $ARGV for the check and platform_do_upgrade runs nvrammanager -u $@ for the write. The two paths enter sub_172BC (check) and sub_17050 (upgrade), which have the same structure: they read the fw-type string at file offset 0x14, then look it up in table off_302EC to choose a verifier.

The table has one entry: "Cloud" / mode 2 / RSA function sub_16F88. If fw-type is not "Cloud", the lookup misses, dword_302E8 is set to 1, and the MD5 channel runs. The MD5 channel saves the 16-byte digest at 0x04..0x14, replaces that region with the hardcoded magic [literal omitted], and computes [literal omitted] for comparison with the saved value. The magic is in the binary and is not a secret; an attacker can compute it.

The RSA path itself is correct. sub_16F88 backs up and zeroes the 128-byte signature area at 0x130, computes MD5 over file[0x14:] into a 16-byte digest, and calls sub_1843C to verify it with the embedded RSA1 PUBLICKEYBLOB (base64 at 0x3021C, RSA-1024/e=65537, PKCS#1 v1.5). The official sample verifies locally. But this path is selected only when fw-type is exactly "Cloud".

An attacker changes fw-type:Cloud to any other value (for example fw-type:Xloud), zeroes the 128-byte signature area at 0x130, recomputes MD5 with the magic rule and writes the digest back to 0x04..0x14, keeps the support-list at 0x1014 valid for the target model, and both nvrammanager -c and -u take the MD5 channel and write the image. The sub_12FCC support-list/soft-version check is a plaintext comparison with no signature fallback.

This report does not claim a pre-authentication entry. The upload requires an authenticated Web/cloud session; the report only shows that the authenticated verifier can be downgraded by the input itself. No device was flashed.

Static analysis and decompilation covered nvrammanager, /sbin/sysupgrade, and lib/upgrade/platform.sh, the RSA signature on the official sample was reproduced locally, and the finding was additionally reproduced in QEMU full-system emulation: the real `nvrammanager -c` returns 0 for an image whose fw-type was changed to Xloud with the MD5 recomputed (it prints "md5 verify ok!" and takes the MD5 channel, bypassing RSA). Later firmware was not compared.

Researcher estimate, for scoring only: CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H (6.8), assuming the management interface is on the local network and the caller already has an administrator session.

Countermeasure: do not let the input select the verifier; require RSA for every fw-type value; remove the MD5 compatibility channel or demote it to a pre-check with RSA always enforced; verify before parsing or trusting fw-type; remove the hardcoded magic; cover support-list/soft-version by the signature or a separate signed manifest.

We contacted the vendor and have not yet received a response. Please coordinate with TP-Link PSIRT before publication.
```

## Before submission

- The draft records no assigned CVE and no previous request to another CNA. Recheck both before selecting Request a CVE.
- File one issue per submission. Verify that the description contains supporting evidence or provide an approved, publicly accessible disclosure link.
- The link field may be left blank when evidence is included. Keep personal contact details and private repository links out of the form.
- Some values are redacted in the description. Retain the redactions. Keep the appendix private.

---

## Internal appendix

Original version records and supporting material for internal review. Keep this appendix separate from the form text.

No installable upgrade package is included. RSA public-key material is omitted.

### Original report title

TP-Link Archer AX11000 v1 1.0.5 Build 20200216 Rel.72186 CWE-347 Improper Verification of Cryptographic Signature

### Version records

Vendor: TP-Link
Product: Archer AX11000 v1
Version: 1.0.5 P2 (20200216 rel72186)

Tested image: `ax11000v1-up-ver1-0-5-P2[20200216-rel72186]_sign_2020-02-17_09.05.56.bin` (41,292,224 bytes, md5 `bf12ce61a48394a2de4c4787511af4c9`), from the vendor zip `00245_Archer_AX11000_US__V1_200216.zip` (35,668,771 bytes, md5 `b81cc45978dae73b7d612e77f79d0b18`). Only this version was tested. Earlier and later firmware was not compared.

## Evidence

Tested firmware:

```
00245_Archer_AX11000_US__V1_200216.zip
  35,668,771 bytes
  md5 b81cc45978dae73b7d612e77f79d0b18
  sha256 ac584bd4c1f03ad095f461c11bcbefaebb21e0de1cf271b0fdfd279a2a6f773d

ax11000v1-up-ver1-0-5-P2[20200216-rel72186]_sign_2020-02-17_09.05.56.bin
  41,292,224 bytes
  md5 bf12ce61a48394a2de4c4787511af4c9
  sha256 49c1cdfc65fd3631e8b5d8d6a7f1cc9e91e4da2caf12a1a9720b1345c0d751f1
```

Container:

```
0x00  u32 BE file_len = 41,292,224
0x04  16-byte digest = 7ab3b132b3ffb2b5e74d0a0b71e5c44e
0x14  "fw-type:Cloud\n"
0x130 128-byte RSA-1024 signature (128/128 non-zero in the official sample)
0x1014 fwup-ptn segment table
```

Lookup table:

```text
off_302EC:
  .word 0x1E985   -> "Cloud"
  .word 2         -> mode
  .word 0x16F88   -> RSA wrapper
  .word 0         -> end
```

MD5 magic:

```text
0x1E8AD: 7a 2b 15 ed 9b 98 59 6d e5 04 ab 44 ac 2a 9f 4e
```

Dispatch and MD5 channel in `sub_17050` / `sub_172BC`:

```c
sscanf(file + 0x14, "fw-type:%[^\"\t\r\n]", name);

v12 = &off_302EC;
while (1) {
    if (*v12 == NULL) { dword_302E8 = 1; goto MD5; }
    if (strcmp(*v12, name) == 0) break;
    v12 += 3;
}
sub_17030(v12[1]);               // mode = 2 -> RSA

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

RSA path:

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

The PKCS#1 v1.5 comparison table in `sub_1843C` is at file `0xF100` (VA `0x1F100`), 16 bytes:

```
00 30 21 30 09 06 05 2B 0E 03 02 1A 05 00 04 14
```

The OID `2B 0E 03 02 1A` is **SHA-1** (1.3.14.3.2.26), not RIPEMD-160. The RSA implementation is correct; the issue is in control flow, not cryptography.

## Verification

1. Extract the zip and confirm the inner `.bin` and its md5.
2. In `nvrammanager`, confirm `sub_17050`/`sub_172BC` `sscanf` `fw-type` first, then look up `off_302EC`.
3. Confirm the table has only `"Cloud"`, mode=2, function pointer `0x16F88`.
4. Confirm a non-matching `fw-type` sets `dword_302E8=1` and enters the `sub_13530` MD5 channel.
5. Confirm the magic `7a2b15ed9b98596de504ab44ac2a9f4e` is at `0x1E8AD`.
6. Confirm `/sbin/sysupgrade` uses `-c` and `platform_do_upgrade` uses `-u`, and both call `nvrammanager` with the same dispatch structure.
