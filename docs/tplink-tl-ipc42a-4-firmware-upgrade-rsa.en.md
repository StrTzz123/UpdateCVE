# TP-Link TL-IPC42A-4 — Firmware update report

[VulDB submission form](https://vuldb.com/vuln/add)  ·  [中文工作稿](tplink-tl-ipc42a-4-firmware-upgrade-rsa.zh.md)  ·  UC-006

## Form fields

| Field | Value |
| --- | --- |
| Vendor | TP-Link |
| Product | TL-IPC42A-4 |
| Version or Commit | 1.0.16 Build 211227 Rel.60441n |
| Vulnerability Class | Improper Verification of Cryptographic Signature |

The original report cites CWE-347. Enter the four values separately. Use only the class name in the vulnerability class field.

## Description

Copy only the plain text inside the block below after completing the checks in this document.

```text
In TP-Link TL-IPC42A-4 firmware 1.0.16 Build 211227 Rel.60441n (image string TL-IPC42A-4_6.0), sbin/slpupgrade verifies an RSA signature over the upgrade image only when the device language is the string CN. When the language is any other value, that RSA call is skipped and the program still writes the image.

sub_10BB0 reads the language, vendor_id, and zone_code. If strcmp of the language with CN is not 0, execution jumps past rsaVerifySignByBase64EncodePublicKeyBlob. On the CN path, the 128-byte signature slot is cleared for the MD5, the RSA check runs, and a failed check returns before any flash write. The non-CN path still performs the later identity comparisons and then reaches the write. The write uses ioctl 0x4001DF06 on /dev/slp_flash_chrdev. Userspace does not pass a length; the driver takes the length. The same function can skip rewriting a bootloader or kernel/romfs region when its hash matches the copy already on flash. That compare is not the RSA check.

The shell scripts in this root filesystem do not call slpupgrade. The program is the upgrade implementation. This report does not claim a pre-authentication remote entry. The CN path is a different case: RSA failure does not write. This submission is only the non-CN skip.

The same file also contains the strings TL-IPC42AN-4_1.0, TL-IPC42C-4_4.0, and TL-IPC42CE-4_3.0. Those models were not unpacked separately. Do not mark them affected from this sample alone.

Researcher estimate, for scoring only: CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H (6.8), assuming the management interface is on the local network and the caller can already reach slpupgrade. Raise or lower privilege if the caller is identified.

Confirmed by static analysis and decompilation of sbin/slpupgrade. No device was flashed. Later firmware was not compared.

Countermeasure: run the RSA check for every language, and return before the ioctl when it fails.

We contacted the vendor and have not yet received a response. Please coordinate with TP-Link before publication.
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

TP-Link TL-IPC42A-4 1.0.16 Build 211227 Rel.60441n CWE-347 Improper Verification of Cryptographic Signature

### Version records

Vendor: TP-Link
Product: TL-IPC42A-4
Version: 1.0.16 Build 211227 Rel.60441n

The tested image also contains the model string `TL-IPC42A-4_6.0`. That string was not treated as a second firmware version. Only `1.0.16 Build 211227 Rel.60441n` was tested. Earlier and later firmware was not compared.

## Evidence

Strings in `sbin/slpupgrade`, in order: `vendor_id`, `zone_code`, `language`, `CN`, `RSA signiture check failed`, `firmware RSA signiture check OK`, `rsaVerifySignByBase64EncodePublicKeyBlob`, `MD5_Init`, `MD5_Update`, `MD5_Final`.

Control flow inside `sub_10BB0`, from decompilation:

```text
read language, vendor_id, zone_code
if language != "CN":
    skip rsaVerifySignByBase64EncodePublicKeyBlob
else:
    MD5 of the mapped image with the 128-byte signature slot zeroed
    RSA verify
    on failure: set the RSA error and return without writing
identity compares (HwID, vendor, zone, firmware id)
then write through ioctl 0x4001DF06 on /dev/slp_flash_chrdev
```

The public keys embedded in the binary are not copied here.

## Verification

1. In `TP-LINK_TL-IPC42A-4.bin`, confirm the strings `1.0.16 Build 211227 Rel.60441n` and `TL-IPC42A-4_6.0`.
2. In `sbin/slpupgrade`, confirm the strings `language`, `CN`, `rsaVerifySignByBase64EncodePublicKeyBlob`, and `RSA signiture check failed`.
3. In `sub_10BB0`, confirm the branch that compares the language with `CN` jumps over the RSA call, and confirm the RSA-failure path returns before the ioctl.
4. Confirm the non-CN path still reaches the ioctl after the identity compares.
5. No shell script under this root filesystem references `slpupgrade`. The caller was not identified.
