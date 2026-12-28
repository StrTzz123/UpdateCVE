# TP-Link TL-IPC42A-4 — Improper Verification of Cryptographic Signature in Firmware Updates (CWE-347)

| | |
| --- | --- |
| **Submission Date** | 2026.10.21 |
| **Vendor** | TP-Link |
| **Product** | TL-IPC42A-4 |
| **Version** | 1.0.16 Build 211227 Rel.60441n |
| **Firmware** | Reported filename: `TP-LINK_TL-IPC42A-4.bin`<br>Local sample: `TL-IPC42A-4_V6.0_1.0.16_Build_211227_Rel.60441n.bin` (8,105,956 bytes) |
| **Firmware hash** | Local sample only · md5 `b4c83af0fecc56f4efdecaf98b8c519a` · sha256 `8919697c9f761026dc0054b188d15fca07383533b6f01a63e2b172a61c198281` |
| **Download Link** | https://www.tp-link.com/ |
| **Vendor status** | Product support status not verified. |

## Vulnerability Description

TP-Link TL-IPC42A-4 firmware 1.0.16 Build 211227 Rel.60441n contains an improper verification of cryptographic signature in the firmware upgrade program `sbin/slpupgrade`. The upgrade function `sub_10BB0` (Thumb) reads the device `language`, `vendor_id`, and `zone_code` values and performs RSA verification of the upgrade image (`rsaVerifySignByBase64EncodePublicKeyBlob`) only when the `language` string is `CN`.

For any other language, the function takes a branch that skips the entire RSA block, including the signature-field handling and the RSA-failure return. After the remaining plaintext identity comparisons (HwID, vendor, zone, firmware id), the non-`CN` path reaches the upgrade stage and calls the partition-write helpers (`sub_11CA8`), which issue ioctl `0x4001DF06` on `/dev/slp_flash_chrdev`. On the `CN` path an RSA failure returns before any write; on the non-`CN` path that check does not exist.

No shell script in this root filesystem calls `slpupgrade`; the caller and authentication requirement were not identified. The same binary contains strings for other models (`TL-IPC42AN-4_1.0`, `TL-IPC42C-4_4.0`, `TL-IPC42CE-4_3.0`), but only the TL-IPC42A-4 sample was analyzed.

## Affected Component

| | |
| --- | --- |
| **Upgrade program** | `sbin/slpupgrade` |
| **Upgrade function** | `sub_10BB0` (Thumb) |
| **RSA call** | `rsaVerifySignByBase64EncodePublicKeyBlob` |
| **Write helper** | `sub_11CA8` (`writePartitionData`) |
| **Read helper** | `sub_11E00` (`readPartitionData`) |
| **Flash interface** | `/dev/slp_flash_chrdev`, ioctl `0x4001DF06` |

## Root Cause Analysis

`sub_10BB0` makes the RSA verification conditional on a device configuration value:

- It reads `language` from UCI (`sub_119A8(uci, "language", s)`, stored in `byte_244A8`), together with `vendor_id` and `zone_code`.
- It evaluates `if (strcmp(byte_244A8, "CN")) goto LABEL_47;`. `LABEL_47` is after the complete RSA block. When the language is not `CN`, this jumps over the zeroing of the 128-byte signature slot, the MD5 over the mapped image, the `rsaVerifySignByBase64EncodePublicKeyBlob()` call, and the RSA-failure error path.
- On the `CN` path, an RSA failure sets `v6 = 2`, logs `RSA signiture check failed`, and exits through `LABEL_59`/`LABEL_158`/`LABEL_144` before the upgrade stage.
- On the non-`CN` path, execution starts at `LABEL_47`, performs the plaintext identity comparisons, then prints `firmware check finished, ok to upgrade` and reaches `execute upgrade...`. It calls `sub_11CA8()` for the bootloader and kernel/romfs/data targets.

The remaining identity checks compare image-supplied metadata with device values. They can reject a wrong model or region, but they are not a cryptographic signature and do not establish that TP-Link produced the image.

```text
Upgrade image (caller not identified)
  -> sbin/slpupgrade sub_10BB0 (Thumb)
     read language, vendor_id, zone_code via UCI
     if language == "CN":
         prepare signature slot; MD5 the mapped image
         rsaVerifySignByBase64EncodePublicKeyBlob(...)
         on failure: exit via LABEL_59/LABEL_158 before write
     else:
         goto LABEL_47                    // skips the entire RSA block

     plaintext identity comparisons (HwID, vendor, zone, firmware id)
     "execute upgrade..."
     -> sub_11CA8(...)                    // writePartitionData
        open("/dev/slp_flash_chrdev", 0)
        ioctl(fd, 0x4001DF06, args, ...)
```

The defect is that the only cryptographic authenticity check is gated by the `language` configuration; non-`CN` devices verify only plaintext metadata.

## Static Analysis

The figures are annotated excerpts of the Hex-Rays decompilation of `sbin/slpupgrade` `sub_10BB0` and `sub_11CA8` (ARM, Thumb function recovered from the code region), exported from IDA.

![sub_10BB0 language gate](../../screenshots/ida_box_uc-006_gate.png)

**Figure 1 — `sub_10BB0`: the `language == "CN"` test skips the RSA block.** The boxed `if (strcmp(byte_244A8, "CN")) goto LABEL_47;` branch jumps past the RSA call. The RSA invocation `rsaVerifySignByBase64EncodePublicKeyBlob(...)` and its failure path are inside the `CN`-only block; on failure, execution exits through `LABEL_59`/`LABEL_158`/`LABEL_144` before the write stage. On the non-`CN` path, `LABEL_47` continues to the identity checks.

![sub_10BB0 write path](../../screenshots/ida_box_uc-006_write.png)

**Figure 2 — `sub_10BB0` continuation: the non-`CN` path reaches the upgrade stage.** After `firmware check finished, ok to upgrade`, the function prints `execute upgrade...` and calls `sub_11CA8(7, ...)`, `sub_11CA8(v84, ...)` (5 or 9), and finally `sub_11CA8(3, ...)`. These are the write helpers shown in Figure 3; the skipped RSA block is not replaced by any signature check on this path.

![sub_11CA8 writePartitionData](../../screenshots/ida_box_uc-006_ioctl.png)

**Figure 3 — `sub_11CA8` (`writePartitionData`): flash write ioctl.** The helper opens `/dev/slp_flash_chrdev` and issues `ioctl(v3, 0x4001DF06u, v12, v3 + 1)` with the caller-supplied target type, data pointer, and length. It returns 0 on ioctl success (non-zero on open/ioctl failure). This is the operation reached after the non-`CN` check path.

## Dynamic Verification

A partial QEMU full-system run was performed with the real TL-IPC42A-4 rootfs via `/sbin/slpupgrade -c /crafted.bin`. The emulated `/dev/slp_flash_chrdev` was a placeholder regular file, not a flash driver, so the binary stopped at its first partition-length ioctl. The run did not reach the `language` comparison or the RSA call; it is not a dynamic reproduction of the bypass.

![QEMU partial run](../../screenshots/qemu_raw_uc-006.png)

**Figure 4 — QEMU console output: `slpupgrade` starts but stops at the missing flash-driver ioctl.** The log prints `readPartitionLength call ioctl failed` and `Failed to connect to ubus`. The printed `EXIT=0` is the exit status of the `head` stage in the demo pipeline (`slpupgrade ... | head -25`), not an acceptance result of `slpupgrade`. Lines 131–142 of `logs/boot_uc-006_tplink_ipc42a.log` are the preserved excerpt.

## Proof of Concept

The finding is a static control-flow defect: when the device's UCI `language` is not `"CN"`, `sub_10BB0` takes the `LABEL_47` branch and never calls `rsaVerifySignByBase64EncodePublicKeyBlob`. An upgrade image that passes the remaining plaintext HwID/vendor/zone/firmware-id comparisons reaches the `sub_11CA8` write helper shown in Figures 2–3.

No runnable dynamic PoC is included. The caller/authentication requirement and the expected upgrade image format were not identified, and the QEMU environment could not satisfy the flash-character-device ioctl. The proof rests on the decompiled control flow in Figures 1–3.

## Impact

On a TL-IPC42A-4 whose `language` setting is not `CN`, the only RSA verification of the upgrade image is skipped. An attacker able to invoke `slpupgrade` with a crafted image that satisfies the plaintext identity comparisons can reach the partition-write helper without a valid RSA signature. The caller and authentication requirement were not established; physical installation and persistence were not tested.

Researcher CVSS 3.1 estimate: `CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` (6.8), assuming the management interface is reachable on the local network and the caller can execute `slpupgrade`.

## Suggested Fix

- Run `rsaVerifySignByBase64EncodePublicKeyBlob()` for every upgrade image regardless of the `language` value.
- Return before any flash write when RSA verification fails; do not make the check conditional on region or language.
- Verify the same image bytes that are passed to the flash-write ioctl.

## Verification Notes

- The finding is from decompilation of one firmware sample (`TL-IPC42A-4_V6.0_1.0.16_Build_211227_Rel.60441n.bin`). The code figures are annotated excerpts of the IDA/Hex-Rays export. Earlier and later firmware were not compared.
- Only TL-IPC42A-4 was analyzed. Other model strings in the binary are not claimed affected.
- The caller and authentication requirement for `slpupgrade` were not identified. This report does not claim a pre-authentication or network-reachable entry point.
- QEMU confirmed only that the binary starts and attempts the flash ioctl. The ioctl could not be satisfied, so the language skip and the write were not dynamically reproduced. The demo's printed `EXIT=0` is the `head` pipeline status, not a firmware acceptance result. No physical device was flashed.
- The non-`CN` path still performs HwID, vendor, zone, and firmware-id comparisons; this report claims the RSA gate is skipped, not that all checks are absent.

## Disclosure Timeline

| Date | Event |
| --- | --- |
| 2026.10.21 | The research team reports that it contacted TP-Link and has received no reply. |
| 2026.10.21 | Verified startup of the firmware update utility in QEMU; the RSA-skip branch was not dynamically reproduced. |

*Coordinate with the product security team at TP-Link before any public disclosure.*
