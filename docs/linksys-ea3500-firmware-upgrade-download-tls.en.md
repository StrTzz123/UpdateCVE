# Linksys EA3500 — Firmware update report

[VulDB submission form](https://vuldb.com/vuln/add)  ·  [中文工作稿](linksys-ea3500-firmware-upgrade-download-tls.zh.md)  ·  UC-003

## Form fields

| Field | Value |
| --- | --- |
| Vendor | Linksys |
| Product | EA3500 |
| Version or Commit | 1.1.40.162464 |
| Vulnerability Class | Improper Certificate Validation |

The original report cites CWE-295. Enter the four values separately. Use only the class name in the vulnerability class field.

## Description

Copy only the plain text inside the block below after completing the checks in this document.

```text
The OTA implementation of Linksys EA3500 firmware 1.1.40.162464 is in fwupd. JNAP StartFirmwareUpdate (sub_15400) calls FwUpdChecker::check (sub_19CA0), which queries the update server over SOAP/XML with CA path /etc/certs/root. The response parser (sub_19A0C / sub_188A8) extracts UUID, Version, Revision, ReleaseDate, DownloadURI, and Checksum, and checks whether the DownloadURI filename contains .img.

CURLOPT_SSL_VERIFYPEER=0 on the download disables TLS certificate verification. After the download, verify_linksys_header does only two things: it reads the last 256 bytes at FILE_LENGTH-256 and requires the .LINKSYS. magic; then it computes cksum over the first FILE_LENGTH-256 bytes and compares it with the trailer field. On success the image is flashed; on failure the completion callback reports ERROR: Verifying image.

fwupd has no MD5/SHA symbols in its import table (imports_query is empty). The server-provided Checksum is parsed, printed, and stored in the job object, but the download thread does not use it for a local check. sign_type and signer in verify_linksys_header are extracted with cut and never used in a decision.

As a result, an attacker who can intercept the download connection can return an arbitrary .img, append a 256-byte .LINKSYS. trailer with a self-computed cksum, and have the device flash it after verify_linksys_header passes. Because SSL_VERIFYPEER=0, HTTPS does not help; if DownloadURI is HTTP, there is no TLS at all.

The .SSA package on the website is a different layer: it is an inner old-format image (trailer at len-655) plus a 399-byte Cisco/Viper outer signature block. Stripping the 399 bytes leaves an inner image whose trailer is exactly at len-256, with magic and cksum (E8B3A7CB) passing. But the OTA code checks for .img in DownloadURI; the device does not download or verify this .SSA wrapper. The 399-byte outer signature is not in the OTA call chain, and the root filesystem contains no parser for it. This explains why feeding the whole .SSA to verify_linksys fails while official OTA still works.

This report does not claim a pre-authentication Web entry. The prerequisite is the ability to intercept the download between the device and the update server (same LAN, DNS, upstream route, or an HTTP update URL). No device was flashed and no dynamic MITM test was performed.

Static analysis and decompilation covered fwupd, service_autofwup.sh, and the .SSA container only, and the finding was additionally reproduced in QEMU full-system emulation: on the device's real rootfs, the real `verify_linksys_header` returns 0 for a crafted non-Linksys image (self-consistent trailer magic + cksum are accepted). Later firmware was not compared.

Researcher estimate, for scoring only: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H (8.1), assuming the attacker is on the download path. If interception is LAN-only, use AV:A (7.5).

Countermeasure: enable CURLOPT_SSL_VERIFYPEER and CURLOPT_SSL_VERIFYHOST in the download thread; verify a real signature over the downloaded .img, not a cksum; bind the server Checksum to the bytes actually written; do not read sign_type/signer without acting on them.

We contacted the vendor and have not yet received a response. Please coordinate with Linksys PSIRT before publication.
```

## Before submission

- The draft records no assigned CVE and no previous request to another CNA. Recheck both before selecting Request a CVE.
- File one issue per submission. Verify that the description contains supporting evidence or provide an approved, publicly accessible disclosure link.
- The link field may be left blank when evidence is included. Keep personal contact details and private repository links out of the form.
- The original code excerpt is in the internal appendix.

---

## Internal appendix

Original version records and supporting material for internal review. Keep this appendix separate from the form text.

No installable upgrade package is included. Signature and public-key material is omitted.

### Original report title

Linksys EA3500 1.1.40.162464 CWE-295 Improper Certificate Validation

### Version records

Vendor: Linksys
Product: EA3500
Version: 1.1.40.162464

Tested image: `FW_EA3500_1.1.40.162464_prod.SSA` (20,269,091 bytes, md5 `1cad864b59db18fc39e3173cec8dde98`), from the vendor zip `00362_FW_EA3500_1.1.40.162464_prod.zip` (19,560,830 bytes, md5 `14279e52b66b4f36262a65fce2737011`). Only this version was tested. Earlier and later firmware was not compared.

### Excerpt from the original report

`FwUpdDownloader::perform` (`sub_1A288`) builds the local full path and creates a download job; `RealDownloadManager::addJob` (`sub_1BD0C`) goes through `sub_1B804` and starts the `start_routine` thread (`0x1B19C`). In that thread:

```c
curl_easy_setopt(handle, 64, 0);   // CURLOPT_SSL_VERIFYPEER = 0
curl_easy_setopt(handle, 13, 600); // timeout
...
curl_easy_perform(handle);         // download DownloadURI
...
snprintf(cmd, "%s %s > /dev/null",
         "/etc/init.d/service_autofwup.sh verify_linksys", path);
system(cmd);
```

## Evidence

Tested firmware:

```
FW_EA3500_1.1.40.162464_prod.SSA
  20,269,091 bytes
  md5 1cad864b59db18fc39e3173cec8dde98
  sha256 06106e63e6a4ddc339a9eab0e3ff8aa9ee1795f590250ed7ca769d73d377bcdb
```

Root filesystem: `.../FW_EA3500_1.1.40.162464_prod.SSA.extracted/290000/jffs2-root/`. `fwupd` is ARM, base `0x8000`.

Call chain in `fwupd`:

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

Key lines in `start_routine`:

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

Key lines in `verify_linksys_header`:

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

`.SSA` layout and strip test:

```text
len = 20,269,091
.LINKSYS. trailer @ 20,268,436 = len-655
trailer 256 bytes ends @ 20,268,692
399-byte signature block @ 20,268,692..len

after stripping 399 bytes: len' = 20,268,692
  len'-256 = 20,268,436 = trailer start
  magic = .LINKSYS.
  cksum([0,20,268,436)) = E8B3A7CB = trailer field
```

TLV of the 399-byte block: tag `0x0B` length 0x100 (256-byte RSA signature), tag `0x03` contains `CN=CiscoSystems;OU=Viper;O=CiscoSystems`, tag `0x05` serial `53D6B568`. Neither `fwupd` nor the root filesystem parses this block.

`fwupd` has no MD5/SHA/CRC symbols in its import table; `sub_188A8` only stores `Checksum` in the job object, `sub_1A288` only prints `checksum_ : %s`, and `start_routine` does not use it.

## Verification

1. Extract the zip and confirm `FW_EA3500_1.1.40.162464_prod.SSA` and its md5.
2. In `fwupd`, confirm `start_routine @ 0x1B19C` sets `curl_easy_setopt(handle, 64, 0)` before `curl_easy_perform`.
3. Confirm `start_routine` calls `system("/etc/init.d/service_autofwup.sh verify_linksys <file>")`.
4. In `service_autofwup.sh`, confirm `verify_linksys_header` checks only the EOF-256 magic and cksum, and that `sign_type`/`signer` are never used.
5. Confirm `sub_188A8` parses `DownloadURI`/`Checksum` and checks `.img`; confirm `fwupd` has no MD5/SHA imports.
6. Optional: strip the last 399 bytes of the `.SSA` and confirm the inner image passes magic/cksum at EOF-256, showing the 399-byte block is not on the OTA path.
