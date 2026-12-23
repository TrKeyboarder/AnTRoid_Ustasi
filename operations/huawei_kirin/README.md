# huawei_kirin/ — Huawei / HiSilicon Kirin support

Huawei and Honor devices on HiSilicon Kirin SoCs. FlashPilot ships **no Huawei
binaries**: factory loaders, `UPDATE.APP` packages and NVME images are the
user's own files.

## USB modes

| Mode | USB ID | What it is | Protocol |
|---|---|---|---|
| Fastboot | `12d1:*` (loader handoff can show `18d1:d00d`) | OEM command surface | fastboot + Huawei OEM extensions |
| DLOAD / USB Update | `12d1:107d` | Firmware update | HDLC-framed: `0x7E [payload+CRC16] 0x7E`, CRC16-CCITT (poly `0x8408`, init `0xFFFF`, xorout `0xFFFF`); open `0x41`, stream `0x0F` (2 MB zlib), close `0x43` |
| VCOM testpoint | `12d1:3609` | BootROM serial (`HUAWEI USB COM 1.0`) after a testpoint short | Header `0xFE` (comp, size BE, addr BE, CRC16 poly `0x1021`), data `0xDA` (≤1024 B, seq/~seq), reset `0xED`, DDR/PMIC init `0xCD`; ACK `0xAA` |

Source for the protocol layouts: `Dlltec/huawei-usbupdate-tool` README
(no license → documentation reference only, no code copied) and
`nyvexis1/k970unlock` (MIT) for the loader/OEMINFO details.

## What FlashPilot implements (native, Rust)

| Flow | Capability | Risk |
|---|---|---|
| `hu_detect` | Label `12d1:3609` / `12d1:107d` modes | read-only |
| `hu_update_list` | List partitions in `UPDATE.APP` (Base/Cust/Preload) | read-only |
| `hu_update_extract` | Extract selected/all partitions (path-traversal-safe names) | writes files |
| `hu_oeminfo_parse` | Parse a backed-up `oeminfo.img` (two banks, newest-per-id) | read-only |
| `hu_fastboot_info` | `getvar product/securestate`, `oem get-bootinfo`, `oem lock-state info`, `oem check-rootinfo`, model/build/key version | read-only |
| `hu_bootloader_unlock` | `oem unlock <code>` (wipes) or reads the identifier token | destructive (UI gate) |
| `hu_frp_fastboot` | `oem frp-erase` / `oem frp-unlock` where the build exposes them | destructive (UI gate) |
| `hu_frp_adb` | Standard ADB FRP clear (routes to `adb_frp`) | destructive (UI gate) |

## UPDATE.APP format

92-byte zero header, then blocks (public documentation, YKG unpack tool and
the HarmonyOS NEXT unpack tool):

```
55 AA 5A A5 | block header length (u32 BE) | 00 00 00 01 | hardware id (8)
sequence (u32) | partition data length (u32) | date (16) | time (16)
partition name (16) | zero (16) | header checksum (2) | chunk size (2 = 0x1000)
zero (2) | checksum table (header length - 98) | partition data | pad to 4
```

Partitions above 4160749568 bytes are split into blocks sharing one name.
Checksums use Huawei's customized CRC16 and are **not** verified by
FlashPilot (the table size is reported instead).

## Open-source ecosystem and licenses (verified via the GitHub API)

| Project | License | Use |
|---|---|---|
| `kitsuned/PotatoNV` | GPL-3.0 | Testpoint unlock, Kirin 620–960 (loader images are Huawei's) |
| `yc580/kirintool` | AGPL-3.0 | Claims 659/970/980/990/810/820/985 (9000: unfused only) |
| `R0rt1z2/hisi-nve` | GPL-3.0 | NVME read/write over root ADB (SoC table 620→990) |
| `R0rt1z2/huawei-playground` | GPL-3.0 | oeminfo, UPDATE.APP extractor, partdumper |
| `echo-devim/huextract` | GPL-3.0 | Rust UPDATE.APP extractor |
| `ud3v0id/huawei-oeminfo-tool` | MIT | oeminfo unpack/repack |
| `nyvexis1/k970unlock` | MIT | Kirin 970 handler-slot unlock |
| `Redminote11tech/kirin-tool-linux` | BSL 1.1 (not OSI) | Reference docs only |

**License rule:** this project is MIT. GPL/AGPL code is never copied in;
protocol behaviour is reimplemented from documentation. MIT tools may be
adapted with attribution.

## Honest limits

- Kirin 620–960: free testpoint route exists (loader images are Huawei's).
- Kirin 710/970/980: partial community tooling (710 read-only NVE; 970 MIT
  unlock proven on P20 Pro).
- Kirin 990/9000+: server-gated, no free path; HarmonyOS account locks are
  server-side.
- A physical Kirin device is required for HIL testing; CI covers parsers and
  the USB mode table only.

Use only on devices you own or are authorized to service.
