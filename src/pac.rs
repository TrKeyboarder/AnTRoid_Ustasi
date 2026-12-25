//! SPD/UNISOC PAC container engine — the single implementation of
//! parse/extract/pack (formerly the Python `pac.py`; now Rust-native).
//!
//! Layout (YGDP, reverse-engineered from public parsers):
//! header 2124B: magic u32@0 (=0xD3), version u16@4 (=1), hdrlen u16@6
//! (=2116), "MCT_DOWNLOAD_HEADER"@8, product utf16le@0x20 (64B),
//! count u32@0x60, flash-size u32@0x848.
//! entries: one 2560B slot per file: name[512] utf16le@0, size u32@0x30C,
//! is_nv u32@0x310, checksum u16@0x318 (additive byte sum; legacy packers
//! write the 0x5433 sentinel, which is still accepted on read). Then
//! concatenated payloads, then a 3076-byte zero footer.
//!
//! BP_R1/BP_R2 PACs (SUPER packages, e.g. realme RMX3269EU) use a different
//! 2124-byte header and 2580-byte XOR-obfuscatable table cells; see the
//! BP section below. Both formats parse into the same `PacInfo`.
//!
//! Notes on fidelity:
//! * Entry names decode utf16le with lone surrogates DROPPED (Python
//!   `errors="ignore"`), cut at the first NUL, whitespace-stripped.
//! * The slot-name writer caps at 510 bytes and may split a surrogate pair
//!   exactly like the Python writer (byte truncation, not char truncation).
//! * `spd-readback` (spd.rs) historically writes doubled slot names
//!   (`{name}_{name}.img`); that quirk is preserved verbatim in the
//!   readback path via the `slot_name` parameter — pack-from-folder uses
//!   plain basenames, matching real YGDP tools.

use crate::error::{BridgeError, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, Write};

pub const PAC_HEADER_SIZE: usize = 2124;
pub const PAC_ENTRY_SIZE: usize = 2560;
pub const PAC_FOOTER_SIZE: usize = 3076;
pub const PAC_MAGIC: u32 = 0xD3;
pub const PAC_COUNT_OFF: usize = 0x60;
pub const PAC_FLASH_SIZE_OFF: usize = 0x848;
pub const PAC_ENTRY_SIZE_OFF: usize = 0x30C;
pub const PAC_ENTRY_IS_NV_OFF: usize = 0x310;
pub const PAC_ENTRY_CHECKSUM_OFF: usize = 0x318;
/// Legacy sentinel written by older SPD/YGDP packers at `0x318`. It is not a
/// data checksum; readers must keep accepting it for compatibility.
pub const PAC_ENTRY_LEGACY_CHECKSUM: u16 = 0x5433;
pub const PAC_PRODUCT_OFF: usize = 0x20;
pub const PAC_PRODUCT_LEN: usize = 64;

fn read_u32_le(data: &[u8], off: usize) -> Result<u32> {
    if off + 4 > data.len() {
        return Err(BridgeError::InvalidArgument(
            "PAC truncated field".to_string(),
        ));
    }
    Ok(u32::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
    ]))
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16> {
    if off + 2 > data.len() {
        return Err(BridgeError::InvalidArgument(
            "PAC truncated field".to_string(),
        ));
    }
    Ok(u16::from_le_bytes([data[off], data[off + 1]]))
}

/// Decode a 512-byte utf16le name field: drop lone surrogates (Python
/// `errors="ignore"`), cut at first NUL, strip whitespace.
pub(crate) fn decode_name(buf: &[u8]) -> String {
    let units: Vec<u16> = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let text: String = char::decode_utf16(units).filter_map(|r| r.ok()).collect();
    text.split('\0').next().unwrap_or("").trim().to_string()
}

/// Encode a name into a fixed region, truncating to `max_bytes - 2` BYTES
/// (may split a surrogate pair — byte-identical to the Python writer).
fn encode_name_capped(buf: &mut [u8], s: &str, max_bytes: usize) {
    let mut bytes = Vec::new();
    for unit in s.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let n = bytes.len().min(max_bytes.saturating_sub(2));
    let n = n.min(buf.len());
    buf[..n].copy_from_slice(&bytes[..n]);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacEntry {
    pub index: usize,
    pub name: String,
    pub size: u64,
    pub is_nv: bool,
    pub checksum: u16,
    pub data_offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacInfo {
    pub path: String,
    pub count: u32,
    pub flash_size: u64,
    pub entries: Vec<PacEntry>,
    pub total_payload: u64,
    /// BP_R2 whole-file CRC result; None for the legacy SCI format (no such field).
    pub crc_ok: Option<bool>,
}

fn parse_header(buf: &[u8]) -> Result<(u32, u32)> {
    if buf.len() < PAC_HEADER_SIZE {
        return Err(BridgeError::InvalidArgument(format!(
            "PAC too short: {} < {}",
            buf.len(),
            PAC_HEADER_SIZE
        )));
    }
    let magic = read_u32_le(buf, 0)?;
    if magic != PAC_MAGIC {
        return Err(BridgeError::InvalidArgument(format!(
            "Bad PAC magic 0x{magic:x} expected 0x{:x}",
            PAC_MAGIC
        )));
    }
    let count = read_u32_le(buf, PAC_COUNT_OFF)?;
    if count == 0 || count > 500 {
        return Err(BridgeError::InvalidArgument(format!(
            "Suspicious PAC count {count}"
        )));
    }
    let flash_size = read_u32_le(buf, PAC_FLASH_SIZE_OFF)?;
    Ok((count, flash_size))
}

/// Parse header + entry table. `data_len` bounds entry reads (file size).
fn parse_entries(buf: &[u8], data_len: u64) -> Result<Vec<PacEntry>> {
    let (count, _flash) = parse_header(buf)?;
    let mut entries = Vec::new();
    let mut data_offset = (PAC_HEADER_SIZE + count as usize * PAC_ENTRY_SIZE) as u64;
    for i in 0..count as usize {
        let off = PAC_HEADER_SIZE + i * PAC_ENTRY_SIZE;
        if off + PAC_ENTRY_SIZE > buf.len().min(data_len as usize) {
            return Err(BridgeError::InvalidArgument(format!(
                "Truncated PAC entry {i}"
            )));
        }
        let slot = &buf[off..off + PAC_ENTRY_SIZE];
        let raw_name = decode_name(&slot[0..512]);
        let name = if raw_name.is_empty() {
            format!("part_{i}")
        } else {
            raw_name
        };
        let size = read_u32_le(slot, PAC_ENTRY_SIZE_OFF)?;
        let is_nv = read_u32_le(slot, PAC_ENTRY_IS_NV_OFF)? != 0;
        let chk = read_u16_le(slot, PAC_ENTRY_CHECKSUM_OFF)?;
        entries.push(PacEntry {
            index: i,
            name,
            size: size as u64,
            is_nv,
            checksum: chk,
            data_offset,
        });
        data_offset += size as u64;
    }
    Ok(entries)
}


// ---------------------------------------------------------------------------
// BP_R1/BP_R2 PAC (SUPER partition packages, e.g. realme RMX3269EU A.62)
//
// Layout (2124-byte header, then a 2580-byte-per-entry table, then data):
//   @0    version UTF-16LE ("BP_R2.0.1" in the wild)
//   @44   total file size high u32, @48 low u32
//   @52   product UTF-16LE (512 bytes)
//   @1076 entry count u32, @1080 table offset u32
//   @1092 repartition strategy u32 (<= 3)
//   @1316 table-encrypted flag u16; @1318 decoded-table CRC16;
//         @1320/@1324 table size u32 (encrypted variant only)
//   @2116 magic u32 0xFFFAFFFA, @2120 header CRC16, @2122 whole-file CRC16
// Entry: dwSize u32 @0 (=2580), id UTF-16LE @4 (512 B), file name UTF-16LE
// @516 (512 B), length = lo@1540 | hi@1532<<32, flag @1544, selected @1548,
// offset = lo@1552 | hi@1536<<32, kind @1560 (<= 5).
// Encrypted tables are XOR-obfuscated with one mask byte derived from the
// first dwSize byte (decoded dwSize must read 0x00000A14).
// CRC16 is MODBUS (reflected 0xA001, init 0), chained over the named ranges.
// Verified empirically against the official RMX3269EU_11_A.62 PAC: every
// extracted image's MD5 matches the package's bundled MD5.txt.

pub const BP_CELL_SIZE: usize = 2580;
pub const BP_MAGIC: u32 = 0xFFFA_FFFA;
const BP_SIZE_HI_OFF: usize = 44;
const BP_SIZE_LO_OFF: usize = 48;
const BP_COUNT_OFF: usize = 1076;
const BP_TABLE_OFF: usize = 1080;
const BP_ENCRYPTED_OFF: usize = 1316;
const BP_TABLE_CRC_OFF: usize = 1318;
const BP_TABLE_SIZE_OFF: usize = 1324;
const BP_MAGIC_OFF: usize = 2116;
const BP_HDR_CRC_OFF: usize = 2120;
const BP_FILE_CRC_OFF: usize = 2122;
const BP_E_LEN_HI: usize = 1532;
const BP_E_OFF_HI: usize = 1536;
const BP_E_LEN: usize = 1540;
const BP_E_FLAG: usize = 1544;
const BP_E_KIND: usize = 1560;
const BP_E_OFF: usize = 1552;

const fn build_crc16_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut v = i as u16;
        let mut j = 0;
        while j < 8 {
            v = if v & 1 != 0 { (v >> 1) ^ 0xA001 } else { v >> 1 };
            j += 1;
        }
        table[i] = v;
        i += 1;
    }
    table
}

const CRC16_MODBUS_TABLE: [u16; 256] = build_crc16_table();

/// CRC-16/MODBUS (reflected poly 0xA001), chained from `init`.
pub fn crc16_modbus(data: &[u8], init: u16) -> u16 {
    let mut crc = init;
    for &b in data {
        crc = (crc >> 8) ^ CRC16_MODBUS_TABLE[((crc ^ b as u16) & 0xFF) as usize];
    }
    crc
}

pub fn is_bp_pac(buf: &[u8]) -> bool {
    // UTF-16LE "BP_R" prefix (42 00 50 00 5F 00 52 00).
    buf.len() >= 8 && buf[..8] == [0x42, 0x00, 0x50, 0x00, 0x5F, 0x00, 0x52, 0x00]
}

fn bp_entry_name(row: &[u8], off: usize) -> String {
    decode_name(&row[off..off + 512])
}

fn parse_bp_pac(buf: &[u8]) -> Result<(Vec<PacEntry>, u64, bool)> {
    if buf.len() < PAC_HEADER_SIZE {
        return Err(BridgeError::InvalidArgument(format!(
            "PAC too short: {} < {}",
            buf.len(),
            PAC_HEADER_SIZE
        )));
    }
    let version = decode_name(&buf[0..44]);
    if !version.starts_with("BP_R") {
        return Err(BridgeError::InvalidArgument(format!(
            "not a BP PAC (version field {version:?})"
        )));
    }
    let total = read_u32_le(buf, BP_SIZE_LO_OFF)? as u64
        | ((read_u32_le(buf, BP_SIZE_HI_OFF)? as u64) << 32);
    if total != buf.len() as u64 {
        return Err(BridgeError::InvalidArgument(format!(
            "BP PAC size field {total} != actual file size {}",
            buf.len()
        )));
    }
    if read_u32_le(buf, BP_MAGIC_OFF)? != BP_MAGIC {
        return Err(BridgeError::InvalidArgument(
            "bad BP PAC trailing magic".to_string(),
        ));
    }
    let hdr_crc = crc16_modbus(&buf[..BP_HDR_CRC_OFF], 0);
    if hdr_crc != read_u16_le(buf, BP_HDR_CRC_OFF)? {
        return Err(BridgeError::InvalidArgument(format!(
            "BP PAC header CRC mismatch: computed 0x{hdr_crc:04x}"
        )));
    }
    let count = read_u32_le(buf, BP_COUNT_OFF)? as usize;
    let table_off = read_u32_le(buf, BP_TABLE_OFF)? as usize;
    if count == 0 || count > 16384 {
        return Err(BridgeError::InvalidArgument(format!(
            "Suspicious BP PAC count {count}"
        )));
    }
    let table_bytes = count.checked_mul(BP_CELL_SIZE).ok_or_else(|| {
        BridgeError::InvalidArgument("BP PAC table size overflow".to_string())
    })?;
    if table_off < PAC_HEADER_SIZE || table_off + table_bytes > buf.len() {
        return Err(BridgeError::InvalidArgument(format!(
            "BP PAC table out of bounds (off {table_off}, {table_bytes} bytes)"
        )));
    }
    let encrypted = read_u16_le(buf, BP_ENCRYPTED_OFF)? != 0;
    let mut table: Vec<u8> = buf[table_off..table_off + table_bytes].to_vec();
    if encrypted {
        if read_u32_le(buf, BP_TABLE_SIZE_OFF)? as usize != table_bytes {
            return Err(BridgeError::InvalidArgument(
                "BP PAC declared table size mismatch".to_string(),
            ));
        }
        let mask = table[0] ^ 0x14;
        for b in &mut table {
            *b ^= mask;
        }
        let want = read_u16_le(buf, BP_TABLE_CRC_OFF)?;
        if crc16_modbus(&table, 0) != want {
            return Err(BridgeError::InvalidArgument(
                "BP PAC decoded table CRC mismatch".to_string(),
            ));
        }
    }
    let data_start = (table_off + table_bytes) as u64;
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let row = &table[i * BP_CELL_SIZE..(i + 1) * BP_CELL_SIZE];
        if read_u32_le(row, 0)? as usize != BP_CELL_SIZE {
            return Err(BridgeError::InvalidArgument(format!(
                "bad BP entry size at row {i}"
            )));
        }
        if read_u32_le(row, BP_E_KIND)? > 5 {
            return Err(BridgeError::InvalidArgument(format!(
                "bad BP entry kind at row {i}"
            )));
        }
        let id = bp_entry_name(row, 4);
        let file = bp_entry_name(row, 516);
        let flag = read_u32_le(row, BP_E_FLAG)?;
        let selected = read_u32_le(row, 1548)?;
        let len = read_u32_le(row, BP_E_LEN)? as u64
            | ((read_u32_le(row, BP_E_LEN_HI)? as u64) << 32);
        let off = read_u32_le(row, BP_E_OFF)? as u64
            | ((read_u32_le(row, BP_E_OFF_HI)? as u64) << 32);
        // XML config entries carry flag 2 / selected 0; data entries use
        // flag 0 (no payload), 1 (file) or 257 (loader) with selected <= 1.
        let is_xml = file.to_ascii_lowercase().ends_with(".xml");
        if is_xml {
            if flag != 2 || selected != 0 {
                return Err(BridgeError::InvalidArgument(format!(
                    "bad BP xml entry flags at row {i}"
                )));
            }
        } else if !matches!(flag, 0 | 1 | 257) || selected > 1 || (flag != 0) != (len > 0) {
            return Err(BridgeError::InvalidArgument(format!(
                "bad BP entry flag {flag} at row {i}"
            )));
        }
        if len > 0 && (off < data_start || off + len > buf.len() as u64) {
            return Err(BridgeError::InvalidArgument(format!(
                "BP entry {i} data range {off}..{} outside file",
                off + len
            )));
        }
        let name = if !file.is_empty() {
            file
        } else if !id.is_empty() {
            id
        } else {
            format!("part_{i}")
        };
        // BP rows carry no per-entry checksum field; store the additive
        // sum so the shared extract path verifies payloads uniformly.
        let checksum = entry_checksum(&buf[off as usize..(off + len) as usize]);
        entries.push(PacEntry {
            index: i,
            name,
            size: len,
            is_nv: false,
            checksum,
            data_offset: off,
        });
    }
    let file_crc_ok = crc16_modbus(&buf[PAC_HEADER_SIZE..], 0) == read_u16_le(buf, BP_FILE_CRC_OFF)?;
    Ok((entries, total, file_crc_ok))
}

pub fn parse_pac(path: &str) -> Result<PacInfo> {
    let buf = std::fs::read(path).map_err(|e| BridgeError::Io(format!("read {path}: {e}")))?;
    if is_bp_pac(&buf) {
        let (entries, total_size, crc_ok) = parse_bp_pac(&buf)?;
        let total_payload: u64 = entries.iter().map(|e| e.size).sum();
        return Ok(PacInfo {
            path: path.to_string(),
            count: entries.len() as u32,
            flash_size: total_size,
            entries,
            total_payload,
            crc_ok: Some(crc_ok),
        });
    }
    let (count, flash_size) = parse_header(&buf)?;
    let entries = parse_entries(&buf, buf.len() as u64)?;
    let total_payload: u64 = entries.iter().map(|e| e.size as u64).sum();
    Ok(PacInfo {
        path: path.to_string(),
        count,
        flash_size: flash_size as u64,
        entries,
        total_payload,
        crc_ok: None,
    })
}

/// Shared 2124-byte header builder (readback + pack emit identical bytes).
pub(crate) fn build_header(count: u32, total_bytes: u64, product: &str) -> Result<Vec<u8>> {
    if total_bytes > u32::MAX as u64 {
        return Err(BridgeError::InvalidArgument(format!(
            "PAC payload too large: {total_bytes} bytes exceeds u32 flash-size"
        )));
    }
    let mut hdr = vec![0u8; PAC_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&PAC_MAGIC.to_le_bytes());
    hdr[4..6].copy_from_slice(&1u16.to_le_bytes());
    hdr[6..8].copy_from_slice(&2116u16.to_le_bytes());
    let mct = b"MCT_DOWNLOAD_HEADER";
    hdr[8..8 + mct.len()].copy_from_slice(mct);
    if !product.is_empty() {
        encode_name_capped(
            &mut hdr[PAC_PRODUCT_OFF..PAC_PRODUCT_OFF + PAC_PRODUCT_LEN],
            product,
            PAC_PRODUCT_LEN,
        );
    }
    hdr[PAC_COUNT_OFF..PAC_COUNT_OFF + 4].copy_from_slice(&count.to_le_bytes());
    hdr[PAC_FLASH_SIZE_OFF..PAC_FLASH_SIZE_OFF + 4]
        .copy_from_slice(&(total_bytes as u32).to_le_bytes());
    Ok(hdr)
}

/// Per-entry payload checksum: additive 16-bit sum of every byte in the
/// image (mod 2^16). This is the value `pack` writes and `extract` verifies.
pub fn entry_checksum(data: &[u8]) -> u16 {
    // Chunked u32 reduction (same result mod 2^16, vectorizable): matters
    // for multi-GiB BP entries where a per-byte u16 fold dominates parse time.
    let mut acc: u16 = 0;
    for chunk in data.chunks(65_536) {
        let sum: u32 = chunk.iter().map(|&b| b as u32).sum();
        acc = acc.wrapping_add(sum as u16);
    }
    acc
}

pub(crate) fn checksum_file(path: &std::path::Path) -> Result<u16> {
    let mut f = std::fs::File::open(path).map_err(|e| BridgeError::Io(e.to_string()))?;
    let mut buf = vec![0u8; 1 << 20];
    let mut sum = 0u16;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        sum = buf[..n]
            .iter()
            .fold(sum, |acc, &b| acc.wrapping_add(b as u16));
    }
    Ok(sum)
}

/// Payload kinds that decide what `spd-flash-pac` does with a PAC entry.
///
/// `Flash` is the only kind that is written to the device. Everything else is
/// metadata (loaders / partition XML / NV calibration) and must be skipped —
/// never flashed as if it were a partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacEntryKind {
    /// Zero-size slot: an operation marker or a truncated payload.
    Empty,
    Fdl1,
    Fdl2,
    /// Partition-layout / configuration metadata (`*.xml`).
    Xml,
    /// NV / IMEI / RF-calibration payload (must never be flashed implicitly).
    Nv,
    /// A real partition image.
    Partition,
}

/// Lower-case basename of a PAC entry (entries may carry a Windows path).
fn entry_basename_lower(name: &str) -> String {
    name.rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase()
}

/// FDL1 loader spellings seen in PACs: `fdl1-sign.bin`, `fdl1.bin`,
/// `fdl1-dl.bin`, and the legacy vendor FILE_T id `FDLA`. FDL2 mirrors it
/// (`fdl2*`, `FDLB`).
fn is_fdl1_name(name: &str) -> bool {
    let n = entry_basename_lower(name);
    n.starts_with("fdl1") || n.starts_with("fdla")
}

fn is_fdl2_name(name: &str) -> bool {
    let n = entry_basename_lower(name);
    n.starts_with("fdl2") || n.starts_with("fdlb")
}

/// Classify one PAC entry for the one-file pipeline. Order matters: a
/// zero-size entry is a marker even if its name says `fdl1`, and NV beats a
/// `.bin` partition image (an NV payload must never be written implicitly).
pub fn classify_pac_entry(entry: &PacEntry) -> PacEntryKind {
    if entry.size == 0 {
        return PacEntryKind::Empty;
    }
    if is_fdl1_name(&entry.name) {
        return PacEntryKind::Fdl1;
    }
    if is_fdl2_name(&entry.name) {
        return PacEntryKind::Fdl2;
    }
    let base = entry_basename_lower(&entry.name);
    if base.ends_with(".xml") || base == "xml" {
        return PacEntryKind::Xml;
    }
    if entry.is_nv || is_nv_name(&entry.name) {
        return PacEntryKind::Nv;
    }
    PacEntryKind::Partition
}

/// Device partition name for a PAC payload: PAC entries are image file names
/// (`boot.img`, `system.bin`), the FDL2 table is keyed by partition
/// (`boot`, `system`). Only well-known image extensions are stripped; any
/// other name is kept verbatim (existing spd-flash naming rule).
pub fn entry_partition_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name).trim();
    let lower = base.to_ascii_lowercase();
    for ext in [".img", ".bin", ".image", ".mbn"] {
        if lower.ends_with(ext) {
            return base[..base.len() - ext.len()].to_string();
        }
    }
    base.to_string()
}

/// Locate the FDL1 and FDL2 payloads in a parsed PAC.
///
/// Matching is case-insensitive on the basename (`FDL1-SIGN.BIN` works) and
/// covers the known PAC spellings (`fdl1*`/`fdla*`, `fdl2*`/`fdlb*`). When a
/// loader is missing the error lists every entry name in the PAC and documents
/// the `--fdl1-addr` / `--fdl2-addr` address overrides (plus the explicit
/// `spd-*` commands that take extracted FDL files).
pub fn find_fdl_entries(info: &PacInfo) -> Result<(PacEntry, PacEntry)> {
    let fdl1 = info.entries.iter().find(|e| is_fdl1_name(&e.name));
    let fdl2 = info.entries.iter().find(|e| is_fdl2_name(&e.name));
    let (fdl1, fdl2) = match (fdl1, fdl2) {
        (Some(a), Some(b)) => (a, b),
        (a, b) => {
            let missing = match (a.is_some(), b.is_some()) {
                (false, false) => "FDL1 and FDL2",
                (false, true) => "FDL1",
                (true, false) => "FDL2",
                (true, true) => unreachable!(),
            };
            let names: Vec<&str> = info.entries.iter().map(|e| e.name.as_str()).collect();
            return Err(BridgeError::InvalidArgument(format!(
                "PAC '{}' has no {missing} loader entry (expected a name starting with \
                 'fdl1'/'fdla' and 'fdl2'/'fdlb', case-insensitive, e.g. fdl1-sign.bin \
                 and fdl2-sign.bin).\nEntries in this PAC: {}\n\
                 If the loaders are not in the PAC, use the explicit spd-flash/spd-frp \
                 commands with the extracted FDL files. FDL load addresses can be \
                 overridden with --fdl1-addr 0x... / --fdl2-addr 0x... (needed when \
                 the chip has no entry in the built-in chip->address table).",
                info.path,
                if names.is_empty() {
                    "(none)".to_string()
                } else {
                    names.join(", ")
                }
            )));
        }
    };
    for (which, e) in [("FDL1", fdl1), ("FDL2", fdl2)] {
        if e.size == 0 {
            return Err(BridgeError::InvalidArgument(format!(
                "PAC entry '{}' is the {which} loader but carries 0 bytes; the PAC is \
                 truncated or uses an operation marker instead of a loader",
                e.name
            )));
        }
    }
    Ok((fdl1.clone(), fdl2.clone()))
}

/// Read one entry's payload, enforcing the declared size and the PAC checksum
/// (the legacy 0x5433 sentinel is accepted). The one-file pipeline reads FDLs
/// and images straight from the archive, so this is the single checked reader.
pub fn read_entry_data(pac_path: &str, entry: &PacEntry) -> Result<Vec<u8>> {
    use std::io::SeekFrom;
    let mut f = std::fs::File::open(pac_path)
        .map_err(|e| BridgeError::Io(format!("read {pac_path}: {e}")))?;
    f.seek(SeekFrom::Start(entry.data_offset))
        .map_err(|e| BridgeError::Io(e.to_string()))?;
    let data = read_up_to(&mut f, entry.size as u64)?;
    if data.len() != entry.size as usize {
        return Err(BridgeError::InvalidArgument(format!(
            "PAC entry '{}' truncated: expected {} bytes, found {}",
            entry.name,
            entry.size,
            data.len()
        )));
    }
    let actual = entry_checksum(&data);
    if entry.checksum != actual && entry.checksum != PAC_ENTRY_LEGACY_CHECKSUM {
        return Err(BridgeError::InvalidArgument(format!(
            "PAC entry '{}' checksum mismatch: stored 0x{:04x}, computed 0x{:04x}",
            entry.name, entry.checksum, actual
        )));
    }
    Ok(data)
}

/// Derive the PAC NV flag from an image/partition name. NV payloads are the
/// RF calibration / IMEI images (`nv`, `nvdata`, `nvitem`, `nvram`, ...).
pub(crate) fn is_nv_name(name: &str) -> bool {
    name.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| token == "nv" || token.starts_with("nv"))
}

/// Reject names that cannot be represented in the fixed 512-byte UTF-16LE
/// slot (the writer caps at 510 bytes, so a longer name would be silently
/// truncated into a different partition name).
pub(crate) fn check_entry_name(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(BridgeError::InvalidArgument(
            "PAC entry name is empty".to_string(),
        ));
    }
    let bytes = name.encode_utf16().count() * 2;
    if bytes > 512 - 2 {
        return Err(BridgeError::InvalidArgument(format!(
            "PAC entry name too long: '{name}' needs {bytes} UTF-16LE bytes (max 510)"
        )));
    }
    Ok(())
}

/// Shared 2560-byte entry-slot builder.
pub(crate) fn build_slot(name: &str, size: u32, is_nv: bool, checksum: u16) -> Vec<u8> {
    let mut slot = vec![0u8; PAC_ENTRY_SIZE];
    encode_name_capped(&mut slot[..512], name, 512);
    slot[PAC_ENTRY_SIZE_OFF..PAC_ENTRY_SIZE_OFF + 4].copy_from_slice(&size.to_le_bytes());
    slot[PAC_ENTRY_IS_NV_OFF..PAC_ENTRY_IS_NV_OFF + 4]
        .copy_from_slice(&(is_nv as u32).to_le_bytes());
    slot[PAC_ENTRY_CHECKSUM_OFF..PAC_ENTRY_CHECKSUM_OFF + 2]
        .copy_from_slice(&checksum.to_le_bytes());
    slot
}

fn check_u32(name: &str, size: u64) -> Result<u32> {
    if size > u32::MAX as u64 {
        return Err(BridgeError::InvalidArgument(format!(
            "file too large for PAC: {name} ({size} bytes exceeds u32)"
        )));
    }
    Ok(size as u32)
}

/// Sanitize an entry name for extraction (mirrors Python: separators to
/// underscore, strip, `part_{index}` fallback; dir collision gets .img).
fn sanitize_extract(name: &str, index: usize, out_dir: &std::path::Path) -> std::path::PathBuf {
    let mut safe = name.replace(['/', '\\'], "_").trim().to_string();
    if safe.is_empty() {
        safe = format!("part_{index}");
    }
    let mut path = out_dir.join(&safe);
    if path.is_dir() {
        path.set_extension("img");
        if path.file_name().is_none() {
            path = out_dir.join(format!("part_{index}.img"));
        }
    }
    path
}

fn read_up_to(f: &mut std::fs::File, mut len: u64) -> Result<Vec<u8>> {
    // Tolerate short reads (sparse footers): return what the file has.
    let mut out = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    while len > 0 {
        let want = (len as usize).min(buf.len());
        let n = f
            .read(&mut buf[..want])
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        len -= n as u64;
    }
    Ok(out)
}

/// `pac-extract <file> <out_dir>` — write payloads, return written paths.
pub fn extract_cli(pac_path: &str, out_dir: &str) -> Result<String> {
    let info = parse_pac(pac_path)?;
    std::fs::create_dir_all(out_dir).map_err(|e| BridgeError::Io(e.to_string()))?;
    let out_path = std::path::Path::new(out_dir);
    let mut f = std::fs::File::open(pac_path).map_err(|e| BridgeError::Io(e.to_string()))?;
    let mut written = Vec::new();
    for e in &info.entries {
        if e.size == 0 {
            continue;
        }
        let dest = sanitize_extract(&e.name, e.index, out_path);
        f.seek(std::io::SeekFrom::Start(e.data_offset))
            .map_err(|e| BridgeError::Io(e.to_string()))?;
        let data = read_up_to(&mut f, e.size as u64)?;
        if data.len() != e.size as usize {
            return Err(BridgeError::InvalidArgument(format!(
                "PAC entry '{}' truncated: expected {} bytes, found {}",
                e.name,
                e.size,
                data.len()
            )));
        }
        let actual = entry_checksum(&data);
        if e.checksum != actual && e.checksum != PAC_ENTRY_LEGACY_CHECKSUM {
            return Err(BridgeError::InvalidArgument(format!(
                "PAC entry '{}' checksum mismatch: stored 0x{:04x}, computed 0x{:04x}",
                e.name, e.checksum, actual
            )));
        }
        std::fs::write(&dest, &data).map_err(|e| BridgeError::Io(e.to_string()))?;
        written.push(dest.to_string_lossy().to_string());
    }
    serde_json::to_string(&written).map_err(|e| BridgeError::Io(e.to_string()))
}

/// `pac-pack <in_dir> <out_pac> [product]` — pack sorted regular files.
pub fn pack_cli(in_dir: &str, out_pac: &str, product: &str) -> Result<String> {
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(in_dir)
        .map_err(|e| BridgeError::Io(format!("read {in_dir}: {e}")))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    if files.is_empty() {
        return Err(BridgeError::InvalidArgument(format!(
            "No files in {in_dir}"
        )));
    }
    if files.len() > 500 {
        return Err(BridgeError::InvalidArgument(format!(
            "Too many files for a PAC: {} (max 500)",
            files.len()
        )));
    }
    let mut entries: Vec<(String, u64, u16, bool)> = Vec::new();
    let mut total: u64 = 0;
    for p in &files {
        let name = p
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        check_entry_name(&name)?;
        let size = p
            .metadata()
            .map_err(|e| BridgeError::Io(e.to_string()))?
            .len();
        check_u32(&name, size)?;
        let checksum = checksum_file(p)?;
        let is_nv = is_nv_name(&name);
        entries.push((name, size, checksum, is_nv));
        total += size;
    }
    if total > u32::MAX as u64 {
        return Err(BridgeError::InvalidArgument(format!(
            "PAC payload too large: {total} bytes exceeds u32 flash-size"
        )));
    }
    let mut out = std::fs::File::create(out_pac).map_err(|e| BridgeError::Io(e.to_string()))?;
    out.write_all(&build_header(entries.len() as u32, total, product)?)
        .map_err(|e| BridgeError::Io(e.to_string()))?;
    for (name, size, checksum, is_nv) in &entries {
        out.write_all(&build_slot(name, *size as u32, *is_nv, *checksum))
            .map_err(|e| BridgeError::Io(e.to_string()))?;
    }
    for p in &files {
        let mut f = std::fs::File::open(p).map_err(|e| BridgeError::Io(e.to_string()))?;
        std::io::copy(&mut f, &mut out).map_err(|e| BridgeError::Io(e.to_string()))?;
    }
    out.write_all(&vec![0u8; PAC_FOOTER_SIZE])
        .map_err(|e| BridgeError::Io(e.to_string()))?;
    Ok(out_pac.to_string())
}

/// `pac-parse <file>` — header + entry table JSON.
pub fn parse_cli(path: &str) -> Result<String> {
    let info = parse_pac(path)?;
    serde_json::to_string_pretty(&info).map_err(|e| BridgeError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_pac(names: &[(&str, u32)]) -> Vec<u8> {
        // Build via the shared writers (what pack_cli emits).
        let total: u64 = names.iter().map(|(_, s)| *s as u64).sum();
        let mut buf = build_header(names.len() as u32, total, "TestProduct").unwrap();
        for (name, size) in names {
            let data = vec![0xABu8; *size as usize];
            buf.extend_from_slice(&build_slot(name, *size, false, entry_checksum(&data)));
        }
        for (_, size) in names {
            buf.extend(std::iter::repeat(0xAB).take(*size as usize));
        }
        buf.extend(vec![0u8; PAC_FOOTER_SIZE]);
        buf
    }

    #[test]
    fn header_and_entries_parse() {
        let buf = synthetic_pac(&[("boot.img", 16), ("system.img", 32)]);
        let dir = std::env::temp_dir().join(format!("fp_pac_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.pac");
        std::fs::write(&path, &buf).unwrap();
        let info = parse_pac(path.to_str().unwrap()).unwrap();
        assert_eq!(info.count, 2);
        assert_eq!(info.total_payload, 48);
        assert_eq!(info.entries[0].name, "boot.img");
        assert_eq!(info.entries[0].size, 16);
        assert_eq!(
            info.entries[1].data_offset as usize,
            PAC_HEADER_SIZE + 2 * PAC_ENTRY_SIZE + 16
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_magic_short_and_count_rejected_like_python() {
        let dir = std::env::temp_dir().join(format!("fp_pac_err_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let w = |n: &str, b: &[u8]| {
            let p = dir.join(n);
            std::fs::write(&p, b).unwrap();
            p
        };
        let short = w("short.pac", &[0u8; 100]);
        assert!(parse_pac(short.to_str().unwrap())
            .unwrap_err()
            .to_string()
            .contains("PAC too short"));
        let mut bad = synthetic_pac(&[("a", 1)]);
        bad[0] = 0x00;
        let badp = w("bad.pac", &bad);
        assert!(parse_pac(badp.to_str().unwrap())
            .unwrap_err()
            .to_string()
            .contains("Bad PAC magic"));
        // count = 0 and count > 500 rejected
        let mut zc = synthetic_pac(&[("a", 1)]);
        zc[PAC_COUNT_OFF..PAC_COUNT_OFF + 4].copy_from_slice(&0u32.to_le_bytes());
        let zcp = w("zero.pac", &zc);
        assert!(parse_pac(zcp.to_str().unwrap())
            .unwrap_err()
            .to_string()
            .contains("Suspicious PAC count"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn utf16_names_drop_lone_surrogates_like_python() {
        // Lone surrogate must be dropped (errors="ignore"), not replaced.
        let mut slot = vec![0u8; 512];
        slot[0..2].copy_from_slice(&0x0041u16.to_le_bytes()); // 'A'
        slot[2..4].copy_from_slice(&0xD800u16.to_le_bytes()); // lone high
        slot[4..6].copy_from_slice(&0x0042u16.to_le_bytes()); // 'B'
        assert_eq!(decode_name(&slot), "AB");
        assert_eq!(decode_name(&[0u8; 512]), "");
    }

    #[test]
    fn writer_caps_match_python_truncation() {
        // 510-byte cap (max_bytes - 2). UTF-16LE: 'x' is [0x78, 0x00], so
        // the tail straddles a unit boundary — byte-exact by construction.
        let mut buf = vec![0u8; 512];
        encode_name_capped(&mut buf, &"x".repeat(1000), 512);
        assert_eq!(buf[506..512], [b'x', 0, b'x', 0, 0, 0]);
        let mut hdr = vec![0u8; PAC_PRODUCT_LEN];
        encode_name_capped(&mut hdr, &"y".repeat(100), PAC_PRODUCT_LEN);
        assert_eq!(hdr[60..64], [b'y', 0, 0, 0]);
    }

    #[test]
    fn sanitize_extract_parity() {
        let dir = std::env::temp_dir();
        let p = sanitize_extract("a/b\\c", 3, &dir);
        assert!(p.ends_with("a_b_c"));
        let p2 = sanitize_extract("   ", 7, &dir);
        assert!(p2.ends_with("part_7"));
    }

    #[test]
    fn checksum_is_additive_payload_sum() {
        assert_eq!(entry_checksum(&[]), 0);
        assert_eq!(entry_checksum(&[1, 2, 3]), 6);
        assert_eq!(entry_checksum(&[0xff, 0x02]), 0x0101);
    }

    #[test]
    fn nv_flag_is_derived_from_name() {
        assert!(is_nv_name("nv.bin"));
        assert!(is_nv_name("nvdata.img"));
        assert!(is_nv_name("modem_nv.img"));
        assert!(is_nv_name("NVITEM.bin"));
        assert!(!is_nv_name("boot.img"));
        assert!(!is_nv_name("inventory.img"));
    }

    #[test]
    fn oversized_entry_name_is_rejected() {
        assert!(check_entry_name("boot.img").is_ok());
        let err = check_entry_name(&"x".repeat(256)).unwrap_err();
        assert!(err.to_string().contains("too long"), "{err}");
        assert!(check_entry_name("   ").is_err());
    }

    #[test]
    fn pack_extract_roundtrip_verifies_checksum_and_nv() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("fp_pac_rt_{}_{stamp}", std::process::id()));
        let in_dir = root.join("in");
        let out_dir = root.join("out");
        std::fs::create_dir_all(&in_dir).unwrap();
        let boot = b"BOOT-IMAGE-DATA".to_vec();
        let nv = vec![0x11u8; 64];
        std::fs::write(in_dir.join("boot.img"), &boot).unwrap();
        std::fs::write(in_dir.join("nvdata.bin"), &nv).unwrap();
        let pac = root.join("out.pac");
        pack_cli(
            in_dir.to_str().unwrap(),
            pac.to_str().unwrap(),
            "TestProduct",
        )
        .unwrap();

        let info = parse_pac(pac.to_str().unwrap()).unwrap();
        assert_eq!(info.count, 2);
        let boot_entry = info.entries.iter().find(|e| e.name == "boot.img").unwrap();
        let nv_entry = info
            .entries
            .iter()
            .find(|e| e.name == "nvdata.bin")
            .unwrap();
        assert_eq!(boot_entry.checksum, entry_checksum(&boot));
        assert_eq!(nv_entry.checksum, entry_checksum(&nv));
        assert!(!boot_entry.is_nv);
        assert!(nv_entry.is_nv);

        extract_cli(pac.to_str().unwrap(), out_dir.to_str().unwrap()).unwrap();
        assert_eq!(std::fs::read(out_dir.join("boot.img")).unwrap(), boot);
        assert_eq!(std::fs::read(out_dir.join("nvdata.bin")).unwrap(), nv);
        let _ = std::fs::remove_dir_all(&root);
    }

    // ---- one-file PAC pipeline: loader discovery + entry classification ----

    fn entry(index: usize, name: &str, size: u64, is_nv: bool) -> PacEntry {
        PacEntry {
            index,
            name: name.to_string(),
            size,
            is_nv,
            checksum: 0,
            data_offset: 0,
        }
    }

    fn info_with(names: &[(&str, u64, bool)]) -> PacInfo {
        PacInfo {
            path: "test.pac".to_string(),
            count: names.len() as u32,
            flash_size: 0,
            entries: names
                .iter()
                .enumerate()
                .map(|(i, (n, s, nv))| entry(i, n, *s, *nv))
                .collect(),
            total_payload: names.iter().map(|(_, s, _)| *s as u64).sum(),
            crc_ok: None,
        }
    }

    #[test]
    fn fdl_discovery_accepts_case_known_and_legacy_names() {
        for (n1, n2) in [
            ("fdl1-sign.bin", "fdl2-sign.bin"),
            ("FDL1.BIN", "FDL2.BIN"),
            ("Fdl1", "Fdl2"),
            ("fdl1-dl.bin", "fdl2-dl.bin"),
            ("FDLA", "FDLB"),
            ("path/to/fdl1-sign.bin", "fdl2.bin"),
        ] {
            let info = info_with(&[("boot.img", 10, false), (n1, 4, false), (n2, 8, false)]);
            let (a, b) = find_fdl_entries(&info).unwrap();
            assert_eq!(a.name, n1, "FDL1 discovery failed for {n1}");
            assert_eq!(b.name, n2, "FDL2 discovery failed for {n2}");
        }
    }

    #[test]
    fn fdl_missing_error_lists_names_and_escape_hatch() {
        let info = info_with(&[("boot.img", 10, false), ("settings.xml", 4, false)]);
        let err = find_fdl_entries(&info).unwrap_err().to_string();
        assert!(err.contains("no FDL1 and FDL2"), "{err}");
        assert!(err.contains("boot.img, settings.xml"), "{err}");
        assert!(err.contains("--fdl1-addr"), "{err}");
        assert!(err.contains("--fdl2-addr"), "{err}");

        // Only FDL1 present: the message must name the missing one.
        let only1 = info_with(&[("fdl1.bin", 4, false), ("boot.img", 10, false)]);
        let err = find_fdl_entries(&only1).unwrap_err().to_string();
        assert!(err.contains("no FDL2 loader"), "{err}");
        assert!(!err.contains("no FDL1 and FDL2"), "{err}");

        // A zero-size loader slot is unusable, not silently accepted.
        let empty_loader = info_with(&[("fdl1.bin", 0, false), ("fdl2.bin", 8, false)]);
        let err = find_fdl_entries(&empty_loader).unwrap_err().to_string();
        assert!(err.contains("0 bytes"), "{err}");
    }

    #[test]
    fn entry_classification_flash_vs_skip() {
        assert_eq!(
            classify_pac_entry(&entry(0, "boot.img", 16, false)),
            PacEntryKind::Partition
        );
        assert_eq!(
            classify_pac_entry(&entry(0, "system.img", 16, false)),
            PacEntryKind::Partition
        );
        assert_eq!(
            classify_pac_entry(&entry(0, "FDL1-SIGN.BIN", 16, false)),
            PacEntryKind::Fdl1
        );
        assert_eq!(
            classify_pac_entry(&entry(0, "fdla.bin", 16, false)),
            PacEntryKind::Fdl1
        );
        assert_eq!(
            classify_pac_entry(&entry(0, "fdl2-sign.bin", 16, false)),
            PacEntryKind::Fdl2
        );
        assert_eq!(
            classify_pac_entry(&entry(0, "FDLB", 16, false)),
            PacEntryKind::Fdl2
        );
        assert_eq!(
            classify_pac_entry(&entry(0, "partition.xml", 16, false)),
            PacEntryKind::Xml
        );
        assert_eq!(
            classify_pac_entry(&entry(0, "settings.XML", 16, false)),
            PacEntryKind::Xml
        );
        assert_eq!(
            classify_pac_entry(&entry(0, "nvitem.bin", 16, true)),
            PacEntryKind::Nv
        );
        assert_eq!(
            classify_pac_entry(&entry(0, "NVDATA.img", 16, false)),
            PacEntryKind::Nv
        );
        // NV flag wins over a partition-looking name.
        assert_eq!(
            classify_pac_entry(&entry(0, "modem.bin", 16, true)),
            PacEntryKind::Nv
        );
        // Zero-size markers are skipped even when the name looks flashable.
        assert_eq!(
            classify_pac_entry(&entry(0, "boot.img", 0, false)),
            PacEntryKind::Empty
        );
        assert_eq!(
            classify_pac_entry(&entry(0, "fdl1.bin", 0, false)),
            PacEntryKind::Empty
        );
        // NV token matching is whole-token (inventory is not NV).
        assert_eq!(
            classify_pac_entry(&entry(0, "inventory.img", 16, false)),
            PacEntryKind::Partition
        );
    }

    #[test]
    fn entry_partition_name_strips_image_extensions_only() {
        assert_eq!(entry_partition_name("boot.img"), "boot");
        assert_eq!(entry_partition_name("system.bin"), "system");
        assert_eq!(entry_partition_name("UPPER.IMG"), "UPPER");
        assert_eq!(entry_partition_name("super.image"), "super");
        assert_eq!(entry_partition_name("dir/vendor.img"), "vendor");
        assert_eq!(entry_partition_name("persist"), "persist");
        assert_eq!(entry_partition_name("weird.dat"), "weird.dat");
    }

    #[test]
    fn read_entry_data_verifies_checksum_and_size() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("fp_pac_entry_{}_{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // synthetic_pac fills payloads with 0xAB and writes the matching sum.
        let payload = vec![0xABu8; 9];
        let buf = synthetic_pac(&[("boot.img", payload.len() as u32)]);
        let path = dir.join("t.pac");
        std::fs::write(&path, &buf).unwrap();
        let info = parse_pac(path.to_str().unwrap()).unwrap();
        let data = read_entry_data(path.to_str().unwrap(), &info.entries[0]).unwrap();
        assert_eq!(data, payload);

        // Corrupt the entry table checksum: the reader must refuse the payload.
        let mut bad = buf.clone();
        bad[PAC_HEADER_SIZE + PAC_ENTRY_CHECKSUM_OFF..PAC_HEADER_SIZE + PAC_ENTRY_CHECKSUM_OFF + 2]
            .copy_from_slice(&0x1234u16.to_le_bytes());
        let bad_path = dir.join("bad.pac");
        std::fs::write(&bad_path, &bad).unwrap();
        let bad_info = parse_pac(bad_path.to_str().unwrap()).unwrap();
        let err = read_entry_data(bad_path.to_str().unwrap(), &bad_info.entries[0])
            .unwrap_err()
            .to_string();
        assert!(err.contains("checksum mismatch"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- BP_R2 (SUPER PAC) synthetic coverage ----

    fn build_bp_pac(entries: &[(&str, &str, &[u8])], encrypted: bool) -> Vec<u8> {
        // Layout assembled from the documented BP_R2 format (see the BP
        // section above): 2124B header, 2580B rows, then payload data.
        let count = entries.len() as u32;
        let table_off = PAC_HEADER_SIZE as u32;
        let mut table = vec![0u8; entries.len() * BP_CELL_SIZE];
        let mut data: Vec<u8> = Vec::new();
        let data_start = table_off + (entries.len() as u32) * BP_CELL_SIZE as u32;
        let mut cursor = data_start as u64;
        for (i, (id, file, payload)) in entries.iter().enumerate() {
            let row = &mut table[i * BP_CELL_SIZE..(i + 1) * BP_CELL_SIZE];
            row[0..4].copy_from_slice(&(BP_CELL_SIZE as u32).to_le_bytes());
            encode_name_capped(&mut row[4..516], id, 512);
            encode_name_capped(&mut row[516..1028], file, 512);
            let len = payload.len() as u64;
            row[BP_E_LEN_HI..BP_E_LEN_HI + 4]
                .copy_from_slice(&((len >> 32) as u32).to_le_bytes());
            row[BP_E_OFF_HI..BP_E_OFF_HI + 4]
                .copy_from_slice(&((cursor >> 32) as u32).to_le_bytes());
            row[BP_E_LEN..BP_E_LEN + 4].copy_from_slice(&(len as u32).to_le_bytes());
            let flag: u32 = if payload.is_empty() { 0 } else { 1 };
            row[BP_E_FLAG..BP_E_FLAG + 4].copy_from_slice(&flag.to_le_bytes());
            row[1548..1552].copy_from_slice(&1u32.to_le_bytes());
            row[BP_E_OFF..BP_E_OFF + 4].copy_from_slice(&(cursor as u32).to_le_bytes());
            row[BP_E_KIND..BP_E_KIND + 4].copy_from_slice(&1u32.to_le_bytes());
            data.extend_from_slice(payload);
            cursor += payload.len() as u64;
        }
        let table_crc = crc16_modbus(&table, 0);
        if encrypted {
            let mask = 0xEEu8;
            for b in &mut table {
                *b ^= mask;
            }
            // mask recovery uses encoded[0] ^ 0x14 == mask (dwSize low byte)
            debug_assert_eq!(table[0] ^ 0x14, mask);
        }
        let total = data_start as usize + data.len();
        let mut buf = vec![0u8; total];
        buf[table_off as usize..table_off as usize + table.len()].copy_from_slice(&table);
        buf[data_start as usize..].copy_from_slice(&data);
        // header
        encode_name_capped(&mut buf[0..44], "BP_R2.0.0", 44);
        buf[44..48].copy_from_slice(&((total >> 32) as u32).to_le_bytes());
        buf[48..52].copy_from_slice(&(total as u32).to_le_bytes());
        encode_name_capped(&mut buf[52..564], "TESTPROD", 512);
        buf[BP_COUNT_OFF..BP_COUNT_OFF + 4].copy_from_slice(&count.to_le_bytes());
        buf[BP_TABLE_OFF..BP_TABLE_OFF + 4].copy_from_slice(&table_off.to_le_bytes());
        if encrypted {
            buf[BP_ENCRYPTED_OFF..BP_ENCRYPTED_OFF + 2].copy_from_slice(&1u16.to_le_bytes());
            buf[BP_TABLE_CRC_OFF..BP_TABLE_CRC_OFF + 2].copy_from_slice(&table_crc.to_le_bytes());
            buf[BP_TABLE_SIZE_OFF..BP_TABLE_SIZE_OFF + 4]
                .copy_from_slice(&(count * BP_CELL_SIZE as u32).to_le_bytes());
        }
        buf[BP_MAGIC_OFF..BP_MAGIC_OFF + 4].copy_from_slice(&BP_MAGIC.to_le_bytes());
        let file_crc = crc16_modbus(&buf[PAC_HEADER_SIZE..], 0);
        buf[BP_FILE_CRC_OFF..BP_FILE_CRC_OFF + 2].copy_from_slice(&file_crc.to_le_bytes());
        let hdr_crc = crc16_modbus(&buf[..BP_HDR_CRC_OFF], 0);
        buf[BP_HDR_CRC_OFF..BP_HDR_CRC_OFF + 2].copy_from_slice(&hdr_crc.to_le_bytes());
        buf
    }

    #[test]
    fn crc16_modbus_check_value() {
        // CRC-16/MODBUS("123456789") == 0x4B37 (init 0xFFFF form);
        // BP chains run with init 0 (see parse_bp_pac).
        assert_eq!(crc16_modbus(b"123456789", 0xFFFF), 0x4B37);
    }

    #[test]
    fn bp_plain_parses_entries_and_crc() {
        let dir = std::env::temp_dir().join(format!("bp-pac-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("plain.pac");
        std::fs::write(
            &path,
            build_bp_pac(
                &[("FDL", "fdl1-sign.bin", &[1, 2, 3, 4]), ("BOOT", "boot.img", &[9; 8])],
                false,
            ),
        )
        .unwrap();
        let info = parse_pac(path.to_str().unwrap()).unwrap();
        assert_eq!(info.count, 2);
        assert_eq!(info.crc_ok, Some(true));
        assert_eq!(info.entries[0].name, "fdl1-sign.bin");
        assert_eq!(info.entries[0].size, 4);
        assert_eq!(info.entries[1].name, "boot.img");
        assert_eq!(info.entries[1].size, 8);
        let boot = read_entry_data(path.to_str().unwrap(), &info.entries[1]).unwrap();
        assert_eq!(boot, vec![9u8; 8]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bp_encrypted_table_parses_identically() {
        let dir = std::env::temp_dir().join(format!("bp-pac-enc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("enc.pac");
        std::fs::write(
            &path,
            build_bp_pac(&[("FDL2", "fdl2-sign.bin", &[5, 6, 7])], true),
        )
        .unwrap();
        let info = parse_pac(path.to_str().unwrap()).unwrap();
        assert_eq!(info.entries[0].name, "fdl2-sign.bin");
        assert_eq!(info.crc_ok, Some(true));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bp_rejects_tampered_header_and_size_mismatch() {
        let dir = std::env::temp_dir().join(format!("bp-pac-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = build_bp_pac(&[("FDL", "fdl1-sign.bin", &[1])], false);

        let mut bad = good.clone();
        bad[100] ^= 0xFF; // inside header CRC range
        let bad_path = dir.join("badcrc.pac");
        std::fs::write(&bad_path, &bad).unwrap();
        assert!(parse_pac(bad_path.to_str().unwrap()).is_err());

        let short_path = dir.join("short.pac");
        std::fs::write(&short_path, &good[..good.len() - 10]).unwrap();
        assert!(parse_pac(short_path.to_str().unwrap()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
