//! Huawei UPDATE.APP parsing and extraction (native, read-only).
//!
//! Format (public documentation, YKG/huawei_UPDATE.APP_unpacktool and the
//! HarmonyOS NEXT unpack tool): a 92-byte zero header, then blocks:
//!
//!   55 AA 5A A5 | block header length (u32 BE) | magic 0x00000001 |
//!   hardware id (8) | sequence (u32) | partition data length (u32) |
//!   date (16) | time (16) | partition name (16) | zero (16) |
//!   header checksum (2) | checksum chunk size (2, 0x1000) | zero (2) |
//!   checksum table (header length - 98) | partition data | 4-byte pad
//!
//! Base/Cust/Preload packages are separate UPDATE.APP files. Partitions
//! larger than 4160749568 bytes are split into blocks sharing the same name.
//! Checksum verification uses Huawei's customized CRC16 and is not
//! implemented here - the listing reports the table size instead.

use crate::error::{BridgeError, Result};
use serde::Serialize;

/// Bytes before the first block.
pub const HEADER_SKIP: usize = 92;
/// Fixed block header up to (excluding) the checksum table.
pub const BLOCK_FIXED: usize = 98;
pub const BLOCK_MAGIC: [u8; 4] = [0x55, 0xAA, 0x5A, 0xA5];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateEntry {
    pub index: usize,
    pub name: String,
    /// Absolute offset of the partition data in the file.
    pub offset: u64,
    /// Absolute offset of this block's header in the file.
    pub header_offset: u64,
    /// Declared block header length (fixed part + checksum table).
    pub header_len: u32,
    pub length: u64,
    pub date: String,
    pub time: String,
    /// Size of the per-0x1000 checksum table (header length - 98).
    pub checksum_table: usize,
}

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn field_str(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

/// Parse every block of an UPDATE.APP image held in memory.
pub fn parse_update_app(data: &[u8]) -> Result<Vec<UpdateEntry>> {
    if data.len() < HEADER_SKIP + BLOCK_FIXED {
        return Err(BridgeError::InvalidArgument(
            "not an UPDATE.APP: file shorter than the 92-byte header + one block".to_string(),
        ));
    }
    if data[..HEADER_SKIP].iter().any(|&b| b != 0) {
        return Err(BridgeError::InvalidArgument(
            "not an UPDATE.APP: the 92-byte header is not zero-filled".to_string(),
        ));
    }
    let mut entries = Vec::new();
    let mut pos = HEADER_SKIP;
    while pos + BLOCK_FIXED <= data.len() {
        let block = &data[pos..];
        if block[..4] != BLOCK_MAGIC {
            // Trailing zero padding (4-byte alignment) ends the file.
            if block.iter().all(|&b| b == 0) {
                break;
            }
            return Err(BridgeError::InvalidArgument(format!(
                "bad block magic at offset {pos:#x}"
            )));
        }
        let header_len = be_u32(&block[4..8]) as usize;
        if header_len < BLOCK_FIXED {
            return Err(BridgeError::InvalidArgument(format!(
                "block header length {header_len} < {BLOCK_FIXED} at offset {pos:#x}"
            )));
        }
        if be_u32(&block[8..12]) != 1 {
            return Err(BridgeError::InvalidArgument(format!(
                "bad block marker at offset {pos:#x}"
            )));
        }
        let data_len = be_u32(&block[24..28]) as u64;
        let data_start = pos as u64 + header_len as u64;
        let data_end = data_start + data_len;
        if data_end > data.len() as u64 {
            return Err(BridgeError::InvalidArgument(format!(
                "block at {pos:#x} claims {data_len} data bytes past EOF"
            )));
        }
        entries.push(UpdateEntry {
            index: entries.len(),
            header_offset: pos as u64,
            header_len: header_len as u32,
            name: field_str(&block[60..76]),
            offset: data_start,
            length: data_len,
            date: field_str(&block[28..44]),
            time: field_str(&block[44..60]),
            checksum_table: header_len - BLOCK_FIXED,
        });
        pos = ((data_end as usize) + 3) & !3;
    }
    if entries.is_empty() {
        return Err(BridgeError::InvalidArgument(
            "no UPDATE.APP blocks found".to_string(),
        ));
    }
    Ok(entries)
}

/// Sanitize a partition name into a safe single-component file name.
pub fn sanitize_name(name: &str, index: usize) -> String {
    let replaced = name.trim().replace(['/', '\\'], "_");
    let cleaned: String = replaced
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    // trim_matches('.') kills leading dots (hidden files) and any "..".
    let trimmed = cleaned.trim_matches('.').to_string();
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '_') {
        format!("partition_{index}")
    } else {
        trimmed
    }
}

fn read_file(file: &str) -> Result<Vec<u8>> {
    std::fs::read(file).map_err(|e| BridgeError::Io(format!("{file}: {e}")))
}

/// `hu_update_list` flow.
pub fn flow_hu_update_list(file: &str, out: &mut Vec<String>) -> Result<()> {
    out.push(format!("HUAWEI UPDATE.APP - LIST  {file}"));
    if file.is_empty() {
        return Err(BridgeError::InvalidArgument(
            "UPDATE.APP path required (--file /path/UPDATE.APP)".to_string(),
        ));
    }
    let entries = parse_update_app(&read_file(file)?)?;
    let total: u64 = entries.iter().map(|e| e.length).sum();
    out.push(format!(
        "  {} block(s), {} image bytes total.",
        entries.len(),
        total
    ));
    for e in &entries {
        out.push(format!(
            "    [{:>3}] {:<16} {:>12} bytes @ {:#x}  {} {}  crc_table={}",
            e.index, e.name, e.length, e.offset, e.date, e.time, e.checksum_table
        ));
    }
    out.push("  Checksums use Huawei's customized CRC16 and are not verified here.".to_string());
    Ok(())
}

/// `hu_update_extract` flow: write selected (or all) partitions to a folder.
pub fn flow_hu_update_extract(
    file: &str,
    out_dir: &str,
    only: Option<&str>,
    out: &mut Vec<String>,
) -> Result<()> {
    let dir = if out_dir.is_empty() {
        "UPDATE_extract"
    } else {
        out_dir
    };
    out.push(format!("HUAWEI UPDATE.APP - EXTRACT  {file}  ->  {dir}"));
    if file.is_empty() {
        return Err(BridgeError::InvalidArgument(
            "UPDATE.APP path required (--file /path/UPDATE.APP)".to_string(),
        ));
    }
    let data = read_file(file)?;
    let entries = parse_update_app(&data)?;
    let wanted = only.map(|o| o.trim().to_ascii_uppercase());
    std::fs::create_dir_all(dir).map_err(|e| BridgeError::Io(format!("{dir}: {e}")))?;
    let mut written = 0usize;
    for e in &entries {
        if let Some(w) = &wanted {
            if !e.name.to_ascii_uppercase().contains(w.as_str()) {
                continue;
            }
        }
        let mut name = sanitize_name(&e.name, e.index);
        let mut path = std::path::Path::new(dir).join(&name);
        // Split partitions share a name: keep every block.
        if path.exists() {
            name = format!("{name}-{}", e.index);
            path = std::path::Path::new(dir).join(&name);
        }
        let start = e.offset as usize;
        let end = start + e.length as usize;
        std::fs::write(&path, &data[start..end])
            .map_err(|err| BridgeError::Io(format!("{}: {err}", path.display())))?;
        written += 1;
        out.push(format!("    wrote {:<24} {} bytes", name, e.length));
    }
    if written == 0 {
        out.push(format!("  No partition matched {:?}.", only.unwrap_or("")));
    } else {
        out.push(format!("  {written} image(s) written to {dir}."));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_app(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = vec![0u8; HEADER_SKIP];
        for (name, data) in entries {
            out.extend_from_slice(&BLOCK_MAGIC);
            out.extend_from_slice(&(BLOCK_FIXED as u32).to_be_bytes());
            out.extend_from_slice(&1u32.to_be_bytes());
            out.extend_from_slice(&[0u8; 8]); // hwid
            out.extend_from_slice(&0u32.to_be_bytes()); // sequence
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            let mut date = [0u8; 16]; // date (16)
            date[..10].copy_from_slice(b"2024-01-01");
            out.extend_from_slice(&date);
            let mut tod = [0u8; 16]; // time (16)
            tod[..8].copy_from_slice(b"12:00:00");
            out.extend_from_slice(&tod);
            let mut n = [0u8; 16];
            n[..name.len().min(16)].copy_from_slice(&name.as_bytes()[..name.len().min(16)]);
            out.extend_from_slice(&n);
            out.extend_from_slice(&[0u8; 16]); // zero
            out.extend_from_slice(&0u16.to_be_bytes()); // header checksum
            out.extend_from_slice(&0x1000u16.to_be_bytes()); // chunk size
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(data);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        }
        out
    }

    #[test]
    fn parses_blocks_in_order() {
        let app = build_app(&[("SYSTEM", &[1, 2, 3, 4]), ("BOOT", &[9; 8])]);
        let entries = parse_update_app(&app).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "SYSTEM");
        assert_eq!(entries[0].length, 4);
        assert_eq!(entries[1].name, "BOOT");
        assert_eq!(entries[1].length, 8);
        assert_eq!(
            &app[entries[1].offset as usize..entries[1].offset as usize + 8],
            &[9u8; 8]
        );
    }

    #[test]
    fn rejects_non_update_files() {
        assert!(parse_update_app(b"hello").is_err());
        assert!(parse_update_app(&vec![7u8; 4096]).is_err());
        let mut app = build_app(&[("SYSTEM", &[1])]);
        app[HEADER_SKIP + 0] = 0; // corrupt first magic
        app[HEADER_SKIP + 1] = 0;
        assert!(parse_update_app(&app).is_err());
        let mut app2 = build_app(&[("SYSTEM", &[1])]);
        app2[HEADER_SKIP + 24 + 3] = 0xff; // data length past EOF
        assert!(parse_update_app(&app2).is_err());
    }

    #[test]
    fn sanitizes_hostile_names() {
        assert_eq!(sanitize_name("../EVIL", 1), "_EVIL"); // no separators survive
        assert_eq!(sanitize_name("a/b\\c", 2), "a_b_c");
        assert_eq!(sanitize_name("..", 3), "partition_3");
        assert_eq!(sanitize_name("   ", 4), "partition_4");
        assert_eq!(sanitize_name(".hidden", 5), "hidden");
        assert_eq!(sanitize_name("SYS TEM", 6), "SYS_TEM");
    }

    #[test]
    fn extracts_all_and_filters() {
        let tmp = std::env::temp_dir().join(format!("hu-update-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let app_path = tmp.join("UPDATE.APP");
        std::fs::write(
            &app_path,
            build_app(&[("SYSTEM", &[1, 2, 3]), ("../EVIL", &[7, 7]), ("BOOT", &[5])]),
        )
        .unwrap();
        let app = app_path.to_str().unwrap();

        let mut out = Vec::new();
        flow_hu_update_extract(app, tmp.join("all").to_str().unwrap(), None, &mut out).unwrap();
        assert_eq!(std::fs::read(tmp.join("all/SYSTEM")).unwrap(), vec![1, 2, 3]);
        assert_eq!(std::fs::read(tmp.join("all/BOOT")).unwrap(), vec![5]);
        // Traversal name stays inside the output dir.
        assert_eq!(std::fs::read(tmp.join("all/_EVIL")).unwrap(), vec![7, 7]);
        assert!(!tmp.join("EVIL").exists());

        let mut out2 = Vec::new();
        flow_hu_update_extract(
            app,
            tmp.join("one").to_str().unwrap(),
            Some("boot"),
            &mut out2,
        )
        .unwrap();
        assert!(tmp.join("one/BOOT").exists());
        assert!(!tmp.join("one/SYSTEM").exists());
        std::fs::remove_dir_all(&tmp).ok();
    }
}
