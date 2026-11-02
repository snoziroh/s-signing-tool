//! Installer names for the files of an MSI that a token's package carries.
//!
//! An MSI keeps the files of its cabinet under their `File` keys, so after
//! extraction a cabinet member is named like `_4B646B48...`. The `File` table of
//! the same database gives the name the file keeps. The table streams are read
//! here from files the archive layer already extracted; the installer engine
//! never opens the database.
use std::{collections::HashMap, path::PathBuf};

/// One row of the `File` table: `File`, `Component_` and `FileName` are 2-byte
/// string references, `FileSize` is 4 bytes, and the last four columns are 2 bytes.
const FILE_ROW_BYTES: usize = 18;
/// Column positions of the references read here, in stream order.
const FILE_KEY: usize = 0;
const FILE_NAME: usize = 2;

/// Installer name of every `File` key, keyed by the key in lower case. Empty when
/// the tables are missing or use a layout that is not read here.
pub fn file_names(files: &[PathBuf]) -> HashMap<String, String> {
    let stream = |name: &str| {
        files
            .iter()
            .find(|path| path.file_name().and_then(|file| file.to_str()) == Some(name))
            .and_then(|path| std::fs::read(path).ok())
    };
    let (Some(pool), Some(data), Some(table)) = (
        stream("!_StringPool"),
        stream("!_StringData"),
        stream("!File"),
    ) else {
        return HashMap::new();
    };
    match string_pool(&pool, &data) {
        Some(strings) => file_table(&table, &strings),
        None => HashMap::new(),
    }
}

/// The installer name of an archive member whose path ends in a `File` key. The
/// directory part of the path is kept.
pub fn installer_name(archive_path: &str, names: &HashMap<String, String>) -> Option<String> {
    let split = archive_path.rfind(['\\', '/']).map_or(0, |index| index + 1);
    let (directory, file) = archive_path.split_at(split);
    let name = names.get(&file.to_ascii_lowercase())?;
    Some(format!("{directory}{name}"))
}

/// Every string of the pool, with index 0 as the empty string.
fn string_pool(pool: &[u8], data: &[u8]) -> Option<Vec<String>> {
    let header = u32::from_le_bytes(pool.get(..4)?.try_into().ok()?);
    // Wide string references are flagged in the high half; they are not read here.
    if header & 0xFFFF_0000 != 0 {
        return None;
    }
    let codepage = header & 0xFFFF;
    let mut strings = vec![String::new()];
    let mut position = 0;
    for entry in pool[4..].as_chunks::<4>().0 {
        let size = usize::from(u16::from_le_bytes([entry[0], entry[1]]));
        let bytes = data.get(position..position + size)?;
        strings.push(decode(bytes, codepage));
        position += size;
    }
    Some(strings)
}

/// Table text is in the database's code page. UTF-8 is decoded as such; anything
/// else is read as Latin-1, which is exact for the ASCII names installers use.
fn decode(bytes: &[u8], codepage: u32) -> String {
    if codepage == 65001 {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        bytes.iter().map(|&byte| char::from(byte)).collect()
    }
}

/// `File` key → long file name. The columns are stored one after another, so the
/// reference for a row sits at the column's start plus two bytes per row.
fn file_table(table: &[u8], strings: &[String]) -> HashMap<String, String> {
    let mut names = HashMap::new();
    if table.is_empty() || !table.len().is_multiple_of(FILE_ROW_BYTES) {
        return names;
    }
    let rows = table.len() / FILE_ROW_BYTES;
    let reference = |column: usize, row: usize| {
        let at = (column * rows + row) * 2;
        let index = usize::from(u16::from_le_bytes([*table.get(at)?, *table.get(at + 1)?]));
        strings.get(index)
    };
    for row in 0..rows {
        let (Some(key), Some(file)) = (reference(FILE_KEY, row), reference(FILE_NAME, row)) else {
            continue;
        };
        // FileName is "short|long"; the long name is the one the file keeps.
        let name = file.rsplit('|').next().unwrap_or_default();
        if !name.is_empty() {
            names.insert(key.to_ascii_lowercase(), name.to_string());
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The three table streams of a database whose `File` table has one row per
    /// `(key, file name)` pair. Strings are numbered from 1 in pool order.
    fn streams(rows: &[(&str, &str)]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut pool = 0x4E4u32.to_le_bytes().to_vec();
        let mut data = Vec::new();
        for text in rows.iter().flat_map(|(key, name)| [*key, *name]) {
            pool.extend((text.len() as u16).to_le_bytes());
            pool.extend(1u16.to_le_bytes());
            data.extend(text.as_bytes());
        }
        let mut table = Vec::new();
        for row in 0..rows.len() {
            table.extend(((1 + 2 * row) as u16).to_le_bytes());
        }
        table.extend(std::iter::repeat_n(0u8, rows.len() * 2));
        for row in 0..rows.len() {
            table.extend(((2 + 2 * row) as u16).to_le_bytes());
        }
        table.extend(std::iter::repeat_n(0u8, rows.len() * 12));
        (pool, data, table)
    }

    #[test]
    fn cabinet_members_take_the_names_of_their_file_keys() {
        let (pool, data, table) =
            streams(&[("_4B646B48", "BkavCA.dll"), ("_ED6152E5", "libeay32.dll")]);
        let names = file_table(&table, &string_pool(&pool, &data).unwrap());
        assert_eq!(names["_4b646b48"], "BkavCA.dll");
        assert_eq!(
            installer_name("_ED6152E5", &names).as_deref(),
            Some("libeay32.dll")
        );
        assert_eq!(
            installer_name("$SYSDIR\\_4B646B48", &names).as_deref(),
            Some("$SYSDIR\\BkavCA.dll")
        );
        assert_eq!(installer_name("unrelated.dll", &names), None);
    }

    #[test]
    fn the_long_name_of_a_short_and_long_pair_is_kept() {
        let (pool, data, table) = streams(&[("_1", "BKAVCA~1.DLL|BkavCA.dll")]);
        let names = file_table(&table, &string_pool(&pool, &data).unwrap());
        assert_eq!(names["_1"], "BkavCA.dll");
    }

    #[test]
    fn unknown_layouts_are_not_read() {
        let (mut pool, data, table) = streams(&[("_1", "a.dll")]);
        pool[3] = 0x80;
        assert!(string_pool(&pool, &data).is_none());
        assert!(file_table(&table[..table.len() - 1], &[String::new()]).is_empty());
    }
}
