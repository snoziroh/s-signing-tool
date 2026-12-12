// Certificates read from USB tokens, remembered between runs.
//
// Only public data is kept: the certificate itself and which token it was read
// from. No PIN, no key handle and no private key ever touches this file. A
// certificate is "available" while its token is plugged in; otherwise it is
// shown as "read" (saved) until the token comes back or the user removes it.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    path::PathBuf,
};

/// The token a certificate was read from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct TokenRef {
    pub label: String,
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
}

impl TokenRef {
    /// PKCS#11 pads text fields with spaces or NULs.
    pub fn clean(label: &str, manufacturer: &str, model: &str, serial: &str) -> Self {
        let tidy = |s: &str| s.trim_end_matches('\0').trim().to_owned();
        Self {
            label: tidy(label),
            manufacturer: tidy(manufacturer),
            model: tidy(model),
            serial: tidy(serial),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedCert {
    pub der_base64: String,
    #[serde(default)]
    pub token: TokenRef,
    /// RFC 3339, local time.
    pub first_read: String,
    pub last_seen: String,
}

impl SavedCert {
    pub fn der(&self) -> Option<Vec<u8>> {
        STANDARD.decode(&self.der_base64).ok()
    }

    /// Stable within one build; only used to name an entry between the UI and this process.
    pub fn key(&self) -> String {
        let mut hasher = DefaultHasher::new();
        self.der_base64.hash(&mut hasher);
        format!("{:016x}", hasher.finish())
    }
}

#[derive(Serialize, Deserialize)]
struct FileFormat {
    version: u32,
    certificates: Vec<SavedCert>,
}

const VERSION: u32 = 1;

#[derive(Default)]
pub struct SavedStore {
    path: PathBuf,
    items: Vec<SavedCert>,
}

impl SavedStore {
    /// Reads the saved list; a missing or unreadable file is an empty list.
    pub fn load(path: PathBuf) -> Self {
        let items = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<FileFormat>(&bytes).ok())
            .map(|file| file.certificates)
            .unwrap_or_default();
        Self { path, items }
    }

    pub fn items(&self) -> &[SavedCert] {
        &self.items
    }

    /// Remembers a certificate that was just read from a plugged token, or
    /// refreshes when it was last seen and which token holds it.
    pub fn record(&mut self, der: &[u8], token: &TokenRef, now: &str) {
        let encoded = STANDARD.encode(der);
        match self.items.iter_mut().find(|c| c.der_base64 == encoded) {
            Some(existing) => {
                existing.last_seen = now.to_owned();
                if existing.token != *token && !token.serial.is_empty() {
                    existing.token = token.clone();
                }
            }
            None => self.items.push(SavedCert {
                der_base64: encoded,
                token: token.clone(),
                first_read: now.to_owned(),
                last_seen: now.to_owned(),
            }),
        }
    }

    /// Removes one saved certificate by the key the UI was given.
    pub fn forget(&mut self, key: &str) -> bool {
        let before = self.items.len();
        self.items.retain(|c| c.key() != key);
        self.items.len() != before
    }

    /// Writes through a temporary file so a crash never leaves half a list.
    pub fn save(&self) -> Result<(), String> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let bytes = serde_json::to_vec_pretty(&FileFormat {
            version: VERSION,
            certificates: self.items.clone(),
        })
        .map_err(|e| e.to_string())?;
        let temp = self.path.with_extension("json.tmp");
        std::fs::write(&temp, bytes).map_err(|e| e.to_string())?;
        std::fs::rename(&temp, &self.path).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(serial: &str) -> TokenRef {
        TokenRef::clean("Token \0\0", " Maker ", "Model", serial)
    }

    #[test]
    fn remembers_a_certificate_once_and_refreshes_when_seen_again() {
        let mut store = SavedStore::default();
        store.record(b"cert-a", &token("1"), "2026-11-18T08:00:00+07:00");
        store.record(b"cert-a", &token("1"), "2026-11-18T09:00:00+07:00");
        store.record(b"cert-b", &token("2"), "2026-11-18T09:00:00+07:00");
        assert_eq!(store.items().len(), 2);
        assert_eq!(store.items()[0].first_read, "2026-11-18T08:00:00+07:00");
        assert_eq!(store.items()[0].last_seen, "2026-11-18T09:00:00+07:00");
        assert_eq!(store.items()[0].token.label, "Token");
        assert_eq!(store.items()[0].token.manufacturer, "Maker");
    }

    #[test]
    fn forgets_only_the_named_certificate() {
        let mut store = SavedStore::default();
        store.record(b"cert-a", &token("1"), "now");
        store.record(b"cert-b", &token("2"), "now");
        let key = store.items()[0].key();
        assert!(store.forget(&key));
        assert!(!store.forget(&key));
        assert_eq!(store.items().len(), 1);
        assert_eq!(store.items()[0].der().unwrap(), b"cert-b");
    }

    #[test]
    fn survives_a_round_trip_through_the_file() {
        let dir = std::env::temp_dir().join(format!("digicore-saved-{}", std::process::id()));
        let path = dir.join("read-certificates.json");
        let mut store = SavedStore::load(path.clone());
        assert!(store.items().is_empty());
        store.record(b"cert-a", &token("1"), "now");
        store.save().unwrap();
        let loaded = SavedStore::load(path);
        assert_eq!(loaded.items().len(), 1);
        assert_eq!(loaded.items()[0].token.serial, "1");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_unreadable_file_is_an_empty_list() {
        let dir = std::env::temp_dir().join(format!("digicore-saved-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("read-certificates.json");
        std::fs::write(&path, b"not json").unwrap();
        assert!(SavedStore::load(path).items().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
