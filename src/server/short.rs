//! Short links for `/sub` queries, stored so the server cannot list them.
//!
//! A short link is `/s/<token>`, where the token is 16 random bytes
//! (base64url, 22 characters). The store keeps, per link, only
//! `id = SHA-256("submorph-short-id" ‖ token)` and the query encrypted with
//! ChaCha20-Poly1305 under `key = SHA-256("submorph-short-key" ‖ token)`.
//! The token itself is never written, so whoever reads the store file (a
//! backup, another admin) sees neither the subscription URLs nor working
//! links. Limits: the server does see the query while creating the link and
//! whenever a client fetches it, so an operator who logs or patches the
//! server can still capture them; the access log here never records them.
//!
//! The file is JSON lines, appended on create:
//! `{"id":"<hex>","n":"<nonce b64>","c":"<ciphertext b64>","t":<unix secs>}`.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};

struct Entry {
    nonce: [u8; 12],
    ct: Vec<u8>,
}

/// The short-link store.
pub struct ShortStore {
    path: Option<PathBuf>,
    max: usize,
    rng: SystemRandom,
    inner: Mutex<HashMap<String, Entry>>,
}

fn derive(label: &str, token: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(label.len() + 1 + token.len());
    buf.extend_from_slice(label.as_bytes());
    buf.push(0);
    buf.extend_from_slice(token);
    let d = digest(&SHA256, &buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn lookup_id(token: &[u8]) -> String {
    derive("submorph-short-id", token)[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn key(token: &[u8]) -> LessSafeKey {
    let k = derive("submorph-short-key", token);
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &k).expect("32-byte key"))
}

impl ShortStore {
    /// Opens (or creates) the store at `path`; `None` keeps links in memory
    /// only (tests). Lines that cannot be read are skipped and counted.
    pub fn open(path: Option<PathBuf>, max: usize) -> std::io::Result<(ShortStore, usize)> {
        let mut map = HashMap::new();
        let mut skipped = 0;
        if let Some(p) = &path
            && p.exists()
        {
            for line in BufReader::new(File::open(p)?).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                match parse_line(&line) {
                    Some((id, e)) => {
                        map.insert(id, e);
                    }
                    None => skipped += 1,
                }
            }
        }
        Ok((
            ShortStore {
                path,
                max,
                rng: SystemRandom::new(),
                inner: Mutex::new(map),
            },
            skipped,
        ))
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Stores `query` and returns the new token.
    pub fn create(&self, query: &str) -> Result<String, String> {
        let mut token = [0u8; 16];
        let mut nonce = [0u8; 12];
        self.rng
            .fill(&mut token)
            .and_then(|()| self.rng.fill(&mut nonce))
            .map_err(|_| "no randomness available".to_string())?;
        let id = lookup_id(&token);
        let mut ct = query.as_bytes().to_vec();
        key(&token)
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(id.as_bytes()),
                &mut ct,
            )
            .map_err(|_| "encryption failed".to_string())?;
        let mut map = self.inner.lock().map_err(|_| "store lock poisoned")?;
        if map.len() >= self.max {
            return Err(format!("the short-link store is full ({} links)", self.max));
        }
        if let Some(p) = &self.path {
            let line = serde_json::json!({
                "id": id,
                "n": STANDARD.encode(nonce),
                "c": STANDARD.encode(&ct),
                "t": std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            });
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .map_err(|e| format!("short-link store: {e}"))?;
            writeln!(f, "{line}").map_err(|e| format!("short-link store: {e}"))?;
        }
        map.insert(id, Entry { nonce, ct });
        Ok(URL_SAFE_NO_PAD.encode(token))
    }

    /// The query stored for `token`, if the token is valid.
    pub fn resolve(&self, token: &str) -> Option<String> {
        let raw = URL_SAFE_NO_PAD.decode(token).ok()?;
        if raw.len() != 16 {
            return None;
        }
        let id = lookup_id(&raw);
        let e = {
            let map = self.inner.lock().ok()?;
            let e = map.get(&id)?;
            (e.nonce, e.ct.clone())
        };
        let (nonce, mut ct) = e;
        let plain = key(&raw)
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(id.as_bytes()),
                &mut ct,
            )
            .ok()?;
        String::from_utf8(plain.to_vec()).ok()
    }
}

fn parse_line(line: &str) -> Option<(String, Entry)> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let id = v.get("id")?.as_str()?.to_string();
    let n = STANDARD.decode(v.get("n")?.as_str()?).ok()?;
    let ct = STANDARD.decode(v.get("c")?.as_str()?).ok()?;
    let nonce: [u8; 12] = n.try_into().ok()?;
    Some((id, Entry { nonce, ct }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_file_never_holds_the_query_or_token() {
        let dir = std::env::temp_dir().join(format!("submorph-short-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("short.jsonl");
        let _ = std::fs::remove_file(&path);
        let q = "target=mihomo&url=https%3A%2F%2Fprovider.example.com%2Fsub%3Ftoken%3Dsecret";
        let (s, _) = ShortStore::open(Some(path.clone()), 10).unwrap();
        let tok = s.create(q).unwrap();
        assert_eq!(tok.len(), 22);
        assert_eq!(s.resolve(&tok).as_deref(), Some(q));
        let file = std::fs::read_to_string(&path).unwrap();
        assert!(!file.contains("provider.example.com"));
        assert!(!file.contains("secret"));
        assert!(!file.contains(&tok));
        // reload from disk
        let (s2, skipped) = ShortStore::open(Some(path.clone()), 10).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(s2.resolve(&tok).as_deref(), Some(q));
        // wrong or malformed tokens resolve to nothing
        assert!(s2.resolve("AAAAAAAAAAAAAAAAAAAAAA").is_none());
        assert!(s2.resolve("not-a-token").is_none());
        assert!(s2.resolve("").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_entries_do_not_decrypt_and_the_store_has_a_cap() {
        let (s, _) = ShortStore::open(None, 2).unwrap();
        let tok = s
            .create("target=uri&url=https%3A%2F%2Fa.example.com")
            .unwrap();
        {
            let mut m = s.inner.lock().unwrap();
            for e in m.values_mut() {
                e.ct[0] ^= 1;
            }
        }
        assert!(s.resolve(&tok).is_none());
        s.create("b").unwrap();
        assert!(s.create("c").unwrap_err().contains("full"));
    }

    #[test]
    fn bad_lines_are_skipped() {
        let dir = std::env::temp_dir().join(format!("submorph-short-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.jsonl");
        std::fs::write(&path, "not json\n{\"id\":\"x\"}\n\n").unwrap();
        let (s, skipped) = ShortStore::open(Some(path), 10).unwrap();
        assert_eq!(skipped, 2);
        assert!(s.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
