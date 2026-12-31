//! Parsing, fingerprinting and rendering of OpenSSH `authorized_keys`.
//!
//! Everything here is pure: no host calls, no I/O. It runs under `cargo test`
//! on the host as well as inside the `wasm32-wasip2` plugin.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use sha2::{Digest, Sha256};

/// Marker used to park a key without deleting it. `sshd` ignores `#` lines, so
/// a disabled key is inert but still visible and reversible.
pub const DISABLED_PREFIX: &str = "#sbm-off:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Blank,
    /// A real comment or anything this parser does not recognise: kept verbatim.
    Comment,
    Key,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub key_type: String,
    /// Base64 key material, exactly as written in the file.
    pub blob: String,
    pub comment: String,
    /// Everything before the key type (`command="..."`, `no-pty`, ...).
    pub options: String,
    /// `SHA256:...` over the decoded blob, as `ssh-keygen -lf` prints it.
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Original text, including the disable marker when applicable.
    pub raw: String,
    pub kind: Kind,
    pub key: Option<KeyInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyFile {
    pub lines: Vec<Line>,
}

impl KeyFile {
    pub fn parse(text: &str) -> Self {
        let mut lines = Vec::new();
        for raw in text.split('\n') {
            // A trailing newline yields one empty tail element; drop only that.
            let trimmed = raw.trim_end_matches('\r');
            let (kind, key) = classify(trimmed);
            lines.push(Line { raw: trimmed.to_string(), kind, key });
        }
        if lines.last().is_some_and(|l| l.kind == Kind::Blank) {
            lines.pop();
        }
        Self { lines }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for line in &self.lines {
            out.push_str(&line.raw);
            out.push('\n');
        }
        out
    }

    /// `(total, enabled)`, counting only real keys.
    pub fn stats(&self) -> (usize, usize) {
        let total = self
            .lines
            .iter()
            .filter(|l| matches!(l.kind, Kind::Key | Kind::Disabled))
            .count();
        let enabled = self.lines.iter().filter(|l| l.kind == Kind::Key).count();
        (total, enabled)
    }

    pub fn delete(&mut self, index: usize) -> bool {
        if index >= self.lines.len() {
            return false;
        }
        if !matches!(self.lines[index].kind, Kind::Key | Kind::Disabled) {
            return false;
        }
        self.lines.remove(index);
        true
    }

    /// Enables or disables the key at `index`. Returns false when the line is
    /// not a key or is already in the requested state.
    pub fn set_enabled(&mut self, index: usize, enabled: bool) -> bool {
        let Some(line) = self.lines.get_mut(index) else {
            return false;
        };
        match (line.kind, enabled) {
            (Kind::Key, false) => {
                line.raw = format!("{DISABLED_PREFIX} {}", line.raw);
                line.kind = Kind::Disabled;
                true
            }
            (Kind::Disabled, true) => {
                let restored = line
                    .raw
                    .trim_start()
                    .strip_prefix(DISABLED_PREFIX)
                    .unwrap_or(&line.raw)
                    .trim_start()
                    .to_string();
                line.raw = restored;
                line.kind = Kind::Key;
                true
            }
            _ => false,
        }
    }

    /// Appends a validated key line, refusing duplicates of an existing blob.
    pub fn push(&mut self, info: &KeyInfo) -> Result<(), AddError> {
        if self.contains_blob(&info.blob) {
            return Err(AddError::Duplicate);
        }
        let raw = match info.comment.is_empty() {
            true => format!("{} {}", info.key_type, info.blob),
            false => format!("{} {} {}", info.key_type, info.blob, info.comment),
        };
        self.lines.push(Line {
            raw,
            kind: Kind::Key,
            key: Some(info.clone()),
        });
        Ok(())
    }

    fn contains_blob(&self, blob: &str) -> bool {
        self.lines
            .iter()
            .filter_map(|l| l.key.as_ref())
            .any(|k| k.blob == blob)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddError {
    Empty,
    NotAKey,
    Duplicate,
}

/// Parses one pasted line into a key, rejecting anything that is not exactly
/// one well-formed public key.
pub fn parse_pasted_line(line: &str) -> Result<KeyInfo, AddError> {
    let text = line.trim();
    if text.is_empty() {
        return Err(AddError::Empty);
    }
    match classify(text) {
        (Kind::Key, Some(key)) if key.options.is_empty() => Ok(key),
        _ => Err(AddError::NotAKey),
    }
}

fn classify(raw: &str) -> (Kind, Option<KeyInfo>) {
    let text = raw.trim();
    if text.is_empty() {
        return (Kind::Blank, None);
    }
    if let Some(rest) = text.strip_prefix(DISABLED_PREFIX) {
        return match parse_key(rest.trim()) {
            Some(key) => (Kind::Disabled, Some(key)),
            None => (Kind::Comment, None),
        };
    }
    if text.starts_with('#') {
        return (Kind::Comment, None);
    }
    match parse_key(text) {
        Some(key) => (Kind::Key, Some(key)),
        None => (Kind::Comment, None),
    }
}

fn parse_key(text: &str) -> Option<KeyInfo> {
    let tokens = tokenize(text);
    let type_at = tokens.iter().position(|t| is_key_type(t))?;
    let key_type = tokens[type_at].clone();
    let blob = tokens.get(type_at + 1)?.clone();
    let decoded = decode_blob(&blob)?;
    // The blob starts with its own algorithm name, length-prefixed. Checking
    // it rejects truncated copies and mismatched type/blob pairs.
    let len = u32::from_be_bytes(decoded.get(..4)?.try_into().ok()?) as usize;
    if len == 0 || len > decoded.len() - 4 || decoded[4..4 + len] != *key_type.as_bytes() {
        return None;
    }
    Some(KeyInfo {
        fingerprint: fingerprint_of(&decoded),
        options: tokens[..type_at].join(" "),
        comment: tokens[type_at + 2..].join(" "),
        key_type,
        blob,
    })
}

fn is_key_type(token: &str) -> bool {
    token.starts_with("ssh-")
        || token.starts_with("ecdsa-sha2-")
        || token.starts_with("sk-ssh-")
        || token.starts_with("sk-ecdsa-")
}

/// OpenSSH blobs use standard base64; accept them with or without padding.
fn decode_blob(blob: &str) -> Option<Vec<u8>> {
    STANDARD_NO_PAD.decode(blob.trim_end_matches('=')).ok()
}

fn fingerprint_of(decoded: &[u8]) -> String {
    let digest = Sha256::digest(decoded);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

/// Splits an `authorized_keys` line on whitespace while honouring the quoting
/// and backslash escapes OpenSSH allows in the options field.
fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut started = false;

    for ch in text.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                escaped = true;
                started = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                started = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if started {
                    out.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            c => {
                current.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(current);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ8lQ4G5rKz8pQ0h0yH0z3nJm1oR2sT4uV6wX8yZ0aBc alice@laptop";
    const KEY_B: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 bob@desktop";

    #[test]
    fn parses_keys_comments_blanks_and_disabled_lines() {
        let text = format!("# managed by hand\n\n{KEY_A}\n{DISABLED_PREFIX} {KEY_B}\n");
        let file = KeyFile::parse(&text);
        assert_eq!(file.lines.len(), 4);
        assert_eq!(file.lines[0].kind, Kind::Comment);
        assert_eq!(file.lines[1].kind, Kind::Blank);
        assert_eq!(file.lines[2].kind, Kind::Key);
        assert_eq!(file.lines[3].kind, Kind::Disabled);
        assert_eq!(file.stats(), (2, 1));
        assert_eq!(file.lines[2].key.as_ref().unwrap().comment, "alice@laptop");
        assert_eq!(file.lines[3].key.as_ref().unwrap().key_type, "ssh-rsa");
    }

    #[test]
    fn quoted_options_do_not_confuse_the_type_scan() {
        let line = format!("command=\"echo ssh-ed25519\",no-pty,from=\"10.0.0.1\" {KEY_A}");
        let file = KeyFile::parse(&line);
        let key = file.lines[0].key.as_ref().expect("key parsed");
        assert_eq!(key.key_type, "ssh-ed25519");
        assert!(key.options.contains("command="));
        assert!(key.options.contains("no-pty"));
    }

    #[test]
    fn round_trips_untouched_lines_exactly() {
        let text = format!("# keep me\n\t \n{KEY_A}   \n");
        let file = KeyFile::parse(&text);
        assert_eq!(file.render(), text);
    }

    #[test]
    fn parses_padded_blobs() {
        use base64::Engine as _;
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0, 0, 0, 11]);
        raw.extend_from_slice(b"ssh-ed25519");
        raw.extend_from_slice(&[0u8; 53]);
        let blob = base64::engine::general_purpose::STANDARD.encode(raw);
        assert!(blob.ends_with('='));
        let line = format!("ssh-ed25519 {blob} padded@host");

        let file = KeyFile::parse(&line);
        assert_eq!(file.lines[0].kind, Kind::Key);
        assert_eq!(file.lines[0].key.as_ref().unwrap().comment, "padded@host");
        assert!(parse_pasted_line(&line).is_ok());
    }

    #[test]
    fn pasted_key_with_options_is_rejected() {
        assert_eq!(
            parse_pasted_line(&format!("no-pty {KEY_A}")),
            Err(AddError::NotAKey)
        );
    }

    #[test]
    fn toggles_and_deletes_by_index() {
        let mut file = KeyFile::parse(&format!("{KEY_A}\n"));
        assert!(file.set_enabled(0, false));
        assert_eq!(file.lines[0].kind, Kind::Disabled);
        assert!(file.lines[0].raw.starts_with(DISABLED_PREFIX));
        assert!(file.set_enabled(0, true));
        assert_eq!(file.lines[0].kind, Kind::Key);
        assert!(!file.lines[0].raw.starts_with(DISABLED_PREFIX));
        assert!(file.delete(0));
        assert!(file.lines.is_empty());
    }

    #[test]
    fn rejects_garbage_and_duplicates() {
        assert_eq!(parse_pasted_line(""), Err(AddError::Empty));
        assert_eq!(parse_pasted_line("hello world"), Err(AddError::NotAKey));
        assert_eq!(
            parse_pasted_line("ssh-ed25519 not-base64 comment"),
            Err(AddError::NotAKey)
        );

        let mut file = KeyFile::parse("");
        let key = parse_pasted_line(KEY_A).unwrap();
        file.push(&key).unwrap();
        assert_eq!(file.push(&key), Err(AddError::Duplicate));
    }

    #[test]
    fn disabled_keys_stay_inert_for_sshd() {
        let mut file = KeyFile::parse(&format!("{KEY_A}\n"));
        file.set_enabled(0, false);
        let rendered = file.render();
        assert!(rendered.starts_with('#'));
        assert_eq!(rendered.lines().count(), 1);
    }
}
