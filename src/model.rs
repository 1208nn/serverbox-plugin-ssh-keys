//! OpenSSH `authorized_keys` parsing, fingerprinting and rendering (pure).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use sha2::{Digest, Sha256};

pub const DISABLED_PREFIX: &str = "#sbm-off:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Blank,
    Comment,
    Key,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub key_type: String,
    pub blob: String,
    pub comment: String,
    pub options: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub raw: String,
    pub kind: Kind,
    pub key: Option<KeyInfo>,
}

impl Line {
    /// The original key line without the disable marker.
    pub fn active(&self) -> &str {
        let raw = self.raw.trim_start();
        raw.strip_prefix(DISABLED_PREFIX).map_or(raw, |rest| rest.trim_start())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyFile {
    pub lines: Vec<Line>,
}

impl KeyFile {
    pub fn parse(text: &str) -> Self {
        let mut lines: Vec<Line> = text
            .split('\n')
            .map(|raw| {
                let raw = raw.trim_end_matches('\r');
                let (kind, key) = classify(raw);
                Line { raw: raw.to_string(), kind, key }
            })
            .collect();
        // A trailing newline yields one empty tail element; drop only that.
        if lines.last().is_some_and(|l| l.kind == Kind::Blank) {
            lines.pop();
        }
        Self { lines }
    }

    pub fn render(&self) -> String {
        self.lines.iter().flat_map(|l| [l.raw.as_str(), "\n"]).collect()
    }

    /// `(total, enabled)`, counting only real keys.
    pub fn stats(&self) -> (usize, usize) {
        let enabled = self.lines.iter().filter(|l| l.kind == Kind::Key).count();
        let disabled = self.lines.iter().filter(|l| l.kind == Kind::Disabled).count();
        (enabled + disabled, enabled)
    }

    pub fn delete(&mut self, index: usize) -> bool {
        match self.lines.get(index).map(|l| l.kind) {
            Some(Kind::Key | Kind::Disabled) => {
                self.lines.remove(index);
                true
            }
            _ => false,
        }
    }

    /// Enables or disables the key at `index`; false when not a key or unchanged.
    pub fn set_enabled(&mut self, index: usize, enabled: bool) -> bool {
        let Some(line) = self.lines.get_mut(index) else {
            return false;
        };
        let want = if enabled { Kind::Key } else { Kind::Disabled };
        if !matches!(line.kind, Kind::Key | Kind::Disabled) || line.kind == want {
            return false;
        }
        line.raw = if enabled {
            line.active().to_string()
        } else {
            format!("{DISABLED_PREFIX} {}", line.raw)
        };
        line.kind = want;
        true
    }

    /// Appends a validated key line, refusing duplicates of an existing blob.
    pub fn push(&mut self, info: &KeyInfo) -> Result<(), AddError> {
        if self
            .lines
            .iter()
            .any(|l| l.key.as_ref().is_some_and(|k| k.blob == info.blob))
        {
            return Err(AddError::Duplicate);
        }
        let raw = match info.comment.is_empty() {
            true => format!("{} {}", info.key_type, info.blob),
            false => format!("{} {} {}", info.key_type, info.blob, info.comment),
        };
        self.lines.push(Line { raw, kind: Kind::Key, key: Some(info.clone()) });
        Ok(())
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
        return parse_key(rest.trim())
            .map_or((Kind::Comment, None), |key| (Kind::Disabled, Some(key)));
    }
    if text.starts_with('#') {
        return (Kind::Comment, None);
    }
    parse_key(text).map_or((Kind::Comment, None), |key| (Kind::Key, Some(key)))
}

fn parse_key(text: &str) -> Option<KeyInfo> {
    let tokens = tokenize(text);
    let type_at = tokens.iter().position(|t| is_key_type(t))?;
    let key_type = tokens[type_at].clone();
    let blob = tokens.get(type_at + 1)?.clone();
    // OpenSSH blobs use standard base64; accept them with or without padding.
    let decoded = STANDARD_NO_PAD.decode(blob.trim_end_matches('=')).ok()?;
    // The blob starts with its own algorithm name, length-prefixed.
    let len = u32::from_be_bytes(decoded.get(..4)?.try_into().ok()?) as usize;
    if len == 0 || len > decoded.len() - 4 || decoded[4..4 + len] != *key_type.as_bytes() {
        return None;
    }
    Some(KeyInfo {
        fingerprint: format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&decoded))),
        options: tokens[..type_at].join(" "),
        comment: tokens[type_at + 2..].join(" "),
        key_type,
        blob,
    })
}

fn is_key_type(token: &str) -> bool {
    ["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"]
        .iter()
        .any(|prefix| token.starts_with(prefix))
}

/// Splits an `authorized_keys` line on whitespace while honouring the quoting
/// and backslash escapes OpenSSH allows in the options field.
fn tokenize(text: &str) -> Vec<String> {
    let (mut out, mut current) = (Vec::new(), String::new());
    let (mut in_quotes, mut escaped, mut started) = (false, false, false);
    for ch in text.chars() {
        if escaped {
            escaped = false;
            current.push(ch);
            started = true;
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

pub fn short_fingerprint(fingerprint: &str) -> String {
    let digest = fingerprint.strip_prefix("SHA256:").unwrap_or(fingerprint);
    format!("SHA256:{}…", digest.chars().take(16).collect::<String>())
}

pub fn valid_user(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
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
        let kinds: Vec<_> = file.lines.iter().map(|l| l.kind).collect();
        assert_eq!(kinds, [Kind::Comment, Kind::Blank, Kind::Key, Kind::Disabled]);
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
        assert!(key.options.contains("command=") && key.options.contains("no-pty"));
    }

    #[test]
    fn round_trips_untouched_lines_exactly() {
        let text = format!("# keep me\n\t \n{KEY_A}   \n");
        assert_eq!(KeyFile::parse(&text).render(), text);
    }

    #[test]
    fn parses_padded_blobs() {
        use base64::Engine as _;
        let mut raw = vec![0, 0, 0, 11];
        raw.extend_from_slice(b"ssh-ed25519");
        raw.resize(68, 0);
        let blob = base64::engine::general_purpose::STANDARD.encode(raw);
        assert!(blob.ends_with('='));
        let line = format!("ssh-ed25519 {blob} padded@host");
        let file = KeyFile::parse(&line);
        assert_eq!(file.lines[0].kind, Kind::Key);
        assert_eq!(file.lines[0].key.as_ref().unwrap().comment, "padded@host");
        assert!(parse_pasted_line(&line).is_ok());
    }

    #[test]
    fn rejects_bad_pastes_and_duplicates() {
        assert_eq!(parse_pasted_line(""), Err(AddError::Empty));
        assert_eq!(parse_pasted_line("hello world"), Err(AddError::NotAKey));
        assert_eq!(
            parse_pasted_line("ssh-ed25519 not-base64 comment"),
            Err(AddError::NotAKey)
        );
        assert_eq!(parse_pasted_line(&format!("no-pty {KEY_A}")), Err(AddError::NotAKey));
        let mut file = KeyFile::parse("");
        let key = parse_pasted_line(KEY_A).unwrap();
        file.push(&key).unwrap();
        assert_eq!(file.push(&key), Err(AddError::Duplicate));
    }

    #[test]
    fn toggles_and_deletes_by_index() {
        let mut file = KeyFile::parse(&format!("{KEY_A}\n"));
        assert!(file.set_enabled(0, false));
        assert_eq!(file.lines[0].kind, Kind::Disabled);
        assert!(file.lines[0].raw.starts_with(DISABLED_PREFIX));
        assert!(file.render().starts_with('#'));
        assert!(!file.set_enabled(0, false));
        assert!(file.set_enabled(0, true));
        assert_eq!(file.lines[0].kind, Kind::Key);
        assert!(!file.lines[0].raw.starts_with(DISABLED_PREFIX));
        assert!(file.delete(0));
        assert!(file.lines.is_empty());
    }

    #[test]
    fn user_names_that_could_break_the_shell_script_are_rejected() {
        assert!(valid_user("deploy"));
        assert!(valid_user("user.name"));
        for bad in ["", "-rf", "a b", "x;rm -rf /", "user\nroot"] {
            assert!(!valid_user(bad));
        }
    }

    #[test]
    fn short_fingerprint_keeps_a_stable_prefix() {
        assert_eq!(
            short_fingerprint("SHA256:abcdefghijklmnopqrstuvwxyz"),
            "SHA256:abcdefghijklmnop…"
        );
    }
}
