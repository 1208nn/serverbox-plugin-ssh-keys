//! `shy.ssh_keys` — manage OpenSSH `authorized_keys`.
//!
//! Two modes:
//! - **This account** (`process`): reads and writes `~/.ssh/authorized_keys` of
//!   the account ServerBox connects as, with no privilege prompt.
//! - **Another account** (`root`): reads and writes go through `sbm:app/root`,
//!   so the host asks for sudo confirmation and the plugin never sees the
//!   password. Ownership and mode of the target file are preserved.
//!
//! Files are parsed locally (`model`) so comments, blank lines and unknown
//! lines round-trip byte for byte. A key is disabled by prefixing its line with
//! `#sbm-off:`; `sshd` ignores `#` lines and re-enabling restores the original.

mod model;

use model::{AddError, KeyFile, Kind, parse_pasted_line};
use sbm_plugin_sdk::{
    UiActionSpec, UiActionResult, UiConfirmSpec, UiDerived, UiDerivedOp, UiFabSpec,
    UiHeaderAction, UiItemMenuAction, UiNode, UiOption, UiSheetSpec, UiSpec, UiTone,
    i18n::{Lang, pick_zh_tw},
};
use serde_json::{Value, json};

const CACHE_BUCKET: &str = "cache";
const UI_BUCKET: &str = "ui";
const SUMMARY_KEY: &str = "summary";
const ACCOUNT_KEY: &str = "account";

const OWN_READ: &str = r#"set -u
f="${HOME:?}/.ssh/authorized_keys"
if [ ! -f "$f" ]; then printf 'MISSING\n'; exit 0; fi
printf 'OK\n'
cat "$f"
"#;

const OWN_WRITE: &str = r#"set -eu
umask 077
d="${HOME:?}/.ssh"
f="$d/authorized_keys"
mkdir -p "$d"
[ -f "$f" ] && cp -p "$f" "$f.serverbox.bak" || true
t="$f.sbtmp.$$"
cat > "$t"
chmod 600 "$t"
mv -f "$t" "$f"
printf 'OK\n'
"#;

/// Both privileged scripts read the target user from the first stdin line; the
/// name is never interpolated into the script, and a strict allowlist backs up
/// the Rust-side check.
const OTHER_READ: &str = r#"set -u
IFS= read -r u
case "$u" in
  ''|*[!A-Za-z0-9._-]*) echo "invalid user" >&2; exit 2 ;;
esac
h=$(awk -F: -v u="$u" '$1==u {print $6; exit}' /etc/passwd)
[ -n "$h" ] || { echo "unknown user" >&2; exit 3; }
f="$h/.ssh/authorized_keys"
if [ ! -f "$f" ]; then printf 'MISSING\n'; exit 0; fi
printf 'OK\n'
cat "$f"
"#;

const OTHER_WRITE: &str = r#"set -eu
IFS= read -r u
case "$u" in
  ''|*[!A-Za-z0-9._-]*) echo "invalid user" >&2; exit 2 ;;
esac
h=$(awk -F: -v u="$u" '$1==u {print $6; exit}' /etc/passwd)
[ -n "$h" ] || { echo "unknown user" >&2; exit 3; }
d="$h/.ssh"
f="$d/authorized_keys"
if [ ! -d "$d" ]; then
  g=$(id -gn "$u")
  install -d -o "$u" -g "$g" -m 700 "$d"
fi
if [ -f "$f" ]; then
  own=$(stat -c '%u:%g' "$f" 2>/dev/null || stat -f '%u:%g' "$f")
  mode=$(stat -c '%a' "$f" 2>/dev/null || stat -f '%Lp' "$f")
  cp -p "$f" "$f.serverbox.bak"
else
  own="$u:$(id -gn "$u")"
  mode=600
fi
t="$f.sbtmp.$$"
cat > "$t"
chown "$own" "$t"
chmod "$mode" "$t"
mv -f "$t" "$f"
printf 'OK\n'
"#;

/// `WHO<TAB>name` first, then one `name<TAB>home` line per selectable account.
const USERS_SCRIPT: &str = r#"set -u
printf 'WHO\t%s\n' "$(id -un)"
awk -F: '($3==0 || ($3>=1000 && $3<65534)) && $6!="" {printf "%s\t%s\n", $1, $6}' /etc/passwd
"#;

// ---------------------------------------------------------------------------
// Strings
// ---------------------------------------------------------------------------

struct T(Lang);

/// One line per message keeps the translation table scannable; every entry is
/// `fn_name = (english, chinese)`.
macro_rules! messages {
    ($($name:ident = ($en:literal, $zh:literal)),* $(,)?) => {
        impl T {
            $(
                #[inline]
                fn $name(&self) -> &'static str {
                    self.s($en, $zh)
                }
            )*
        }
    };
}

messages! {
    title = ("SSH Keys", "SSH 密钥"),
    tap_to_switch = ("Tap to switch", "点击切换"),
    this_account = ("This account", "当前账号"),
    switch_account = ("Switch account", "切换账号"),
    enabled = ("Enabled", "已启用"),
    disabled = ("Disabled", "已禁用"),
    total = ("Total", "总计"),
    keys = ("Keys", "密钥"),
    search = ("Search comment, type or fingerprint", "搜索备注、类型或指纹"),
    all = ("All", "全部"),
    refresh = ("Refresh", "刷新"),
    add = ("Add key", "添加密钥"),
    add_hint = (
        "Paste a public key line, for example from `~/.ssh/id_ed25519.pub`.",
        "粘贴一行公钥，例如 `~/.ssh/id_ed25519.pub` 的内容。"
    ),
    public_key = ("Public key", "公钥"),
    save = ("Save", "保存"),
    details = ("Key details", "密钥详情"),
    copy = ("Copy public key", "复制公钥"),
    delete = ("Delete", "删除"),
    enable = ("Enable", "启用"),
    disable = ("Disable", "禁用"),
    no_comment = ("(no comment)", "（无备注）"),
    disabled_tag = ("disabled", "已禁用"),
    no_keys = ("No authorized keys yet", "还没有任何密钥"),
    missing_label = ("authorized_keys", "authorized_keys"),
    missing = (
        "No authorized_keys yet on this account. Adding a key creates it.",
        "该账号还没有 authorized_keys，添加密钥时会自动创建。"
    ),
    load_hint = ("Open the plugin page to load keys.", "打开插件页面以加载密钥。"),
    read_failed = ("Could not read authorized_keys", "读取 authorized_keys 失败"),
    save_failed = ("Could not write authorized_keys", "写入 authorized_keys 失败"),
    stale = ("File changed on the host, refresh", "文件已被修改，请刷新"),
    saved = ("Saved", "已保存"),
    deleted = ("Deleted", "已删除"),
    delete_title = ("Delete this key?", "删除这个密钥？"),
    delete_body = (
        "The line is removed from authorized_keys. A backup is kept.",
        "该行会从 authorized_keys 中删除，并保留一份备份。"
    ),
    fingerprint = ("Fingerprint", "指纹"),
    options = ("Options", "选项"),
    line = ("Line", "行号"),
}

impl T {
    fn s(&self, en: &'static str, zh: &'static str) -> &'static str {
        pick_zh_tw(self.0, en, zh, zh)
    }

    fn add_error(&self, err: AddError) -> &'static str {
        match err {
            AddError::Empty => self.s("Paste a key first", "请先粘贴公钥"),
            AddError::NotAKey => self.s("Not a valid public key", "不是有效的公钥"),
            AddError::Duplicate => self.s("Already in the file", "文件中已存在"),
        }
    }
}

// ---------------------------------------------------------------------------
// Declarative UI (host-testable)
// ---------------------------------------------------------------------------

fn build_spec(lang: Lang) -> UiSpec {
    let t = T(lang);

    // A one-row list keeps the account label dynamic *and* tappable: `KvRow`
    // cannot carry an action, and `ListTile` cannot bind its title to state.
    let account_row = UiNode::item_list("account_row", "accountRows", "id", "title")
        .subtitle_field("subtitle")
        .row_action(UiActionSpec::open_sheet("account_picker"))
        .build();

    let stats = UiNode::row(
        12.0,
        vec![
            UiNode::stat(t.enabled()).value_key("enabledCount").tone(UiTone::Success).build(),
            UiNode::stat(t.disabled()).value_key("disabledCount").tone(UiTone::Warning).build(),
            UiNode::stat(t.total()).value_key("totalCount").build(),
        ],
    );

    let missing_banner = UiNode::cond("status")
        .equals("missing")
        .then(vec![
            UiNode::banner(t.missing_label())
                .title(t.missing())
                .icon("info")
                .tone(UiTone::Info)
                .build(),
        ])
        .build();

    let list = UiNode::item_list("keys_list", "visibleRows", "id", "title")
        .subtitle_field("fingerprint")
        .subtitle_monospace(true)
        .badge_field("keyType")
        .tag_field("tag")
        .meta_field("meta")
        .enabled_field("enabled")
        .toggle_action(
            UiActionSpec::remote("toggle_key")
                .with_from_row("line", "id")
                .with_from_row("value", "__value"),
        )
        .row_action(
            UiActionSpec::open_sheet("key_detail")
                .with_from_row("selectedId", "id")
                .with_from_row("selTitle", "title")
                .with_from_row("selFingerprint", "fingerprintFull")
                .with_from_row("selMeta", "meta")
                .with_from_row("selOptions", "options")
                .with_from_row("selRaw", "raw")
                .with_from_row("selEnabled", "enabled"),
        )
        .menu_action(
            UiItemMenuAction::new(t.copy(), UiActionSpec::copy("{{raw}}")).icon("content_copy"),
        )
        .menu_action(
            UiItemMenuAction::new(
                t.delete(),
                UiActionSpec::remote("delete_key")
                    .with_from_row("line", "id")
                    .with_confirm(
                        UiConfirmSpec::new(t.delete_title(), t.delete_body())
                            .confirm_label(t.delete())
                            .destructive(true),
                    ),
            )
            .icon("delete")
            .destructive(true),
        )
        .empty_text(t.no_keys())
        .empty_icon("vpn_key")
        .build();

    let root = UiNode::column(
        12.0,
        vec![
            account_row,
            stats,
            missing_banner,
            UiNode::search_bar("keys_search", "query", t.search()),
            UiNode::chip_group(
                "state_filter",
                vec![
                    UiOption::new("all", t.all()),
                    UiOption::new("on", t.enabled()),
                    UiOption::new("off", t.disabled()),
                ],
            )
            .bind("filter")
            .build(),
            UiNode::section_header_bound(t.keys(), "visibleCount"),
            list,
        ],
    );

    UiSpec::new(root)
        .state("query", json!(""))
        .state("filter", json!("all"))
        .state("rows", json!([]))
        .state("userRows", json!([]))
        .state(
            "accountRows",
            json!([{ "id": "account", "title": t.this_account(), "subtitle": "" }]),
        )
        .state("status", json!("loading"))
        .state("totalCount", json!(0))
        .state("enabledCount", json!(0))
        .state("disabledCount", json!(0))
        .state("draftKey", json!(""))
        .state("addError", json!(""))
        .state("selectedId", json!(""))
        .state("selTitle", json!(""))
        .state("selFingerprint", json!(""))
        .state("selMeta", json!(""))
        .state("selOptions", json!(""))
        .state("selRaw", json!(""))
        .state("selEnabled", json!(false))
        .derived(
            UiDerived::new("visibleRows", "rows")
                .op(
                    UiDerivedOp::filter_eq("state")
                        .with_value_key("filter")
                        .with_ignore_values(["all"]),
                )
                .op(UiDerivedOp::search(
                    "query",
                    ["title", "fingerprint", "keyType", "meta"],
                )),
        )
        .derived(UiDerived::new("visibleCount", "visibleRows").op(UiDerivedOp::count()))
        .sheet("key_detail", key_detail_sheet(&t))
        .sheet("add_key", add_key_sheet(&t))
        .sheet("account_picker", account_sheet(&t))
        .init_action("refresh")
        .refresh_action("refresh")
        .header_action(UiHeaderAction::new(
            "refresh",
            t.refresh(),
            "refresh",
            UiActionSpec::remote("refresh"),
        ))
        .fab(UiFabSpec::new(
            t.add(),
            "add",
            UiActionSpec::open_sheet("add_key")
                .with_set("draftKey", "")
                .with_set("addError", ""),
        ))
}

fn toggle_button(id: &str, label: &str, target: bool) -> UiNode {
    UiNode::button(id, label)
        .destructive(!target)
        .action(
            UiActionSpec::remote("toggle_selected")
                .with_arg("enabled", target)
                .with_send_keys(["selectedId"]),
        )
        .build()
}

fn key_detail_sheet(t: &T) -> UiSheetSpec {
    let body = UiNode::column(
        10.0,
        vec![
            UiNode::text("").text_key("selTitle").style("titleMedium").build(),
            UiNode::text("").text_key("selMeta").tone(UiTone::Neutral).build(),
            UiNode::text(t.fingerprint()).style("labelSmall").build(),
            UiNode::text("").text_key("selFingerprint").monospace(true).build(),
            UiNode::text(t.options()).style("labelSmall").build(),
            UiNode::text("").text_key("selOptions").monospace(true).build(),
            UiNode::text("").text_key("selRaw").monospace(true).build(),
            UiNode::row(
                8.0,
                vec![
                    UiNode::button("sel_copy", t.copy())
                        .icon("content_copy")
                        .action(UiActionSpec::copy("{{selRaw}}"))
                        .build(),
                    UiNode::cond("selEnabled")
                        .truthy(true)
                        .then(vec![toggle_button("sel_disable", t.disable(), false)])
                        .otherwise(vec![toggle_button("sel_enable", t.enable(), true)])
                        .build(),
                ],
            ),
        ],
    );
    UiSheetSpec::new(t.details(), body)
}

fn add_key_sheet(t: &T) -> UiSheetSpec {
    let body = UiNode::column(
        10.0,
        vec![
            UiNode::text(t.add_hint()).build(),
            UiNode::input("draft_key")
                .label(t.public_key())
                .placeholder("ssh-ed25519 AAAA... user@host")
                .bind("draftKey")
                .build(),
            UiNode::text("").text_key("addError").tone(UiTone::Danger).build(),
        ],
    );
    UiSheetSpec::new(t.add(), body).submit(
        t.save(),
        UiActionSpec::remote("add_key").with_send_keys(["draftKey"]),
    )
}

fn account_sheet(t: &T) -> UiSheetSpec {
    let body = UiNode::item_list("account_list", "userRows", "id", "title")
        .subtitle_field("subtitle")
        .subtitle_monospace(true)
        .row_action(UiActionSpec::remote("set_account").with_from_row("account", "name"))
        .empty_text(t.switch_account())
        .empty_icon("person")
        .build();
    UiSheetSpec::new(t.switch_account(), body)
}

fn build_card(t: &T, summary: Option<(usize, usize)>) -> UiNode {
    let body = match summary {
        Some((total, enabled)) => format!(
            "{} · {} {} / {} {}",
            t.this_account(),
            enabled,
            t.enabled(),
            total - enabled,
            t.disabled()
        ),
        None => t.load_hint().to_string(),
    };
    UiNode::card(Some(t.title()), vec![UiNode::text(body).build()])
}

fn short_fingerprint(fingerprint: &str) -> String {
    let digest = fingerprint.strip_prefix("SHA256:").unwrap_or(fingerprint);
    format!("SHA256:{}…", digest.chars().take(16).collect::<String>())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    Own,
    User(String),
}

impl Source {
    fn of(account: &str) -> Self {
        if account.is_empty() {
            Self::Own
        } else {
            Self::User(account.to_string())
        }
    }

    fn is_own(&self) -> bool {
        matches!(self, Self::Own)
    }
}

fn valid_user(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

// ---------------------------------------------------------------------------
// Host layer
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    use bindings::sbm::app::{
        host, root, shell, store,
        types::{Error, Output},
    };

    mod bindings {
        wit_bindgen::generate!({
            world: "plugin",
            path: ["wit"],
            generate_all,
        });
    }

    fn parse_read(out: Output) -> Result<(String, bool), String> {
        if out.status != 0 {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        match text.split_once('\n') {
            Some(("OK", rest)) => Ok((rest.to_string(), true)),
            Some(("MISSING", _)) | None => Ok((String::new(), false)),
            _ => Err("unexpected output".to_string()),
        }
    }

    fn read_keys(src: &Source) -> Result<(String, bool), String> {
        let out = match src {
            Source::Own => shell::exec(OWN_READ, None),
            Source::User(user) => {
                root::exec_stdin(OTHER_READ, format!("{user}\n").as_bytes())
            }
        };
        parse_read(out.map_err(|e| format!("{e:?}"))?)
    }

    fn write_keys(src: &Source, text: &str) -> Result<(), String> {
        let out = match src {
            Source::Own => shell::exec(OWN_WRITE, Some(text.as_bytes())),
            Source::User(user) => {
                root::exec_stdin(OTHER_WRITE, format!("{user}\n{text}").as_bytes())
            }
        }
        .map_err(|e| format!("{e:?}"))?;
        if out.status != 0 {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(())
    }

    fn stored_account() -> String {
        store::get(UI_BUCKET, ACCOUNT_KEY)
            .ok()
            .flatten()
            .and_then(|v| String::from_utf8(v).ok())
            .filter(|v| v.is_empty() || valid_user(v))
            .unwrap_or_default()
    }

    fn cache_summary(file: &KeyFile) {
        let (total, enabled) = file.stats();
        let value = json!({ "total": total, "enabled": enabled }).to_string();
        let _ = store::set(CACHE_BUCKET, SUMMARY_KEY, value.as_bytes(), None);
    }

    fn cached_summary() -> Option<(usize, usize)> {
        let raw = store::get(CACHE_BUCKET, SUMMARY_KEY).ok()??;
        let value: Value = serde_json::from_slice(&raw).ok()?;
        Some((
            value.get("total")?.as_u64()? as usize,
            value.get("enabled")?.as_u64()? as usize,
        ))
    }

    /// `(current user, [(name, home)])` for every account that owns a home.
    fn list_accounts() -> (String, Vec<(String, String)>) {
        let Ok(out) = shell::exec(USERS_SCRIPT, None) else {
            return (String::new(), Vec::new());
        };
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let mut who = String::new();
        let mut users = Vec::new();
        for line in text.lines() {
            let Some((name, home)) = line.split_once('\t') else {
                continue;
            };
            if name == "WHO" {
                who = home.to_string();
            } else if valid_user(name) {
                users.push((name.to_string(), home.to_string()));
            }
        }
        (who, users)
    }

    fn own_label(who: &str, t: &T) -> String {
        if who.is_empty() {
            t.this_account().to_string()
        } else {
            format!("{} ({who})", t.this_account())
        }
    }

    fn user_rows(who: &str, users: &[(String, String)], t: &T) -> Vec<Value> {
        let mut rows = vec![json!({
            "id": "",
            "name": "",
            "title": own_label(who, t),
            "subtitle": "~",
        })];
        rows.extend(
            users
                .iter()
                .filter(|(name, _)| name != who)
                .map(|(name, home)| {
                    json!({ "id": name, "name": name, "title": name, "subtitle": home })
                }),
        );
        rows
    }

    fn key_rows(file: &KeyFile, t: &T) -> Vec<Value> {
        file.lines
            .iter()
            .enumerate()
            .filter(|(_, line)| matches!(line.kind, Kind::Key | Kind::Disabled))
            .filter_map(|(index, line)| {
                let key = line.key.as_ref()?;
                let enabled = line.kind == Kind::Key;
                Some(json!({
                    "id": index.to_string(),
                    "title": if key.comment.is_empty() { t.no_comment().to_string() } else { key.comment.clone() },
                    "fingerprint": short_fingerprint(&key.fingerprint),
                    "fingerprintFull": key.fingerprint,
                    "keyType": key.key_type,
                    "tag": if enabled { String::new() } else { t.disabled_tag().to_string() },
                    "meta": format!("{} {}", t.line(), index + 1),
                    "enabled": enabled,
                    "state": if enabled { "on" } else { "off" },
                    "raw": raw_line(line),
                    "options": key.options,
                }))
            })
            .collect()
    }

    fn raw_line(line: &model::Line) -> &str {
        line.raw
            .trim_start()
            .strip_prefix(model::DISABLED_PREFIX)
            .unwrap_or(&line.raw)
            .trim_start()
    }

    fn snapshot(res: UiActionResult, file: &KeyFile, exists: bool, t: &T) -> UiActionResult {
        let (total, enabled) = file.stats();
        res.set("status", if exists { "ready" } else { "missing" })
            .set("rows", json!(key_rows(file, t)))
            .set("totalCount", total)
            .set("enabledCount", enabled)
            .set("disabledCount", total - enabled)
    }

    fn fail(message: impl Into<String>) -> UiActionResult {
        UiActionResult::new().toast(UiTone::Danger, message)
    }

    fn stale(t: &T) -> UiActionResult {
        fail(t.stale())
    }

    fn line_of(args: &Value) -> Option<usize> {
        args.get("line").and_then(Value::as_str)?.parse().ok()
    }

    fn account_label(src: &Source, who: &str, users: &[(String, String)], t: &T) -> String {
        match src {
            Source::Own => own_label(who, t),
            Source::User(user) => match users.iter().find(|(name, _)| name == user) {
                Some((_, home)) => format!("{user} — {home}"),
                None => user.clone(),
            },
        }
    }

    fn refresh(t: &T) -> Result<UiActionResult, Error> {
        let src = Source::of(&stored_account());
        let (who, users) = list_accounts();
        let label = account_label(&src, &who, &users, t);

        let res = UiActionResult::new()
            .set(
                "accountRows",
                json!([{ "id": "account", "title": label, "subtitle": t.tap_to_switch() }]),
            )
            .set("userRows", json!(user_rows(&who, &users, t)));

        match read_keys(&src) {
            Ok((text, exists)) => {
                let file = KeyFile::parse(&text);
                if src.is_own() {
                    cache_summary(&file);
                }
                Ok(snapshot(res, &file, exists, t))
            }
            Err(err) => Ok(res
                .set("status", "error")
                .set("rows", json!([]))
                .set("totalCount", 0)
                .set("enabledCount", 0)
                .set("disabledCount", 0)
                .toast(UiTone::Danger, format!("{}: {err}", t.read_failed()))),
        }
    }

    /// Reads the active account's file, applies `mutate`, writes it back, and
    /// returns a fresh snapshot with a success toast.
    fn edit<F>(t: &T, ok: &str, mutate: F) -> Result<UiActionResult, Error>
    where
        F: FnOnce(&mut KeyFile) -> Result<(), UiActionResult>,
    {
        let src = Source::of(&stored_account());
        let (text, _) = read_keys(&src)
            .map_err(|e| Error::Unavailable(format!("{}: {e}", t.read_failed())))?;
        let mut file = KeyFile::parse(&text);
        if let Err(early) = mutate(&mut file) {
            return Ok(early);
        }
        write_keys(&src, &file.render())
            .map_err(|e| Error::Internal(format!("{}: {e}", t.save_failed())))?;
        if src.is_own() {
            cache_summary(&file);
        }
        Ok(snapshot(UiActionResult::new(), &file, true, t).toast(UiTone::Success, ok))
    }

    fn add_fail(t: &T, err: AddError) -> UiActionResult {
        let text = t.add_error(err);
        UiActionResult::new().set("addError", text).toast(UiTone::Danger, text)
    }

    fn add_key(args: &Value, t: &T) -> Result<UiActionResult, Error> {
        let draft = args.get("draftKey").and_then(Value::as_str).unwrap_or_default();
        let mut keys = Vec::new();
        for line in draft.lines().filter(|line| !line.trim().is_empty()) {
            match parse_pasted_line(line) {
                Ok(key) => keys.push(key),
                Err(err) => return Ok(add_fail(t, err)),
            }
        }
        if keys.is_empty() {
            return Ok(add_fail(t, AddError::Empty));
        }

        Ok(edit(t, t.saved(), |file| {
            keys.iter()
                .try_for_each(|key| file.push(key).map_err(|err| add_fail(t, err)))
        })?
        .set("draftKey", "")
        .set("addError", "")
        .close_sheet())
    }

    fn set_enabled(index: Option<usize>, enabled: bool, t: &T) -> Result<UiActionResult, Error> {
        let Some(index) = index else {
            return Ok(stale(t));
        };
        let ok = if enabled { t.enable() } else { t.disable() };
        edit(t, ok, |file| {
            if file.set_enabled(index, enabled) { Ok(()) } else { Err(stale(t)) }
        })
    }

    fn toggle_key(args: &Value, t: &T) -> Result<UiActionResult, Error> {
        let enabled = args.get("value").and_then(Value::as_bool).unwrap_or(false);
        set_enabled(line_of(args), enabled, t)
    }

    fn toggle_selected(args: &Value, t: &T) -> Result<UiActionResult, Error> {
        let index = args
            .get("selectedId")
            .and_then(Value::as_str)
            .and_then(|id| id.parse().ok());
        let enabled = args.get("enabled").and_then(Value::as_bool).unwrap_or(false);
        Ok(set_enabled(index, enabled, t)?.close_sheet())
    }

    fn delete_key(args: &Value, t: &T) -> Result<UiActionResult, Error> {
        let Some(index) = line_of(args) else {
            return Ok(stale(t));
        };
        edit(t, t.deleted(), |file| {
            if file.delete(index) { Ok(()) } else { Err(stale(t)) }
        })
    }

    fn set_account(args: &Value, t: &T) -> Result<UiActionResult, Error> {
        let account = args.get("account").and_then(Value::as_str).unwrap_or_default();
        if !account.is_empty() && !valid_user(account) {
            return Ok(UiActionResult::new());
        }
        let _ = store::set(UI_BUCKET, ACCOUNT_KEY, account.as_bytes(), None);
        Ok(refresh(t)?.close_sheet())
    }

    fn handle(action: &str, payload: &str) -> Result<UiActionResult, Error> {
        let t = T(Lang::from_tag(&host::locale()));
        let args: Value = serde_json::from_str(payload).unwrap_or_default();
        match action {
            "refresh" => refresh(&t),
            "set_account" => set_account(&args, &t),
            "add_key" => add_key(&args, &t),
            "toggle_key" => toggle_key(&args, &t),
            "toggle_selected" => toggle_selected(&args, &t),
            "delete_key" => delete_key(&args, &t),
            _ => Ok(UiActionResult::new()),
        }
    }

    struct Plugin;

    impl bindings::exports::sbm::app::ui::Guest for Plugin {
        fn spec() -> Result<String, Error> {
            build_spec(Lang::from_tag(&host::locale()))
                .to_json()
                .map_err(|e| Error::Internal(e.to_string()))
        }

        fn action(action_id: String, payload: String) -> Result<String, Error> {
            handle(&action_id, &payload)?
                .to_json()
                .map_err(|e| Error::Internal(e.to_string()))
        }

        fn card() -> Result<String, Error> {
            let t = T(Lang::from_tag(&host::locale()));
            serde_json::to_string(&build_card(&t, cached_summary()))
                .map_err(|e| Error::Internal(e.to_string()))
        }
    }

    bindings::export!(Plugin with_types_in bindings);
}

// ---------------------------------------------------------------------------
// Tests (host, no Wasm)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_has_no_derived_state_collisions_and_fits_the_state_cap() {
        let json = serde_json::to_value(build_spec(Lang::En)).expect("spec serializes");
        let state = json["initialState"].as_object().expect("state object");
        for derived in json["derived"].as_array().expect("derived array") {
            let id = derived["id"].as_str().expect("derived id");
            assert!(!state.contains_key(id), "derived id {id} collides with state");
        }
        assert!(state.len() <= 64, "state keys exceed the 64-key cap");
    }

    #[test]
    fn card_renders_without_host_data() {
        assert!(matches!(build_card(&T(Lang::En), None), UiNode::Card { .. }));
    }

    #[test]
    fn user_names_that_could_break_the_shell_script_are_rejected() {
        assert!(valid_user("deploy"));
        assert!(valid_user("user.name"));
        assert!(!valid_user(""));
        assert!(!valid_user("-rf"));
        assert!(!valid_user("a b"));
        assert!(!valid_user("x;rm -rf /"));
        assert!(!valid_user("user\nroot"));
    }

    #[test]
    fn empty_account_means_the_login_user() {
        assert_eq!(Source::of(""), Source::Own);
        assert_eq!(Source::of("deploy"), Source::User("deploy".into()));
    }

    #[test]
    fn short_fingerprint_keeps_a_stable_prefix() {
        assert_eq!(
            short_fingerprint("SHA256:abcdefghijklmnopqrstuvwxyz"),
            "SHA256:abcdefghijklmnop…"
        );
    }
}
