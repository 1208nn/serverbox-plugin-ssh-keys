use crate::model::{AddError, KeyFile, Kind, parse_pasted_line};
use crate::strings::T;
use crate::ui::{build_card, build_spec};
use crate::{short_fingerprint, valid_user};
use bindings::sbm::app::{
    host, root, shell, store,
    types::{Error, Output},
};
use sbm_plugin_sdk::{UiActionResult, UiTone, i18n::Lang};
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

mod bindings {
    wit_bindgen::generate!({
        world: "plugin",
        path: ["wit"],
        generate_all,
    });
}

fn checked(out: Result<Output, Error>) -> Result<Output, String> {
    let out = out.map_err(|e| format!("{e:?}"))?;
    if out.status == 0 {
        Ok(out)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn read_keys(user: Option<&str>) -> Result<(String, bool), String> {
    let out = checked(match user {
        None => shell::exec(OWN_READ, None),
        Some(user) => root::exec_stdin(OTHER_READ, format!("{user}\n").as_bytes()),
    })?;
    let text = String::from_utf8_lossy(&out.stdout);
    match text.split_once('\n') {
        Some(("OK", rest)) => Ok((rest.to_string(), true)),
        Some(("MISSING", _)) | None => Ok((String::new(), false)),
        _ => Err("unexpected output".to_string()),
    }
}

fn write_keys(user: Option<&str>, text: &str) -> Result<(), String> {
    checked(match user {
        None => shell::exec(OWN_WRITE, Some(text.as_bytes())),
        Some(user) => root::exec_stdin(OTHER_WRITE, format!("{user}\n{text}").as_bytes()),
    })?;
    Ok(())
}

fn stored_account() -> Option<String> {
    store::get(UI_BUCKET, ACCOUNT_KEY)
        .ok()
        .flatten()
        .and_then(|v| String::from_utf8(v).ok())
        .filter(|v| valid_user(v))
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
    let mut who = String::new();
    let users = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once('\t')?;
            if name == "WHO" {
                who = value.to_string();
                None
            } else {
                valid_user(name).then(|| (name.to_string(), value.to_string()))
            }
        })
        .collect();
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
                "title": if key.comment.is_empty() { t.no_comment() } else { key.comment.as_str() },
                "fingerprint": short_fingerprint(&key.fingerprint),
                "fingerprintFull": key.fingerprint,
                "keyType": key.key_type,
                "tag": if enabled { "" } else { t.disabled_tag() },
                "meta": format!("{} {}", t.line(), index + 1),
                "enabled": enabled,
                "state": if enabled { "on" } else { "off" },
                "raw": line.active(),
                "options": key.options,
            }))
        })
        .collect()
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

fn arg_usize(args: &Value, key: &str) -> Option<usize> {
    args.get(key).and_then(Value::as_str)?.parse().ok()
}

fn account_label(user: Option<&str>, who: &str, users: &[(String, String)], t: &T) -> String {
    match user {
        None => own_label(who, t),
        Some(user) => match users.iter().find(|(name, _)| name == user) {
            Some((_, home)) => format!("{user} — {home}"),
            None => user.to_string(),
        },
    }
}

fn refresh(t: &T) -> Result<UiActionResult, Error> {
    let src = stored_account();
    let (who, users) = list_accounts();
    let res = UiActionResult::new()
        .set(
            "accountRows",
            json!([{
                "id": "account",
                "title": account_label(src.as_deref(), &who, &users, t),
                "subtitle": t.tap_to_switch(),
            }]),
        )
        .set("userRows", json!(user_rows(&who, &users, t)));

    match read_keys(src.as_deref()) {
        Ok((text, exists)) => {
            let file = KeyFile::parse(&text);
            if src.is_none() {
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
    let src = stored_account();
    let (text, _) = read_keys(src.as_deref())
        .map_err(|e| Error::Unavailable(format!("{}: {e}", t.read_failed())))?;
    let mut file = KeyFile::parse(&text);
    if let Err(early) = mutate(&mut file) {
        return Ok(early);
    }
    write_keys(src.as_deref(), &file.render())
        .map_err(|e| Error::Internal(format!("{}: {e}", t.save_failed())))?;
    if src.is_none() {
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
    let keys = draft
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(parse_pasted_line)
        .collect::<Result<Vec<_>, _>>();
    let keys = match keys {
        Ok(keys) if !keys.is_empty() => keys,
        Ok(_) => return Ok(add_fail(t, AddError::Empty)),
        Err(err) => return Ok(add_fail(t, err)),
    };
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
    set_enabled(arg_usize(args, "line"), enabled, t)
}

fn toggle_selected(args: &Value, t: &T) -> Result<UiActionResult, Error> {
    let enabled = args.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    Ok(set_enabled(arg_usize(args, "selectedId"), enabled, t)?.close_sheet())
}

fn delete_key(args: &Value, t: &T) -> Result<UiActionResult, Error> {
    let Some(index) = arg_usize(args, "line") else {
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
