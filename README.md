# SSH Keys — a ServerBox plugin

Manage the `authorized_keys` of the account ServerBox connects as, or another
local account via a sudo-confirmed root call: list keys with their SHA256
fingerprints, add a pasted public key, disable a key without deleting it, and
remove keys. Works in the ServerBox App (over SSH) and in ServerBox Monitor.

## Design

- **Least privilege.** The login account is read and written with `process`
  only. Other accounts go through `root`, so the host asks for sudo confirmation
  and the plugin never sees the password; usernames are checked against a
  strict allowlist and the target file keeps its owner and mode.
- **Lossless round-trip.** The file is parsed into lines locally; comments,
  blank lines and unrecognised lines are kept unchanged (line endings are
  written as LF).
- **Disable = comment.** A disabled key is prefixed with `#sbm-off:`. `sshd`
  ignores `#` lines, so the key is inert, and re-enabling restores the original
  line exactly.
- **Safe writes.** Before each mutation the file is copied to
  `authorized_keys.serverbox.bak`, then the new content is written to a `0600`
  temp file and `mv`-ed into place, so an interrupted session cannot truncate
  the file.
- **Localized.** All 17 ServerBox locales live in `l10n.toml` and are loaded
  at compile time with `define_l10n!`.

## Layout

```
manifest.json      metadata, permissions, cardSlot
Cargo.toml         standalone crate, sbm_plugin_sdk + sha2 + base64
l10n.toml          17-locale UI strings
wit/plugin.wit     imports host/shell/root/store, exports sbm:app/ui
src/lib.rs         entry module, UI tests
src/ui.rs          declarative UI, sheets, card
src/model.rs       authorized_keys parser, fingerprints, toggling (pure, tested)
src/host.rs        shell scripts, wasm host calls, actions (wasm32 only)
```

## Build

```sh
rustup target add wasm32-wasip2
cargo test
cargo clippy --target wasm32-wasip2 -- -D warnings
python3 scripts/plugin-dev.py pack --build . -o ssh_keys.fsba
```

## Hot reload

Enable **Plugins → Reload** in the App, then:

```sh
python3 scripts/plugin-dev.py watch --url http://<host>:<port> --token <hex> --build .
```
