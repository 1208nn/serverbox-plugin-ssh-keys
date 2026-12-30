# SSH Keys — a ServerBox plugin

Manage the `authorized_keys` of the account ServerBox connects as: list keys
with their SHA256 fingerprints, add a pasted public key, disable a key without
deleting it, and remove keys. Works in the ServerBox App (over SSH) and in
ServerBox Monitor.

## Design

- **Least privilege.** Only the `process` permission is requested. Every read
  and write runs as the login user, so the plugin can never touch another
  account's keys, and no sudo prompt ever appears.
- **Lossless round-trip.** The file is parsed into lines locally; comments,
  blank lines and unrecognised lines are written back byte for byte.
- **Disable = comment.** A disabled key is prefixed with `#sbm-off:`. `sshd`
  ignores `#` lines, so the key is inert, and re-enabling restores the original
  line exactly.
- **Safe writes.** Before each mutation the file is copied to
  `authorized_keys.serverbox.bak`, then the new content is written to a `0600`
  temp file and `mv`-ed into place, so an interrupted session cannot truncate
  the file.

## Layout

```
manifest.json      metadata, permissions, cardSlot
Cargo.toml         standalone crate, sbm_plugin_sdk + sha2 + base64
wit/plugin.wit     imports host/shell/store, exports sbm:app/ui
src/model.rs       authorized_keys parser, fingerprints, toggling (pure, tested)
src/lib.rs         declarative UI, actions, card
```

## Build

```sh
rustup target add wasm32-wasip2
cargo test                                                  # parser + spec tests
cargo clippy --target wasm32-wasip2 -- -D warnings
python3 scripts/plugin-dev.py pack --build . -o ssh_keys.fsba
```

## Hot reload

Enable **Plugins → Reload** in the App, then:

```sh
python3 scripts/plugin-dev.py watch --url http://<host>:<port> --token <hex> --build .
```
