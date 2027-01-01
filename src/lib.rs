//! `shy.ssh_keys` — manage OpenSSH `authorized_keys` for the login account
//! (`process`) or another account via sudo-confirmed `root`.

mod model;
mod strings;
mod ui;

#[cfg(target_arch = "wasm32")]
mod host;

fn short_fingerprint(fingerprint: &str) -> String {
    let digest = fingerprint.strip_prefix("SHA256:").unwrap_or(fingerprint);
    format!("SHA256:{}…", digest.chars().take(16).collect::<String>())
}

fn valid_user(name: &str) -> bool {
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
    use crate::strings::T;
    use crate::ui::{build_card, build_spec};
    use sbm_plugin_sdk::{UiNode, i18n::Lang};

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
