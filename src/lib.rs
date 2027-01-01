//! `shy.ssh_keys` — manage OpenSSH `authorized_keys` for the login account
//! (`process`) or another account via sudo-confirmed `root`.

mod l10n {
    sbm_plugin_sdk::define_l10n!("l10n.toml");
}
mod model;
mod ui;

#[cfg(target_arch = "wasm32")]
mod host;

#[cfg(test)]
mod tests {
    use crate::l10n::L10n;
    use crate::ui::{build_card, build_spec};
    use sbm_plugin_sdk::{UiNode, i18n::Lang};

    #[test]
    fn spec_roundtrips_and_localizes() {
        let spec = build_spec(Lang::En);
        let encoded = spec.to_json().unwrap();
        let decoded: sbm_plugin_sdk::UiSpec = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, spec);
        assert!(build_spec(Lang::Zh).to_json().unwrap().contains("密钥"));
        assert!(build_spec(Lang::ZhTw).to_json().unwrap().contains("金鑰"));
        let json = serde_json::to_value(&spec).unwrap();
        let state = json["initialState"].as_object().expect("state object");
        assert!(state.len() <= 64, "state keys exceed the 64-key cap");
    }

    #[test]
    fn card_hides_without_summary() {
        assert_eq!(build_card(&L10n(Lang::En), None), UiNode::hidden());
        assert!(matches!(build_card(&L10n(Lang::En), Some((2, 1))), UiNode::Card { .. }));
    }
}
