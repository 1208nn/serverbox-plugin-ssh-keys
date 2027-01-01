use crate::l10n::L10n;
use sbm_plugin_sdk::{
    UiActionSpec, UiConfirmSpec, UiDerived, UiDerivedOp, UiFabSpec, UiHeaderAction,
    UiItemMenuAction, UiNode, UiOption, UiSheetSpec, UiSpec, UiTone,
    i18n::Lang,
};
use serde_json::json;

pub(crate) fn build_spec(lang: Lang) -> UiSpec {
    let t = L10n(lang);
    let c = t.common();

    // A one-row list keeps the account label dynamic and tappable.
    let account_row = UiNode::item_list("account_row", "accountRows", "id", "title")
        .subtitle_field("subtitle")
        .row_action(UiActionSpec::open_sheet("account_picker"))
        .build();

    let stats = UiNode::row(
        12.0,
        vec![
            UiNode::stat(c.enabled()).value_key("enabledCount").tone(UiTone::Success).build(),
            UiNode::stat(c.disabled()).value_key("disabledCount").tone(UiTone::Warning).build(),
            UiNode::stat(c.total()).value_key("totalCount").build(),
        ],
    );

    let missing_banner = UiNode::cond("status").equals("missing")
        .then(vec![UiNode::banner(t.missing_label()).title(t.missing()).icon("info").tone(UiTone::Info).build()])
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
        .menu_action(UiItemMenuAction::new(t.copy(), UiActionSpec::copy("{{raw}}")).icon("copy"))
        .menu_action(
            UiItemMenuAction::new(
                c.delete(),
                UiActionSpec::remote("delete_key")
                    .with_from_row("line", "id")
                    .with_confirm(UiConfirmSpec::new(t.delete_title(), t.delete_body())
                        .confirm_label(c.delete()).destructive(true)),
            )
            .icon("delete").destructive(true),
        )
        .empty_text(t.no_keys())
        .empty_icon("key")
        .build();

    let root = UiNode::column(12.0, vec![
        account_row,
        stats,
        missing_banner,
        UiNode::search_bar("keys_search", "query", t.search()),
        UiNode::chip_group("state_filter", vec![
            UiOption::new("all", c.all()),
            UiOption::new("on", c.enabled()),
            UiOption::new("off", c.disabled()),
        ])
        .bind("filter")
        .build(),
        UiNode::section_header_bound(t.keys(), "visibleCount"),
        list,
    ]);

    let mut spec = UiSpec::new(root);
    for (key, value) in [
        ("query", json!("")), ("filter", json!("all")),
        ("rows", json!([])), ("userRows", json!([])),
        ("accountRows", json!([{ "id": "account", "title": t.this_account(), "subtitle": "" }])),
        ("status", json!("loading")), ("totalCount", json!(0)),
        ("enabledCount", json!(0)), ("disabledCount", json!(0)),
        ("draftKey", json!("")), ("addError", json!("")),
        ("selectedId", json!("")), ("selTitle", json!("")),
        ("selFingerprint", json!("")), ("selMeta", json!("")),
        ("selOptions", json!("")), ("selRaw", json!("")), ("selEnabled", json!(false)),
    ] {
        spec = spec.state(key, value);
    }
    spec.derived(
        UiDerived::new("visibleRows", "rows")
            .op(
                UiDerivedOp::filter_eq("state")
                    .with_value_key("filter")
                    .with_ignore_values(["all"]),
            )
            .op(UiDerivedOp::search("query", ["title", "fingerprint", "keyType", "meta"])),
    )
    .derived(UiDerived::new("visibleCount", "visibleRows").op(UiDerivedOp::count()))
    .sheet("key_detail", key_detail_sheet(&t))
    .sheet("add_key", add_key_sheet(&t))
    .sheet("account_picker", account_sheet(&t))
    .init_action("refresh")
    .refresh_action("refresh")
    .header_action(UiHeaderAction::new(
        "refresh",
        c.refresh(),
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
        .action(UiActionSpec::remote("toggle_selected")
            .with_arg("enabled", target)
            .with_send_keys(["selectedId"]))
        .build()
}

fn key_detail_sheet(t: &L10n) -> UiSheetSpec {
    let c = t.common();
    let body = UiNode::column(10.0, vec![
        UiNode::text("").text_key("selTitle").style("titleMedium").build(),
        UiNode::text("").text_key("selMeta").tone(UiTone::Neutral).build(),
        UiNode::text(t.fingerprint()).style("labelSmall").build(),
        UiNode::text("").text_key("selFingerprint").monospace(true).build(),
        UiNode::text(t.options()).style("labelSmall").build(),
        UiNode::text("").text_key("selOptions").monospace(true).build(),
        UiNode::text("").text_key("selRaw").monospace(true).build(),
        UiNode::row(8.0, vec![
            UiNode::button("sel_copy", t.copy())
                .icon("copy").action(UiActionSpec::copy("{{selRaw}}")).build(),
            UiNode::cond("selEnabled").truthy(true)
                .then(vec![toggle_button("sel_disable", c.disable(), false)])
                .otherwise(vec![toggle_button("sel_enable", c.enable(), true)])
                .build(),
        ]),
    ]);
    UiSheetSpec::new(c.details(), body)
}

fn add_key_sheet(t: &L10n) -> UiSheetSpec {
    let c = t.common();
    let body = UiNode::column(10.0, vec![
        UiNode::text(t.add_hint()).build(),
        UiNode::input("draft_key").label(t.public_key()).placeholder("ssh-ed25519 AAAA... user@host").bind("draftKey").build(),
        UiNode::text("").text_key("addError").tone(UiTone::Danger).build(),
    ]);
    UiSheetSpec::new(t.add(), body)
        .submit(c.save(), UiActionSpec::remote("add_key").with_send_keys(["draftKey"]))
}

fn account_sheet(t: &L10n) -> UiSheetSpec {
    let body = UiNode::item_list("account_list", "userRows", "id", "title")
        .subtitle_field("subtitle")
        .subtitle_monospace(true)
        .row_action(UiActionSpec::remote("set_account").with_from_row("account", "name"))
        .empty_text(t.switch_account())
        .empty_icon("person")
        .build();
    UiSheetSpec::new(t.switch_account(), body)
}

pub(crate) fn build_card(t: &L10n, summary: Option<(usize, usize)>) -> UiNode {
    let Some((total, enabled)) = summary else {
        return UiNode::hidden();
    };
    let c = t.common();
    UiNode::card(
        Some(t.title()),
        vec![UiNode::row(
            12.0,
            vec![
                UiNode::stat(c.enabled()).value(enabled.to_string()).tone(UiTone::Success).build(),
                UiNode::stat(c.disabled()).value((total - enabled).to_string()).tone(UiTone::Warning).build(),
                UiNode::stat(c.total()).value(total.to_string()).build(),
            ],
        )],
    )
}
