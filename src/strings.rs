use crate::model::AddError;
use sbm_plugin_sdk::i18n::{Lang, pick_zh_tw};

pub(crate) struct T(pub(crate) Lang);

/// One line per message keeps the translation table scannable; every entry is
/// `fn_name = (english, chinese)`.
macro_rules! messages {
    ($($name:ident = ($en:literal, $zh:literal)),* $(,)?) => {
        impl T {
            $(
                #[inline]
                pub(crate) fn $name(&self) -> &'static str {
                    self.s($en, $zh)
                }
            )*
        }
    };
}

messages! {
    title = ("SSH Keys", "SSH 密钥"), tap_to_switch = ("Tap to switch", "点击切换"),
    this_account = ("This account", "当前账号"), switch_account = ("Switch account", "切换账号"),
    enabled = ("Enabled", "已启用"), disabled = ("Disabled", "已禁用"),
    total = ("Total", "总计"), keys = ("Keys", "密钥"),
    search = ("Search comment, type or fingerprint", "搜索备注、类型或指纹"),
    all = ("All", "全部"), refresh = ("Refresh", "刷新"), add = ("Add key", "添加密钥"),
    add_hint = ("Paste a public key line, for example from `~/.ssh/id_ed25519.pub`.", "粘贴一行公钥，例如 `~/.ssh/id_ed25519.pub` 的内容。"),
    public_key = ("Public key", "公钥"), save = ("Save", "保存"),
    details = ("Key details", "密钥详情"), copy = ("Copy public key", "复制公钥"),
    delete = ("Delete", "删除"), enable = ("Enable", "启用"), disable = ("Disable", "禁用"),
    no_comment = ("(no comment)", "（无备注）"), disabled_tag = ("disabled", "已禁用"),
    no_keys = ("No authorized keys yet", "还没有任何密钥"),
    missing_label = ("authorized_keys", "authorized_keys"),
    missing = ("No authorized_keys yet on this account. Adding a key creates it.", "该账号还没有 authorized_keys，添加密钥时会自动创建。"),
    load_hint = ("Open the plugin page to load keys.", "打开插件页面以加载密钥。"),
    read_failed = ("Could not read authorized_keys", "读取 authorized_keys 失败"),
    save_failed = ("Could not write authorized_keys", "写入 authorized_keys 失败"),
    stale = ("File changed on the host, refresh", "文件已被修改，请刷新"),
    saved = ("Saved", "已保存"), deleted = ("Deleted", "已删除"),
    delete_title = ("Delete this key?", "删除这个密钥？"),
    delete_body = ("The line is removed from authorized_keys. A backup is kept.", "该行会从 authorized_keys 中删除，并保留一份备份。"),
    fingerprint = ("Fingerprint", "指纹"), options = ("Options", "选项"), line = ("Line", "行号"),
}

impl T {
    fn s(&self, en: &'static str, zh: &'static str) -> &'static str {
        pick_zh_tw(self.0, en, zh, zh)
    }

    pub(crate) fn add_error(&self, err: AddError) -> &'static str {
        match err {
            AddError::Empty => self.s("Paste a key first", "请先粘贴公钥"),
            AddError::NotAKey => self.s("Not a valid public key", "不是有效的公钥"),
            AddError::Duplicate => self.s("Already in the file", "文件中已存在"),
        }
    }
}
