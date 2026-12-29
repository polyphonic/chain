//! Library collections are distinct from record types and editing shortcuts.
use chain_engine::{policy::Category, wire::Summary};
use std::collections::HashSet;
use unicode_normalization::{char::is_combining_mark, UnicodeNormalization};

pub const BIN: &str = if cfg!(windows) {
    "Recycle Bin"
} else {
    "Trash"
};
pub const MOVE_TO_BIN: &str = if cfg!(windows) {
    "Move to Recycle Bin"
} else {
    "Move to trash"
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Search,
    Favorites,
    Logins,
    Mfa,
    Cards,
    Recovery,
    Otp,
    Notes,
    Api,
    Wifi,
    Secrets,
    Files,
    Codes,
    Passkeys,
    Keys,
    Licenses,
    Folders,
    Overview,
    Review,
    Activity,
    Agents,
    Archive,
    Deleted,
}
pub const SECTIONS: [Section; 18] = [
    Section::Search,
    Section::Favorites,
    Section::Logins,
    Section::Cards,
    Section::Secrets,
    Section::Files,
    Section::Otp,
    Section::Notes,
    Section::Passkeys,
    Section::Keys,
    Section::Licenses,
    Section::Folders,
    Section::Overview,
    Section::Review,
    Section::Activity,
    Section::Agents,
    Section::Archive,
    Section::Deleted,
];
pub fn shortcut(c: char) -> Option<Section> {
    use Section::*;
    Some(match c {
        '1' => Search,
        'f' => Favorites,
        '2' => Logins,
        '3' => Mfa,
        '4' => Cards,
        '5' => Recovery,
        '6' => Otp,
        '7' => Notes,
        '8' => Api,
        '9' => Wifi,
        'C' => Codes,
        'T' => Deleted,
        _ => return None,
    })
}

pub fn collection(category: Category) -> Section {
    use Category::*;
    match category {
        Login => Section::Logins,
        Card | WalletRecovery | LoyaltyCard | DriversLicense
        | IdentityDocument | Passport | BankAccount => Section::Cards,
        Secret | ApiKey | ServerConnection | DatabaseConnection | EnvironmentKey | VaultPassword | Wifi => {
            Section::Secrets
        }
        Totp | RecoveryCode => Section::Otp,
        SecureNote => Section::Notes,
        Passkey => Section::Passkeys,
        SoftwareLicense => Section::Licenses,
        Deleted => Section::Deleted,
        Archived => Section::Archive,
    }
}
pub fn filter_label(
    category: Category,
    collection: Option<chain_engine::wire::Collection>,
    has_code: bool,
) -> &'static str {
    use chain_engine::wire::Collection;
    match (category, collection) {
        (Category::Login, _) => {
            if has_code || matches!(collection, Some(Collection::LoginWithCode)) {
                "With Code"
            } else {
                "Without Code"
            }
        }
        (Category::SecureNote, Some(Collection::File | Collection::Environment)) => "Text",
        (Category::SecureNote, Some(Collection::BinaryFile)) => "Binary",
        (Category::SecureNote, Some(Collection::KeyFile)) => "Key files",
        (Category::SecureNote, Some(Collection::SigningLink)) => "OpenPGP",
        (Category::SecureNote, None) => "Notes",
        (Category::ApiKey, Some(Collection::Secret)) => "Secrets",
        (Category::ApiKey, _) => "API Keys",
        (Category::VaultPassword | Category::EnvironmentKey, _) => "Secrets",
        (Category::Totp, _) => "Authenticator",
        (Category::RecoveryCode, _) => "Recovery",
        (Category::ServerConnection | Category::DatabaseConnection, _) => "Connections",
        _ => category_title(category),
    }
}
impl Section {
    pub fn title(self) -> &'static str {
        match self {
            Self::Search => "All items",
            Self::Favorites => "Favorites",
            Self::Logins => "Logins",
            Self::Mfa => "With MFA",
            Self::Cards => "Wallet",
            Self::Recovery => "Recovery",
            Self::Otp => "Codes",
            Self::Notes => "Notes",
            Self::Files => "Files",
            Self::Secrets => "Secrets",
            Self::Passkeys => "Passkeys",
            Self::Keys => "Keys",
            Self::Licenses => "Licenses",
            Self::Folders => "Manage folders",
            Self::Overview => "Overview",
            Self::Review => "Password health",
            Self::Activity => "Access activity",
            Self::Agents => "Agent access",
            Self::Api => "API Keys",
            Self::Wifi => "Wi-Fi",
            Self::Codes => "Recovery codes",
            Self::Deleted => BIN,
            Self::Archive => "Archive",
        }
    }
    pub fn index(self) -> usize {
        let visible = match self {
            Self::Api | Self::Wifi => Self::Secrets,
            Self::Mfa => Self::Logins,
            Self::Recovery => Self::Cards,
            Self::Codes => Self::Otp,
            other => other,
        };
        SECTIONS.iter().position(|s| *s == visible).unwrap()
    }
    pub fn category(self) -> Category {
        match self {
            Self::Cards => Category::Card,
            Self::Archive => Category::Archived,
            Self::Recovery => Category::WalletRecovery,
            Self::Otp => Category::Totp,
            Self::Notes | Self::Files | Self::Keys => Category::SecureNote,
            Self::Secrets => Category::Secret,
            Self::Api => Category::ApiKey,
            Self::Wifi => Category::Wifi,
            Self::Codes => Category::RecoveryCode,
            Self::Folders
            | Self::Overview
            | Self::Review
            | Self::Activity
            | Self::Agents
            | Self::Deleted => Category::Deleted,
            Self::Passkeys => Category::Passkey,
            Self::Licenses => Category::SoftwareLicense,
            _ => Category::Login,
        }
    }
    pub fn matches(self, row: &Summary, linked: &HashSet<String>) -> bool {
        use chain_engine::wire::Collection;
        match self {
            Self::Search | Self::Favorites | Self::Agents => !matches!(row.category, Category::Deleted | Category::Archived),
            Self::Folders | Self::Overview | Self::Review | Self::Activity => false,
            Self::Mfa => {
                row.category == Category::Login
                    && (linked.contains(&row.id.to_ascii_lowercase())
                        || matches!(
                            row.library.and_then(|i| i.collection),
                            Some(Collection::LoginWithCode)
                        ))
            }
            Self::Recovery | Self::Codes | Self::Wifi => row.category == self.category(),
            _ => match (row.category, row.library.and_then(|i| i.collection)) {
                (Category::SecureNote, Some(Collection::KeyFile)) => {
                    matches!(self, Self::Files | Self::Keys)
                }
                (Category::SecureNote, Some(Collection::SigningLink)) => self == Self::Keys,
                (Category::RecoveryCode, Some(Collection::RecoveryFile)) => {
                    matches!(self, Self::Files | Self::Otp)
                }
                (
                    Category::SecureNote,
                    Some(Collection::Environment | Collection::File | Collection::BinaryFile),
                ) => self == Self::Files,
                (Category::Login, Some(Collection::LoginWithCode)) => {
                    matches!(self, Self::Logins | Self::Otp)
                }
                (Category::ApiKey, Some(Collection::Secret)) => self == Self::Secrets,
                (Category::ApiKey, _) if self == Self::Api => true,
                _ => collection(row.category) == self,
            },
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Categories,
    Items,
    Details,
}
impl Focus {
    pub fn next(self, reverse: bool) -> Self {
        match (self, reverse) {
            (Self::Categories, false) | (Self::Details, true) => Self::Items,
            (Self::Items, false) | (Self::Categories, true) => Self::Details,
            _ => Self::Categories,
        }
    }
}
fn folded(value: &str) -> String {
    value
        .nfd()
        .filter(|c| !is_combining_mark(*c))
        .flat_map(char::to_lowercase)
        .collect()
}
pub fn score(query: &str, title: &str) -> Option<i64> {
    let query = query.trim();
    if query.is_empty() {
        return Some(0);
    }
    let query = folded(query);
    if query.trim().is_empty() {
        return None;
    }
    let title = folded(title);
    let len = title.chars().count() as i64;
    if title == query {
        return Some(10_000);
    }
    if title.starts_with(&query) {
        return Some(8_000 - len);
    }
    if title.contains(&query) {
        return Some(6_000 - len);
    }
    let chars: Vec<_> = title.chars().collect();
    let mut cursor = 0;
    let mut first = 0;
    let mut last = 0;
    let mut consecutive = 0;
    let mut points = 0;
    for (i, c) in query.chars().filter(|c| !c.is_whitespace()).enumerate() {
        let found = cursor + chars[cursor..].iter().position(|x| *x == c)?;
        if i == 0 {
            first = found;
        }
        if found == cursor {
            consecutive += 1;
            points += 15 * consecutive;
        } else {
            consecutive = 0;
        }
        if found == 0 || !chars[found - 1].is_alphabetic() {
            points += 30;
        }
        last = found;
        cursor = found + 1;
    }
    Some(1_000 + points - ((last - first) * 2 + first) as i64 - len)
}
pub fn row_title(row: &Summary) -> &'static str {
    item_title(row.category, row.library.and_then(|info| info.collection))
}
pub fn item_title(
    category: Category,
    hint: Option<chain_engine::wire::Collection>,
) -> &'static str {
    use chain_engine::wire::Collection;
    match (category, hint) {
        (Category::SecureNote, Some(Collection::KeyFile)) => "Key file",
        (Category::SecureNote, Some(Collection::SigningLink)) => "OpenPGP link",
        (
            Category::SecureNote,
            Some(Collection::File | Collection::BinaryFile | Collection::Environment),
        ) => "File",
        _ => category_title(category),
    }
}
pub fn category_title(category: Category) -> &'static str {
    match category {
        Category::Login => "Logins",
        Category::ApiKey => "API credentials",
        Category::Secret => "Secrets",
        Category::SecureNote => "Secure Notes",
        Category::Card => "Cards",
        Category::WalletRecovery => "Recovery phrases",
        Category::Totp => "Codes",
        Category::EnvironmentKey => "Environment keys",
        Category::VaultPassword => "File vaults",
        Category::Wifi => "Wi-Fi",
        Category::RecoveryCode => "Recovery codes",
        Category::Deleted => BIN,
        Category::Passkey => "Passkeys",

        Category::LoyaltyCard => "Loyalty cards",
        Category::DriversLicense => "Driver’s licenses",
        Category::IdentityDocument => "Identity documents",
        Category::Passport => "Passports",
        Category::BankAccount => "Bank accounts",
        Category::ServerConnection => "Server connections",
        Category::DatabaseConnection => "Database connections",
        Category::SoftwareLicense => "Licenses",
        Category::Archived => "Archive",
    }
}

pub fn next_filter<'a>(
    kinds: impl Iterator<Item = &'a str>,
    current: Option<&str>,
) -> Option<String> {
    let kinds: std::collections::BTreeSet<_> = kinds.collect();
    if kinds.len() < 2 {
        return None;
    }
    kinds
        .into_iter()
        .find(|kind| current.is_none_or(|active| *kind > active))
        .map(String::from)
}
pub fn field_label(key: &str) -> String {
    crate::ui::display_safe(&raw_field_label(key))
}
fn raw_field_label(key: &str) -> String {
    match key {
        "username" => "Username",
        "password" => "Password",
        "url" => "Website",
        "value" => "Value",
        "ssid" => "Network",
        "privateKey" => "Private key",
        "securityCode" => "Security code",
        "expiry" => "Expiry (MM/YYYY)",
        "cardType" => "Type (credit/debit/check)",
        "recoveryPhrase" => "Recovery phrase",
        "mnemonicPassphrase" => "Mnemonic passphrase (not a 25th word)",
        "phraseFormat" => "Phrase format (bip39-english or opaque)",
        _ => {
            return key
                .chars()
                .enumerate()
                .flat_map(|(i, c)| {
                    if i == 0 {
                        c.to_uppercase().collect::<Vec<_>>()
                    } else if c.is_uppercase() {
                        vec![' ', c.to_ascii_lowercase()]
                    } else {
                        vec![c]
                    }
                })
                .collect()
        }
    }
    .into()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn key_files_and_signer_links_have_distinct_titles_and_sections() {
        use chain_engine::wire::{Collection, LibraryInfo};
        let mut row: Summary = serde_json::from_str(r#"{"id":"fixture","label":"Fixture","category":"secure-note","createdAt":"","updatedAt":""}"#).unwrap();
        for (hint, title, files) in [
            (Collection::KeyFile, "Key file", true),
            (Collection::SigningLink, "OpenPGP link", false),
        ] {
            row.library = Some(LibraryInfo {
                collection: Some(hint),
                favorite: false,
            });
            assert_eq!(row_title(&row), title);
            assert!(Section::Keys.matches(&row, &HashSet::new()));
            assert_eq!(Section::Files.matches(&row, &HashSet::new()), files);
            assert!(!Section::Notes.matches(&row, &HashSet::new()));
        }
    }
    #[test]
    fn fuzzy_ordering_and_unicode_follow_title_only_contract() {
        assert!(score("github", "GitHub").unwrap() > score("github", "GitHub work").unwrap());
        assert!(score("gh", "GitHub").is_some());
        assert_eq!(score("cafe", "Café"), Some(10_000));
        assert_eq!(score("\u{301}", "Café"), None);
        assert_eq!(score("", "Café"), Some(0));
        assert!(score("absent", "GitHub").is_none());
    }
}
