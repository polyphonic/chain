//! Library collections are distinct from record types and editing shortcuts.
use chain_engine::{policy::Category, wire::Summary};
use std::collections::HashSet;
use unicode_normalization::{char::is_combining_mark, UnicodeNormalization};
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
    Environment,
    Codes,
    Passkeys,
    Licenses,
    Deleted,
}
pub const SECTIONS: [Section; 13] = [
    Section::Search,
    Section::Favorites,
    Section::Logins,
    Section::Cards,
    Section::Api,
    Section::Secrets,
    Section::Files,
    Section::Otp,
    Section::Notes,
    Section::Environment,
    Section::Passkeys,
    Section::Licenses,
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
        Password => Section::Logins,
        CreditCard | WalletRecovery | DebitCard | LoyaltyCard | DriversLicense
        | IdentityDocument | Passport | BankAccount => Section::Cards,
        ApiKey | ServerConnection | DatabaseConnection => Section::Api,
        EnvironmentKey | VaultPassword => Section::Secrets,
        Totp | RecoveryCode => Section::Otp,
        Wifi | SecureNote => Section::Notes,
        Passkey => Section::Passkeys,
        SoftwareLicense => Section::Licenses,
        Deleted => Section::Deleted,
    }
}
pub fn item_collection(item: &chain_engine::record::Item) -> Section {
    use chain_engine::{policy::FieldType, record::validate};
    if item.summary.category == Category::SecureNote
        && item.field_type("attachment") == FieldType::Attachment
    {
        if let Some((name, _)) = item
            .field("attachment")
            .and_then(|v| validate::attachment(v).ok())
        {
            return if name == ".env" || name.starts_with(".env.") {
                Section::Environment
            } else {
                Section::Files
            };
        }
    }
    if item.summary.category == Category::ApiKey
        && item
            .metadata
            .get("chain.app")
            .and_then(|v| v.as_object()?.get("kind")?.as_str())
            == Some("secret")
    {
        return Section::Secrets;
    }
    collection(item.summary.category)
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
            Self::Environment => ".env Files",
            Self::Secrets => "Secrets",
            Self::Passkeys => "Passkeys",
            Self::Licenses => "Licenses",
            Self::Api => "Developer",
            Self::Wifi => "Wi-Fi",
            Self::Codes => "Recovery codes",
            Self::Deleted => "Trash",
        }
    }
    pub fn index(self) -> usize {
        let visible = match self {
            Self::Wifi => Self::Notes,
            Self::Mfa => Self::Logins,
            Self::Recovery => Self::Cards,
            Self::Codes => Self::Otp,
            other => other,
        };
        SECTIONS.iter().position(|s| *s == visible).unwrap()
    }
    pub fn category(self) -> Category {
        match self {
            Self::Cards => Category::CreditCard,
            Self::Recovery => Category::WalletRecovery,
            Self::Otp => Category::Totp,
            Self::Notes | Self::Files | Self::Environment => Category::SecureNote,
            Self::Secrets => Category::EnvironmentKey,
            Self::Api => Category::ApiKey,
            Self::Wifi => Category::Wifi,
            Self::Codes => Category::RecoveryCode,
            Self::Deleted => Category::Deleted,
            Self::Passkeys => Category::Passkey,
            Self::Licenses => Category::SoftwareLicense,
            _ => Category::Password,
        }
    }
    pub fn matches(self, row: &Summary, linked: &HashSet<String>) -> bool {
        use chain_engine::wire::Collection;
        match self {
            Self::Search | Self::Favorites => row.category != Category::Deleted,
            Self::Mfa => {
                row.category == Category::Password && linked.contains(&row.id.to_ascii_lowercase())
            }
            Self::Recovery | Self::Codes | Self::Wifi => row.category == self.category(),
            _ => match (row.category, row.library.and_then(|i| i.collection)) {
                (Category::SecureNote, Some(Collection::Environment)) => self == Self::Environment,
                (Category::SecureNote, Some(Collection::File)) => self == Self::Files,
                (Category::ApiKey, Some(Collection::Secret)) => self == Self::Secrets,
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
    let query = folded(query.trim());
    if query.is_empty() {
        return Some(0);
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
pub fn category_title(category: Category) -> &'static str {
    match category {
        Category::Password => "Logins",
        Category::ApiKey => "API credentials",
        Category::SecureNote => "Secure Notes",
        Category::CreditCard => "Cards",
        Category::WalletRecovery => "Recovery phrases",
        Category::Totp => "One-time passwords",
        Category::EnvironmentKey => "Environment keys",
        Category::VaultPassword => "File vaults",
        Category::Wifi => "Wi-Fi",
        Category::RecoveryCode => "Recovery codes",
        Category::Deleted => "Trash",
        Category::Passkey => "Passkeys",
        Category::DebitCard => "Debit cards",
        Category::LoyaltyCard => "Loyalty cards",
        Category::DriversLicense => "Driver’s licenses",
        Category::IdentityDocument => "Identity documents",
        Category::Passport => "Passports",
        Category::BankAccount => "Bank accounts",
        Category::ServerConnection => "Server connections",
        Category::DatabaseConnection => "Database connections",
        Category::SoftwareLicense => "Licenses",
    }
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
        "expiryMonth" => "Expiry month",
        "expiryYear" => "Expiry year",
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
    fn fuzzy_ordering_and_unicode_follow_title_only_contract() {
        assert!(score("github", "GitHub").unwrap() > score("github", "GitHub work").unwrap());
        assert!(score("gh", "GitHub").is_some());
        assert_eq!(score("cafe", "Café"), Some(10_000));
        assert!(score("absent", "GitHub").is_none());
    }
}
