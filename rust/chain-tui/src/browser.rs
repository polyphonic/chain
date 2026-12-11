//! Metadata-only navigation, matching the established Swift terminal categories.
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
    Codes,
    Deleted,
}
pub const SECTIONS: [Section; 12] = [
    Section::Search,
    Section::Favorites,
    Section::Deleted,
    Section::Logins,
    Section::Mfa,
    Section::Cards,
    Section::Recovery,
    Section::Otp,
    Section::Notes,
    Section::Api,
    Section::Wifi,
    Section::Codes,
];
impl Section {
    pub fn title(self) -> &'static str {
        match self {
            Self::Search => "All items",
            Self::Favorites => "Favorites",
            Self::Logins => "Logins",
            Self::Mfa => "With MFA",
            Self::Cards => "Wallet",
            Self::Recovery => "Recovery",
            Self::Otp => "OTP",
            Self::Notes => "Notes",
            Self::Api => "Developer",
            Self::Wifi => "Wi-Fi",
            Self::Codes => "Codes",
            Self::Deleted => "Trash",
        }
    }
    pub fn shortcut(self) -> char {
        match self {
            Self::Codes => 'C',
            Self::Deleted => 'T',
            Self::Favorites => 'f',
            Self::Search => '1',
            _ => char::from(b'2' + self.index() as u8 - 3),
        }
    }
    pub fn index(self) -> usize {
        SECTIONS.iter().position(|s| *s == self).unwrap()
    }
    pub fn category(self) -> Category {
        match self {
            Self::Cards => Category::CreditCard,
            Self::Recovery => Category::WalletRecovery,
            Self::Otp => Category::Totp,
            Self::Notes => Category::SecureNote,
            Self::Api => Category::ApiKey,
            Self::Wifi => Category::Wifi,
            Self::Codes => Category::RecoveryCode,
            Self::Deleted => Category::Deleted,
            _ => Category::Password,
        }
    }
    pub fn matches(self, row: &Summary, linked: &HashSet<String>) -> bool {
        match self {
            Self::Search | Self::Favorites => row.category != Category::Deleted,
            Self::Cards => matches!(
                row.category,
                Category::CreditCard
                    | Category::WalletRecovery
                    | Category::DebitCard
                    | Category::LoyaltyCard
                    | Category::DriversLicense
                    | Category::IdentityDocument
                    | Category::Passport
                    | Category::BankAccount
            ),
            Self::Mfa => {
                row.category == Category::Password && linked.contains(&row.id.to_ascii_lowercase())
            }
            Self::Api => matches!(
                row.category,
                Category::ApiKey
                    | Category::EnvironmentKey
                    | Category::VaultPassword
                    | Category::ServerConnection
                    | Category::DatabaseConnection
            ),
            _ => row.category == self.category(),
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
        Category::Deleted => "Recently Deleted",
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
