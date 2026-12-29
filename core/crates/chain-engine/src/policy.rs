//! Stable disclosure policy. No storage, authentication, UI or secret values.
use unicode_normalization::UnicodeNormalization;
#[cfg_attr(feature = "wire", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "wire", serde(rename_all = "kebab-case"))]
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    Login = 1,
    ApiKey,
    SecureNote,
    Card,
    WalletRecovery,
    Totp,
    EnvironmentKey,
    VaultPassword,
    Wifi,
    RecoveryCode,
    Deleted,
    Passkey,
    LoyaltyCard = 14,
    DriversLicense,
    IdentityDocument,
    Passport,
    BankAccount,
    ServerConnection,
    DatabaseConnection,
    SoftwareLicense,
    Archived,
    Secret,
}
impl TryFrom<u32> for Category {
    type Error = ();
    fn try_from(value: u32) -> Result<Self, ()> {
        use Category::*;
        Ok(match value {
            1 => Login,
            2 => ApiKey,
            3 => SecureNote,
            4 => Card,
            5 => WalletRecovery,
            6 => Totp,
            7 => EnvironmentKey,
            8 => VaultPassword,
            9 => Wifi,
            10 => RecoveryCode,
            11 => Deleted,
            12 => Passkey,
            // 13 was a separate debit card type. Keep the remaining ABI IDs stable.
            14 => LoyaltyCard,
            15 => DriversLicense,
            16 => IdentityDocument,
            17 => Passport,
            18 => BankAccount,
            19 => ServerConnection,
            20 => DatabaseConnection,
            21 => SoftwareLicense,
            22 => Archived,
            23 => Secret,
            _ => return Err(()),
        })
    }
}
impl Category {
    pub fn agent_readable(self) -> bool {
        matches!(
            self,
            Self::Login | Self::ApiKey | Self::Secret | Self::SecureNote | Self::Wifi
        )
    }
}
#[cfg_attr(feature = "wire", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "wire", serde(rename_all = "lowercase"))]
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    Plaintext = 1,
    Password,
    Mfa,
    Number,
    Attachment,
}
impl TryFrom<u32> for FieldType {
    type Error = ();
    fn try_from(value: u32) -> Result<Self, ()> {
        Ok(match value {
            1 => Self::Plaintext,
            2 => Self::Password,
            3 => Self::Mfa,
            4 => Self::Number,
            5 => Self::Attachment,
            _ => return Err(()),
        })
    }
}
impl FieldType {
    pub fn concealed(self) -> bool {
        matches!(self, Self::Password | Self::Mfa)
    }
    pub fn agent_readable(self) -> bool {
        !matches!(self, Self::Mfa | Self::Attachment)
    }
}
// Swift String equality uses canonical equivalence. Preserve it without
// constructing normalized field strings, including privateKey (Kelvin sign -> K).
fn key_is(key: &str, expected: &str) -> bool {
    if key.is_ascii() {
        key == expected
    } else {
        key.nfc().eq(expected.chars())
    }
}
fn key_in(key: &str, expected: &[&str]) -> bool {
    expected.iter().any(|name| key_is(key, name))
}
pub fn default_field_type(category: Category, key: &str) -> FieldType {
    use Category as C;
    use FieldType as F;
    if (category == C::Passkey && key_is(key, "privateKey"))
        || (category == C::ApiKey && key_in(key, &["accessKeyID", "secretKey"]))
        || (category == C::WalletRecovery
            && key_in(key, &["recoveryPhrase", "mnemonicPassphrase", "privateKey"]))
        || key_in(key, &["password", "securityCode"])
        || (category == C::Card && key_is(key, "number"))
        || (matches!(
            category,
            C::LoyaltyCard
                | C::DriversLicense
                | C::IdentityDocument
                | C::Passport
                | C::BankAccount
                | C::SoftwareLicense
                | C::ServerConnection
                | C::DatabaseConnection
        ) && key_in(
            key,
            &[
                "memberNumber",
                "documentNumber",
                "accountNumber",
                "routingNumber",
                "iban",
                "licenseKey",
                "connectionString",
                "birthDate",
                "pin",
            ],
        ))
    {
        return F::Password;
    }
    if key_is(key, "value") {
        if category == C::Totp {
            return F::Mfa;
        }
        if matches!(
            category,
            C::Login
                | C::ApiKey
                | C::Secret
                | C::WalletRecovery
                | C::EnvironmentKey
                | C::VaultPassword
                | C::RecoveryCode
        ) {
            return F::Password;
        }
    }
    if key_in(key, &["digits", "period"]) {
        F::Number
    } else {
        F::Plaintext
    }
}
pub fn effective_field_type(
    category: Category,
    key: &str,
    explicit: Option<FieldType>,
) -> FieldType {
    let kind = explicit.unwrap_or_else(|| default_field_type(category, key));
    if category == Category::Login
        && key_is(key, "value")
        && matches!(kind, FieldType::Plaintext | FieldType::Number)
    {
        FieldType::Password
    } else {
        kind
    }
}

pub fn valid_agent(value: &[u8]) -> bool {
    (1..=64).contains(&value.len())
        && value[0].is_ascii_alphanumeric()
        && value
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c))
}

#[no_mangle]
pub extern "C" fn chain_engine_category_readable(category: u32) -> u32 {
    u32::from(Category::try_from(category).is_ok_and(Category::agent_readable))
}
/// Bits: 0 concealed, 1 agent readable. Unknown values are concealed and denied.
#[no_mangle]
pub extern "C" fn chain_engine_field_flags(kind: u32) -> u32 {
    FieldType::try_from(kind).map_or(1, |k| {
        u32::from(k.concealed()) | (u32::from(k.agent_readable()) << 1)
    })
}
/// Returns a field type (1..5), or 0 for invalid input; explicit 0 means infer.
/// # Safety
/// `key` must reference `length` readable bytes, without concurrent mutation.
#[no_mangle]
pub unsafe extern "C" fn chain_engine_field_type(
    category: u32,
    key: *const u8,
    length: usize,
    explicit: u32,
) -> u32 {
    if key.is_null() || length == 0 || length > 64 {
        return 0;
    }
    let Ok(category) = Category::try_from(category) else {
        return 0;
    };
    let explicit = if explicit == 0 {
        None
    } else {
        let Ok(value) = FieldType::try_from(explicit) else {
            return 0;
        };
        Some(value)
    };
    let bytes = unsafe { std::slice::from_raw_parts(key, length) };
    let Ok(key) = std::str::from_utf8(bytes) else {
        return 0;
    };
    std::panic::catch_unwind(|| effective_field_type(category, key, explicit) as u32).unwrap_or(0)
}
/// # Safety
/// `value` must reference `length` readable bytes, without concurrent mutation.
#[no_mangle]
pub unsafe extern "C" fn chain_engine_valid_agent(value: *const u8, length: usize) -> u32 {
    if value.is_null() || !(1..=64).contains(&length) {
        return 0;
    }
    u32::from(valid_agent(unsafe {
        std::slice::from_raw_parts(value, length)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identity_is_ascii_and_bounded() {
        for value in ["a", "Agent_1.test-ok", &"a".repeat(64)] {
            assert!(valid_agent(value.as_bytes()));
        }
        for value in ["", "*", "-a", "é", "a\n", "a\0", &"a".repeat(65)] {
            assert!(!valid_agent(value.as_bytes()));
        }
        for byte in 0..=255 {
            assert_eq!(valid_agent(&[byte]), byte.is_ascii_alphanumeric());
        }
    }
    #[test]
    fn sensitive_defaults_and_legacy_override() {
        assert_eq!(
            default_field_type(Category::WalletRecovery, "mnemonicPassphrase"),
            FieldType::Password
        );
        assert_eq!(default_field_type(Category::Totp, "value"), FieldType::Mfa);
        assert_eq!(
            effective_field_type(Category::Login, "value", Some(FieldType::Number)),
            FieldType::Password
        );
        assert_eq!(
            effective_field_type(Category::Login, "value", Some(FieldType::Mfa)),
            FieldType::Mfa
        );
        for category in 1..=12 {
            assert_eq!(
                chain_engine_category_readable(category),
                u32::from([1, 2, 3, 9].contains(&category))
            );
        }
        assert_eq!(chain_engine_category_readable(0), 0);
        assert_eq!(chain_engine_category_readable(u32::MAX), 0);
        assert_eq!(chain_engine_field_flags(0), 1);
        assert_eq!(chain_engine_field_flags(99), 1);
    }
    #[test]
    fn canonical_unicode_field_names_keep_swift_masking() {
        for category in [Category::WalletRecovery, Category::Passkey] {
            assert_eq!(
                default_field_type(category, "privateKey"),
                FieldType::Password
            );
        }
        assert_eq!(
            default_field_type(Category::SecureNote, "privateKey"),
            FieldType::Plaintext
        );
        // Compatibility characters are not canonically equivalent to ASCII.
        assert_eq!(
            default_field_type(Category::WalletRecovery, "ｐｒｉｖａｔｅＫｅｙ"),
            FieldType::Plaintext
        );
    }
    #[test]
    fn native_boundary_denies_unknown_or_invalid_input() {
        unsafe {
            assert_eq!(chain_engine_field_type(1, b"value".as_ptr(), 5, 0), 2);
            assert_eq!(chain_engine_field_type(1, b"value".as_ptr(), 5, 99), 0);
            assert_eq!(chain_engine_field_type(99, b"value".as_ptr(), 5, 0), 0);
            assert_eq!(chain_engine_field_type(1, [255].as_ptr(), 1, 0), 0);
            assert_eq!(chain_engine_field_type(1, std::ptr::null(), 1, 0), 0);
            assert_eq!(chain_engine_field_type(1, b"a".as_ptr(), usize::MAX, 0), 0);
            assert_eq!(chain_engine_valid_agent(std::ptr::null(), 1), 0);
            assert_eq!(chain_engine_valid_agent(b"a".as_ptr(), usize::MAX), 0);
        }
    }
}
