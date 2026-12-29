//! Additive ABI v1 record operations for native hosts.
//!
//! Input is UTF-8 JSON (or text for URI/URL operations) borrowed for the call.
//! Output is written to a caller-owned buffer; nothing is allocated across the
//! boundary, retained, logged or stored. On any non-zero status the output
//! buffer is zeroed. Panics are caught and reported as internal failures.
use super::{csv, json, Code, Interchange, Item, Summary};
use std::panic::{catch_unwind, AssertUnwindSafe};

pub const OP_DECODE_ITEM: u32 = 1;
pub const OP_VALIDATE: u32 = 2;
pub const OP_VALIDATE_MUTATION: u32 = 3;
pub const OP_VALIDATE_RESTORED: u32 = 4;
pub const OP_REVISION_TOKEN: u32 = 5;
pub const OP_FAVORITE: u32 = 6;
pub const OP_FOLDERS: u32 = 7;
pub const OP_TRASH_MARKER: u32 = 8;
pub const OP_OTP_URI: u32 = 9;
pub const OP_WEBSITE: u32 = 10;
pub const OP_IMPORT: u32 = 11;
pub const OP_INTERCHANGE: u32 = 12;
pub const OP_SEARCH_QUERY: u32 = 13;
pub const OP_SEARCH_MATCH: u32 = 14;
pub const OP_WALLET_PHRASE: u32 = 15;

pub const OP_OWNER_EDIT: u32 = 16;
pub const OP_GENERATE: u32 = 17;
pub const OP_OTP_PROFILE: u32 = 18;
pub const OP_OTP_CODE: u32 = 19;

pub const STATUS_OK: u32 = 0;
pub const STATUS_INVALID_REQUEST: u32 = 1;
pub const STATUS_INTERNAL: u32 = 2;
pub const STATUS_OUTPUT_TOO_SMALL: u32 = 3;
/// Record errors: 16 + the `Code` discriminant.
pub fn status(code: Code) -> u32 {
    16 + match code {
        Code::InvalidInput => 0,
        Code::Unsupported => 1,
        Code::Conflict => 2,
        Code::NotFound => 3,
        Code::Expired => 4,
        Code::Denied => 5,
        Code::RateLimited => 6,
        Code::LocalCustodyUnsupported => 7,
    }
}
pub const MAXIMUM_INPUT: usize = json::MAXIMUM_INPUT;
/// Test-only operation that panics inside the boundary.
#[cfg(test)]
const TEST_PANIC: u32 = 0xFFFF_FFFF;

fn text(input: &[u8]) -> Result<&str, Code> {
    std::str::from_utf8(input).map_err(|_| Code::InvalidInput)
}

/// Run one operation; returns the output bytes or a record error.
pub fn run(operation: u32, input: &[u8]) -> Result<Option<String>, Code> {
    #[cfg(test)]
    if operation == TEST_PANIC {
        panic!("synthetic engine fault");
    }
    match operation {
        92..=95 => return crate::authz::abi::run(operation, input),
        96 => return super::recovery::validate(&json::parse(input)?).map(Some),
        97 => return super::csv::exchange_login(&json::parse(input)?).map(Some),
        100 => {
            let row = json::parse(input)?;
            row.only_keys(&["label", "path", "attachment"])?;
            let field = |name| row.get(name).ok_or(Code::InvalidInput)?.str();
            let record = super::key_backup::record(
                field("label")?,
                field("path")?,
                field("attachment")?,
            )?;
            return Ok(Some(record.encode()));
        }
        98 => {
            use super::presentation::{note_kind, NoteKind};
            let hint = match note_kind(&Item::decode(input)?) {
                NoteKind::Note => "",
                NoteKind::File => "file",
                NoteKind::BinaryFile => "binaryFile",
                NoteKind::Environment => "environment",
                NoteKind::KeyFile => "keyFile",
                NoteKind::SigningLink => "signingLink",
            };
            return Ok(Some(hint.into()));
        }
        90 => return super::passkey::registration(&json::parse(input)?).map(Some),
        91 => return super::passkey::assertion(&json::parse(input)?).map(Some),
        87 => return super::autofill::identity(&Item::decode(input)?).map(Some),
        88 => {
            return super::autofill::host(text(input)?)
                .map(Some)
                .ok_or(Code::InvalidInput)
        }
        89 => return super::autofill::selection(&json::parse(input)?).map(Some),
        85 => return super::csv::password_drafts(input).map(Some),
        101 => return super::csv::password_review(input).map(Some),
        86 => {
            let row = json::parse(input)?;
            let field = |name| row.get(name).ok_or(Code::InvalidInput)?.str();
            super::validate::login_fields(
                field("username")?,
                field("password")?,
                row.present("website").map(json::Json::str).transpose()?,
            )?;
            return Ok(Some(String::new()));
        }
        84 => {
            let (grade, bits) = super::health::strength(text(input)?);
            return Ok(Some(format!("{{\"grade\":{grade},\"bits\":{bits}}}")));
        }
        83 => return super::presentation::share_filename(text(input)?).map(Some),
        82 => {
            let label = text(input)?;
            if label.is_empty() || label.len() > 256 {
                return Err(Code::InvalidInput);
            }
            return Ok(Some(super::csv::title_key(label)));
        }
        81 => return super::csv::compare_request(input).map(Some),
        80 => return Ok(Some(crate::owner::decode_request(input))),
        79 => return super::presentation::request(&json::parse(input)?).map(Some),
        77 => return super::health::plan_request(&json::parse(input)?).map(Some),
        78 => {
            return Ok(Some(json::encode_array(
                super::health::parse_range(input)?
                    .into_iter()
                    .map(json::encode_string),
            )))
        }
        73 => {
            return Ok(Some(
                super::diagnosis::request(&json::parse(input)?).unwrap_or_default(),
            ))
        }
        74 => return Ok(Some(super::diagnosis::public_name(text(input)?).to_owned())),
        75 => {
            return Ok(Some(
                super::validate::interchange(&json::parse(input)?)?
                    .normalized()?
                    .encode(),
            ))
        }
        76 => {
            let args = json::parse(input)?;
            args.only_keys(&["draft", "id", "revision", "time"])?;
            let get = |key| args.get(key).ok_or(Code::InvalidInput);
            let record = super::validate::interchange(get("draft")?)?;
            let item = record.item(
                get("id")?.str()?,
                get("revision")?.str()?,
                get("time")?.double()?,
            )?;
            return Ok(Some(item.encode()));
        }
        _ => {}
    }
    if operation == 72 {
        return super::health::request(&json::parse(input)?).map(Some);
    }
    if operation == 71 {
        return super::validate::wifi_payload(&Item::decode(input)?).map(Some);
    }
    if operation == 70 {
        return super::lifecycle::run(&json::parse(input)?).map(Some);
    }
    if operation >= crate::cli::abi::OP_PLAN {
        return crate::cli::abi::run(operation, input);
    }
    if operation >= crate::mcp::abi::OP_NEW {
        return crate::mcp::abi::run(operation, input);
    }
    if operation >= crate::authz::abi::OP_GRANT_DECODE {
        return crate::authz::abi::run(operation, input);
    }
    let item = || Item::decode(input);
    let value = || Item::decode_value(input);
    Ok(Some(match operation {
        OP_GENERATE => crate::generate::request(&json::parse(input)?)?,
        OP_OTP_PROFILE | OP_OTP_CODE => {
            let request = json::parse(input)?;
            let get = |key| request.get(key).ok_or(Code::InvalidInput);
            if operation == OP_OTP_PROFILE {
                request.only_keys(&[
                    "secret",
                    "algorithm",
                    "digits",
                    "period",
                    "issuer",
                    "account",
                ])?;
                super::validate::OtpProfile::new(
                    get("secret")?.str()?,
                    get("algorithm")?.str()?,
                    get("digits")?.int()?,
                    get("period")?.int()?,
                    get("issuer")?.str()?,
                    get("account")?.str()?,
                )?
                .uri()
            } else {
                request.only_keys(&["secret", "algorithm", "digits", "period", "time"])?;
                super::validate::otp_code(
                    get("secret")?.str()?,
                    get("algorithm")?.str()?,
                    get("digits")?.int()?,
                    get("period")?.int()?,
                    get("time")?.double()?,
                )?
            }
        }
        OP_OWNER_EDIT => {
            let request = json::parse(input)?;
            request.only_keys(&[
                "previous", "expected", "password", "record", "patch", "revision", "now",
            ])?;
            let get = |key| request.get(key).ok_or(Code::InvalidInput);
            let previous = Item::from_json(get("previous")?)?;
            let record;
            let mutation = match (
                request.get("password"),
                request.get("record"),
                request.get("patch"),
            ) {
                (Some(password), None, None) => super::edit::Mutation::Password(password.str()?),
                (None, Some(value), None) => {
                    record = super::validate::interchange(value)?;
                    super::edit::Mutation::Replace(&record)
                }
                (None, None, Some(patch)) => {
                    patch.only_keys(&["fields", "label"])?;
                    let fields = patch.get("fields").ok_or(Code::InvalidInput)?.object()?;
                    let values = super::Map(
                        fields
                            .iter()
                            .map(|(key, v)| Ok((key.clone(), v.str()?.to_owned())))
                            .collect::<Result<_, Code>>()?,
                    );
                    super::edit::Mutation::Fields {
                        values,
                        label: patch.present("label").map(json::Json::str).transpose()?,
                    }
                }
                _ => return Err(Code::InvalidInput),
            };
            super::edit::prepare(
                &previous,
                request
                    .present("expected")
                    .map(json::Json::str)
                    .transpose()?,
                mutation,
                get("revision")?.str()?,
                get("now")?.double()?,
            )?
            .encode()
        }
        OP_DECODE_ITEM => item()?.encode(),
        OP_VALIDATE => {
            item()?.validate()?;
            String::new()
        }
        OP_VALIDATE_MUTATION => {
            item()?.validate_mutation()?;
            String::new()
        }
        OP_VALIDATE_RESTORED => {
            value()?.validate_restored()?;
            String::new()
        }
        OP_REVISION_TOKEN => Summary::decode(&json::parse(input)?)?.revision_token(),
        OP_FAVORITE => super::is_favorite(&value()?)?.to_string(),
        OP_FOLDERS => {
            json::encode_array(super::folders(&value()?)?.iter().map(super::Folder::encode))
        }
        OP_TRASH_MARKER => super::trash_marker_value_of(&value()?)?,
        OP_OTP_URI => {
            let p = super::totp_from_uri(text(input)?)?;
            json::encode_object(vec![
                ("secret".into(), json::encode_string(&p.secret)),
                ("algorithm".into(), json::encode_string(p.algorithm)),
                ("digits".into(), p.digits.to_string()),
                ("period".into(), p.period.to_string()),
                ("issuer".into(), json::encode_string(&p.issuer)),
                ("account".into(), json::encode_string(&p.account)),
            ])
        }
        OP_WEBSITE => {
            super::validate_website(text(input)?)?;
            String::new()
        }
        OP_IMPORT => {
            // "<format>\n" followed by the raw export bytes (no re-encoding).
            let split = input
                .iter()
                .position(|&b| b == b'\n')
                .ok_or(Code::InvalidInput)?;
            let format = csv::Format::parse(text(&input[..split])?).ok_or(Code::InvalidInput)?;
            let data = &input[split + 1..];
            let import = csv::import(data, format)?;
            json::encode_object(vec![
                (
                    "records".into(),
                    json::encode_array(import.records.iter().map(|(row, record)| {
                        json::encode_object(vec![
                            ("row".into(), row.to_string()),
                            ("record".into(), record.encode()),
                        ])
                    })),
                ),
                (
                    "invalid".into(),
                    json::encode_array(import.invalid.iter().map(usize::to_string)),
                ),
            ])
        }
        OP_INTERCHANGE => {
            // Decode and validate an interchange record; returns its canonical JSON.
            let record = Interchange::decode(input)?;
            record.item(
                "00000000-0000-0000-0000-000000000000",
                "00000000-0000-0000-0000-000000000000",
                0.0,
            )?;
            record.encode()
        }
        OP_SEARCH_QUERY => {
            super::search::validate(text(input)?)?;
            String::new()
        }
        OP_SEARCH_MATCH => {
            // "<query>\n" followed by stored item bytes. Queries cannot contain controls.
            let split = input
                .iter()
                .position(|&b| b == b'\n')
                .ok_or(Code::InvalidInput)?;
            let query = text(&input[..split])?;
            super::search::matches(&Item::decode_value(&input[split + 1..])?, query)?.to_string()
        }
        OP_WALLET_PHRASE => {
            let request = json::parse(input)?;
            request.only_keys(&["phrase", "format"])?;
            super::mnemonic::assess(
                request.get("phrase").ok_or(Code::InvalidInput)?.str()?,
                request.get("format").ok_or(Code::InvalidInput)?.str()?,
            )?
            .encode()
        }
        _ => return Ok(None),
    }))
}

/// # Safety
/// `input` must be readable for `input_length` bytes; `output` writable for
/// `output_capacity` bytes and disjoint from `input`; `output_length` must be a
/// valid aligned `size_t`. None may be concurrently modified. Nulls are rejected.
#[no_mangle]
pub unsafe extern "C" fn chain_engine_record(
    operation: u32,
    input: *const u8,
    input_length: usize,
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
) -> u32 {
    if output_length.is_null() || (output.is_null() && output_capacity != 0) {
        return STATUS_INVALID_REQUEST;
    }
    unsafe { *output_length = 0 };
    let clear = || {
        if !output.is_null() {
            unsafe { std::ptr::write_bytes(output, 0, output_capacity) };
        }
    };
    clear();
    if input.is_null() || input_length > MAXIMUM_INPUT {
        return STATUS_INVALID_REQUEST;
    }
    let bytes = unsafe { std::slice::from_raw_parts(input, input_length) };
    let result = catch_unwind(AssertUnwindSafe(|| run(operation, bytes)));
    match result {
        Ok(Ok(Some(value))) => {
            let value = value.as_bytes();
            unsafe { *output_length = value.len() };
            if value.len() > output_capacity {
                return STATUS_OUTPUT_TOO_SMALL;
            }
            if !value.is_empty() {
                unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), output, value.len()) };
            }
            STATUS_OK
        }
        Ok(Ok(None)) => STATUS_INVALID_REQUEST,
        Ok(Err(code)) => status(code),
        Err(_) => STATUS_INTERNAL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(operation: u32, input: &[u8], capacity: usize) -> (u32, Vec<u8>, usize) {
        let mut output = vec![0xAA; capacity];
        let mut length = 99;
        let status = unsafe {
            chain_engine_record(
                operation,
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
                output.len(),
                &mut length,
            )
        };
        (status, output, length)
    }

    #[test]
    fn boundary_statuses_and_clearing() {
        let item = br#"{"schemaVersion":1,"summary":{"id":"6F9619FF-8B86-D011-B42D-00C04FC964FF","label":"L","category":"login","createdAt":"2026-01-02T03:04:05Z","updatedAt":"2026-01-02T03:04:05Z"},"fields":{"password":"p"},"tags":[]}"#;
        let (status, output, length) = call(OP_DECODE_ITEM, item, 4096);
        assert_eq!(status, STATUS_OK);
        let canonical = &output[..length];
        assert_eq!(canonical, Item::decode(item).unwrap().encode().as_bytes());
        assert_eq!(
            call(OP_DECODE_ITEM, canonical, 4096).1[..length],
            *canonical,
            "canonical bytes are a fixed point"
        );
        let (status, output, short) = call(OP_DECODE_ITEM, item, 8);
        assert_eq!((status, short), (STATUS_OUTPUT_TOO_SMALL, length));
        assert!(
            output.iter().all(|&b| b == 0),
            "a short buffer is cleared, never partially filled"
        );
        assert_eq!(call(OP_VALIDATE, b"{}", 16).0, 16);
        assert_eq!(
            call(
                OP_VALIDATE_MUTATION,
                &item.replace_category("environment-key"),
                16
            )
            .0,
            17
        );
        assert_eq!(call(999, item, 16).0, STATUS_INVALID_REQUEST);
        assert_eq!(call(OP_FAVORITE, item, 16).1[..5], *b"false");
        let mut length = 0;
        unsafe {
            assert_eq!(
                chain_engine_record(
                    OP_VALIDATE,
                    std::ptr::null(),
                    0,
                    std::ptr::null_mut(),
                    0,
                    &mut length
                ),
                STATUS_INVALID_REQUEST
            );
            assert_eq!(
                chain_engine_record(
                    OP_VALIDATE,
                    item.as_ptr(),
                    item.len(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut()
                ),
                STATUS_INVALID_REQUEST
            );
            assert_eq!(
                chain_engine_record(
                    OP_VALIDATE,
                    item.as_ptr(),
                    usize::MAX,
                    std::ptr::null_mut(),
                    0,
                    &mut length
                ),
                STATUS_INVALID_REQUEST
            );
            assert_eq!(
                chain_engine_record(
                    OP_VALIDATE,
                    item.as_ptr(),
                    item.len(),
                    std::ptr::null_mut(),
                    0,
                    &mut length
                ),
                STATUS_OK
            );
        }
    }

    #[test]
    fn panics_become_internal_failures_with_cleared_output() {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let (status, output, length) = call(TEST_PANIC, b"{}", 32);
        std::panic::set_hook(previous);
        assert_eq!((status, length), (STATUS_INTERNAL, 0));
        assert!(output.iter().all(|&b| b == 0));
    }

    trait Replace {
        fn replace_category(&self, to: &str) -> Vec<u8>;
    }
    impl Replace for [u8] {
        fn replace_category(&self, to: &str) -> Vec<u8> {
            String::from_utf8_lossy(self)
                .replace(
                    "\"login\",\"createdAt\"",
                    &format!("\"{to}\",\"createdAt\""),
                )
                .into_bytes()
        }
    }
}
