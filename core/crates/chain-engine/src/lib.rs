pub mod authz;
pub mod cli;
pub mod generate;
pub mod mcp;
pub mod owner;
pub mod policy;
pub mod record;
#[cfg(feature = "wire")]
pub mod wire;
// Shared credential operations; native custody stays in the host.
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

pub const ABI_VERSION: u32 = 1;

/// Keep leading zeroes in persisted identifiers and file digests.
pub fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(text, "{byte:02x}").expect("writing to a String cannot fail");
    }
    text
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
}

/// Match the existing Chain profile bounds, including its timestamp bound.
/// `key` is already decoded by the host's existing strict Base32 parser.
pub fn totp(
    key: &[u8],
    seconds: f64,
    period: u32,
    digits: u32,
    algorithm: u32,
) -> Result<u32, Error> {
    if !(10..=640).contains(&key.len())
        || !(0.0..((u64::MAX / 2) as f64)).contains(&seconds)
        || !(1..=300).contains(&period)
        || ![6, 8].contains(&digits)
    {
        return Err(Error::InvalidInput);
    }
    let counter = ((seconds / f64::from(period)) as u64).to_be_bytes();
    let truncate = |digest: &[u8]| {
        let offset = usize::from(digest[digest.len() - 1] & 15);
        let value = (u32::from(digest[offset] & 127) << 24)
            | (u32::from(digest[offset + 1]) << 16)
            | (u32::from(digest[offset + 2]) << 8)
            | u32::from(digest[offset + 3]);
        value % if digits == 6 { 1_000_000 } else { 100_000_000 }
    };
    // Use upstream hash/HMAC implementations; never implement vault cryptography.
    macro_rules! compute {
        ($hash:ty) => {{
            let mut mac = Hmac::<$hash>::new_from_slice(key).map_err(|_| Error::InvalidInput)?;
            mac.update(&counter);
            Ok(truncate(&mac.finalize().into_bytes()))
        }};
    }
    match algorithm {
        1 => compute!(Sha1),
        2 => compute!(Sha256),
        3 => compute!(Sha512),
        _ => Err(Error::InvalidInput),
    }
}

#[no_mangle]
pub extern "C" fn chain_engine_abi_version() -> u32 {
    ABI_VERSION
}

/// Returns 0 on success, 1 for invalid input, 2 for an internal failure.
/// No ownership transfer, allocation return, callbacks, storage or logging.
///
/// # Safety
/// `key` must point to `key_len` readable bytes for the duration of this call.
/// `output` must point to an aligned, writable u32, disjoint from the key.
/// Neither may be concurrently modified. Null pointers are rejected.
#[no_mangle]
pub unsafe extern "C" fn chain_engine_totp(
    key: *const u8,
    key_len: usize,
    seconds: f64,
    period: u32,
    digits: u32,
    algorithm: u32,
    output: *mut u32,
) -> u32 {
    if output.is_null() {
        return 1;
    }
    // Clear the caller-owned result even on invalid input, so stale codes cannot escape.
    unsafe { *output = 0 };
    if key.is_null() || !(10..=640).contains(&key_len) {
        return 1;
    }
    let result = std::panic::catch_unwind(|| {
        let bytes = unsafe { std::slice::from_raw_parts(key, key_len) };
        totp(bytes, seconds, period, digits, algorithm)
    });
    match result {
        Ok(Ok(code)) => {
            unsafe { *output = code };
            0
        }
        Ok(Err(_)) => 1,
        Err(_) => 2,
    }
}

/// Public RFC test vectors only; suitable for signed-host integration diagnostics.
pub fn self_test() -> bool {
    let times = [
        59.,
        1111111109.,
        1111111111.,
        1234567890.,
        2000000000.,
        20000000000.,
    ];
    let profiles: [(&[u8], u32, [u32; 6]); 3] = [
        (
            b"12345678901234567890",
            1,
            [94287082, 7081804, 14050471, 89005924, 69279037, 65353130],
        ),
        (
            b"12345678901234567890123456789012",
            2,
            [46119246, 68084774, 67062674, 91819424, 90698825, 77737706],
        ),
        (
            b"1234567890123456789012345678901234567890123456789012345678901234",
            3,
            [90693936, 25091201, 99943326, 93441116, 38618901, 47863826],
        ),
    ];
    profiles.iter().all(|(key, algorithm, expected)| {
        times
            .iter()
            .zip(expected)
            .all(|(time, code)| totp(key, *time, 30, 8, *algorithm) == Ok(*code))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_plan_preserves_uppercase_and_zero_padding() {
        let id = "00000000-0000-0000-0000-000000000021";
        let plan = record::health::range_plan([(id, "synthetic password")]).unwrap();
        assert_eq!(plan["2B961"]["8D861A339CE6C893E5A00B5798B3370DC6F"], [id]);
    }

    #[test]
    fn rfc6238_all_algorithms() {
        assert!(self_test());
    }

    #[test]
    fn periods_digits_and_boundaries() {
        let key = b"12345678901234567890";
        assert_eq!(totp(key, 59., 30, 6, 1), Ok(287082));
        assert_eq!(totp(key, 59.999, 30, 8, 1), totp(key, 30., 30, 8, 1));
        assert_ne!(totp(key, 60., 30, 8, 1), totp(key, 59., 30, 8, 1));
        assert_eq!(totp(key, 60., 60, 8, 1), totp(key, 30., 30, 8, 1));
        for time in [
            -1.,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            (u64::MAX / 2) as f64,
        ] {
            assert_eq!(totp(key, time, 30, 6, 1), Err(Error::InvalidInput));
        }
        for (period, digits, algorithm) in
            [(0, 6, 1), (301, 6, 1), (30, 7, 1), (30, 6, 0), (30, 6, 4)]
        {
            assert_eq!(
                totp(key, 0., period, digits, algorithm),
                Err(Error::InvalidInput)
            );
        }
        let mut sample = [0; 641];
        getrandom::fill(&mut sample).unwrap();
        for length in [0, 9, 641] {
            assert_eq!(
                totp(&sample[..length], 0., 30, 6, 1),
                Err(Error::InvalidInput)
            );
        }
        for length in [10, 640] {
            assert!(totp(&sample[..length], 0., 300, 8, 3).is_ok());
        }
    }

    #[test]
    fn native_boundary_rejects_nulls_and_clears_stale_results() {
        let key = b"12345678901234567890";
        let mut output = 999999;
        unsafe {
            assert_eq!(
                chain_engine_totp(key.as_ptr(), key.len(), 59., 30, 8, 1, &mut output),
                0
            );
            assert_eq!(output, 94287082);
            assert_eq!(
                chain_engine_totp(key.as_ptr(), key.len(), 59., 30, 8, 4, &mut output),
                1
            );
            assert_eq!(output, 0);
            output = 999999;
            assert_eq!(
                chain_engine_totp(std::ptr::null(), 20, 59., 30, 8, 1, &mut output),
                1
            );
            assert_eq!(output, 0);
            assert_eq!(
                chain_engine_totp(key.as_ptr(), usize::MAX, 59., 30, 8, 1, &mut output),
                1
            );
            assert_eq!(
                chain_engine_totp(key.as_ptr(), key.len(), 59., 30, 8, 1, std::ptr::null_mut()),
                1
            );
        }
    }
}
