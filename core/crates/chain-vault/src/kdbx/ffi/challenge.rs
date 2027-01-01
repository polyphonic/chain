use super::{call, handle, invalid, key, secret, text, Session};
use sha2::{Digest, Sha256};
use std::ffi::c_char;
use std::path::Path;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

pub type Respond = extern "C" fn(u8, *const u8, usize, *mut u8) -> bool;
type Response = Zeroizing<[u8; 20]>;

#[derive(Default)]
struct Tag {
    // A different key at save time must never silently re-key the database.
    // Bind the unlocked session to the first challenge, without retaining its response.
    proof: Option<([u8; 32], [u8; 32])>,
    readback: Option<([u8; 32], Response)>,
}

impl Tag {
    fn challenge(
        &mut self,
        slot: u8,
        respond: Respond,
        seed: &[u8],
        writing: bool,
    ) -> Option<Response> {
        let seed: [u8; 32] = seed.try_into().ok()?;
        // Chain reopens each fresh envelope immediately to verify the write.
        // Only that single read of the exact same seed can reuse the answer.
        if let Some((expected, response)) = self.readback.take() {
            if !writing && seed == expected {
                return Some(response);
            }
            return None;
        }
        let mut seeds = [seed, seed];
        let mut answers = Zeroizing::new([[0u8; 20]; 2]);
        let count = if let Some((first, _)) = self.proof {
            seeds[0] = first;
            if seed == first {
                1
            } else {
                2
            }
        } else {
            1
        };
        if !respond(
            slot,
            seeds.as_ptr().cast(),
            count,
            answers.as_mut_ptr().cast(),
        ) {
            return None;
        }
        // Domain-separate the proof from KeePass's hashed key component.
        let proof = Sha256::new()
            .chain_update(b"Chain NFC session proof")
            .chain_update(answers[0].as_slice())
            .finalize()
            .into();
        if self.proof.get_or_insert((seed, proof)).1 != proof {
            return None;
        }
        let response = Zeroizing::new(answers[count - 1]);
        if writing {
            self.readback = Some((seed, response.clone()));
        }
        Some(response)
    }
}

#[cfg(all(test, target_os = "macos", feature = "mac-yubikey"))]
mod tests {
    use super::*;
    use hmac::{Hmac, KeyInit, Mac};
    use keepass::{ChallengeResponseKey, Database, DatabaseKey};

    extern "C" fn simulated(slot: u8, seeds: *const u8, count: usize, out: *mut u8) -> bool {
        if !matches!(slot, 1 | 2) || !(1..=2).contains(&count) {
            return false;
        }
        let seeds = unsafe { std::slice::from_raw_parts(seeds, 32 * count) };
        let answers = unsafe { std::slice::from_raw_parts_mut(out, 20 * count) };
        for (seed, answer) in seeds.chunks_exact(32).zip(answers.chunks_exact_mut(20)) {
            let Ok(mut mac) = Hmac::<sha1::Sha1>::new_from_slice(&[slot; 20]) else {
                return false;
            };
            mac.update(seed);
            answer.copy_from_slice(&mac.finalize().into_bytes());
        }
        true
    }

    #[test]
    fn external_transport_and_keepass_local_challenge_are_interoperable() {
        let directory = tempfile::tempdir().unwrap();
        for slot in [1, 2] {
            let path = directory.path().join(format!("slot-{slot}.kdbx"));
            let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
            let key = DatabaseKey::new().with_password("synthetic");
            let local =
                key.clone()
                    .with_challenge_response_key(ChallengeResponseKey::LocalChallenge(
                        format!("{slot:02x}").repeat(20),
                    ));
            let mut bytes = Vec::new();
            Database::new().save(&mut bytes, local.clone()).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            let open = |slot, transport| unsafe {
                chain_document_open_challenged(
                    c_path.as_ptr(),
                    false,
                    b"synthetic".as_ptr(),
                    9,
                    std::ptr::null(),
                    c"Fixture".as_ptr(),
                    slot,
                    transport,
                )
            };
            assert!(open(0, Some(simulated as Respond)).is_null());
            assert!(open(slot, None).is_null());
            assert!(open(3 - slot, Some(simulated)).is_null());
            let handle = open(slot, Some(simulated));
            assert!(!handle.is_null());
            let mut session = unsafe { Box::from_raw(handle) };
            assert!(super::super::chain_document_save(&mut session));
            let saved = std::fs::read(&path).unwrap();
            assert_ne!(bytes, saved);
            assert!(Database::open(&mut &saved[..], key).is_err());
            let check = Database::open(&mut &saved[..], local).unwrap();
            assert_eq!(check.root().id().uuid(), session.root_id());
        }
    }
}

/// Session binding shared by the original key and any replacement password
/// or key file that keeps the same hardware slot.
#[derive(Clone)]
pub struct HardwareSlot {
    slot: u8,
    respond: Respond,
    tag: Arc<Mutex<Tag>>,
}

impl HardwareSlot {
    /// Each synchronous call supplies one or two 32-byte seeds and space for
    /// one 20-byte answer per seed. Do not retain pointers after returning.
    pub fn new(slot: u8, respond: Respond) -> std::io::Result<Self> {
        if !matches!(slot, 1 | 2) {
            return Err(invalid("Unsupported hardware slot"));
        }
        Ok(Self {
            slot,
            respond,
            tag: Arc::default(),
        })
    }

    #[cfg(windows)]
    pub fn number(&self) -> u8 {
        self.slot
    }

    pub fn attach(&self, key: keepass::DatabaseKey) -> keepass::DatabaseKey {
        let binding = self.clone();
        key.with_external_challenge(Arc::new(move |seed, writing| {
            binding
                .tag
                .try_lock()
                .ok()?
                .challenge(binding.slot, binding.respond, seed, writing)
        }))
    }
}

#[no_mangle]
unsafe extern "C" fn chain_document_open_challenged(
    path: *const c_char,
    create: bool,
    password: *const u8,
    length: usize,
    file: *const c_char,
    name: *const c_char,
    slot: u8,
    respond: Option<Respond>,
) -> *mut Session {
    handle(call(|| {
        let respond = respond
            .filter(|_| matches!(slot, 1 | 2))
            .ok_or_else(|| invalid("Missing hardware factor"))?;
        let path = Path::new(unsafe { text(path)? });
        let file = if file.is_null() {
            None
        } else {
            Some(Path::new(unsafe { text(file)? }))
        };
        let factors = HardwareSlot::new(slot, respond)?
            .attach(key(unsafe { secret(password, length)? }, file)?);
        if create {
            Session::create(path, unsafe { text(name)? }, factors)
        } else {
            Session::open(path, factors, None)
        }
    }))
}
