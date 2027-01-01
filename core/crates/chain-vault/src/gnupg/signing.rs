//! The caller must approve the exact input and signer. Keep the installation
//! and profile pinned from the final inventory through signature delivery.
use super::*;
use crate::{
    access::{safe_name, Access, SignatureReview, SigningLink},
    files,
    kdbx::Session,
};
use uuid::Uuid;
use zeroize::Zeroizing;

/// No input bytes survive the confirmation prompt. Pin both parent directories
/// and reopen the same file under a deny-write handle after approval.
pub struct DetachedReview {
    review: SignatureReview,
    source: PathBuf,
    destination: PathBuf,
    identity: String,
    size: usize,
    _pins: Vec<File>,
}

fn input(path: &Path) -> io::Result<(File, Zeroizing<Vec<u8>>)> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    chain_windows::private_file(&file)?;
    let meta = file.metadata()?;
    if !meta.is_file() || !(1..=1_048_576).contains(&meta.len()) {
        return Err(failure());
    }
    let mut bytes = Zeroizing::new(vec![0; meta.len() as usize]);
    (&file).read_exact(&mut bytes)?;
    Ok((file, bytes))
}

fn unused(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        Ok(())
    } else {
        Err(failure())
    }
}

impl Access {
    pub fn review_detached(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        source: &Path,
        destination: &Path,
        current: impl Fn() -> bool,
    ) -> io::Result<DetachedReview> {
        let mut pins = Vec::new();
        for path in [source, destination] {
            local(path)?;
            if !path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(safe_name)
            {
                return Err(failure());
            }
            pins.extend(directories(path.parent().ok_or_else(failure)?, false)?);
        }
        unused(destination)?;
        let (file, bytes) = input(source)?;
        let review = self.review_signature(session, id, revision, &bytes, current)?;
        Ok(DetachedReview {
            review,
            source: source.to_owned(),
            destination: destination.to_owned(),
            identity: identifier(&file)?,
            size: bytes.len(),
            _pins: pins,
        })
    }
}

impl DetachedReview {
    pub fn signature(&self) -> &SignatureReview {
        &self.review
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn sign(
        self,
        access: &Access,
        session: &Session,
        current: impl Fn() -> bool,
    ) -> io::Result<()> {
        if !current() {
            return Err(failure());
        }
        unused(&self.destination)?;
        let (file, bytes) = input(&self.source)?;
        if identifier(&file)? != self.identity {
            return Err(failure());
        }
        let check = || current() && unused(&self.destination).is_ok();
        let saved = self.review.signer().clone();
        let signature = access.sign_reviewed(session, self.review, &bytes, check)?;
        let stage = files::stage(&self.destination, &signature.armor)?;
        chain_windows::private_file(stage.as_file())?;
        access.publish_signature(session, &saved, || {
            chain_windows::private_file(&file)?;
            chain_windows::private(self.destination.parent().ok_or_else(failure)?)?;
            if identifier(&file)? != self.identity || !check() {
                return Err(failure());
            }
            stage
                .persist_noclobber(&self.destination)
                .map_err(|e| e.error)?;
            Ok(())
        })
    }
}

/// The only GnuPG outputs Git needs. Other diagnostics remain private.
pub struct Signature {
    pub armor: Vec<u8>,
    pub status: String,
}

pub(crate) fn signature(
    link: &SigningLink,
    token: bool,
    bytes: &[u8],
    current: &impl Fn() -> bool,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<Signature> {
    let source = &link.source;
    if !source.valid() || !(1..=1_048_576).contains(&bytes.len()) {
        return Err(failure());
    }
    let profile = inspect(Some(&source.home), Some(source), current)?;
    if profile.inventory.source != *source
        || !profile.inventory.keys.iter().any(|k| {
            k.primary == link.primary
                && k.fingerprint == link.fingerprint
                && k.status == if token { "token" } else { "signer" }
        })
    {
        return Err(failure());
    }
    let mut cmd = profile.install.gpg(&source.home);
    cmd.args([
        "--status-fd=2",
        "--armor",
        "--local-user",
        &format!("{}!", link.fingerprint),
        "--output",
        "-",
        "--detach-sign",
    ]);
    check()?;
    let (out, status) = run(&mut cmd, 65536, Some(bytes), current)?;
    let armor = validate(&out, &status, &link.fingerprint)?;
    check_profile(&source.home)?;
    check()?;
    if !current() {
        return Err(failure());
    }
    Ok(armor)
}

fn validate(out: &[u8], status: &[u8], fingerprint: &str) -> io::Result<Signature> {
    let mut created = status
        .split(|&b| b == b'\n')
        .filter_map(|line| line.strip_prefix(b"[GNUPG:] SIG_CREATED "));
    let record = std::str::from_utf8(created.next().ok_or_else(failure)?).map_err(|_| failure())?;
    let fields: Vec<_> = record.split_ascii_whitespace().collect();
    if created.next().is_some()
        || !matches!(fields.as_slice(),
        ["D", algo, hash, "00", timestamp, fp] if *fp == fingerprint
            && [algo,hash,timestamp].iter().all(|s| s.len() <= 16 && s.bytes().all(|b| b.is_ascii_digit())))
    {
        return Err(failure());
    }
    let text = std::str::from_utf8(out)
        .map_err(|_| failure())?
        .replace("\r\n", "\n");
    if !text.starts_with("-----BEGIN PGP SIGNATURE-----\n")
        || !text.ends_with("\n-----END PGP SIGNATURE-----\n")
        || text.matches("-----BEGIN").count() != 1
        || text.matches("-----END").count() != 1
        || !text
            .bytes()
            .all(|b| b.is_ascii_graphic() || b == b' ' || b == b'\n')
    {
        return Err(failure());
    }
    Ok(Signature {
        armor: text.into_bytes(),
        status: format!("[GNUPG:] SIG_CREATED {}\n", fields.join(" ")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_one_detached_binary_signature_from_the_exact_fingerprint() {
        let armor =
            b"-----BEGIN PGP SIGNATURE-----\r\n\r\nfixture\r\n-----END PGP SIGNATURE-----\r\n";
        let status = b"[GNUPG:] SIG_CREATED D 22 10 00 123 ABCDEF\r\n";
        let result = validate(armor, status, "ABCDEF").unwrap();
        assert_eq!(
            result.status,
            "[GNUPG:] SIG_CREATED D 22 10 00 123 ABCDEF\n"
        );
        assert!(validate(
            armor,
            b"[GNUPG:] SIG_CREATED D x 10 00 123 ABCDEF",
            "ABCDEF"
        )
        .is_err());
        assert!(validate(armor, status, "CDEF").is_err());
        assert!(validate(armor, &status.repeat(2), "ABCDEF").is_err());
        assert!(validate(&armor.repeat(2), status, "ABCDEF").is_err());
        assert!(validate(
            armor,
            b"[GNUPG:] SIG_CREATED S 22 10 00 123 ABCDEF",
            "ABCDEF"
        )
        .is_err());
        assert!(validate(armor, b"", "ABCDEF").is_err());
    }
}
