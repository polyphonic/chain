//! Owner-only Gpg4win discovery and detached signatures. Imported backups
//! always use an isolated home. Only GnuPG handles the secret packets.
use super::*;
use std::{
    fs,
    process::{Command, Output, Stdio},
};

const BIN: &str = r"C:\Program Files\GnuPG\bin";

pub(crate) fn discover(args: &[OsString]) -> io::Result<()> {
    let usage = || io::Error::other("See chain help key discover.");
    let words = words(args)?;
    let mut options = words.iter().map(String::as_str);
    let (mut home, mut provider, mut json) = (None, false, false);
    while let Some(arg) = options.next() {
        match arg {
            "--home" if home.is_none() => home = Some(Path::new(options.next().ok_or_else(usage)?)),
            "--provider" if !provider && options.next() == Some("gpg4win") => provider = true,
            "--json" if !json => json = true,
            _ => return Err(usage()),
        }
    }
    let inventory = chain_vault::gnupg::discover(home, || true)?;
    if json || !io::stdout().is_terminal() {
        return output(serde_json::to_value(inventory)?);
    }
    let mut out = io::stdout().lock();
    writeln!(out, "Gpg4win  ·  {}", inventory.source.home.display())?;
    if inventory.keys.is_empty() {
        writeln!(out, "No OpenPGP certificates found.")?;
    }
    for key in inventory.keys {
        let primary = key.primary == key.fingerprint;
        if primary {
            writeln!(out, "\n{}", key.identity)?;
        }
        let kind = if primary { "Primary" } else { " Subkey" };
        writeln!(out, "  {kind}  {}  {}", key.fingerprint, key.status)?;
    }
    Ok(())
}

fn failure() -> io::Error {
    io::Error::other("GnuPG could not sign with the selected fingerprint. Check the backup, key validity and pinentry.")
}
struct Home(tempfile::TempDir);
impl Home {
    fn create() -> io::Result<Self> {
        use std::os::windows::fs::MetadataExt;
        let root = std::env::temp_dir();
        if !root.is_absolute() {
            return Err(invalid());
        }
        for path in root.ancestors().chain(Path::new(BIN).ancestors()) {
            if fs::symlink_metadata(path)?.file_attributes() & 0x400 != 0 {
                return Err(invalid());
            }
        }
        chain_windows::private(&root)?;
        for name in ["gpg.exe", "gpgconf.exe"] {
            let meta = fs::symlink_metadata(Path::new(BIN).join(name))?;
            if !meta.is_file() || meta.file_attributes() & 0x400 != 0 {
                return Err(invalid());
            }
        }
        let dir = tempfile::Builder::new()
            .prefix("chain-gpg-")
            .tempdir_in(root)?;
        chain_windows::private(dir.path())?;
        Ok(Self(dir))
    }
    fn program(&self, name: &str) -> Command {
        let mut c = Command::new(Path::new(BIN).join(name));
        c.current_dir(BIN)
            .env("GNUPGHOME", self.0.path())
            .env_remove("GPG_AGENT_INFO")
            .arg("--homedir")
            .arg(self.0.path());
        c
    }
    fn gpg(&self, args: &[&str], bytes: &[u8], unattended: bool) -> io::Result<Output> {
        let mut c = self.program("gpg.exe");
        c.args([
            "--no-options",
            "--batch",
            "--no-auto-key-retrieve",
            "--disable-dirmngr",
            "--no-tty",
            "--status-fd=2",
        ]);
        if unattended {
            c.args(["--pinentry-mode", "error"]);
        }
        let mut child = c
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        // Drain diagnostics while feeding the child. Import warnings and a
        // large signing payload must never block each other on full pipes.
        let mut input = child.stdin.take().ok_or_else(failure)?;
        let output = std::thread::scope(|scope| -> io::Result<Output> {
            let writer = scope.spawn(move || input.write_all(bytes));
            let output = child.wait_with_output();
            writer
                .join()
                .map_err(|_| failure())?
                .map_err(|_| failure())?;
            output
        })?;
        if !output.status.success() {
            return Err(failure());
        }
        Ok(output)
    }
    fn stop(&self) -> io::Result<()> {
        let result = self
            .program("gpgconf.exe")
            .args(["--kill", "all"])
            .output()?;
        if !result.status.success() {
            return Err(io::Error::other("Could not stop the isolated GnuPG agent."));
        }
        Ok(())
    }
}

pub(crate) fn sign(args: &[OsString]) -> io::Result<()> {
    if args.first().is_some_and(|arg| arg == "--link") {
        return super::key_use::sign_link(&args[1..]);
    }
    let mut args = words(args)?;
    let stdin = args.last().is_some_and(|s| s == "--stdin-json");
    if stdin {
        args.pop();
    }
    let words = args.iter().map(String::as_str).collect::<Vec<_>>();
    let [id, "--file", file, "--expected-revision", token, "--fingerprint", fingerprint, "--input", source, "--output", destination] =
        words.as_slice()
    else {
        return Err(invalid());
    };
    let id = Uuid::parse_str(id).map_err(|_| invalid())?;
    let fingerprint = fingerprint.to_ascii_uppercase();
    if !matches!(fingerprint.len(), 40 | 64) || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(invalid());
    }
    let source = Path::new(source);
    let destination = Path::new(destination);
    if !source.is_absolute()
        || !destination.is_absolute()
        || destination.try_exists()?
        || !fs::symlink_metadata(source)?.is_file()
    {
        return Err(invalid());
    }
    let mut data = Zeroizing::new(Vec::new());
    fs::File::open(source)?
        .take(1_048_577)
        .read_to_end(&mut data)?;
    if data.is_empty() || data.len() > 1_048_576 {
        return Err(invalid());
    }
    let file = path(file)?;
    let key = input(&Request {
        file: file.to_str().ok_or_else(invalid)?.into(),
        stdin,
        operation: Operation::ListKeys,
    })?
    .key;
    let mut store = Store::open(&catalog::default_directory()?)?;
    let (vault, session) = open(&mut store, file.clone(), key)?;
    let revision = reviewed(token, &session)?;
    let backup = store
        .access(vault, &session)?
        .reviewed_key(&session, id, &revision)?;
    if backup.len() > 8192 {
        return Err(invalid());
    }
    let home = Home::create()?;
    let signature = (|| {
        home.gpg(&["--import"], &backup, stdin)?;
        drop(backup);
        let result = home.gpg(
            &[
                "--armor",
                "--local-user",
                &format!("{fingerprint}!"),
                "--output",
                "-",
                "--detach-sign",
            ],
            &data,
            stdin,
        )?;
        let status = std::str::from_utf8(&result.stderr).map_err(|_| failure())?;
        if !status.lines().any(|s| {
            s.starts_with("[GNUPG:] SIG_CREATED D ")
                && s.split_ascii_whitespace().last() == Some(&fingerprint)
        }) || !result.stdout.starts_with(b"-----BEGIN PGP SIGNATURE-----")
        {
            return Err(failure());
        }
        Ok(result.stdout)
    })();
    let stop = home.stop();
    home.0.close().map_err(|_| {
        io::Error::other(
            "Could not remove the temporary GnuPG home. Check the local temporary directory.",
        )
    })?;
    stop?;
    let signature = signature?;
    if kdbx::check_format(&file)? != session.fingerprint() {
        return Err(io::Error::other("Vault changed since review."));
    }
    let mut temp = tempfile::NamedTempFile::new_in(destination.parent().ok_or_else(invalid)?)?;
    temp.write_all(&signature)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(destination).map_err(|e| e.error)?;
    output(json!({"signed":true,"fingerprint":fingerprint,"sha256":chain_vault::digest(&data)}))
}
