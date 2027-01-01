//! Device links are owner actions, separate from both stored file backups
//! and agent grants. Mutations require fresh input from the attached console.
use super::*;
use chain_vault::gnupg;

fn failure() -> io::Error {
    io::Error::other("Could not complete the signing link request. Check the vault, Gpg4win home and fingerprint. Review the saved links before retrying.")
}

pub(crate) fn signer(args: &[OsString]) -> io::Result<()> {
    perform_signer(args).map_err(|_| failure())
}

pub(crate) fn sign_link(args: &[OsString]) -> io::Result<()> {
    detached(args).map_err(|_| io::Error::other("Could not sign with this link. Check the link revision, keyring, private local files and history. Use a new output path."))
}

fn detached(args: &[OsString]) -> io::Result<()> {
    let words = words(args)?;
    let args = words.iter().map(String::as_str).collect::<Vec<_>>();
    let [id, "--file", raw, "--expected-revision", revision, "--input", source, "--output", destination] =
        args.as_slice()
    else {
        return Err(failure());
    };
    if !io::stdin().is_terminal()
        || !io::stdout().is_terminal()
        || ![raw, source, destination].iter().all(|s| {
            local(s) && !record::text::has_control(s) && !s.contains(['\u{2028}', '\u{2029}'])
        })
    {
        return Err(failure());
    }
    let id = Uuid::parse_str(id).map_err(|_| failure())?;
    let console = Console::open()?;
    let current = || Instant::now() < console.deadline;
    console.show(&format!("\r\nChain: create a detached OpenPGP signature\r\nVault: {raw}\r\nPress Esc to cancel. Input is hidden.\r\n"))?;
    let (access, session) = owner(&console, path(raw)?)?;
    let review = access.review_detached(
        &session,
        id,
        revision,
        Path::new(source),
        Path::new(destination),
        current,
    )?;
    let link = review.signature().link();
    let fingerprint = link.fingerprint.clone();
    let digest = review.signature().digest().to_owned();
    console.show(&format!(
        "Sign with {}?\r\nHome: {}\r\nPrimary: {}\r\nSigner: {fingerprint}\r\nInput: {source}\r\nBytes: {}\r\nSHA-256: {digest}\r\nNew signature: {destination}\r\nGnuPG may ask for your passphrase or token.\r\n",
        link.name, link.source.home.display(), link.primary, review.size()
    ))?;
    confirm(&console)?;
    review.sign(&access, &session, current)?;
    output(json!({"signed":true,"fingerprint":fingerprint,"sha256":digest}))
}

fn perform_signer(args: &[OsString]) -> io::Result<()> {
    let args = words(args)?;
    let mut args = args.iter().map(String::as_str);
    let action = args.next().ok_or_else(failure)?;
    let subject = match action {
        "link" | "unlink" => args.next().ok_or_else(failure)?,
        "list" => "",
        _ => return Err(failure()),
    };
    let (mut raw, mut home, mut fingerprint, mut revision) = (None, None, None, None);
    let (mut provider, mut links, mut json, mut stdin) = (false, false, false, false);
    while let Some(option) = args.next() {
        match option {
            "--file" if raw.is_none() => raw = Some(args.next().ok_or_else(failure)?),
            "--home" if action == "link" && home.is_none() => {
                home = Some(Path::new(args.next().ok_or_else(failure)?))
            }
            "--provider" if action == "link" && !provider && args.next() == Some("gpg4win") => {
                provider = true
            }
            "--fingerprint" if action == "link" && fingerprint.is_none() => {
                fingerprint = Some(args.next().ok_or_else(failure)?)
            }
            "--expected-revision" if action == "unlink" && revision.is_none() => {
                revision = Some(args.next().ok_or_else(failure)?)
            }
            "--links" if action == "list" && !links => links = true,
            "--stdin-json" if action == "list" && !stdin => stdin = true,
            "--json" if action == "list" && !json => json = true,
            _ => return Err(failure()),
        }
    }
    let raw = raw
        .filter(|s| {
            local(s) && !record::text::has_control(s) && !s.contains(['\u{2028}', '\u{2029}'])
        })
        .ok_or_else(failure)?;
    let file = path(raw)?;
    if links {
        let key = input(&Request {
            file: raw.into(),
            stdin,
            operation: Operation::ListKeys,
        })?
        .key;
        let mut store = Store::open(&catalog::default_directory()?)?;
        let (id, session) = open(&mut store, file, key)?;
        let rows = store.access(id, &session)?.signers(&session)?;
        if json || !io::stdout().is_terminal() {
            return output(serde_json::to_value(rows)?);
        }
        let mut out = io::stdout().lock();
        if rows.is_empty() {
            writeln!(
                out,
                "No linked signers. Run chain key discover to find one."
            )?;
        }
        for row in rows {
            writeln!(
                out,
                "{}  {}\n  {}\n  {}",
                row.link.name,
                row.link.fingerprint,
                row.link.source.home.display(),
                row.id
            )?;
        }
        return Ok(());
    }
    if action == "list"
        || action == "link" && fingerprint.is_none()
        || action == "unlink" && revision.is_none()
        || !io::stdin().is_terminal()
        || !io::stdout().is_terminal()
    {
        return Err(failure());
    }
    let console = Console::open()?;
    let current = || Instant::now() < console.deadline;
    console.show(&format!("\r\nChain: {action} an OpenPGP signer on this PC\r\nVault: {raw}\r\nPress Esc to cancel. Input is hidden.\r\n"))?;
    let (access, session) = owner(&console, file)?;
    if !current() {
        return Err(failure());
    }
    if let Some(fp) = fingerprint {
        let inventory = gnupg::discover(home, current)?;
        let review = access.review_signer(&session, subject, fp, &inventory)?;
        let link = review.link();
        console.show(&format!("Save the public link {} on this PC?\r\nHome: {}\r\nPrimary: {}\r\nSigner: {}\r\nGnuPG keeps the private key. Signing requires separate approval.\r\n",
            link.name,link.source.home.display(),link.primary,link.fingerprint))?;
        confirm(&console)?;
        let saved = access.save_signer(&session, review, current)?;
        output(serde_json::to_value(saved)?)
    } else {
        let id = Uuid::parse_str(subject).map_err(|_| failure())?;
        let revision = revision.ok_or_else(failure)?;
        let row = access
            .signers(&session)?
            .into_iter()
            .find(|s| s.id == id && s.revision == revision)
            .ok_or_else(failure)?;
        console.show(&format!("Remove the local link {}?\r\nSigner: {}\r\nThe original GnuPG key will stay in place.\r\n",row.link.name,row.link.fingerprint))?;
        confirm(&console)?;
        access.remove_signer(&session, id, revision, current)?;
        output(json!({"removed":id}))
    }
}
