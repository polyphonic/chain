//! Only the signed owner can open the vault, approve a link or use GnuPG.
use super::{prompt, Location, Store};
use crate::{ui::display_safe, workspace};
use serde_json::Value;
use std::{io, path::Path, process::Command};

fn invoke(helper: &Path, args: &[&str]) -> io::Result<Value> {
    let output = Command::new(helper).args(args).output()?;
    if !output.status.success() {
        return Err(io::Error::other(match args.get(1) {
            Some(&"discover") => {
                "Check the GnuPG installation and the permissions on the selected home."
            }
            Some(&"link") => {
                "Could not link this signer. Check the name, fingerprint and approval."
            }
            Some(&"commit") => {
                "Commit stopped. Check Git history and staged changes before retrying."
            }
            _ => "Could not open the signing links.",
        }));
    }
    serde_json::from_slice(&output.stdout).map_err(io::Error::other)
}

fn text<'a>(value: &'a Value, key: &str) -> io::Result<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| io::Error::other("Invalid response from Chain"))
}

fn choose(title: &str, rows: &[(String, String)]) -> io::Result<usize> {
    workspace::menu(title, rows, 0)?.ok_or_else(workspace::lifecycle::relock)
}

pub(super) fn run(store: &Store, helper: &Path) -> io::Result<()> {
    let mut vaults = vec![];
    let mut rows = vec![];
    for entry in &store.catalog.entries {
        if let Location::AppleKeychain { vault, .. } = entry.location {
            if entry.location.same_vault(&Location::apple(vault, helper)?) {
                vaults.push(vault.to_string());
                rows.push((display_safe(&entry.name), vault.to_string()));
            }
        }
    }
    if rows.is_empty() {
        return workspace::dialog::message(
            "OpenPGP",
            "Add a Keychain vault to save signing links on this Mac. To inspect an existing keyring, run chain key discover.",
            false,
        );
    }
    let vault = &vaults[choose("OpenPGP · Choose a Keychain vault", &rows)?];
    let action = choose(
        "OpenPGP signing",
        &[
            ("Find a signer".into(), "GNUPGHOME or ~/.gnupg".into()),
            ("Choose a GnuPG home".into(), "Use a trusted folder".into()),
            (
                "Linked signers".into(),
                "Review or sign staged changes".into(),
            ),
        ],
    )?;
    if action == 2 {
        return linked(helper, vault);
    }
    let home;
    let mut args = vec!["key", "discover", "--json"];
    if action == 1 {
        home = prompt("Trusted GnuPG home · Absolute path")?;
        args.extend(["--home", &home]);
    }
    let inventory = invoke(helper, &args)?;
    let source = &inventory["source"];
    let keys = inventory["keys"]
        .as_array()
        .ok_or_else(|| io::Error::other("Invalid inventory"))?;
    if keys.is_empty() {
        return workspace::dialog::message("OpenPGP", "No certificates found.", false);
    }
    let mut choices = vec![];
    for key in keys {
        let kind = if text(key, "primary")? == text(key, "fingerprint")? {
            "Primary"
        } else {
            "Subkey"
        };
        choices.push((
            display_safe(&format!("{} · {kind}", text(key, "identity")?)),
            display_safe(&format!(
                "{}  {}",
                text(key, "status")?,
                text(key, "fingerprint")?
            )),
        ));
    }
    let key = &keys[choose("OpenPGP · Select a signing key or subkey", &choices)?];
    if !matches!(text(key, "status")?, "signer" | "token") {
        return workspace::dialog::message(
            "OpenPGP",
            "This key cannot sign. Choose an available signing key or subkey.",
            false,
        );
    }
    let fingerprint = text(key, "fingerprint")?;
    let directory = text(source, "home")?;
    let provider = text(source, "provider")?;
    let review = format!(
        "{}\nPrimary: {}\nSigner: {}\n{}\n{}\n\nThe link stays on this Mac. GnuPG keeps the private key. Each commit needs approval.",
        text(key, "identity")?, text(key, "primary")?, fingerprint, text(source, "program")?, directory
    );
    workspace::dialog::message("Review OpenPGP link", &review, false)?;
    let name = prompt("Signer name · Letters, numbers, dot, dash or underscore")?;
    invoke(
        helper,
        &[
            "key",
            "link",
            &name,
            "--fingerprint",
            fingerprint,
            "--provider",
            provider,
            "--home",
            directory,
            "--vault",
            vault,
        ],
    )?;
    workspace::dialog::message("OpenPGP", "Signer linked on this Mac.", false)
}

fn linked(helper: &Path, vault: &str) -> io::Result<()> {
    let result = invoke(helper, &["key", "list", "--vault", vault, "--json"])?;
    let links = result
        .as_array()
        .ok_or_else(|| io::Error::other("Invalid links"))?;
    if links.is_empty() {
        return workspace::dialog::message("OpenPGP", "Choose Find a signer to link a key.", false);
    }
    let mut rows = vec![];
    for saved in links {
        let link = &saved["link"];
        rows.push((
            display_safe(text(link, "name")?),
            display_safe(text(link, "fingerprint")?),
        ));
    }
    let saved = &links[choose("OpenPGP · Linked signers", &rows)?];
    let link = &saved["link"];
    let name = text(link, "name")?;
    let path = std::env::current_dir()?;
    let review = format!("{}\n{}\n{}\nLink ID: {}\n\nGit will commit staged changes in {} and run local hooks. Review the diff in Git before continuing.",
        text(link, "fingerprint")?, text(&link["source"], "program")?, text(&link["source"], "home")?, text(saved, "id")?, path.display());
    workspace::dialog::message("OpenPGP signer", &review, false)?;
    if choose(
        "Git",
        &[
            ("Back".into(), String::new()),
            ("Commit staged changes".into(), display_safe(name)),
        ],
    )? == 0
    {
        return Ok(());
    }
    let subject = prompt("Commit message · One line, up to 120 bytes")?;
    let result = invoke(
        helper,
        &[
            "git", "commit", "--key", name, "-m", &subject, "--vault", vault,
        ],
    )?;
    workspace::dialog::message(
        "Signed commit",
        &display_safe(text(&result, "commit")?),
        false,
    )
}
