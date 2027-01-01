//! File-picker search. The caller supplies the folder the owner chose for
//! this request. No environment lookup, stored source path or file contents.
use super::{changed, private_parent, KeySelection};
use std::{collections::HashSet, fs, io, path::Path};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeySearch {
    Folder,
    Home,
    Ssh,
    OpenPgp,
    Apple,
    Aws,
    GoogleCloud,
    Kubernetes,
}

const LOCATIONS: &[(KeySearch, &str)] = &[
    (KeySearch::Ssh, ".ssh"),
    (KeySearch::Aws, ".aws"),
    (KeySearch::Kubernetes, ".kube"),
    (KeySearch::GoogleCloud, r".config\gcloud"),
    (KeySearch::GoogleCloud, r"AppData\Roaming\gcloud"),
    (KeySearch::OpenPgp, ".gnupg"),
    (KeySearch::OpenPgp, r".gnupg\private-keys-v1.d"),
    (KeySearch::OpenPgp, r"AppData\Roaming\gnupg"),
    (
        KeySearch::OpenPgp,
        r"AppData\Roaming\gnupg\private-keys-v1.d",
    ),
    (KeySearch::Apple, r".appstoreconnect\private_keys"),
    (KeySearch::Apple, ".private_keys"),
    (KeySearch::Apple, "private_keys"),
];

impl KeySearch {
    /// Return only private, bounded candidates. A match suggests a format;
    /// the owner must still select one and confirm its format before reading.
    pub fn find(self, folder: &Path, current: impl Fn() -> bool) -> io::Result<Vec<KeySelection>> {
        if !current()
            || !folder.to_str().is_some_and(|s| {
                s.len() <= 4096 && crate::display(s) == s && !s.contains(['\u{2028}', '\u{2029}'])
            })
        {
            return Err(changed());
        }
        let mut results = Vec::new();
        if self == Self::Home {
            // Windows can own the profile directory. Never list it: every
            // component below it must still pass the full private ACL check.
            crate::access::local_directory(folder)?;
            chain_windows::profile_root(folder)?;
            for &(source, relative) in LOCATIONS {
                let mut child = folder.to_owned();
                if Path::new(relative).iter().all(|part| {
                    child.push(part);
                    current() && private_parent(&child).is_ok()
                }) {
                    source.collect(&child, &current, &mut results)?;
                }
            }
        } else {
            private_parent(folder)?;
            self.collect(folder, &current, &mut results)?;
        }
        if !current() {
            return Err(changed());
        }
        results.sort_unstable_by(|a, b| a.path().cmp(b.path()));
        Ok(results)
    }

    fn collect(
        self,
        folder: &Path,
        current: &impl Fn() -> bool,
        out: &mut Vec<KeySelection>,
    ) -> io::Result<()> {
        let mut names = Vec::new();
        for (i, entry) in fs::read_dir(folder)?.enumerate() {
            if !current() || i >= 4096 {
                return Err(changed());
            }
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.len() <= 116
                && !name.starts_with(['.', ' '])
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_. -".contains(&b))
                && entry.file_type().is_ok_and(|t| t.is_file())
            {
                names.push(name);
            }
        }
        let siblings: HashSet<_> = names.iter().map(|n| n.to_ascii_lowercase()).collect();
        for name in names {
            if !current() {
                return Err(changed());
            }
            if !self.matches(&name.to_ascii_lowercase(), &siblings) {
                continue;
            }
            if let Ok(key) = KeySelection::inspect(&folder.join(name)) {
                if out.len() >= 256 {
                    return Err(changed());
                }
                out.push(key);
            }
        }
        private_parent(folder)
    }

    fn matches(self, name: &str, siblings: &HashSet<String>) -> bool {
        let accepts = |scope| self == Self::Folder || self == scope;
        if name.ends_with(".pub") || matches!(name, "trustdb.gpg" | "pubring.gpg" | "tofu.gpg") {
            return false;
        }
        if accepts(Self::Aws) && name == "credentials"
            || accepts(Self::GoogleCloud) && name == "application_default_credentials.json"
            || accepts(Self::Kubernetes) && matches!(name, "config" | "kubeconfig")
            || accepts(Self::Apple)
                && [".p8", ".mobileprovision", ".provisionprofile"]
                    .iter()
                    .any(|e| name.ends_with(e))
            || accepts(Self::OpenPgp)
                && ([".pgp", ".gpg", ".asc"].iter().any(|e| name.ends_with(e))
                    || name
                        .strip_suffix(".key")
                        .is_some_and(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())))
        {
            return true;
        }
        accepts(Self::Ssh)
            && (name.ends_with(".pem")
                || siblings.contains(&format!("{name}.pub"))
                || ["id_ed25519", "id_ecdsa", "id_rsa"].iter().any(|base| {
                    name.strip_prefix(base).is_some_and(|suffix| {
                        suffix.is_empty()
                            || (2..=49).contains(&suffix.len())
                                && suffix.starts_with(['_', '-'])
                                && suffix
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                    })
                }))
    }
}
