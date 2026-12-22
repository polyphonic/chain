//! Device-local command names. Never store passwords, paths, or display names here.
use crate::{files, invalid};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub vaults: Vec<(String, String)>,
    pub change: Option<(String, String)>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    active: BTreeMap<String, String>,
    // Previously issued selectors must never start pointing at another vault.
    retired: BTreeMap<String, String>,
}

// Close-on-exec still leaves a short window in which a child can hold a
// duplicate descriptor. End the registry transaction explicitly on all paths.
struct RegistryLock(std::fs::File);

impl Drop for RegistryLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.0);
    }
}

fn identity(key: &str) -> bool {
    key.split_once(':').is_some_and(|(kind, value)| {
        matches!(kind, "keychain" | "keepass")
            && Uuid::parse_str(value).is_ok_and(|id| id.to_string() == value)
    })
}

fn valid(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
        && Uuid::parse_str(name).is_err()
}

fn allocate(name: &str, taken: &BTreeSet<String>) -> String {
    let mut stem = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase();
    if stem.is_empty() {
        stem.push_str("vault");
    }
    for n in 1.. {
        let tail = if n == 1 {
            String::new()
        } else {
            format!("-{n}")
        };
        let head = &stem[..stem.len().min(64 - tail.len())];
        let candidate = format!("{}{tail}", head.trim_end_matches('-'));
        if valid(&candidate) && !taken.contains(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

/// Return only the supplied live identities. Missing registrations keep their
/// allocation for offline vaults. Never rebuild a malformed registry.
pub fn apply(root: &Path, request: Request) -> io::Result<BTreeMap<String, String>> {
    if !root.is_absolute() || request.vaults.len() > 1024 {
        return Err(invalid("Check the vault directory and registration count"));
    }
    let directory = root.join("Vault Aliases");
    files::private_dir(&directory)?;
    let _guard = RegistryLock(files::lock(&directory.join("aliases.lock"))?);
    let path = directory.join("aliases-v1.json");
    let corrupt =
        || invalid("Cannot verify vault aliases. Use a UUID and check the local alias file");
    let mut registry: Registry = match files::read(&path, 1024 * 1024) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| corrupt())?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Registry::default(),
        Err(e) => return Err(e),
    };
    let mut taken = BTreeSet::new();
    for (key, alias) in &registry.active {
        if !identity(key) || !valid(alias) || !taken.insert(alias.clone()) {
            return Err(corrupt());
        }
    }
    for (alias, key) in &registry.retired {
        if !registry.active.contains_key(key) || !valid(alias) || !taken.insert(alias.clone()) {
            return Err(corrupt());
        }
    }
    let mut dirty = false;
    let mut result = BTreeMap::new();
    for (key, name) in request.vaults {
        if !identity(&key) || name.is_empty() || name.len() > 1024 || result.contains_key(&key) {
            return Err(invalid("Check the registered vault names and IDs"));
        }
        let alias = registry.active.entry(key.clone()).or_insert_with(|| {
            dirty = true;
            let alias = allocate(&name, &taken);
            taken.insert(alias.clone());
            alias
        });
        result.insert(key, alias.clone());
    }
    if let Some((key, alias)) = request.change {
        let current = result
            .get_mut(&key)
            .ok_or_else(|| invalid("Choose a listed vault"))?;
        if !valid(&alias)
            || (taken.contains(&alias)
                && current != &alias
                && registry.retired.get(&alias) != Some(&key))
        {
            return Err(invalid("Choose an unused alias with 1 to 64 lowercase letters, digits and single hyphens. UUIDs are reserved."));
        }
        if current != &alias {
            registry.retired.remove(&alias);
            registry.retired.insert(current.clone(), key.clone());
            registry.active.insert(key, alias.clone());
            *current = alias;
            dirty = true;
        }
    }
    if dirty {
        let bytes = serde_json::to_vec(&registry).map_err(|_| corrupt())?;
        if bytes.len() > 1024 * 1024 {
            return Err(invalid("Alias storage is full. Use the vault UUID."));
        }
        files::stage(&path, &bytes)?
            .persist(&path)
            .map_err(|e| e.error)?;
        files::sync_parent(&path)?;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn registry_lock_ends_even_if_a_child_still_holds_a_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("aliases.lock");
        let guard = RegistryLock(files::lock(&path).unwrap());
        let inherited = guard.0.try_clone().unwrap();
        assert_eq!(
            files::lock(&path).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(guard);
        let _next = files::lock(&path).unwrap();
        drop(inherited);
    }

    #[test]
    fn stable_across_backends_renames_and_removal() {
        let dir = tempfile::tempdir().unwrap();
        let apple = format!("keychain:{}", Uuid::new_v4());
        let db = format!("keepass:{}", Uuid::new_v4());
        let run = |name: &str, change: Option<(&String, &str)>| {
            apply(
                dir.path(),
                Request {
                    vaults: vec![
                        (apple.clone(), name.into()),
                        (db.clone(), "My Company".into()),
                    ],
                    change: change.map(|(id, s)| (id.clone(), s.to_string())),
                },
            )
        };
        let rows = run(" My   Company! ", None).unwrap();
        assert_eq!(rows[&apple], "my-company");
        assert_eq!(rows[&db], "my-company-2");
        assert_eq!(run("Renamed", None).unwrap(), rows);
        for bad in [
            "",
            "-a",
            "a-",
            "a--b",
            "A",
            "a b",
            "my-company",
            "00000000-0000-0000-0000-000000000000",
        ] {
            assert!(run("Renamed", Some((&db, bad))).is_err());
        }
        assert_eq!(
            run("Renamed", Some((&apple, "new"))).unwrap()[&apple],
            "new"
        );
        assert!(run("Renamed", Some((&db, "my-company"))).is_err());
        assert_eq!(run("Renamed", Some((&apple, "my-company"))).unwrap(), rows);
        let other = format!("keepass:{}", Uuid::new_v4());
        let active = apply(
            dir.path(),
            Request {
                vaults: vec![(other.clone(), "My Company".into())],
                change: None,
            },
        )
        .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[&other], "my-company-3");
        assert_eq!(allocate("密码", &BTreeSet::new()), "vault");
        assert_eq!(allocate(&"a".repeat(100), &BTreeSet::new()).len(), 64);
        std::fs::write(dir.path().join("Vault Aliases/aliases-v1.json"), b"bad").unwrap();
        assert!(run("Renamed", None).is_err());
    }
}
