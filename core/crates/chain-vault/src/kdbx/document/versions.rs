//! Comparing and merging authenticated documents uses entire native entry subtrees.
use super::*;
use std::collections::BTreeMap;

pub(super) fn nodes<'a>(doc: &'a Document<'a>, tag: &str) -> io::Result<BTreeMap<Uuid, Element<'a>>> {
    let mut rows = BTreeMap::new();
    for node in doc.descendants().filter(|n| {
        n.has_tag_name(tag)
            && n.parent().is_some_and(|p| {
                p.has_tag_name("Group") || (tag == "Group" && p.has_tag_name("Root"))
            })
            && !n.ancestors().any(|p| p.has_tag_name("History"))
    }) {
        let text = required(node, "UUID")?.text().ok_or_else(structure)?;
        let id = Uuid::from_slice(&STANDARD.decode(text).map_err(|_| structure())?)
            .map_err(|_| structure())?;
        if rows.insert(id, node).is_some() {
            return Err(structure());
        }
    }
    Ok(rows)
}

impl Portable {
    /// Three-way merge of independent entry edits. An unfamiliar group tree,
    /// tombstone list or binary-pool change needs owner review.
    pub(in crate::kdbx) fn merge(&self, base: &Self, other: &Self) -> io::Result<Self> {
        use std::collections::{BTreeMap, HashSet};
        let local = base.compare(self)?;
        let remote = base.compare(other)?;
        let between = self.compare(other)?;
        if remote.structure_changed
            || remote.settings_changed
            || remote.binary_pool_changed
            || between.binary_pool_changed
            || !remote.selected_only.is_empty()
        {
            return Err(invalid("The other copy changed groups, deletions, settings or the binary pool. Keep both copies and compare them before merging."));
        }
        let locally_changed: HashSet<_> = local
            .changed
            .iter()
            .chain(&local.selected_only)
            .chain(&local.other_only)
            .collect();
        let unequal: HashSet<_> = between
            .changed
            .iter()
            .chain(&between.selected_only)
            .chain(&between.other_only)
            .collect();
        let selected = parse(&self.xml)?;
        let source = parse(&other.xml)?;
        let selected_entries = nodes(&selected, "Entry")?;
        let target_groups = nodes(&selected, "Group")?;
        let source_entries = nodes(&source, "Entry")?;
        let mut edits = Vec::new();
        let mut additions: BTreeMap<usize, String> = BTreeMap::new();
        for id in remote
            .changed
            .iter()
            .chain(&remote.other_only)
            .filter(|id| unequal.contains(id))
        {
            if locally_changed.contains(id) {
                return Err(invalid(
                    "Both copies changed the same entry. Compare its history in both files.",
                ));
            }
            let row = *source_entries.get(id).ok_or_else(structure)?;
            let group = required(row.parent().ok_or_else(structure)?, "UUID")?
                .text()
                .ok_or_else(structure)?;
            let to = Uuid::from_slice(&STANDARD.decode(group).map_err(|_| structure())?)
                .map_err(|_| structure())?;
            let target = *target_groups.get(&to).ok_or_else(|| {
                invalid("The destination group has changed. Review both group trees.")
            })?;
            if remote.other_only.binary_search(id).is_err() {
                let previous = *selected_entries.get(id).ok_or_else(structure)?;
                if previous.parent() == Some(target) {
                    edits.push((previous.range(), markup(row).to_owned()));
                    continue;
                }
                edits.push((previous.range(), String::new()));
            }
            let position = insert_at_end(target, String::new())?.0.start;
            additions.entry(position).or_default().push_str(markup(row));
        }
        for (position, text) in additions {
            edits.push((position..position, text));
        }
        let mut joined = self.clone();
        joined.xml = apply(&self.xml, edits)?;
        let model = joined.model()?;
        for id in remote.changed.iter().chain(&remote.other_only) {
            if model.deleted_objects.contains_key(id) {
                return Err(invalid("Merged identity also appears in the deletion list"));
            }
        }
        let verified = joined.compare(other)?;
        if remote.changed.iter().chain(&remote.other_only).any(|id| {
            verified.changed.binary_search(id).is_ok()
                || verified.other_only.binary_search(id).is_ok()
        }) {
            return Err(invalid("Merged records did not match the reviewed copy"));
        }
        Ok(joined)
    }

    pub(in crate::kdbx) fn compare(&self, other: &Self) -> io::Result<crate::kdbx::Comparison> {
        use sha2::{Digest, Sha256};
        use std::collections::BTreeMap;
        type Entries = BTreeMap<Uuid, [u8; 32]>;
        fn index(doc: &Portable) -> io::Result<(Entries, [u8; 32])> {
            let parsed = parse(&doc.xml)?;
            let pool: Vec<_> = doc
                .attachments
                .iter()
                .map(|v| Sha256::digest(v.get()))
                .collect();
            let mut entries = Entries::new();
            let mut metadata_hash = Sha256::new();
            let mut cursor = 0;
            for entry in parsed.descendants().filter(|n| {
                n.has_tag_name("Entry")
                    && n.parent().is_some_and(|p| p.has_tag_name("Group"))
                    && !n.ancestors().any(|p| p.has_tag_name("History"))
            }) {
                let key = required(entry, "UUID")?.text().ok_or_else(structure)?;
                let id = Uuid::from_slice(&STANDARD.decode(key).map_err(|_| structure())?)
                    .map_err(|_| structure())?;
                let mut hash = Sha256::new();
                let group = entry.parent().ok_or_else(structure)?;
                hash.update(
                    required(group, "UUID")?
                        .text()
                        .ok_or_else(structure)?
                        .as_bytes(),
                );
                hash.update([0]);
                hash.update(markup(entry).as_bytes());
                for value in entry.descendants().filter(|n| {
                    n.has_tag_name("Value") && n.parent().is_some_and(|p| p.has_tag_name("Binary"))
                }) {
                    if let Some(index) = value.attribute("Ref") {
                        let i = index.parse::<usize>().map_err(|_| structure())?;
                        hash.update(pool.get(i).ok_or_else(structure)?);
                    }
                }
                if entries.insert(id, hash.finalize().into()).is_some() {
                    return Err(structure());
                }
                let range = entry.range();
                metadata_hash.update(&doc.xml.as_bytes()[cursor..range.start]);
                cursor = range.end;
            }
            metadata_hash.update(&doc.xml.as_bytes()[cursor..]);
            Ok((entries, metadata_hash.finalize().into()))
        }
        let (a, meta_a) = index(self)?;
        let (b, meta_b) = index(other)?;
        Ok(crate::kdbx::Comparison {
            selected_only: a.keys().filter(|id| !b.contains_key(id)).copied().collect(),
            other_only: b.keys().filter(|id| !a.contains_key(id)).copied().collect(),
            changed: a
                .iter()
                .filter(|(id, hash)| b.get(id).is_some_and(|h| h != *hash))
                .map(|(id, _)| *id)
                .collect(),
            structure_changed: meta_a != meta_b,
            binary_pool_changed: self.attachments != other.attachments,
            settings_changed: self.config != other.config,
        })
    }
}
