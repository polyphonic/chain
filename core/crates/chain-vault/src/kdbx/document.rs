//! Edits to files from other devices operate on the original XML. This retains
//! unknown elements, attributes, binary indexes and historic entry snapshots.
use super::{
    invalid,
    records::{self, Image},
    DatabaseKey, Item, MAX_FILE,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use keepass::{config::DatabaseConfig, db::Value, Database, InnerStream};
use roxmltree::{Document, Node, ParsingOptions};
use std::{collections::HashSet, io, ops::Range};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone)]
pub(super) struct Portable {
    config: DatabaseConfig,
    attachments: Vec<Value<Vec<u8>>>,
    xml: Zeroizing<String>,
}

type Element<'a> = Node<'a, 'a>;

fn structure() -> io::Error {
    invalid("Unsupported or ambiguous KeePass XML. The original is retained.")
}

fn parse(xml: &str) -> io::Result<Document<'_>> {
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            nodes_limit: 250_000,
            ..Default::default()
        },
    )
    .map_err(|error| match error {
        roxmltree::Error::NodesLimitReached => io::Error::new(
            io::ErrorKind::FileTooLarge,
            "KeePass XML exceeds the node limit. The original is retained.",
        ),
        _ => structure(),
    })?;
    if !doc.root_element().has_tag_name("KeePassFile") {
        return Err(structure());
    }
    Ok(doc)
}

fn child<'a>(parent: Element<'a>, name: &str) -> io::Result<Option<Element<'a>>> {
    let mut nodes = parent.children().filter(|n| n.has_tag_name(name));
    let first = nodes.next();
    if nodes.next().is_some() {
        return Err(structure());
    }
    Ok(first)
}

fn required<'a>(node: Element<'a>, name: &str) -> io::Result<Element<'a>> {
    child(node, name)?.ok_or_else(structure)
}

fn keyed<'a>(node: Element<'a>, tag: &str, key: &str) -> io::Result<Option<Element<'a>>> {
    let mut found = None;
    for item in node.children().filter(|n| n.has_tag_name(tag)) {
        if required(item, "Key")?.text() == Some(key) && found.replace(item).is_some() {
            return Err(structure());
        }
    }
    Ok(found)
}

fn find_entry<'a>(doc: &'a Document<'a>, id: Uuid) -> io::Result<Element<'a>> {
    let key = STANDARD.encode(id.as_bytes());
    doc.descendants()
        .find(|n| {
            n.has_tag_name("Entry")
                && n.parent().is_some_and(|p| p.has_tag_name("Group"))
                && !n.ancestors().any(|p| p.has_tag_name("History"))
                && child(*n, "UUID").ok().flatten().and_then(|v| v.text()) == Some(key.as_str())
        })
        .ok_or_else(structure)
}
fn markup<'a>(node: Element<'a>) -> &'a str {
    &node.document().input_text()[node.range()]
}

fn rotate(xml: &str, stream: &mut dyn InnerStream, encrypt: bool) -> io::Result<Zeroizing<String>> {
    let doc = parse(xml)?;
    let mut out = Zeroizing::new(String::with_capacity(xml.len()));
    let mut start = 0;
    for node in doc.descendants().filter(Node::is_element) {
        let Some(flag) = node.attribute("Protected") else {
            continue;
        };
        if flag.eq_ignore_ascii_case("false") {
            continue;
        }
        if !flag.eq_ignore_ascii_case("true") {
            return Err(structure());
        }
        if node.children().any(|n| !n.is_text()) {
            return Err(structure());
        }
        let Some(text) = node.first_child() else {
            continue;
        };
        let bytes = Zeroizing::new(
            STANDARD
                .decode(text.text().ok_or_else(structure)?)
                .map_err(|_| structure())?,
        );
        let transformed = Zeroizing::new(
            if encrypt {
                stream.encrypt(&bytes)
            } else {
                stream.decrypt(&bytes)
            }
            .map_err(|_| structure())?,
        );
        let r = text.range();
        out.push_str(xml.get(start..r.start).ok_or_else(structure)?);
        STANDARD.encode_string(&*transformed, &mut out);
        start = r.end;
    }
    out.push_str(&xml[start..]);
    Ok(out)
}

impl Portable {
    // Edit the native fields in place so plugin data, groups and entry history
    // survive even when the model doesn't understand all of the source XML.
    pub(super) fn update_meta(&mut self, fields: &[(&str, &str)]) -> io::Result<()> {
        let doc = parse(&self.xml)?;
        let meta = required(doc.root_element(), "Meta")?;
        let mut edits = Vec::new();
        let mut missing = String::new();
        let now = timestamp();
        for &(name, value) in fields {
            let value = match name {
                "DatabaseName" | "DatabaseDescription" => value,
                "DatabaseNameChanged" | "DatabaseDescriptionChanged" | "MasterKeyChanged" => &now,
                _ => return Err(structure()),
            };
            if let Some(node) = child(meta, name)? {
                edits.push(plain_body(node, value)?);
            } else {
                missing.push_str(&format!("<{name}>{}</{name}>", escape(value)));
            }
        }
        if !missing.is_empty() {
            edits.push(insert_at_end(meta, missing)?);
        }
        self.xml = apply(&self.xml, edits)?;
        Ok(())
    }

    pub(super) fn open(bytes: &[u8], key: &DatabaseKey) -> io::Result<Self> {
        let (config, attachments, mut stream, xml) = keepass::read_envelope(bytes, key)
            .map_err(|e| match e {
                keepass::db::DatabaseOpenError::Key(_) => invalid("Cannot unlock. Check the password and original key file. Hardware challenge-response and account-bound factors are unsupported."),
                _ => invalid("Unsupported KDBX header, resource settings, or damaged file. Check the file in its original editor."),
            })?;
        let xml = rotate(
            std::str::from_utf8(&xml).map_err(|_| structure())?,
            stream.as_mut(),
            false,
        )?;
        Ok(Self {
            config,
            attachments,
            xml,
        })
    }

    pub(super) fn check_structure(&self) -> io::Result<()> {
        let doc = parse(&self.xml)?;
        let mut ids = HashSet::new();
        for n in doc
            .descendants()
            .filter(|n| n.has_tag_name("Group") || n.has_tag_name("Entry"))
        {
            if n.ancestors().take(97).count() > 96 {
                return Err(structure());
            }
            if !n.ancestors().any(|p| p.has_tag_name("History")) {
                let id = required(n, "UUID")?.text().ok_or_else(structure)?;
                if !ids.insert(id) {
                    return Err(structure());
                }
                if ids.len() > 20_000 {
                    return Err(io::Error::new(
                        io::ErrorKind::FileTooLarge,
                        "KeePass group and entry limit reached",
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) fn model(&self) -> io::Result<Database> {
        self.check_structure()?;
        let mut db = keepass::project_xml(self.xml.as_bytes(), &self.attachments)?;
        db.config = self.config.clone();
        Ok(db)
    }

    pub(super) fn encode(&self, key: &DatabaseKey) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        keepass::write_envelope(&self.config, key, &mut bytes, |stream| {
            Ok((
                rotate(&self.xml, stream, true)?.as_bytes().to_vec(),
                self.attachments.clone(),
            ))
        })
        .map_err(|_| invalid("Could not encrypt the original KeePass document"))?;
        if bytes.len() as u64 > MAX_FILE {
            return Err(invalid("Vault exceeds 128 MiB"));
        }
        let other = Self::open(&bytes, key)?;
        if other.xml != self.xml
            || other.attachments != self.attachments
            || other.config != self.config
        {
            return Err(invalid(
                "KeePass document or binary readback differed. Original retained.",
            ));
        }
        Ok(bytes)
    }

    pub(super) fn insert_many(&mut self, items: &[Item]) -> io::Result<()> {
        let mut standalone = Database::new();
        for item in items {
            records::insert(&mut standalone, item)?;
        }
        let (xml, pool) = keepass::project_entry_xml(&standalone).map_err(|_| structure())?;
        let doc = parse(std::str::from_utf8(&xml).map_err(|_| structure())?)?;
        let root = required(required(doc.root_element(), "Root")?, "Group")?;
        let mut added = Zeroizing::new(String::new());
        for entry in root.children().filter(|n| n.has_tag_name("Entry")) {
            let mut refs = vec![];
            for node in entry.descendants().filter(|n| {
                n.has_tag_name("Value") && n.parent().is_some_and(|p| p.has_tag_name("Binary"))
            }) {
                let attr = node.attribute_node("Ref").ok_or_else(structure)?;
                let index = attr.value().parse::<usize>().map_err(|_| structure())?;
                if index >= pool.len() {
                    return Err(structure());
                }
                let range = attr.range_value();
                let offset = entry.range().start;
                refs.push((
                    range.start - offset..range.end - offset,
                    (self.attachments.len() + index).to_string(),
                ));
            }
            added.push_str(&apply(markup(entry), refs)?);
        }
        let original = parse(&self.xml)?;
        let group = required(required(original.root_element(), "Root")?, "Group")?;
        let result = apply(&self.xml, vec![(group.range(), append(group, &added)?)])?;
        self.attachments.extend(pool);
        self.xml = result;
        Ok(())
    }

    pub(super) fn put_file(&mut self, id: Uuid, item: &Item, bytes: &[u8]) -> io::Result<()> {
        let name = chain_engine::record::presentation::native_file(item)
            .filter(|s| super::portable_name(s))
            .ok_or_else(structure)?;
        if item.summary.category != chain_engine::policy::Category::SecureNote
            || bytes.len() as u64 > super::MAX_ATTACHMENT
        {
            return Err(invalid("KeePass files and keys can be up to 16 MiB"));
        }
        self.attach(id, name, bytes.to_vec())
    }

    pub(super) fn attach(&mut self, id: Uuid, name: &str, bytes: Vec<u8>) -> io::Result<()> {
        let doc = parse(&self.xml)?;
        let entry = find_entry(&doc, id)?;
        if keyed(entry, "Binary", name)?.is_some() {
            return Err(invalid("An attachment with that name already exists"));
        }
        let binary = format!(
            "<Binary><Key>{}</Key><Value Ref=\"{}\"/></Binary>",
            escape(name),
            self.attachments.len()
        );
        self.xml = apply(&self.xml, vec![(entry.range(), append(entry, &binary)?)])?;
        self.attachments.push(Value::protected(bytes));
        Ok(())
    }
    /// Called after the previous entry has been captured in History. Only
    /// unlink the live node; other entries and history may share the pool index.
    pub(super) fn detach(&mut self, id: Uuid, name: &str) -> io::Result<()> {
        let doc = parse(&self.xml)?;
        let node = keyed(find_entry(&doc, id)?, "Binary", name)?
            .ok_or_else(|| invalid("Attachment not found"))?;
        self.xml = apply(&self.xml, vec![(node.range(), String::new())])?;
        Ok(())
    }
    /// Append only the missing Chain properties. A library open is not an
    /// entry edit: preserve timestamps, history, binaries and native values.
    pub(super) fn add_bindings(&mut self, bindings: &[super::maintenance::Binding]) -> io::Result<()> {
        let doc = parse(&self.xml)?;
        let entries = versions::nodes(&doc, "Entry")?;
        let mut edits = Vec::new();
        for binding in bindings {
            let entry = *entries.get(&binding.id).ok_or_else(structure)?;
            let mut additions = String::new();
            if let Some(descriptor) = &binding.descriptor {
                if keyed(entry, "String", records::DESCRIPTOR)?.is_some() { return Err(structure()); }
                set_string(None, records::DESCRIPTOR, descriptor, true, &mut edits, &mut additions)?;
            }
            if let Some(revision) = binding.revision {
                let key = super::REVISION_KEY;
                let item = format!("<Item><Key>{key}</Key><Value>{revision}</Value></Item>");
                if let Some(data) = child(entry, "CustomData")? {
                    if keyed(data, "Item", key)?.is_some() { return Err(structure()); }
                    edits.push((data.range(), append(data, &item)?));
                } else {
                    additions.push_str(&format!("<CustomData>{item}</CustomData>"));
                }
            }
            if !additions.is_empty() {
                edits.push(insert_entry_fields(entry, additions)?);
            }
        }
        self.xml = apply(&self.xml, edits)?;
        Ok(())
    }

    pub(super) fn change(&mut self, id: Uuid, previous: &Item, next: &Item) -> io::Result<()> {
        let mut old = Image::new(previous)?;
        let mut new = Image::new(next)?;
        let doc = parse(&self.xml)?;
        let entry = find_entry(&doc, id)?;
        let mut edits = Vec::new();
        let mut additions = String::new();
        let mut pool = Vec::new();
        let descriptor = keyed(entry, "String", records::DESCRIPTOR)?;
        let external = descriptor.is_none() || descriptor.and_then(|field| child(field, "Value").ok().flatten())
            .is_some_and(|v| v.text() == Some(STANDARD.encode(records::NATIVE).as_str())
                && v.attribute("Protected").is_some_and(|s| s.eq_ignore_ascii_case("true")));
        if let Some(field) = descriptor.filter(|_| old.wallet && new.wallet) {
            let node = required(field, "Value")?;
            let raw = node.text().ok_or_else(structure)?;
            let decoded;
            let text = if node.attribute("Protected").is_some_and(|s| s.eq_ignore_ascii_case("true")) {
                decoded = Zeroizing::new(STANDARD.decode(raw).map_err(|_| structure())?);
                std::str::from_utf8(&decoded).map_err(|_| structure())?
            } else { raw };
            old.keep_wallet_bindings(text)?;
            new.keep_wallet_bindings(text)?;
        }
        if old.expiry != new.expiry {
            let times = required(entry, "Times")?;
            let mut missing = String::new();
            let mut update = |name: &str, value: &str| -> io::Result<()> {
                if let Some(node) = child(times, name)? {
                    edits.push(plain_body(node, value)?);
                } else {
                    missing.push_str(&format!("<{name}>{value}</{name}>"));
                }
                Ok(())
            };
            update("Expires", if new.expiry.is_some() { "True" } else { "False" })?;
            if let Some(seconds) = new.expiry {
                update("ExpiryTime", &STANDARD.encode((seconds + 62_135_596_800).to_le_bytes()))?;
            }
            if !missing.is_empty() { edits.push(insert_at_end(times, missing)?); }
        }
        for (name, value) in &new.fields {
            let field = keyed(entry, "String", name)?;
            // A document-only entry from another editor may omit Notes or
            // Title. Materialize the projected value when we first bind it.
            let projected = external
                && matches!(name.as_str(), "Notes" | "Title")
                && field.map(|f| required(f, "Value")).transpose()?.and_then(|v| v.text()).unwrap_or("").is_empty();
            if old.fields.get(name) == Some(value) && !projected {
                continue;
            }
            if let Some(existing) = field.filter(|_| !old.fields.contains_key(name)) {
                // KeePassXC inserts empty standard fields even on unrelated edits.
                // Never overwrite an unbound value or claim a custom field.
                let node = required(existing, "Value")?;
                if !records::STANDARD_FIELDS.contains(&name.as_str())
                    || node.has_children()
                    || node.attributes().any(|attr| attr.name() != "Protected")
                {
                    return Err(structure());
                }
            }
            set_string(
                field,
                name,
                value.get(),
                value.is_protected(),
                &mut edits,
                &mut additions,
            )?;
        }
        for name in old
            .fields
            .keys()
            .filter(|name| !new.fields.contains_key(*name))
        {
            let field = keyed(entry, "String", name)?.ok_or_else(structure)?;
            edits.push((field.range(), String::new()));
        }
        if old.descriptor != new.descriptor || external {
            set_string(
                keyed(entry, "String", records::DESCRIPTOR)?,
                records::DESCRIPTOR,
                &new.descriptor,
                true,
                &mut edits,
                &mut additions,
            )?;
        }
        for (name, data) in &new.binaries {
            if old.binaries.get(name) == Some(data) {
                continue;
            }
            let index = self.attachments.len() + pool.len();
            pool.push(Value::protected(data.clone()));
            if let Some(field) = keyed(entry, "Binary", name)? {
                if !old.binaries.contains_key(name) {
                    return Err(structure());
                }
                let value = required(field, "Value")?;
                edits.push((
                    value
                        .attribute_node("Ref")
                        .ok_or_else(structure)?
                        .range_value(),
                    index.to_string(),
                ));
            } else {
                additions.push_str(&format!(
                    "<Binary><Key>{}</Key><Value Ref=\"{index}\"/></Binary>",
                    escape(name)
                ));
            }
        }
        for name in old
            .binaries
            .keys()
            .filter(|name| !new.binaries.contains_key(*name))
        {
            edits.push((
                keyed(entry, "Binary", name)?.ok_or_else(structure)?.range(),
                String::new(),
            ));
        }
        if old.tags != new.tags {
            // KeePass uses semicolon-separated entry tags. Use its own serializer to
            // handle delimiter-containing tags consistently with the typed writer.
            let mut db = Database::new();
            db.root_mut().add_entry().tags = new.tags.clone();
            let (xml, _) = keepass::project_entry_xml(&db).map_err(|_| structure())?;
            let xml = parse(std::str::from_utf8(&xml).map_err(|_| structure())?)?;
            let encoded = xml
                .descendants()
                .find(|n| n.has_tag_name("Entry"))
                .and_then(|e| child(e, "Tags").ok().flatten())
                .and_then(|t| t.text())
                .unwrap_or("");
            let content = escape(encoded);
            if let Some(tags) = child(entry, "Tags")? {
                if tags.children().any(|n| !n.is_text()) {
                    return Err(structure());
                }
                edits.push((tags.range(), with_body(markup(tags), "Tags", &content)?));
            } else {
                additions.push_str(&format!("<Tags>{content}</Tags>"));
            }
        }
        self.xml = Self::with_history(entry, next, edits, additions)?;
        self.attachments.extend(pool);
        Ok(())
    }

    /// An attachment edit must not bind projected fields or write a synthetic
    /// title or note into a KeePassXC entry.
    pub(super) fn touch(&mut self, id: Uuid, next: &Item) -> io::Result<()> {
        let doc = parse(&self.xml)?;
        self.xml = Self::with_history(find_entry(&doc, id)?, next, Vec::new(), String::new())?;
        Ok(())
    }

    fn with_history(
        entry: Element<'_>,
        next: &Item,
        mut edits: Vec<(Range<usize>, String)>,
        mut additions: String,
    ) -> io::Result<Zeroizing<String>> {
        let revision = next.summary.revision_token();
        let unix_time = next.summary.updated_at as i64;
        let modified = required(required(entry, "Times")?, "LastModificationTime")?;
        if modified.children().any(|n| !n.is_text()) {
            return Err(structure());
        }
        edits.push((
            modified.range(),
            with_body(
                markup(modified),
                "LastModificationTime",
                &STANDARD.encode((unix_time + 62_135_596_800).to_le_bytes()),
            )?,
        ));
        let rev_item = format!(
            "<Item><Key>{}</Key><Value>{revision}</Value></Item>",
            super::REVISION_KEY
        );
        if let Some(data) = child(entry, "CustomData")? {
            if let Some(item) = keyed(data, "Item", super::REVISION_KEY)? {
                let v = required(item, "Value")?;
                if v.children().any(|n| !n.is_text()) || v.attribute("Protected").is_some() {
                    return Err(structure());
                }
                edits.push((v.range(), with_body(markup(v), "Value", &revision)?));
            } else {
                edits.push((data.range(), append(data, &rev_item)?));
            }
        } else {
            additions.push_str(&format!("<CustomData>{rev_item}</CustomData>"));
        }
        if !additions.is_empty() {
            edits.push(insert_entry_fields(entry, additions)?);
        }
        let mut snapshot = markup(entry).to_owned();
        if let Some(history) = child(entry, "History")? {
            let r = history.range();
            let offset = entry.range().start;
            snapshot.replace_range(r.start - offset..r.end - offset, "");
            edits.push((history.range(), append(history, &snapshot)?));
        } else {
            edits.push(insert_at_end(entry, format!("<History>{snapshot}</History>"))?);
        }
        apply(entry.document().input_text(), edits)
    }
}

// Some readers process all live strings before the historical entries.
// Preserve that order even when the source already has an empty History.
fn insert_entry_fields(entry: Element<'_>, extra: String) -> io::Result<(Range<usize>, String)> {
    if let Some(history) = child(entry, "History")? {
        let pos = history.range().start;
        return Ok((pos..pos, extra));
    }
    insert_at_end(entry, extra)
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\r', "&#13;")
}

fn set_string(
    field: Option<Element<'_>>,
    name: &str,
    value: &str,
    protected: bool,
    edits: &mut Vec<(Range<usize>, String)>,
    additions: &mut String,
) -> io::Result<()> {
    let element = field.map(|n| required(n, "Value")).transpose()?;
    let mut protected = protected;
    let mut tag = String::from("<Value/>");
    if let Some(node) = element {
        if node.children().any(|n| !n.is_text()) {
            return Err(structure());
        }
        tag = markup(node).to_owned();
        if let Some(attr) = node.attribute_node("Protected") {
            protected |= attr.value().eq_ignore_ascii_case("true");
            let r = attr.range_value();
            tag.replace_range(
                r.start - node.range().start..r.end - node.range().start,
                if protected { "True" } else { "False" },
            );
        } else if protected {
            tag.insert_str("<Value".len(), " Protected=\"True\"");
        }
    } else if protected {
        tag = String::from("<Value Protected=\"True\"/>");
    }
    let body = if protected {
        STANDARD.encode(value)
    } else {
        escape(value)
    };
    let encoded = with_body(&tag, "Value", &body)?;
    if let Some(node) = element {
        edits.push((node.range(), encoded));
    } else {
        additions.push_str(&format!(
            "<String><Key>{}</Key>{encoded}</String>",
            escape(name)
        ));
    }
    Ok(())
}

fn with_body(tag: &str, name: &str, body: &str) -> io::Result<String> {
    // Use the actual end of the start tag, including quoted '>' in unknown attributes.
    let mut quoted = None;
    for (i, c) in tag.char_indices() {
        match (quoted, c) {
            (None, '\'' | '"') => quoted = Some(c),
            (Some(q), _) if q == c => quoted = None,
            (None, '>') => {
                let head = tag[..i].strip_suffix('/').unwrap_or(&tag[..i]);
                return Ok(format!("{head}>{body}</{name}>"));
            }
            _ => {}
        }
    }
    Err(structure())
}

fn append(node: Element<'_>, extra: &str) -> io::Result<String> {
    let raw = markup(node);
    let name = node.tag_name().name();
    if raw.ends_with("/>") {
        return with_body(raw, name, extra);
    }
    let prefix = raw
        .strip_suffix(&format!("</{name}>"))
        .ok_or_else(structure)?;
    Ok(format!("{prefix}{extra}</{name}>"))
}

fn apply(source: &str, mut edits: Vec<(Range<usize>, String)>) -> io::Result<Zeroizing<String>> {
    edits.sort_by_key(|(range, _)| range.start);
    let mut output = Zeroizing::new(String::new());
    let mut from = 0;
    for (range, value) in edits {
        output.push_str(source.get(from..range.start).ok_or_else(structure)?);
        output.push_str(&value);
        from = range.end;
    }
    output.push_str(&source[from..]);
    if output.len() as u64 > MAX_FILE {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            "Expanded vault exceeds 128 MiB",
        ));
    }
    Ok(output)
}

mod versions;

fn group_node<'a>(doc: &'a Document<'a>, id: Uuid) -> io::Result<Element<'a>> {
    let key = STANDARD.encode(id.as_bytes());
    doc.descendants()
        .find(|n| {
            n.has_tag_name("Group")
                && !n.ancestors().any(|p| p.has_tag_name("History"))
                && child(*n, "UUID").ok().flatten().and_then(|v| v.text()) == Some(key.as_str())
        })
        .ok_or_else(structure)
}
/// Insert just before a nonempty container's close tag. A source entry may
/// already be a descendant of that same target higher up the tree.
fn insert_at_end(node: Element<'_>, extra: String) -> io::Result<(Range<usize>, String)> {
    let ending = format!("</{}>", node.tag_name().name());
    let pos = node.range().start
        + markup(node)
            .strip_suffix(&ending)
            .ok_or_else(structure)?
            .len();
    Ok((pos..pos, extra))
}
fn plain_body(node: Element<'_>, value: &str) -> io::Result<(Range<usize>, String)> {
    if node.children().any(|n| !n.is_text()) || node.attribute("Protected").is_some() {
        return Err(structure());
    }
    Ok((
        node.range(),
        with_body(markup(node), node.tag_name().name(), &escape(value))?,
    ))
}
fn tombstone(root: Element<'_>, encoded: &str, now: &str) -> io::Result<(Range<usize>, String)> {
    let tomb = format!(
        "<DeletedObject><UUID>{encoded}</UUID><DeletionTime>{now}</DeletionTime></DeletedObject>"
    );
    if let Some(list) = child(root, "DeletedObjects")? {
        for deleted in list.children().filter(|n| n.has_tag_name("DeletedObject")) {
            if required(deleted, "UUID")?.text() == Some(encoded) {
                return Err(structure());
            }
        }
        return Ok((list.range(), append(list, &tomb)?));
    }
    insert_at_end(root, format!("<DeletedObjects>{tomb}</DeletedObjects>"))
}
fn timestamp() -> String {
    STANDARD
        .encode((keepass::db::Times::now().and_utc().timestamp() + 62_135_596_800).to_le_bytes())
}
mod trash;
impl Portable {
    // One namespaced Meta/CustomData value holds Chain's order, symbols and palette.
    // KeePass group names and parent/child relationships remain native.
    pub(super) fn group_layout(&self) -> io::Result<Option<String>> {
        let doc = parse(&self.xml)?;
        let meta = required(doc.root_element(), "Meta")?;
        let Some(data) = child(meta, "CustomData")? else {
            return Ok(None);
        };
        let Some(item) = keyed(data, "Item", super::groups::LAYOUT_KEY)? else {
            return Ok(None);
        };
        Ok(Some(
            required(item, "Value")?
                .text()
                .ok_or_else(structure)?
                .to_owned(),
        ))
    }

    pub(super) fn set_group_layout(&mut self, json: &str) -> io::Result<()> {
        self.set_custom_data(super::groups::LAYOUT_KEY, json)
    }

    pub(super) fn set_custom_data(&mut self, key: &str, json: &str) -> io::Result<()> {
        let doc = parse(&self.xml)?;
        let meta = required(doc.root_element(), "Meta")?;
        let fragment = format!(
            "<Item><Key>{key}</Key><Value>{}</Value></Item>",
            escape(json)
        );
        let edit = match child(meta, "CustomData")? {
            Some(data) => match keyed(data, "Item", key)? {
                Some(item) => plain_body(required(item, "Value")?, json)?,
                None => (data.range(), append(data, &fragment)?),
            },
            None => insert_at_end(meta, format!("<CustomData>{fragment}</CustomData>"))?,
        };
        self.xml = apply(&self.xml, vec![edit])?;
        Ok(())
    }

    pub(super) fn group_change(&mut self, change: &super::GroupChange) -> io::Result<()> {
        self.edit_group(change, false)
    }

    pub(super) fn add_reserved_group(&mut self, parent: Uuid, id: Uuid, name: &str) -> io::Result<()> {
        self.edit_group(&super::GroupChange::Create { parent, id, name: name.into() }, true)
    }

    fn edit_group(&mut self, change: &super::GroupChange, reserved: bool) -> io::Result<()> {
        use super::GroupChange::*;
        let doc = parse(&self.xml)?;
        let now = timestamp();
        let mut edits = vec![];
        match change {
            Create { parent, id, name } => {
                let mut model = Database::new();
                let mut root = model.root_mut();
                let mut group = root
                    .add_group_with_id(keepass::db::GroupId::from_uuid(*id))
                    .map_err(|_| structure())?;
                group.name = name.clone();
                if reserved {
                    group.enable_searching = Some(false);
                    group.enable_autotype = Some(false);
                }
                let (xml, _) = keepass::project_entry_xml(&model).map_err(|_| structure())?;
                let fragment = parse(std::str::from_utf8(&xml).map_err(|_| structure())?)?;
                let parent = group_node(&doc, *parent)?;
                let new_group = group_node(&fragment, *id)?;
                let mut child_xml = markup(new_group).to_owned();
                if !reserved && parent.parent().is_some_and(|node| node.has_tag_name("Group")) {
                    // KeePass icons are explicit references, unlike the tristate
                    // flags. Copy a subgroup's initial icon without duplicating art.
                    let mut icon = String::new();
                    for key in ["IconID", "CustomIconUUID"] {
                        if let Some(node) = child(parent, key)? {
                            let value = node.text().unwrap_or_default();
                            if !value.is_empty() {
                                icon.push_str(&format!("<{key}>{}</{key}>", escape(value)));
                            }
                        }
                    }
                    if !icon.is_empty() {
                        let position = required(new_group, "Name")?.range().end - new_group.range().start;
                        child_xml.insert_str(position, &icon);
                    }
                }
                edits.push(insert_at_end(parent, child_xml)?);
            }
            Rename { id, name } => {
                let group = group_node(&doc, *id)?;
                edits.push(plain_body(required(group, "Name")?, name)?);
                if let Some(t) = child(group, "Times")?
                    .map(|t| child(t, "LastModificationTime"))
                    .transpose()?
                    .flatten()
                {
                    edits.push(plain_body(t, &now)?);
                }
            }
            RemoveEmpty { id } => {
                let group = group_node(&doc, *id)?;
                let root = required(doc.root_element(), "Root")?;
                let encoded = STANDARD.encode(id.as_bytes());
                let parent = required(group.parent().ok_or_else(structure)?, "UUID")?
                    .text()
                    .ok_or_else(structure)?;
                let meta = required(doc.root_element(), "Meta")?;
                for tag in [
                    "EntryTemplatesGroup",
                    "RecycleBinUUID",
                    "LastSelectedGroup",
                    "LastTopVisibleGroup",
                ] {
                    if let Some(n) = child(meta, tag)?.filter(|n| n.text() == Some(&encoded)) {
                        if matches!(tag, "EntryTemplatesGroup" | "RecycleBinUUID") {
                            return Err(invalid("This group is reserved by KeePass"));
                        }
                        edits.push(plain_body(n, parent)?);
                    }
                }
                edits.push((group.range(), String::new()));
                edits.push(tombstone(root, &encoded, &now)?);
            }
            Assign { entry, to, .. } => return self.move_entry(*entry, *to),
        }
        self.xml = apply(&self.xml, edits)?;
        Ok(())
    }
    pub(in crate::kdbx) fn move_entry(&mut self, entry: Uuid, to: Uuid) -> io::Result<()> {
        let doc = parse(&self.xml)?;
        let now = timestamp();
        let mut edits = Vec::new();
        let node = find_entry(&doc, entry)?;
        let parent = required(node.parent().ok_or_else(structure)?, "UUID")?
            .text()
            .ok_or_else(structure)?;
        if parent == STANDARD.encode(to.as_bytes()) {
            return Err(invalid("The record is already in that group"));
        }
        let mut inner = vec![];
        if let Some(n) = child(node, "PreviousParentGroup")? {
            inner.push(plain_body(n, parent)?);
        } else {
            inner.push(insert_at_end(
                node,
                format!("<PreviousParentGroup>{parent}</PreviousParentGroup>"),
            )?);
        }
        if let Some(t) = child(required(node, "Times")?, "LocationChanged")? {
            inner.push(plain_body(t, &now)?);
        }
        for (r, _) in &mut inner {
            r.start -= node.range().start;
            r.end -= node.range().start;
        }
        let moved = apply(markup(node), inner)?;
        edits.push((node.range(), String::new()));
        edits.push(insert_at_end(group_node(&doc, to)?, moved.to_string())?);
        self.xml = apply(&self.xml, edits)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bank_edits_reuse_only_empty_standard_fields_and_keep_history() {
        use chain_engine::record::{
            edit::{prepare, Mutation},
            Interchange, Map,
        };
        let id = Uuid::new_v4();
        let before = Interchange::decode(
            br#"{"version":1,"category":"bank-account","label":"Test","fields":{"accountNumber":"synthetic"}}"#,
        )
        .unwrap()
        .item(&id.to_string(), &Uuid::new_v4().to_string(), 0.)
        .unwrap();
        let after = prepare(
            &before,
            Some(&before.summary.revision_token()),
            Mutation::Fields {
                values: Map(vec![
                    ("url".into(), "https://bank.example.org/".into()),
                    ("bank".into(), "Synthetic Bank".into()),
                ]),
                label: None,
            },
            &Uuid::new_v4().to_string(),
            1000.,
        )
        .unwrap();
        let mut base = Portable {
            config: DatabaseConfig::default(),
            attachments: vec![],
            xml: Zeroizing::new("<KeePassFile><Root><Group/></Root></KeePassFile>".into()),
        };
        base.insert_many(std::slice::from_ref(&before)).unwrap();
        let with_field = |field: &str| {
            let mut doc = base.clone();
            doc.xml = Zeroizing::new(doc.xml.replacen("</Entry>", &format!("{field}</Entry>"), 1));
            doc
        };
        let blank = "<String><Key>URL</Key><Value/></String>";
        for field in [
            "<String><Key>URL</Key><Value>https://external.example.org/</Value></String>",
            "<String><Key>URL</Key><Value> </Value></String>",
            "<String><Key>URL</Key><Value Ref='0'/></String>",
            "<String><Key>URL</Key><Value/><Value/></String>",
            "<String><Key>bank</Key><Value/></String>",
            &blank.repeat(2),
        ] {
            let mut doc = with_field(field);
            let original = doc.xml.clone();
            assert!(doc.change(id, &before, &after).is_err());
            assert_eq!(doc.xml, original);
        }
        for value in ["<Value/>", "<Value></Value>", "<Value Protected='True'/>"] {
            let field = format!("<String><Key>URL</Key>{value}</String>");
            let mut doc = with_field(&field);
            doc.change(id, &before, &after).unwrap();
            let xml = parse(&doc.xml).unwrap();
            let entry = find_entry(&xml, id).unwrap();
            let url = keyed(entry, "String", "URL").unwrap().unwrap();
            let saved = required(url, "Value").unwrap();
            if value.contains("Protected") {
                assert_eq!(saved.attribute("Protected"), Some("True"));
                assert_eq!(
                    saved.text().unwrap(),
                    STANDARD.encode("https://bank.example.org/")
                );
            } else {
                assert_eq!(saved.text(), after.field("url"));
            }
            assert!(markup(required(entry, "History").unwrap()).contains(&field));
        }
    }

    #[test]
    fn unknown_protected_xml_and_binary_pool_survive_an_edit_and_factor_change() {
        let db = Database::new();
        let key = DatabaseKey::new().with_password(&uuid::Uuid::new_v4().to_string());
        let next = DatabaseKey::new().with_password(&uuid::Uuid::new_v4().to_string());
        let mut bytes = Vec::new();
        db.save(&mut bytes, key.clone()).unwrap();
        let mut doc = Portable::open(&bytes, &key).unwrap();
        let id = Uuid::new_v4();
        let unknown = format!(
            "<Plugin vendor='synthetic'><Extra Protected='True'>{}</Extra><!--retain--></Plugin>",
            STANDARD.encode([0, 1, 255, 23])
        );
        let time = STANDARD.encode(62_135_596_800i64.to_le_bytes());
        let entry=format!("<Entry><UUID>{}</UUID><String><Key>Password</Key><Value Vendor='a&gt;b' Protected='True'>{}</Value></String>{unknown}<Times><LastModificationTime>{time}</LastModificationTime></Times></Entry>",STANDARD.encode(id.as_bytes()),STANDARD.encode("synthetic-old"));
        doc.xml = Zeroizing::new(doc.xml.replacen("</Group>", &format!("{entry}</Group>"), 1));
        doc.attachments.push(Value::protected(vec![6, 2, 9]));
        let mut opened = Portable::open(&doc.encode(&key).unwrap(), &key).unwrap();
        use chain_engine::{
            policy::Category,
            record::{
                edit::{prepare, Mutation},
                Interchange, Map, StoragePolicy,
            },
        };
        let login = Interchange::new(
            "Untitled",
            Category::Login,
            Map(vec![("password".into(), "synthetic-old".into())]),
            vec![],
            Map::default(),
            Map::default(),
            StoragePolicy::ICloud,
        )
        .unwrap();
        let before = login
            .item(&id.to_string(), &Uuid::new_v4().to_string(), 0.)
            .unwrap();
        let after = prepare(
            &before,
            Some(&before.summary.revision_token()),
            Mutation::Password("synthetic-new"),
            &Uuid::new_v4().to_string(),
            1000.,
        )
        .unwrap();
        opened.change(id, &before, &after).unwrap();
        let bytes = opened.encode(&next).unwrap();
        let saved = Portable::open(&bytes, &next).unwrap();
        assert_eq!(saved.xml.matches(&unknown).count(), 2);
        assert!(saved.xml.contains(&format!("<History>{entry}</History>")));
        assert_eq!(saved.attachments, doc.attachments);
        assert!(Portable::open(&bytes, &key).is_err());
    }
}
