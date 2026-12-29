//! One-shot owner commands. The host supplies the master factors, never argv.
use super::{check, field_name, item_id, revision, show, uuid, Args, Code, Folder, Result, Show};

// One mapping for both `db NOUN ACTION FILE` and `--vault FILE NOUN ACTION`.
// Keep the old one-word operations as the private parser's vocabulary.
pub(super) fn operation(noun: &str, action: &str) -> Option<&'static str> {
    let noun = if noun == "recycle-bin" { "trash" } else { noun };
    Some(match (noun, action) {
        ("favorite", "list") => "favorites",
        ("favorite", "get") => "favorite-get",
        ("favorite", "add") => "favorite-add",
        ("favorite", "rm" | "delete" | "remove") => "favorite-remove",
        ("group" | "folder", "list") => "folders",
        ("group" | "folder", "create") => "mkdir",
        ("group" | "folder", "rename") => "folder-rename",
        ("group" | "folder", "assign") => "mv",
        ("group" | "folder", "rm" | "delete" | "remove") => "rmdir",
        ("attachment", "import") => "import-file",
        ("attachment", "read") => "attachment",
        ("attachment", "add") => "attachment-import",
        ("attachment", "rm" | "delete" | "remove") => "attachment-rm",
        ("attachment", "export") => "attachment-export",
        ("key", "import") => "key-import",
        ("key", "list") => "key-list",
        ("key", "export") => "key-export",
        #[cfg(windows)]
        ("recovery-code", "list") => "recovery-code-list",
        #[cfg(windows)]
        ("recovery-code", "use") => "recovery-code-use",
        ("archive", "list") => "archive-list",
        ("archive", "move") => "archive-move",
        ("archive", "restore") => "archive-restore",
        ("trash", "list") => "trash-list",
        ("trash", "restore") => "restore",
        ("trash", "purge") => "purge",
        _ => return None,
    })
}

/// File scopes are explicit. Never fall back to the default Keychain vault
/// when an operation isn't available for the selected file.
pub fn file_args(argv: &[String]) -> Option<Vec<String>> {
    match argv {
        [noun, action, tail @ ..] if noun == "key" => {
            let verb = operation(noun, action)?;
            let mut args = Args {
                values: tail.to_vec(),
            };
            let file = args.option("--file").ok()??;
            // Leave any second selector in the request so finish() rejects it.
            let mut values = vec![verb.into(), file];
            values.extend(args.values);
            Some(values)
        }
        [prefix, noun, action, tail @ ..]
            if matches!(prefix.as_str(), "db" | "kdbx") && operation(noun, action).is_some() =>
        {
            let mut values = vec![operation(noun, action)?.into()];
            values.extend_from_slice(tail);
            Some(values)
        }
        [prefix, rest @ ..] if matches!(prefix.as_str(), "db" | "kdbx") => Some(rest.to_vec()),
        [flag, file, command, rest @ ..]
            if flag == "--vault" && std::path::Path::new(file).is_absolute() =>
        {
            let (verb, tail) = match (command.as_str(), rest) {
                (noun, [action, args @ ..]) if operation(noun, action).is_some() => {
                    (operation(noun, action)?, args)
                }
                (
                    "ls" | "list" | "show" | "inspect" | "get" | "search" | "clip" | "add" | "edit"
                    | "rm" | "delete" | "analyze" | "status" | "audit" | "backup" | "import"
                    | "mkdir" | "mv" | "rmdir",
                    _,
                ) => (command.as_str(), rest),
                _ => return None,
            };
            let mut values = vec![verb.into(), file.clone()];
            values.extend_from_slice(tail);
            Some(values)
        }
        _ => None,
    }
}

pub struct Request {
    pub file: String,
    pub stdin: bool,
    pub operation: Operation,
}

pub enum Operation {
    Create,
    Status,
    Info,
    ChangeFactors(String),
    Import {
        source: String,
        format: crate::record::csv::Format,
        review: Option<String>,
    },
    Merge {
        base: String,
        other: String,
        output: String,
        review: Option<String>,
    },
    Clip(String, Option<String>),
    RemoveAttachment(String, String, String),
    Analyze,
    Audit,
    #[cfg(windows)]
    FilteredAudit(crate::authz::AuditQuery, bool),
    ImportFile(String, String),
    ImportKey(String, String),
    ListKeys,
    ExportKey(String, String, String),
    List {
        trash: bool,
        codes: bool,
        search: Option<String>,
        tag: Option<String>,
        group: Option<String>,
        category: Option<crate::policy::Category>,
    },
    Favorites(Option<String>),
    SetFavorite(String, String, bool),
    Groups,
    CreateGroup(String, String, String),
    RenameGroup(String, String, String),
    RemoveGroup(String, String),
    Move(String, String, String),
    Inspect {
        id: String,
        tags: bool,
    },
    Add {
        allow_duplicate: bool,
    },
    Get(String, Option<String>),
    Attachment(String, String),
    Attach(String, String, String),
    ExportAttachment(String, String, String, String),
    Edit(String, String),
    EditField(String, String, String),
    EditTags(String, String),
    Delete(String, String),
    ArchiveList,
    Archive(String, String),
    Unarchive(String, String),
    Restore(String, String),
    Purge(String, String),
    #[cfg(windows)]
    RecoveryCodes,
    #[cfg(windows)]
    Consume(String, String),
    Backup(String),
    Recover(String),
}

fn apply(args: &mut Args) -> Result<Option<String>> {
    let token = args.option("--expected-revision")?;
    check(args.flag("--apply") == token.is_some())?;
    check(
        token
            .as_deref()
            .is_none_or(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())),
    )?;
    Ok(token)
}

fn review(args: &mut Args, group: Option<&str>) -> Result<String> {
    let token = args.require("--expected-revision")?;
    let (item, image) = token.split_once('@').ok_or(Code::InvalidInput)?;
    if let Some(id) = group {
        check(item.eq_ignore_ascii_case(id))?;
    } else {
        revision(item)?;
    }
    check(image.len() == 64 && image.bytes().all(|b| b.is_ascii_hexdigit()))?;
    Ok(token)
}

impl Request {
    pub fn parse(values: &[String]) -> Result<Self> {
        let mut args = Args {
            values: values.to_vec(),
        };
        let verb = args.positional()?;
        let file = args.positional()?;
        check(!file.is_empty())?;
        if verb.starts_with("key-") {
            super::key_path(&file)?;
            check(file.to_ascii_lowercase().ends_with(".kdbx"))?;
        }
        let stdin = args.flag("--stdin-json");
        let operation = match verb.as_str() {
            "key-import" => {
                let (path, label) = super::key_import(&mut args)?;
                Operation::ImportKey(path, label)
            }
            "key-list" => {
                args.flag("--files");
                args.flag("--json");
                Operation::ListKeys
            }
            "key-export" => {
                let id = item_id(&args.positional()?)?;
                let token = review(&mut args, None)?;
                Operation::ExportKey(id, token, super::key_output(&mut args)?)
            }
            "create" | "db-create" => Operation::Create,
            #[cfg(windows)]
            "recovery-code-list" => {
                args.flag("--json");
                Operation::RecoveryCodes
            }
            #[cfg(windows)]
            "recovery-code-use" if args.flag("--yes") && args.flag("--reveal") => {
                Operation::Consume(item_id(&args.positional()?)?, review(&mut args, None)?)
            }
            "info" | "db-info" => Operation::Info,
            "change-key" | "db-edit" if args.flag("--yes") => {
                let token = args.require("--expected-revision")?;
                check(token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()))?;
                Operation::ChangeFactors(token)
            }
            "clip" => {
                let (id, field) = super::clip(&mut args)?;
                Operation::Clip(id, field)
            }
            "import" => Operation::Import {
                source: args.positional()?,
                format: crate::record::csv::Format::parse(&args.require("--format")?)
                    .ok_or(Code::InvalidInput)?,
                review: apply(&mut args)?,
            },
            "merge" => Operation::Merge {
                other: args.positional()?,
                base: args.require("--base")?,
                output: args.require("--output")?,
                review: apply(&mut args)?,
            },
            "analyze" => Operation::Analyze,
            "status" => Operation::Status,
            #[cfg(windows)]
            "audit" if !args.values.is_empty() => {
                let (query, details) = super::windows_audit(std::mem::take(&mut args.values))?;
                Operation::FilteredAudit(query, details)
            }
            "audit" => Operation::Audit,
            "import-file" => {
                let source = args.positional()?;
                let label = args.require("--label")?;
                super::label(&label)?;
                check(!source.is_empty() && !source.contains('\0'))?;
                Operation::ImportFile(source, label)
            }
            "archive-list" => Operation::ArchiveList,
            "archive-move" | "archive-restore" if args.flag("--yes") => {
                let id = item_id(&args.positional()?)?;
                let token = review(&mut args, None)?;
                if verb == "archive-move" {
                    Operation::Archive(id, token)
                } else {
                    Operation::Unarchive(id, token)
                }
            }
            "list" | "ls" | "search" | "trash-list" => {
                args.flag("--json");
                let group = args.option("--group")?;
                let folder = args.option("--folder")?;
                check(group.is_none() || folder.is_none())?;
                let group = group.or(folder).as_deref().map(uuid).transpose()?;
                let tag = if cfg!(windows) {
                    args.option("--tag")?
                } else {
                    None
                };
                if let Some(tag) = &tag {
                    crate::record::edit::validate_tags(std::slice::from_ref(tag))?;
                }
                let category = args
                    .option("--category")?
                    .as_deref()
                    .map(crate::record::parse_category)
                    .transpose()
                    .map_err(|_| Code::InvalidInput)?;
                let search = if verb == "search" {
                    Some(args.positional()?)
                } else {
                    args.option("--search")?
                };
                if let Some(query) = &search {
                    crate::record::search::validate(query).map_err(|_| Code::InvalidInput)?;
                }
                let trash = verb == "trash-list"
                    || args.flag("--trash")
                    || (cfg!(windows) && args.flag("--recycle-bin"));
                let codes = verb != "search" && args.flag("--codes");
                check(!codes || (!trash && category.is_none()))?;
                check(
                    !trash
                        || (group.is_none()
                            && search.is_none()
                            && category.is_none()
                            && tag.is_none()),
                )?;
                Operation::List {
                    trash,
                    codes,
                    search,
                    tag,
                    group,
                    category,
                }
            }
            "favorites" => Operation::Favorites(None),
            "favorite-get" => Operation::Favorites(Some(item_id(&args.positional()?)?)),
            "favorite-add" | "favorite-remove" => Operation::SetFavorite(
                item_id(&args.positional()?)?,
                review(&mut args, None)?,
                verb == "favorite-add",
            ),
            "folders" | "groups" => Operation::Groups,
            "mkdir" | "folder-rename" | "group-rename" | "rmdir" => {
                let group = uuid(&args.positional()?)?;
                let token = review(&mut args, Some(&group))?;
                if verb == "rmdir" {
                    check(args.flag("--yes"))?;
                    Operation::RemoveGroup(group, token)
                } else {
                    let name = args.require("--name")?;
                    check(Folder::valid_name(&name))?;
                    if verb == "mkdir" {
                        Operation::CreateGroup(group, token, name)
                    } else {
                        Operation::RenameGroup(group, token, name)
                    }
                }
            }
            "inspect" => Operation::Inspect {
                id: item_id(&args.positional()?)?,
                tags: cfg!(windows) && args.flag("--tags"),
            },
            "show" => match show(&mut args)? {
                Show::Inspect(id) => Operation::Inspect { id, tags: false },
                Show::Read(id, field) => Operation::Get(id, field),
            },
            "add" if stdin => Operation::Add {
                allow_duplicate: args.flag("--allow-duplicate"),
            },
            "get" | "attachment" => {
                let id = item_id(&args.positional()?)?;
                let field = args.require("--field")?;
                check(field_name(&field) && args.flag("--reveal"))?;
                if verb == "attachment" {
                    Operation::Attachment(id, field)
                } else {
                    Operation::Get(id, Some(field))
                }
            }
            "edit" | "delete" | "rm" | "restore" | "purge" | "mv" | "attachment-import"
            | "attachment-export" | "attachment-rm" => {
                let id = item_id(&args.positional()?)?;
                let token = review(&mut args, None)?;
                match verb.as_str() {
                    "edit" if cfg!(windows) && stdin && args.flag("--tags") => {
                        Operation::EditTags(id, token)
                    }
                    "edit" if stdin => match args.option("--field")? {
                        Some(field) => {
                            check(field_name(&field))?;
                            Operation::EditField(id, token, field)
                        }
                        None => Operation::Edit(id, token),
                    },
                    "mv" if args.flag("--yes") => {
                        let group = args.option("--group")?;
                        let folder = args.option("--folder")?;
                        check(group.is_none() || folder.is_none())?;
                        let destination = match group.or(folder) {
                            Some(folder) => folder,
                            None => args.positional()?,
                        };
                        Operation::Move(id, token, uuid(&destination)?)
                    }
                    "delete" | "rm" if args.flag("--yes") => Operation::Delete(id, token),
                    "attachment-import" => Operation::Attach(id, token, args.positional()?),
                    "attachment-rm" if args.flag("--yes") => {
                        Operation::RemoveAttachment(id, token, args.positional()?)
                    }
                    "attachment-export" if args.flag("--reveal") => Operation::ExportAttachment(
                        id,
                        token,
                        args.positional()?,
                        args.require("--output")?,
                    ),
                    "restore" => Operation::Restore(id, token),
                    "purge" if args.flag("--yes") => Operation::Purge(id, token),
                    _ => return Err(Code::InvalidInput),
                }
            }
            "backup" => Operation::Backup(match args.option("--output")? {
                Some(file) => file,
                None => args.positional()?,
            }),
            "recover" => Operation::Recover(args.positional()?),
            _ => return Err(Code::InvalidInput),
        };
        args.finish()?;
        Ok(Self {
            file,
            stdin,
            operation,
        })
    }
}
