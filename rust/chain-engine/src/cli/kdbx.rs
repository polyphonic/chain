//! One-shot owner commands. The host supplies the master factors, never argv.
use super::{check, field_name, item_id, revision, Args, Code, Result};

pub struct Request {
    pub file: String,
    pub stdin: bool,
    pub operation: Operation,
}

pub enum Operation {
    Create,
    Status,
    Audit,
    ImportFile(String, String),
    List { trash: bool, search: Option<String> },
    Inspect(String),
    Add { allow_duplicate: bool },
    Get(String, String),
    Attachment(String, String),
    Edit(String, String),
    Delete(String, String),
    Restore(String, String),
    Purge(String, String),
    Backup(String),
    Recover(String),
}

impl Request {
    pub fn parse(values: &[String]) -> Result<Self> {
        let mut args = Args {
            values: values.to_vec(),
        };
        let verb = args.positional()?;
        let file = args.positional()?;
        check(!file.is_empty())?;
        let stdin = args.flag("--stdin-json");
        let operation = match verb.as_str() {
            "create" => Operation::Create,
            "status" => Operation::Status,
            "audit" => Operation::Audit,
            "import-file" => {
                let source = args.positional()?;
                let label = args.require("--label")?;
                super::label(&label)?;
                check(!source.is_empty() && !source.contains('\0'))?;
                Operation::ImportFile(source, label)
            }
            "list" => Operation::List {
                trash: args.flag("--trash"),
                search: None,
            },
            "search" => {
                let query = args.positional()?;
                crate::record::search::validate(&query).map_err(|_| Code::InvalidInput)?;
                Operation::List {
                    trash: false,
                    search: Some(query),
                }
            }
            "inspect" => Operation::Inspect(item_id(&args.positional()?)?),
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
                    Operation::Get(id, field)
                }
            }
            "edit" | "delete" | "restore" | "purge" => {
                let id = item_id(&args.positional()?)?;
                let token = args.require("--expected-revision")?;
                let (item, image) = token.split_once('@').ok_or(Code::InvalidInput)?;
                revision(item)?;
                check(image.len() == 64 && image.bytes().all(|b| b.is_ascii_hexdigit()))?;
                match verb.as_str() {
                    "edit" if stdin => Operation::Edit(id, token),
                    "delete" if args.flag("--yes") => Operation::Delete(id, token),
                    "restore" => Operation::Restore(id, token),
                    "purge" if args.flag("--yes") => Operation::Purge(id, token),
                    _ => return Err(Code::InvalidInput),
                }
            }
            "backup" => Operation::Backup(args.positional()?),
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
