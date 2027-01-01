//! `chain` command grammar, help, version and error rendering.
//!
//! A literal port of the Swift dispatcher's argument handling: the same
//! `Arguments` semantics (first occurrence, values may not start with `--`,
//! nothing left over) and the same call order per command, so error
//! precedence is unchanged. The host executes accepted commands against
//! native custody and authentication; nothing here reads stdin, files,
//! Keychain or the clock. `Stage` tells the host where Swift raised a
//! rejection (some arguments are only checked after the vault is opened).
use crate::authz::{self, Approval, Audience, Lifetime};
use crate::policy::valid_agent;
use crate::record::json::{encode_object, encode_string, Json};
use crate::record::validate::swift_int;
use crate::record::{
    csv, date, parse_category, text, uuid, validate_website, Code, Folder, Result,
    FOLDER_CATALOG_ID,
};

pub mod catalog;
pub mod help;
pub mod kdbx;
pub mod launcher;
use catalog::Edition;
pub const VERSION: &str = "0.5.0-beta.3\n";

/// Where the Swift dispatcher raises a grammar rejection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Global options, before storage configuration is used.
    Global,
    /// Commands handled before the vault is opened.
    Early,
    /// After the selected vault and its audit log are opened.
    Command,
}
impl Stage {
    pub fn name(self) -> &'static str {
        match self {
            Stage::Global => "global",
            Stage::Early => "early",
            Stage::Command => "command",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Plan {
    Help(help::Page),
    Version,
    /// An accepted command and its normalized values.
    Command {
        stage: Stage,
        path: String,
        json_errors: bool,
        vault: Option<String>,
        shortcut: Option<&'static str>,
        readable: bool,
    },
    /// A rejection the host raises at `stage`. `code` is the Swift error.
    Reject {
        stage: Stage,
        code: Code,
        json_errors: bool,
    },
}

/// Swift `Arguments`.
struct Args {
    values: Vec<String>,
}
impl Args {
    fn flag(&mut self, key: &str) -> bool {
        match self.values.iter().position(|v| text::same(v, key)) {
            Some(index) => {
                self.values.remove(index);
                true
            }
            None => false,
        }
    }
    fn option(&mut self, key: &str) -> Result<Option<String>> {
        let Some(index) = self.values.iter().position(|v| text::same(v, key)) else {
            return Ok(None);
        };
        if index + 1 >= self.values.len() || self.values[index + 1].starts_with("--") {
            return Err(Code::InvalidInput);
        }
        let value = self.values.remove(index + 1);
        self.values.remove(index);
        Ok(Some(value))
    }
    fn require(&mut self, key: &str) -> Result<String> {
        self.option(key)?.ok_or(Code::InvalidInput)
    }
    fn positional(&mut self) -> Result<String> {
        if self.values.is_empty() || self.values[0].starts_with("--") {
            return Err(Code::InvalidInput);
        }
        Ok(self.values.remove(0))
    }
    fn finish(&self) -> Result<()> {
        if self.values.is_empty() {
            Ok(())
        } else {
            Err(Code::InvalidInput)
        }
    }
}

fn check(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Code::InvalidInput)
    }
}
fn item_id(value: &str) -> Result<String> {
    let id = uuid(value)?;
    check(id != FOLDER_CATALOG_ID)?;
    Ok(id)
}

fn audit_query(args: &mut Args) -> Result<authz::AuditQuery> {
    let actor = args.option("--actor")?;
    let item_id = args.option("--item")?.map(|i| uuid(&i)).transpose()?;
    let outcome = args.option("--outcome")?;
    let since = args
        .option("--since")?
        .map(|d| date::parse(&d))
        .transpose()?;
    let until = args
        .option("--until")?
        .map(|d| date::parse(&d))
        .transpose()?;
    let limit = swift_int(&args.option("--limit")?.unwrap_or_else(|| "100".into()))
        .ok_or(Code::InvalidInput)?;
    check(outcome.as_ref().is_none_or_outcome())?;
    args.finish()?;
    let query = authz::AuditQuery {
        actor,
        item_id,
        outcome,
        since,
        until,
        limit,
    };
    query.validate()?;
    Ok(query)
}

#[cfg(windows)]
pub fn windows_audit(values: Vec<String>) -> Result<(authz::AuditQuery, bool)> {
    let mut args = Args { values };
    let details = args.flag("--details");
    Ok((audit_query(&mut args)?, details))
}

fn signing_name(value: &str) -> Result<()> {
    check(
        value.len() <= 48
            && value.starts_with(|c: char| c.is_ascii_alphanumeric())
            && value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
    )
}

fn gpg_location(args: &mut Args) -> Result<()> {
    if let Some(home) = args.option("--home")? {
        check(home.starts_with('/') && home.len() <= 4096 && !home.chars().any(char::is_control))?;
    }
    if let Some(provider) = args.option("--provider")? {
        check(matches!(
            provider.as_str(),
            "homebrew" | "macgpg" | "macports"
        ))?;
    }
    args.finish()
}

// Both owners inspect by default. A disclosure must select exactly one value.
enum Show {
    Inspect(String),
    Read(String, Option<String>),
}

fn show(args: &mut Args) -> Result<Show> {
    let id = item_id(&args.positional()?)?;
    let result = if args.flag("--reveal") {
        let field = args.option("--field")?;
        check(field.is_some() != args.flag("--totp") && field.as_deref().is_none_or(field_name))?;
        Show::Read(id, field)
    } else {
        Show::Inspect(id)
    };
    args.finish()?;
    Ok(result)
}

fn clip(args: &mut Args) -> Result<(String, Option<String>)> {
    let id = item_id(&args.positional()?)?;
    let field = args.option("--field")?;
    check(field.is_some() != args.flag("--totp") && field.as_deref().is_none_or(field_name))?;
    args.finish()?;
    Ok((id, field))
}

pub fn generate_credential(values: &[String]) -> Result<String> {
    let mut args = Args {
        values: values.to_vec(),
    };
    check(args.flag("--reveal"))?;
    let kind = args.option("--kind")?;
    let length = args.option("--length")?;
    let words = args.option("--words")?;
    let separator = args.option("--separator")?;
    let symbols = !args.flag("--no-symbols");
    let digits = !args.flag("--no-digits");
    args.finish()?;
    let size = |value: Option<&str>, default: &str| {
        swift_int(value.unwrap_or(default)).ok_or(Code::InvalidInput)
    };
    match kind.as_deref().unwrap_or("password") {
        "password" if words.is_none() && separator.is_none() => {
            crate::generate::password(size(length.as_deref(), "24")?, symbols, digits)
        }
        "pin" if words.is_none() && separator.is_none() && symbols && digits => {
            crate::generate::pin(size(length.as_deref(), "6")?)
        }
        "passphrase" if length.is_none() && symbols && digits => crate::generate::passphrase(
            size(words.as_deref(), "6")?,
            separator.as_deref().unwrap_or("-"),
        ),
        _ => Err(Code::InvalidInput),
    }
}
/// A record revision token: a UUID or `legacy-` and 64 hex digits.
fn revision(value: &str) -> Result<()> {
    let legacy = value
        .strip_prefix("legacy-")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    check(uuid(value).is_ok() || (legacy && text::character_count(value) == 71))
}
fn label(value: &str) -> Result<()> {
    check(!text::blank(value) && value.len() <= 256)
}
fn key_path(value: &str) -> Result<()> {
    let path = std::path::Path::new(value);
    check(
        path.is_absolute()
            && path.file_name().is_some()
            && !value.ends_with(std::path::is_separator)
            && value.len() <= 4096
            && !text::has_control(value),
    )
}
fn key_import(args: &mut Args) -> Result<(String, String)> {
    let path = args.positional()?;
    key_path(&path)?;
    let name = args.require("--label")?;
    label(&name)?;
    check(!text::has_control(&name))?;
    Ok((path, name))
}
fn key_output(args: &mut Args) -> Result<String> {
    let path = args.require("--output")?;
    key_path(&path)?;
    check(args.flag("--reveal"))?;
    Ok(path)
}
/// Swift `Double(String)`, including hexadecimal floats.
pub fn swift_double(value: &str) -> Option<f64> {
    if value.is_empty() || value.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let (sign, body) = match value.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, value.strip_prefix('+').unwrap_or(value)),
    };
    if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        let (mantissa, exponent) = match hex.find(['p', 'P']) {
            Some(i) => (&hex[..i], swift_int(&hex[i + 1..])?),
            None => (hex, 0),
        };
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        if (whole.is_empty() && fraction.is_empty())
            || !whole
                .chars()
                .chain(fraction.chars())
                .all(|c| c.is_ascii_hexdigit())
        {
            return None;
        }
        let mut number = 0.0f64;
        for c in whole.chars() {
            number = number * 16.0 + f64::from(c.to_digit(16)?);
        }
        let mut scale = 1.0 / 16.0;
        for c in fraction.chars() {
            number += f64::from(c.to_digit(16)?) * scale;
            scale /= 16.0;
        }
        return Some(sign * number * 2f64.powi(i32::try_from(exponent).ok()?));
    }
    if body.starts_with(['+', '-']) {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    if ["inf", "infinity"].contains(&lower.as_str()) {
        return Some(sign * f64::INFINITY);
    }
    if lower == "nan" {
        return Some(f64::NAN);
    }
    let digits_ok = body
        .bytes()
        .all(|b| b.is_ascii_digit() || b".eE+-".contains(&b))
        && body.bytes().any(|b| b.is_ascii_digit());
    if !digits_ok {
        return None;
    }
    body.parse::<f64>().ok().map(|v| sign * v)
}

#[cfg(windows)]
pub struct WindowsAgent {
    pub selector: String,
    verb: String,
    args: Args,
}

#[cfg(windows)]
impl WindowsAgent {
    pub fn parse(values: Vec<String>) -> Result<Self> {
        let mut args = Args { values };
        let verb = args.positional()?;
        let selector = args.require("--db")?;
        Ok(Self {
            selector,
            verb,
            args,
        })
    }

    /// Aliases are resolved by the host. Bind the URI to the registered UUID.
    pub fn preview(mut self, id: &str) -> Result<AgentPreview> {
        let prefix = format!("chain://db/{}/", uuid(id)?.to_ascii_lowercase());
        let preview = agent_preview(&mut self.args, &self.verb, &prefix)?;
        self.args.finish()?;
        Ok(preview)
    }
}

pub enum AgentPreview {
    Config {
        name: String,
        client: String,
        no_prompt: bool,
    },
    Reference {
        uri: String,
        item: String,
        field: String,
    },
}

fn agent_preview(args: &mut Args, verb: &str, scope: &str) -> Result<AgentPreview> {
    let (item, field) = match verb {
        "config" => {
            let name = args.require("--agent")?;
            check(valid_agent(name.as_bytes()))?;
            let client = args.require("--client")?;
            launcher::Client::parse(&client)?;
            return Ok(AgentPreview::Config {
                name,
                client,
                no_prompt: args.flag("--no-prompt"),
            });
        }
        "reference" => (item_id(&args.positional()?)?, args.require("--field")?),
        "resolve" => {
            let uri = args.positional()?;
            let (id, field) = uri
                .strip_prefix(scope)
                .and_then(|s| s.split_once('/'))
                .ok_or(Code::InvalidInput)?;
            (item_id(id)?, field.to_owned())
        }
        _ => return Err(Code::InvalidInput),
    };
    check(
        (1..=64).contains(&field.len())
            && !matches!(field.as_str(), "." | "..")
            && field
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
    )?;
    let item = item.to_ascii_lowercase();
    Ok(AgentPreview::Reference {
        uri: format!("{scope}{item}/{field}"),
        item,
        field,
    })
}

fn agent(args: &mut Args, vault: Option<&str>) -> Result<Stage> {
    let verb = args.positional()?;
    let db = args.option("--db")?.map(|s| uuid(&s)).transpose()?;
    if verb == "access" {
        let action = args.positional()?;
        let device = args.flag("--device");
        check(match (device, vault, db) {
            (true, None, None) => matches!(action.as_str(), "status" | "pause" | "resume"),
            (false, Some(_), None) | (false, None, Some(_)) => {
                matches!(action.as_str(), "status" | "enable" | "disable")
            }
            _ => false,
        })?;
        args.finish()?;
        return Ok(Stage::Early);
    }
    let scope = match (vault, db.as_deref()) {
        (Some(id), None) => format!("chain://keychain/{}/", id.to_ascii_lowercase()),
        (None, Some(id)) => format!("chain://db/{}/", id.to_ascii_lowercase()),
        (None, None) if verb == "instructions" => {
            args.finish()?;
            return Ok(Stage::Early);
        }
        _ => return Err(Code::InvalidInput),
    };
    if verb == "monitor" {
        check(vault.is_some() && valid_agent(args.require("--agent")?.as_bytes()))?;
        args.flag("--details");
        if let Some(limit) = args.option("--limit")? {
            check(limit.parse::<u32>().is_ok_and(|n| (1..=100).contains(&n)))?;
        }
    } else {
        agent_preview(args, &verb, &scope)?;
    }
    args.finish()?;
    Ok(Stage::Early)
}

/// Grammar for one command after global options; mirrors the Swift `switch`.
fn command(name: &str, args: &mut Args) -> Result<Stage> {
    match name {
        "capabilities" => {
            args.flag("--json");
            args.finish()?;
            return Ok(Stage::Early);
        }
        "engine" => {
            check(args.positional()? == "self-test")?;
            args.flag("--require-rust");
            args.finish()?;
            return Ok(Stage::Early);
        }
        "doctor" | "demo" => {
            args.finish()?;
            return Ok(Stage::Early);
        }
        "clipboard-lease" => {
            check(args.flag("--stdio"))?;
            args.finish()?;
            return Ok(Stage::Early);
        }
        "tui" => {
            let demo = args.flag("--demo");
            let file = args.option("--kdbx")?;
            check(!demo || file.is_none())?;
            args.finish()?;
            return Ok(Stage::Early);
        }
        _ => {}
    }
    match name {
        "wifi" => match args.positional()?.as_str() {
            "add" => {
                for key in ["--label", "--ssid", "--authentication"] {
                    args.require(key)?;
                }
                args.flag("--hidden");
                check(args.flag("--stdin"))?;
                args.finish()?;
            }
            "list" => args.finish()?,
            "qr" => {
                uuid(&args.positional()?)?;
                let path = args.require("--output")?;
                check(args.flag("--reveal") && !path.is_empty() && !path.contains('\0'))?;
                args.finish()?;
            }
            _ => return Err(Code::InvalidInput),
        },
        "recovery-code" => match args.positional()?.as_str() {
            "add" => {
                args.require("--label")?;
                args.option("--service")?;
                args.option("--account")?;
                check(args.flag("--stdin"))?;
                args.finish()?;
            }
            "list" => args.finish()?,
            "use" => {
                uuid(&args.positional()?)?;
                args.option("--expected-revision")?;
                check(args.flag("--yes") && args.flag("--reveal"))?;
                args.finish()?;
            }
            _ => return Err(Code::InvalidInput),
        },
        "archive" => {
            let action = args.positional()?;
            if action != "list" {
                check(matches!(action.as_str(), "move" | "restore") && args.flag("--yes"))?;
                item_id(&args.positional()?)?;
                revision(&args.require("--expected-revision")?)?;
            }
            args.finish()?;
        }
        "trash" => {
            let action = args.positional()?;
            if action == "list" {
                args.flag("--summaries");
            } else {
                check(["inspect", "restore", "purge"].contains(&action.as_str()))?;
                item_id(&args.positional()?)?;
                if let Some(expected) = args.option("--expected-revision")? {
                    revision(&expected)?;
                }
                if action != "inspect" {
                    check(args.flag("--yes"))?;
                }
            }
            args.finish()?;
        }
        "search" => {
            let query = args.positional()?;
            let category = args.option("--category")?;
            check(!text::blank(&query) && query.len() <= 256 && !text::has_control(&query))?;
            check(category.is_none_or_valid())?;
            args.finish()?;
        }
        "favorite" => {
            let action = args.positional()?;
            if action != "list" {
                check(["get", "add", "rm", "delete", "remove"].contains(&action.as_str()))?;
                item_id(&args.positional()?)?;
                if action != "get" {
                    revision(&args.require("--expected-revision")?)?;
                }
            }
            args.finish()?;
        }
        "group" | "project" | "folder" => {
            let folder = |name: String| Folder {
                id: "00000000-0000-0000-0000-000000000000".into(),
                name,
                symbol: "folder.fill".into(),
                color: "graphite".into(),
            };
            match args.positional()?.as_str() {
                "list" => {}
                "create" => folder(args.require("--name")?).validate()?,
                "rename" => {
                    item_id(&args.positional()?)?;
                    folder(args.require("--name")?).validate()?;
                    revision(&args.require("--expected-revision")?)?;
                }
                "delete" | "rm" | "remove" => {
                    item_id(&args.positional()?)?;
                    check(args.flag("--yes"))?;
                    revision(&args.require("--expected-revision")?)?;
                }
                "assign" => {
                    item_id(&args.positional()?)?;
                    let clear = args.flag("--clear");
                    let raw = args.option(&format!("--{name}"))?;
                    check(clear != raw.is_some())?;
                    if let Some(raw) = raw {
                        item_id(&raw)?;
                    }
                    revision(&args.require("--expected-revision")?)?;
                }
                "repair" => {
                    check(args.flag("--yes"))?;
                    revision(&args.require("--expected-revision")?)?;
                    item_id(&args.require("--preserve-as")?)?;
                }
                _ => return Err(Code::InvalidInput),
            }
            args.finish()?;
        }
        "serve" => {
            check(args.flag("--stdio"))?;
            args.flag("--exit-on-lock");
            args.flag("--mac-password");
            args.finish()?;
        }
        "pass" => {
            let verb = args.positional()?;
            match verb.as_str() {
                "adopt" => check(args.flag("--stdin"))?,
                "config" => check(matches!(
                    args.require("--client")?.as_str(),
                    "hermes" | "opencode"
                ))?,
                "mcp" => {}
                _ => return Err(Code::InvalidInput),
            }
            if verb != "adopt" {
                item_id(&args.require("--item")?)?;
                check(valid_agent(args.require("--agent")?.as_bytes()))?;
            }
            let target = args.require("--target")?;
            let op = args.require("--operation")?;
            if verb == "adopt" {
                check(matches!(
                    op.as_str(),
                    "vercel-project" | "neon-project" | "gcp-project"
                ))?;
            }
            check(!target.is_empty() && target.len() <= 96)?;
            check(match op.as_str() {
                "aws-identity" => target
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)),
                "https-basic" => {
                    target.contains('.')
                        && target.split('.').all(|label| {
                            !label.is_empty()
                                && label.len() <= 63
                                && !label.starts_with('-')
                                && !label.ends_with('-')
                                && label.bytes().all(|c| {
                                    c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'
                                })
                        })
                        && target.rsplit('.').next().is_some_and(|tld| {
                            tld.len() >= 2 && tld.bytes().all(|c| c.is_ascii_lowercase())
                        })
                }
                "vercel-project" | "neon-project" => {
                    valid_agent(target.as_bytes()) && !target.contains('.')
                }
                "gcp-project" => target.len() <= 20 && target.bytes().all(|c| c.is_ascii_digit()),
                _ => false,
            })?;
            args.finish()?;
        }
        "git" => {
            match args.positional()?.as_str() {
                "commit" => {
                    signing_name(&args.require("--key")?)?;
                    check(crate::mcp::commit_subject(&args.require("-m")?))?;
                }
                "mcp" => {
                    item_id(&args.require("--key")?)?;
                    check(valid_agent(args.require("--agent")?.as_bytes()))?;
                    let repo = args.require("--repo")?;
                    check(
                        repo.starts_with('/')
                            && repo.len() <= 4096
                            && !repo.chars().any(char::is_control),
                    )?;
                }
                _ => return Err(Code::InvalidInput),
            }
            args.finish()?;
        }
        "key"
            if args.values.first().is_some_and(|action| {
                matches!(
                    action.as_str(),
                    "discover" | "link" | "list" | "refresh-label" | "import" | "export"
                )
            }) =>
        {
            match args.positional()?.as_str() {
                "discover" => gpg_location(args)?,
                "import" => {
                    key_import(args)?;
                    args.finish()?;
                }
                "export" => {
                    item_id(&args.positional()?)?;
                    revision(&args.require("--expected-revision")?)?;
                    key_output(args)?;
                    args.finish()?;
                }
                "link" => {
                    signing_name(&args.positional()?)?;
                    let fp = args.require("--fingerprint")?;
                    check(
                        matches!(fp.len(), 40 | 64) && fp.bytes().all(|c| c.is_ascii_hexdigit()),
                    )?;
                    gpg_location(args)?;
                }
                "list" => {
                    args.flag("--files");
                    args.finish()?;
                }
                "refresh-label" => {
                    item_id(&args.positional()?)?;
                    revision(&args.require("--expected-revision")?)?;
                    args.finish()?;
                }
                _ => return Err(Code::InvalidInput),
            }
        }
        "key" => {
            let verb = args.positional()?;
            uuid(&args.positional()?)?;
            if verb == "aws-process" {
                let profile = args.require("--profile")?;
                check(
                    !profile.is_empty()
                        && profile.len() <= 128
                        && profile
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)),
                )?;
            } else {
                check(verb == "ssh-add")?;
            }
            if let Some(file) = args.option("--file")? {
                check(
                    file.starts_with('/')
                        && file.to_ascii_lowercase().ends_with(".kdbx")
                        && !file.contains('\0'),
                )?;
            }
            args.finish()?;
        }
        "attachment" => {
            let verb = args.positional()?;
            if verb == "import" {
                let path = args.positional()?;
                check(!path.is_empty() && !path.contains('\0'))?;
                label(&args.require("--label")?)?;
            } else {
                check(matches!(verb.as_str(), "export" | "read"))?;
                uuid(&args.positional()?)?;
                let field = args.require("--field")?;
                if verb == "export" {
                    let path = args.require("--output")?;
                    check(!path.is_empty() && !path.contains('\0'))?;
                }
                check(args.flag("--reveal") && !field.is_empty())?;
            }
            args.finish()?;
        }
        "export" => {
            check(args.flag("--json") && args.flag("--reveal"))?;
            let path = args.require("--output")?;
            check(!path.is_empty() && !path.contains('\0') && !path.ends_with('/'))?;
            let format = args
                .option("--format")?
                .unwrap_or_else(|| "snapshot-json".into());
            check(["snapshot-json", "chain-json"].contains(&format.as_str()))?;
            args.finish()?;
        }
        "import" => {
            let format = args.positional()?;
            check(format == "chain-json" || csv::Format::parse(&format).is_some())?;
            let path = args.option("--file")?;
            let stdin = args.flag("--stdin");
            check(path.is_some() != stdin)?;
            args.flag("--apply");
            args.finish()?;
        }
        "backup" => {
            args.require("--output")?;
            args.flag("--password-stdin");
            args.finish()?;
        }
        "restore" => {
            args.require("--file")?;
            args.flag("--apply");
            args.flag("--password-stdin");
            args.finish()?;
        }
        "setup" => {
            args.option("--name")?;
            let login = args.option("--login")?;
            let website = args.option("--url")?;
            args.finish()?;
            check(login.is_some() || website.is_none())?;
            if let Some(website) = website {
                validate_website(&website)?;
            }
            if let Some(login) = login {
                label(&login)?;
            }
        }
        "login" => match args.positional()?.as_str() {
            "add" => {
                let name = args.require("--label")?;
                args.option("--url")?;
                args.flag("--stdin-json");
                args.finish()?;
                label(&name)?;
            }
            "list" => args.finish()?,
            "verify" => {
                uuid(&args.positional()?)?;
                args.finish()?;
            }
            _ => return Err(Code::InvalidInput),
        },
        "vault" => {
            match args.positional()?.as_str() {
                "init" => {
                    args.option("--name")?;
                }
                "list" | "status" | "drive-folder" => {}
                "create" | "rename" => {
                    args.require("--name")?;
                }
                "alias" => {
                    args.require("--name")?;
                    if let Some(db) = args.option("--db")? {
                        uuid(&db)?;
                    }
                }
                "delete" => check(args.flag("--yes"))?,
                _ => return Err(Code::InvalidInput),
            }
            args.finish()?;
        }
        "secret" => match args.positional()?.as_str() {
            "list" => {
                let codes = args.flag("--codes");
                let query = args.option("--search")?;
                let category = args.option("--category")?;
                check(!codes || category.is_none())?;
                check(category.is_none_or_valid() && query.as_ref().map_or(0, |q| q.len()) <= 256)?;
                args.finish()?;
            }
            "add" => {
                args.require("--label")?;
                parse_category(&args.require("--category")?)?;
                check(args.flag("--stdin"))?;
                args.option("--field")?;
                args.finish()?;
            }
            "get" => {
                uuid(&args.positional()?)?;
                args.require("--field")?;
                check(args.flag("--reveal"))?;
                args.finish()?;
            }
            "update" => {
                uuid(&args.positional()?)?;
                args.require("--field")?;
                args.option("--label")?;
                if let Some(expected) = args.option("--expected-revision")? {
                    revision(&expected)?;
                }
                check(args.flag("--stdin"))?;
                args.finish()?;
            }
            "totp" => {
                uuid(&args.positional()?)?;
                args.finish()?;
            }
            "delete" => {
                uuid(&args.positional()?)?;
                check(args.flag("--yes"))?;
                args.flag("--permanent");
                args.finish()?;
            }
            _ => return Err(Code::InvalidInput),
        },
        "grant" => match args.positional()?.as_str() {
            "add" | "preview" => {
                let any_agent = args.flag("--any-agent");
                let agent = args.option("--agent")?;
                check(if any_agent {
                    agent.is_none()
                } else {
                    agent.is_some()
                })?;
                // Swift `split(separator:)` omits empty pieces.
                let ids = args
                    .require("--items")?
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(uuid)
                    .collect::<Result<Vec<_>>>()?;
                let fields: Vec<String> = args
                    .require("--fields")?
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                let standing = args.flag("--until-revoked");
                let extended = args.flag("--long-lived");
                let on_use = args.flag("--approve-on-use");
                let ttl = args.option("--ttl")?;
                check(!(standing && extended))?;
                const NOW: f64 = 1_767_323_045.0;
                let expires = if standing {
                    check(ttl.is_none())?;
                    None
                } else {
                    let seconds = ttl
                        .as_deref()
                        .and_then(swift_double)
                        .filter(|s| s.is_finite())
                        .ok_or(Code::InvalidInput)?;
                    Some(NOW + seconds)
                };
                authz::Grant::new(
                    "00000000-0000-4000-8000-000000000000",
                    agent.as_deref(),
                    if any_agent {
                        Audience::AnyAgent
                    } else {
                        Audience::Exact
                    },
                    if standing {
                        Lifetime::UntilRevoked
                    } else if extended {
                        Lifetime::Extended
                    } else {
                        Lifetime::Temporary
                    },
                    if on_use {
                        Approval::OnUse
                    } else {
                        Approval::Automatic
                    },
                    ids,
                    fields,
                    expires,
                    NOW,
                )?;
                args.finish()?;
            }
            "list" => {
                let agent = args.option("--agent")?;
                check(agent.as_ref().is_none_or_agent())?;
                args.finish()?;
            }
            "revoke-agent" => {
                let agent = args.require("--agent")?;
                let expected = args.option("--expected-revision")?;
                let apply = args.flag("--yes");
                let shared = args.flag("--include-any-agent");
                let hex = expected.as_ref().is_none_or(|r| {
                    text::character_count(r) == 64
                        && r.len() == 64
                        && r.bytes().all(|b| b.is_ascii_hexdigit())
                });
                check(
                    valid_agent(agent.as_bytes())
                        && apply == expected.is_some()
                        && (apply || !shared)
                        && hex,
                )?;
                args.finish()?;
            }
            "revoke" => {
                uuid(&args.positional()?)?;
                args.finish()?;
            }
            _ => return Err(Code::InvalidInput),
        },
        "record" => {
            let operation = args.positional()?;
            match operation.as_str() {
                "add" | "replace" => {
                    if operation == "replace" {
                        uuid(&args.positional()?)?;
                    } else if let Some(id) = args.option("--id")? {
                        uuid(&id)?;
                    }
                    let expected = args.option("--expected-revision")?;
                    let category = args.flag("--allow-category-change");
                    let storage = args.flag("--allow-storage-policy-change");
                    check(operation == "replace" || (expected.is_none() && !category && !storage))?;
                    let duplicate = args.flag("--allow-duplicate");
                    check(args.flag("--stdin-json") && (operation == "add" || !duplicate))?;
                    args.finish()?;
                }
                "get" => {
                    uuid(&args.positional()?)?;
                    check(args.flag("--reveal"))?;
                    args.finish()?;
                }
                "inspect" => {
                    uuid(&args.positional()?)?;
                    args.finish()?;
                }
                _ => return Err(Code::InvalidInput),
            }
        }
        "security" => {
            check(args.positional()? == "check")?;
            args.flag("--breaches");
            args.finish()?;
        }
        "clip" => {
            clip(args)?;
        }
        "generate" => {
            // Kind/length validation happens inside the audited operation.
            check(args.flag("--reveal"))?;
            for key in ["--kind", "--length", "--words", "--separator"] {
                args.option(key)?;
            }
            args.flag("--no-symbols");
            args.flag("--no-digits");
            args.finish()?;
        }
        "totp" => match args.positional()?.as_str() {
            "import" => {
                let stdin = args.flag("--stdin");
                let image = args.option("--qr-file")?;
                check(stdin != image.is_some())?;
                args.require("--label")?;
                if let Some(login) = args.option("--login")? {
                    uuid(&login)?;
                }
                args.finish()?;
            }
            "link" => {
                uuid(&args.positional()?)?;
                uuid(&args.require("--login")?)?;
                args.finish()?;
            }
            "unlink" => {
                uuid(&args.positional()?)?;
                args.finish()?;
            }
            _ => return Err(Code::InvalidInput),
        },
        "audit" => {
            if args.values.first().is_some_and(|v| v == "capacity") {
                args.positional()?;
                if let Some(mib) = args.option("--increase-mib")? {
                    check(matches!(mib.as_str(), "1024" | "2048" | "4096" | "8192"))?;
                }
                args.finish()?;
                return Ok(Stage::Command);
            }
            if args.values == ["verify"] || args.values == ["rotate"] {
                return Ok(Stage::Command);
            }
            audit_query(args)?;
        }
        "mcp" => {
            let agent = args.require("--agent")?;
            args.flag("--no-prompt");
            let database = args.option("--db")?;
            let legacy = args.option("--kdbx-vault")?;
            check(database.is_none() || legacy.is_none())?;
            if let Some(id) = database.or(legacy) {
                uuid(&id)?;
                check(valid_agent(agent.as_bytes()))?;
            }
            args.finish()?;
        }
        "files" => match args.positional()?.as_str() {
            "list" => args.finish()?,
            "add" => {
                args.positional()?;
                args.require("--label")?;
                check(args.flag("--stdin"))?;
                args.finish()?;
            }
            "mounters" => {
                let engine = args.require("--engine")?;
                args.finish()?;
                check(engine.starts_with('/'))?;
            }
            "inspect" => {
                args.positional()?;
                args.finish()?;
            }
            "unlock" => {
                uuid(&args.positional()?)?;
                let engine = args.require("--engine")?;
                let mount = args.option("--mount")?;
                let mounter = args.require("--mounter")?;
                check(engine.starts_with('/'))?;
                if mounter == "org.cryptomator.frontend.webdav.mount.FallbackMounter" {
                    check(mount.is_none())?;
                } else {
                    check(mount.is_some_and(|path| path.starts_with('/')))?;
                }
                args.finish()?;
            }
            _ => return Err(Code::InvalidInput),
        },
        _ => return Err(Code::InvalidInput),
    }
    Ok(Stage::Command)
}

trait OptionalChecks {
    fn is_none_or_valid(&self) -> bool;
    fn is_none_or_agent(&self) -> bool;
    fn is_none_or_outcome(&self) -> bool;
}
impl OptionalChecks for Option<String> {
    fn is_none_or_valid(&self) -> bool {
        self.as_deref().is_none_or(|c| parse_category(c).is_ok())
    }
    fn is_none_or_agent(&self) -> bool {
        self.as_deref().is_none_or(|a| valid_agent(a.as_bytes()))
    }
    fn is_none_or_outcome(&self) -> bool {
        self.as_deref()
            .is_none_or(|o| ["started", "succeeded", "denied", "failed"].contains(&o))
    }
}
impl OptionalChecks for Option<&String> {
    fn is_none_or_valid(&self) -> bool {
        self.is_none_or(|c| parse_category(c).is_ok())
    }
    fn is_none_or_agent(&self) -> bool {
        self.is_none_or(|a| valid_agent(a.as_bytes()))
    }
    fn is_none_or_outcome(&self) -> bool {
        self.is_none_or(|o| ["started", "succeeded", "denied", "failed"].contains(&o.as_str()))
    }
}

/// Plan an invocation (`CommandLine.arguments` without the executable).
pub fn plan(argv: &[String]) -> Plan {
    plan_for(argv, false)
}

fn plan_for(argv: &[String], interactive: bool) -> Plan {
    let mut args = Args {
        values: argv.to_vec(),
    };
    let json_errors = argv.iter().any(|a| a == "--json-errors");
    args.flag("--json-errors");
    if args.values == ["--version"] || args.values == ["-V"] {
        return Plan::Version;
    }
    let reject = |stage, code| Plan::Reject {
        stage,
        code,
        json_errors,
    };
    if args
        .values
        .iter()
        .any(|v| v == "--namespace" || v == "--access-group")
    {
        return reject(Stage::Global, Code::InvalidInput);
    }
    if let Some(file) = kdbx::file_args(&args.values) {
        let discovery = args
            .values
            .iter()
            .any(|s| matches!(s.as_str(), "-h" | "--help"))
            || interactive
                && (args.values.len() == 1
                    || args.values.len() == 2 && Edition::Mac.is_group(&args.values.join(" ")));
        if !discovery {
            if json_errors || kdbx::Request::parse(&file).is_err() {
                return reject(Stage::Early, Code::InvalidInput);
            }
            return Plan::Command {
                stage: Stage::Early,
                path: "db".into(),
                json_errors,
                vault: None,
                shortcut: None,
                readable: false,
            };
        }
        if args.values[0] == "--vault" {
            return match Edition::Mac.help(&args.values, interactive) {
                Ok(Some(page)) => Plan::Help(page),
                _ => reject(Stage::Global, Code::InvalidInput),
            };
        }
    }
    let vault = match args
        .option("--vault")
        .and_then(|v| v.map(|v| uuid(&v)).transpose())
    {
        Ok(v) => v,
        Err(code) => return reject(Stage::Global, code),
    };
    match Edition::Mac.help(&args.values, interactive && !json_errors) {
        Ok(Some(page)) => return Plan::Help(page),
        Err(code) => return reject(Stage::Global, code),
        Ok(None) => {}
    }
    let mut name = if args.values.is_empty() {
        "tui".to_owned()
    } else {
        match args.positional() {
            Ok(n) => n,
            Err(code) => return reject(Stage::Global, code),
        }
    };
    if name == "agent" {
        return match agent(&mut args, vault.as_deref()) {
            Ok(stage) => Plan::Command {
                stage,
                path: name,
                json_errors,
                vault,
                shortcut: None,
                readable: false,
            },
            Err(code) => reject(Stage::Early, code),
        };
    }
    if name == "show" {
        let (path, route) = match show(&mut args) {
            Ok(Show::Inspect(_)) => ("record", "record inspect"),
            Ok(Show::Read(_, Some(_))) => ("secret", "secret get"),
            Ok(Show::Read(_, None)) => ("secret", "secret totp"),
            Err(code) => return reject(Stage::Early, code),
        };
        return Plan::Command {
            stage: Stage::Command,
            path: path.into(),
            json_errors,
            vault,
            shortcut: Some(route),
            readable: false,
        };
    }
    let entry = Edition::Mac.find(&name);
    let shortcut = if name == "edit" && args.values.iter().any(|s| s == "--field") {
        Some("secret update")
    } else if name == "delete" {
        Some("item delete")
    } else {
        entry.filter(|c| c.shortcut == Some(&name)).map(|c| c.name)
    };
    if let Some((noun, verb)) = shortcut.and_then(|path| path.split_once(' ')) {
        name = noun.to_owned();
        args.values.insert(0, verb.to_owned());
    }
    // Only metadata and diagnostics opt into a human display. In particular,
    // --json on export is part of the required disclosure syntax.
    // Keep the legacy file-vault listing's JSON flag working off-catalog.
    let readable = (name == "files" && args.values.first().is_some_and(|s| s == "list")) || entry
        .or_else(|| {
            let action = args.values.first()?;
            if name.len() > 64 || action.len() > 64 {
                return None;
            }
            Edition::Mac.find(&format!("{name} {action}"))
        })
        .is_some_and(|c| c.readable);
    if readable {
        args.flag("--json");
    }
    if name == "item" {
        let verb = match args.positional() {
            Ok(v) => v,
            Err(code) => return reject(Stage::Early, code),
        };
        let route = match verb.as_str() {
            "list" => ("secret", "list"),
            "get" => ("secret", "get"),
            "delete" => ("secret", "delete"),
            "create" => ("record", "add"),
            "edit" => ("record", "replace"),
            "inspect" => ("record", "inspect"),
            _ => return reject(Stage::Early, Code::InvalidInput),
        };
        name = route.0.to_owned();
        args.values.insert(0, route.1.to_owned());
    }
    let valid_store = match (name.as_str(), args.values.first().map(String::as_str)) {
        ("vault", Some("alias")) => vault.is_some() != args.values.iter().any(|v| v == "--db"),
        ("key", Some("discover")) => vault.is_none(),
        ("key", Some("link" | "list" | "refresh-label" | "import" | "export"))
        | ("git" | "pass", _) => vault.is_some(),
        ("key", _) => vault.is_some() != args.values.iter().any(|v| v == "--file"),
        _ => true,
    };
    if !valid_store {
        return reject(Stage::Command, Code::InvalidInput);
    }
    let early = [
        "capabilities",
        "engine",
        "doctor",
        "demo",
        "clipboard-lease",
        "tui",
    ]
    .contains(&name.as_str());
    match command(&name, &mut args) {
        Ok(stage) => Plan::Command {
            stage,
            path: name,
            json_errors,
            vault,
            shortcut,
            readable,
        },
        Err(code) => {
            let stage = if early { Stage::Early } else { Stage::Command };
            reject(stage, code)
        }
    }
}

/// A reportable field name: an ASCII identifier of at most 64 bytes
/// (`CredentialFieldDiagnosis.publicName`), so no value text can pass.
pub fn field_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() <= 64
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Human messages for `MachineError` (`--json-errors`).
fn machine_message(code: &str) -> String {
    match code {
        "authenticationRequired" => "Unlock the owner session using native authentication.".into(),
        "conflict" => {
            "The record changed or conflicts with existing data. Refresh before retrying.".into()
        }
        "rateLimited" => "Too many requests or approval prompts. Wait before retrying.".into(),
        "syncUnavailable" => {
            "The configured Keychain group requires an entitled signed host.".into()
        }
        "auditFailure" | "storageFailure" => {
            "The operation could not be verified. Inspect its ID before retrying a write.".into()
        }
        "localCustodyUnsupported" => {
            "Local-only credential custody is not supported by this backend.".into()
        }
        "vaultNotInitialized" => "Initialize the selected vault first.".into(),
        "invalidInput" => "Check the arguments and input format with chain help COMMAND.".into(),
        "notFound" => "Check the selected vault, item ID and source location.".into(),
        "denied" => "Access denied. Ask the owner to check permissions and approval.".into(),
        "expired" => "The request expired. Ask the owner to review access again.".into(),
        "unsupported" => "Check chain capabilities and the selected vault type.".into(),
        "dependencyMissing" => {
            "Check that the required program is installed and accessible.".into()
        }
        "terminalRequired" => "Run this command in an interactive terminal.".into(),
        "cancelled" => "Cancelled. Check the current state before starting again.".into(),
        "confirmationMismatch" => "Review the action and confirm it exactly as requested.".into(),
        _ => "Run chain doctor and check whether the operation finished before retrying.".into(),
    }
}

/// The JSON error line: `{"error": MachineError}`. `code` is the Swift
/// `MachineError` kind; progress values are canonical metadata JSON when present.
/// `field` names a rejected input field (never its value) and is emitted only
/// for `invalidInput` when it is a plain identifier. `may_have_committed` is the
/// host's own answer when it knows; otherwise the code decides conservatively.
pub fn json_error(
    code: &str,
    import_progress: Option<&Json>,
    restore_progress: Option<&Json>,
    field: Option<&str>,
    invalid_rows: Option<&[i64]>,
    may_have_committed: Option<bool>,
) -> String {
    let code = if crate::mcp::ERROR_CODES.contains(&code) {
        code
    } else {
        "processFailed"
    };
    let committed = may_have_committed.unwrap_or(
        import_progress.is_some()
            || restore_progress.is_some()
            || ["auditFailure", "storageFailure", "processFailed"].contains(&code),
    );
    let mut members = vec![
        ("code".into(), encode_string(code)),
        ("message".into(), encode_string(&machine_message(code))),
        ("mayHaveCommitted".into(), committed.to_string()),
    ];
    for (key, progress) in [
        ("importProgress", import_progress),
        ("restoreProgress", restore_progress),
    ] {
        if let Some(progress) = progress {
            let encoded = crate::record::Value::decode(progress)
                .map(|v| v.encode())
                .unwrap_or_else(|_| "null".into());
            members.push((key.into(), encoded));
        }
    }
    if let Some(field) = field.filter(|f| code == "invalidInput" && field_name(f)) {
        members.push(("field".into(), encode_string(field)));
    }
    // Row numbers only (2 is the first row after the header), within the import's row bound.
    if let Some(rows) = import_rows(invalid_rows).filter(|_| code == "invalidInput") {
        let rows: Vec<String> = rows.iter().map(i64::to_string).collect();
        members.push(("invalidRows".into(), format!("[{}]", rows.join(","))));
    }
    format!(
        "{}\n",
        encode_object(vec![("error".into(), encode_object(members))])
    )
}

/// The human error line written to stderr. `code` is a `ChainError` raw value
/// or `operationFailed` for any other error; nothing else is interpolated.
/// Valid import row numbers only (2 is the first row after the header).
fn import_rows(rows: Option<&[i64]>) -> Option<&[i64]> {
    rows.filter(|rows| {
        !rows.is_empty()
            && rows.len() <= 10_000
            && rows.iter().all(|row| (2..=10_001).contains(row))
    })
}

/// The human error line when the host knows whether a write may have happened.
/// Only an audit that never opened changes the wording: nothing was attempted.
pub fn human_error_known(
    code: &str,
    sync_message: &str,
    invalid_rows: Option<&[i64]>,
    may_have_committed: Option<bool>,
) -> String {
    if code == "auditFailure" && may_have_committed == Some(false) {
        return "chain: auditFailure; the audit could not be opened, so nothing was changed. Run chain doctor before retrying.\n".into();
    }
    human_error(code, sync_message, invalid_rows)
}

pub fn human_error(code: &str, sync_message: &str, invalid_rows: Option<&[i64]>) -> String {
    let code = if crate::mcp::ERROR_CODES.contains(&code) {
        code
    } else {
        "operationFailed"
    };
    let suffix = match code {
        "localCustodyUnsupported" => "; this operation requires a device-only key and cannot meet the sync policy".to_owned(),
        "syncUnavailable" => format!("; {sync_message}. No local-only fallback was used"),
        "vaultNotInitialized" => "; run chain setup first".into(),
        "terminalRequired" => "; run in an interactive terminal, or use --stdin-json for login add".into(),
        "confirmationMismatch" => "; confirmation is missing or did not match; review the requested action".into(),
        "cancelled" => "; operation cancelled; inspect status before retrying".into(),
        "authenticationRequired" => "; approve the macOS authentication prompt in an interactive desktop session".into(),
        "storageFailure" => "; Keychain operation failed; inspect saved item metadata before retrying. Keep environment recovery staging.".into(),
        "auditFailure" => "; audit could not be completed; a write may have succeeded. Inspect saved item metadata before retrying.".into(),
        "invalidInput" => match import_rows(invalid_rows) {
            Some(rows) => {
                let shown: Vec<String> = rows.iter().take(20).map(i64::to_string).collect();
                let more = if rows.len() > 20 {
                    format!(" and {} more", rows.len() - 20)
                } else {
                    String::new()
                };
                let noun = if rows.len() == 1 { "row" } else { "rows" };
                format!(
                    "; fix or remove {noun} {}{more} in the export, then import again. Nothing was imported.",
                    shown.join(", ")
                )
            }
            None => format!("; {}", machine_message(code)),
        },
        _ => format!("; {}", machine_message(code)),
    };
    format!("chain: {code}{suffix}\n")
}

/// Native ABI (operations 60–62).
pub mod abi {
    use super::*;
    use crate::record::json;

    pub const OP_PLAN: u32 = 60;
    pub const OP_JSON_ERROR: u32 = 61;
    pub const OP_HUMAN_ERROR: u32 = 62;

    fn rows(value: Option<&json::Json>) -> Option<Vec<i64>> {
        let rows = value?.array().ok()?;
        rows.iter().map(|row| row.int().ok()).collect()
    }

    pub fn run(operation: u32, input: &[u8]) -> Result<Option<String>> {
        let request = json::parse(input)?;
        Ok(Some(match operation {
            OP_PLAN => {
                let argv = request
                    .get("argv")
                    .ok_or(Code::InvalidInput)?
                    .array()?
                    .iter()
                    .map(|a| Ok(a.str()?.to_owned()))
                    .collect::<Result<Vec<_>>>()?;
                let interactive = matches!(request.get("interactive"), Some(Json::Bool(true)));
                match plan_for(&argv, interactive) {
                    Plan::Help(page) if page.view == help::View::Menu => {
                        encode_object(vec![("kind".into(), encode_string("menu"))])
                    }
                    Plan::Help(page) => encode_object(vec![
                        ("kind".into(), encode_string("help")),
                        (
                            "text".into(),
                            encode_string(
                                &Edition::Mac.render(
                                    &page,
                                    request
                                        .get("columns")
                                        .and_then(|c| c.int().ok())
                                        .and_then(|v| usize::try_from(v).ok())
                                        .unwrap_or(80),
                                    matches!(request.get("color"), Some(Json::Bool(true))),
                                ),
                            ),
                        ),
                    ]),
                    Plan::Version => encode_object(vec![
                        ("kind".into(), encode_string("version")),
                        ("text".into(), encode_string(VERSION)),
                    ]),
                    Plan::Command {
                        stage,
                        path,
                        json_errors,
                        shortcut,
                        readable,
                        ..
                    } => {
                        let mut fields = vec![
                            ("kind".into(), encode_string("command")),
                            ("command".into(), encode_string(&path)),
                            ("stage".into(), encode_string(stage.name())),
                            ("jsonErrors".into(), json_errors.to_string()),
                        ];
                        if let Some(route) = shortcut {
                            fields.push(("shortcut".into(), encode_string(route)));
                        }
                        if readable {
                            fields.push(("readable".into(), "true".into()));
                        }
                        encode_object(fields)
                    }
                    Plan::Reject {
                        stage,
                        code,
                        json_errors,
                    } => {
                        let mut fields = vec![
                            ("kind".into(), encode_string("reject")),
                            ("stage".into(), encode_string(stage.name())),
                            ("code".into(), encode_string(code.as_str())),
                            ("jsonErrors".into(), json_errors.to_string()),
                        ];
                        if interactive && !json_errors && code == Code::InvalidInput {
                            fields.push(("hint".into(), encode_string(&Edition::Mac.hint(&argv))));
                        }
                        encode_object(fields)
                    }
                }
            }
            OP_JSON_ERROR => json_error(
                request.get("code").ok_or(Code::InvalidInput)?.str()?,
                request.present("importProgress"),
                request.present("restoreProgress"),
                request.get("field").and_then(|f| f.str().ok()),
                request
                    .get("invalidRows")
                    .and_then(|rows| rows.array().ok())
                    .and_then(|rows| {
                        rows.iter()
                            .map(|row| row.int().ok())
                            .collect::<Option<Vec<i64>>>()
                    })
                    .as_deref(),
                match request.get("mayHaveCommitted") {
                    Some(json::Json::Bool(value)) => Some(*value),
                    _ => None,
                },
            ),
            OP_HUMAN_ERROR => human_error_known(
                request.get("code").ok_or(Code::InvalidInput)?.str()?,
                request
                    .get("syncMessage")
                    .and_then(|m| m.str().ok())
                    .unwrap_or_default(),
                rows(request.get("invalidRows")).as_deref(),
                match request.get("mayHaveCommitted") {
                    Some(json::Json::Bool(value)) => Some(*value),
                    _ => None,
                },
            ),
            _ => return Ok(None),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(line: &str) -> Plan {
        plan(
            &line
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        )
    }
    #[test]
    fn key_backups_are_explicit_and_export_requires_a_store_specific_review() {
        let id = "6f9619ff-8b86-d011-b42d-00c04fc964ff";
        let dir = if cfg!(windows) {
            "C:/fixture"
        } else {
            "/fixture"
        };
        let file = format!("{dir}/vault.kdbx");
        let import = format!("key import {dir}/backup.asc --label Fixture");
        let export = format!("key export {id} --output {dir}/new.asc --expected-revision");
        let review = format!("{id}@{}", "a".repeat(64));
        for line in [
            format!("{import} --file {file} --stdin-json"),
            format!("--vault {file} key list --files --json"),
            format!("key list --file {file}"),
            format!("{export} {review} --reveal --file {file}"),
        ] {
            assert!(
                matches!(p(&line), Plan::Command { path, vault: None, .. } if path == "db"),
                "{line}"
            );
        }
        for line in [
            format!("{import} --vault {id}"),
            format!("{export} {id} --reveal --vault {id}"),
        ] {
            assert!(
                matches!(p(&line), Plan::Command { path, vault: Some(_), .. } if path == "key"),
                "{line}"
            );
        }
        for line in [
            import.clone(),
            format!("{import} --vault {id} --file {file}"),
            format!("--vault {id} {import} --file {file}"),
            format!("{import} --file relative.kdbx"),
            format!("{import} --file {file} --file {file}"),
            format!("{import} --file {file} --allow-duplicate"),
            format!("key list --file {file} --reveal"),
            format!("key import relative.asc --label Fixture --vault {id}"),
            format!("{export} {id} --vault {id}"),
            format!("{export} {review} --file {file}"),
            format!("{export} {id} --reveal --file {file}"),
            format!("{export} {review} --reveal --vault {id}"),
        ] {
            assert!(matches!(p(&line), Plan::Reject { .. }), "{line}");
        }
    }
    #[test]
    fn openpgp_discovery_links_and_signed_commits_have_distinct_inputs() {
        let id = "6f9619ff-8b86-d011-b42d-00c04fc964ff";
        let fp = "0123456789ABCDEF".repeat(4);
        for line in [
            "key discover --json".to_string(),
            "key discover --provider macgpg --home /example".to_string(),
            format!("key link work --fingerprint {fp} --vault {id}"),
            format!("--vault {id} key list --json"),
            format!("--vault {id} key list --files --json"),
            format!("--vault {id} key refresh-label {id} --expected-revision {id}"),
            format!("git commit --key work -m example --vault {id}"),
            format!("git mcp --key {id} --repo /example --agent build --vault {id}"),
        ] {
            assert!(matches!(p(&line), Plan::Command { .. }), "{line}");
        }
        for line in [
            format!("key discover --vault {id}"),
            "key discover --provider /tmp/gpg".to_string(),
            "key discover --home relative".to_string(),
            format!("key link work --fingerprint abcdef01 --vault {id}"),
            format!("key link work --fingerprint {fp}"),
            format!("key link work --fingerprint {fp} --vault {id} --move"),
            format!("key link ../work --fingerprint {fp} --vault {id}"),
            format!("key list --file /example.kdbx --vault {id}"),
            "key list --files".to_string(),
            format!("key list --files --files --vault {id}"),
            format!("key list --files --reveal --vault {id}"),
            format!("key refresh-label {id} --vault {id}"),
            format!("key refresh-label {id} --expected-revision {id}"),
            format!("key refresh-label {id} --expected-revision invalid --vault {id}"),
            format!("git commit --key work -m example --vault {id} --amend"),
            format!("git commit --key work -m example --vault {id} --yes"),
            "git commit --key work -m example".to_string(),
            format!("git mcp --key {id} --repo /example --agent build"),
            format!("git mcp --key {id} --repo relative --agent build --vault {id}"),
            format!("git mcp --key {id} --repo /example --agent build --vault {id} --no-prompt"),
            format!("git mcp --key work --repo /example --agent build --vault {id}"),
        ] {
            assert!(matches!(p(&line), Plan::Reject { .. }), "{line}");
        }
    }
    #[test]
    fn key_commands_require_one_explicit_store_and_one_consumer() {
        let id = "6f9619ff-8b86-d011-b42d-00c04fc964ff";
        for line in [
            format!("key aws-process {id} --profile work --vault {id}"),
            format!("key ssh-add {id} --file /fixture.kdbx"),
            format!("--vault {id} key ssh-add {id}"),
            format!("key aws-process {id} --file /fixture.kdbx --profile default"),
        ] {
            assert!(matches!(p(&line), Plan::Command { .. }), "{line}");
        }
        for line in [
            format!("key ssh-add {id}"),
            format!("key ssh-add {id} --file /fixture.kdbx --vault {id}"),
            format!("key ssh-add {id} --file relative.kdbx"),
            format!("key ssh-add {id} --vault {id} --reveal"),
            format!("key aws-process {id} --vault {id}"),
            format!("key aws-process {id} --vault {id} --profile a/b"),
            format!("key aws-process {id} --vault {id} --profile work --output file"),
        ] {
            assert!(matches!(p(&line), Plan::Reject { .. }), "{line}");
        }
    }
    #[test]
    fn agent_setup_never_uses_an_implicit_or_mismatched_vault() {
        let id = "6f9619ff-8b86-d011-b42d-00c04fc964ff";
        let uri = format!("chain://db/{id}/{id}/value");
        for line in [
            "agent instructions".into(),
            "agent access pause --device".into(),
            "agent access resume --device".into(),
            format!("agent access status --vault {id}"),
            format!("agent access enable --db {id}"),
            format!("agent access disable --vault {id}"),
            format!("agent config --db {id} --client opencode --agent fixture"),
            format!("agent reference {id} --vault {id} --field value"),
            format!("agent resolve {uri} --db {id}"),
            format!("agent monitor --vault {id} --agent fixture"),
            format!("agent monitor --vault {id} --agent fixture --details --limit 5"),
            format!("pass config --client hermes --vault {id} --item {id} --agent fixture --operation https-basic --target example.org"),
            format!("pass mcp --vault {id} --item {id} --agent fixture --operation aws-identity --target work"),
        ] {
            assert!(matches!(p(&line), Plan::Command { .. }), "{line}");
        }
        for line in [
            "agent config --client hermes --agent fixture".into(),
            "agent access enable".into(),
            "agent access enable --device".into(),
            "agent access resume --device --no-prompt".into(),
            format!("agent access resume --db {id}"),
            format!("agent access enable --vault {id} --db {id}"),
            format!("agent access disable --device --vault {id}"),
            format!("agent access enable --db {id} --yes"),
            format!("agent config --vault {id} --db {id} --client cursor --agent fixture"),
            format!("agent config --db {id} --client hermes --agent ../fixture"),
            format!("agent resolve {uri} --vault {id}"),
            format!("agent resolve {uri}/more --db {id}"),
            format!("agent resolve {uri}?other --db {id}"),
            format!("agent monitor --db {id} --agent fixture"),
            format!("pass mcp --item {id} --agent fixture --operation aws-identity --target work"),
            format!("pass mcp --vault {id} --item {id} --agent fixture --operation aws-identity --target work --yes"),
            format!("pass mcp --vault {id} --item {id} --agent fixture --operation https-basic --target a.org:80"),
            format!("pass mcp --vault {id} --item {id} --agent fixture --operation https-basic --target a.c"),
            format!("pass config --client hermes --vault {id} --item {id} --agent fixture --operation run --target work"),
        ] {
            assert!(rejected(&p(&line)).is_some(), "{line}");
        }
    }

    fn rejected(plan: &Plan) -> Option<(Stage, Code)> {
        match plan {
            Plan::Reject { stage, code, .. } => Some((*stage, *code)),
            _ => None,
        }
    }

    #[test]
    fn swift_argument_semantics() {
        assert!(matches!(p("--help"), Plan::Help(_)));
        assert_eq!(p("--json-errors help"), p("--help"));
        assert_eq!(p("item --help"), p("help item"));
        assert_eq!(p("--version"), Plan::Version);
        assert_eq!(
            rejected(&p("--namespace --vault x")),
            Some((Stage::Global, Code::InvalidInput))
        );
        assert_eq!(
            rejected(&p("--vault nope wifi list")),
            Some((Stage::Global, Code::InvalidInput))
        );
        assert_eq!(
            rejected(&p("wifi list extra")),
            Some((Stage::Command, Code::InvalidInput))
        );
        assert_eq!(
            rejected(&p("engine self-test --extra")),
            Some((Stage::Early, Code::InvalidInput))
        );
        for retired in [
            "env run",
            "env migrate a b",
            "init",
            "env init",
            "env recover",
        ] {
            assert!(rejected(&p(retired)).is_some());
        }
        assert!(matches!(
            p("audit capacity --increase-mib 1024"),
            Plan::Command { .. }
        ));
        assert!(rejected(&p("audit capacity --increase-mib 10000")).is_some());
        assert!(matches!(
            p("engine self-test --require-rust"),
            Plan::Command {
                stage: Stage::Early,
                ..
            }
        ));
        assert!(
            matches!(
                p(""),
                Plan::Command {
                    stage: Stage::Early,
                    ..
                }
            ),
            "no arguments opens the TUI"
        );
        assert!(matches!(p("item list"), Plan::Command { .. }));
        assert!(matches!(p("grant add --agent a --items 6F9619FF-8B86-D011-B42D-00C04FC964FF --fields value --ttl 900"), Plan::Command { .. }));
        assert!(rejected(&p("grant add --agent a --items 6F9619FF-8B86-D011-B42D-00C04FC964FF --fields value --ttl 86401")).is_some());
        assert!(matches!(p("grant add --agent a --items 6F9619FF-8B86-D011-B42D-00C04FC964FF --fields value --ttl 0x10"), Plan::Command { .. }));
        assert!(rejected(&p("grant add --agent a --items 6F9619FF-8B86-D011-B42D-00C04FC964FF --fields value --ttl inf")).is_some());
        assert!(rejected(&p("trash purge 00000000-0000-0000-0000-000000000003 --yes")).is_some());
        assert!(rejected(&p("archive move 6F9619FF-8B86-D011-B42D-00C04FC964FF --yes")).is_some());
        assert!(rejected(&p("archive purge 6F9619FF-8B86-D011-B42D-00C04FC964FF --yes")).is_some());
        assert!(matches!(p("archive list"), Plan::Command { .. }));
        assert!(matches!(p("archive restore 6F9619FF-8B86-D011-B42D-00C04FC964FF --yes --expected-revision 6F9619FF-8B86-D011-B42D-00C04FC964FE"), Plan::Command { .. }));
        assert!(matches!(p("trash inspect 6F9619FF-8B86-D011-B42D-00C04FC964FF --expected-revision legacy-0000000000000000000000000000000000000000000000000000000000000000"), Plan::Command { .. }));
    }

    #[test]
    fn discoverable_commands_stay_scoped_to_the_host() {
        for edition in [Edition::Mac, Edition::Portable] {
            let index = edition
                .help(&["help".into(), "--json".into()], false)
                .unwrap()
                .unwrap();
            let json: serde_json::Value =
                serde_json::from_str(&edition.render(&index, 80, true)).unwrap();
            let entries = json["commands"].as_array().unwrap();
            let mut names = std::collections::HashSet::new();
            for entry in entries {
                let name = entry["name"].as_str().unwrap();
                assert!(names.insert(name), "duplicate path: {name}");
                let mut args = name.split(' ').map(str::to_string).collect::<Vec<_>>();
                args.push("--help".into());
                let page = edition.help(&args, false).unwrap().unwrap();
                assert_eq!(page.topic, name);
                let text = edition.render(&page, 80, false);
                assert!(text.contains(&format!("chain {name}")), "{text}");
                assert!(text.lines().all(|line| line.len() <= 80), "{text}");
            }
            assert_eq!(names.contains("item list"), edition == Edition::Mac);
            assert!(!names.contains("clipboard-lease") && !names.contains("env run"));
        }
        let root = Edition::Mac
            .help(&["--help".into()], false)
            .unwrap()
            .unwrap();
        let screen = Edition::Mac.render(&root, 80, false);
        assert!(screen.lines().count() <= 23 && !screen.contains('\x1b'));
        assert!(Edition::Mac
            .render(&root, 40, false)
            .lines()
            .all(|s| s.len() <= 40));
    }

    #[test]
    fn mac_examples_are_accepted_by_the_execution_grammar() {
        for (_, cmd) in Edition::Mac.commands() {
            if cmd.example.is_empty() {
                continue;
            }
            let argv = cmd
                .example
                .strip_prefix("chain ")
                .unwrap()
                .split_ascii_whitespace()
                .map(|word| {
                    match word {
                        // The host resolves local aliases before planning commands.
                        "ID" | "UUID" | "my-company" => "6F9619FF-8B86-D011-B42D-00C04FC964FF",
                        word => word,
                    }
                    .to_owned()
                })
                .collect::<Vec<_>>();
            let result = plan(&argv);
            if cmd.name == "help" {
                assert!(matches!(result, Plan::Help(_)));
            } else {
                assert!(
                    matches!(result, Plan::Command { .. }),
                    "{}: {result:?}",
                    cmd.example
                );
            }
        }
    }

    #[test]
    fn discovery_never_executes_or_echoes_arguments() {
        assert!(matches!(p("help grant preview --json"), Plan::Help(_)));
        assert_eq!(
            p("help grant preview --json"),
            p("grant preview --help --json")
        );
        assert_eq!(p("-h"), p("--help"));
        assert_eq!(p("-V"), p("--version"));
        assert!(matches!(p("search help"), Plan::Command { .. }));
        assert!(matches!(p("setup --name -h"), Plan::Command { .. }));
        assert!(matches!(p("audit"), Plan::Command { .. }));
        assert!(matches!(
            p("menu"),
            Plan::Help(help::Page {
                view: help::View::Index,
                ..
            })
        ));
        assert!(matches!(
            plan_for(&["menu".into()], true),
            Plan::Help(help::Page {
                view: help::View::Menu,
                ..
            })
        ));
        assert!(matches!(plan_for(&["item".into()], true), Plan::Help(_)));
        assert!(matches!(
            plan_for(&["audit".into()], true),
            Plan::Command { .. }
        ));
        for input in [
            "help unrecognized",
            "help item unknown",
            "item --help --delete",
            "menu --agent build",
            "grant add --help --yes",
        ] {
            assert_eq!(
                rejected(&p(input)),
                Some((Stage::Global, Code::InvalidInput))
            );
        }
        assert_eq!(
            Edition::Mac.hint(&["item".into(), "unknown".into()]),
            "chain help item"
        );
    }

    #[test]
    fn file_scope_cannot_fall_through_to_keychain() {
        let absolute = |line: &str| {
            if cfg!(windows) {
                line.replace("/tmp/", "C:/tmp/")
            } else {
                line.to_owned()
            }
        };
        for line in [
            "--vault /tmp/Test.kdbx ls --stdin-json",
            "--vault /tmp/Test.kdbx folder list",
            "--vault /tmp/Test.kdbx group list",
            "--vault /tmp/Test.kdbx trash list",
            "db info /tmp/Test.kdbx",
            "kdbx db-info /tmp/Test.kdbx",
        ] {
            assert!(
                matches!(p(&absolute(line)), Plan::Command { path, vault: None, .. } if path == "db"),
                "{line}"
            );
        }
        for line in [
            "--vault /tmp/Test.kdbx mcp --agent test",
            "--vault /tmp/Test.kdbx setup",
            "--vault /tmp/Test.kdbx ls --vault 00000000-0000-0000-0000-000000000002",
            "--vault relative.kdbx ls",
            "db info /tmp/Test.kdbx --vault 00000000-0000-0000-0000-000000000002",
        ] {
            assert!(rejected(&p(&absolute(line))).is_some(), "{line}");
        }
        for (line, route) in [
            ("add --stdin-json", "item create"),
            (
                "edit 00000000-0000-0000-0000-000000000042 --field password --stdin",
                "secret update",
            ),
            (
                "rm 00000000-0000-0000-0000-000000000042 --yes",
                "item delete",
            ),
        ] {
            assert!(
                matches!(p(line), Plan::Command { shortcut: Some(actual), .. } if actual == route),
                "{line}"
            );
        }
    }

    #[test]
    fn metadata_shortcuts_preserve_vault_and_disclosure_grammar() {
        let id = "6F9619FF-8B86-D011-B42D-00C04FC964FF";
        for (alias, path, args) in [
            ("status", "vault status", ""),
            ("list", "item list", "--category api-key"),
            ("ls", "secret list", "--category api-key"),
            ("inspect", "item inspect", id),
        ] {
            let cmd = p(&format!("--vault {id} {alias} {args} --json"));
            assert!(
                matches!(cmd, Plan::Command { shortcut: Some(route), readable: true, vault: Some(_), .. } if route == path)
            );
            assert!(rejected(&p(&format!("{alias} {args} --reveal"))).is_some());
        }
        assert!(rejected(&p("list --json --json")).is_some());
        assert!(rejected(&p("export --reveal --output file")).is_some());
        assert!(rejected(&p(&format!("item get {id} --field value --json"))).is_some());
        assert!(rejected(&p("mcp --agent test --json")).is_some());
    }

    #[test]
    fn show_requires_one_explicit_selector_on_both_backends() {
        let vault = "6F9619FF-8B86-D011-B42D-00C04FC964FF";
        let item = "00000000-0000-4000-8000-000000000042";
        for (args, route) in [
            ("", "record inspect"),
            ("--field password --reveal", "secret get"),
            ("--totp --reveal", "secret totp"),
        ] {
            let mac = p(&format!("--vault {vault} show {item} {args}"));
            assert!(
                matches!(mac, Plan::Command { shortcut: Some(s), vault: Some(id), .. }
                if s == route && id.eq_ignore_ascii_case(vault))
            );
            let file = p(&format!("kdbx show /tmp/example.kdbx {item} {args}"));
            assert!(matches!(file, Plan::Command { vault: None, .. }));
        }
        for bad in [
            "--field password",
            "--totp",
            "--reveal",
            "--totp --field password --reveal",
            "--field password --field value --reveal",
            "--totp --reveal --reveal",
            "--all --reveal",
        ] {
            for prefix in ["show", "kdbx show /tmp/example.kdbx"] {
                assert!(rejected(&p(&format!("{prefix} {item} {bad}"))).is_some());
            }
        }
        assert!(matches!(
            p("analyze"),
            Plan::Command {
                shortcut: Some("security check"),
                ..
            }
        ));
    }

    #[test]
    fn field_edits_validate_the_review_before_reading_input() {
        let id = "00000000-0000-4000-8000-000000000042";
        let apple = format!("secret update {id} --field password --stdin");
        let file = format!("kdbx edit /tmp/example.kdbx {id} --field password --stdin-json");
        let token = format!("{id}@{}", "a".repeat(64));
        assert!(matches!(p(&apple), Plan::Command { .. }));
        assert!(matches!(
            p(&format!("{apple} --expected-revision {id}")),
            Plan::Command { .. }
        ));
        assert!(matches!(
            p(&format!("{file} --expected-revision {token}")),
            Plan::Command { .. }
        ));
        for bad in [
            format!("{apple} --expected-revision {token}"),
            format!("{file} --expected-revision {id}"),
            format!("{file} --expected-revision {token} --field username"),
            format!("{file} --expected-revision {token} --value synthetic"),
            file,
        ] {
            assert!(rejected(&p(&bad)).is_some());
        }
    }

    #[test]
    fn get_preserves_vault_and_requires_explicit_field_disclosure() {
        let vault = "6F9619FF-8B86-D011-B42D-00C04FC964FF";
        let item = "00000000-0000-4000-8000-000000000042";
        for verb in ["get", "item get"] {
            let base = format!("--vault {vault} {verb} {item}");
            let cmd = p(&format!("{base} --field password --reveal"));
            assert!(
                matches!(cmd, Plan::Command { path, vault: Some(id), readable: false, shortcut, .. }
                if path == "secret" && id.eq_ignore_ascii_case(vault)
                    && shortcut == (verb == "get").then_some("item get"))
            );
            for incomplete in ["--field password", "--reveal", "--field password --json"] {
                assert!(rejected(&p(&format!("{base} {incomplete}"))).is_some());
            }
        }
    }

    #[test]
    fn owner_session_accepts_the_terminal_password_shortcut() {
        let command = "serve --stdio --exit-on-lock --mac-password";
        assert!(matches!(p(command), Plan::Command { .. }));
        assert!(rejected(&p("serve --mac-password")).is_some());
        assert!(rejected(&p("serve --stdio --mac-password --mac-password")).is_some());
    }

    #[test]
    fn webdav_requires_no_mount_point_and_filesystem_requires_one() {
        let base = "files unlock 6F9619FF-8B86-D011-B42D-00C04FC964FF --engine /synthetic/engine";
        let webdav =
            format!("{base} --mounter org.cryptomator.frontend.webdav.mount.FallbackMounter");
        assert!(matches!(p(&webdav), Plan::Command { .. }));
        assert!(rejected(&p(&format!("{webdav} --mount /synthetic/mount"))).is_some());
        assert!(rejected(&p(&format!("{base} --mounter org.example.Filesystem"))).is_some());
        assert!(matches!(
            p(&format!(
                "{base} --mounter org.example.Filesystem --mount /synthetic/mount"
            )),
            Plan::Command { .. }
        ));
    }

    #[test]
    fn plaintext_exports_require_a_file_destination() {
        assert!(matches!(
            p("export --json --reveal --output /synthetic/export.json"),
            Plan::Command { .. }
        ));
        assert!(rejected(&p("export --json --reveal")).is_some());
        assert!(rejected(&p("export --json --reveal --output /synthetic/")).is_some());
        assert!(rejected(&p(
            "export --json --reveal --output /synthetic/file --stdout"
        ))
        .is_some());
    }

    #[test]
    fn breach_lookup_requires_an_explicit_flag_and_no_destination() {
        assert!(matches!(p("security check"), Plan::Command { .. }));
        assert!(matches!(
            p("security check --breaches"),
            Plan::Command { .. }
        ));
        assert!(rejected(&p("security check --breaches --breaches")).is_some());
        assert!(rejected(&p("security check --breaches --url https://example.test")).is_some());
    }

    #[test]
    fn interrupted_restore_retains_metadata_and_uncertainty() {
        let progress = crate::record::json::parse(br#"{"attempts":[{"id":"00000000-0000-0000-0000-000000000001","completed":false}],"unattemptedCount":2}"#).unwrap();
        let output = json_error("cancelled", None, Some(&progress), None, None, None);
        assert!(output.contains("\"mayHaveCommitted\":true"));
        assert!(output.contains("\"restoreProgress\":"));
        assert!(output.contains("00000000-0000-0000-0000-000000000001"));
        assert!(output.contains("\"unattemptedCount\":2"));
        assert!(!output.contains("importProgress"));
    }

    #[test]
    fn json_error_keeps_the_hosts_certainty_that_nothing_was_written() {
        let opened = json_error("auditFailure", None, None, None, None, Some(false));
        assert_eq!(opened, "{\"error\":{\"code\":\"auditFailure\",\"mayHaveCommitted\":false,\"message\":\"The operation could not be verified. Inspect its ID before retrying a write.\"}}\n");
        assert!(json_error("auditFailure", None, None, None, None, None)
            .contains("\"mayHaveCommitted\":true"));
    }

    #[test]
    fn an_audit_that_never_opened_says_nothing_changed() {
        let line = "chain: auditFailure; the audit could not be opened, so nothing was changed. Run chain doctor before retrying.\n";
        assert_eq!(
            human_error_known("auditFailure", "", None, Some(false)),
            line
        );
        for committed in [None, Some(true)] {
            assert_eq!(
                human_error_known("auditFailure", "", None, committed),
                human_error("auditFailure", "", None)
            );
        }
        assert_eq!(
            human_error_known("storageFailure", "", None, Some(false)),
            human_error("storageFailure", "", None)
        );
    }

    #[test]
    fn errors_are_fixed_text() {
        assert_eq!(human_error("auditFailure", "", None), "chain: auditFailure; audit could not be completed; a write may have succeeded. Inspect saved item metadata before retrying.\n");
        assert_eq!(
            human_error("secret detail", "", None),
            "chain: operationFailed; Run chain doctor and check whether the operation finished before retrying.\n"
        );
        assert_eq!(
            human_error("invalidInput", "", Some(&[4])),
            "chain: invalidInput; fix or remove row 4 in the export, then import again. Nothing was imported.\n"
        );
        assert_eq!(
            human_error("invalidInput", "", Some(&[3, 7])),
            "chain: invalidInput; fix or remove rows 3, 7 in the export, then import again. Nothing was imported.\n"
        );
        let many: Vec<i64> = (2..27).collect();
        assert!(human_error("invalidInput", "", Some(&many)).ends_with(
            ", 21 and 5 more in the export, then import again. Nothing was imported.\n"
        ));
        for rows in [&[][..], &[1], &[10_002]] {
            assert_eq!(
                human_error("invalidInput", "", Some(rows)),
                "chain: invalidInput; Check the arguments and input format with chain help COMMAND.\n"
            );
        }
        assert!(human_error("conflict", "", Some(&[3])).contains("Refresh"));
        for code in crate::mcp::ERROR_CODES {
            assert!(human_error(code, "Check the host", None).contains("; "));
            assert!(!machine_message(code).contains("operation failed:"));
        }
        assert_eq!(json_error("invalidInput", None, None, None, None, None), "{\"error\":{\"code\":\"invalidInput\",\"mayHaveCommitted\":false,\"message\":\"Check the arguments and input format with chain help COMMAND.\"}}\n");
        assert!(json_error("storageFailure", None, None, None, None, None)
            .contains("\"mayHaveCommitted\":true"));
        assert_eq!(json_error("invalidInput", None, None, Some("expiry"), None, None), "{\"error\":{\"code\":\"invalidInput\",\"field\":\"expiry\",\"mayHaveCommitted\":false,\"message\":\"Check the arguments and input format with chain help COMMAND.\"}}\n");
        // Never a value, never on another code.
        for hostile in [
            "",
            "1password",
            "a b",
            "x\u{1b}]52;c;",
            "\u{202e}abc",
            "pass\nword",
            &"a".repeat(65),
        ] {
            assert!(
                !json_error("invalidInput", None, None, Some(hostile), None, None)
                    .contains("field"),
                "{hostile:?}"
            );
        }
        assert!(
            !json_error("conflict", None, None, Some("password"), None, None).contains("field")
        );
        assert_eq!(
            json_error("invalidInput", None, None, None, Some(&[3, 7]), None),
            "{\"error\":{\"code\":\"invalidInput\",\"invalidRows\":[3,7],\"mayHaveCommitted\":false,\"message\":\"Check the arguments and input format with chain help COMMAND.\"}}\n"
        );
        for rows in [&[][..], &[1], &[0], &[-4], &[10_002]] {
            assert!(
                !json_error("invalidInput", None, None, None, Some(rows), None)
                    .contains("invalidRows")
            );
        }
        assert!(!json_error("conflict", None, None, None, Some(&[3]), None).contains("invalidRows"));
    }
}
