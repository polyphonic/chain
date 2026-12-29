use super::catalog::{Command, Edition};
use super::VERSION;
use crate::record::json::{encode_array, encode_object, encode_string};
use crate::record::{Code, Result};
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Guide,
    Index,
    Json,
    Menu,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub topic: String,
    pub view: View,
}

impl Edition {
    /// Only match complete command paths. Never interpolate arbitrary arguments
    /// into help, or mistake "help" in a search query for a request for help.
    pub fn help(self, args: &[String], interactive: bool) -> Result<Option<Page>> {
        // Accept earlier Windows spellings in help without advertising them.
        #[cfg(windows)]
        if self == Self::Portable {
            let start = usize::from(matches!(
                args.first().map(String::as_str),
                Some("help" | "-h" | "--help")
            ));
            if let [prefix, noun, ..] = &args[start..] {
                if matches!(prefix.as_str(), "db" | "kdbx") && noun == "trash" {
                    let mut canonical = args.to_vec();
                    canonical[start + 1] = "recycle-bin".into();
                    return self.help(&canonical, interactive);
                }
            }
        }
        if args.first().is_some_and(|arg| arg == "--vault")
            && args.iter().any(|v| matches!(v.as_str(), "-h" | "--help"))
        {
            if let Some(file) = super::kdbx::file_args(args) {
                let mut topic = vec!["help".into(), "db".into()];
                if args.len() >= 4 && super::kdbx::operation(&args[2], &args[3]).is_some() {
                    topic.extend_from_slice(&args[2..4]);
                } else {
                    topic.push(file[0].clone());
                }
                if args.iter().any(|arg| arg == "--json") {
                    topic.push("--json".into());
                }
                return self.help(&topic, false);
            }
        }
        let first = args.first().map(String::as_str);
        let menu = first == Some("menu");
        let short = args.last().is_some_and(|v| v == "-h")
            && match args {
                [name, _] => self.find(name).is_some() || self.is_group(name),
                [name, ..] if matches!(name.as_str(), "db" | "kdbx") => true,
                [name, action, _] if name.len() + action.len() <= 64 => {
                    self.find(&format!("{name} {action}")).is_some()
                }
                _ => false,
            };
        let explicit = matches!(first, Some("help" | "--help" | "-h"))
            || args.iter().any(|v| v == "--help")
            || short;
        let group = interactive
            && (1..=2).contains(&args.len())
            && self.find(&args.join(" ")).is_none()
            && self.is_group(&args.join(" "));
        if !explicit && !menu && !group {
            return Ok(None);
        }
        let mut words = args.iter().map(String::as_str).collect::<Vec<_>>();
        let mut take = |flag: &str| {
            if let Some(i) = words.iter().position(|&word| word == flag) {
                words.remove(i);
                true
            } else {
                false
            }
        };
        let json = take("--json");
        let all = take("--all");
        if !take("--help") && !take("-h") && !group {
            words.remove(0); // help or menu
        }
        if words.len() > 3
            || words
                .iter()
                .any(|s| s.is_empty() || s.len() > 64 || s.contains(' '))
            || (all && !words.is_empty())
            || (menu && !explicit && !words.is_empty())
        {
            return Err(Code::InvalidInput);
        }
        match words.as_mut_slice() {
            ["db" | "kdbx", noun, ..] if *noun == "folder" => *noun = "group",
            [noun, ..] if matches!(*noun, "project" | "folder") => *noun = "group",
            _ => {}
        }
        let topic = match words.as_slice() {
            ["kdbx" | "db", "key", action] => format!("key {action}"),
            ["kdbx" | "db", "db-info"] => "db info".into(),
            ["kdbx" | "db", "db-edit"] => "db change-key".into(),
            ["kdbx" | "db", "groups" | "folders"] => "db group list".into(),
            ["kdbx" | "db", "group-rename" | "folder-rename"] => "db group rename".into(),
            ["kdbx" | "db", "attachment"] => "db attachment".into(),
            ["kdbx" | "db", op] => self
                .commands()
                .find_map(|(_, cmd)| {
                    let (noun, action) = cmd.name.strip_prefix("db ")?.split_once(' ')?;
                    (super::kdbx::operation(noun, action)? == *op).then(|| cmd.name.to_owned())
                })
                .unwrap_or_else(|| format!("db {op}")),
            ["kdbx" | "db", noun @ ("favorite" | "group" | "attachment"), "remove"] => {
                format!("db {noun} rm")
            }
            [noun @ ("favorite" | "group"), "remove"] => format!("{noun} rm"),
            ["delete"] => "item delete".into(),
            ["kdbx", rest @ ..] => std::iter::once("db")
                .chain(rest.iter().copied())
                .collect::<Vec<_>>()
                .join(" "),
            _ => words.join(" "),
        };
        if !topic.is_empty() && self.find(&topic).is_none() && !self.is_group(&topic) {
            return Err(Code::InvalidInput);
        }
        let view = if json {
            View::Json
        } else if menu && !explicit && interactive && !all {
            View::Menu
        } else if menu && !explicit || all {
            View::Index
        } else {
            View::Guide
        };
        Ok(Some(Page { topic, view }))
    }

    /// Suggest only known literals, never user-provided text or option values.
    pub(super) fn hint(self, argv: &[String]) -> String {
        let mut words = argv.iter();
        let name = loop {
            match words.next().map(String::as_str) {
                Some("--vault") => {
                    words.next();
                }
                Some("--json-errors") => {}
                Some(word) => break word,
                None => return "chain --help".into(),
            }
        };
        if self.is_group(name) {
            if let Some(action) = words.next().filter(|s| s.len() < 64) {
                if let Some(c) = self.find(&format!("{name} {action}")) {
                    return format!("chain {} --help", c.name);
                }
            }
            return format!("chain help {name}");
        }
        match self.find(name) {
            Some(c) => format!("chain {} --help", c.name),
            None => "chain --help".into(),
        }
    }

    pub fn render(self, page: &Page, columns: usize, color: bool) -> String {
        if page.view == View::Json {
            return self.json(&page.topic);
        }
        let mut out = Guide {
            text: String::new(),
            width: columns.clamp(24, 100),
            column: 28,
            color,
        };
        match page.view {
            View::Index => {
                out.align(self.commands());
                let mut last = "";
                for (section, cmd) in self.commands() {
                    if section != last {
                        out.section(section);
                        last = section;
                    }
                    out.row(&format!("chain {}", cmd.name), cmd.summary);
                }
                out.section("Options");
                for &(name, summary) in self.options() {
                    out.row(name, summary);
                }
                out.text.push('\n');
                out.line(2, "Use chain help COMMAND for syntax and examples.");
            }
            _ if page.topic.is_empty() => out.overview(self),
            _ => {
                let topic = &page.topic;
                let single = self.find(topic);
                if let Some(cmd) = single {
                    out.line(2, cmd.summary);
                    out.section("Usage");
                    out.line(4, &cmd.usage());
                    if let Some(alias) = cmd.shortcut {
                        out.line(4, &cmd.usage().replacen(cmd.name, alias, 1));
                    }
                    if !cmd.note.is_empty() || cmd.readable {
                        out.text.push('\n');
                    }
                    if !cmd.note.is_empty() {
                        out.line(2, cmd.note);
                    }
                    if cmd.readable {
                        out.line(
                            2,
                            "Use --json for machine output. Pipes get JSON automatically.",
                        );
                    }
                }
                if self.is_group(topic) {
                    out.section(&format!("{topic} commands"));
                    let actions = || self.commands().filter(|(_, c)| member(c, topic));
                    out.align(actions().filter(|(_, c)| !c.name[topic.len() + 1..].contains(' ')));
                    let mut previous = "";
                    for (_, cmd) in actions() {
                        if let Some((group, _)) = cmd.name[topic.len() + 1..].split_once(' ') {
                            if previous != group {
                                previous = group;
                                let prefix = format!("{topic} {group}");
                                let verbs = actions()
                                    .filter_map(|(_, c)| {
                                        c.name.strip_prefix(&prefix)?.strip_prefix(' ')
                                    })
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                out.row(&format!("chain {prefix}"), &verbs);
                            }
                            continue;
                        }
                        out.row(&format!("chain {}", cmd.name), cmd.summary);
                    }
                    let first = actions().next().unwrap().1;
                    out.text.push('\n');
                    out.line(
                        2,
                        &format!("For syntax and options, try chain {} --help.", first.name),
                    );
                }
                let example = single.or_else(|| {
                    self.commands()
                        .find(|(_, c)| member(c, topic) && !c.example.is_empty())
                        .map(|(_, c)| c)
                });
                if let Some(cmd) = example.filter(|c| !c.example.is_empty()) {
                    out.section("Example");
                    out.line(4, cmd.example);
                }
            }
        }
        out.text
    }

    fn options(self) -> &'static [(&'static str, &'static str)] {
        let options = &[
            ("-h, --help", "Show help for a command"),
            ("-V, --version", "Print the installed version"),
            (
                "--vault UUID|ALIAS|PATH",
                "Select a Keychain vault by UUID or alias, or an absolute database path",
            ),
            ("--json-errors", "Write structured errors to stderr"),
        ];
        if self == Self::Mac {
            options
        } else {
            &[
                ("-h, --help", "Show help for a command"),
                ("-V, --version", "Print the installed version"),
                ("--vault PATH", "Select an absolute database path"),
            ]
        }
    }

    fn json(self, topic: &str) -> String {
        let commands = self
            .commands()
            .filter(|(_, c)| {
                topic.is_empty() || member(c, topic) || c.name == topic || c.shortcut == Some(topic)
            })
            .map(|(group, c)| {
                let usage = c.usage();
                let flags = usage
                    .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-')
                    .filter(|s| s.starts_with("--") || *s == "-m")
                    .map(encode_string);
                let mut fields = vec![
                    ("name".into(), encode_string(c.name)),
                    (
                        "path".into(),
                        encode_array(c.name.split(' ').map(encode_string)),
                    ),
                    ("group".into(), encode_string(group)),
                    ("summary".into(), encode_string(c.summary)),
                    ("usage".into(), encode_string(&usage)),
                    ("flags".into(), encode_array(flags)),
                ];
                for (key, value) in [
                    ("shortcut", c.shortcut.unwrap_or("")),
                    ("note", c.note),
                    ("example", c.example),
                ] {
                    if !value.is_empty() {
                        fields.push((key.into(), encode_string(value)));
                    }
                }
                encode_object(fields)
            });
        let options = self
            .options()
            .iter()
            .map(|&(name, description)| (name.into(), encode_string(description)));
        let edition = if self == Self::Mac {
            "macos"
        } else {
            "portable"
        };
        encode_object(vec![
            ("schemaVersion".into(), "1".into()),
            ("version".into(), encode_string(VERSION.trim())),
            ("edition".into(), encode_string(edition)),
            ("commands".into(), encode_array(commands)),
            ("options".into(), encode_object(options.collect())),
        ]) + "\n"
    }
}

fn member(c: &Command, group: &str) -> bool {
    c.name
        .strip_prefix(group)
        .is_some_and(|s| s.starts_with(' '))
}

struct Guide {
    text: String,
    width: usize,
    column: usize,
    color: bool,
}

impl Guide {
    fn align(&mut self, commands: impl Iterator<Item = (&'static str, &'static Command)>) {
        let longest = commands.map(|(_, cmd)| cmd.name.len()).max().unwrap_or(0);
        self.column = self.column.max("    chain ".len() + longest + 2);
    }

    fn section(&mut self, title: &str) {
        let (on, off) = if self.color {
            ("\x1b[1m", "\x1b[0m")
        } else {
            ("", "")
        };
        if !self.text.is_empty() {
            self.text.push('\n');
        }
        let _ = writeln!(self.text, "  {on}{}{off}", title.to_ascii_uppercase());
    }

    fn line(&mut self, indent: usize, message: &str) {
        self.wrap(0, indent, message);
    }

    // All text in the catalog is ASCII. Count the visible columns, never SGR bytes.
    fn wrap(&mut self, start: usize, indent: usize, message: &str) {
        let mut pos = start;
        let mut gap = false;
        for word in message.split_ascii_whitespace() {
            if gap && pos + 1 + word.len() > self.width {
                self.text.push('\n');
                pos = 0;
                gap = false;
            }
            if !gap {
                if pos <= indent {
                    self.text.push_str(&" ".repeat(indent - pos));
                    pos = indent;
                }
            } else {
                self.text.push(' ');
                pos += 1;
            }
            self.text.push_str(word);
            pos += word.len();
            gap = true;
        }
        self.text.push('\n');
    }

    fn row(&mut self, name: &str, description: &str) {
        let (on, off) = if self.color {
            ("\x1b[1m", "\x1b[0m")
        } else {
            ("", "")
        };
        if name.len() + 4 > self.width {
            self.line(4, name);
            self.line(6, description);
            return;
        }
        let _ = write!(self.text, "    {on}{name}{off}");
        if self.width < self.column + 20 || name.len() + 5 >= self.column {
            self.text.push('\n');
            self.line(6, description);
        } else {
            self.wrap(4 + name.len(), self.column, description);
        }
    }

    fn overview(&mut self, edition: Edition) {
        let version = format!("v{}", VERSION.trim());
        if self.width >= 44 {
            // Braille cells give the monochrome link a 16×16 dot grid in
            // eight columns. Leave the two diagonal cuts open at this scale.
            let (bold, off) = if self.color {
                ("\x1b[1m", "\x1b[0m")
            } else {
                ("", "")
            };
            let _ = writeln!(
                self.text,
                "  ⣠⣾⣿⣿⠟⣡⣶⣄
  ⣿⡿⠟⠁⠈⠻⡿⢋   {bold}Chain{off} {version}
  ⣡⣾⣦⡀⢀⣴⣾⣿   Open-source password manager
  ⠙⠿⢋⣴⣿⣿⡿⠋   for humans and agents"
            );
        } else {
            self.line(2, &format!("Chain {version}"));
        }
        self.section("Commands");
        self.row("chain", "Open your default vault or choose one");
        self.row("chain tui", "Open the vault manager");
        self.row("chain menu", "Find a command by task");
        if edition == Edition::Mac {
            self.row(
                "chain vault list",
                "Find UUIDs and aliases for --vault or --db",
            );
            self.row("chain ls", "List entries without values");
            self.row("chain search TEXT", "Find an item");
            self.row("chain show ID", "Inspect an entry or reveal one field");
            self.row("chain add, edit, rm", "Create, edit or trash an entry");
            self.row("chain help group", "Organize entries in groups");
        } else {
            self.row("chain PATH.kdbx", "Open a KeePass vault");
            self.row("chain vault list", "Find registered UUIDs and aliases");
            self.row("chain tui --db ALIAS", "Open a registered vault");
            self.row("chain help agent config", "Set up a KeePass MCP client");
        }
        self.row("chain db info FILE", "Inspect a database file");
        self.row(
            "chain --vault PATH ls",
            "List entries using an absolute file path",
        );
        self.section("Examples");
        self.row("chain tui --demo", "Explore a sample vault");
        self.row("chain help --all", "Browse all commands and options");
        let options = edition
            .options()
            .iter()
            .map(|&(name, _)| name)
            .collect::<Vec<_>>()
            .join("   ");
        if self.width >= options.len() + 12 {
            let (on, off) = if self.color {
                ("\x1b[1m", "\x1b[0m")
            } else {
                ("", "")
            };
            let _ = writeln!(self.text, "\n  {on}OPTIONS{off}   {options}");
        } else {
            self.section("Options");
            for &(name, summary) in edition.options() {
                self.row(name, summary);
            }
        }
    }
}
