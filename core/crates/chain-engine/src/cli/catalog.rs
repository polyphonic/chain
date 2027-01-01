//! Public command reference. The printed guide, picker, shortcuts and machine
//! catalog use these same paths. Execution still goes through the CLI grammar.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edition {
    Mac,
    Portable,
}

#[derive(Debug)]
pub struct Command {
    pub name: &'static str,
    pub arguments: &'static str,
    pub summary: &'static str,
    pub note: &'static str,
    pub example: &'static str,
    pub shortcut: Option<&'static str>,
    pub readable: bool,
}

const fn cmd(name: &'static str, arguments: &'static str, summary: &'static str) -> Command {
    Command {
        name,
        arguments,
        summary,
        note: "",
        example: "",
        shortcut: None,
        readable: false,
    }
}

impl Command {
    const fn note(mut self, note: &'static str) -> Self {
        self.note = note;
        self
    }

    const fn example(mut self, example: &'static str) -> Self {
        self.example = example;
        self
    }

    const fn shortcut(mut self, name: &'static str) -> Self {
        self.shortcut = Some(name);
        self
    }

    const fn readable(mut self) -> Self {
        self.readable = true;
        self
    }

    pub fn usage(&self) -> String {
        let mut line = format!("chain {}", self.name);
        if !self.arguments.is_empty() {
            line.push(' ');
            line.push_str(self.arguments);
        }
        if self.readable {
            line.push_str(" [--json]");
        }
        line
    }
}

const TUI: Command = cmd("tui", "[--demo | --kdbx FILE]", "Open Vault Manager")
    .note(if cfg!(windows) {
        r"Press d on a vault to set or clear the default. Use --demo for sample data. To open a file directly, run chain C:\Vaults\Work.kdbx."
    } else {
        "Press d on a vault to set or clear the default for bare chain. Use --demo for sample data. To open a file directly, run chain /path/to/vault.kdbx."
    })
    .example("chain tui --demo");
const MENU: Command = cmd("menu", "[--all] [--json]", "Find a command by typing a few words")
    .note("Use Up and Down to choose a result. Enter prints its help without running it. Esc closes the menu. Pipes and --all show the index. Use --json for the catalog.");
const ENGINE: Command = cmd(
    "engine self-test",
    "[--require-rust]",
    "Test the engine with sample data",
);
const HELP: Command = cmd("help", "[COMMAND [ACTION] | --all] [--json]", "Read usage and examples")
    .note("Use --all for the full index or --json for the command catalog. Put --help after any command for details.")
    .example("chain help --json");
const KDBX_MCP: &str = "chain mcp --db UUID --agent NAME --no-prompt";
const GRANT: &str = "(--agent NAME | --any-agent) --items IDS --fields FIELDS (--ttl SECONDS [--long-lived] | --until-revoked) [--approve-on-use]";
const ADD: &str = "--stdin-json [--id UUID] [--allow-duplicate]";
const REPLACE: &str = "ID --stdin-json [--expected-revision TOKEN] [--allow-category-change] [--allow-storage-policy-change]";
const LIST: &str = "[--search TEXT] [--category CATEGORY | --codes]";
const INPUT: &str = "Send one JSON object on stdin with version 1, label, category and a fields object. Run chain capabilities --json for categories. Keep secret values out of arguments.";
const KEY_IMPORT: &str = "Store an OpenPGP or OpenSSH backup in Keys";
const KEY_INPUT: &str = "Use absolute paths and a private file up to 16 MiB. Chain recognizes OpenPGP key blocks and OpenSSH private keys. Check protection and identity separately. The original stays in place. No signing permission is granted.";
const KEY_EXPORT: &str = "Save one reviewed key backup to a new private file";
const KEY_OUTPUT: &str = "Use the ID and revision from key list --files --json. Choose a new absolute output path. Only the original attachment is written, without vault encryption.";
const ACCESS: &str = "Separate item IDs and field names with commas. A grant covers every listed field on every listed item. Use --long-lived for more than a day and --approve-on-use for approval on each read. The MCP host receives any values it reads.";
const SHOW: &str = "Without a selector, show returns metadata only. Use --field with a field name or --totp with an authenticator ID. Both require --reveal and write the selected value to stdout.";

// Both spellings are supported; the assignment flag matches the spelling.
macro_rules! projects {
    ($noun:literal) => {
        &[
            cmd(
                concat!($noun, " list"),
                "",
                "Show names, IDs and the catalog revision",
            ),
            cmd(concat!($noun, " create"), "--name NAME", "Create a group"),
            cmd(
                concat!($noun, " rename"),
                "ID --name NAME --expected-revision TOKEN",
                "Rename a group",
            ),
            cmd(
                concat!($noun, " assign"),
                concat!(
                    "ITEM_ID (--",
                    $noun,
                    " GROUP_ID | --clear) --expected-revision TOKEN"
                ),
                "Move an item into or out of a group",
            ),
            cmd(
                concat!($noun, " rm"),
                "ID --expected-revision TOKEN --yes",
                "Delete a group and keep its items",
            )
            .shortcut(concat!($noun, " delete")),
            cmd(
                concat!($noun, " repair"),
                "--expected-revision TOKEN --preserve-as UUID --yes",
                "Repair the group catalog",
            ),
        ]
    };
}

type Section = (&'static str, &'static [Command]);

const GENERATE: Command = cmd("generate", "--reveal [--kind password|pin|passphrase] [--length N] [--no-symbols] [--no-digits] [--words N] [--separator TEXT]", "Generate a password, PIN or passphrase")
    .note("Use --length for a password or PIN. Use --words and --separator for a passphrase. The result goes to stdout.")
    .example("chain generate --kind passphrase --words 6 --reveal");
const CLIP: &str = "Copies to the local Mac clipboard for up to 30 seconds or until the code expires. Never prints the value. Requires the signed Mac app for KeePass.";
const FACTORS: &str = "Use the hidden terminal prompts or pipe one JSON object with masterPassword and an optional keyFile path using --stdin-json. Never pass a password as an argument. A successful save confirms only the local file.";
const KDBX_RECORD: &str = "Pipe one JSON object with masterPassword, an optional keyFile path and record (version 1, label, category, fields).";
#[rustfmt::skip]
const KDBX: Section = ("Database files", &[
    cmd("db create", "FILE [--stdin-json]", "Create an encrypted .kdbx file (128 MiB per vault, 16 MiB per import)").shortcut("db db-create").note(FACTORS),
    cmd("db info", "FILE [--stdin-json]", "Count groups, items by category, deleted items and unsupported entries").note(FACTORS),
    cmd("db change-key","FILE --expected-revision TOKEN --yes [--stdin-json]","Replace the master password and optional key file").note("Use the revision from db info. Supply current factors and a newFactors object with masterPassword and optional keyFile. Omitting the new key file removes it. Backups keep the old factors."),
    cmd("db import","FILE SOURCE --format FORMAT [--apply --expected-revision TOKEN] [--stdin-json]","Preview a CSV or import the reviewed rows").note("Use apple-csv, chrome-csv, firefox-csv or generic-csv. Preview first, then use its revision to apply the same input."),
    cmd("db merge","FILE OTHER --base ANCESTOR --output NEW_FILE [--apply --expected-revision TOKEN] [--stdin-json]","Preview or save independent edits from two copies").note("Supply current factors plus baseFactors and otherFactors objects. Apply with the preview revision. The new file uses FILE’s factors."),
    #[cfg(not(windows))]
    cmd("db clip","FILE ID (--field FIELD | --totp) [--stdin-json]","Copy one field or code on Mac").note(CLIP),
    #[cfg(windows)]
    cmd("db clip","FILE ID (--field FIELD | --totp) [--stdin-json]","Copy a field or code on Windows").note("Keep the command running. Chain clears its copy after 30 seconds or when the code expires."),
    cmd("db analyze", "FILE [--stdin-json]", "Check for weak and reused passwords locally").note("Returns login IDs and findings. No passwords or hashes leave the device."),
    cmd("db status", "FILE [--stdin-json]", "Check cloud upload and local history capacity").note(FACTORS),
    #[cfg(not(windows))]
    cmd("db audit", "FILE [--stdin-json]", "Show recent access receipts on this device").note(FACTORS),
    #[cfg(windows)]
    cmd("db audit", "FILE [--actor human|agent:NAME] [--item ID] [--outcome OUTCOME] [--since ISO_DATE] [--until ISO_DATE] [--limit N] [--details] [--stdin-json]", "Show access and edit receipts for this file on this PC").note(FACTORS),
    #[cfg(windows)]
    cmd("db list", "FILE [--recycle-bin | [--group ID] [--category CATEGORY | --codes] [--tag TAG] [--search TEXT]] [--stdin-json] [--json]", "List entries without values").shortcut("db ls").note(FACTORS),
    #[cfg(not(windows))]
    cmd("db list", "FILE [--trash | [--group ID] [--category CATEGORY | --codes] [--search TEXT]] [--stdin-json] [--json]", "List entries without values").shortcut("db ls").note(FACTORS),
    cmd("db favorite list", "FILE [--stdin-json]", "List favorites").note("Or use chain --vault PATH favorite list."),
    cmd("db favorite get", "FILE ID [--stdin-json]", "Check if an entry is a favorite"),
    cmd("db favorite add", "FILE ID --expected-revision TOKEN [--stdin-json]", "Mark a reviewed entry as a favorite"),
    cmd("db favorite rm", "FILE ID --expected-revision TOKEN [--stdin-json]", "Remove an entry from favorites").shortcut("db favorite delete"),
    cmd("db group list", "FILE [--stdin-json]", "List group paths, IDs and revisions").note("Use IDs to distinguish groups with the same name. Any save invalidates these revisions."),
    cmd("db group create", "FILE PARENT_ID --name NAME --expected-revision TOKEN [--stdin-json]", "Create a group under the reviewed parent").note("Use the parent's revision from db group list."),
    cmd("db group rename", "FILE GROUP_ID --name NAME --expected-revision TOKEN [--stdin-json]", "Rename a reviewed group"),
    cmd("db group assign", "FILE ID [--group] GROUP_ID --expected-revision TOKEN --yes [--stdin-json]", "Move an item to a group").note("Use the item's revision from show and the destination ID from db group list."),
    cmd("db group rm", "FILE GROUP_ID --expected-revision TOKEN --yes [--stdin-json]", "Remove an empty group other than the root").shortcut("db group delete"),
    #[cfg(windows)]
    cmd("db search", "FILE TEXT [--category CATEGORY] [--group ID] [--tag TAG] [--stdin-json] [--json]", "Search titles, tags, usernames and domains").note(FACTORS),
    #[cfg(not(windows))]
    cmd("db search", "FILE TEXT [--category CATEGORY] [--group ID] [--stdin-json] [--json]", "Search titles, tags, usernames and domains").note(FACTORS),
    #[cfg(windows)]
    cmd("db inspect", "FILE ID [--tags] [--stdin-json]", "Show fields, native attachment names and the current revision. Add --tags to include active item tags").note(FACTORS),
    #[cfg(not(windows))]
    cmd("db inspect", "FILE ID [--stdin-json]", "Show fields, native attachment names and the current revision").note(FACTORS),
    cmd("db show", "FILE ID [(--field FIELD | --totp) --reveal] [--stdin-json]", "Inspect an entry or reveal one value").note(SHOW),
    cmd("db get", "FILE ID --field FIELD --reveal [--stdin-json]", "Write one field to stdout as JSON").note(FACTORS),
    cmd("db attachment import", "FILE SOURCE --label NAME [--stdin-json]", "Store a file up to 16 MiB as a new item").note(FACTORS),
    cmd("db attachment read", "FILE ID --field FIELD --reveal [--stdin-json]", "Read a file item up to 16 MiB as JSON. Use attachment export for named binaries").note(FACTORS),
    cmd("db attachment add", "FILE ID SOURCE --expected-revision TOKEN [--stdin-json]", "Attach a file up to 16 MiB to an existing entry").note("Use the absolute source path. The filename must be new on this entry."),
    cmd("db attachment rm","FILE ID NAME --expected-revision TOKEN --yes [--stdin-json]","Remove a native attachment from the current entry").shortcut("db attachment delete").note("Keeps entry history. Typed file fields must be updated through the record editor."),
    cmd("db attachment export", "FILE ID NAME --output PATH --expected-revision TOKEN --reveal [--stdin-json]", "Save a native attachment to a new private file").note("Use inspect to find the attachment name and revision. The output is unencrypted."),
    cmd("db add", "FILE --stdin-json [--allow-duplicate]", "Save an item from JSON").note(KDBX_RECORD),
    #[cfg(windows)]
    cmd("db edit", "FILE ID [--field FIELD | --tags] --expected-revision TOKEN --stdin-json", "Change a field, replace tags or replace a reviewed item")
        .note("Use the revision from show. Pipe masterPassword and any keyFile with a string value for --field, a tags array for --tags, or a complete record for replacement. An empty tags array clears the tags."),
    #[cfg(not(windows))]
    cmd("db edit", "FILE ID [--field FIELD] --expected-revision TOKEN --stdin-json", "Change one field or replace a reviewed item")
        .note("Use the revision from show. Pipe masterPassword and any keyFile with either a string value for --field or a complete record for replacement. Choose an existing field name."),
    #[cfg(windows)]
    cmd("db rm", "FILE ID --expected-revision TOKEN --yes [--stdin-json]", "Move an entry to the vault's Recycle Bin").shortcut("db delete").note(FACTORS),
    #[cfg(windows)]
    cmd("db recycle-bin list", "FILE [--stdin-json] [--json]", "List items and revisions in the Recycle Bin").note(FACTORS),
    #[cfg(windows)]
    cmd("db recycle-bin restore", "FILE ID --expected-revision TOKEN [--stdin-json]", "Restore an item from the Recycle Bin").note(FACTORS),
    #[cfg(windows)]
    cmd("db recycle-bin purge", "FILE ID --expected-revision TOKEN --yes [--stdin-json]", "Permanently delete an item from the Recycle Bin").note(FACTORS),
    #[cfg(windows)]
    cmd("db recovery-code list", "FILE [--stdin-json] [--json]", "List recovery codes and their status without values").note(FACTORS),
    #[cfg(windows)]
    cmd("db recovery-code use", "FILE ID --expected-revision TOKEN --yes --reveal [--stdin-json]", "Mark a recovery code used and print its value once")
        .note("Use the revision from db recovery-code list. The value goes to stdout only after the save and receipt succeed. If output fails, check the status before trying again."),
    #[cfg(not(windows))]
    cmd("db rm", "FILE ID --expected-revision TOKEN --yes [--stdin-json]", "Move an entry to the trash").shortcut("db delete").note(FACTORS),
    #[cfg(not(windows))]
    cmd("db trash list", "FILE [--stdin-json] [--json]", "List trashed items and revisions").note(FACTORS),
    #[cfg(not(windows))]
    cmd("db trash restore", "FILE ID --expected-revision TOKEN [--stdin-json]", "Restore a trashed item").note(FACTORS),
    cmd("db archive list", "FILE [--stdin-json]", "List archived items").note(FACTORS),
    cmd("db archive move", "FILE ID --expected-revision TOKEN --yes [--stdin-json]", "Archive an item and revoke its grants").note(FACTORS),
    cmd("db archive restore", "FILE ID --expected-revision TOKEN --yes [--stdin-json]", "Unarchive an item without restoring grants").note(FACTORS),
    #[cfg(not(windows))]
    cmd("db trash purge", "FILE ID --expected-revision TOKEN --yes [--stdin-json]", "Permanently delete a trashed item").note(FACTORS),
    cmd("db backup", "FILE [--output] NEW_FILE [--stdin-json]", "Verify and copy an encrypted vault").note(FACTORS),
    cmd("db recover", "BACKUP NEW_FILE [--stdin-json]", "Restore and register a new vault").note(FACTORS),
]);

#[rustfmt::skip]
const MAC: &[Section] = &[
    ("Getting started", &[
        TUI, MENU,
        cmd("setup", "[--name NAME] [--login LABEL [--url URL]]", "Set up a Chain vault in Apple Keychain")
            .note("Chain uses its own records in iCloud Keychain. It cannot see your Apple Passwords library. Use --login to enter your first username and password privately. Run chain doctor to check signing and Keychain access.")
            .example("chain setup --name Work"),
        cmd("doctor", "", "Check the Mac installation and dependencies").readable(),
        cmd("demo", "", "Test agent access with sample data").readable()
            .note("This runs in memory. For an interactive sample vault, use chain tui --demo."),
        HELP,
    ]),
    KDBX,
    ("Items", &[
        cmd("search", "TEXT [--category CATEGORY]", "Search titles, tags, usernames and domains")
            .readable().example("chain search example --category login"),
        cmd("item list", LIST, "List items by title or category").shortcut("list").readable()
            .example("chain list --category api-key"),
        cmd("item inspect", "ID", "Show field names and tags without values").shortcut("inspect").readable()
            .note("Use chain list to find the item ID. See chain get --help to read one field.")
            .example("chain --vault UUID inspect ID"),
        cmd("show", "ID [(--field FIELD | --totp) --reveal]", "Inspect an item or reveal one value").note(SHOW),
        cmd("item get", "ID --field FIELD --reveal", "Reveal one field after authentication").shortcut("get")
            .note("Use chain inspect ID in the same vault to find the field name. Logins use password and API keys usually use value. The secret goes to stdout as JSON in the value field.")
            .example("chain --vault UUID get ID --field password --reveal"),
        cmd("item create", ADD, "Add an entry from JSON").shortcut("add").note(INPUT),
        cmd("item edit", REPLACE, "Edit an entry").shortcut("edit").note("For one field use chain edit ID --field FIELD --stdin --expected-revision TOKEN. For a file vault use --stdin-json with masterPassword and value."),
        cmd("item delete", "ID --yes [--permanent]", "Move an entry to the trash").shortcut("rm")
            .note("Use chain trash restore to undo a move. --permanent skips the trash and cannot be undone."),
        cmd("login add", "--label NAME [--url URL] [--stdin-json]", "Save a login")
            .note("The prompts hide both fields. For a script, pipe a JSON object with username and password using --stdin-json.")
            .example("chain login add --label Example --url https://example.com"),
        cmd("login list", "", "List saved logins").readable(),
        cmd("login verify", "ID", "Check a login without revealing it"),
        GENERATE,
        cmd("clip", "ID (--field FIELD | --totp)", "Copy one field or code on Mac").note(CLIP),
        cmd("security check", "[--breaches]", "Review password health").shortcut("analyze")
            .note("Checks run locally. With --breaches, Chain sends five-character password hash prefixes to api.pwnedpasswords.com."),
    ]),
    ("Vaults", &[
        cmd("vault list", "", "List vault names, local aliases and UUIDs").readable()
            .note("Use --vault with a Keychain UUID or alias. Use --db with a registered KeePass UUID or alias for agent commands. Database commands still take file paths. Renaming a vault leaves its alias unchanged.")
            .example("chain --vault my-company list"),
        cmd("vault alias", "(--vault UUID|ALIAS | --db UUID|ALIAS) --name NEW", "Change a local alias without renaming the vault")
            .note("Use 1 to 64 lowercase ASCII letters, digits and single hyphens. My Company becomes my-company, then my-company-2. Previous aliases stay reserved for that vault. Generated configurations keep the UUID.")
            .example("chain vault alias --vault my-company --name work"),
        cmd("vault status", "", "Show the vault, item count and grants").shortcut("status").readable()
            .example("chain --vault UUID status"),
        cmd("vault init", "[--name NAME]", "Initialize the selected vault"),
        cmd("vault create", "--name NAME", "Create a Keychain vault (files and keys up to 16 KiB each)").example("chain vault create --name Work"),
        cmd("vault rename", "--name NAME", "Rename the selected vault"),
        cmd("vault delete", "--yes", "Delete the selected vault if empty"),
        cmd("vault drive-folder", "", "Locate the Chain folder in iCloud Drive"),
    ]),
    ("Groups", projects!("group")),
    ("Favorites and trash", &[
        cmd("favorite list", "", "List favorites"),
        cmd("favorite get", "ITEM_ID", "Check whether an item is a favorite"),
        cmd("favorite add", "ITEM_ID --expected-revision TOKEN", "Mark an item as a favorite"),
        cmd("favorite rm", "ITEM_ID --expected-revision TOKEN", "Remove a favorite").shortcut("favorite delete"),
        cmd("archive list", "", "List archived items"),
        cmd("archive move", "ID --expected-revision TOKEN --yes", "Archive an item and revoke its grants"),
        cmd("archive restore", "ID --expected-revision TOKEN --yes", "Unarchive an item without restoring grants"),
        cmd("trash list", "[--summaries]", "List recently deleted items"),
        cmd("trash inspect", "ID [--expected-revision TOKEN]", "Inspect a deleted item"),
        cmd("trash restore", "ID --yes [--expected-revision TOKEN]", "Restore a deleted item"),
        cmd("trash purge", "ID --yes [--expected-revision TOKEN]", "Permanently delete a trashed item"),
    ]),
    ("Codes and Wi-Fi", &[
        cmd("totp import", "--label NAME (--stdin | --qr-file PATH) [--login ID]", "Add an authenticator from stdin or a QR image")
            .note("Use a private PNG file with --qr-file or send the setup URI on stdin."),
        cmd("totp link", "ID --login ID", "Link an authenticator to a login"),
        cmd("totp unlink", "ID", "Unlink an authenticator"),
        cmd("secret totp", "ID", "Generate a current code"),
        cmd("recovery-code add", "--label NAME [--service NAME] [--account NAME] --stdin", "Save a recovery code from stdin"),
        cmd("recovery-code list", "", "List recovery codes without values").readable(),
        cmd("recovery-code use", "ID --yes --reveal [--expected-revision TOKEN]", "Reveal a code and mark it used"),
        cmd("wifi add", "--label NAME --ssid SSID --authentication WPA|WEP|nopass [--hidden] --stdin", "Save a network with its password from stdin"),
        cmd("wifi list", "", "List saved networks").readable(),
        cmd("wifi qr", "ID --output PATH --reveal", "Save a Wi-Fi QR code to a new PNG")
            .note("The QR code contains the network credentials."),
    ]),
    ("Agents and audit", &[
        cmd("grant list", "[--agent NAME]", "Review existing grants").readable()
            .note("Filtering by agent also shows grants shared with all agents.")
            .example("chain grant list --agent build"),
        cmd("grant preview", GRANT, "Check access before granting it").note(ACCESS)
            .example("chain grant preview --agent build --items ID --fields value --ttl 900"),
        cmd("grant add", GRANT, "Grant access to specific fields").note(ACCESS),
        cmd("grant revoke", "ID", "Revoke one grant"),
        cmd("grant revoke-agent", "--agent NAME [--expected-revision TOKEN --yes [--include-any-agent]]", "Preview or revoke an agent's grants")
            .note("Preview first. Use the returned revision with --yes to revoke. Removing shared grants affects every agent."),
        cmd("agent instructions", "", "Print safe instructions for a Chain MCP client"),
        cmd("agent access", "((status|enable|disable) (--vault UUID|ALIAS | --db UUID|ALIAS) | (status|pause|resume) --device)", "Manage agent access for a vault or this Mac")
            .note("Use --vault for Keychain or --db for a KeePass registration. Changes require Mac authentication. Existing grants still apply. To check or pause all vaults, use chain agent access status|pause|resume --device.")
            .example("chain agent access enable --vault UUID"),
        cmd("agent config", "(--vault UUID|ALIAS | --db UUID|ALIAS) --agent NAME --client CLIENT [--no-prompt]", "Print a scoped MCP configuration")
            .note("Clients: opencode, claude, cursor, vscode. Aliases resolve to fixed UUIDs. Review the JSON before installing. Configuring a server grants no access."),
        cmd("agent reference", "ID --field FIELD (--vault UUID|ALIAS | --db UUID|ALIAS)", "Make a vault-scoped reference without reading a value"),
        cmd("agent resolve", "URI (--vault UUID|ALIAS | --db UUID|ALIAS)", "Validate a reference and print chain_read arguments")
            .note("Only accepts references for the specified vault. The agent still needs permission for this field."),
        cmd("agent monitor", "--vault UUID|ALIAS --agent NAME [--limit N] [--details]", "Show recent Keychain receipts for one agent")
            .note("Use --details to include the Chainpass tool or granted field on each receipt. Returns one snapshot. For a KeePass file use chain db audit FILE."),
        cmd("mcp", "[--vault UUID|ALIAS | --db UUID|ALIAS | --kdbx-vault UUID|ALIAS] --agent NAME [--no-prompt]", "Start an MCP server over stdio")
            .note("Start one server per vault. Use a UUID or local alias from chain vault list. For KeePass, use --db with an open sharing window. Both the Mac and the vault must allow agent access. The agent can find granted fields with chain_list, read one with chain_read and check receipts with chain_audit. --no-prompt denies reads that need approval.")
            .example("chain --vault UUID mcp --agent build"),
        cmd("audit", "[--actor human|agent:NAME] [--item ID] [--outcome OUTCOME] [--since ISO_DATE] [--until ISO_DATE] [--limit N]", "Show recent activity")
            .example("chain audit --outcome denied --limit 10"),
        cmd("audit verify", "", "Scan the history for requests missing a final receipt"),
        cmd("audit capacity", "[--increase-mib 1024|2048|4096|8192]", "Check or raise the local Keychain vault history limit")
            .note("Increasing the limit requires Mac authentication. Reopen existing sessions to use the new allowance."),
        cmd("audit rotate", "", "Checkpoint the encrypted history and keep all receipts")
            .note("Flush the journal into the database. This does not archive receipts or reset the database size limit."),
    ]),
    ("Developer keys", &[
        cmd("key discover", "[--home DIR] [--provider homebrew|macgpg|macports]", "Show OpenPGP fingerprints and signing availability").readable()
            .note("Inspect one existing GnuPG home. Defaults to GNUPGHOME or ~/.gnupg. Use --home for a trusted alternate directory. No private key export.")
            .example("chain key discover --provider macgpg"),
        cmd("key link", "NAME --fingerprint FINGERPRINT --vault UUID|ALIAS [--home DIR] [--provider homebrew|macgpg|macports]", "Link an existing GnuPG signer on this Mac")
            .note("Choose the full fingerprint of a signing key or subkey from key discover. The local link contains public identifiers and the provider location. Keep the entire original keyring."),
        cmd("key import", "SOURCE --label NAME (--vault UUID|ALIAS | --file PATH [--stdin-json])", KEY_IMPORT)
            .note("Use absolute paths and a private file up to 16 KiB in Keychain or 16 MiB in KeePass. Check protection and identity separately. Keychain backups are marked for iCloud sync. The original stays in place. No signing permission is granted."),
        cmd("key list", "(--vault UUID|ALIAS | --file PATH [--stdin-json]) [--files]", "List linked OpenPGP signers or stored key files").readable()
            .note("Keychain lists signer links by default. Use --files for backups. KeePass lists backups only. Use --json to see revisions for export.")
            .example("chain key list --files --vault UUID"),
        cmd("key export", "ID --output PATH --expected-revision TOKEN --reveal (--vault UUID|ALIAS | --file PATH [--stdin-json])", KEY_EXPORT)
            .note(KEY_OUTPUT),
        cmd("key refresh-label", "ID --expected-revision TOKEN --vault UUID|ALIAS", "Refresh one key file or signer label in Keychain Access")
            .note("Use the ID and revision from key list --json or key list --files --json. Updates the Keychain label and description only. The title, record revision, stored data and sync choice stay the same."),
        cmd("git commit", "--key NAME -m MESSAGE --vault UUID|ALIAS", "Sign the staged changes with a linked OpenPGP key")
            .note("Use a trusted repository. Review the staged changes first. Git runs its normal hooks. Chain asks for approval on each commit. GnuPG handles passphrases.")
            .example("chain git commit --key work -m Update --vault UUID"),
        cmd("pass config", "--client opencode --agent NAME --vault UUID|ALIAS --item ID --operation OP --target NAME", "Preview a Chainpass connection without saving settings or granting access")
            .note("Choose aws-identity with a profile, https-basic with a hostname, vercel-project or neon-project with a project ID, or gcp-project with a project number. Use a dedicated credential without read grants.")
            .example("chain pass config --client opencode --agent build --vault UUID --item ID --operation aws-identity --target work"),
        cmd("pass adopt", "--vault UUID|ALIAS --operation OP --target ID --stdin", "Save one project access token in iCloud Keychain with owner approval")
            .note("Pipe a dedicated Vercel or Neon token or a short-lived Google Cloud access token. Use vercel-project, neon-project or gcp-project. No automatic refresh."),
        cmd("pass mcp", "--agent NAME --vault UUID|ALIAS --item ID --operation OP --target NAME", "Request one fixed Chainpass operation with Mac approval on every use")
            .note("Keychain only. Use pass config to preview the launcher. A paused device or disabled vault blocks every operation.")
            .example("chain pass mcp --agent build --vault UUID --item ID --operation https-basic --target staging.example.org"),
        cmd("git mcp", "--agent NAME --vault UUID|ALIAS --key ID --repo DIR", "Start a Git-only MCP connection for one trusted repository")
            .note("Use a link ID from key list and the absolute worktree root. The only tool accepts a commit message. The owner must approve Git and local hooks, then the exact signing request. No read tools or unattended signing.")
            .example("chain git mcp --agent build --vault UUID --key ID --repo /path/to/project"),
        cmd("key ssh-add", "ID (--vault UUID|ALIAS | --file PATH)", "Load a selected SSH key into your current SSH agent for 15 minutes"),
        cmd("key aws-process", "ID --profile NAME (--vault UUID|ALIAS | --file PATH)", "Supply one static profile to an AWS credential_process pipe")
            .note("AWS receives usable credentials. Requires owner authentication. Standard output must be a pipe."),
    ]),
    ("Backup and transfer", &[
        cmd("backup", "--output PATH [--password-stdin]", "Create an encrypted backup")
            .note("Use a separate recovery password of at least 16 bytes. Chain prompts privately unless you use --password-stdin."),
        cmd("restore", "--file PATH [--apply] [--password-stdin]", "Preview restoring an encrypted backup")
            .note("Add --apply to restore records. Agent grants are never restored."),
        cmd("import", "FORMAT (--file PATH | --stdin) [--apply]", "Preview an import from CSV or JSON")
            .note("Formats: apple-csv, chrome-csv, firefox-csv, generic-csv and chain-json. Add --apply to save.")
            .example("chain import generic-csv --file logins.csv"),
        cmd("export", "--json --reveal --output PATH [--format snapshot-json|chain-json]", "Export plaintext records to a new file")
            .note("The file contains secrets. Choose chain-json to import the records again."),
        cmd("attachment export", "ID --field FIELD --output PATH --reveal", "Save an attachment to a new file"),
        cmd("attachment import", "SOURCE --label NAME", "Store a file up to 16 KiB in iCloud Keychain"),
        cmd("attachment read", "ID --field FIELD --reveal", "Read a small attachment as JSON with a name and base64 data"),
    ]),
    ("Fields and records", &[
        cmd("secret add", "--label NAME --category CATEGORY --stdin [--field FIELD]", "Add a field value from stdin"),
        cmd("secret update", "ID --field FIELD --stdin [--label NAME] [--expected-revision TOKEN]", "Update a field from stdin")
            .note("Pass the item's revision from show to refuse the edit if another writer changed the record."),
        cmd("secret list", LIST, "List item metadata").shortcut("ls").readable()
            .note("Use --codes to unlock and list authenticator entries and logins with codes. Use clip ID --totp to copy a current code."),
        cmd("secret get", "ID --field FIELD --reveal", "Reveal a single field"),
        cmd("secret delete", "ID --yes [--permanent]", "Trash an item or delete it permanently"),
        cmd("record add", ADD, "Add a complete record").note(INPUT),
        cmd("record replace", REPLACE, "Replace a complete record").note(INPUT),
        cmd("record inspect", "ID", "Inspect record metadata").readable(),
        cmd("record get", "ID --reveal", "Reveal a whole record and its revision"),
    ]),
    ("Diagnostics and integration", &[
        cmd("capabilities", "[--json]", "Report backend features and limits as JSON"),
        ENGINE,
        cmd("serve", "--stdio [--exit-on-lock] [--mac-password]", "Start a locked owner session over JSON-RPC")
            .note("For Chain's owner interface. Use chain mcp for agents."),
    ]),
];

const PORTABLE: &[Section] = &[KDBX,
(
    "Commands",
    &[
        GENERATE,
        cmd("tui", "[--demo | --kdbx FILE | --db UUID|ALIAS]", "Open the KeePass vault manager")
            .note("Run chain vault list for registered files. Press d on a vault to change the default for bare chain. Use --demo for sample data.")
            .example("chain tui --db work"),
        MENU,
        cmd("key import", "SOURCE --label NAME --file PATH [--stdin-json]", KEY_IMPORT).note(KEY_INPUT),
        #[cfg(not(windows))]
        cmd("key list", "--file PATH [--files] [--stdin-json]", "List stored key files").readable()
            .note("Use the absolute KeePass path. Each row contains only the item ID, label and revision."),
        #[cfg(windows)]
        cmd("key list", "--file PATH [--files | --links] [--stdin-json]", "List stored key files or local signing links").readable()
            .note("The default and --files list backups. Use --links for public fingerprints, local paths and link revisions on this PC."),
        #[cfg(windows)]
        cmd("key link", "NAME --fingerprint HEX --file PATH [--home DIR] [--provider gpg4win]", "Link an existing Gpg4win signer on this PC")
            .note("Use the full signing fingerprint from key discover. Unlock in a terminal and check the home and fingerprint before typing ALLOW. The private key stays with GnuPG. A link grants no signing or agent access."),
        #[cfg(windows)]
        cmd("key unlink", "ID --expected-revision TOKEN --file PATH", "Remove a signing link from this PC")
            .note("Get the ID and revision from key list --links --json. Unlock in a terminal and type ALLOW to remove only the link. The GnuPG key stays in its original home."),
        #[cfg(windows)]
        cmd("git commit", "--key NAME -m MESSAGE --file PATH", "Sign staged changes with a linked Gpg4win key")
            .note("Review git diff --cached in a trusted worktree root. Use a one-line subject up to 120 UTF-8 bytes and an absolute KeePass path. Type ALLOW to run Git and local hooks, then review the exact commit before signing. Check Git history before retrying."),
        #[cfg(windows)]
        cmd("git share", "--agent NAME --db UUID|ALIAS --key ID --repo DIR", "Review Git signing requests in a separate owner terminal")
            .note("Enable agent access for the vault. Use the link ID and a trusted worktree root. Check staged changes. Type ALLOW for local hooks, then review and approve the exact commit separately. Esc closes sharing."),
        #[cfg(windows)]
        cmd("git mcp", "--agent NAME --db UUID|ALIAS --key ID --repo DIR", "Offer only chain_git_commit over stdio")
            .note("Use the same arguments as git share. Only a single-line message up to 120 UTF-8 bytes is accepted. The owner must approve Git and the signature. Check git log before retrying."),
        cmd("key export", "ID --output PATH --expected-revision TOKEN --reveal --file PATH [--stdin-json]", KEY_EXPORT).note(KEY_OUTPUT),
        #[cfg(windows)]
        cmd("key discover", "[--home DIR] [--provider gpg4win]", "Show OpenPGP fingerprints and signing availability").readable()
            .note("Choose an existing private Gpg4win home on a local drive. Chain uses GNUPGHOME or the installed default when you omit --home. This lists public certificates without opening a vault."),
        #[cfg(windows)]
        cmd("key sign", "ID --file PATH --expected-revision TOKEN --fingerprint HEX --input PATH --output PATH [--stdin-json]", "Sign a file with an OpenPGP backup or local link")
            .note("For a backup, use the full signing fingerprint. GnuPG imports it into a temporary home. For a linked signer, run chain key sign --link ID --file PATH --expected-revision TOKEN --input PATH --output PATH. Check the hash and fingerprint in the terminal before typing ALLOW. Use private local folders and absolute paths. The input limit is 1 MiB. The signature needs a new output file."),
        #[cfg(windows)]
        cmd("key aws-process", "ID --profile NAME --file PATH", "Supply a saved AWS profile to a credential_process pipe")
            .note("Use the AWS profiles preview in Chain. Run the requesting program in a terminal. Unlock the KeePass file and type ALLOW only for a request you started. The program receives the selected credentials."),
        #[cfg(windows)]
        cmd("key ssh-add", "ID --file PATH", "Load a saved SSH key into a Git for Windows agent for 15 minutes")
            .note("Use a trusted Git for Windows agent with SSH_AUTH_SOCK set to its private local socket. Review the socket before typing ALLOW. Locking Chain leaves the key in the agent until expiry. The Windows OpenSSH service cannot enforce this lifetime."),
        cmd("vault list", "", "List registered KeePass vault names, local aliases and UUIDs").readable(),
        cmd("vault alias", "--db UUID|ALIAS --name NEW", "Change a local alias without renaming the vault")
            .note("Use 1 to 64 lowercase ASCII letters, digits and single hyphens. Old aliases stay reserved for that vault.")
            .example("chain vault alias --db my-company --name work"),
        #[cfg(not(windows))]
        cmd("agent config", "--db UUID|ALIAS --agent NAME --client CLIENT [--no-prompt]", "Print a scoped KeePass MCP configuration")
            .note("Choose opencode, claude, cursor or vscode. The preview uses the registered UUID and absolute executable path. Set permissions and open a sharing window in the terminal.")
            .example("chain agent config --db work --agent build --client opencode"),
        #[cfg(windows)]
        cmd("agent access", "((status|enable|disable) --db UUID|ALIAS | (status|pause) --device | resume --device --db UUID|ALIAS)", "Control agent access for one vault or pause this Windows catalog")
            .note("New vaults start with access off. Pause works while locked. To resume for all enabled vaults, unlock a vault registered before the pause. If none remain, use a current registration. Earlier versions cannot open a paused catalog or read updated permissions.")
            .example("chain agent access enable --db work"),
        #[cfg(windows)]
        cmd("agent config", "--db UUID|ALIAS --agent NAME --client CLIENT [--no-prompt]", "Print an MCP server configuration")
            .note("Clients: opencode, claude, cursor, vscode. The preview uses the vault UUID. It grants no access and never edits client settings."),
        #[cfg(windows)]
        cmd("agent reference", "ID --field FIELD --db UUID|ALIAS", "Make a field reference without reading the item")
            .note("A reference grants no access."),
        #[cfg(windows)]
        cmd("agent resolve", "URI --db UUID|ALIAS", "Check a field reference against one vault and print chain_read arguments")
            .note("Checks the store, vault and reference syntax. The sharing window checks the item and field on each read."),
        cmd(
            "mcp",
            "(--db UUID|ALIAS | --kdbx-vault UUID|ALIAS) --agent NAME [--no-prompt]",
            "Start an MCP server for a file vault over stdio",
        )
        .note("Open a sharing window first. Start one server per vault. The agent can find granted fields with chain_list, read one with chain_read and check receipts with chain_audit. --no-prompt denies reads that need approval.")
        .example(KDBX_MCP),
        ENGINE,
        HELP,
    ],
)];

impl Edition {
    pub fn commands(self) -> impl Iterator<Item = (&'static str, &'static Command)> {
        let sections = match self {
            Self::Mac => MAC,
            Self::Portable => PORTABLE,
        };
        sections
            .iter()
            .flat_map(|&(group, rows)| rows.iter().map(move |row| (group, row)))
            .filter(move |(_, cmd)| cfg!(windows) || self == Self::Mac || cmd.name != "db clip")
    }

    pub fn find(self, name: &str) -> Option<&'static Command> {
        self.commands()
            .map(|(_, c)| c)
            .find(|c| c.name == name || c.shortcut == Some(name))
    }

    pub fn is_group(self, topic: &str) -> bool {
        self.commands().any(|(_, c)| {
            c.name
                .strip_prefix(topic)
                .is_some_and(|s| s.starts_with(' '))
        })
    }
}
