// Compile the same tables as `chain help` without building the native clients.
use catalog::Edition;
use std::fmt::Write;

fn main() {
    let factor_note = Edition::Mac
        .find("db create")
        .expect("KeePass catalog required")
        .note;
    let sections = [
        ("Getting started", "basics", "Find help, run the demo and check the signed Mac installation.",
         "Use `chain menu` to look up a command. Run `chain` to open your default vault or `chain tui` to choose one. `chain demo` runs a sample access check. `chain tui --demo` opens an interactive library with sample data."),
        ("Items", "items", "Find a login, inspect an API key or update an item.",
         "Run `chain --vault UUID ls`, then `chain --vault UUID show ID` to see the field names and revision. A login usually has a `password` field. An API key usually has `value`. To change a field, use the revision you just reviewed. See [record input](./records)."),
        ("Vaults", "vaults", "Find a KeePass file or create and manage Chain vaults in Apple Keychain.",
         "Run `chain vault list --json` for names, aliases and UUIDs. For `keychain`, use `--vault UUID` or a local alias. For `keepass`, use `--vault FILE` with an absolute path for item commands. [Agent connections](/docs/mcp#keepass) use `--db` with the terminal registration ID or alias.\n\nThe create, rename and delete commands here apply to Keychain. For a new KeePass file, use `chain vault drive-folder` to locate **iCloud Drive → Chain**, then [chain db create](./db#chain-db-create) with an unused path."),
        ("Folders", "folders", "Group Keychain records without changing their permissions.",
         "Use the catalog revision from `folder list` to rename or delete a folder. Use the item's revision for `folder assign`. Removing a folder leaves the items in your vault. KeePass uses [nested folders](./db#chain-db-folder-list) and requires an empty folder before removal."),
        ("Favorites and trash", "trash", "Pin items, inspect deleted entries and recover mistakes.",
         "Read the current revision before changing a favorite. If you deleted the wrong item, list and inspect the trash, then restore the matching ID. Purge permanently removes the trashed entry. Verify your backup before proceeding."),
        ("Codes and Wi-Fi", "codes", "Save authenticator profiles, recovery codes and network credentials.",
         "Link an authenticator to a login to find the current code from that login. A setup URI contains the seed: use private input and keep QR files out of source control. Using a recovery code changes its state. An exported Wi-Fi QR can give anyone with the file network access."),
        ("Agents and audit", "grants", "Preview a field grant, start a local server and review receipts.",
         "Check [device and vault access](/docs/mcp#check-access-on-mac) before connecting a client. For a field read, give one agent a [short-lived grant](/docs/mcp/grants). A successful read sends the field value to the host. To check a credential without giving it to the host, use [Chainpass](/docs/mcp/chainpass).\n\nThe `grant` and `audit` commands below apply to Keychain. For KeePass, use [Agent permissions](/docs/tui/keepass#share-one-field) and `chain db audit FILE`."),
        ("Developer keys", "keys", "Link a GnuPG signer, use a stored key or set up a Chainpass check on Mac.",
         "For [Git signing](/docs/guide/keys), use a local link to an existing key. A key file saved as an attachment is a backup, not a signer. Only the owner can use the SSH and AWS helpers.\n\nFor agents, set up a separate [Chainpass check](/docs/mcp/chainpass) or [Git connection](/docs/mcp/git). Neither connection offers field reads. The Mac asks for approval on every request."),
        ("Files", "cryptomator", "Register a Cryptomator directory and unlock it with an external engine on Mac.",
         "For a KeePass database, use [chain db](./db) instead. For Cryptomator, `files add` stores the directory and password in the selected Chain Keychain vault. Registration checks local marker files. The external engine validates the vault on unlock.\n\nUse a trusted engine: it receives the password on stdin. Choose a provider from `files mounters`. For WebDAV, omit `--mount` and use `org.cryptomator.frontend.webdav.mount.FallbackMounter`."),
        ("Backup and transfer", "transfer", "Move records between systems or restore an encrypted archive.",
         "Preview imports and restores before adding `--apply`. Keep plaintext exports and attachments in a private directory. A plaintext export is readable without a recovery password. See [backup and restore](/docs/guide/recovery) for exclusions and conflict handling."),
        ("Fields and records", "records", "Choose between a single field change and a whole record replacement.",
         "To change one Keychain field, pipe the new value into `chain --vault UUID edit ID --field password --stdin --expected-revision TOKEN`. Use the revision from `show ID`. Leave off the trailing newline when sending a single value. For a whole record, pipe JSON from a trusted process into `chain item create --stdin-json` or `chain record add --stdin-json`. For example:\n\n```json\n{\"version\":1,\"label\":\"Sandbox\",\"category\":\"api-key\",\"fields\":{\"value\":\"synthetic-example\"}}\n```\n\nReplacement can discard omitted fields. Review the complete object and its revision first. `record get` reveals every value, so keep stdout out of shell logs and agent transcripts."),
        ("Database files", "db", "Work with KeePass files in the portable and signed Mac builds.",
         "Use an absolute path for `FILE`. Each command unlocks the database separately. `chain db list FILE` and `chain --vault FILE ls` both list entries. The signed Mac CLI can copy to the clipboard with the graphical app closed.\n\nUse the private prompts or pipe one JSON object with `masterPassword` and an optional `keyFile` path using `--stdin-json`. `add` and `edit` require JSON input. Never pass a password as an argument. See [editing a field](/docs/guide/keepass#edit-one-field) and [local history](/docs/guide/security#local-history)."),
        ("Diagnostics and integration", "diagnostics", "Check support locally and distinguish owner sessions from MCP.",
         "Compare `capabilities` with `help --json` before scripting. Capabilities describe the backend; help describes the parser. A successful self-test uses sample data and says nothing about device entitlements. Never give an agent access to the owner session."),
        ("Commands", "portable", "Check the smaller command set for the standalone terminal build.",
         "On x86-64 or ARM64 Linux with glibc, run `make linux` from the source checkout to build `dist/linux/chain`. Use `chain /absolute/path/Personal.kdbx` for the library or [chain db](./db) for individual file operations. `chain agent config` prints client settings for a registered KeePass vault. Keychain access and clipboard copies require the signed Mac build. The [package installers](/docs/guide) target macOS."),
    ];
    let mut total = 0;
    for (section, slug, description, intro) in sections {
        let edition = if section == "Commands" {
            Edition::Portable
        } else {
            Edition::Mac
        };
        let title = match section {
            "Commands" => "Portable CLI",
            "Database files" => "KeePass commands",
            "Files" => "Cryptomator",
            _ => section,
        };
        let mut page = format!("---\ntitle: {title}\ndescription: {description}\n---\n\n{intro}\n");
        let mut count = 0;
        for (_, cmd) in edition.commands().filter(|(group, _)| *group == section) {
            count += 1;
            write!(
                page,
                "\n## chain {}\n\n{}.\n\n```text\n{}\n```\n",
                cmd.name,
                cmd.summary,
                cmd.usage()
            )
            .unwrap();
            if let Some(alias) = cmd.shortcut.filter(|s| !s.starts_with("db db-")) {
                writeln!(page, "\nShortcut: `chain {alias}`.").unwrap();
            }
            // The signed Mac host is bundled with the CLI. The graphical app is optional.
            if matches!(cmd.name, "clip" | "db clip") {
                writeln!(page, "\nThe signed Mac CLI copies the value without printing it. It clears its copy after 30 seconds or when the code expires, whichever comes first. See [Mac clients](/docs/guide/mac).").unwrap();
            } else if !cmd.note.is_empty() && cmd.note != factor_note {
                writeln!(page, "\n{}", cmd.note).unwrap();
            }
            if !cmd.example.is_empty() {
                writeln!(page, "\n```sh\n{}\n```", cmd.example).unwrap();
            }
        }
        assert!(count > 0, "Missing section {section}");
        total += count;
        std::fs::write(format!("content/docs/cli/{slug}.mdx"), page).unwrap();
    }
    // The Mac clipboard command is the only exception to the shared file list.
    let files = |edition: Edition| {
        edition
            .commands()
            .filter(|(group, cmd)| *group == "Database files" && cmd.name != "db clip")
            .map(|(_, cmd)| cmd.usage())
            .collect::<Vec<_>>()
    };
    assert_eq!(files(Edition::Mac), files(Edition::Portable));
    assert!(Edition::Mac.find("db clip").is_some());
    assert!(Edition::Portable.find("db clip").is_none());
    let mac = Edition::Mac.commands().count();
    let portable = Edition::Portable.commands().count();
    assert_eq!(total + files(Edition::Mac).len(), mac + portable);
    println!("{total} reference entries ({mac} Mac, {portable} portable, including shared file commands)");
}
