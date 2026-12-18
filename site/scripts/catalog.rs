// Compile the same tables as `chain help` without building the native clients.
#[allow(dead_code)]
#[path = "../../rust/chain-engine/src/cli/catalog.rs"]
mod catalog;
use catalog::Edition;
use std::fmt::Write;

fn main() {
    let sections = [
        ("Getting started", "basics", "Find help, run the demo and check the signed Mac installation.",
         "Use `chain menu` if you know the task but can't remember its command. To browse records instead, run `chain` with no arguments. `chain demo` runs a sample access check; `chain tui --demo` opens the interactive library."),
        ("Items", "items", "Find a login, inspect an API key or update an item.",
         "Start with `chain --vault UUID list`. Copy the item ID, then inspect it in the same vault. A login's password and an API key's value use different field names. Before replacing a record, keep all fields you need and pass the revision you reviewed. See [record input](./records)."),
        ("Vaults", "vaults", "Create, name and select Chain vaults in Apple Keychain.",
         "Use `chain vault list` before a change. Put `--vault UUID` before the command to select a specific vault. Names help people identify vaults; scripts should use IDs. Empty a vault deliberately before deleting it. See [KeePass files](/docs/tui/keepass) for file vaults."),
        ("Projects", "projects", "Group related credentials without changing their grants.",
         "Save the catalog revision from `project list` before renaming or deleting a project. Use the item's revision for assignment. If another writer changed the data, read it again and review the new state. The [folder aliases](./folders) use the same catalog."),
        ("Favorites and trash", "trash", "Pin items, inspect deleted entries and recover mistakes.",
         "Read the current revision before changing a favorite. If you deleted the wrong item, list and inspect the trash, then restore the matching ID. Purge permanently removes the trashed entry. Verify your backup before proceeding."),
        ("Codes and Wi-Fi", "codes", "Save authenticator profiles, recovery codes and network credentials.",
         "Link an authenticator to a login to find the current code from that login. A setup URI contains the seed: use private input and keep QR files out of source control. Using a recovery code changes its state. An exported Wi-Fi QR can give anyone with the file network access."),
        ("Agents and audit", "grants", "Preview a field grant, start a local server and review receipts.",
         "Follow the [grant walkthrough](/docs/mcp/grants) before adding access. Use an agent-specific grant and a short lifetime. Check the matching actor and item in the audit log after testing. Rotating a log preserves previous segments."),
        ("Backup and transfer", "transfer", "Move records between systems or restore an encrypted archive.",
         "Preview imports and restores before adding `--apply`. Keep plaintext exports and attachments in a private directory. A plaintext export is readable without a recovery password. See [backup and restore](/docs/guide/recovery) for exclusions and conflict handling."),
        ("Fields and records", "records", "Choose between a single field change and a whole record replacement.",
         "Use `secret update` for one field. For a whole record, pipe JSON from a trusted process into `chain item create --stdin-json` or `chain record add --stdin-json`. This synthetic object shows the input shape:\n\n```json\n{\"version\":1,\"label\":\"Sandbox\",\"category\":\"api-key\",\"fields\":{\"value\":\"synthetic-example\"}}\n```\n\nReplacement can discard omitted fields. Review the complete object and its revision first. `record get` reveals every value, so keep stdout out of shell logs and agent transcripts."),
        ("Environment and files", "files", "Inspect environment files and open a registered Cryptomator vault.",
         "The environment commands report a plan. They cannot apply a migration or run a child process with injected secrets. For Cryptomator, inspect the directory, register it with private input, then list mounters from your trusted local engine. Unlocking makes files available through the chosen provider."),
        ("Diagnostics and integration", "diagnostics", "Check support locally and distinguish owner sessions from MCP.",
         "Compare `capabilities` with `help --json` before scripting. Capabilities describe the backend; help describes the parser. A successful self-test uses sample data and says nothing about device entitlements. Never give an agent access to the owner session."),
        ("Project aliases", "folders", "Use the folder spelling in older project scripts.",
         "A folder and a project refer to the same group. With `folder assign`, use `--folder`; with `project assign`, use `--project`. Deleting a group keeps its items."),
        ("Commands", "portable", "Check the smaller command set for the standalone terminal build.",
         "Use the binary at `rust/target/release/chain` after `make preview`. Open a file with `chain --kdbx /absolute/path/Personal.kdbx`. Manage that file in [Vault tools](/docs/tui/keepass). The signed Mac owner commands require a different build."),
    ];
    let mut total = 0;
    for (section, slug, description, intro) in sections {
        let edition = if section == "Commands" {
            Edition::Portable
        } else {
            Edition::Mac
        };
        let title = if section == "Commands" {
            "Portable CLI"
        } else {
            section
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
            if let Some(alias) = cmd.shortcut {
                writeln!(page, "\nShortcut: `chain {alias}`.").unwrap();
            }
            if !cmd.note.is_empty() {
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
    assert_eq!(
        total,
        Edition::Mac.commands().count() + Edition::Portable.commands().count()
    );
    println!("{total} command entries across both editions");
}
