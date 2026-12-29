# Chain records in Apple Keychain

An example login in Keychain Access:

| Field    | Example                                                         |
| -------- | --------------------------------------------------------------- |
| Name     | `Chain • Personal • Login • Example Mail`                       |
| Kind     | `Chain Login`                                                   |
| Account  | `bbbbbbbb-1234-4000-8000-000000000002`                          |
| Where    | `chain.v1.keychain.aaaaaaaa-1234-4000-8000-000000000001.record` |
| Comments | `category:login schema:1`                                       |

Use a title you are comfortable seeing in Keychain Access. Chain puts the vault name, type and item title in the searchable label. It never builds a label from a password, code, attachment contents or private key. Kind lets people sort by type. Comments give the category and, when known, the payload version. Chain never uses comments to find or decode a record.

## Lookup and upgrades

Within the configured access group, Chain stores generic passwords at these addresses:

| Entry                  | Service (Where)                         | Account     | Storage                        |
| ---------------------- | --------------------------------------- | ----------- | ------------------------------ |
| Vault                  | `chain.v1.keychain`                     | Vault UUID  | iCloud Keychain                |
| Item or folder catalog | `chain.v1.keychain.<vault UUID>.record` | Record UUID | iCloud Keychain or device only |
| Agent permission       | `chain.v1.keychain.<vault UUID>.grant`  | Grant UUID  | Device only                    |

Use lowercase, hyphenated UUIDs in these addresses and when displaying IDs. A rename changes the label and leaves the address intact. Two logins can have the same title. Preserve the exact account spelling for older services with their own lookup rules.

`chain.v1` identifies the service namespace. Item schemas 1 through 4 share it. For a new payload shape, teach readers to validate and decode it before enabling writers. Keep earlier versions readable. A reader that encounters an unsupported version must stop without replacing the record. Moving to a new namespace requires an explicit migration that can resume after interruption and account for other devices still using the old namespace.

The writer selects schema 1 for ordinary fields and tags, 2 for explicit field types, 3 for additional metadata and 4 for device-only storage. The highest applicable version wins. For example, making a login device-only changes its payload to schema 4. Renaming its Keychain label leaves the payload alone.

The Mac app uses `chain.mac.license` for its production activation and cached grant. Both show `Chain Entitlement` as Kind. The private activation and shared grant retain separate accounts and access groups. The app and AutoFill share a device-only editing trial marker at `chain.v1.editing-trial`. Its creation date sets the start of the trial.

## Display updates

Each record has an encoded summary in `kSecAttrGeneric` and a separately encoded value in `kSecValueData`. Metadata queries can read summaries without fetching credential values. Chain also compares the exact summary bytes during reads and conditional edits. Changes to UUID encoding, dates or summary fields need compatibility tests.

Display refresh compares Name, Kind and Comments and writes only changed fields. Item updates match the observed summary so a concurrent edit wins. A vault rename can use summaries alone. It preserves known version suffixes and omits unknown ones. A later authenticated refresh can fill in the version from the item.

Use `category:folder-catalog`, `category:vault`, `category:permission` and `category:audit-key` for the corresponding internal records. Files, key files, OpenPGP links and named secrets have distinct display categories even when their payloads use the secure note or API key format. User software licenses use `category:software-license`.
