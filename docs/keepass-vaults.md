# Open a KeePass vault

Open a KDBX 4.0 or 4.1 database with `chain --kdbx /absolute/path/to/Personal.kdbx`. Supply the master password and any original key file when prompted. The device catalog stores the location and a fingerprint. An unavailable or externally changed file must be located or reopened before editing. An agent grant is local to its registered vault; copying a database does not copy its grants.

Use F2 for file tools, including backup and group management. Keep encrypted backups and store the master factors independently. A successful local write to a provider-backed path does not prove a remote device received it. Consult the [KDBX specification](https://keepass.info/help/kb/kdbx.html) for file-format details.
