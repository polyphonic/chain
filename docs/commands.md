# Chain commands on Mac

Use `chain` to open your default vault or `chain tui` to choose one. Run `chain vault list` to find Keychain IDs and file paths. The Mac app may ask you to choose a file once to grant access. Removing a vault from a list keeps the vault and its backups.

```sh
chain --vault UUID favorite list
chain --vault /absolute/path/Example.kdbx favorite list
chain db favorite list /absolute/path/Example.kdbx
```

The last two commands do the same thing. Use `chain help COMMAND` to check flags and required revisions. `chain menu` searches the command index. `chain help --json` includes syntax for scripts.

## Owner and host

Each row starts with the words after `chain`. Choose one action from the second column.

| Command         | Actions                                                                                  |
| --------------- | ---------------------------------------------------------------------------------------- |
| `chain`         | `tui`, `menu`, `setup`, `doctor`, `demo`, `help`, `capabilities`                         |
| `vault`         | `list`, `status`, `init`, `create`, `rename`, `delete`, `drive-folder`, `migrate-legacy` |
| `chain`         | `search`, `show`, `generate`, `clip`                                                     |
| `item`          | `list`, `inspect`, `get`, `create`, `edit`, `delete`                                     |
| `favorite`      | `list`, `get`, `add`, `rm`                                                               |
| `folder`        | `list`, `create`, `rename`, `assign`, `rm`, `repair`                                     |
| `attachment`    | `import`, `read`, `export`                                                               |
| `trash`         | `list`, `inspect`, `restore`, `purge`                                                    |
| `login`         | `add`, `list`, `verify`                                                                  |
| `totp`          | `import`, `link`, `unlink`                                                               |
| `recovery-code` | `add`, `list`, `use`                                                                     |
| `wifi`          | `add`, `list`, `qr`                                                                      |
| `security`      | `check`                                                                                  |
| `grant`         | `list`, `preview`, `add`, `revoke`, `revoke-agent`                                       |
| `agent`         | `instructions`, `config`, `reference`, `resolve`, `monitor`                              |
| `audit`         | Run alone for recent activity, or use `verify`, `rotate`                                 |
| `chain`         | `backup`, `restore`, `import`, `export`                                                  |
| `secret`        | `add`, `update`, `list`, `get`, `delete`, `totp`                                         |
| `record`        | `add`, `replace`, `inspect`, `get`                                                       |
| `chain`         | `init`, `mcp`, `serve`                                                                   |
| `env`           | `init`, `migrate`, `recover`                                                             |
| `files`         | `inspect`, `add`, `list`, `mounters`, `unlock`                                           |
| `engine`        | `self-test`                                                                              |

Shortcuts include `list`, `ls`, `inspect`, `get`, `add`, `edit`, `rm`, `analyze` and `status`. Use `rm` or `delete` to move an item to Trash. `favorite rm` only removes the favorite mark. `folder rm` on Keychain keeps the items in the vault.

## File vaults

Put the file path after the action, as in `chain db folder list FILE`. For the shared commands, you can put `--vault FILE` first instead. Keep file registration IDs for [agent connections](mcp.md).

| Command         | Actions                                                                 |
| --------------- | ----------------------------------------------------------------------- |
| `db`            | `create`, `info`, `change-key`, `import`, `merge`, `backup`, `recover`  |
| `db`            | `list`, `search`, `inspect`, `show`, `get`, `clip`, `add`, `edit`, `rm` |
| `db`            | `analyze`, `status`, `audit`                                            |
| `db favorite`   | `list`, `get`, `add`, `rm`                                              |
| `db folder`     | `list`, `create`, `rename`, `assign`, `rm`                              |
| `db attachment` | `import`, `read`, `add`, `export`, `rm`                                 |
| `db trash`      | `list`, `restore`, `purge`                                              |

`attachment import` creates a small file item. `attachment add` attaches a binary to an existing entry. `attachment rm` removes that binary from the current entry. `delete` and `remove` also work in place of `rm` for attachments, favorites and folders. A file folder must be empty before you remove it.

Older scripts can keep using `kdbx`, `db-create`, `db-info`, `db-edit`, `groups`, `group-rename`, `--group` and flat actions such as `favorite-add` and `attachment-rm`. For examples with review tokens, see [file vaults](keepass-vaults.md).
