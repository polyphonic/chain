# Chain - The Password Manager for Humans and Agents

![A gold chain on black](chain.png)

I want a password manager I can leave. If I stop using Chain tomorrow, I should be able to open my vault with another tool, offline, without asking anyone to export it for me. That's what I mean by a sovereign vault.

I also want my agent to be able to sign in without knowing my password. If I paste a password into chat, the agent still has it after the job is done. I'd rather give it permission to sign in once.

## The vault I can take with me

I'd start with Apple Keychain for records I keep on my Mac. Windows Credential Manager and keyrings that implement the Linux Secret Service API are the native stores I'd look at on those platforms. I wouldn't try to keep three different keychains in sync.

For records I want on all three, I'd use KDBX 4, an openly documented encrypted file format. I want opening a vault from the terminal to be this ordinary:

```sh
chain --kdbx ./personal.kdbx
```

I choose the folder and what syncs it. If two machines edit the file offline, keep both copies until I can reconcile them. The passwords should travel with the file. Permission for an agent on my laptop to use one should stay on my laptop.

## What I'd let an agent do

I'd manage grants from the CLI. Agents would make requests through a local Model Context Protocol (MCP) server, with no access by default. Sometimes a field read is enough: let `build` see the staging *username* for ten minutes. The password on that same record stays private.

The first operation I'd try is `github.issues.create`. My agent finds a bug and drafts an issue. I review the repository, title and body. If I approve, a separate executor uses my token to file that issue and returns the issue number and URL. Asking for the token itself should still get a denial, even while the approval is valid. Later I should be able to see both requests in my local access log without finding the token there.

```mermaid
flowchart TD
    owner[Owner CLI] -->|issue or revoke grant| policy[Local policy and approval]
    agent[Agent] -->|request over stdio MCP| policy
    policy -->|approved action| executor[Isolated executor]
    vault[Vault] -->|token| executor
    executor -->|create approved issue| target[One repository]
    executor -->|issue result only| agent
    policy -->|decision| log[Local access log]
    executor -->|outcome| log
```

## Security

I don't want a Chain account or a second copy of the vault key on someone else's server. That also means nobody at Chain can reset the vault for me. My first recovery test would be to open a backup on a machine that's never had Chain installed.

We're not asking you to trust us. We're asking you to trust yourself.

[Security notes: who gets the secret, and what the log can prove](SECURITY.md)
