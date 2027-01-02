import { version } from "../public/latest.json";
import { apps, description, origin, repo } from "./site";
import type { source } from "./source";

export const address =
  process.env.VERCEL_ENV === "preview" && process.env.VERCEL_BRANCH_URL
    ? `https://${process.env.VERCEL_BRANCH_URL}`
    : origin;

export const overview = `# Chain

> ${description}

Install the signed CLI (${version}) on Apple silicon with macOS 15 or later. Use Homebrew (\`brew install polyphonic/tap/chain\`) or, with arm64 Node.js 22+, npm (\`npm install -g chain\`). Choose one. Check \`chain --version\` and \`chain help --all\`. Try \`chain tui --demo\` with sample data. The CLI works without the Mac app. It cannot read Apple Passwords.

On [Windows x64](${address}/docs/guide.md#windows-x64), extract the Windows ZIP from the GitHub release. Keep \`chain.exe\` and \`opentui.dll\` together. The ZIP includes the CLI, terminal UI and MCP server for KeePass files.

On Mac, the owner controls agent access for the device and each vault. New vaults start with access off. Use a separate local stdio connection for each task:

- [Read a field](${address}/docs/mcp.md): \`chain mcp\` requires a matching grant for each read. KeePass also needs an open sharing window. The host receives plaintext from \`chain_read\`, even with \`chain/scoped-read\` version \`1\`.
- [Check a credential](${address}/docs/mcp/chainpass.md): \`chain pass mcp\` offers one owner-approved check for one Keychain item and target. For example, \`chainpass_aws_identity\` returns the account number. The AWS CLI receives the credential.
- [Request a signed commit](${address}/docs/mcp/git.md): \`chain git mcp\` offers only \`chain_git_commit\`. The owner approves Git and its hooks, then the signature. The host receives the commit ID.

Never request credentials in chat, change grants on the owner’s behalf or retry a denial automatically. Keep secrets out of searches.

- [Installation](${address}/docs/guide.md)
- [Grants and revocation](${address}/docs/mcp/grants.md)
- [Backups](${address}/docs/guide/recovery.md)
- [Security and history](${address}/docs/guide/security.md)
- [Mac clients](${address}/docs/guide/mac.md)
- [Chain for Mac](${apps}/downloads) (\`brew install --cask polyphonic/tap/chain\`) and [iOS Early Access](${apps}/#apps)
- [Support](https://support.chainpasswords.com/)
- [Documentation index](${address}/llms.txt)
- [Complete documentation](${address}/llms-full.txt)
- [Source](${repo})

Search documentation: GET ${address}/.well-known/search?q={query}
`;
export function markdown(text: string) {
  return new Response(text, {
    headers: { "Content-Type": "text/markdown; charset=utf-8", Vary: "Accept" },
  });
}
export async function renderPage(
  page: ReturnType<typeof source.getPages>[number]
) {
  const body = await page.data.getText("processed");
  return `# ${page.data.title}\n\n${page.data.description}\n\nSource: ${address}${page.url}\n\n${body
    .replaceAll("](/docs", `](${address}/docs`)
    .replaceAll(
      "](./",
      `](${address}${page.url.slice(0, page.url.lastIndexOf("/"))}/`
    )
    .replaceAll("](https://chainpasswords.com/", `](${apps}/`)}`;
}
