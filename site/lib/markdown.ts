import { apps, description, origin, repo } from "./site";
import type { source } from "./source";

export const address =
  process.env.VERCEL_ENV === "preview" && process.env.VERCEL_BRANCH_URL
    ? `https://${process.env.VERCEL_BRANCH_URL}`
    : origin;

export const overview = `# Chain

> ${description}

Chain is in developer preview. The native macOS 15+ installers are pending publication. Check the setup guide before installing. The legacy npm package lacks the CLI. Once installed, check \`chain --version\` and use \`chain tui --demo\` for sample data. The reference covers the development build. Check \`chain help --all\` for commands in your version. Chain cannot read Apple Passwords.

For agents, use the local stdio MCP server with a named launcher and an explicit, expiring grant. A successful read discloses plaintext to the host. Do not use this tool if a host must never receive the value. Never put credentials in a chat or search query.

- [Setup](${address}/docs/guide.md)
- [Agent access](${address}/docs/mcp.md)
- [Mac and iOS app preview](${apps}/#apps)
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
