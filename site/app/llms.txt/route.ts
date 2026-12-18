import { address, overview } from "@/lib/markdown";
import { source } from "@/lib/source";

export const dynamic = "force-static";
export function GET() {
  const links = source
    .getPages()
    .map(
      (page) =>
        `- [${page.data.title}](${address}${page.url}.md): ${page.data.description}`
    );
  return new Response(`${overview}\n## Reference\n\n${links.join("\n")}\n`);
}
