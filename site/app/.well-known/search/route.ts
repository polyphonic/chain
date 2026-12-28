import { address, markdown } from "@/lib/markdown";
import { index } from "@/lib/search";

export async function GET(request: Request) {
  const query = new URL(request.url).searchParams.get("q")?.trim();
  if (!query) {
    return markdown(
      "# Search Chain documentation\n\nGET /.well-known/search?q=grant\n\nUse up to 200 characters. Never submit credentials."
    );
  }
  if (query.length > 200) {
    return new Response("Query too long", { status: 400 });
  }
  const results = await index.search(query);
  const rows = results
    .slice(0, 16)
    .map((hit) => `- [${hit.url}](${address}${hit.url}) ${hit.content}`);
  return markdown(
    `# Chain search results\n\n${rows.join("\n") || "No matching pages."}`
  );
}
