import { overview, renderPage } from "@/lib/markdown";
import { source } from "@/lib/source";

export const dynamic = "force-static";
export async function GET() {
  const pages = await Promise.all(source.getPages().map(renderPage));
  return new Response([overview, ...pages].join("\n\n"));
}
