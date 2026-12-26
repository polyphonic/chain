import { markdown, overview, renderPage } from "@/lib/markdown";
import { source } from "@/lib/source";

export const dynamic = "force-static";
export function generateStaticParams() {
  return [
    { slug: [] },
    ...source.getPages().map((page) => ({ slug: ["docs", ...page.slugs] })),
  ];
}
export async function GET(
  _request: Request,
  { params }: { params: Promise<{ slug?: string[] }> }
) {
  const { slug } = await params;
  if (!slug?.length) {
    return markdown(overview);
  }
  const page = slug[0] === "docs" && source.getPage(slug.slice(1));
  return page
    ? markdown(await renderPage(page))
    : new Response("Page not found", { status: 404 });
}
