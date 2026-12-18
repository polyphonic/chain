import { origin } from "@/lib/site";

export const dynamic = "force-static";
export function GET() {
  const agents = [
    "*",
    "OAI-SearchBot",
    "ChatGPT-User",
    "Claude-SearchBot",
    "Claude-User",
    "PerplexityBot",
    "Perplexity-User",
    "Googlebot",
  ];
  return new Response(`${agents.map((agent) => `User-agent: ${agent}`).join("\n")}
Allow: /
Content-Signal: search=yes, ai-input=yes

Sitemap: ${origin}/sitemap.xml
`);
}
