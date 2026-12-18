import { origin } from "@/lib/site";
import { source } from "@/lib/source";

export default function sitemap() {
  return [
    { url: origin },
    ...source.getPages().map((page) => ({ url: origin + page.url })),
  ];
}
