import { DocsLayout } from "fumadocs-ui/layouts/docs";
import { navigation } from "@/lib/navigation";
import { source } from "@/lib/source";

const tabs = [
  { title: "Overview", url: "/docs", urls: new Set(["/docs"]) },
  { title: "Guides", url: "/docs/guide" },
  { title: "CLI", url: "/docs/cli" },
  { title: "TUI", url: "/docs/tui" },
  { title: "MCP server", url: "/docs/mcp" },
];

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <DocsLayout
      {...navigation}
      links={[{ text: "Releases", url: "/docs/guide/releases" }]}
      tabMode="top"
      tabs={tabs}
      tree={source.pageTree}
    >
      {children}
    </DocsLayout>
  );
}
