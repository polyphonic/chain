import { DocsLayout } from "fumadocs-ui/layouts/docs";
import {
  BookOpen,
  Compass,
  PanelsLeftBottom,
  Terminal,
  Waypoints,
} from "lucide-react";
import { navigation } from "@/lib/navigation";
import { apps } from "@/lib/site";
import { source } from "@/lib/source";

const sections = [
  {
    title: "Overview",
    description: "Try the demo",
    url: "/docs",
    urls: new Set(["/docs"]),
    icon: Compass,
  },
  {
    title: "Guides",
    description: "Setup and recovery",
    url: "/docs/guide",
    icon: BookOpen,
  },
  {
    title: "CLI",
    description: "Command reference",
    url: "/docs/cli",
    icon: Terminal,
  },
  {
    title: "TUI",
    description: "Terminal shortcuts",
    url: "/docs/tui",
    icon: PanelsLeftBottom,
  },
  {
    title: "MCP server",
    description: "Agent access and tools",
    url: "/docs/mcp",
    icon: Waypoints,
  },
].map(({ icon: Icon, ...section }) => ({
  ...section,
  icon: <Icon aria-hidden className="section-icon" strokeWidth={1.6} />,
}));

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <DocsLayout
      {...navigation}
      links={[
        { text: "Releases", url: "/docs/guide/releases" },
        { text: "Mac & iOS apps", url: `${apps}/#apps`, external: true },
      ]}
      searchToggle={{ full: { className: "order-last" } }}
      tabs={sections}
      tree={source.pageTree}
    >
      {children}
    </DocsLayout>
  );
}
