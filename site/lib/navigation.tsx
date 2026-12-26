import type { BaseLayoutProps } from "fumadocs-ui/layouts/shared";
import { BrandMenu } from "@/components/brand-menu";
import { apps, repo } from "./site";

export { Logo } from "@/components/brand-logo";

// The Fumadocs external renderer forces noreferrer. Use normal navigation so
// the site's strict-origin-when-cross-origin policy sends only the origin.
export const appsLink = {
  text: "Join the app beta",
  url: `${apps}/beta`,
  external: false,
};

export const navigation: BaseLayoutProps = {
  slots: { navTitle: BrandMenu },
  githubUrl: repo,
  links: [
    { text: "Docs", url: "/docs", active: "nested-url" },
    { text: "Security", url: "/docs/guide/security" },
    { text: "Releases", url: "/docs/guide/releases" },
    appsLink,
  ],
};
