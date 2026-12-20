import type { BaseLayoutProps } from "fumadocs-ui/layouts/shared";
import Image from "next/image";
import mono from "../../brand/assets/chain-mark-mono.svg";
import white from "../../brand/assets/chain-mark-white.svg";
import { apps, repo } from "./site";

export function Logo() {
  return (
    <span className="brand">
      <Image
        alt=""
        className="dark:hidden"
        height={32}
        src={mono}
        unoptimized
        width={32}
      />
      <Image
        alt=""
        className="hidden dark:block"
        height={32}
        src={white}
        unoptimized
        width={32}
      />
      Chain
    </span>
  );
}

// The Fumadocs external renderer forces noreferrer. Use normal navigation so
// the site's strict-origin-when-cross-origin policy sends only the origin.
export const appsLink = {
  text: "Mac & iOS apps",
  url: `${apps}/#apps`,
  external: false,
};

export const navigation: BaseLayoutProps = {
  nav: { title: <Logo /> },
  githubUrl: repo,
  links: [
    { text: "Docs", url: "/docs", active: "nested-url" },
    { text: "Security", url: "/docs/guide/security" },
    { text: "Releases", url: "/docs/guide/releases" },
    appsLink,
  ],
};
