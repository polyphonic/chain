import type { BaseLayoutProps } from "fumadocs-ui/layouts/shared";
import Image from "next/image";
import mark from "../../brand/assets/chain-mark-flat-gold.svg";
import { repo } from "./site";

export function Logo() {
  return (
    <span className="brand">
      <Image alt="" height={32} src={mark} unoptimized width={32} />
      Chain
    </span>
  );
}

export const navigation: BaseLayoutProps = {
  nav: { title: <Logo /> },
  githubUrl: repo,
  links: [
    { text: "Docs", url: "/docs", active: "nested-url" },
    { text: "Security", url: "/docs/guide/security" },
    { text: "Releases", url: "/docs/guide/releases" },
  ],
};
