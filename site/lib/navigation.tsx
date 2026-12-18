import type { BaseLayoutProps } from "fumadocs-ui/layouts/shared";
import Image from "next/image";
import gold from "../../brand/assets/chain-mark-flat-gold.svg";
import mono from "../../brand/assets/chain-mark-mono.svg";
import white from "../../brand/assets/chain-mark-white.svg";
import { repo } from "./site";

export function Logo({
  placement = "header",
}: {
  placement?: "header" | "footer";
}) {
  return (
    <span className="brand">
      {placement === "header" ? (
        <>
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
        </>
      ) : (
        <Image alt="" height={32} src={gold} unoptimized width={32} />
      )}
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
