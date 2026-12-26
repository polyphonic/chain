import type { Metadata } from "next";

export const origin = "https://chainpass.dev";
export const apps =
  process.env.VERCEL_ENV === "preview" && process.env.CHAIN_APPS_PREVIEW
    ? process.env.CHAIN_APPS_PREVIEW
    : "https://chainpasswords.com";
export const repo = "https://github.com/polyphonic/chain";
export const branch =
  process.env.VERCEL_GIT_COMMIT_REF === "preview" ? "preview" : "production";
export const product = "Open-source password manager";
export const audience = "for humans and agents";
export const title = `Chain | ${product} ${audience}`;
export const description = `${product} ${audience}. Open KeePass files or iCloud Keychain vaults from your Mac terminal. Choose which fields agents can read over MCP.`;

export function metadata(
  path: string,
  name: string,
  summary: string
): Metadata {
  const url = origin + path;
  return {
    title: name,
    description: summary,
    alternates: {
      canonical: url,
      types: { "text/markdown": path === "/" ? "/markdown" : `${path}.md` },
    },
    openGraph: {
      type: "website",
      siteName: "Chain",
      title: name,
      description: summary,
      url,
      images: ["/social.png"],
    },
    twitter: {
      card: "summary_large_image",
      title: name,
      description: summary,
      images: ["/social.png"],
    },
  };
}
