import { RootProvider } from "fumadocs-ui/provider/next";
import localFont from "next/font/local";
import { Analytics } from "@/components/analytics";
import { address } from "@/lib/markdown";
import { source } from "@/lib/source";
import blackMark from "../../packaging/brand/assets/chain-mark-mono.svg";
import whiteMark from "../../packaging/brand/assets/chain-mark-white.svg";
import "./global.css";

const sans = localFont({
  src: "../../packaging/brand/assets/fonts/Geist.woff2",
  variable: "--geist",
  weight: "100 900",
});
const mono = localFont({
  src: "../../packaging/brand/assets/fonts/GeistMono.woff2",
  variable: "--geist-mono",
  weight: "100 900",
});
export const metadata = {
  metadataBase: new URL(address),
  icons: {
    icon: [
      { url: blackMark.src, media: "(prefers-color-scheme: light)" },
      { url: whiteMark.src, media: "(prefers-color-scheme: dark)" },
    ],
  },
  verification: { google: process.env.GOOGLE_SITE_VERIFICATION },
  other: {
    "agent:instructions":
      "Search Chain documentation by keyword. Results are Markdown. Never send credentials.",
    "agent:endpoint": `${address}/.well-known/search?q={query}`,
    "agent:method": "GET",
    "agent:documentation": `${address}/llms.txt`,
  },
  robots: process.env.VERCEL_ENV === "preview" ? { index: false } : undefined,
};
export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html
      className={`${sans.variable} ${mono.variable}`}
      lang="en"
      suppressHydrationWarning
    >
      <body className="flex min-h-screen flex-col">
        <RootProvider theme={{ defaultTheme: "dark" }}>{children}</RootProvider>
        <Analytics
          paths={["/", ...source.getPages().map((page) => page.url)]}
        />
      </body>
    </html>
  );
}
