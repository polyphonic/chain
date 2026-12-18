import { RootProvider } from "fumadocs-ui/provider/next";
import localFont from "next/font/local";
import { address } from "@/lib/markdown";
import "./global.css";

const sans = localFont({
  src: "../../brand/assets/fonts/Geist.woff2",
  variable: "--geist",
  weight: "100 900",
});
const mono = localFont({
  src: "../../brand/assets/fonts/GeistMono.woff2",
  variable: "--geist-mono",
  weight: "100 900",
});
export const metadata = {
  metadataBase: new URL(address),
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
      </body>
    </html>
  );
}
