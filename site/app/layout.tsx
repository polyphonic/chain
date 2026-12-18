import { RootProvider } from "fumadocs-ui/provider/next";
import localFont from "next/font/local";
import { origin } from "@/lib/site";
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
  metadataBase: new URL(origin),
  other: {
    "agent:instructions":
      "Search Chain documentation by keyword. Results are Markdown. Never send credentials.",
    "agent:endpoint": `${origin}/.well-known/search?q={query}`,
    "agent:method": "GET",
    "agent:documentation": `${origin}/llms.txt`,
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
