import { HomeLayout } from "fumadocs-ui/layouts/home";
import {
  ArrowUpRight,
  ChevronRight,
  PanelsLeftBottom,
  Terminal,
  Waypoints,
} from "lucide-react";
import Link from "next/link";
import { Install } from "@/components/install";
import { LinkArt } from "@/components/link-art";
import { Logo, navigation } from "@/lib/navigation";
import {
  apps,
  description,
  metadata as makeMetadata,
  origin,
  repo,
  title,
} from "@/lib/site";
import { version } from "../public/latest.json";

export const metadata = makeMetadata("/", title, description);
const paths = [
  {
    slug: "cli",
    icon: Terminal,
    title: "Command line",
    text: "Find a login, check for reused passwords or copy a field without printing it.",
  },
  {
    slug: "tui",
    icon: PanelsLeftBottom,
    title: "Terminal UI",
    text: "Search across logins, edit a record or switch vaults with the keyboard.",
  },
  {
    slug: "mcp",
    icon: Waypoints,
    title: "MCP server",
    text: "Let an agent check an AWS account or request a signed Git commit with your approval.",
  },
];
const schema = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "Chain",
  url: origin,
  description,
  applicationCategory: "SecurityApplication",
  operatingSystem: "macOS 15 or later",
  processorRequirements: "Apple silicon",
  softwareVersion: version,
  license: `${repo}/blob/production/LICENSE`,
  publisher: { "@type": "Organization", name: "Polyphonic" },
  softwareHelp: `${origin}/docs`,
  sameAs: repo,
};

export default function Home() {
  return (
    <HomeLayout {...navigation} className="home">
      <script type="application/ld+json">{JSON.stringify(schema)}</script>
      <div className="wrap hero">
        <div className="intro">
          <Link className="preview" href="/docs/guide/releases">
            <i />
            CLI {version} <ChevronRight size={14} />
          </Link>
          <h1>
            Passwords and secrets
            <br />
            <span>for humans and agents.</span>
          </h1>
          <p className="lead">
            Open KeePass files and Chain vaults in iCloud Keychain from your Mac
            terminal. Choose which fields an agent can read over MCP.
          </p>
          <Install />
        </div>
        <LinkArt />
      </div>
      <section aria-label="Documentation" className="paths">
        <div className="wrap">
          {paths.map(({ slug, icon: Icon, title: name, text }) => (
            <Link href={`/docs/${slug}`} key={slug}>
              <div>
                <Icon size={23} />
                <h2>{name}</h2>
                <ArrowUpRight size={18} />
              </div>
              <p>{text}</p>
            </Link>
          ))}
        </div>
      </section>
      <section className="wrap scope">
        <div>
          <h2>What can an agent read?</h2>
          <p>
            Agent access starts off. If a build needs a test API key for 15
            minutes, preview a grant for its <code>value</code> field. The
            preview changes no permissions.
          </p>
          <p>
            A read gives the host the key in plaintext. Revoking the grant stops
            future reads. If the agent only needs to check which AWS account a
            profile uses, Chainpass can return the account number without giving
            the host the credential.
          </p>
          <Link href="/docs/mcp/grants">
            Walk through a grant <ChevronRight size={16} />
          </Link>
        </div>
        <div className="example">
          <div>
            <Terminal size={17} />
            Signed Mac CLI
          </div>
          <pre>
            <code>
              <span>$ </span>
              {
                "chain --vault UUID grant preview \\\n    --agent build \\\n    --items ID \\\n    --fields value \\\n    --ttl 900"
              }
            </code>
          </pre>
        </div>
      </section>
      <footer>
        <div className="wrap">
          <Logo />
          <Link href="/docs/guide/privacy">Website privacy</Link>
          <Link href="/docs/guide/contributing">Contributing</Link>
          <a href={`${apps}/beta`}>App beta waitlist</a>
          <a href="https://support.chainpasswords.com/">Support</a>
          <a href="/llms.txt">llms.txt</a>
          <a href={`${repo}/blob/production/LICENSE`}>GPL-3.0-only</a>
          <a href={repo}>
            GitHub <ArrowUpRight size={14} />
          </a>
        </div>
      </footer>
    </HomeLayout>
  );
}
