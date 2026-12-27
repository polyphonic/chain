# Chain developer site

The homepage and `/docs` share a Next.js app, Fumadocs search, local Geist fonts and the marks in `../packaging/brand/assets`. The design guide still builds independently. The npm package's file allowlist excludes this directory.

Use Node 24.8 or newer. From `site/`, run `npm ci` and `npm run dev`. Before committing, run `npm run check`, `npm test` and `npm run build`. The build creates website copies of the artwork, the setup skill archive and the release page. It needs the parent repository and no credentials.

- Edit `content/docs` and the section `meta.json` files. Fumadocs indexes these pages and provides the Markdown behind Copy Markdown and Open. Each page has a `.md` URL. The homepage and docs also accept `Accept: text/markdown`.
- Run `npm run catalog` with the Rust toolchain in `../rust-toolchain.toml`. It compiles the same command table as `chain help` from this checkout. Edit section introductions in `scripts/catalog.rs`, then commit the regenerated MDX. CI regenerates the reference and checks the diff. Both editions share the KeePass pages. The Mac reference also covers the shipped Cryptomator commands.
- Run `npx playwright install chromium --only-shell` once. Use `npm run build:test` and `npm run test:browser` to check links and headings, search, Markdown, installer commands, clipboard behavior, privacy controls and the setup archive digest. This build uses synthetic analytics settings. Playwright intercepts requests locally.
- Follow the [release workflow](../docs/releasing.md). The checked-in source for release notes is `releases/<version>.json`. The build never reads private drafts or contacts AI Gateway.
- Both public installers track npm `latest`. Keep the installation guide, prompt, setup skill and `lib/markdown.ts` in sync. Verify both installers before marking notes `released`. The homepage version badge and changelog use the latest released entry, even when `package.json` has moved on.
- Right-click the header logo or use Shift+F10 to open the logo menu. The guide at `/brand/` uses the public files from `../packaging/brand`. Update the source there, not the generated copy in `public/brand`.

## Deployment

The Vercel project builds from `site` with access to its parent. The protected `preview` branch uses `CHAIN_APPS_PREVIEW` for app links. Canonical links use `https://chainpass.dev`. Keep other Git branches out of Vercel. Deploy an approved `production` commit only after checking the public release notes, links and installer examples. Check the custom hostname as well as the deployment ID.

## Website analytics

The developer and consumer sites use the same Chain GA4 stream, Tag Manager container and PostHog project. Configure `NEXT_PUBLIC_GTM_ID`, `NEXT_PUBLIC_GA_ID` (fallback), `NEXT_PUBLIC_POSTHOG_KEY` and `NEXT_PUBLIC_POSTHOG_REGION` for production builds only. `GOOGLE_SITE_VERIFICATION` belongs to the separate `https://chainpass.dev/` Search Console property.

Visitors opt in separately on each site. On the developer site the control is at `/docs/guide/privacy`. Google’s linker runs only after opt-in. Check for `_gl` on links in both directions after launch. Group GA4 events by Hostname and PostHog events by `$host`. PostHog gets a fresh ID per page. `from_consumer` counts a matching referrer, `to_consumer` an outgoing click and `install_copy` a successful installer copy. A copy does not prove installation. Google uses the `chain_` prefix for these events. Keep the Tag Manager event allowlist in sync.

## Discovery checks

Check `/robots.txt`, `/sitemap.xml`, `/llms.txt`, `/llms-full.txt`, `/docs/mcp.md`, `/.well-known/search?q=chain_read` and `/.well-known/agent-skills/index.json`. The search API accepts public documentation queries only. The site does not host a vault or an HTTP MCP endpoint. Review public crawler access and DNS separately at launch.
