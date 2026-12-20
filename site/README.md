# Chain developer site

The homepage and `/docs` share a Next.js app, Fumadocs search, local Geist fonts and the marks in `../brand/assets`. The design guide still builds independently. The npm package's file allowlist excludes this directory.

Use Node 24.2 or newer. From `site/`, run `npm ci` and `npm run dev`. Before committing, run `npm run check`, `npm test` and `npm run build`. The build creates website copies of the artwork, the setup skill archive and the release page. It needs the parent repository and no credentials.

- Edit `content/docs` and the section `meta.json` files. Fumadocs indexes these pages and provides the Markdown behind Copy Markdown and Open. Each page has a `.md` URL. The homepage and docs also accept `Accept: text/markdown`.
- The preview reference tracks the CLI vault work at `7b4edbc`. Run `npm run catalog -- /path/to/current/core` with that checkout and the pinned Rust toolchain. Commit the generated MDX and `scripts/catalog.sha256`. While the preview branch still contains the older table, CI verifies the digest of the generator and reference pages. Once the updated native table lands, `npm run catalog` regenerates directly from the repository. The shared KeePass commands appear once. Separate integrations stay out of the password manager reference.
- Run `npx playwright install chromium --only-shell` once. Use `npm run build:test` and `npm run test:browser` to test the clipboard, links and privacy controls. This build uses synthetic analytics settings. Playwright intercepts requests locally.
- Follow the [release workflow](../docs/releasing.md). The checked-in source for release notes is `releases/<version>.json`. The build never reads private drafts or contacts AI Gateway.
- The CLI and tap are pending publication. Check the package binary, dist-tag and Homebrew install on a clean Mac before changing the planned methods in `components/install.tsx`. Update the installation guide, setup prompt, skill and `lib/markdown.ts` together.

## Preview

The default branch is `production`. From a reviewed revision of the developer site, run `git push origin HEAD:preview` to trigger site CI and the protected Vercel preview. Pull requests and other branches skip both site builds. Keep `site/vercel.json` and the project ignore command restricted to `preview`. The project root is `site` and the build reads assets from its parent. On the preview branch, `CHAIN_APPS_PREVIEW` points to the protected consumer preview. Canonical URLs and the sitemap use `https://chainpass.dev`. Launch requires separate approval.

## Website analytics

The developer and consumer sites use the same Chain GA4 stream, Tag Manager container and PostHog project. Configure `NEXT_PUBLIC_GTM_ID`, `NEXT_PUBLIC_GA_ID` (fallback), `NEXT_PUBLIC_POSTHOG_KEY` and `NEXT_PUBLIC_POSTHOG_REGION` for production builds only. `GOOGLE_SITE_VERIFICATION` belongs to the separate `https://chainpass.dev/` Search Console property.

Visitors opt in separately on each site. On the developer site the control is at `/docs/guide/privacy`. Google’s linker runs only after opt-in. Check for `_gl` on links in both directions after launch. Group GA4 events by Hostname and PostHog events by `$host`. PostHog gets a fresh ID per page. `from_consumer` counts a matching referrer, `to_consumer` an outgoing click and `install_copy` a successful installer copy. A copy does not prove installation. Google uses the `chain_` prefix for these events. Keep the Tag Manager event allowlist in sync.

## Discovery checks

Check `/robots.txt`, `/sitemap.xml`, `/llms.txt`, `/llms-full.txt`, `/docs/mcp.md`, `/.well-known/search?q=chain_read` and `/.well-known/agent-skills/index.json`. The search API accepts public documentation queries only. The site does not host a vault or an HTTP MCP endpoint. Review public crawler access and DNS separately at launch.
