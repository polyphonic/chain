# Chain developer site

The homepage and `/docs` share a Next.js app, Fumadocs search, local Geist fonts and the marks in `../brand/assets`. The design guide still builds independently. The npm package's file allowlist excludes this directory.

Use Node 24.2 or newer. From `site/`, run `npm ci` and `npm run dev`. Before committing, run `npm run check`, `npm test` and `npm run build`. The build creates website copies of the artwork, the setup skill archive and the release page. It needs the parent repository and no credentials.

- Edit `content/docs` and the section `meta.json` files. Fumadocs indexes these pages and provides the Markdown behind Copy Markdown and Open. Each page has a `.md` URL. The homepage and docs also accept `Accept: text/markdown`.
- The preview reference tracks the CLI vault work at `7b4edbc`. Run `npm run catalog -- /path/to/current/core` with that checkout and the pinned Rust toolchain. Commit the generated MDX and `scripts/catalog.sha256`. While the preview branch still contains the older table, CI verifies the digest of the generator and reference pages. Once the updated native table lands, `npm run catalog` regenerates directly from the repository. The shared KeePass commands appear once. Separate integrations stay out of the password manager reference.
- Run `npx playwright install chromium --only-shell` once, then `npm run test:browser` after the build to check command, setup and Markdown copying.
- Follow the [release workflow](../docs/releasing.md). The checked-in source for release notes is `releases/<version>.json`. The build never reads private drafts or contacts AI Gateway.
- The CLI and tap are pending publication. Check the package binary, dist-tag and Homebrew install on a clean Mac before changing the planned methods in `components/install.tsx`. Update the installation guide, setup prompt, skill and `lib/markdown.ts` together.

## Preview

Vercel uses `site` as the project root with access to source files outside it. Only `preview` builds automatically. The project ignore command also skips other Git branches. Keep the preview unindexed. Canonicals and the sitemap use `https://chainpass.dev`. Changing the production branch, aliases or protection requires a separate launch decision.

## Discovery checks

Check `/robots.txt`, `/sitemap.xml`, `/llms.txt`, `/llms-full.txt`, `/docs/mcp.md`, `/.well-known/search?q=chain_read` and `/.well-known/agent-skills/index.json`. The search API accepts public documentation queries only. The site does not host a vault or an HTTP MCP endpoint. Review public crawler access and DNS separately at launch.
