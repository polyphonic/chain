import { createHash } from "node:crypto";
import { expect, test } from "@playwright/test";
import latest from "../public/latest.json" with { type: "json" };

const staleSetup = /chain@next|pending publication|developer preview/iu;

test("the CLI badge, release page and Markdown identify the same release", async ({
  page,
  request,
}) => {
  const { version } = latest;
  await page.goto("/");
  const badge = page.getByRole("link", { name: `CLI ${version}`, exact: true });
  await expect(badge).toHaveAttribute("href", "/docs/guide/releases");
  await expect(page.getByRole("link", { name: "Windows x64" })).toHaveAttribute(
    "href",
    "/docs/guide#windows-x64"
  );
  await badge.click();
  await expect(page.locator("article h2").first()).toContainText(`${version}:`);
  const notes = await request.get("/docs/guide/releases.md");
  expect(await notes.text()).toContain(`chain@${version}`);
  await page.goto("/docs/guide#windows-x64");
  await expect(page.locator("#windows-x64")).toBeVisible();
  await expect(page.locator("article")).toContainText("opentui.dll");
});

test("the HTML and Markdown guides link to the same access controls", async ({
  page,
  request,
}) => {
  await page.goto("/docs/cli/grants");
  await page.getByRole("link", { name: "device and vault access" }).click();
  await expect(page).toHaveURL("/docs/mcp#check-access-on-mac");
  await expect(page.locator("#check-access-on-mac")).toBeVisible();
  const commands = [
    "chain agent access status --device",
    "chain agent access status --db UUID",
    "chain agent access disable",
  ];
  const [markdown, full] = await Promise.all([
    request.get("/docs/mcp.md"),
    request.get("/llms-full.txt"),
  ]);
  expect(markdown.headers()["content-type"]).toContain("text/markdown");
  const versions = await Promise.all([
    page.locator("article").textContent(),
    markdown.text(),
    full.text(),
  ]);
  for (const text of versions) {
    for (const command of commands) {
      expect(text).toContain(command);
    }
  }
});

test("the Mac guide is discoverable through search and Markdown", async ({
  request,
}) => {
  const [search, index, guide] = await Promise.all([
    request.get("/.well-known/search?q=AutoFill"),
    request.get("/llms.txt"),
    request.get("/docs/guide/mac", { headers: { Accept: "text/markdown" } }),
  ]);
  expect(await search.text()).toContain("/docs/guide/mac");
  expect(await index.text()).toContain("/docs/guide/mac.md");
  expect(guide.headers()["content-type"]).toContain("text/markdown");
  const text = await guide.text();
  expect(text).toContain("chain vault drive-folder");
  expect(text).toContain("TestFlight");
  expect(text).toContain("https://chainpasswords.com/downloads");
  expect(text).toContain("brew install --cask polyphonic/tap/chain-beta");
  expect(text).toContain("https://chainpasswords.com/#apps");
});

test("the setup and MCP guides describe the public CLI", async ({
  request,
}) => {
  const [intro, setup, tools, catalog] = await Promise.all(
    ["/llms.txt", "/docs/guide.md", "/docs/mcp/tools.md", "/llms-full.txt"].map(
      async (path) => (await request.get(path)).text()
    )
  );
  for (const text of [intro, setup, catalog]) {
    expect(text).not.toContain("chainpasswords.com/beta");
    expect(text).toContain("brew install polyphonic/tap/chain");
    expect(text).not.toContain("brew install polyphonic/chain/tap");
    expect(text).toContain("npm install -g chain");
    expect(text).not.toMatch(staleSetup);
  }
  for (const text of [intro, tools, catalog]) {
    expect(text).toContain("chain_read");
    expect(text).toContain("plaintext");
    expect(text).toContain("chainpass_aws_identity");
    expect(text).toContain("chain_git_commit");
  }
});

test("all guide links resolve to published pages and headings", async ({
  page,
}) => {
  await page.goto("/docs");
  // Resolve the canonical sitemap against the local build, including MDX slugs.
  const broken = await page.evaluate(async () => {
    const parser = new DOMParser();
    const sitemap = parser.parseFromString(
      await (await fetch("/sitemap.xml")).text(),
      "application/xml"
    );
    const paths = Array.from(
      sitemap.querySelectorAll("loc"),
      (loc) => new URL(loc.textContent).pathname
    ).filter((path) => path.startsWith("/docs"));
    const pages = new Map<string, Document>();
    await Promise.all(
      paths.map(async (path) => {
        const response = await fetch(path);
        if (!response.ok) {
          throw new Error(`${path}: ${response.status}`);
        }
        pages.set(
          path,
          parser.parseFromString(await response.text(), "text/html")
        );
      })
    );
    const failures: string[] = [];
    if (!pages.has("/docs")) {
      failures.push("Missing /docs in sitemap");
    }
    for (const [path, doc] of pages) {
      for (const link of doc.querySelectorAll("article a[href]")) {
        const href = link.getAttribute("href") ?? "";
        const url = new URL(href, `https://chainpass.dev${path}`);
        if (
          url.hostname !== "chainpass.dev" ||
          !url.pathname.startsWith("/docs")
        ) {
          continue;
        }
        const target = pages.get(url.pathname);
        const id = decodeURIComponent(url.hash.slice(1));
        if (!target || (id && !target.querySelector(`#${CSS.escape(id)}`))) {
          failures.push(`${path} links to ${href}`);
        }
      }
    }
    return failures;
  });
  expect(broken).toEqual([]);
});

test("the setup skill download matches its discovery digest", async ({
  request,
}) => {
  const index = await request.get("/.well-known/agent-skills/index.json");
  const { skills } = await index.json();
  const setup = skills.find(
    (skill: { name: string }) => skill.name === "chain-setup"
  );
  expect(setup.url).toBe("/.well-known/agent-skills/chain-setup.tar.gz");
  const download = await request.get(setup.url);
  expect(download.ok()).toBe(true);
  const digest = createHash("sha256")
    .update(await download.body())
    .digest("hex");
  expect(setup.digest).toBe(`sha256:${digest}`);
});
