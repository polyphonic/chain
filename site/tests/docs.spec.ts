import { expect, test } from "@playwright/test";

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
    request.get("/.well-known/search?q=Chain%20Bar"),
    request.get("/llms.txt"),
    request.get("/docs/guide/mac", { headers: { Accept: "text/markdown" } }),
  ]);
  expect(await search.text()).toContain("/docs/guide/mac");
  expect(await index.text()).toContain("/docs/guide/mac.md");
  expect(guide.headers()["content-type"]).toContain("text/markdown");
  expect(await guide.text()).toContain("chain vault drive-folder");
});
