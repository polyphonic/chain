import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";

test("the developer homepage and share previews use the product tagline", async ({
  page,
  request,
}) => {
  const tagline = "Open-source password manager for humans and agents";
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    `${tagline}.`
  );
  await expect(page).toHaveTitle(`Chain · ${tagline}`);
  await expect(page.locator('meta[property="og:title"]')).toHaveAttribute(
    "content",
    `Chain · ${tagline}`
  );
  const overview = await request.get("/markdown");
  expect(await overview.text()).toContain(`${tagline}.`);
});

test("docs use the same separator and a complete share preview", async ({
  page,
}) => {
  await page.goto("/docs/cli");
  const title = "Command line · Chain Docs";
  await expect(page).toHaveTitle(title);
  await Promise.all(
    ["og:title", "twitter:title"].map((field) =>
      expect(
        page.locator(`meta[property="${field}"],meta[name="${field}"]`)
      ).toHaveAttribute("content", title)
    )
  );
  await expect(page.locator('meta[property="og:url"]')).toHaveAttribute(
    "content",
    "https://chainpass.dev/docs/cli"
  );
  await expect(page.locator('meta[property="og:image"]')).toHaveAttribute(
    "content",
    "https://chainpass.dev/social.png"
  );
});

for (const [scheme, mark] of [
  ["light", "mono"],
  ["dark", "white"],
]) {
  test(`${scheme} tabs use the approved mark`, async ({ page, request }) => {
    await page.goto("/");
    const icon = page.locator(
      `link[rel="icon"][media="(prefers-color-scheme: ${scheme})"]`
    );
    const url = await icon.evaluate((link: HTMLLinkElement) => link.href);
    const image = await request.get(url);
    expect(await image.body()).toEqual(
      await readFile(`../packaging/brand/assets/chain-mark-${mark}.svg`)
    );
  });
}

test("the home logo copies the original SVG, downloads the kit and opens the guide", async ({
  page,
}) => {
  await page.goto("/");
  const logo = page.locator("header a:has(.brand)");
  await expect(logo).toHaveAttribute("aria-haspopup", "menu");
  const menu = page.getByRole("menu", { name: "Chain brand" });
  await logo.click({ button: "right" });
  await expect(menu).toBeVisible();
  await menu.getByRole("menuitem", { name: "Copy logo as SVG" }).click();
  const svg = await readFile(
    "../packaging/brand/assets/chain-mark-white.svg",
    "utf8"
  );
  await expect
    .poll(() => page.evaluate(() => navigator.clipboard.readText()))
    .toBe(svg);
  await expect(page.getByText("Logo copied.", { exact: true })).toBeVisible();
  await expect(menu).toBeHidden();

  await logo.click({ button: "right" });
  const pending = page.waitForEvent("download");
  await menu.getByRole("menuitem", { name: "Download brand assets" }).click();
  const download = await pending;
  const { releases } = JSON.parse(
    await readFile("../packaging/brand/releases.json", "utf8")
  );
  expect(download.suggestedFilename()).toBe(
    `chain-brand-kit-v${releases[0].version}.zip`
  );
  const kit = await readFile(
    "../packaging/brand/downloads/chain-brand-kit.zip"
  );
  expect(kit.equals(await readFile(await download.path()))).toBe(true);
  await expect(menu).toBeHidden();
  await logo.click({ button: "right" });
  await menu.getByRole("menuitem", { name: "Brand guidelines" }).click();
  await expect(page).toHaveURL("/brand/");
  await expect(page).toHaveTitle("Chain Design");
});

test("docs logo shortcuts, menu navigation and home link work with the keyboard", async ({
  page,
}) => {
  await page.addInitScript(() => localStorage.setItem("theme", "light"));
  await page.goto("/docs");
  const logo = page.locator("#nd-sidebar a:has(.brand)");
  await expect(logo).toHaveAttribute("aria-haspopup", "menu");
  const menu = page.getByRole("menu", { name: "Chain brand" });
  await logo.press("Shift+F10");
  await expect(menu.getByRole("menuitem").first()).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(
    menu.getByRole("menuitem", { name: "Copy logo as SVG" })
  ).toBeFocused();
  await page.keyboard.press("End");
  await expect(
    menu.getByRole("menuitem", { name: "Brand guidelines" })
  ).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(logo).toBeFocused();
  await logo.press("ContextMenu");
  await expect(menu.getByRole("menuitem").first()).toBeFocused();
  await page.keyboard.press("Enter");
  const svg = await readFile(
    "../packaging/brand/assets/chain-lockup-black.svg",
    "utf8"
  );
  await expect
    .poll(() => page.evaluate(() => navigator.clipboard.readText()))
    .toBe(svg);
  await expect(logo).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL("/");
});

test("the logo menu handles blocked clipboard access and outside clicks", async ({
  page,
}) => {
  await page.goto("/");
  await page.evaluate(() => {
    Object.defineProperty(navigator, "clipboard", { value: undefined });
  });
  const logo = page.locator("header a:has(.brand)");
  const menu = page.getByRole("menu", { name: "Chain brand" });
  await logo.click({ button: "right" });
  await menu.getByRole("menuitem", { name: "Copy logo as SVG" }).click();
  await expect(
    page.getByText("Couldn’t copy. Download the brand assets instead.")
  ).toBeVisible();
  await logo.click({ button: "right" });
  await expect(menu).toBeVisible();
  await page.mouse.click(700, 350);
  await expect(menu).toBeHidden();
});

test.describe("touch logo", () => {
  test.use({
    hasTouch: true,
    isMobile: true,
    viewport: { width: 320, height: 510 },
  });
  test("long press fits the screen, outside tap dismisses and a short tap goes home", async ({
    page,
  }) => {
    await page.goto("/docs");
    const logo = page.locator("#nd-subnav a:has(.brand)");
    await expect(logo).toHaveAttribute("aria-haspopup", "menu");
    const menu = page.getByRole("menu", { name: "Chain brand" });
    const point = await logo.evaluate((el) => {
      const box = el.getBoundingClientRect();
      return { x: box.right - 4, y: box.bottom - 4 };
    });
    const client = await page.context().newCDPSession(page);
    await client.send("Input.dispatchTouchEvent", {
      type: "touchStart",
      touchPoints: [point],
    });
    await expect(menu).toBeVisible();
    await client.send("Input.dispatchTouchEvent", {
      type: "touchEnd",
      touchPoints: [],
    });
    await expect(menu).toBeInViewport({ ratio: 1 });
    await expect(page).toHaveURL("/docs");
    await page.touchscreen.tap(280, 400);
    await expect(menu).toBeHidden();
    await expect(page).toHaveURL("/docs");
    await logo.tap();
    await expect(page).toHaveURL("/");
  });
});

test("the brand guide includes Veil and the original release, and the wordmark returns home", async ({
  page,
}) => {
  await page.goto("/brand/");
  const notes = page.locator('[data-section="changelog"]');
  await expect(notes).toContainText("v1.1.1");
  await expect(notes).toContainText("18K and 999");
  await expect(notes).toContainText("v1.1.0");
  await expect(notes).toContainText("Veil banners");
  await expect(notes).toContainText("v1.0.0");
  await expect(notes).toContainText("The Chain brand guide");
  await expect(notes).not.toContainText("Earlier drafts");
  await page.locator("a.wordmark").click();
  await expect(page).toHaveURL("/");
});

test("the interactive brand guide and its downloads resolve under /brand/", async ({
  page,
  request,
}) => {
  await page.goto("/brand/");
  await expect(page).toHaveTitle("Chain Design");
  await expect(page).toHaveURL("/brand/");
  await expect(page.locator("main [data-section]")).toHaveCount(10);
  await expect(page.locator("#palette button").first()).toBeVisible();
  const themes = page.getByRole("group", { name: "Brand theme" });
  await expect(themes.getByRole("button")).toHaveText(["18K", "999"]);
  await expect(themes.getByRole("button", { pressed: true })).toHaveText("18K");
  await themes.getByRole("button", { name: "999", exact: true }).click();
  await expect(themes.getByRole("button", { pressed: true })).toHaveText("999");
  await expect(page.locator("#palette strong").last()).toHaveText("999 accent");
  await expect(page.locator(".hero-poster")).toHaveAttribute(
    "src",
    "assets/chain-silver.png"
  );
  await page.getByRole("link", { name: "Get the kit" }).click();
  await expect(page).toHaveURL("/brand/#downloads");
  const links = await page
    .locator("a[download]")
    .evaluateAll((items) =>
      items.map((item) => (item as HTMLAnchorElement).pathname)
    );
  expect(links).toContain("/brand/downloads/chain-brand-kit.zip");
  expect(links).toContain("/brand/assets/chain-avatar-silver-4096.png");
  await Promise.all(
    [...new Set(links)].map(async (path) => {
      expect(path.startsWith("/brand/"), path).toBe(true);
      expect((await request.head(path)).ok(), path).toBe(true);
    })
  );
});

test("brand directories keep their slash without exposing source or changing docs redirects", async ({
  request,
}) => {
  const [brand, viewer, docs, source] = await Promise.all([
    request.get("/brand"),
    request.get("/brand/geometry"),
    request.get("/docs/", { maxRedirects: 0 }),
    request.get("/brand/site/package.json"),
  ]);
  expect(new URL(brand.url()).pathname).toBe("/brand/");
  expect(new URL(viewer.url()).pathname).toBe("/brand/geometry/");
  expect(await viewer.text()).toContain("Chain interactive link");
  expect(docs.status()).toBe(308);
  expect(new URL(docs.headers().location, docs.url()).pathname).toBe("/docs");
  expect(source.status()).toBe(404);
});
