import type { Page } from "@playwright/test";
import { expect, test } from "@playwright/test";

const origin = "https://chainpass.dev";
const privacy = `${origin}/docs/guide/privacy`;
const preference = "chain.website.measurement";
const checkbox = "Share website analytics on this browser";
const analyticsHosts = /googletagmanager|posthog\.com/u;
const omitted =
  /_gl|private|secret|brew install|install -g|clipboard|#fragment/u;

test.afterEach(async ({ page }) => {
  // Stop the page issuing requests, then drain mocks before context disposal.
  await page.goto("about:blank");
  await page.unrouteAll({ behavior: "wait" });
});

async function intercept(page: Page, baseURL: string | undefined) {
  const events: { event: string; properties: Record<string, unknown> }[] = [];
  const scripts: string[] = [];
  await page.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (request.headers()["next-router-prefetch"]) {
      await route.abort();
      return;
    }
    if (url.origin === origin) {
      const response = await route.fetch({
        url: `${baseURL}${url.pathname}${url.search}`,
      });
      await route.fulfill({ response });
    } else if (url.hostname === "www.googletagmanager.com") {
      scripts.push(url.pathname);
      await route.fulfill({ contentType: "text/javascript", body: "" });
    } else if (url.hostname === "us.i.posthog.com") {
      events.push(request.postDataJSON());
      await route.fulfill({
        json: { status: 1 },
        headers: { "Access-Control-Allow-Origin": origin },
      });
    } else {
      await route.abort();
    }
  });
  return { events, scripts };
}

test("navigation sends the developer origin without the guide path or query", async ({
  page,
  baseURL,
}) => {
  await intercept(page, baseURL);
  const referrers: string[] = [];
  await page.route("https://chainpasswords.com/**", async (route) => {
    referrers.push(route.request().headers().referer);
    await route.fulfill({ body: "Chain apps", contentType: "text/html" });
  });
  await page.goto(`${origin}/docs/guide/mac?secret=private`);
  await page
    .locator("article")
    .getByRole("link", { name: "Download Chain for Mac" })
    .click();
  await expect(page).toHaveURL("https://chainpasswords.com/downloads");
  expect(referrers).toEqual([`${origin}/`]);
});

test("the two domains share reporting only after local consent", async ({
  page,
  baseURL,
}) => {
  const { events, scripts } = await intercept(page, baseURL);
  await page.goto(privacy);
  const consent = page.getByRole("checkbox", { name: checkbox });
  await expect(consent).toBeVisible();
  await expect(consent).not.toBeChecked();
  expect(events).toEqual([]);
  expect(scripts).toEqual([]);
  await consent.check();
  await expect.poll(() => events.length).toBe(1);
  await expect(consent).toBeChecked();
  await page.goto(`${origin}/?_gl=private#fragment`, {
    referer: "https://chainpasswords.com/blog?secret=value",
  });
  const names = () => events.map((event) => event.event);
  await expect.poll(names).toContain("from_consumer");
  expect(events[1].properties).toMatchObject({
    $host: "chainpass.dev",
    $current_url: `${origin}/`,
    $pathname: "/",
    $referring_domain: "chainpasswords.com",
    $process_person_profile: false,
    $geoip_disable: true,
  });
  await page.getByRole("button", { name: "Copy command" }).click();
  await expect.poll(names).toContain("install_copy");
  await page.getByRole("link", { name: "Read the docs" }).click();
  await expect.poll(() => events.at(-1)?.properties.$pathname).toBe("/docs");
  expect(events.at(-1)?.properties.distinct_id).not.toBe(
    events[1].properties.distinct_id
  );
  expect(names().filter((name) => name === "from_consumer")).toHaveLength(1);
  expect(names().filter((name) => name === "$pageview")).toHaveLength(3);
  expect(scripts).toEqual(["/gtm.js", "/gtm.js"]);
  const link = page
    .locator("article")
    .getByRole("link", { name: "Download Chain for Mac" });
  await expect(link).toHaveAttribute(
    "href",
    "https://chainpasswords.com/downloads"
  );
  await link.evaluate((el) =>
    el.addEventListener("click", (event) => event.preventDefault())
  );
  await link.click();
  await expect.poll(names).toContain("to_consumer");
  const google = await page.evaluate(
    () => (window as Window & { dataLayer?: unknown[] }).dataLayer
  );
  expect(google).toContainEqual(
    expect.objectContaining({
      0: "set",
      1: "linker",
      2: { domains: ["chainpasswords.com", "chainpass.dev"] },
    })
  );
  expect(google).toContainEqual(
    expect.objectContaining({ event: "chain_to_consumer", page_path: "/docs" })
  );
  expect(JSON.stringify({ events, google })).not.toMatch(omitted);
  await page.goto(privacy);
  await expect(consent).toBeChecked();
  await expect
    .poll(() => events.at(-1)?.properties.$pathname)
    .toBe("/docs/guide/privacy");
  const before = events.length;
  await consent.uncheck();
  await expect(consent).not.toBeChecked();
  await page.goto(`${origin}/docs/guide/mac`);
  await expect(
    page
      .locator("article")
      .getByRole("link", { name: "Download Chain for Mac" })
  ).toHaveAttribute("href", "https://chainpasswords.com/downloads");
  expect(events).toHaveLength(before);
});

for (const setting of ["globalPrivacyControl", "doNotTrack"]) {
  test(`${setting} overrides a saved opt-in`, async ({ page, baseURL }) => {
    const { events, scripts } = await intercept(page, baseURL);
    await page.addInitScript(
      ({ key, flag }) => {
        localStorage.setItem(key, "allow");
        Object.defineProperty(navigator, flag, {
          value: flag === "doNotTrack" ? "1" : true,
        });
      },
      { key: preference, flag: setting }
    );
    await page.goto(privacy);
    await expect(
      page.getByText("Analytics are off because", { exact: false })
    ).toBeVisible();
    expect([events, scripts]).toEqual([[], []]);
  });
}

test("preview origins stay untracked with a saved opt-in", async ({ page }) => {
  const analytics: string[] = [];
  await page.addInitScript(
    (key) => localStorage.setItem(key, "allow"),
    preference
  );
  await page.route(analyticsHosts, async (route) => {
    analytics.push(route.request().url());
    await route.abort();
  });
  await page.goto("/docs/guide/privacy");
  await expect(page.getByText("Analytics are off on this site.")).toBeVisible();
  await expect(page.getByRole("checkbox", { name: checkbox })).toHaveCount(0);
  expect(analytics).toEqual([]);
});
