/* biome-ignore-all lint/performance/noAwaitInLoops: Each tab replaces the previous clipboard value. */
import { expect, test } from "@playwright/test";

test("a release page cannot write over the next setup prompt", async ({
  page,
}) => {
  const markdownRequests: string[] = [];
  page.on("request", (request) => {
    if (request.url().endsWith("/docs/guide/releases.md")) {
      markdownRequests.push(request.url());
    }
  });
  await page.goto("/docs/guide/releases");
  await page.getByRole("button", { name: "Copy Markdown" }).click();
  const clipboard = () => page.evaluate(() => navigator.clipboard.readText());
  await expect.poll(clipboard).toContain("# Release notes");
  expect(markdownRequests).toEqual([]);
  await page.locator("#nd-sidebar a:has(.brand)").click();
  await expect(page).toHaveURL("/");
  const promptButton = page.getByRole("button", { name: "Copy agent prompt" });
  await expect(page.getByRole("tab")).toHaveCount(3);
  await promptButton.click();
  await expect
    .poll(clipboard)
    .toBe(await page.locator(".prompt p").textContent());
  for (const [name, command, availability] of [
    ["npm", "npm install -g chain@next", "Unpublished."],
    ["pnpm", "pnpm add -g chain@next", "Unpublished."],
    ["Homebrew", "brew install polyphonic/chain/tap", "still private."],
  ]) {
    await page.getByRole("tab", { name, exact: true }).click();
    await expect(page.getByRole("tabpanel")).toContainText(availability);
    await page.getByRole("button", { name: "Copy command" }).click();
    await expect.poll(clipboard).toBe(command);
    const prompt = await page.locator(".prompt p").textContent();
    expect(prompt).toContain(`I prefer ${name}`);
    expect(prompt).toContain(command);
    expect(prompt).toContain("If the package is unavailable, stop");
    expect(prompt).toContain("chain --version");
    expect(prompt).not.toContain("Release notes");
    await promptButton.click();
    await expect.poll(clipboard).toBe(prompt);
  }
});

for (const mode of ["missing", "rejected", "blocked"]) {
  test(`setup copy with clipboard access ${mode}`, async ({ page }) => {
    await page.goto("/");
    await page.evaluate(async (condition) => {
      await navigator.clipboard.writeText("# Release notes");
      if (condition === "missing") {
        Object.defineProperty(navigator, "clipboard", {
          value: undefined,
          configurable: true,
        });
      } else {
        Object.defineProperty(navigator.clipboard, "writeText", {
          value: () =>
            Promise.reject(new DOMException("Blocked", "NotAllowedError")),
        });
      }
      if (condition === "blocked") {
        document.execCommand = () => false;
      }
    }, mode);
    const prompt = await page.locator(".prompt p").textContent();
    const copy = page.getByRole("button", { name: "Copy agent prompt" });
    await copy.click();
    if (mode === "blocked") {
      await expect(copy).toHaveText("Copy manually");
      const field = page.getByRole("textbox", {
        name: "Clipboard unavailable",
      });
      await expect(field).toHaveValue(prompt ?? "");
      expect(
        await field.evaluate((el: HTMLTextAreaElement) =>
          el.value.slice(el.selectionStart, el.selectionEnd)
        )
      ).toBe(prompt);
      return;
    }
    await expect(copy).toHaveText("Copied");
    const pasted = await page.evaluate(() => {
      Reflect.deleteProperty(navigator, "clipboard");
      return navigator.clipboard.readText();
    });
    expect(pasted).toBe(prompt);
  });
}
