import { defineConfig } from "@playwright/test";

const baseURL = "http://127.0.0.1:3147";
export default defineConfig({
  testDir: "./tests",
  outputDir: ".next/test-results",
  use: { baseURL, permissions: ["clipboard-read", "clipboard-write"] },
  webServer: {
    command: "npm run start -- --hostname 127.0.0.1 --port 3147",
    url: baseURL,
  },
});
