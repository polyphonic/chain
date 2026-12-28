import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import sharp from "sharp";
import { create } from "tar";
import { stageBrand } from "./brand.mjs";

await mkdir("public", { recursive: true });
await stageBrand();
// The supplied still has opaque black padding and a black centre. Preserve
// the metal's colour and remove just that matte in the website derivative.
const { data, info } = await sharp("../packaging/brand/assets/chain-gold.png")
  .ensureAlpha()
  .raw()
  .toBuffer({ resolveWithObject: true });
for (let i = 0; i < data.length; i += 4) {
  if (data[i] + data[i + 1] + data[i + 2] < 25) {
    data[i + 3] = 0;
  }
}
const mark = sharp(data, { raw: info });
await mark.clone().webp({ quality: 94 }).toFile("public/link.webp");
const [icon, lockup] = await Promise.all([
  mark.clone().resize(620).png().toBuffer(),
  sharp("../packaging/brand/assets/chain-lockup-white.svg", { density: 180 })
    .resize(446)
    .png()
    .toBuffer(),
]);
await sharp({
  create: { width: 1200, height: 630, channels: 3, background: "#08090b" },
})
  .composite([
    { input: lockup, left: 122, top: 257 },
    { input: icon, left: 565, top: 5 },
  ])
  .png()
  .toFile("public/social.png");

const dir = "public/.well-known/agent-skills";
await mkdir(dir, { recursive: true });
const file = `${dir}/chain-setup.tar.gz`;
await create(
  {
    cwd: "skills/chain-setup",
    file,
    gzip: true,
    portable: true,
    noMtime: true,
  },
  ["SKILL.md"]
);
const digest = createHash("sha256")
  .update(await readFile(file))
  .digest("hex");
await writeFile(
  `${dir}/index.json`,
  JSON.stringify({
    $schema: "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
    skills: [
      {
        name: "chain-setup",
        type: "archive",
        description:
          "Check package availability, install the Chain CLI on macOS and try it with sample data.",
        url: "/.well-known/agent-skills/chain-setup.tar.gz",
        digest: `sha256:${digest}`,
      },
    ],
  })
);
