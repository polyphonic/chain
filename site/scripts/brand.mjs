import { createHash } from "node:crypto";
import {
  mkdir,
  readdir,
  readFile,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

// Mirror the public files in packaging/brand/scripts/package-kit.py, not the working
// directory. The release already includes the browser build and curated ZIP.
const files = [
  "index.html",
  "guide.css",
  "guide.js",
  "tokens.json",
  "tokens.css",
  "GUIDE.md",
  "README.md",
  "CHANGELOG.md",
  "releases.json",
  "THIRD-PARTY.md",
  "contrast.json",
  "provenance.json",
  "avatar-spacing.json",
  "geometry/index.html",
  "geometry/logo-viewer.js",
  "geometry/current/mesh.json",
  "geometry/vendor/three.module.min.js",
  "geometry/vendor/three.core.min.js",
  "geometry/vendor/OrbitControls.js",
  "geometry/vendor/LICENSE",
  "downloads/chain-brand-kit.zip",
  "LICENSE",
];
const asset =
  /^assets\/(?:(?:fonts\/|icons\/|licenses\/)?[\w-]+\.(?:svg|png|glb|woff2|txt|json)|banners\/veil\/[\w-]+\.png)$/u;
const bundle = /^(?:index-[\w-]+\.(?:js|css)|Geist(?:Mono)?-[\w-]+\.woff2)$/u;
const source = resolve(import.meta.dirname, "../../packaging/brand");

export async function stageBrand() {
  const target = resolve(import.meta.dirname, "../public/brand");
  const { assets } = JSON.parse(
    await readFile(join(source, "provenance.json"), "utf8")
  );
  const bundles = await readdir(join(source, "guide-app"));
  await rm(target, { recursive: true, force: true });

  async function stage(file, sha256) {
    const path =
      file === "LICENSE"
        ? resolve(import.meta.dirname, "../../LICENSE")
        : join(source, file);
    if ((await realpath(path)) !== path) {
      throw new Error(`Unexpected brand symlink: ${file}`);
    }
    const data = await readFile(path);
    if (sha256 && createHash("sha256").update(data).digest("hex") !== sha256) {
      throw new Error(`Brand asset differs from provenance: ${file}`);
    }
    const output = join(target, file);
    await mkdir(dirname(output), { recursive: true });
    await writeFile(output, data);
  }

  await Promise.all([
    ...files.map((file) => stage(file)),
    ...bundles
      .filter((name) => bundle.test(name))
      .map((name) => stage(`guide-app/${name}`)),
    ...assets.map(({ file, credentials, sha256 }) => {
      if (!(asset.test(file) && credentials === "none" && sha256)) {
        throw new Error(`Unexpected brand asset: ${file}`);
      }
      return stage(file, sha256);
    }),
  ]);
}

if (import.meta.main) {
  await stageBrand();
}
