# Chain design development

The current direction is a single, unbroken flat Cuban link, with polished yellow gold used sparingly around a mostly monochrome product interface.

Start with [the design guide](GUIDE.md). Serve this directory over HTTP and open `index.html` for the interactive edition. The browser loads all scripts, fonts and models locally; no CDN, analytics or account access is required.

```sh
python3 -m http.server 8765 --bind 127.0.0.1 --directory brand
```

Open `http://127.0.0.1:8765/`. Use **Rotate logo** to activate the real model. Drag or use the arrow keys; Home and Reset return to the face view. Gold/Silver in the header changes the entire brand theme and product icon; the 3D finish follows that preference. Both theme and light/dark appearance are remembered locally. Still image restores the art-directed raster. There is no automatic animation. The standalone presentation is at `geometry/`.

## Files

- `assets/`: current exported marks, avatars, icons, fonts and gold/silver GLBs.
- `tokens.json` / `tokens.css`: paired web roles and implementation values.
- `GUIDE.md`: complete written specification; `contrast.json`: measured color pairs.
- `geometry/logo-viewer.js`: reusable Three.js renderer, with fixed studio reflections.
- `geometry/profile.py`: shared square-proportioned face profile used by vectors and the current model.
- `geometry/current/`: mirrored plate model with rounded contact joins, generated mesh and symmetry/topology verification.
- `site/`: React + Fumadocs Headless application; its content is in `site/src/content.html`.
- `guide-app/`: bundled app and styles, installed by the build script. Do not edit generated bundles.
- `avatar-spacing.json`: visible-bound measurements and balanced canvas margins.
- `downloads/chain-brand-kit.zip`: curated current kit, rebuilt by the publishing script.
- `provenance.json` and `THIRD-PARTY.md`: origins, hashes, license and source references.

The generated gold art is a material reference, not a dimensional proof or manufacturing model. The exported 3D link uses the restored plate construction with small rounded contact joins. It can look different at its edges because its actual mesh is rendered rather than a generated interpretation.

The model retains broad planar trapezoids and recessed plate surfaces. Small contact fillets soften the junctions where they meet; a fine edge radius catches the studio light. CAD surface normals keep reflections smooth without changing the main planes. Gold and silver GLBs share the same binary geometry. A local studio environment provides coherent reflections in the viewer.

## Rebuild and host

The checked-in assets and browser bundle can be served without installing anything. To rebuild the interactive guide after editing content or styles:

```sh
npm ci --prefix brand/site
npm run build --prefix brand/site
python3 brand/scripts/package-kit.py
python3 brand/scripts/check-kit.py
```

The guide is integrated with the core repository's Make and npm commands. `make brand-install` installs the locked web dependencies; `make brand-prepare-deploy` builds the app, packages the kit, runs the checks, and prepares `.build/chain-design-vercel/`. `make brand-serve` serves the local guide. Equivalent `npm run brand:*` commands are available.

The package script produces `.build/chain-design-site/`, containing only current public deliverables. The deployment preparation places those files under `public/` alongside `brand/vercel.json`. No credential, repository history, build tools or rejected study is uploaded. Normal web builds use the exported artwork; they do not need the optional CAD tools.

## One-off Vercel deployment

Sign in with `vercel login` (or supply `VERCEL_TOKEN` through your existing secure environment). Then run from the core repository:

```sh
make brand-install
make brand-prepare-deploy
brand/scripts/deploy-vercel.sh --project chain-design --scope polyphonic
```

The final command explicitly uploads a **preview** using the Vercel CLI. It copies the prepared files into a temporary folder outside the Git checkout, links the named project, and uploads the static output. It never invokes GitHub, pushes commits, or publishes the CLI package. Add `--prod` only when intentionally publishing production. Use `vercel inspect <returned-url> --scope polyphonic` to confirm deployment readiness.

`brand/vercel.json` disables framework detection and remote build/install steps because the guide is built and checked locally. Only hashed bundles receive long-lived immutable caching; the model is revalidated so revisions appear on refresh. The exact upload inventory and hashes are recorded locally in `.build/chain-design-deploy-manifest.json`.

For artwork changes only, the optional Python geometry environment needs the pinned packages in `geometry/requirements.txt`. Run `brand/geometry/current/build_link.py` and `brand/scripts/build-kit.py` from that environment, then rebuild the guide and package. `build-wordmark.py` additionally needs fonttools and the official Geist archive. Normal site builds consume the exported files and never regenerate artwork.

`site/scripts/export-avatars.mjs` performs only deterministic framing/resolution exports from the final 1280 px avatars in `assets/`. Both 4096 px avatars are enlarged exports of 1280 px artwork, not new native detail. The silver material edit and its prompt are recorded in `render-notes.md`.

Use `assets/` for product artwork. Right-click the header logo and choose **Open design guide** to jump to the identity section.

Native UI adoption remains separate. The Chain and Silver terminal presets are implemented in the core repository; the guide does not change credential behavior or release acceptance gates.

## Guide versions

`releases.json` is the version and release-history source. Keep earlier entries, prepend the next release and update its top-level version. Use a patch bump for copy and fixes, a minor bump for new assets or additions, and a major bump for incompatible token or asset changes. Keep the site package version, lockfile version, token version and written guide header in sync; `check-kit.py` verifies them. The site reads release history directly, and packaging generates `CHANGELOG.md` and versioned provenance. The downloadable ZIP uses the release version in its download filename.

The guide is intended for `chainpass.dev`.
