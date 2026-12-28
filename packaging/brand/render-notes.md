# Current product-icon renders

The gold and silver product icons are generated raster artwork. SVG brand marks and the interactive model are deterministic exports from `geometry/profile.py`; raster artwork is not a dimensional proof.

The Silver variant was produced with the built-in image generation tool, using the existing approved gold avatar as its edit target. Final prompt:

> Change only the material from polished 18k yellow gold to ultra-realistic polished silver / platinum neutral white metal, preserving the exact square flattened Cuban single-link silhouette, flat outer sides, parallel top and bottom edges, mirrored raised trapezoid faces, recessed connectors, central opening, camera and proportions. Preserve the coherent broad softbox reflection, reflective bevels and dark internal recesses. Neutral silver, no colored or rainbow reflections. Pure black background. Same scale, about 56 percent canvas width, equal opposing margins. No text, added objects or sparkles.

Export framing is deterministic: measure the visible artwork against black (channel threshold 32), retain its native pixels, center those bounds on a 1280 px canvas, and produce a 4096 px Lanczos export. Gold's margins are 283 px left/right and 290 px top/bottom; Silver's are 282 px left/right and 291 px top/bottom. See `avatar-spacing.json`. The larger exports are resampled, not native 4096 px renders.

Only the polished product icon uses photographic metal. The flat silver SVG remains a useful two-tone vector companion; it is not presented as the realistic silver icon.
