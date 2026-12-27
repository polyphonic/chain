# Chain link renderer

Open `geometry/` for the current simple presentation, or the parent design guide for its embedded version. Both use `logo-viewer.js` and `current/mesh.json`. The square outline, short diagonal corner cuts, equal-diagonal aperture and long flat outer sides come from `profile.py`, shared with the SVGs. The restored model uses four mirrored planar plates joined as one solid. Small CAD fillets round the raised-to-recessed contact edges while retaining the broad planes. Analytic surface normals and fine tessellation keep reflected highlights smooth. Opposite raised faces are exact half-turn copies. Each filed face has a shorter vertical edge and a longer horizontal edge, one tip aligned with a recessed corner and one deliberately offset. The recessed pair uses quarter-turn copies of the same contour.

The viewer uses gold/silver physical materials and a fixed local studio reflection environment. It renders on interaction instead of running an idle animation loop. Keyboard arrows rotate; Home resets. The still image remains available when WebGL is unsupported.

Only the current model and its build sources are kept here. Earlier construction pages and models are available in Git history. See the main brand README for packaging. The construction is a design model, not manufacturing or mechanical-articulation certification.
