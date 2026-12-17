# Interactive 3D Apartment (static site)

Everything runs in the browser. No server code, database, API or account is needed by visitors.

* `index.html`, `css/`, `js/app.js` - the viewer (orbit overview, walk mode, floor plan, materials, colours, lighting).
* `models/apartment.bin` - the apartment (GLB, AES-GCM encrypted; password needed), exported from Blender (glTF 2.0 + Draco mesh compression).
* `textures/` - WebP textures made from the project's own reference boards.
* `js/vendor/` - three.js r170 and its add-ons (MIT licence, see `THREE_LICENSE.txt`), Draco decoder (Apache-2.0).
* `data/scene.bin` - (encrypted) cameras, lights, rooms and the 2D plan used for the floor plan and walk collisions.

Preferences are kept only in the visitor's browser (localStorage); "copy link" puts them in the URL hash.

## Deploy for free

**Cloudflare Pages (direct upload, no Git needed)**: Workers & Pages -> Create -> Pages -> Upload assets -> drop this folder. URL: `https://<project>.pages.dev`.

**GitHub Pages**: push this folder to a public repository -> Settings -> Pages -> Deploy from branch (`main`, `/root`). URL: `https://<user>.github.io/<repo>/`.

Local preview: `python3 -m http.server` in this folder, then open http://localhost:8000 (opening index.html directly from disk will not work because browsers block module/fetch requests from `file://`).
