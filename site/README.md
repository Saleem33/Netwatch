# NetWatch landing page (Astro)

Static site. One page: src/pages/index.astro. Styles: src/styles/global.css.

## Run locally
    npm install
    npm run dev        # http://localhost:4321
    npm run build      # writes ./dist  (upload this folder to any static host)

## Before you publish
- DOWNLOADS (the page's "Download NetWatch" section):
  * Source zip: run `python3 scripts/make-source-zip.py` after any change to public/netwatch.py.
    It rebuilds public/netwatch-<version>-source.zip; the page finds it and shows its SHA-256 automatically.
  * Windows .exe: build it on Windows with build.bat, then copy dist\NetWatch.exe into public/
    and run `npm run build` (size + SHA-256 appear automatically). Or host it elsewhere (e.g. a GitHub
    Release) and set `exeUrl` / `exeSha256` in src/site.config.ts. Until then the page says "coming soon".
  * Always rebuild the exe AND the zip from the same netwatch.py so visitors get matching versions.
  * Before building, set DEFAULT_SITE_URL near the top of netwatch.py to your website so the in-app
    Help & Support buttons work.
- Replace public/netwatch-explainer.mp4 and public/poster.jpg if you re-render the video.
- Page text, scores and rules come from the actual netwatch.py. If you change the tool's rules, update the "How a connection earns its score" table.

## Free hosts
Cloudflare Pages, GitHub Pages, Netlify (drag and drop dist/), Vercel (Hobby is non-commercial).
