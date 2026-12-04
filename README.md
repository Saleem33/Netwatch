# NetWatch

Free Windows tool that shows suspicious network connections on a local dashboard (127.0.0.1:8765).

- `app/` – `netwatch.py` (Python + psutil) and `build.bat` (PyInstaller one-file EXE)
- `site/` – Astro landing page, hidden admin page, and `contact-worker/` (Cloudflare Worker + KV)

Build the EXE on Windows: run `app\build.bat`. Release binaries are not committed; attach them to GitHub Releases.
Secrets (ADMIN_TOKEN, RESEND_API_KEY, TO_EMAIL) are set with `wrangler secret put` and never committed.

By Saleem Ahmed.
