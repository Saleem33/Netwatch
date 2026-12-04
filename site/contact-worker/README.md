# Private contact + support-ticket backend

The landing page has **no email address or phone number** in it. Its form posts to this small
Cloudflare Worker. Every message becomes a **ticket** you read on a hidden admin page, and (optionally)
you also get it by email. Secrets live only in Cloudflare, never in the website or this repository.

    Visitor -> contact form -> this Worker -> ticket saved (KV, auto-deleted after 90 days)
                                           -> optional email to you (Resend), Reply goes to the visitor
    You     -> https://YOUR-SITE/admin/ (token login) -> read, mark read, close, delete, reply

The red "N new support tickets" badge appears on the landing page **only in a browser where you have signed in
on /admin/ with "Remember me" ticked**. Visitors never see it and their browsers never contact the admin API.

## One-time setup (about 15 minutes, free tiers)

1. **Cloudflare account** (free). In this folder:  `npx wrangler login`
2. **Ticket storage:** `npx wrangler kv namespace create TICKETS` and paste the printed id into `wrangler.toml`.
3. Set `ALLOWED_ORIGIN` in `wrangler.toml` to your website address, e.g. `https://netwatch.pages.dev`.
4. **Admin token.** Make a long random one (keep it in your password manager) and store it as a secret:
   - generate: `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
   - store:    `npx wrangler secret put ADMIN_TOKEN`
5. *Optional email copy of each ticket:* create a free account at resend.com (use the inbox that should receive
   mail), make an API key, then `npx wrangler secret put RESEND_API_KEY` and `npx wrangler secret put TO_EMAIL`.
6. Deploy: `npx wrangler deploy`. It prints a URL like `https://netwatch-contact.<you>.workers.dev`.
7. In `site/src/site.config.ts` set `endpoint` to that URL (provider stays `'worker'`), then
   `npm run build` and upload `dist` to your host again.
8. Test: send a message from the live page, open `https://YOUR-SITE/admin/`, sign in with your token.

## Using the admin page
- Filter: new and read, new only, closed, all. Open a ticket to read the full message (it turns "read").
- **Reply by email** opens your mail app addressed to the visitor.
- Close, reopen or delete tickets. Everything auto-deletes after 90 days.
- Lost or leaked token? Run `npx wrangler secret put ADMIN_TOKEN` with a new value; old sessions stop working.

## Optional hardening
- **Turnstile** (free CAPTCHA): put the site key in `TURNSTILE_SITEKEY` (index.astro) and
  `npx wrangler secret put TURNSTILE_SECRET`.
- **Rate limit:** create the `RATE` KV namespace and uncomment it in `wrangler.toml` (5 messages / IP / hour).
- Put the whole site behind Cloudflare Access if you want a second lock on `/admin/`.

## Built-in protections
Origin allow-list (CORS) on every route, JSON-only, 10 KB cap, hidden honeypot, minimum fill time, strict field
validation, control characters stripped (no header injection), plain-text email, **no IP address stored**,
constant-time token check, admin API disabled unless the token is 24+ characters, generic error messages,
`noindex` admin page rendered with `textContent` only (no HTML injection from visitor text).
Run `node test.mjs` to check the logic (36 tests).

Without the ticket log, the simpler options still work: set `provider` to `'web3forms'` or `'formspree'` in
`site.config.ts` (email only, no admin page).
