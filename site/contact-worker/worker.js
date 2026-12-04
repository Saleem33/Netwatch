// NetWatch contact + support-ticket endpoint (Cloudflare Worker).
//
//  Visitors:  POST /            -> validates the form, saves a TICKET (KV), and emails you (optional).
//  You only:  GET  /admin/count -> number of new tickets (used by the owner-only badge)
//             GET  /admin/tickets[?status=new|read|closed]
//             GET  /admin/tickets/<id>      POST /admin/tickets/<id> {status}      DELETE /admin/tickets/<id>
//             all need   Authorization: Bearer <ADMIN_TOKEN>
//
// Your email address and tokens live ONLY in encrypted secrets, never in the website or this code.
//
// Bindings / secrets (see README.md):
//   TICKETS          KV namespace   - stores tickets (90 days, then auto-deleted)
//   ADMIN_TOKEN      secret         - long random string (24+ chars) that unlocks the admin API
//   ALLOWED_ORIGIN   var            - your site origin(s), comma separated
//   RESEND_API_KEY + TO_EMAIL       - optional: also email you each new ticket
//   FROM_EMAIL, TURNSTILE_SECRET    - optional
//   RATE             KV namespace   - optional: per-IP rate limit (5 messages / hour)

const PURPOSES = ["General enquiry", "Product feedback", "Feature request", "Report an issue",
  "Business opportunity", "Collaboration", "Technical support"];
const STATUSES = ["new", "read", "closed"];
const MAX_BODY = 10 * 1024;
const MIN_FILL_MS = 3000;
const TTL = 60 * 60 * 24 * 90;            // tickets are deleted automatically after 90 days
const ID_RE = /^\d{13}-[a-z0-9]{8}$/;

const clean = (v, max) => String(v ?? "").replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, max);
function safeEq(a, b) {                    // constant-time string compare
  a = String(a); b = String(b);
  let r = a.length ^ b.length;
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) r |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return r === 0;
}
const newId = () => String(9999999999999 - Date.now()).padStart(13, "0") + "-" +
  Array.from(crypto.getRandomValues(new Uint8Array(8)), (x) => "abcdefghijklmnopqrstuvwxyz0123456789"[x % 36]).join("");

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const origins = (env.ALLOWED_ORIGIN || "").split(",").map((s) => s.trim()).filter(Boolean);
    const origin = request.headers.get("Origin") || "";
    const allowed = origins.includes(origin);
    const cors = {
      "Access-Control-Allow-Origin": allowed ? origin : "null",
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Max-Age": "600",
      "Vary": "Origin",
    };
    const reply = (status, obj) => new Response(JSON.stringify(obj), {
      status, headers: { ...cors, "Content-Type": "application/json", "Cache-Control": "no-store" } });

    if (request.method === "OPTIONS") return new Response(null, { status: allowed ? 204 : 403, headers: cors });
    if (!allowed) return reply(403, { error: "Forbidden." });

    if (path.startsWith("/admin")) return admin(request, env, path, url, reply);

    // ---------------------------------------------------------------- visitor form
    if (request.method !== "POST" || (path !== "/" && path !== "/submit")) return reply(405, { error: "Method not allowed." });
    const canEmail = !!(env.RESEND_API_KEY && env.TO_EMAIL), canStore = !!env.TICKETS;
    if (!canEmail && !canStore) return reply(500, { error: "Contact service is not configured." });

    const len = Number(request.headers.get("Content-Length") || 0);
    if (len > MAX_BODY) return reply(413, { error: "Message too large." });
    let raw;
    try { raw = await request.text(); } catch { return reply(400, { error: "Bad request." }); }
    if (raw.length > MAX_BODY) return reply(413, { error: "Message too large." });
    let d;
    try { d = JSON.parse(raw); } catch { return reply(400, { error: "Bad request." }); }
    if (!d || typeof d !== "object") return reply(400, { error: "Bad request." });

    if (d.website) return reply(200, { ok: true });                       // honeypot: fake success
    if (!Number.isFinite(d.elapsed) || d.elapsed < MIN_FILL_MS) return reply(400, { error: "Please take a moment to complete the form." });

    const name = clean(d.name, 80), email = clean(d.email, 120), purpose = clean(d.purpose, 40);
    const message = String(d.message ?? "").replace(/\r\n/g, "\n").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").trim().slice(0, 3000);
    if (!name) return reply(400, { error: "Please enter your name." });
    if (!/^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]{2,}$/.test(email)) return reply(400, { error: "Please enter a valid email address." });
    if (!PURPOSES.includes(purpose)) return reply(400, { error: "Please choose a purpose of contact." });
    if (message.length < 10) return reply(400, { error: "Please write a little more." });

    const ip = request.headers.get("CF-Connecting-IP") || "";
    if (env.TURNSTILE_SECRET) {
      const body = new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: String(d.turnstile || ""), remoteip: ip });
      const v = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body })
        .then((r) => r.json()).catch(() => ({}));
      if (!v.success) return reply(400, { error: "Bot check failed. Please try again." });
    }
    if (env.RATE && ip) {
      const key = "rl:" + ip, n = Number((await env.RATE.get(key)) || 0);
      if (n >= 5) return reply(429, { error: "Too many messages. Please try again later." });
      await env.RATE.put(key, String(n + 1), { expirationTtl: 3600 });
    }

    let stored = false, emailed = false;
    if (canStore) {                                                         // the ticket log (no IP address is kept)
      const id = newId();
      const rec = { id, created: new Date().toISOString(), name, email, purpose, message, status: "new" };
      try {
        await env.TICKETS.put("t:" + id, JSON.stringify(rec), {
          expirationTtl: TTL,
          metadata: { c: rec.created, n: name, e: email, p: purpose, s: "new", m: message.slice(0, 240) } });
        stored = true;
      } catch { /* fall through: email may still work */ }
    }
    if (canEmail) {
      const text = `New message from the NetWatch landing page\n\nName:    ${name}\nEmail:   ${email}\nPurpose: ${purpose}\n\n${message}\n`;
      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          from: `NetWatch Contact <${env.FROM_EMAIL || "onboarding@resend.dev"}>`,
          to: [env.TO_EMAIL], reply_to: email,
          subject: `[NetWatch] ${purpose} from ${name}`.slice(0, 150), text }),
      }).catch(() => null);
      emailed = !!(res && res.ok);
    }
    if (!stored && !emailed) return reply(502, { error: "Could not deliver your message. Please try again later." });
    return reply(200, { ok: true });
  },
};

// -------------------------------------------------------------------- owner-only admin API
async function admin(request, env, path, url, reply) {
  if (!env.TICKETS || !env.ADMIN_TOKEN || String(env.ADMIN_TOKEN).length < 24)
    return reply(503, { error: "Admin is not configured." });
  const token = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (!safeEq(token, env.ADMIN_TOKEN)) return reply(401, { error: "Unauthorized." });

  const list = async () => {
    const out = []; let cursor;
    do {
      const r = await env.TICKETS.list({ prefix: "t:", cursor, limit: 1000 });
      for (const k of r.keys) {
        const m = k.metadata || {};
        out.push({ id: k.name.slice(2), created: m.c, name: m.n, email: m.e, purpose: m.p, status: m.s || "new", snippet: m.m || "" });
      }
      cursor = r.list_complete ? undefined : r.cursor;
    } while (cursor && out.length < 2000);
    return out;                                                             // keys sort newest first
  };

  if (path === "/admin/count" && request.method === "GET") {
    const all = await list();
    return reply(200, { new: all.filter((t) => t.status === "new").length, total: all.length });
  }
  if (path === "/admin/tickets" && request.method === "GET") {
    const st = url.searchParams.get("status");
    let all = await list();
    if (STATUSES.includes(st)) all = all.filter((t) => t.status === st);
    return reply(200, { tickets: all });
  }
  const m = path.match(/^\/admin\/tickets\/([^/]+)$/);
  if (m && ID_RE.test(m[1])) {
    const key = "t:" + m[1];
    if (request.method === "GET") {
      const v = await env.TICKETS.get(key);
      return v ? reply(200, JSON.parse(v)) : reply(404, { error: "Not found." });
    }
    if (request.method === "POST") {
      let b; try { b = await request.json(); } catch { return reply(400, { error: "Bad request." }); }
      if (!STATUSES.includes(b && b.status)) return reply(400, { error: "Bad status." });
      const v = await env.TICKETS.get(key);
      if (!v) return reply(404, { error: "Not found." });
      const rec = JSON.parse(v); rec.status = b.status;
      await env.TICKETS.put(key, JSON.stringify(rec), { expirationTtl: TTL,
        metadata: { c: rec.created, n: rec.name, e: rec.email, p: rec.purpose, s: rec.status, m: rec.message.slice(0, 240) } });
      return reply(200, { ok: true });
    }
    if (request.method === "DELETE") { await env.TICKETS.delete(key); return reply(200, { ok: true }); }
  }
  return reply(404, { error: "Not found." });
}
