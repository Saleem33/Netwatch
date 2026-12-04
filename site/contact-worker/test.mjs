import worker from "./worker.js";
const ORIGIN = "https://site.example.com", TOKEN = "t".repeat(40);
class KV { constructor(){this.m=new Map()}
  async put(k,v,o={}){this.m.set(k,{v,meta:o.metadata,ttl:o.expirationTtl})} async get(k){return this.m.has(k)?this.m.get(k).v:null} async delete(k){this.m.delete(k)}
  async list({prefix=""}={}){const keys=[...this.m.keys()].filter(k=>k.startsWith(prefix)).sort().map(name=>({name,metadata:this.m.get(name).meta}));return{keys,list_complete:true}} }
let sent = null, emailOk = true;
globalThis.fetch = async (url, init) => { sent = { url, init }; return new Response("{}", { status: emailOk ? 200 : 500 }); };
const mk = (extra = {}) => ({ ALLOWED_ORIGIN: ORIGIN, TICKETS: new KV(), ADMIN_TOKEN: TOKEN, RESEND_API_KEY: "k", TO_EMAIL: "inbox@test.invalid", ...extra });
const good = { name: "Ann", email: "ann@x.org", purpose: "Feature request", message: "Please add dark mode to the graph.", website: "", elapsed: 9000 };
const post = (env, body, o = {}) => worker.fetch(new Request("https://w/" + (o.path || ""), { method: "POST", headers: { Origin: o.origin ?? ORIGIN, "Content-Type": "application/json", ...(o.h || {}) }, body: typeof body === "string" ? body : JSON.stringify(body) }), env);
const adm = (env, path, o = {}) => worker.fetch(new Request("https://w" + path, { method: o.method || "GET", headers: { Origin: o.origin ?? ORIGIN, Authorization: o.auth === undefined ? "Bearer " + TOKEN : o.auth, "Content-Type": "application/json" }, body: o.body ? JSON.stringify(o.body) : undefined }), env);
let pass = 0, fail = 0;
const ok = (label, cond, extra = "") => { cond ? pass++ : fail++; console.log(cond ? "PASS" : "FAIL", label, extra); };
const st = async (p) => (await p).status;

// --- visitor form
let env = mk();
ok("valid message -> 200", (await st(post(env, good))) === 200);
ok("ticket stored with status new", env.TICKETS.m.size === 1 && [...env.TICKETS.m.values()][0].meta.s === "new");
ok("ticket has 90-day expiry", [...env.TICKETS.m.values()][0].ttl === 7776000);
ok("email sent to secret address, reply_to=visitor", sent && JSON.parse(sent.init.body).to[0] === "inbox@test.invalid" && JSON.parse(sent.init.body).reply_to === "ann@x.org");
ok("stored record has no IP field", !("ip" in JSON.parse([...env.TICKETS.m.values()][0].v)));
env = mk(); sent = null;
ok("honeypot -> fake 200, nothing stored/sent", (await st(post(env, { ...good, website: "x" }))) === 200 && env.TICKETS.m.size === 0 && !sent);
for (const [l, b, c] of [["too fast", { ...good, elapsed: 500 }, 400], ["bad email", { ...good, email: "nope" }, 400], ["bad purpose", { ...good, purpose: "Spam" }, 400], ["short message", { ...good, message: "hi" }, 400], ["invalid JSON", "{no", 400], ["oversize", { ...good, message: "a".repeat(20000) }, 413]])
  ok(l + " -> " + c, (await st(post(env, b))) === c);
ok("wrong origin -> 403", (await st(post(env, good, { origin: "https://evil.com" }))) === 403);
ok("nothing configured -> 500", (await st(post({ ALLOWED_ORIGIN: ORIGIN }, good))) === 500);
env = mk(); emailOk = false;
ok("email down but ticket saved -> still 200", (await st(post(env, good))) === 200 && env.TICKETS.m.size === 1);
env = mk({ TICKETS: undefined }); ok("email down and no storage -> generic 502", (await st(post(env, good))) === 502); emailOk = true;
env = mk({ RESEND_API_KEY: undefined, TO_EMAIL: undefined }); ok("ticket-only mode (no email) -> 200", (await st(post(env, good))) === 200 && env.TICKETS.m.size === 1);
env = mk(); await post(env, { ...good, name: "Eve\r\nBcc: x@evil.com" });
ok("subject has no newlines", !/[\r\n]/.test(JSON.parse(sent.init.body).subject));

// --- admin API
env = mk();
await post(env, good); await new Promise(r => setTimeout(r, 5)); await post(env, { ...good, name: "Bob", purpose: "Report an issue" });
ok("admin no token -> 401", (await st(adm(env, "/admin/count", { auth: "" }))) === 401);
ok("admin wrong token -> 401", (await st(adm(env, "/admin/count", { auth: "Bearer " + "x".repeat(40) }))) === 401);
ok("admin token prefix only -> 401", (await st(adm(env, "/admin/count", { auth: "Bearer " + TOKEN.slice(0, 39) }))) === 401);
ok("admin from other origin -> 403", (await st(adm(env, "/admin/count", { origin: "https://evil.com" }))) === 403);
ok("admin disabled when token short -> 503", (await st(adm(mk({ ADMIN_TOKEN: "short" }), "/admin/count"))) === 503);
ok("admin disabled when no KV -> 503", (await st(adm(mk({ TICKETS: undefined }), "/admin/count"))) === 503);
let r = await (await adm(env, "/admin/count")).json(); ok("count = 2 new", r.new === 2 && r.total === 2, JSON.stringify(r));
r = await (await adm(env, "/admin/tickets")).json(); ok("list newest first (Bob, Ann)", r.tickets.length === 2 && r.tickets[0].name === "Bob" && r.tickets[1].name === "Ann", r.tickets.map(t => t.name).join(","));
const id = r.tickets[0].id;
r = await (await adm(env, "/admin/tickets/" + id)).json(); ok("full ticket readable", r.message.startsWith("Please add") && r.email === "ann@x.org");
ok("mark read", (await st(adm(env, "/admin/tickets/" + id, { method: "POST", body: { status: "read" } }))) === 200);
r = await (await adm(env, "/admin/count")).json(); ok("count drops to 1 new", r.new === 1 && r.total === 2, JSON.stringify(r));
r = await (await adm(env, "/admin/tickets?status=read")).json(); ok("filter status=read", r.tickets.length === 1 && r.tickets[0].id === id);
ok("bad status -> 400", (await st(adm(env, "/admin/tickets/" + id, { method: "POST", body: { status: "evil" } }))) === 400);
ok("malformed id -> 404", (await st(adm(env, "/admin/tickets/bad-id"))) === 404);
ok("path traversal is normalised away, never reaches data", [404, 405].includes(await st(adm(env, "/admin/tickets/../../etc"))));
ok("delete", (await st(adm(env, "/admin/tickets/" + id, { method: "DELETE" }))) === 200);
r = await (await adm(env, "/admin/count")).json(); ok("after delete total 1", r.total === 1);
ok("CORS preflight for site origin", (await st(worker.fetch(new Request("https://w/admin/count", { method: "OPTIONS", headers: { Origin: ORIGIN } }), env))) === 204);
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
