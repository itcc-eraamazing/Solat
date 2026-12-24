import { getStore } from "@netlify/blobs";
import { randomBytes, scryptSync, timingSafeEqual, createHash } from "node:crypto";

export const config = { path: "/api/*" };
const DAY = 86400000;
const sha = t => createHash("sha256").update(t).digest("hex");
const hash = (p, salt) => scryptSync(p, salt, 64).toString("hex");
const reply = (data, status = 200, cookie) => new Response(JSON.stringify(data), {
  status, headers: { "content-type": "application/json", "cache-control": "no-store", ...(cookie && { "set-cookie": cookie }) }
});
const cookie = (v, age) => `sesi=${v}; Path=/; HttpOnly; Secure; SameSite=Strict${age === undefined ? "" : "; Max-Age=" + age}`;
function phone(v) {
  let d = String(v || "").replace(/\D/g, "");
  if (d.startsWith("0")) d = "6" + d; else if (d.startsWith("1")) d = "60" + d;
  return /^60\d{8,10}$/.test(d) ? d : null;
}
const strong = p => p.length >= 8 && /[A-Z]/.test(p) && /[a-z]/.test(p) && /\d/.test(p) && /[^A-Za-z0-9\s]/.test(p);

export default async req => {
  const db = getStore({ name: "waktu-solat", consistency: "strong" });
  const action = new URL(req.url).pathname.split("/").pop();
  const token = /(?:^|; )sesi=([a-f0-9]{64})/.exec(req.headers.get("cookie") || "")?.[1];

  if (action === "me") {
    const s = token && await db.get("s/" + sha(token), { type: "json" });
    return s && s.exp > Date.now() ? reply({ phone: s.phone }) : reply({ error: "Belum log masuk" }, 401);
  }
  if (req.method !== "POST" || !req.headers.get("content-type")?.includes("application/json"))
    return reply({ error: "Permintaan tidak sah" }, 400);
  if (action === "logout") {
    if (token) await db.delete("s/" + sha(token));
    return reply({ ok: true }, 200, cookie("", 0));
  }

  const body = await req.json().catch(() => null);
  const no = phone(body?.phone), pw = String(body?.password || "");
  if (!no || !pw || pw.length > 128) return reply({ error: "Nombor telefon atau password tidak sah." }, 400);

  if (action === "register") {
    if (!strong(pw)) return reply({ error: "Password belum memenuhi semua syarat." }, 400);
    const salt = randomBytes(16).toString("hex");
    const r = await db.setJSON("u/" + no, { salt, hash: hash(pw, salt) }, { onlyIfNew: true });
    if (!r.modified) return reply({ error: "Nombor ini sudah didaftarkan." }, 409);
  } else if (action === "login") {
    const t = await db.get("f/" + no, { type: "json" }) || { n: 0, until: 0 };
    if (t.until > Date.now()) return reply({ error: "Terlalu banyak cubaan. Cuba lagi selepas 15 minit." }, 429);
    const u = await db.get("u/" + no, { type: "json" });
    const h = hash(pw, u?.salt || "tiada");
    if (!u || !timingSafeEqual(Buffer.from(h, "hex"), Buffer.from(u.hash, "hex"))) {
      const n = t.n + 1;
      await db.setJSON("f/" + no, n >= 5 ? { n: 0, until: Date.now() + 900000 } : { n, until: 0 });
      return reply({ error: "Nombor telefon atau password salah." }, 401);
    }
    await db.delete("f/" + no);
  } else return reply({ error: "Tidak dijumpai" }, 404);

  const t = randomBytes(32).toString("hex");
  await db.setJSON("s/" + sha(t), { phone: no, exp: Date.now() + 30 * DAY });
  return reply({ phone: no }, 200, cookie(t, 30 * 86400));
};
