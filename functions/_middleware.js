// Password gate for the whole site.
// The repo is public, so the constants below are public too: anyone can set the cookie.
// Set GATE_PASS_HASH (sha256 hex of the password) and GATE_TOKEN (long random string)
// as Pages environment secrets to make the gate private; the constants are only a fallback.
const PASS_HASH = "3d5413ce99e8c1af7649dd07a1dc0e1b4aa75c87b9a5ddfd6251c825cc57d6c2";
const TOKEN = "3c103914044bb011c21db1a8a008b4d48a0e9aac4c7354c0f753d1bc05027c86";
const COOKIE = "prime_gate";

async function sha256(s) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function page(error) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<title>Prime Eatery · Private preview</title>
<style>
*{box-sizing:border-box;margin:0}
html,body{height:100%}
body{background:#0b0b0a;color:#f4f0e6;font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;display:grid;place-items:center;padding:24px}
.card{width:100%;max-width:380px;display:grid;gap:22px}
.k{font:500 11px/1 ui-monospace,Menlo,monospace;letter-spacing:.16em;text-transform:uppercase;color:#8d887c;display:flex;align-items:center;gap:10px}
.k::before{content:"";width:8px;height:8px;border-radius:50%;background:#ffd400;box-shadow:0 0 0 4px rgba(255,212,0,.18)}
h1{font-size:34px;line-height:1.05;letter-spacing:-.03em;font-weight:800}
p{color:#a8a294;font-size:15px}
form{display:grid;gap:12px}
input{height:52px;border-radius:14px;border:1px solid rgba(244,240,230,.16);background:#141311;color:#f4f0e6;padding:0 18px;font-size:16px;outline:none}
input:focus{border-color:#ffd400}
button{height:52px;border-radius:999px;border:0;background:#ffd400;color:#0b0b0a;font-weight:700;font-size:15px;cursor:pointer}
button:hover{background:#ffe04d}
.err{color:#ff8a7a;font-size:14px}
.lbl{font-size:14px;color:#a8a294}
.f{font:500 11px/1.4 ui-monospace,Menlo,monospace;color:#8d887c;letter-spacing:.06em}
</style></head><body><div class="card">
<div class="k">Private preview</div>
<h1>Prime Eatery</h1>
<p>This demo is password protected. Enter the password to continue.</p>
<form method="POST">
<label for="pw" class="lbl">Password</label>
<input id="pw" type="password" name="password" placeholder="Password" autocomplete="current-password" autofocus required>
${error ? '<div class="err" role="alert">Wrong password. Try again.</div>' : ""}
<button type="submit">Enter site</button>
</form>
<div class="f">FrameWorks Studio</div>
</div></body></html>`;
}

// _headers does not apply to Function responses, so the gate page sets its own.
const SECURITY_HEADERS = {
  "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  "strict-transport-security": "max-age=31536000",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
};

function html(body, status = 200) {
  return new Response(body, {
    status,
    headers: { "content-type": "text/html;charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex", ...SECURITY_HEADERS },
  });
}

export async function onRequest(ctx) {
  const { request } = ctx;
  const env = ctx.env || {};
  const passHash = env.GATE_PASS_HASH || PASS_HASH;
  const token = env.GATE_TOKEN || TOKEN;
  const cookies = request.headers.get("cookie") || "";
  if (cookies.split(/;\s*/).includes(`${COOKIE}=${token}`)) {
    const res = await ctx.next();
    const out = new Response(res.body, res);
    out.headers.set("x-robots-tag", "noindex");
    return out;
  }

  if (request.method === "POST") {
    const form = await request.formData().catch(() => null);
    const pw = form ? String(form.get("password") || "") : "";
    if ((await sha256(pw)) === passHash) {
      const url = new URL(request.url);
      return new Response(null, {
        status: 303,
        headers: {
          location: url.pathname + url.search,
          "set-cookie": `${COOKIE}=${token}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax`,
          "cache-control": "no-store",
        },
      });
    }
    return html(page(true), 401);
  }

  return html(page(false), 401);
}
