'use strict';
/**
 * Restaurant ordering + M-Pesa Till payments (STK push via Safaricom Daraja).
 * Zero dependencies. Needs Node 18+. Single file: both pages are built in.
 *
 *   Customer menu:  /            (customers order + pay from their phone)
 *   Staff screen:   /staff.html  (PIN protected: charge a customer, see orders, edit menu)
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// ---------- tiny .env loader ----------
try {
  fs.readFileSync(path.join(__dirname, '.env'), 'utf8').split(/\r?\n/).forEach((l) => {
    const m = l.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  });
} catch (_) { /* no .env, fine */ }

const E = process.env;
const C = {
  port: +E.PORT || 3000,
  env: (E.MPESA_ENV || 'sandbox').toLowerCase(), // sandbox | production
  key: E.MPESA_CONSUMER_KEY || '',
  secret: E.MPESA_CONSUMER_SECRET || '',
  shortcode: E.MPESA_SHORTCODE || '',   // sandbox: 174379. Live Till: your Store/Head Office number
  till: E.MPESA_TILL_NUMBER || '',      // the Till number customers pay to (PartyB)
  passkey: E.MPESA_PASSKEY || '',
  publicUrl: (E.PUBLIC_URL || '').replace(/\/+$/, ''), // e.g. https://your-app.onrender.com
  callbackSecret: E.CALLBACK_SECRET || 'change-me-callback-secret',
  staffPin: E.STAFF_PIN || '1234',
  business: E.BUSINESS_NAME || "Mama's Hotel",
  txnType: E.MPESA_TXN_TYPE || '',
  dataDir: E.DATA_DIR || path.join(__dirname, 'data'),
};
C.base = C.env === 'production' ? 'https://api.safaricom.co.ke' : 'https://sandbox.safaricom.co.ke';
C.txnType = C.txnType || (C.env === 'production' ? 'CustomerBuyGoodsOnline' : 'CustomerPayBillOnline');
const haveCreds = C.key && C.secret && C.shortcode && C.passkey && C.publicUrl;
const MOCK = E.MPESA_MOCK === '1' || !haveCreds; // no credentials => simulated payments for testing the UI

// ---------- storage (JSON file, atomic writes) ----------
fs.mkdirSync(C.dataDir, { recursive: true });
const DB_FILE = path.join(C.dataDir, 'db.json');
const SEED_MENU = [
  { id: 'm1', name: 'Chapati', price: 20, category: 'Snacks', available: true },
  { id: 'm2', name: 'Mandazi', price: 10, category: 'Snacks', available: true },
  { id: 'm3', name: 'Samosa', price: 30, category: 'Snacks', available: true },
  { id: 'm4', name: 'Chai', price: 30, category: 'Drinks', available: true },
  { id: 'm5', name: 'Soda', price: 60, category: 'Drinks', available: true },
  { id: 'm6', name: 'Juice', price: 80, category: 'Drinks', available: true },
  { id: 'm7', name: 'Pilau', price: 200, category: 'Meals', available: true },
  { id: 'm8', name: 'Ugali & Beef Stew', price: 250, category: 'Meals', available: true },
  { id: 'm9', name: 'Rice & Beans', price: 150, category: 'Meals', available: true },
  { id: 'm10', name: 'Fish & Ugali', price: 350, category: 'Meals', available: true },
];
let db = { seq: 0, menu: SEED_MENU, orders: [] };
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DB_FILE, 'utf8'))); } catch (_) { save(); }
function save() {
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DB_FILE);
}

// ---------- helpers ----------
const json = (res, code, obj) => {
  res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
};
const readJson = (req) => new Promise((resolve, reject) => {
  let b = '';
  req.on('data', (d) => { b += d; if (b.length > 100000) { reject(new Error('too large')); req.destroy(); } });
  req.on('end', () => { try { resolve(b ? JSON.parse(b) : {}); } catch (e) { reject(e); } });
  req.on('error', reject);
});
const clientIp = (req) => (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();

function normPhone(p) {
  const d = String(p || '').replace(/[^\d]/g, '');
  if (/^0[17]\d{8}$/.test(d)) return '254' + d.slice(1);
  if (/^254[17]\d{8}$/.test(d)) return d;
  if (/^[17]\d{8}$/.test(d)) return '254' + d;
  return null;
}
const clean = (s, n) => String(s || '').replace(/[<>]/g, '').trim().slice(0, n);

// simple in-memory rate limiter
const hits = new Map();
function limited(key, max, windowMs) {
  const now = Date.now();
  const arr = (hits.get(key) || []).filter((t) => now - t < windowMs);
  if (arr.length >= max) { hits.set(key, arr); return true; }
  arr.push(now); hits.set(key, arr); return false;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (!v.some((t) => now - t < 3600e3)) hits.delete(k); }, 600e3).unref();

function staffOk(req) {
  const pin = String(req.headers['x-staff-pin'] || '');
  const a = crypto.createHash('sha256').update(pin).digest();
  const b = crypto.createHash('sha256').update(C.staffPin).digest();
  return crypto.timingSafeEqual(a, b);
}
function requireStaff(req, res) {
  const ip = clientIp(req);
  if (limited('pinfail:' + ip, 20, 15 * 60e3) && !staffOk(req)) { json(res, 429, { error: 'Too many attempts. Try again later.' }); return false; }
  if (!staffOk(req)) { json(res, 401, { error: 'Wrong PIN' }); return false; }
  return true;
}

// ---------- Daraja ----------
let tokenCache = { token: '', exp: 0 };
async function getToken() {
  if (tokenCache.token && Date.now() < tokenCache.exp) return tokenCache.token;
  const r = await fetch(`${C.base}/oauth/v1/generate?grant_type=client_credentials`, {
    headers: { Authorization: 'Basic ' + Buffer.from(`${C.key}:${C.secret}`).toString('base64') },
  });
  if (!r.ok) throw new Error('Daraja auth failed (' + r.status + ')');
  const j = await r.json();
  tokenCache = { token: j.access_token, exp: Date.now() + (Number(j.expires_in || 3599) - 60) * 1000 };
  return tokenCache.token;
}
function timestamp() { // Daraja wants YYYYMMDDHHmmss
  const d = new Date(Date.now() + 3 * 3600e3); // EAT
  return d.toISOString().replace(/[-:T]/g, '').slice(0, 14);
}
async function stkPush(order) {
  if (MOCK) return { CheckoutRequestID: 'MOCK-' + crypto.randomBytes(5).toString('hex'), MerchantRequestID: 'MOCK' };
  const ts = timestamp();
  const body = {
    BusinessShortCode: C.shortcode,
    Password: Buffer.from(C.shortcode + C.passkey + ts).toString('base64'),
    Timestamp: ts,
    TransactionType: C.txnType,
    Amount: order.amount,
    PartyA: order.phone,
    PartyB: C.till || C.shortcode,
    PhoneNumber: order.phone,
    CallBackURL: `${C.publicUrl}/api/mpesa/callback/${C.callbackSecret}`,
    AccountReference: 'Order' + order.no,
    TransactionDesc: 'Food order ' + order.no,
  };
  const r = await fetch(`${C.base}/mpesa/stkpush/v1/processrequest`, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + (await getToken()), 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.ResponseCode !== '0') throw new Error(j.errorMessage || j.ResponseDescription || 'STK push failed');
  return j;
}
async function stkQuery(order) {
  const ts = timestamp();
  const r = await fetch(`${C.base}/mpesa/stkpushquery/v1/query`, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + (await getToken()), 'Content-Type': 'application/json' },
    body: JSON.stringify({
      BusinessShortCode: C.shortcode,
      Password: Buffer.from(C.shortcode + C.passkey + ts).toString('base64'),
      Timestamp: ts,
      CheckoutRequestID: order.checkoutId,
    }),
  });
  return r.json().catch(() => ({}));
}

// ---------- order logic ----------
function settle(order, ok, resultDesc, receipt) {
  if (order.status !== 'pending') return;
  order.status = ok ? 'paid' : 'failed';
  order.resultDesc = resultDesc || '';
  if (ok) { order.receipt = receipt || ''; order.paidAt = Date.now(); }
  save();
}
async function startPayment(order) {
  try {
    const r = await stkPush(order);
    order.checkoutId = r.CheckoutRequestID;
    save();
    if (MOCK) setTimeout(() => settle(order, true, 'Simulated payment (test mode)', 'TEST' + crypto.randomBytes(3).toString('hex').toUpperCase()), 6000);
    return null;
  } catch (e) {
    settle(order, false, e.message);
    return e.message;
  }
}
function newOrder(fields) {
  db.seq += 1;
  const o = Object.assign({
    id: crypto.randomBytes(8).toString('hex'), no: db.seq, createdAt: Date.now(),
    status: 'pending', checkoutId: '', receipt: '', resultDesc: '', items: [],
  }, fields);
  db.orders.push(o);
  if (db.orders.length > 5000) db.orders = db.orders.slice(-4000);
  save();
  return o;
}
function priceItems(list) {
  const items = []; let amount = 0;
  for (const x of Array.isArray(list) ? list : []) {
    const m = db.menu.find((i) => i.id === x.id && i.available);
    const qty = Math.floor(Number(x.qty));
    if (!m || !(qty >= 1 && qty <= 50)) continue;
    items.push({ id: m.id, name: m.name, price: m.price, qty });
    amount += m.price * qty;
  }
  return { items, amount };
}
const publicOrder = (o) => ({ id: o.id, no: o.no, status: o.status, amount: o.amount, receipt: o.receipt, message: o.resultDesc });

// ---------- pages (customer menu + staff screen) ----------
const INDEX_HTML = "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Order food</title>\n<style>\n  :root{--bg:#fbf6ee;--card:#fff;--ink:#2a2118;--muted:#7a6c5d;--brand:#2f7d4f;--brand-d:#245f3c;--line:#eadfce;--warn:#b3412c}\n  *{box-sizing:border-box}\n  body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding-bottom:110px}\n  header{padding:22px 16px 10px;text-align:center}\n  header h1{margin:0;font-size:24px;letter-spacing:.2px}\n  header p{margin:4px 0 0;color:var(--muted);font-size:14px}\n  .test{background:#fff3cd;color:#664d03;text-align:center;font-size:13px;padding:6px}\n  main{max-width:640px;margin:0 auto;padding:0 14px}\n  h2{font-size:13px;text-transform:uppercase;letter-spacing:1px;color:var(--muted);margin:22px 4px 8px}\n  .item{display:flex;align-items:center;gap:10px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 14px;margin-bottom:8px}\n  .item .n{flex:1;font-weight:600}\n  .item .p{color:var(--muted);font-size:14px;font-weight:400}\n  .qty{display:flex;align-items:center;gap:10px}\n  .qty button{width:34px;height:34px;border-radius:50%;border:1px solid var(--line);background:#fff;font-size:20px;line-height:1;cursor:pointer;color:var(--ink)}\n  .qty button.add{background:var(--brand);color:#fff;border-color:var(--brand)}\n  .qty span{min-width:18px;text-align:center;font-weight:700}\n  .bar{position:fixed;left:0;right:0;bottom:0;background:var(--card);border-top:1px solid var(--line);padding:12px 14px calc(12px + env(safe-area-inset-bottom));display:none}\n  .bar.show{display:block}\n  .bar button,.btn{width:100%;max-width:640px;margin:0 auto;display:block;background:var(--brand);color:#fff;border:0;border-radius:14px;padding:15px;font-size:17px;font-weight:700;cursor:pointer}\n  .btn:disabled{opacity:.6}\n  .btn.ghost{background:#fff;color:var(--ink);border:1px solid var(--line);margin-top:10px}\n  .sheet{position:fixed;inset:0;background:rgba(0,0,0,.45);display:none;align-items:flex-end;justify-content:center;z-index:5}\n  .sheet.show{display:flex}\n  .panel{background:var(--bg);width:100%;max-width:640px;border-radius:20px 20px 0 0;padding:18px 16px calc(18px + env(safe-area-inset-bottom));max-height:92vh;overflow:auto}\n  .panel h3{margin:0 0 10px}\n  .line{display:flex;justify-content:space-between;padding:5px 0;font-size:15px}\n  .total{border-top:1px dashed var(--line);margin-top:6px;padding-top:10px;font-weight:800;font-size:18px}\n  label{display:block;font-size:13px;color:var(--muted);margin:12px 0 4px}\n  input{width:100%;padding:13px;border-radius:12px;border:1px solid var(--line);font-size:16px;background:#fff}\n  .err{color:var(--warn);font-size:14px;margin-top:10px;min-height:18px}\n  .status{text-align:center;padding:14px 4px}\n  .status .big{font-size:54px;margin-bottom:6px}\n  .status h3{margin:6px 0}\n  .status p{color:var(--muted);margin:6px 0}\n  .spin{width:46px;height:46px;border:5px solid var(--line);border-top-color:var(--brand);border-radius:50%;margin:0 auto 10px;animation:s 1s linear infinite}\n  @keyframes s{to{transform:rotate(360deg)}}\n  footer{text-align:center;color:var(--muted);font-size:12px;padding:26px 10px}\n  footer a{color:var(--brand-d)}\n</style>\n</head>\n<body>\n<div id=\"test\" class=\"test\" hidden>Test mode: payments are simulated, no money moves.</div>\n<header><h1 id=\"biz\">Order food</h1><p>Pick your food, pay with M-Pesa</p></header>\n<main id=\"menu\"></main>\n\n<div class=\"bar\" id=\"bar\"><button id=\"cartBtn\"></button></div>\n\n<div class=\"sheet\" id=\"sheet\"><div class=\"panel\" id=\"panel\"></div></div>\n\n<footer>Designed &amp; built by <a href=\"https://peterchegeportfolio.netlify.app\" target=\"_blank\" rel=\"noopener\">SNUBCHAIN INDUSTRYS</a> · <a href=\"https://wa.me/254726644472?text=Hi%20Peter%2C%20I%20want%20a%20website\" target=\"_blank\" rel=\"noopener\">Want a website? Chat on WhatsApp</a></footer>\n\n<script>\nconst $ = (id) => document.getElementById(id);\nconst fmt = (n) => 'KSh ' + n.toLocaleString();\nlet menu = [], cart = {}, poll = null;\nconst saved = JSON.parse(localStorage.getItem('cust') || '{}');\n\nasync function load() {\n  const r = await (await fetch('/api/menu')).json();\n  menu = r.menu; $('biz').textContent = r.business; document.title = r.business + ' – Order';\n  $('test').hidden = !r.test;\n  render();\n}\nfunction render() {\n  const cats = [...new Set(menu.map((i) => i.category))];\n  $('menu').innerHTML = cats.map((c) => `<h2>${esc(c)}</h2>` + menu.filter((i) => i.category === c).map((i) => {\n    const q = cart[i.id] || 0;\n    return `<div class=\"item\"><div class=\"n\">${esc(i.name)}<div class=\"p\">${fmt(i.price)}</div></div>\n      <div class=\"qty\">${q ? `<button onclick=\"chg('${i.id}',-1)\">−</button><span>${q}</span>` : ''}<button class=\"add\" onclick=\"chg('${i.id}',1)\">+</button></div></div>`;\n  }).join('')).join('');\n  const n = Object.values(cart).reduce((a, b) => a + b, 0);\n  $('bar').classList.toggle('show', n > 0);\n  $('cartBtn').textContent = `View order · ${n} item${n > 1 ? 's' : ''} · ${fmt(total())}`;\n}\nconst total = () => menu.reduce((s, i) => s + (cart[i.id] || 0) * i.price, 0);\nfunction chg(id, d) { cart[id] = Math.max(0, Math.min(50, (cart[id] || 0) + d)); if (!cart[id]) delete cart[id]; render(); }\nconst esc = (s) => String(s).replace(/[&<>\"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;' }[c]));\n\nfunction openSheet(html) { $('panel').innerHTML = html; $('sheet').classList.add('show'); }\nfunction closeSheet() { $('sheet').classList.remove('show'); clearInterval(poll); }\n$('sheet').addEventListener('click', (e) => { if (e.target.id === 'sheet' && !$('panel').querySelector('.spin')) closeSheet(); });\n\n$('cartBtn').onclick = () => {\n  const lines = menu.filter((i) => cart[i.id]).map((i) => `<div class=\"line\"><span>${cart[i.id]} × ${esc(i.name)}</span><span>${fmt(cart[i.id] * i.price)}</span></div>`).join('');\n  openSheet(`<h3>Your order</h3>${lines}<div class=\"line total\"><span>Total</span><span>${fmt(total())}</span></div>\n    <label>Your name</label><input id=\"f_name\" autocomplete=\"name\" value=\"${esc(saved.name || '')}\">\n    <label>M-Pesa number to pay with</label><input id=\"f_phone\" type=\"tel\" inputmode=\"tel\" placeholder=\"07XX XXX XXX\" autocomplete=\"tel\" value=\"${esc(saved.phone || '')}\">\n    <label>Table / where to bring it (optional)</label><input id=\"f_table\" placeholder=\"e.g. Table 4\">\n    <div class=\"err\" id=\"err\"></div>\n    <button class=\"btn\" id=\"payBtn\">Pay ${fmt(total())} with M-Pesa</button>\n    <button class=\"btn ghost\" onclick=\"closeSheet()\">Back to menu</button>`);\n  $('payBtn').onclick = pay;\n};\n\nasync function pay() {\n  const name = $('f_name').value.trim(), phone = $('f_phone').value.trim(), table = $('f_table').value.trim();\n  if (!name) return ($('err').textContent = 'Please enter your name');\n  localStorage.setItem('cust', JSON.stringify({ name, phone }));\n  $('payBtn').disabled = true; $('err').textContent = '';\n  const items = Object.entries(cart).map(([id, qty]) => ({ id, qty }));\n  try {\n    const r = await fetch('/api/orders', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, phone, table, items }) });\n    const j = await r.json();\n    if (!r.ok) { $('err').textContent = j.error || 'Something went wrong'; $('payBtn').disabled = false; return; }\n    waiting(j.order);\n  } catch (e) { $('err').textContent = 'No connection. Try again.'; $('payBtn').disabled = false; }\n}\n\nfunction waiting(o) {\n  openSheet(`<div class=\"status\"><div class=\"spin\"></div><h3>Check your phone</h3><p>Enter your M-Pesa PIN to pay <b>${fmt(o.amount)}</b>.</p><p>Order #${o.no}</p></div>`);\n  const started = Date.now();\n  poll = setInterval(async () => {\n    try {\n      const j = await (await fetch('/api/orders/' + o.id)).json();\n      if (j.order.status === 'paid') { clearInterval(poll); cart = {}; render(); done(j.order, true); }\n      else if (j.order.status === 'failed') { clearInterval(poll); done(j.order, false); }\n      else if (Date.now() - started > 120000) { clearInterval(poll); done({ message: 'We did not get a confirmation. If money left your M-Pesa, show your M-Pesa message to the staff.', no: o.no }, false); }\n    } catch (_) {}\n  }, 2500);\n}\nfunction done(o, ok) {\n  openSheet(ok\n    ? `<div class=\"status\"><div class=\"big\">✅</div><h3>Payment received. Thank you!</h3><p>Order #${o.no} · ${fmt(o.amount)}</p>${o.receipt ? `<p>M-Pesa code: <b>${esc(o.receipt)}</b></p>` : ''}<p>We are preparing your food.</p><button class=\"btn\" onclick=\"closeSheet()\">Done</button></div>`\n    : `<div class=\"status\"><div class=\"big\">⚠️</div><h3>Payment not completed</h3><p>${esc(o.message || 'The payment was cancelled or failed.')}</p><button class=\"btn\" onclick=\"closeSheet();document.getElementById('cartBtn').click()\">Try again</button><button class=\"btn ghost\" onclick=\"closeSheet()\">Back to menu</button></div>`);\n}\nload();\n</script>\n</body>\n</html>\n";
const STAFF_HTML = "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"robots\" content=\"noindex\">\n<title>Staff</title>\n<style>\n  :root{--bg:#f4efe7;--card:#fff;--ink:#2a2118;--muted:#7a6c5d;--brand:#2f7d4f;--line:#e4d9c6;--warn:#b3412c;--amber:#b7791f}\n  *{box-sizing:border-box}\n  body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}\n  .wrap{max-width:720px;margin:0 auto;padding:12px 14px 60px}\n  header{display:flex;justify-content:space-between;align-items:center;padding:8px 2px}\n  header h1{font-size:20px;margin:0}\n  header button{background:none;border:0;color:var(--muted);cursor:pointer}\n  .test{background:#fff3cd;color:#664d03;font-size:13px;padding:6px 10px;border-radius:10px;margin:6px 0}\n  .tabs{display:flex;gap:6px;margin:10px 0}\n  .tabs button{flex:1;padding:11px;border-radius:12px;border:1px solid var(--line);background:#fff;font-weight:600;cursor:pointer;color:var(--ink)}\n  .tabs button.on{background:var(--brand);color:#fff;border-color:var(--brand)}\n  .card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px;margin-bottom:10px}\n  label{display:block;font-size:13px;color:var(--muted);margin:10px 0 4px}\n  input,select{width:100%;padding:12px;border-radius:10px;border:1px solid var(--line);font-size:16px;background:#fff}\n  .row{display:flex;gap:8px}.row>*{flex:1}\n  .btn{width:100%;background:var(--brand);color:#fff;border:0;border-radius:12px;padding:14px;font-size:17px;font-weight:700;cursor:pointer;margin-top:14px}\n  .btn:disabled{opacity:.6}\n  .btn.sm{width:auto;padding:8px 12px;font-size:14px;margin:0}\n  .btn.red{background:var(--warn)}\n  .btn.gray{background:#8a7d6e}\n  .err{color:var(--warn);font-size:14px;min-height:18px;margin-top:8px}\n  .ok{color:var(--brand);font-weight:700}\n  .quick{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}\n  .chip{display:flex;align-items:center;gap:6px;background:#faf6ee;border:1px solid var(--line);border-radius:999px;padding:6px 8px 6px 12px;font-size:14px}\n  .chip b{min-width:14px;text-align:center}\n  .chip button{width:26px;height:26px;border-radius:50%;border:1px solid var(--line);background:#fff;cursor:pointer;font-size:16px;line-height:1}\n  .stat{display:flex;gap:10px}.stat .card{flex:1;margin:0;text-align:center}\n  .stat b{display:block;font-size:22px}.stat span{font-size:12px;color:var(--muted)}\n  .ord{display:flex;justify-content:space-between;gap:10px}\n  .ord .l small{color:var(--muted);display:block}\n  .tag{font-size:12px;font-weight:700;padding:3px 9px;border-radius:999px;display:inline-block}\n  .t-paid{background:#dff3e6;color:#1d6a3d}.t-pending{background:#fff1d0;color:#8a5a00}.t-failed{background:#fbe0da;color:#9c3320}\n  .mi{display:flex;gap:8px;align-items:center;padding:8px 0;border-bottom:1px solid var(--line)}\n  .mi:last-child{border:0}.mi .n{flex:1}.mi small{color:var(--muted)}\n  #login{max-width:340px;margin:16vh auto;text-align:center}\n  [hidden]{display:none!important}\n</style>\n</head>\n<body>\n<div class=\"wrap\">\n\n<div id=\"login\" class=\"card\" hidden>\n  <h1 style=\"margin-top:0\">Staff login</h1>\n  <input id=\"pin\" type=\"password\" inputmode=\"numeric\" placeholder=\"Staff PIN\" autocomplete=\"current-password\">\n  <div class=\"err\" id=\"lerr\"></div>\n  <button class=\"btn\" id=\"loginBtn\">Enter</button>\n</div>\n\n<div id=\"app\" hidden>\n  <header><h1 id=\"biz\">Staff</h1><button id=\"out\">Log out</button></header>\n  <div id=\"test\" class=\"test\" hidden>Test mode: payments are simulated, no money moves.</div>\n  <div class=\"tabs\"><button data-t=\"charge\" class=\"on\">Take payment</button><button data-t=\"orders\">Orders</button><button data-t=\"menu\">Menu</button></div>\n\n  <section id=\"t-charge\">\n    <div class=\"card\">\n      <label>Customer name</label><input id=\"c_name\" placeholder=\"e.g. John\">\n      <label>Customer M-Pesa number</label><input id=\"c_phone\" type=\"tel\" inputmode=\"tel\" placeholder=\"07XX XXX XXX\">\n      <label>Add items (optional, fills the amount for you)</label>\n      <div class=\"quick\" id=\"quick\"></div>\n      <div class=\"row\">\n        <div><label>Amount (KSh)</label><input id=\"c_amount\" type=\"number\" inputmode=\"numeric\" min=\"1\"></div>\n        <div><label>Table / note</label><input id=\"c_table\" placeholder=\"Table 3\"></div>\n      </div>\n      <div class=\"err\" id=\"cerr\"></div>\n      <button class=\"btn\" id=\"chargeBtn\">Send payment request</button>\n    </div>\n    <div class=\"card\" id=\"cstatus\" hidden></div>\n  </section>\n\n  <section id=\"t-orders\" hidden>\n    <div class=\"stat\"><div class=\"card\"><b id=\"s_total\">0</b><span>Paid today (KSh)</span></div><div class=\"card\"><b id=\"s_count\">0</b><span>Paid orders</span></div></div>\n    <div id=\"olist\" style=\"margin-top:10px\"></div>\n  </section>\n\n  <section id=\"t-menu\" hidden>\n    <div class=\"card\">\n      <b>Add menu item</b>\n      <div class=\"row\"><div><label>Name</label><input id=\"m_name\"></div><div><label>Price</label><input id=\"m_price\" type=\"number\" inputmode=\"numeric\"></div></div>\n      <label>Category</label><input id=\"m_cat\" placeholder=\"Meals, Drinks, Snacks…\">\n      <div class=\"err\" id=\"merr\"></div>\n      <button class=\"btn\" id=\"addMenu\">Add to menu</button>\n    </div>\n    <div class=\"card\" id=\"mlist\"></div>\n  </section>\n</div>\n</div>\n\n<script>\nconst $ = (id) => document.getElementById(id);\nconst esc = (s) => String(s == null ? '' : s).replace(/[&<>\"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;' }[c]));\nconst fmt = (n) => 'KSh ' + Number(n).toLocaleString();\nlet pin = sessionStorage.getItem('pin') || '', menu = [], sel = {}, ordTimer = null, pollT = null;\n\nasync function api(path, opt = {}) {\n  const r = await fetch(path, { method: opt.method || 'GET', headers: { 'Content-Type': 'application/json', 'x-staff-pin': pin }, body: opt.body ? JSON.stringify(opt.body) : undefined });\n  const j = await r.json().catch(() => ({}));\n  if (r.status === 401) { logout(); throw new Error('Wrong PIN'); }\n  if (!r.ok && !j.order) throw new Error(j.error || 'Error');\n  return Object.assign(j, { _ok: r.ok });\n}\nasync function start() {\n  if (!pin) { $('login').hidden = false; $('app').hidden = true; return; }\n  try {\n    const j = await api('/api/staff/ping');\n    $('login').hidden = true; $('app').hidden = false; $('biz').textContent = j.business; $('test').hidden = !j.test;\n    await loadMenu(); loadOrders(); clearInterval(ordTimer); ordTimer = setInterval(() => { if (!$('t-orders').hidden) loadOrders(); }, 5000);\n  } catch (e) { $('lerr').textContent = e.message; }\n}\n$('loginBtn').onclick = () => { pin = $('pin').value; sessionStorage.setItem('pin', pin); $('lerr').textContent = ''; start(); };\n$('pin').addEventListener('keydown', (e) => e.key === 'Enter' && $('loginBtn').click());\nfunction logout() { pin = ''; sessionStorage.removeItem('pin'); clearInterval(ordTimer); $('app').hidden = true; $('login').hidden = false; }\n$('out').onclick = logout;\n\ndocument.querySelectorAll('.tabs button').forEach((b) => b.onclick = () => {\n  document.querySelectorAll('.tabs button').forEach((x) => x.classList.toggle('on', x === b));\n  ['charge', 'orders', 'menu'].forEach((t) => $('t-' + t).hidden = t !== b.dataset.t);\n  if (b.dataset.t === 'orders') loadOrders();\n});\n\n// ----- take payment -----\nasync function loadMenu() { menu = (await api('/api/staff/menu')).menu; renderQuick(); renderMenu(); }\nfunction renderQuick() {\n  $('quick').innerHTML = menu.filter((i) => i.available).map((i) => `<div class=\"chip\">${esc(i.name)} <button onclick=\"qty('${i.id}',-1)\">−</button><b>${sel[i.id] || 0}</b><button onclick=\"qty('${i.id}',1)\">+</button></div>`).join('');\n}\nfunction qty(id, d) {\n  sel[id] = Math.max(0, (sel[id] || 0) + d); if (!sel[id]) delete sel[id];\n  $('c_amount').value = menu.reduce((s, i) => s + (sel[i.id] || 0) * i.price, 0) || '';\n  renderQuick();\n}\n$('chargeBtn').onclick = async () => {\n  $('cerr').textContent = '';\n  const body = { name: $('c_name').value, phone: $('c_phone').value, table: $('c_table').value, amount: $('c_amount').value, items: Object.entries(sel).map(([id, q]) => ({ id, qty: q })) };\n  $('chargeBtn').disabled = true;\n  try {\n    const j = await api('/api/staff/charge', { method: 'POST', body });\n    if (!j._ok) { $('cerr').textContent = j.error || 'Failed'; return; }\n    watch(j.order, body.name);\n    sel = {}; renderQuick(); $('c_amount').value = ''; $('c_name').value = ''; $('c_phone').value = ''; $('c_table').value = '';\n  } catch (e) { $('cerr').textContent = e.message; } finally { $('chargeBtn').disabled = false; }\n};\nfunction watch(o, name) {\n  const box = $('cstatus'); box.hidden = false;\n  const show = (st, o2) => box.innerHTML = st === 'pending'\n    ? `<b>#${o.no} ${esc(name || '')}</b> · ${fmt(o.amount)}<br>⏳ Waiting for customer to enter PIN…`\n    : st === 'paid' ? `<b>#${o.no} ${esc(name || '')}</b> · ${fmt(o.amount)}<br><span class=\"ok\">✅ Paid</span> ${o2.receipt ? '· ' + esc(o2.receipt) : ''}`\n    : `<b>#${o.no} ${esc(name || '')}</b> · ${fmt(o.amount)}<br><span style=\"color:var(--warn)\">❌ ${esc(o2.message || 'Not paid')}</span>`;\n  show('pending'); clearInterval(pollT);\n  const t0 = Date.now();\n  pollT = setInterval(async () => {\n    try {\n      const j = await (await fetch('/api/orders/' + o.id)).json();\n      if (j.order.status !== 'pending') { clearInterval(pollT); show(j.order.status, j.order); loadOrders(); }\n      else if (Date.now() - t0 > 150000) { clearInterval(pollT); show('failed', { message: 'No answer. Check the Orders tab.' }); }\n    } catch (_) {}\n  }, 2500);\n}\n\n// ----- orders -----\nasync function loadOrders() {\n  try {\n    const j = await api('/api/staff/orders');\n    $('s_total').textContent = j.paidTotal.toLocaleString(); $('s_count').textContent = j.paidCount;\n    $('olist').innerHTML = j.orders.length ? j.orders.map((o) => {\n      const t = new Date(o.createdAt).toLocaleTimeString('en-KE', { hour: '2-digit', minute: '2-digit' });\n      const items = o.items.length ? o.items.map((i) => `${i.qty}× ${esc(i.name)}`).join(', ') : 'Custom amount';\n      return `<div class=\"card ord\"><div class=\"l\"><b>#${o.no} ${esc(o.name)}</b> ${o.table ? '· ' + esc(o.table) : ''}<small>${items}</small><small>${t} · ${o.source === 'staff' ? 'staff' : 'online'} · ${esc(o.phone)}</small>${o.receipt ? `<small>M-Pesa: ${esc(o.receipt)}</small>` : ''}</div>\n        <div style=\"text-align:right\"><b>${fmt(o.amount)}</b><br><span class=\"tag t-${o.status}\">${o.status}</span></div></div>`;\n    }).join('') : '<div class=\"card\">No orders yet today.</div>';\n  } catch (_) {}\n}\n\n// ----- menu admin -----\nfunction renderMenu() {\n  $('mlist').innerHTML = menu.map((i) => `<div class=\"mi\"><div class=\"n\"><b>${esc(i.name)}</b> <small>${esc(i.category)}</small></div>\n    <input style=\"width:90px\" type=\"number\" value=\"${i.price}\" onchange=\"saveItem('${i.id}',{price:this.value})\">\n    <button class=\"btn sm ${i.available ? 'gray' : ''}\" onclick=\"saveItem('${i.id}',{available:${!i.available}})\">${i.available ? 'Hide' : 'Show'}</button>\n    <button class=\"btn sm red\" onclick=\"delItem('${i.id}')\">✕</button></div>`).join('');\n}\nasync function saveItem(id, patch) {\n  const it = Object.assign({}, menu.find((i) => i.id === id), patch);\n  try { menu = (await api('/api/staff/menu', { method: 'POST', body: it })).menu; } catch (e) { $('merr').textContent = e.message; }\n  renderMenu(); renderQuick();\n}\nasync function delItem(id) { if (!confirm('Remove this item?')) return; menu = (await api('/api/staff/menu/' + id, { method: 'DELETE' })).menu; renderMenu(); renderQuick(); }\n$('addMenu').onclick = async () => {\n  $('merr').textContent = '';\n  try {\n    menu = (await api('/api/staff/menu', { method: 'POST', body: { name: $('m_name').value, price: $('m_price').value, category: $('m_cat').value } })).menu;\n    $('m_name').value = $('m_price').value = ''; renderMenu(); renderQuick();\n  } catch (e) { $('merr').textContent = e.message; }\n};\nstart();\n</script>\n</body>\n</html>\n";
const PAGES = { '/': INDEX_HTML, '/index.html': INDEX_HTML, '/staff.html': STAFF_HTML };

// ---------- routes ----------
async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  const m = req.method;

  // public: menu
  if (m === 'GET' && p === '/api/menu') {
    return json(res, 200, { business: C.business, test: MOCK, menu: db.menu.filter((i) => i.available) });
  }

  // public: customer places order + pays
  if (m === 'POST' && p === '/api/orders') {
    const b = await readJson(req);
    const phone = normPhone(b.phone);
    if (!phone) return json(res, 400, { error: 'Enter a valid Safaricom number, e.g. 0712345678' });
    const { items, amount } = priceItems(b.items);
    if (!items.length || amount < 1) return json(res, 400, { error: 'Your cart is empty' });
    if (limited('ip:' + clientIp(req), 8, 10 * 60e3) || limited('ph:' + phone, 3, 10 * 60e3))
      return json(res, 429, { error: 'Too many payment requests. Please wait a few minutes.' });
    const o = newOrder({ source: 'customer', name: clean(b.name, 40) || 'Customer', phone, table: clean(b.table, 20), note: clean(b.note, 120), items, amount });
    const err = await startPayment(o);
    return json(res, err ? 502 : 201, err ? { error: err, order: publicOrder(o) } : { order: publicOrder(o) });
  }

  // public: poll an order's status
  let mt;
  if (m === 'GET' && (mt = p.match(/^\/api\/orders\/([a-f0-9]{16})$/))) {
    const o = db.orders.find((x) => x.id === mt[1]);
    if (!o) return json(res, 404, { error: 'Not found' });
    // fallback if the callback never arrived: ask Safaricom directly
    if (o.status === 'pending' && !MOCK && o.checkoutId && Date.now() - o.createdAt > 25000 && Date.now() - (o.lastQuery || 0) > 10000) {
      o.lastQuery = Date.now();
      try {
        const q = await stkQuery(o);
        if (q.ResultCode !== undefined && q.ResultCode !== null && q.ResultCode !== '') {
          const code = Number(q.ResultCode);
          settle(o, code === 0, q.ResultDesc || '', '');
        }
      } catch (_) { /* keep waiting */ }
    }
    return json(res, 200, { order: publicOrder(o) });
  }

  // Safaricom callback
  if (m === 'POST' && (mt = p.match(/^\/api\/mpesa\/callback\/(.+)$/))) {
    const ok = crypto.timingSafeEqual(
      crypto.createHash('sha256').update(mt[1]).digest(),
      crypto.createHash('sha256').update(C.callbackSecret).digest());
    if (!ok) return json(res, 403, { error: 'forbidden' });
    const b = await readJson(req).catch(() => ({}));
    const cb = b && b.Body && b.Body.stkCallback;
    if (cb) {
      const o = db.orders.find((x) => x.checkoutId === cb.CheckoutRequestID);
      if (o) {
        const items = (cb.CallbackMetadata && cb.CallbackMetadata.Item) || [];
        const get = (n) => (items.find((i) => i.Name === n) || {}).Value;
        const paidAmt = Number(get('Amount'));
        if (Number(cb.ResultCode) === 0 && paidAmt && paidAmt < o.amount) settle(o, false, 'Amount paid was less than the order total', String(get('MpesaReceiptNumber') || ''));
        else settle(o, Number(cb.ResultCode) === 0, cb.ResultDesc, String(get('MpesaReceiptNumber') || ''));
      }
    }
    return json(res, 200, { ResultCode: 0, ResultDesc: 'Accepted' });
  }

  // ---- staff routes ----
  if (p.startsWith('/api/staff/')) {
    if (!requireStaff(req, res)) return;

    if (m === 'GET' && p === '/api/staff/ping') return json(res, 200, { ok: true, business: C.business, test: MOCK, till: C.till });

    // staff charges a customer: name + phone + amount (or menu items)
    if (m === 'POST' && p === '/api/staff/charge') {
      const b = await readJson(req);
      const phone = normPhone(b.phone);
      if (!phone) return json(res, 400, { error: 'Enter a valid Safaricom number' });
      const priced = priceItems(b.items);
      const amount = priced.items.length ? priced.amount : Math.floor(Number(b.amount));
      if (!(amount >= 1 && amount <= 150000)) return json(res, 400, { error: 'Enter a valid amount' });
      const o = newOrder({ source: 'staff', name: clean(b.name, 40) || 'Customer', phone, table: clean(b.table, 20), note: clean(b.note, 120), items: priced.items, amount });
      const err = await startPayment(o);
      return json(res, err ? 502 : 201, err ? { error: err, order: publicOrder(o) } : { order: publicOrder(o) });
    }

    // list orders (today by default)
    if (m === 'GET' && p === '/api/staff/orders') {
      const start = new Date(Date.now() + 3 * 3600e3); start.setUTCHours(0, 0, 0, 0);
      const since = url.searchParams.get('all') ? 0 : start.getTime() - 3 * 3600e3;
      const list = db.orders.filter((o) => o.createdAt >= since).slice().reverse().slice(0, 300)
        .map((o) => ({ id: o.id, no: o.no, createdAt: o.createdAt, source: o.source, name: o.name, phone: o.phone, table: o.table, note: o.note, items: o.items, amount: o.amount, status: o.status, receipt: o.receipt, message: o.resultDesc }));
      const paid = list.filter((o) => o.status === 'paid');
      return json(res, 200, { orders: list, paidCount: paid.length, paidTotal: paid.reduce((s, o) => s + o.amount, 0) });
    }

    // menu management
    if (m === 'GET' && p === '/api/staff/menu') return json(res, 200, { menu: db.menu });
    if (m === 'POST' && p === '/api/staff/menu') {
      const b = await readJson(req);
      const name = clean(b.name, 40); const price = Math.floor(Number(b.price));
      if (!name || !(price >= 1 && price <= 100000)) return json(res, 400, { error: 'Name and price required' });
      const cat = clean(b.category, 20) || 'Meals';
      if (b.id) {
        const it = db.menu.find((i) => i.id === b.id);
        if (!it) return json(res, 404, { error: 'Not found' });
        Object.assign(it, { name, price, category: cat, available: b.available !== false });
      } else {
        db.menu.push({ id: 'm' + crypto.randomBytes(4).toString('hex'), name, price, category: cat, available: true });
      }
      save();
      return json(res, 200, { menu: db.menu });
    }
    if (m === 'DELETE' && (mt = p.match(/^\/api\/staff\/menu\/(.+)$/))) {
      db.menu = db.menu.filter((i) => i.id !== mt[1]);
      save();
      return json(res, 200, { menu: db.menu });
    }
    return json(res, 404, { error: 'Not found' });
  }

  // ---- pages (built in) ----
  if (m === 'GET' && PAGES[p]) { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(PAGES[p]); }
  if (m === 'GET') { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found'); }
  res.writeHead(405); res.end();
}

http.createServer((req, res) => {
  handle(req, res).catch((e) => {
    console.error(e);
    if (!res.headersSent) json(res, 500, { error: 'Server error' });
  });
}).listen(C.port, () => {
  console.log(`${C.business} ordering app on http://localhost:${C.port}`);
  console.log(MOCK ? 'MODE: TEST (simulated payments, no real M-Pesa calls)' : `MODE: M-Pesa ${C.env.toUpperCase()} (${C.txnType})`);
  if (C.staffPin === '1234') console.log('WARNING: set STAFF_PIN in .env before going live.');
});
