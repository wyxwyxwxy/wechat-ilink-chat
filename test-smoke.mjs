// 冒烟回归：核心接口快速验证
import worker from './src/worker.js';

class MemKV {
  constructor() { this.m = new Map(); }
  async get(k, t) { const v = this.m.get(k); return v === undefined ? null : (t === 'json' ? JSON.parse(v) : v); }
  async put(k, v) { this.m.set(k, String(v)); }
  async delete(k) { this.m.delete(k); }
}
const env = { KV: new MemKV() };
const BASE = 'https://ilink.stellfire.us.ci';
let cookie = '';
async function call(method, path, body) {
  const opts = { method, headers: {} };
  if (cookie) opts.headers['Cookie'] = cookie;
  if (body) { opts.body = JSON.stringify(body); opts.headers['Content-Type'] = 'application/json'; }
  const r = await worker.fetch(new Request(BASE + path, opts), env);
  const sc = r.headers.get('Set-Cookie');
  if (sc) cookie = sc.split(';')[0];
  return { status: r.status, data: await r.json().catch(() => ({})) };
}
let pass = 0, fail = 0;
const check = (n, c, e) => { if (c) { pass++; console.log('PASS  ' + n); } else { fail++; console.log('FAIL  ' + n + '  || ' + JSON.stringify(e)); } };

await call('POST', '/api/register', { username: 'smoketester', password: 'pass1234' });
let r = await call('POST', '/api/login', { username: 'smoketester', password: 'pass1234' });
check('login', r.data.ok === true, r.data);
const uid = r.data.uid || [...env.KV.m.entries()].filter(([k]) => k.startsWith('user:')).map(([, v]) => JSON.parse(v).id)[0];

// 未登录访问被拒
const r2 = await worker.fetch(new Request(BASE + '/api/wx/status'), { KV: env.KV });
check('auth required', r2.status === 401, r2.status);

// 造绑定
const wid = 'smokewid000001';
await env.KV.put('acct:' + uid + ':wx', JSON.stringify([{ wid, botId: 'b1', label: 'L', boundAt: 1 }]));
await env.KV.put('wx:' + wid, JSON.stringify({ token: 't', botId: 'b1', userId: 'u', cursor: '', owner: uid, label: 'L' }));
await env.KV.put('ctxidx:' + wid, JSON.stringify(['peer1']));
await env.KV.put('ctx:' + wid + ':peer1', 'ct');
await env.KV.put('msgs:' + wid + ':peer1', JSON.stringify([{ peer: 'peer1', text: 'hi', dir: 'in', ts: 1 }]));

r = await call('GET', '/api/me');
check('wx list via me', r.data.ok === true && r.data.wx.length === 1 && r.data.wx[0].alive === true, r.data);
r = await call('GET', '/api/contacts?wid=' + wid);
check('contacts', r.data.ok === true && r.data.contacts.length === 1 && r.data.contacts[0].lastText === 'hi', r.data);
r = await call('GET', '/api/history?wid=' + wid + '&user=peer1');
check('history', r.data.ok === true && r.data.msgs.length === 1, r.data);
r = await call('GET', '/api/me');
check('me', r.data.ok === true && r.data.user === 'smoketester', r.data);
r = await call('POST', '/api/send', { wid, user: 'peerX', text: 'x' });
check('send no-ctx rejected', r.data.ok === false, r.data);
r = await call('POST', '/api/contacts', { wid });
check('contacts needs GET/404 or grace', r.status === 404 || r.data.ok === true, r);
r = await call('POST', '/api/logout');
check('logout', r.data.ok === true, r.data);
r = await call('GET', '/api/me');
check('me after logout 401', r.status === 401, r.status);

// 首页 HTML
const home = await worker.fetch(new Request(BASE + '/'), { KV: env.KV });
const html = await home.text();
check('home html', home.status === 200 && html.includes('app-view') && html.includes('auth-view'), home.status);
check('home refs qr.js', html.includes('/qr.js'), '');

console.log('\n==== ' + pass + ' passed, ' + fail + ' failed ====');
process.exit(fail ? 1 : 0);
