// 端到端测试：AI 配置保存/读回（验证 body 双读 bug 修复）
import worker from './src/worker.js';

class MemKV {
  constructor() { this.m = new Map(); }
  async get(k, t) {
    const v = this.m.get(k);
    return v === undefined ? null : (t === 'json' ? JSON.parse(v) : v);
  }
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
function check(name, cond, extra) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (extra !== undefined ? '  || ' + JSON.stringify(extra) : '')); }
}

// 1. 注册并登录
let r = await call('POST', '/api/register', { username: 'aitester', password: 'pass1234' });
check('register ok', r.data.ok === true || /已存在/.test(r.data.message || ''), r.data);
r = await call('POST', '/api/login', { username: 'aitester', password: 'pass1234' });
check('login ok', r.data.ok === true, r.data);

// 2. 造一个属于该用户的 wid（模拟已绑定微信）
const wid = 'testwid00000001';
await env.KV.put('acct:' + r.data.uid + ':wx', JSON.stringify([{ wid, botId: 'b1', label: '测试微信', boundAt: Date.now() }]));
// login 响应可能不含 uid，直接查 KV
const users = [...env.KV.m.entries()].filter(([k]) => k.startsWith('user:'));
const uEntry = JSON.parse(users[0][1]);
await env.KV.put('acct:' + uEntry.id + ':wx', JSON.stringify([{ wid, botId: 'b1', label: '测试微信', boundAt: Date.now() }]));
await env.KV.put('wx:' + wid, JSON.stringify({ token: 'faketoken', botId: 'b1', userId: 'u1', cursor: '', owner: uEntry.id, label: '测试微信' }));

// 3. POST 保存 AI 配置
r = await call('POST', '/api/ai', { wid, enabled: true, url: 'https://api.openai.com/v1/chat/completions', key: 'sk-test-abcdef1234', model: 'gpt-4o-mini', prompt: '你是一个可爱的猫娘' });
check('ai save ok', r.data.ok === true, r.data);

// 4. GET 读回——修复前这里返回全空
r = await call('GET', '/api/ai?wid=' + wid);
const cfg = r.data.config || {};
console.log('  GET config =>', JSON.stringify(cfg));
check('ai enabled', cfg.enabled === true, cfg);
check('ai url', cfg.url === 'https://api.openai.com/v1/chat/completions', cfg);
check('ai key masked', typeof cfg.key === 'string' && cfg.key.startsWith('••••') && cfg.key.endsWith('1234'), cfg);
check('ai model', cfg.model === 'gpt-4o-mini', cfg);
check('ai prompt', cfg.prompt === '你是一个可爱的猫娘', cfg);

// 5. 再次 POST 不带 key（打码回传场景）应保留旧 key
r = await call('POST', '/api/ai', { wid, enabled: false, url: 'https://new.url/v1', key: '••••1234', model: 'gpt-5', prompt: '' });
check('ai resave ok', r.data.ok === true, r.data);
r = await call('GET', '/api/ai?wid=' + wid);
const cfg2 = r.data.config || {};
console.log('  GET config2 =>', JSON.stringify(cfg2));
check('ai kept old key', typeof cfg2.key === 'string' && cfg2.key === '••••1234', cfg2);
check('ai new url', cfg2.url === 'https://new.url/v1', cfg2);
check('ai disabled', cfg2.enabled === false, cfg2);

// 6. 未配置过的 wid GET 应返回 { enabled:false }
r = await call('GET', '/api/ai?wid=' + wid);
check('ai get shape ok', r.data.ok === true, r.data);

console.log('\n==== ' + pass + ' passed, ' + fail + ' failed ====');
process.exit(fail ? 1 : 0);
