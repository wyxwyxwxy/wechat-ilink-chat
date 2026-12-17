/**
 * WeChat iLink Chat — 网页版微信客户端（Cloudflare Worker 版）
 * 基于微信官方 iLink(智联) 开放接口：扫码连接、消息收发、AI 自动回复
 * 复刻自: https://github.com/zynsync/Zyn-iLink-ChatBox (Apache 2.0)
 *
 * 架构: Cloudflare Worker (前端 + API 代理) + KV (会话/消息存储)
 * 入口路由:
 *   GET  /                      → 前端单页应用
 *   GET  /qr.js                 → 二维码生成库
 *   ALL  /api/*                 → REST API
 */

// QR 前端库通过 /qr.js 静态路由下发（部署时写入 KV）

// ============================ 常量（与原项目协议对齐） ============================

const ILINK_BASE = 'https://ilinkai.weixin.qq.com';
const APP_CHANNEL_VERSION = '3.0.0';
const BOT_AGENT = 'ilink-chat-worker';
const TEXT_CHUNK_LIMIT = 4000;
const EXPIRED_CODES = new Set([-14, 40014, 1002]);
// Workers 子请求等待上限(秒)：iLink 长轮询建议 ≤ worker 等待时间 - 余量
const LP_WAIT_S = 25;

// KV key 设计
//   session:{sid}        → { token, botId, userId, cursor, createdAt, lastActive }
//   msgs:{sid}:{uid}     → 消息数组（截尾保留最近 200 条）
//   ctx:{sid}:{uid}      → context_token（会话凭证）
//   ai:{sid}             → AI 配置 { url, key, model, prompt, enabled }
//   qrkey:{sid}:{key}    → 二维码状态缓存（短暂）
//   typing:{sid}:{uid}   → typing_ticket

// ============================ 工具函数 ============================

const enc = new TextEncoder();
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers },
  });

function htmlResp(body) {
  return new Response(body, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}

function sid_fromCookie(req) {
  const c = req.headers.get('Cookie') || '';
  const m = c.match(/(?:^|;\s*)ilsid=([A-Za-z0-9_-]{16,64})/);
  return m ? m[1] : null;
}

function newSid() {
  const a = new Uint8Array(16);
  crypto.getRandomValues(a);
  return Array.from(a, (b) => b.toString(16).padStart(2, '0')).join('');
}

function b64uRandom(bytes = 24) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return btoa(String.fromCharCode(...a)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// ============================ iLink 协议层 ============================

function buildHeaders(token) {
  const uin = Math.floor(Math.random() * 0xffffffff);
  return {
    'Content-Type': 'application/json',
    AuthorizationType: 'ilink_bot_token',
    Authorization: `Bearer ${token}`,
    'X-WECHAT-UIN': btoa(String(uin)),
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) iLinkBot/1.0',
  };
}

async function ilinkPost(endpoint, body, token, waitMs = 30000) {
  const payload = {
    ...body,
    base_info: { channel_version: APP_CHANNEL_VERSION, bot_agent: BOT_AGENT },
  };
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), waitMs);
  try {
    const resp = await fetch(`${ILINK_BASE}/ilink/bot/${endpoint}`, {
      method: 'POST',
      headers: buildHeaders(token),
      body: JSON.stringify(payload),
      signal: ctrl.signal,
    });
    const text = await resp.text();
    if (!text.trim()) return { ret: 0 };
    try {
      return JSON.parse(text);
    } catch {
      return { ret: -1, errmsg: 'bad json: ' + text.slice(0, 120) };
    }
  } catch (e) {
    const msg = String(e && e.message || e);
    return { ret: -1, errmsg: /abort|timeout/i.test(msg) ? 'timeout' : 'network: ' + msg };
  } finally {
    clearTimeout(t);
  }
}

// ---------- 扫码登录 ----------

async function apiGetQrcode() {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 15000);
  try {
    const resp = await fetch(`${ILINK_BASE}/ilink/bot/get_bot_qrcode?bot_type=3`, { signal: ctrl.signal });
    const data = await resp.json();
    return { ok: !!(data.qrcode && data.qrcode_img_content), ...data };
  } catch (e) {
    return { ok: false, errmsg: String(e && e.message || e) };
  } finally {
    clearTimeout(t);
  }
}

async function apiQrStatus(key) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 8000);
  try {
    const resp = await fetch(`${ILINK_BASE}/ilink/bot/get_qrcode_status?qrcode=${encodeURIComponent(key)}`, {
      headers: { 'iLink-App-ClientVersion': '1' },
      signal: ctrl.signal,
    });
    return await resp.json();
  } catch (e) {
    return { status: 'pending', errmsg: String(e && e.message || e) };
  } finally {
    clearTimeout(t);
  }
}

// ---------- 消息解析 ----------

function extractTextAndMedia(itemList) {
  let text = '';
  let media = null;
  for (const item of itemList || []) {
    if (item.type === 1 && item.text_item) {
      text += (text ? '\n' : '') + (item.text_item.text || '');
    } else if (item.type === 2 && item.image_item) {
      media = { kind: 'image', item: item.image_item, filename: item.image_item.fileid || 'image' };
    } else if (item.type === 3 && item.voice_item) {
      media = { kind: 'voice', item: item.voice_item, filename: 'voice', duration: item.voice_item.duration || 0 };
    } else if (item.type === 4 && item.video_item) {
      media = { kind: 'video', item: item.video_item, filename: 'video' };
    } else if (item.type === 5 && item.file_item) {
      media = { kind: 'file', item: item.file_item, filename: item.file_item.filename || 'file' };
    } else if (item.type === 6 && item.link_item) {
      const li = item.link_item;
      text += (text ? '\n' : '') + `[链接] ${li.title || ''} ${li.url || ''}`;
    }
  }
  return { text, media };
}

const MEDIA_LABEL = { image: '[图片]', voice: '[语音]', video: '[视频]', file: '[文件]' };

// ---------- 消息发送 ----------

function chunkText(text, limit = TEXT_CHUNK_LIMIT) {
  const out = [];
  for (let i = 0; i < text.length; i += limit) out.push(text.slice(i, i + limit));
  return out;
}

async function sendText(token, toUser, contextToken, text) {
  const body = {
    msg: {
      from_user_id: '',
      to_user_id: toUser,
      client_id: `msg-${b64uRandom(8)}`,
      message_type: 2,
      message_state: 2,
      context_token: contextToken,
      item_list: [{ type: 1, text_item: { text } }],
    },
  };
  return ilinkPost('sendmessage', body, token, 20000);
}

// ============================ AI 回复 ============================

async function aiReply(env, sid, history, userText) {
  const cfg = await env.KV.get(`ai:${sid}`, 'json');
  if (!cfg || !cfg.enabled || !cfg.url || !cfg.key) return null;
  const msgs = [
    { role: 'system', content: cfg.prompt || '你是一个微信聊天助手，回复要自然、简洁、友好。' },
    ...history.slice(-12).map((m) => ({ role: m.from === 'me' ? 'assistant' : 'user', content: m.text })),
    { role: 'user', content: userText },
  ];
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 60000);
  try {
    const resp = await fetch(cfg.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${cfg.key}` },
      body: JSON.stringify({ model: cfg.model || 'gpt-4o-mini', messages: msgs, temperature: 0.7 }),
      signal: ctrl.signal,
    });
    const data = await resp.json();
    const content = data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content;
    return content || null;
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

// ============================ 路由处理 ============================

async function handleApi(req, env, url) {
  const path = url.pathname;
  const method = req.method;

  // ---- 会话管理 ----
  if (path === '/api/session' && method === 'POST') {
    const sid = newSid();
    await env.KV.put(`session:${sid}`, JSON.stringify({ createdAt: Date.now() }), { expirationTtl: 86400 * 7 });
    return json({ ok: true, sid }, 200, {
      'Set-Cookie': `ilsid=${sid}; Path=/; Max-Age=604800; SameSite=Lax; Secure`,
    });
  }

  const sid = sid_fromCookie(req);
  if (!sid) return json({ ok: false, error: 'no-session', message: '请刷新页面初始化会话' }, 401);

  const sessJson = await env.KV.get(`session:${sid}`);
  if (!sessJson) return json({ ok: false, error: 'session-expired', message: '会话已过期，请刷新页面' }, 401);
  const sess = JSON.parse(sessJson);

  if (path === '/api/state' && method === 'GET') {
    const connected = !!sess.token;
    const users = connected ? Object.keys(await getAllCtx(env, sid)) : [];
    return json({ ok: true, connected, users });
  }

  // ---- 扫码登录 ----
  if (path === '/api/qrcode' && method === 'POST') {
    const qr = await apiGetQrcode();
    if (!qr.ok) return json({ ok: false, message: '获取二维码失败: ' + (qr.errmsg || 'unknown') }, 502);
    await env.KV.put(`qrkey:${sid}:${qr.qrcode}`, 'waiting', { expirationTtl: 300 });
    return json({ ok: true, qrcode: qr.qrcode, url: qr.qrcode_img_content });
  }

  if (path === '/api/qrcode/status' && method === 'POST') {
    const { qrcode: key } = await req.json();
    const owned = await env.KV.get(`qrkey:${sid}:${key}`);
    if (owned === null) return json({ ok: false, message: '二维码不属于当前会话' }, 403);
    const st = await apiQrStatus(key);
    if (st.status === 'confirmed') {
      sess.token = st.bot_token;
      sess.botId = st.ilink_bot_id || '';
      sess.userId = st.ilink_user_id || '';
      sess.cursor = '';
      sess.connectedAt = Date.now();
      await env.KV.put(`session:${sid}`, JSON.stringify(sess), { expirationTtl: 86400 * 7 });
      await env.KV.delete(`qrkey:${sid}:${key}`);
      return json({ ok: true, status: 'confirmed', botId: sess.botId });
    }
    await env.KV.put(`qrkey:${sid}:${key}`, st.status || 'pending', { expirationTtl: 300 });
    return json({ ok: true, status: st.status || 'pending' });
  }

  if (path === '/api/logout' && method === 'POST') {
    await env.KV.delete(`session:${sid}`);
    return json({ ok: true }, 200, { 'Set-Cookie': 'ilsid=; Path=/; Max-Age=0' });
  }

  // ---- 一键跳转微信授权登录 ----
  // 生成跳转入口：直接唤起微信（App/小程序环境）或展示引导
  if (path === '/api/wxauth' && method === 'POST') {
    // 与扫码共用同一 bot 二维码通道；返回微信深链，微信内置浏览器/客户端可直接跳转授权
    const qr = await apiGetQrcode();
    if (!qr.ok) return json({ ok: false, message: '获取授权链接失败' }, 502);
    await env.KV.put(`qrkey:${sid}:${qr.qrcode}`, 'waiting', { expirationTtl: 300 });
    // weixin:// 深链 + liteapp 链接双通道
    return json({
      ok: true,
      qrcode: qr.qrcode,
      url: qr.qrcode_img_content,
      weixinDeeplink: qr.qrcode_img_content.replace(/^https:/, 'weixin:').replace('liteapp.weixin.qq.com', 'wxapp'),
      fallbackText: '微信内点击直接授权；微信外请截图后用微信扫一扫，或在微信聊天中发送链接后点击。',
    });
  }

  if (!sess.token) return json({ ok: false, error: 'not-connected', message: '请先扫码连接微信' }, 400);

  // ---- 收消息（轮询）----
  if (path === '/api/messages' && method === 'POST') {
    const { user: uid } = await req.json().catch(() => ({}));
    const result = await ilinkPost('getupdates', { get_updates_buf: sess.cursor || '' }, sess.token, (LP_WAIT_S + 5) * 1000);
    if (result.ret === -1) {
      const dead = EXPIRED_CODES.has(result.errcode);
      return json({ ok: false, expired: dead, message: result.errmsg || 'poll error' }, dead ? 401 : 200);
    }
    if (result.get_updates_buf) {
      sess.cursor = result.get_updates_buf;
      sess.lastActive = Date.now();
      await env.KV.put(`session:${sid}`, JSON.stringify(sess), { expirationTtl: 86400 * 7 });
    }
    const ctxMap = await getAllCtx(env, sid);
    const newMsgs = [];
    for (const msg of result.msgs || []) {
      if (!msg || (msg.message_type !== undefined && msg.message_type !== 1)) continue;
      const from = msg.from_user_id;
      const ctxToken = msg.context_token;
      if (!from || !ctxToken) continue;
      if (ctxMap[from] !== ctxToken) {
        ctxMap[from] = ctxToken;
        await env.KV.put(`ctx:${sid}:${from}`, ctxToken, { expirationTtl: 86400 * 7 });
      }
      const { text, media } = extractTextAndMedia(msg.item_list);
      const label = media ? `${MEDIA_LABEL[media.kind] || '[媒体]'} ` : '';
      const body = label + (text || (media && media.filename) || '');
      if (!body) continue;
      newMsgs.push({ from, text: body, dir: 'in', ts: Date.now() });
    }
    if (newMsgs.length) await appendMsgs(env, sid, newMsgs);
    const history = uid ? await getMsgs(env, sid, uid) : [];
    return json({ ok: true, msgs: newMsgs.filter((m) => !uid || m.from === uid), history });
  }

  // ---- 发消息 ----
  if (path === '/api/send' && method === 'POST') {
    const { user: uid, text } = await req.json();
    if (!uid || !text) return json({ ok: false, message: '参数缺失' }, 400);
    const ctxToken = await env.KV.get(`ctx:${sid}:${uid}`);
    if (!ctxToken)
      return json({ ok: false, message: '没有该用户的会话凭证，请让对方先发一条消息' }, 400);
    let ok = true;
    for (const chunk of chunkText(String(text))) {
      const r = await sendText(sess.token, uid, ctxToken, chunk);
      const errcode = r.errcode;
      const good = (r.ret === undefined || r.ret === 0) && (errcode === undefined || errcode === 0);
      if (!good) {
        ok = false;
        if (EXPIRED_CODES.has(errcode)) return json({ ok: false, expired: true, message: '会话 token 已过期，请重新扫码' }, 401);
        break;
      }
    }
    if (ok) {
      await appendMsgs(env, sid, [{ from: uid, text: String(text), dir: 'out', ts: Date.now() }]);
    }
    return json({ ok });
  }

  // ---- 历史消息 ----
  if (path === '/api/history' && method === 'GET') {
    const uid = url.searchParams.get('user');
    if (!uid) return json({ ok: false, message: '缺少 user 参数' }, 400);
    return json({ ok: true, msgs: await getMsgs(env, sid, uid) });
  }

  // ---- AI 配置 ----
  if (path === '/api/ai' && method === 'GET') {
    const cfg = await env.KV.get(`ai:${sid}`, 'json');
    const safe = cfg ? { ...cfg, key: cfg.key ? '••••' + cfg.key.slice(-4) : '' } : { enabled: false };
    return json({ ok: true, config: safe });
  }
  if (path === '/api/ai' && method === 'POST') {
    const body = await req.json();
    const old = (await env.KV.get(`ai:${sid}`, 'json')) || {};
    const cfg = {
      enabled: !!body.enabled,
      url: String(body.url || old.url || '').trim(),
      key: body.key && !body.key.startsWith('••••') ? String(body.key).trim() : old.key || '',
      model: String(body.model || old.model || 'gpt-4o-mini').trim(),
      prompt: String(body.prompt !== undefined ? body.prompt : old.prompt || '').trim(),
    };
    await env.KV.put(`ai:${sid}`, JSON.stringify(cfg), { expirationTtl: 86400 * 30 });
    return json({ ok: true });
  }

  return json({ ok: false, message: '未知接口: ' + path }, 404);
}

// ---- KV 消息存取 ----

async function getAllCtx(env, sid) {
  // ctx keys 分散存储，这里用 index 简化列举
  const idx = (await env.KV.get(`ctxidx:${sid}`, 'json')) || [];
  const map = {};
  for (const uid of idx) {
    const t = await env.KV.get(`ctx:${sid}:${uid}`);
    if (t) map[uid] = t;
  }
  return map;
}

async function appendMsgs(env, sid, msgs) {
  const byUser = {};
  for (const m of msgs) (byUser[m.from] = byUser[m.from] || []).push(m);
  for (const [uid, list] of Object.entries(byUser)) {
    const hist = await getMsgs(env, sid, uid);
    const merged = [...hist, ...list].slice(-200);
    await env.KV.put(`msgs:${sid}:${uid}`, JSON.stringify(merged), { expirationTtl: 86400 * 7 });
    if (!hist.length) {
      const idx = (await env.KV.get(`ctxidx:${sid}`, 'json')) || [];
      if (!idx.includes(uid)) {
        idx.push(uid);
        await env.KV.put(`ctxidx:${sid}`, JSON.stringify(idx), { expirationTtl: 86400 * 7 });
      }
    }
  }
}

async function getMsgs(env, sid, uid) {
  return (await env.KV.get(`msgs:${sid}:${uid}`, 'json')) || [];
}

// ============================ 前端单页应用 ============================

function pageHome() {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<title>iLink Chat · 网页版微信</title>
<style>
:root {
  --bg: #0b1020; --bg2: #121a30; --card: rgba(255,255,255,.06); --border: rgba(255,255,255,.1);
  --text: #e8ecf8; --dim: #8b93ab; --accent: #4f7cff; --accent2: #22c55e; --me: #3d6afe;
  --bubble-in: rgba(255,255,255,.08); --radius: 14px;
}
* { margin:0; padding:0; box-sizing:border-box; -webkit-tap-highlight-color: transparent; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  background: radial-gradient(1200px 800px at 20% -10%, #1b2a5e55, transparent),
              radial-gradient(1000px 700px at 110% 110%, #7c3aed33, transparent), var(--bg);
  color: var(--text); min-height: 100vh; min-height: 100dvh;
}
.app { max-width: 960px; margin: 0 auto; padding: 16px; min-height: 100vh; display:flex; flex-direction:column; }
header { display:flex; align-items:center; justify-content:space-between; padding: 10px 4px 18px; }
.brand { display:flex; align-items:center; gap:10px; font-weight:700; font-size:18px; letter-spacing:.5px; }
.logo { width:34px; height:34px; border-radius:10px; background:linear-gradient(135deg,#4f7cff,#22c55e); display:flex; align-items:center; justify-content:center; font-size:18px; }
.status-pill { font-size:12px; padding:5px 12px; border-radius:99px; border:1px solid var(--border); color:var(--dim); display:flex; align-items:center; gap:6px; }
.status-pill .dot { width:8px; height:8px; border-radius:50%; background:#666; }
.status-pill.on .dot { background: var(--accent2); box-shadow:0 0 8px var(--accent2); }
.status-pill.on { color:var(--accent2); border-color:rgba(34,197,94,.35); }

.card { background:var(--card); border:1px solid var(--border); border-radius:var(--radius); backdrop-filter: blur(12px); }
.connect-view { display:flex; flex-direction:column; align-items:center; padding:48px 24px; gap:18px; }
.connect-view h1 { font-size:26px; text-align:center; }
.connect-view p.sub { color:var(--dim); text-align:center; max-width:420px; line-height:1.6; font-size:14px; }
.qr-box { width:220px; height:220px; padding:14px; background:#fff; border-radius:16px; display:flex; align-items:center; justify-content:center; position:relative; }
.qr-box canvas { width:100%; height:100%; image-rendering: pixelated; }
.qr-box .mask { position:absolute; inset:0; background:rgba(11,16,32,.82); border-radius:16px; display:none; align-items:center; justify-content:center; flex-direction:column; gap:10px; color:#fff; font-size:14px; }
.qr-box.done .mask { display:flex; }
.qr-box .mask .ok { font-size:44px; color:var(--accent2); }
.btn {
  border:none; cursor:pointer; font-size:15px; padding:12px 24px; border-radius:12px; font-weight:600;
  background:var(--accent); color:#fff; transition:all .18s; display:inline-flex; align-items:center; gap:8px;
}
.btn:hover { filter:brightness(1.12); transform:translateY(-1px); }
.btn:active { transform:translateY(0); }
.btn.green { background:var(--accent2); }
.btn.ghost { background:transparent; border:1px solid var(--border); color:var(--text); }
.btn.wxp { background:linear-gradient(135deg,#07c160,#06ad56); padding:14px 28px; font-size:16px; }
.btn:disabled { opacity:.5; cursor:default; transform:none; }
.btn-row { display:flex; gap:12px; flex-wrap:wrap; justify-content:center; }
.hint { font-size:13px; color:var(--dim); text-align:center; line-height:1.7; }

/* 聊天布局 */
.chat-view { display:none; flex:1; gap:14px; min-height:0; }
.chat-view.show { display:flex; }
.sidebar { width:240px; display:flex; flex-direction:column; overflow:hidden; }
.sidebar .head { padding:14px 16px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; }
.sidebar .head b { font-size:14px; }
.user-list { flex:1; overflow-y:auto; padding:8px; }
.user-item { padding:12px 14px; border-radius:10px; cursor:pointer; display:flex; align-items:center; gap:10px; margin-bottom:4px; }
.user-item:hover { background:rgba(255,255,255,.05); }
.user-item.active { background:var(--accent); color:#fff; }
.avatar { width:34px; height:34px; border-radius:50%; flex-shrink:0; display:flex; align-items:center; justify-content:center; font-weight:700; font-size:15px; color:#fff; }
.user-item .name { font-size:14px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.main { flex:1; display:flex; flex-direction:column; overflow:hidden; }
.msgs { flex:1; overflow-y:auto; padding:20px; display:flex; flex-direction:column; gap:12px; }
.msg { max-width:72%; display:flex; gap:8px; align-items:flex-end; }
.msg.in { align-self:flex-start; }
.msg.out { align-self:flex-end; flex-direction:row-reverse; }
.bubble { padding:10px 14px; border-radius:16px; font-size:14.5px; line-height:1.55; word-break:break-word; white-space:pre-wrap; }
.msg.in .bubble { background:var(--bubble-in); border-top-left-radius:4px; }
.msg.out .bubble { background:var(--me); border-top-right-radius:4px; }
.time { font-size:11px; color:var(--dim); flex-shrink:0; }
.composer { border-top:1px solid var(--border); padding:14px; display:flex; gap:10px; }
.composer input { flex:1; background:rgba(255,255,255,.06); border:1px solid var(--border); border-radius:12px; padding:12px 16px; color:var(--text); font-size:14.5px; outline:none; }
.composer input:focus { border-color:var(--accent); }
.empty-chat { flex:1; display:flex; align-items:center; justify-content:center; color:var(--dim); flex-direction:column; gap:12px; }

/* 设置弹层 */
.modal-mask { position:fixed; inset:0; background:rgba(0,0,0,.6); display:none; align-items:center; justify-content:center; z-index:50; padding:16px; }
.modal-mask.show { display:flex; }
.modal { width:100%; max-width:460px; padding:24px; display:flex; flex-direction:column; gap:14px; }
.modal h3 { font-size:17px; }
.modal label { font-size:13px; color:var(--dim); display:block; margin-bottom:6px; }
.modal input[type=text], .modal input[type=password], .modal textarea {
  width:100%; background:rgba(255,255,255,.06); border:1px solid var(--border); border-radius:10px;
  padding:10px 12px; color:var(--text); font-size:14px; outline:none; font-family:inherit;
}
.modal textarea { min-height:70px; resize:vertical; }
.switch { display:flex; align-items:center; gap:10px; }
.switch input[type=checkbox] { width:38px; height:22px; appearance:none; background:rgba(255,255,255,.15); border-radius:99px; position:relative; cursor:pointer; transition:.2s; }
.switch input[type=checkbox]:checked { background:var(--accent2); }
.switch input[type=checkbox]::after { content:''; position:absolute; width:16px; height:16px; background:#fff; border-radius:50%; top:3px; left:3px; transition:.2s; }
.switch input[type=checkbox]:checked::after { left:19px; }

.toast { position:fixed; top:24px; left:50%; transform:translateX(-50%) translateY(-80px); background:#1e263f; border:1px solid var(--border); padding:11px 20px; border-radius:12px; font-size:14px; z-index:99; transition:.3s; max-width:90%; }
.toast.show { transform:translateX(-50%) translateY(0); }
.toast.err { border-color:rgba(239,68,68,.4); }

@media (max-width: 720px) {
  .sidebar { width:100%; display:none; }
  .sidebar.show { display:flex; }
  .main.hide-m { display:none; }
  .chat-view.show { flex-direction:row; }
}
.mobile-back { display:none; }
@media (max-width: 720px) { .mobile-back { display:inline-flex; } }
</style>
</head>
<body>
<div class="app">
  <header>
    <div class="brand"><div class="logo">💬</div> iLink Chat</div>
    <div style="display:flex;gap:10px;align-items:center">
      <div class="status-pill" id="pill"><span class="dot"></span><span id="pill-text">未连接</span></div>
      <button class="btn ghost" id="btn-ai" style="display:none;padding:8px 14px;font-size:13px">⚙️ AI</button>
    </div>
  </header>

  <!-- 连接视图 -->
  <div class="card connect-view" id="connect-view">
    <h1>连接你的微信</h1>
    <p class="sub">基于微信官方 <b>iLink 智联接口</b>，扫码即可在网页上收发微信消息。无需安装任何插件，数据仅存于你自己的 Cloudflare KV。</p>
    <div class="qr-box" id="qr-box">
      <canvas id="qr-canvas" width="200" height="200"></canvas>
      <div class="mask" id="qr-mask"><div class="ok">✓</div><div>连接成功</div></div>
    </div>
    <div class="btn-row">
      <button class="btn wxp" id="btn-wxauth">🟢 一键微信授权登录</button>
      <button class="btn ghost" id="btn-refresh">🔄 刷新二维码</button>
    </div>
    <p class="hint" id="conn-hint">点击「一键微信授权登录」：微信内打开将直接唤起授权；电脑上打开会生成二维码，用微信扫码确认。<br>连接后需要等对方先发一条消息，才能回复对方。</p>
  </div>

  <!-- 聊天视图 -->
  <div class="chat-view" id="chat-view">
    <div class="card sidebar" id="sidebar">
      <div class="head">
        <b>会话</b>
        <button class="btn ghost" id="btn-logout" style="padding:6px 12px;font-size:12px">断开</button>
      </div>
      <div class="user-list" id="user-list"></div>
    </div>
    <div class="card main" id="main-panel">
      <div class="empty-chat" id="empty-chat">
        <div style="font-size:44px">👈</div>
        <div>选择左侧会话开始聊天<br><span style="font-size:12px">没有会话？让微信好友先给你发一条消息</span></div>
      </div>
      <div class="msgs" id="msgs" style="display:none"></div>
      <div class="composer" id="composer" style="display:none">
        <input id="input" placeholder="输入消息，回车发送…" autocomplete="off">
        <button class="btn" id="btn-send">发送</button>
      </div>
    </div>
  </div>

  <!-- AI 设置弹层 -->
  <div class="modal-mask" id="ai-mask">
    <div class="card modal">
      <h3>🤖 AI 自动回复设置</h3>
      <div><label>启用 AI 自动回复</label>
        <div class="switch"><input type="checkbox" id="ai-enabled"><span style="font-size:13px;color:var(--dim)">收到消息后自动调用 AI 生成回复</span></div>
      </div>
      <div><label>API 地址（OpenAI 兼容）</label><input type="text" id="ai-url" placeholder="https://api.openai.com/v1/chat/completions"></div>
      <div><label>API Key</label><input type="password" id="ai-key" placeholder="sk-…"></div>
      <div><label>模型</label><input type="text" id="ai-model" placeholder="gpt-4o-mini"></div>
      <div><label>系统提示词（人设）</label><textarea id="ai-prompt" placeholder="你是一个微信聊天助手…"></textarea></div>
      <div class="btn-row" style="justify-content:flex-end">
        <button class="btn ghost" id="ai-cancel">取消</button>
        <button class="btn" id="ai-save">保存</button>
      </div>
    </div>
  </div>

  <div class="toast" id="toast"></div>
</div>

<script src="/qr.js"></script>
<script>
const $ = (id) => document.getElementById(id);
let SID = null, CURRENT_USER = null, POLLING = false, QR_TIMER = null, AVATAR_COLORS = ['#f59e0b','#10b981','#3b82f6','#8b5cf6','#ef4444','#06b6d4','#ec4899'];

function toast(msg, isErr) {
  const t = $('toast');
  t.textContent = msg; t.classList.toggle('err', !!isErr); t.classList.add('show');
  clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove('show'), 3200);
}
async function api(path, opts = {}) {
  if (!SID) {
    const r = await fetch('/api/session', { method: 'POST' });
    const d = await r.json();
    SID = d.sid;
  }
  const r = await fetch(path, { ...opts, headers: { 'Content-Type': 'application/json', ...(opts.headers||{}) } });
  const d = await r.json().catch(() => ({ ok:false, message:'响应解析失败' }));
  if (!r.ok && !d.message) d.message = 'HTTP ' + r.status;
  return d;
}
function colorFor(uid) { let h=0; for (const ch of uid) h=(h*31+ch.charCodeAt(0))>>>0; return AVATAR_COLORS[h%AVATAR_COLORS.length]; }
function shortName(uid) { return uid.slice(-4); }

/* ---------- 二维码渲染 ---------- */
function renderQR(canvas, text) {
  const qr = qrcode(0, 'M');
  qr.addData(text); qr.make();
  const n = qr.getModuleCount(), scale = Math.floor(200/n)||2, size = n*scale;
  canvas.width = size; canvas.height = size;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#fff'; ctx.fillRect(0,0,size,size);
  ctx.fillStyle = '#000';
  for (let r=0;r<n;r++) for (let c=0;c<n;c++) if (qr.isDark(r,c)) ctx.fillRect(c*scale, r*scale, scale, scale);
}

/* ---------- 连接流程 ---------- */
let currentQrKey = null;
async function startQrFlow() {
  clearInterval(QR_TIMER);
  $('qr-box').classList.remove('done');
  const d = await api('/api/wxauth', { method: 'POST' });
  if (!d.ok) { toast(d.message || '获取二维码失败', true); return; }
  currentQrKey = d.qrcode;
  renderQR($('qr-canvas'), d.url);
  let hint = '微信扫一扫上方二维码并确认授权。';
  if (d.weixinDeeplink) hint += ' <a href="' + d.weixinDeeplink + '" style="color:var(--accent)">微信内打开？点此直接唤起授权 →</a>';
  $('conn-hint').innerHTML = hint;
  QR_TIMER = setInterval(pollQr, 2000);
}
async function pollQr() {
  if (!currentQrKey) return;
  const d = await api('/api/qrcode/status', { method:'POST', body: JSON.stringify({ qrcode: currentQrKey }) });
  if (d.status === 'scaned') toast('已扫码，请在手机上确认');
  if (d.status === 'expired') { toast('二维码已过期，正在刷新…'); startQrFlow(false); return; }
  if (d.status === 'confirmed') {
    clearInterval(QR_TIMER);
    $('qr-box').classList.add('done');
    setTimeout(() => location.reload(), 900);
  }
}
$('btn-refresh').onclick = () => startQrFlow();
$('btn-wxauth').onclick = () => startQrFlow();

/* ---------- 聊天 ---------- */
async function loadState() {
  const d = await api('/api/state');
  if (!d.ok) return;
  updatePill(d.connected);
  if (d.connected) enterChat(d.users);
}
function updatePill(on) {
  $('pill').classList.toggle('on', on);
  $('pill-text').textContent = on ? '已连接' : '未连接';
  $('btn-ai').style.display = on ? 'inline-flex' : 'none';
}
function enterChat(users) {
  $('connect-view').style.display = 'none';
  $('chat-view').classList.add('show');
  const list = $('user-list');
  list.innerHTML = '';
  if (!users.length) {
    list.innerHTML = '<div style="padding:24px 14px;color:var(--dim);font-size:13px;text-align:center;line-height:1.8">暂无会话<br>等好友给你发一条消息</div>';
  }
  for (const uid of users) {
    const el = document.createElement('div');
    el.className = 'user-item' + (uid === CURRENT_USER ? ' active' : '');
    el.innerHTML = '<div class="avatar" style="background:'+colorFor(uid)+'">'+shortName(uid).slice(0,2)+'</div><div class="name">'+uid+'</div>';
    el.onclick = () => openUser(uid);
    list.appendChild(el);
  }
}
async function openUser(uid) {
  CURRENT_USER = uid;
  document.querySelectorAll('.user-item').forEach(el => {
    const nameEl = el.querySelector('.name');
    el.classList.toggle('active', nameEl && nameEl.textContent === uid);
  });
  $('empty-chat').style.display = 'none';
  $('msgs').style.display = 'flex'; $('composer').style.display = 'flex';
  if (innerWidth < 720) { $('sidebar').classList.remove('show'); $('main-panel').classList.remove('hide-m'); }
  const d = await api('/api/history?user=' + encodeURIComponent(uid));
  const box = $('msgs');
  box.innerHTML = '';
  for (const m of d.msgs || []) addBubble(m);
  box.scrollTop = box.scrollHeight;
  startPolling();
}
function addBubble(m) {
  const box = $('msgs');
  const el = document.createElement('div');
  el.className = 'msg ' + (m.dir === 'out' ? 'out' : 'in');
  const t = new Date(m.ts || Date.now()).toTimeString().slice(0,5);
  el.innerHTML = '<div class="bubble"></div><span class="time">'+t+'</span>';
  el.querySelector('.bubble').textContent = m.text;
  box.appendChild(el);
  if (box.scrollHeight - box.scrollTop - box.clientHeight < 160) box.scrollTop = box.scrollHeight;
}
async function sendMsg() {
  const inp = $('input');
  const text = inp.value.trim();
  if (!text || !CURRENT_USER) return;
  inp.value = '';
  addBubble({ dir:'out', text, ts: Date.now() });
  const d = await api('/api/send', { method:'POST', body: JSON.stringify({ user: CURRENT_USER, text }) });
  if (!d.ok) { toast(d.message || '发送失败', true); addBubble({ dir:'in', text:'⚠️ 发送失败: '+(d.message||''), ts:Date.now() }); }
}
$('btn-send').onclick = sendMsg;
$('input').addEventListener('keydown', e => { if (e.key === 'Enter') sendMsg(); });

/* ---------- 轮询收消息 ---------- */
let pollTimer = null;
function startPolling() {
  if (POLLING) return;
  POLLING = true;
  const tick = async () => {
    if (!POLLING) return;
    try {
      const d = await api('/api/messages', { method:'POST', body: JSON.stringify({ user: CURRENT_USER }) });
      if (d.expired) { POLLING = false; toast('连接已过期，请重新扫码', true); setTimeout(()=>location.reload(), 1500); return; }
      if (d.ok && d.msgs && d.msgs.length) {
        const fresh = d.msgs.filter(m => m.dir !== 'out' || m.from === CURRENT_USER);
        // 刷新会话列表
        const st = await api('/api/state');
        if (st.ok) {
          const known = new Set([...document.querySelectorAll('.user-item .name')].map(e=>e.textContent));
          if (st.users.length !== known.size) enterChat(st.users);
        }
        if (CURRENT_USER) {
          const hist = await api('/api/history?user=' + encodeURIComponent(CURRENT_USER));
          const box = $('msgs');
          box.innerHTML = '';
          for (const m of hist.msgs || []) addBubble(m);
          box.scrollTop = box.scrollHeight;
        }
      }
    } catch {}
    if (POLLING) pollTimer = setTimeout(tick, 500);
  };
  tick();
}
$('btn-logout').onclick = async () => {
  if (!confirm('确定断开微信连接？会话与消息记录将被清除。')) return;
  await api('/api/logout', { method:'POST' });
  location.reload();
};

/* ---------- AI 设置 ---------- */
$('btn-ai').onclick = async () => {
  const d = await api('/api/ai');
  const c = d.config || {};
  $('ai-enabled').checked = !!c.enabled;
  $('ai-url').value = c.url || '';
  $('ai-key').value = c.key || '';
  $('ai-model').value = c.model || '';
  $('ai-prompt').value = c.prompt || '';
  $('ai-mask').classList.add('show');
};
$('ai-cancel').onclick = () => $('ai-mask').classList.remove('show');
$('ai-save').onclick = async () => {
  const d = await api('/api/ai', { method:'POST', body: JSON.stringify({
    enabled: $('ai-enabled').checked, url: $('ai-url').value, key: $('ai-key').value,
    model: $('ai-model').value, prompt: $('ai-prompt').value,
  })});
  $('ai-mask').classList.remove('show');
  toast(d.ok ? 'AI 设置已保存' : '保存失败', !d.ok);
};

/* ---------- 移动端返回 ---------- */
document.querySelectorAll('.user-item').forEach(() => {});
$('main-panel').addEventListener('click', e => { if (innerWidth < 720 && !CURRENT_USER) $('sidebar').classList.add('show'); });

loadState();
</script>
</body>
</html>`;
}

async function handleRequest(req, env, ctx) {
  try {
    const url = new URL(req.url);
    const path = url.pathname;
    if (path.startsWith('/api/')) return handleApi(req, env, url);
    if (path === '/qr.js') {
      const lib = await env.KV.get('asset:qrcode.js');
      if (!lib) return new Response('// QR library not installed', { status: 503 });
      return new Response(lib, { headers: { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'public, max-age=86400' } });
    }
    if (path === '/' || path === '/index.html') return htmlResp(pageHome());
    return new Response('Not Found', { status: 404 });
  } catch (e) {
    return new Response('Worker error: ' + String(e && e.stack || e), { status: 500, headers: { 'Content-Type': 'text/plain' } });
  }
}

export default { fetch: handleRequest };

