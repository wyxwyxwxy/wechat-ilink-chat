/**
 * WeChat iLink Chat v2 — 网页版微信客户端（Cloudflare Worker 版）
 * 基于微信官方 iLink(智联) 开放接口，复刻自 zynsync/Zyn-iLink-ChatBox (Apache 2.0)
 *
 * 架构: Cloudflare Worker (前端 + API 代理) + KV (账号/会话/消息/媒体存储)
 *
 * v2 能力:
 *   - 账号体系：注册 / 登录 / 登出（PBKDF2 密码哈稀 + 会话 Cookie）
 *   - 一个账号绑定多个微信（每个微信独立连接与消息空间）
 *   - 文本 / 图片 / 视频 / 文件 消息收发（CDN AES-128-ECB 加解密）
 *     · 发送: 本地生成 AES key → 加密 → getuploadurl → CDN 上传 → sendmessage
 *     · 接收: 下载 CDN 密文 → 解密 → KV 缓存 → /api/media/:uid 输出
 *   - 语音消息接收（含服务端转写文本展示）；语音发送协议未打通，不做
 *   - AI 自动回复（OpenAI 兼容，按微信连接独立配置）
 *   - 说明: 朋友圈 / 视频号 / 群聊 / 点赞评论转发为 iLink 官方未开放能力，本项目不做假功能
 */

import { md5, aesEcbEncrypt, aesEcbDecrypt } from './crypto.js';

// ============================ 常量 ============================

const ILINK_BASE = 'https://ilinkai.weixin.qq.com';
const CDN_BASE = 'https://novac2c.cdn.weixin.qq.com/c2c';
const APP_CHANNEL_VERSION = '3.0.0';
const BOT_AGENT = 'ilink-chat-worker';
const TEXT_CHUNK_LIMIT = 4000;
const EXPIRED_CODES = new Set([-14, 40014, 1002]);
const LP_WAIT_S = 25;
const MAX_WX_BINDINGS = 5;
const MAX_MEDIA_BYTES = 8 * 1024 * 1024;
const MEDIA_TTL = 86400 * 3;
const AUTH_DAYS = 30;

// KV keys:
//   user:{u}       账号 { id, pass, salt, createdAt }
//   auth:{st}      登录会话 { uid, exp }
//   acct:{uid}:wx  微信索引 [{ wid, botId, label, boundAt }]
//   wx:{wid}       微信连接 { token, botId, userId, cursor, owner, label }
//   msgs:{wid}:{peer}  消息数组（最近 200 条）
//   ctx:{wid}:{peer}   context_token
//   ctxidx:{wid}   联系人索引
//   ai:{wid}       AI 配置(仅 secret key 与开关；key 不回传明文)
//   qrkey:{rand}   { wid, uid } 扫码所有权（替代直接绑定 sid，便于跨会话）
//   poll:{wid}     轮询锁
//   media:{uid}    { mime, filename, dataB64 }
//   asset:qrcode.js  前端 QR 库

// ============================ 通用工具 ============================

const enc = new TextEncoder();
const dec = new TextDecoder();
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers },
  });

function htmlResp(body) {
  return new Response(body, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}

function randHex(n) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return Array.from(a, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function hashPassword(pass, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations: 100000 }, key, 256);
  return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function cookies(req) {
  const out = {};
  for (const pair of (req.headers.get('Cookie') || '').split(';')) {
    const i = pair.indexOf('=');
    if (i > 0) out[pair.slice(0, i).trim()] = pair.slice(i + 1).trim();
  }
  return out;
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  let s = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) s += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  return btoa(s);
}

// iLink AES key 双编码: A=base64(16字节原始) 图片; B=base64(32位hex字符串) 文件/语音/视频
function resolveAesKey(cdna, item) {
  try {
    if (typeof item?.aeskey === 'string' && /^[0-9a-f]{32}$/i.test(item.aeskey)) return hexToBytes(item.aeskey);
    const raw = b64ToBytes(cdna.aes_key);
    if (raw.length === 16) return raw;
    if (raw.length === 32) return hexToBytes(dec.decode(raw));
    const hex = dec.decode(raw).trim();
    if (/^[0-9a-f]{32}$/i.test(hex)) return hexToBytes(hex);
  } catch {}
  return null;
}

// ============================ iLink 协议层 ============================

function buildHeaders(token) {
  const uin = Math.floor(Math.random() * 0xffffffff);
  return {
    'Content-Type': 'application/json',
    AuthorizationType: 'ilink_bot_token',
    Authorization: 'Bearer ' + token,
    'X-WECHAT-UIN': btoa(String(uin)),
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) iLinkBot/1.0',
  };
}

async function ilinkPost(endpoint, body, token, waitMs = 30000) {
  const payload = { ...body, base_info: { channel_version: APP_CHANNEL_VERSION, bot_agent: BOT_AGENT } };
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), waitMs);
  try {
    const resp = await fetch(ILINK_BASE + '/ilink/bot/' + endpoint, {
      method: 'POST',
      headers: buildHeaders(token),
      body: JSON.stringify(payload),
      signal: ctrl.signal,
    });
    const text = await resp.text();
    if (!text.trim()) return { ret: 0 };
    try { return JSON.parse(text); } catch { return { ret: -1, errmsg: 'bad json: ' + text.slice(0, 120) }; }
  } catch (e) {
    const msg = String(e && e.message || e);
    return { ret: -1, errmsg: /abort|timeout/i.test(msg) ? 'timeout' : 'network: ' + msg };
  } finally {
    clearTimeout(t);
  }
}

async function apiGetQrcode() {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 15000);
  try {
    const resp = await fetch(ILINK_BASE + '/ilink/bot/get_bot_qrcode?bot_type=3', { signal: ctrl.signal });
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
    const resp = await fetch(ILINK_BASE + '/ilink/bot/get_qrcode_status?qrcode=' + encodeURIComponent(key), {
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

// ---------- 入站解析 ----------

const MIME_BY_NAME = {
  jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', bmp: 'image/bmp',
  mp4: 'video/mp4', mov: 'video/quicktime', avi: 'video/x-msvideo', mkv: 'video/x-matroska',
  mp3: 'audio/mpeg', wav: 'audio/wav', silk: 'audio/silk', amr: 'audio/amr',
  pdf: 'application/pdf', txt: 'text/plain', zip: 'application/zip', rar: 'application/rar',
  doc: 'application/msword', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xls: 'application/vnd.ms-excel', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  csv: 'text/csv',
};
function mimeOf(name, fallback) {
  const m = String(name || '').toLowerCase().match(/\.([a-z0-9]+)$/);
  return (m && MIME_BY_NAME[m[1]]) || fallback || 'application/octet-stream';
}

function extractInbound(itemList) {
  let text = '';
  let media = null;
  for (const item of itemList || []) {
    if (item.type === 1 && item.text_item) {
      text += (text ? '\n' : '') + (item.text_item.text || '');
    } else if (item.type === 2 && item.image_item && item.image_item.media) {
      media = { kind: 'image', filename: 'image.jpg', rawMedia: item.image_item.media, rawItem: item.image_item };
    } else if (item.type === 3 && item.voice_item && item.voice_item.media) {
      media = { kind: 'voice', filename: 'voice.silk', rawMedia: item.voice_item.media, rawItem: item.voice_item, voiceText: item.voice_item.text || '', duration: item.voice_item.playtime || 0 };
    } else if (item.type === 4 && item.file_item && item.file_item.media) {
      media = { kind: 'file', filename: item.file_item.file_name || 'file', rawMedia: item.file_item.media, rawItem: item.file_item, size: item.file_item.len };
    } else if (item.type === 5 && item.video_item && item.video_item.media) {
      media = { kind: 'video', filename: 'video.mp4', rawMedia: item.video_item.media, rawItem: item.video_item };
    } else if (item.type === 6 && item.link_item) {
      text += (text ? '\n' : '') + '[链接] ' + (item.link_item.title || '') + ' ' + (item.link_item.url || '');
    }
  }
  return { text, media };
}

// ---------- 媒体下载解密并缓存 ----------

async function fetchAndCacheMedia(env, mediaDesc) {
  const key = resolveAesKey(mediaDesc.rawMedia, mediaDesc.rawItem);
  if (!key) return null;
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 25000);
  try {
    const resp = await fetch(CDN_BASE + '/download?encrypted_query_param=' + encodeURIComponent(mediaDesc.rawMedia.encrypt_query_param), { signal: ctrl.signal });
    if (!resp.ok) return null;
    const cipher = new Uint8Array(await resp.arrayBuffer());
    const plain = aesEcbDecrypt(key, cipher);
    const uid = randHex(16);
    await env.KV.put('media:' + uid, JSON.stringify({
      mime: mimeOf(mediaDesc.filename, mediaDesc.kind === 'image' ? 'image/jpeg' : undefined),
      filename: mediaDesc.filename,
      dataB64: bytesToB64(plain),
    }), { expirationTtl: MEDIA_TTL });
    return uid;
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

// ---------- 媒体上传发送 ----------

const MEDIA_TYPE_BY_KIND = { image: 1, video: 2, file: 3 };

async function uploadAndSendMedia(env, wx, toUser, contextToken, fileBytes, filename, kind) {
  const mediaType = MEDIA_TYPE_BY_KIND[kind];
  if (!mediaType) return { ok: false, message: '不支持的类型: ' + kind };

  const key = new Uint8Array(16);
  crypto.getRandomValues(key);
  const keyHex = Array.from(key, (b) => b.toString(16).padStart(2, '0')).join('');
  const cipher = aesEcbEncrypt(key, fileBytes);

  const rawMd5 = md5(fileBytes);
  const filekey = randHex(8);
  const up = await ilinkPost('getuploadurl', {
    filekey,
    to_user_id: toUser,
    media_type: mediaType,
    rawsize: fileBytes.length,
    rawfilemd5: rawMd5,
    filesize: cipher.length,
    no_need_thumb: true,
    aeskey: keyHex,
  }, wx.token, 20000);
  const uploadParam = up.upload_param || (up.result && up.result.upload_param);
  if (up.ret !== 0 && up.ret !== undefined) return { ok: false, message: '获取上传地址失败: ' + JSON.stringify(up).slice(0, 160) };
  if (!uploadParam) return { ok: false, message: '上传参数为空' };

  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 60000);
  let dlParam = '';
  try {
    const upResp = await fetch(CDN_BASE + '/upload?encrypted_query_param=' + encodeURIComponent(uploadParam) + '&filekey=' + encodeURIComponent(filekey), {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: cipher,
      signal: ctrl.signal,
    });
    if (!upResp.ok) return { ok: false, message: 'CDN 上传失败 HTTP ' + upResp.status };
    dlParam = upResp.headers.get('x-encrypted-param') || '';
  } catch (e) {
    return { ok: false, message: 'CDN 上传异常: ' + String(e && e.message || e) };
  } finally {
    clearTimeout(t);
  }
  if (!dlParam) return { ok: false, message: 'CDN 未返回下载参数' };

  let item;
  if (kind === 'image') {
    item = { type: 2, image_item: { media: { encrypt_query_param: dlParam, aes_key: bytesToB64(key), encrypt_type: 1 } } };
  } else if (kind === 'video') {
    item = { type: 5, video_item: { media: { encrypt_query_param: dlParam, aes_key: bytesToB64(enc.encode(keyHex)), encrypt_type: 1 }, video_size: fileBytes.length } };
  } else {
    item = { type: 4, file_item: { media: { encrypt_query_param: dlParam, aes_key: bytesToB64(enc.encode(keyHex)), encrypt_type: 1 }, file_name: filename || 'file', len: String(fileBytes.length), md5: rawMd5 } };
  }
  const r = await ilinkPost('sendmessage', {
    msg: {
      from_user_id: '',
      to_user_id: toUser,
      client_id: 'msg-' + randHex(8),
      message_type: 2,
      message_state: 2,
      context_token: contextToken,
      item_list: [item],
    },
  }, wx.token, 20000);
  const good = (r.ret === undefined || r.ret === 0) && (r.errcode === undefined || r.errcode === 0);
  return good ? { ok: true } : { ok: false, message: '发送失败: ' + JSON.stringify(r).slice(0, 160), errcode: r.errcode };
}

function chunkText(text, limit) {
  limit = limit || TEXT_CHUNK_LIMIT;
  const out = [];
  for (let i = 0; i < text.length; i += limit) out.push(text.slice(i, i + limit));
  return out;
}

async function sendTextMsg(wx, toUser, contextToken, text) {
  return ilinkPost('sendmessage', {
    msg: {
      from_user_id: '',
      to_user_id: toUser,
      client_id: 'msg-' + randHex(8),
      message_type: 2,
      message_state: 2,
      context_token: contextToken,
      item_list: [{ type: 1, text_item: { text } }],
    },
  }, wx.token, 20000);
}

// ============================ 账号层 ============================

async function currentUser(req, env) {
  const st = cookies(req).ilst;
  if (!st) return null;
  const session = await env.KV.get('auth:' + st, 'json');
  if (!session || session.exp < Date.now()) return null;
  return session;
}

async function getWxList(env, uid) {
  return (await env.KV.get('acct:' + uid + ':wx', 'json')) || [];
}

async function saveWxList(env, uid, list) {
  await env.KV.put('acct:' + uid + ':wx', JSON.stringify(list), { expirationTtl: 86400 * 365 });
}

async function loadOwnedWx(env, session, wid) {
  const list = await getWxList(env, session.uid);
  const entry = list.find((w) => w.wid === wid);
  if (!entry) return { err: json({ ok: false, message: '未找到该微信连接' }, 404) };
  const wx = await env.KV.get('wx:' + wid, 'json');
  if (!wx || wx.owner !== session.uid) {
    if (!wx) {
      // 连接过期但索引还在：清理索引
      const cleaned = list.filter((w) => w.wid !== wid);
      await saveWxList(env, session.uid, cleaned);
      return { err: json({ ok: false, expired: true, message: '该微信连接已过期，请重新绑定' }, 410) };
    }
    return { err: json({ ok: false, message: '无权访问该连接' }, 403) };
  }
  return { wx, entry, list };
}

// ============================ 消息存储 ============================

async function getAllCtx(env, wid) {
  const idx = (await env.KV.get('ctxidx:' + wid, 'json')) || [];
  const map = {};
  for (const uid of idx) {
    const t = await env.KV.get('ctx:' + wid + ':' + uid);
    if (t) map[uid] = t;
  }
  return map;
}

async function addContact(env, wid, peer) {
  const idx = (await env.KV.get('ctxidx:' + wid, 'json')) || [];
  if (!idx.includes(peer)) {
    idx.push(peer);
    await env.KV.put('ctxidx:' + wid, JSON.stringify(idx), { expirationTtl: 86400 * 7 });
  }
}

async function appendMsgs(env, wid, msgs) {
  const byPeer = {};
  for (const m of msgs) (byPeer[m.peer] = byPeer[m.peer] || []).push(m);
  for (const [peer, list] of Object.entries(byPeer)) {
    const hist = await getMsgs(env, wid, peer);
    const merged = [...hist, ...list].slice(-200);
    await env.KV.put('msgs:' + wid + ':' + peer, JSON.stringify(merged), { expirationTtl: 86400 * 7 });
    await addContact(env, wid, peer);
  }
}

async function getMsgs(env, wid, peer) {
  return (await env.KV.get('msgs:' + wid + ':' + peer, 'json')) || [];
}

// ============================ AI 回复 ============================

async function aiReply(env, wid, history, userText) {
  const cfg = await env.KV.get('ai:' + wid, 'json');
  if (!cfg || !cfg.enabled || !cfg.url || !cfg.key) return null;
  const msgs = [
    { role: 'system', content: cfg.prompt || '你是一个微信聊天助手，回复要自然、简洁、友好。' },
    ...history.slice(-12).map((m) => ({ role: m.dir === 'out' ? 'assistant' : 'user', content: m.text })),
    { role: 'user', content: userText },
  ];
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 45000);
  try {
    const resp = await fetch(cfg.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + cfg.key },
      body: JSON.stringify({ model: cfg.model || 'gpt-4o-mini', messages: msgs, temperature: 0.7 }),
      signal: ctrl.signal,
    });
    const data = await resp.json();
    return (data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content) || null;
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

// ============================ API 路由 ============================

async function handleApi(req, env, url) {
  const path = url.pathname;
  const method = req.method;

  // ---- 媒体输出（需登录）----
  const mediaMatch = path.match(/^\/api\/media\/([0-9a-f]{32})$/);
  if (mediaMatch && method === 'GET') {
    const session = await currentUser(req, env);
    if (!session) return json({ ok: false, message: '请先登录' }, 401);
    const rec = await env.KV.get('media:' + mediaMatch[1], 'json');
    if (!rec) return json({ ok: false, message: '媒体已过期' }, 404);
    const bytes = b64ToBytes(rec.dataB64);
    return new Response(bytes, {
      headers: {
        'Content-Type': rec.mime,
        'Content-Disposition': 'inline; filename*=UTF-8\'\'' + encodeURIComponent(rec.filename),
        'Cache-Control': 'private, max-age=86400',
      },
    });
  }

  // ---- 账号：注册 / 登录 / 登出 ----
  if (path === '/api/register' && method === 'POST') {
    const { username, password } = await req.json().catch(() => ({}));
    const name = String(username || '').trim();
    if (!/^[a-zA-Z0-9_]{3,24}$/.test(name)) return json({ ok: false, message: '用户名需 3-24 位字母/数字/下划线' }, 400);
    if (!password || String(password).length < 6) return json({ ok: false, message: '密码至少 6 位' }, 400);
    const k = 'user:' + name.toLowerCase();
    if (await env.KV.get(k)) return json({ ok: false, message: '用户名已被注册' }, 409);
    const salt = randHex(16);
    const uid = randHex(16);
    await env.KV.put(k, JSON.stringify({ id: uid, name, pass: await hashPassword(String(password), salt), salt, createdAt: Date.now() }));
    const st = randHex(24);
    await env.KV.put('auth:' + st, JSON.stringify({ uid, name, exp: Date.now() + AUTH_DAYS * 86400 * 1000 }), { expirationTtl: AUTH_DAYS * 86400 });
    return json({ ok: true, user: name }, 200, { 'Set-Cookie': 'ilst=' + st + '; Path=/; Max-Age=' + (AUTH_DAYS * 86400) + '; SameSite=Lax; Secure; HttpOnly' });
  }

  if (path === '/api/login' && method === 'POST') {
    const { username, password } = await req.json().catch(() => ({}));
    const rec = await env.KV.get('user:' + String(username || '').trim().toLowerCase(), 'json');
    if (!rec) return json({ ok: false, message: '用户名或密码错误' }, 401);
    const hash = await hashPassword(String(password || ''), rec.salt);
    if (hash !== rec.pass) return json({ ok: false, message: '用户名或密码错误' }, 401);
    const st = randHex(24);
    await env.KV.put('auth:' + st, JSON.stringify({ uid: rec.id, name: rec.name, exp: Date.now() + AUTH_DAYS * 86400 * 1000 }), { expirationTtl: AUTH_DAYS * 86400 });
    return json({ ok: true, user: rec.name }, 200, { 'Set-Cookie': 'ilst=' + st + '; Path=/; Max-Age=' + (AUTH_DAYS * 86400) + '; SameSite=Lax; Secure; HttpOnly' });
  }

  if (path === '/api/logout' && method === 'POST') {
    const st = cookies(req).ilst;
    if (st) await env.KV.delete('auth:' + st);
    return json({ ok: true }, 200, { 'Set-Cookie': 'ilst=; Path=/; Max-Age=0' });
  }

  // ---- 以下接口均需登录 ----
  const session = await currentUser(req, env);
  if (!session) return json({ ok: false, error: 'auth-required', message: '请先登录' }, 401);

  if (path === '/api/me' && method === 'GET') {
    const list = await getWxList(env, session.uid);
    const out = [];
    for (const e of list) {
      const wx = await env.KV.get('wx:' + e.wid, 'json');
      out.push({ wid: e.wid, label: e.label, botId: e.botId, boundAt: e.boundAt, alive: !!(wx && wx.owner === session.uid) });
    }
    return json({ ok: true, user: session.name, wx: out });
  }

  // ---- 绑定新微信：发起扫码 ----
  if (path === '/api/wx/bind' && method === 'POST') {
    const list = await getWxList(env, session.uid);
    if (list.length >= MAX_WX_BINDINGS) return json({ ok: false, message: '最多绑定 ' + MAX_WX_BINDINGS + ' 个微信' }, 400);
    const qr = await apiGetQrcode();
    if (!qr.ok) return json({ ok: false, message: '获取二维码失败: ' + (qr.errmsg || 'unknown') }, 502);
    const qk = randHex(16);
    await env.KV.put('qrkey:' + qk, JSON.stringify({ uid: session.uid, key: qr.qrcode }), { expirationTtl: 300 });
    return json({
      ok: true,
      qk,
      qrcode: qr.qrcode,
      url: qr.qrcode_img_content,
      weixinDeeplink: qr.qrcode_img_content.replace(/^https:/, 'weixin:').replace('liteapp.weixin.qq.com', 'wxapp'),
    });
  }

  if (path === '/api/wx/status' && method === 'POST') {
    const { qk } = await req.json();
    const rec = await env.KV.get('qrkey:' + qk, 'json');
    if (!rec || rec.uid !== session.uid) return json({ ok: false, message: '二维码已失效，请重新发起' }, 403);
    const st = await apiQrStatus(rec.key);
    if (st.status === 'confirmed') {
      const list = await getWxList(env, session.uid);
      if (list.length >= MAX_WX_BINDINGS) return json({ ok: false, message: '绑定数量已达上限' }, 400);
      const wid = randHex(16);
      await env.KV.put('wx:' + wid, JSON.stringify({
        owner: session.uid,
        token: st.bot_token,
        botId: st.ilink_bot_id || '',
        userId: st.ilink_user_id || '',
        cursor: '',
        label: '微信 ' + (list.length + 1),
        boundAt: Date.now(),
      }), { expirationTtl: 86400 * 7 });
      list.push({ wid, botId: st.ilink_bot_id || '', label: '微信 ' + (list.length + 1), boundAt: Date.now() });
      await saveWxList(env, session.uid, list);
      await env.KV.delete('qrkey:' + qk);
      return json({ ok: true, status: 'confirmed', wid });
    }
    return json({ ok: true, status: st.status || 'pending' });
  }

  if (path === '/api/wx/unbind' && method === 'POST') {
    const { wid } = await req.json();
    const { list } = await loadOwnedWx(env, session, wid).catch(() => ({ list: null }));
    const cleaned = (list || []).filter((w) => w.wid !== wid);
    await saveWxList(env, session.uid, cleaned);
    await env.KV.delete('wx:' + wid);
    return json({ ok: true });
  }

  if (path === '/api/wx/rename' && method === 'POST') {
    const { wid, label } = await req.json();
    const list = await getWxList(env, session.uid);
    const entry = list.find((w) => w.wid === wid);
    if (!entry) return json({ ok: false, message: '未找到该连接' }, 404);
    entry.label = String(label || '').slice(0, 20) || entry.label;
    await saveWxList(env, session.uid, list);
    const wx = await env.KV.get('wx:' + wid, 'json');
    if (wx) {
      wx.label = entry.label;
      await env.KV.put('wx:' + wid, JSON.stringify(wx), { expirationTtl: 86400 * 7 });
    }
    return json({ ok: true });
  }

  // ---- sendmedia 单独提前处理（multipart 请求体只能读一次）----
  if (path === '/api/sendmedia' && method === 'POST') {
    const form = await req.formData();
    const widF = form.get('wid');
    const peer = form.get('user');
    const file = form.get('file');
    if (!widF || !peer || !file || typeof file === 'string') return json({ ok: false, message: '参数缺失' }, 400);
    const ownF = await loadOwnedWx(env, session, widF);
    if (ownF.err) return ownF.err;
    if (file.size > MAX_MEDIA_BYTES) return json({ ok: false, message: '文件超过 8MB 上限' }, 400);
    const ctxToken = await env.KV.get('ctx:' + widF + ':' + peer);
    if (!ctxToken) return json({ ok: false, message: '没有该联系人的会话凭证（对方先发一条消息后才能回复）' }, 400);
    const mime = file.type || '';
    const name = file.name || 'file';
    let kind = 'file';
    if (mime.startsWith('image/')) kind = 'image';
    else if (mime.startsWith('video/')) kind = 'video';
    else {
      const m = name.toLowerCase().match(/\.([a-z0-9]+)$/);
      const ext = m && m[1];
      if (['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp'].includes(ext)) kind = 'image';
      else if (['mp4', 'mov', 'avi', 'mkv'].includes(ext)) kind = 'video';
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    const r = await uploadAndSendMedia(env, ownF.wx, peer, ctxToken, bytes, name, kind);
    if (!r.ok) return json({ ok: false, message: r.message, expired: !!r.expired });
    // 本地缓存一份供发送方展示
    const mediaUid = randHex(16);
    await env.KV.put('media:' + mediaUid, JSON.stringify({ mime: mimeOf(name, mime), filename: name, dataB64: bytesToB64(bytes) }), { expirationTtl: MEDIA_TTL });
    await appendMsgs(env, widF, [{ peer, text: ({ image: '[图片] ', video: '[视频] ', file: '[文件] ' })[kind] + name, dir: 'out', ts: Date.now(), kind, mediaUid }]);
    return json({ ok: true, mediaUid });
  }

  // ---- 以下需要具体 wid ----
  const widMatch = path.match(/^\/api\/(contacts|messages|send|history|ai)(\/|$)/);
  let body = null;
  if (method === 'POST') body = await req.json().catch(() => ({}));
  const wid = (body && body.wid) || url.searchParams.get('wid');
  if (widMatch && !wid) return json({ ok: false, message: '缺少 wid 参数' }, 400);
  let own = null;
  if (wid) {
    own = await loadOwnedWx(env, session, wid);
    if (own.err) return own.err;
    if (own.err === undefined && !own.wx) return json({ ok: false, message: '连接不存在' }, 404);
  }

  if (path === '/api/contacts' && method === 'GET') {
    const map = await getAllCtx(env, wid);
    const peers = [];
    for (const peer of Object.keys(map)) {
      const msgs = await getMsgs(env, wid, peer);
      const last = msgs[msgs.length - 1];
      peers.push({ peer, lastText: last ? last.text.slice(0, 40) : '', lastTs: last ? last.ts : 0, count: msgs.length });
    }
    peers.sort((a, b) => b.lastTs - a.lastTs);
    return json({ ok: true, contacts: peers });
  }

  if (path === '/api/messages' && method === 'POST') {
    const wx = own.wx;
    // 轮询锁：防同一 wid 并发长轮询导致 cursor 竞态
    const lockKey = 'poll:' + wid;
    if (await env.KV.get(lockKey)) return json({ ok: true, msgs: [], busy: true });
    await env.KV.put(lockKey, '1', { expirationTtl: 28 });
    try {
      const result = await ilinkPost('getupdates', { get_updates_buf: wx.cursor || '' }, wx.token, (LP_WAIT_S + 5) * 1000);
      if (result.ret !== 0 && result.ret !== undefined) {
        const dead = EXPIRED_CODES.has(result.errcode) || result.errcode === -14;
        if (dead) {
          await env.KV.delete('wx:' + wid);
          return json({ ok: false, expired: true, message: '该微信连接已过期，请重新扫码绑定' }, 410);
        }
        return json({ ok: true, msgs: [] }); // 常规超时/网络抖动，静默重试
      }
      if (result.get_updates_buf) {
        wx.cursor = result.get_updates_buf;
        await env.KV.put('wx:' + wid, JSON.stringify(wx), { expirationTtl: 86400 * 7 });
      }
      const ctxMap = await getAllCtx(env, wid);
      const newMsgs = [];
      let expired = false;
      for (const msg of result.msgs || []) {
        if (!msg || (msg.message_type !== undefined && msg.message_type !== 1)) continue;
        const from = msg.from_user_id;
        const ctxToken = msg.context_token;
        if (!from || !ctxToken) continue;
        if (ctxMap[from] !== ctxToken) {
          ctxMap[from] = ctxToken;
          await env.KV.put('ctx:' + wid + ':' + from, ctxToken, { expirationTtl: 86400 * 7 });
        }
        const { text, media } = extractInbound(msg.item_list);
        let mediaUid = null;
        let label = '';
        if (media) {
          mediaUid = await fetchAndCacheMedia(env, media);
          if (media.kind === 'voice' && media.voiceText) label = '[语音] ' + media.voiceText;
          else label = ({ image: '[图片] ', video: '[视频] ', file: '[文件] ', voice: '[语音]' })[media.kind] + (media.filename || '');
        }
        const finalText = [text, label].filter(Boolean).join('\n');
        if (!finalText && !mediaUid) continue;
        newMsgs.push({ peer: from, text: finalText || label, dir: 'in', ts: Date.now(), kind: media ? media.kind : null, mediaUid });
      }
      if (newMsgs.length) await appendMsgs(env, wid, newMsgs);

      // AI 自动回复（仅纯文本入站触发）
      const aiCfg = await env.KV.get('ai:' + wid, 'json');
      if (aiCfg && aiCfg.enabled && newMsgs.length) {
        for (const m of newMsgs) {
          if (m.dir !== 'in' || m.kind || !m.text) continue;
          const hist = await getMsgs(env, wid, m.peer);
          const reply = await aiReply(env, wid, hist.slice(0, -1), m.text);
          if (reply) {
            const ctxToken = await env.KV.get('ctx:' + wid + ':' + m.peer);
            if (ctxToken) {
              const r = await sendTextMsg(wx, m.peer, ctxToken, reply);
              const good = (r.ret === undefined || r.ret === 0) && (r.errcode === undefined || r.errcode === 0);
              if (good) await appendMsgs(env, wid, [{ peer: m.peer, text: reply, dir: 'out', ts: Date.now() }]);
            }
          }
        }
      }

      const activePeer = body && body.user;
      const history = activePeer ? await getMsgs(env, wid, activePeer) : [];
      return json({ ok: true, msgs: newMsgs, history, expired });
    } finally {
      await env.KV.delete(lockKey);
    }
  }

  if (path === '/api/send' && method === 'POST') {
    const wx = own.wx;
    const { user: peer, text } = body;
    if (!peer || !text) return json({ ok: false, message: '参数缺失' }, 400);
    const ctxToken = await env.KV.get('ctx:' + wid + ':' + peer);
    if (!ctxToken) return json({ ok: false, message: '没有该联系人的会话凭证（对方先发一条消息后才能回复）' }, 400);
    let ok = true, msg = '';
    for (const chunk of chunkText(String(text))) {
      const r = await sendTextMsg(wx, peer, ctxToken, chunk);
      const good = (r.ret === undefined || r.ret === 0) && (r.errcode === undefined || r.errcode === 0);
      if (!good) {
        ok = false;
        msg = JSON.stringify(r).slice(0, 160);
        if (EXPIRED_CODES.has(r.errcode)) {
          await env.KV.delete('wx:' + wid);
          return json({ ok: false, expired: true, message: '连接已过期，请重新扫码绑定' }, 410);
        }
        break;
      }
    }
    if (ok) await appendMsgs(env, wid, [{ peer, text: String(text), dir: 'out', ts: Date.now() }]);
    return json({ ok, message: msg });
  }


  if (path === '/api/history' && method === 'GET') {
    const peer = url.searchParams.get('user');
    if (!peer) return json({ ok: false, message: '缺少 user 参数' }, 400);
    return json({ ok: true, msgs: await getMsgs(env, wid, peer) });
  }

  if (path === '/api/ai' && method === 'GET') {
    const cfg = await env.KV.get('ai:' + wid, 'json');
    const safe = cfg ? { ...cfg, key: cfg.key ? '••••' + cfg.key.slice(-4) : '' } : { enabled: false };
    return json({ ok: true, config: safe });
  }
  if (path === '/api/ai' && method === 'POST') {
    const b = body || {};
    const old = (await env.KV.get('ai:' + wid, 'json')) || {};
    const cfg = {
      enabled: !!b.enabled,
      url: String(b.url || old.url || '').trim(),
      key: b.key && !String(b.key).startsWith('••••') ? String(b.key).trim() : (old.key || ''),
      model: String(b.model || old.model || 'gpt-4o-mini').trim(),
      prompt: String(b.prompt !== undefined ? b.prompt : (old.prompt || '')).trim(),
    };
    await env.KV.put('ai:' + wid, JSON.stringify(cfg), { expirationTtl: 86400 * 30 });
    return json({ ok: true });
  }

  return json({ ok: false, message: '未知接口: ' + path }, 404);
}

// ============================ 入口 ============================

async function handleRequest(req, env) {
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
    return json({ ok: false, message: 'Worker error: ' + String(e && e.stack || e) }, 500);
  }
}

// ============================ 前端单页应用 ============================

function pageHome() {
  return '<!DOCTYPE html>\n<html lang="zh-CN">\n<head>\n<meta charset="UTF-8">\n<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">\n<title>iLink Chat · 网页版微信</title>\n<style>\n' + CSS() + '\n</style>\n</head>\n<body>\n' + HTML() + '\n<script src="/qr.js"></script>\n<script>\n' + JS() + '\n</script>\n</body>\n</html>';
}

function CSS() {
  return `
:root {
  --bg:#0b1020; --card:rgba(255,255,255,.06); --card2:rgba(255,255,255,.08); --border:rgba(255,255,255,.1);
  --text:#e8ecf8; --dim:#8b93ab; --accent:#4f7cff; --accent2:#22c55e; --me:#3d6afe;
  --bubble-in:rgba(255,255,255,.08); --radius:14px; --danger:#ef4444;
}
* { margin:0; padding:0; box-sizing:border-box; -webkit-tap-highlight-color:transparent; }
html,body { height:100%; }
body {
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
  background:radial-gradient(1200px 800px at 20% -10%,#1b2a5e55,transparent),radial-gradient(1000px 700px at 110% 110%,#7c3aed33,transparent),var(--bg);
  color:var(--text); overflow:hidden;
}
#auth-view { display:none; align-items:center; justify-content:center; min-height:100vh; padding:20px; }
#auth-view.show { display:flex; }
.auth-card { width:100%; max-width:400px; padding:32px 28px; display:flex; flex-direction:column; gap:16px; }
.auth-card h1 { font-size:22px; text-align:center; }
.auth-tabs { display:flex; background:rgba(255,255,255,.05); border-radius:12px; padding:4px; }
.auth-tabs button { flex:1; border:none; background:transparent; color:var(--dim); padding:9px; font-size:14px; border-radius:9px; cursor:pointer; font-weight:600; }
.auth-tabs button.active { background:var(--accent); color:#fff; }
.field label { font-size:13px; color:var(--dim); display:block; margin-bottom:6px; }
.field input { width:100%; background:rgba(255,255,255,.06); border:1px solid var(--border); border-radius:10px; padding:11px 12px; color:var(--text); font-size:14px; outline:none; }
.field input:focus { border-color:var(--accent); }
.auth-note { font-size:12px; color:var(--dim); text-align:center; line-height:1.6; }

#app-view { display:none; height:100vh; flex-direction:column; }
#app-view.show { display:flex; }
header { display:flex; align-items:center; justify-content:space-between; padding:12px 18px; }
.brand { display:flex; align-items:center; gap:10px; font-weight:700; font-size:17px; }
.logo { width:32px; height:32px; border-radius:9px; background:linear-gradient(135deg,#4f7cff,#22c55e); display:flex; align-items:center; justify-content:center; font-size:17px; }
.hdr-right { display:flex; align-items:center; gap:10px; }
.whoami { font-size:13px; color:var(--dim); }
.btn { border:none; cursor:pointer; font-size:14px; padding:10px 20px; border-radius:11px; font-weight:600; background:var(--accent); color:#fff; transition:all .15s; display:inline-flex; align-items:center; gap:7px; }
.btn:hover { filter:brightness(1.12); }
.btn:disabled { opacity:.5; cursor:default; }
.btn.green { background:var(--accent2); }
.btn.ghost { background:transparent; border:1px solid var(--border); color:var(--text); }
.btn.sm { padding:6px 12px; font-size:12px; border-radius:8px; }
.btn.wxp { background:linear-gradient(135deg,#07c160,#06ad56); }

.layout { flex:1; display:flex; gap:12px; padding:0 18px 18px; min-height:0; }
.col { background:var(--card); border:1px solid var(--border); border-radius:var(--radius); backdrop-filter:blur(12px); overflow:hidden; display:flex; flex-direction:column; min-height:0; }
#wxcol { width:210px; }
#peercol { width:250px; }
#chatcol { flex:1; }
.col-head { padding:13px 15px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; font-size:13.5px; font-weight:600; }

.wx-item { display:flex; align-items:center; gap:9px; padding:11px 13px; cursor:pointer; margin:6px 8px; border-radius:10px; border:1px solid transparent; }
.wx-item:hover { background:rgba(255,255,255,.05); }
.wx-item.active { background:var(--accent); color:#fff; }
.wx-item.expired { opacity:.45; }
.wx-badge { width:30px; height:30px; border-radius:9px; background:linear-gradient(135deg,#22c55e,#0ea5e9); color:#fff; display:flex; align-items:center; justify-content:center; font-size:15px; flex-shrink:0; }
.wx-item .nm { font-size:13.5px; font-weight:600; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.wx-item .sub { font-size:11px; color:var(--dim); }
.wx-item.active .sub { color:rgba(255,255,255,.75); }
.wx-add { margin:8px; }
.wx-empty { padding:24px 14px; color:var(--dim); font-size:12.5px; text-align:center; line-height:1.8; }

.contact { display:flex; align-items:center; gap:10px; padding:11px 13px; cursor:pointer; margin:4px 8px; border-radius:10px; }
.contact:hover { background:rgba(255,255,255,.05); }
.contact.active { background:var(--accent); color:#fff; }
.avatar { width:34px; height:34px; border-radius:50%; flex-shrink:0; display:flex; align-items:center; justify-content:center; font-weight:700; font-size:14px; color:#fff; }
.contact .nm { font-size:13.5px; font-weight:600; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:140px; }
.contact .prev { font-size:11.5px; color:var(--dim); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:140px; }
.contact.active .prev { color:rgba(255,255,255,.75); }
.contact .dot-new { width:8px; height:8px; border-radius:50%; background:var(--accent2); margin-left:auto; flex-shrink:0; }

.empty-chat { flex:1; display:flex; flex-direction:column; align-items:center; justify-content:center; color:var(--dim); gap:12px; text-align:center; font-size:14px; line-height:1.7; }
.msgs { flex:1; overflow-y:auto; padding:18px; display:flex; flex-direction:column; gap:10px; }
.msg { max-width:70%; display:flex; gap:8px; align-items:flex-end; }
.msg.in { align-self:flex-start; }
.msg.out { align-self:flex-end; flex-direction:row-reverse; }
.bubble { padding:9px 13px; border-radius:15px; font-size:14px; line-height:1.5; word-break:break-word; white-space:pre-wrap; }
.msg.in .bubble { background:var(--bubble-in); border-top-left-radius:4px; }
.msg.out .bubble { background:var(--me); border-top-right-radius:4px; }
.bubble img.media-img { max-width:260px; max-height:320px; border-radius:10px; display:block; cursor:pointer; }
.bubble video.media-video { max-width:280px; max-height:360px; border-radius:10px; display:block; }
.bubble a.media-file { color:inherit; text-decoration:underline; display:inline-flex; align-items:center; gap:6px; }
.bubble .voice-trans { font-size:12.5px; opacity:.8; margin-top:4px; }
.time { font-size:10.5px; color:var(--dim); flex-shrink:0; }

.composer { border-top:1px solid var(--border); padding:12px; display:flex; gap:8px; align-items:center; }
.composer input[type=text] { flex:1; background:rgba(255,255,255,.06); border:1px solid var(--border); border-radius:11px; padding:11px 14px; color:var(--text); font-size:14px; outline:none; }
.composer input[type=text]:focus { border-color:var(--accent); }
.icon-btn { width:38px; height:38px; border-radius:10px; border:1px solid var(--border); background:rgba(255,255,255,.05); color:var(--text); font-size:16px; cursor:pointer; display:flex; align-items:center; justify-content:center; flex-shrink:0; }
.icon-btn:hover { background:rgba(255,255,255,.1); }

.modal-mask { position:fixed; inset:0; background:rgba(0,0,0,.6); display:none; align-items:center; justify-content:center; z-index:50; padding:16px; }
.modal-mask.show { display:flex; }
.modal { width:100%; max-width:440px; padding:24px; display:flex; flex-direction:column; gap:13px; max-height:90vh; overflow-y:auto; }
.modal h3 { font-size:17px; }
.modal label { font-size:13px; color:var(--dim); display:block; margin-bottom:6px; }
.modal input[type=text],.modal input[type=password],.modal textarea { width:100%; background:rgba(255,255,255,.06); border:1px solid var(--border); border-radius:10px; padding:10px 12px; color:var(--text); font-size:14px; outline:none; font-family:inherit; }
.modal textarea { min-height:64px; resize:vertical; }
.switch { display:flex; align-items:center; gap:10px; }
.switch input[type=checkbox] { width:38px; height:22px; appearance:none; background:rgba(255,255,255,.15); border-radius:99px; position:relative; cursor:pointer; transition:.2s; }
.switch input[type=checkbox]:checked { background:var(--accent2); }
.switch input[type=checkbox]::after { content:''; position:absolute; width:16px; height:16px; background:#fff; border-radius:50%; top:3px; left:3px; transition:.2s; }
.switch input[type=checkbox]:checked::after { left:19px; }
.btn-row { display:flex; gap:10px; justify-content:flex-end; flex-wrap:wrap; }

.qr-modal { align-items:center; text-align:center; }
.qr-box { width:210px; height:210px; padding:12px; background:#fff; border-radius:14px; display:flex; align-items:center; justify-content:center; margin:0 auto; position:relative; }
.qr-box canvas { width:100%; height:100%; image-rendering:pixelated; }
.qr-status { font-size:13.5px; color:var(--dim); min-height:20px; }
.qr-hint { font-size:12px; color:var(--dim); line-height:1.7; }

.toast { position:fixed; top:20px; left:50%; transform:translateX(-50%) translateY(-80px); background:#1e263f; border:1px solid var(--border); padding:11px 20px; border-radius:12px; font-size:14px; z-index:99; transition:.3s; max-width:90%; }
.toast.show { transform:translateX(-50%) translateY(0); }
.toast.err { border-color:rgba(239,68,68,.5); }

.welcome-hero { display:flex; flex-direction:column; align-items:center; gap:14px; padding:40px 24px; }
.welcome-hero h2 { font-size:20px; }
.feature-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:10px; width:100%; max-width:560px; }
.feature { background:var(--card2); border:1px solid var(--border); border-radius:12px; padding:12px 14px; font-size:12.5px; color:var(--dim); line-height:1.6; }
.feature b { color:var(--text); display:block; font-size:13.5px; margin-bottom:3px; }
.feature.na { opacity:.55; }

@media (max-width:860px) { #wxcol { display:none; } #wxcol.force { display:flex; position:fixed; left:12px; top:70px; bottom:18px; z-index:30; width:210px; } }
@media (max-width:640px) { #peercol { display:none; } #peercol.force { display:flex; position:fixed; left:0; right:0; top:60px; bottom:0; z-index:30; width:auto; border-radius:0; } .layout { padding:0 10px 10px; } header { padding:10px 12px; } .msg { max-width:85%; } }
`.trim();
}

function HTML() {
  return `
<div id="auth-view">
  <div class="auth-card card">
    <div class="brand" style="justify-content:center"><div class="logo">💬</div> iLink Chat</div>
    <h1 id="auth-title">登录</h1>
    <div class="auth-tabs">
      <button id="tab-login" class="active">登录</button>
      <button id="tab-register">注册</button>
    </div>
    <div class="field"><label>用户名</label><input id="auth-user" placeholder="3-24 位字母/数字/下划线" autocomplete="username"></div>
    <div class="field"><label>密码</label><input id="auth-pass" type="password" placeholder="至少 6 位" autocomplete="current-password"></div>
    <button class="btn" id="auth-submit" style="justify-content:center">登录</button>
    <p class="auth-note">基于微信官方 iLink 智联接口 · 数据仅存于你自己的 Cloudflare KV<br>一个账号可绑定多个微信，网页直接收发消息与图片/视频/文件</p>
  </div>
</div>

<div id="app-view">
  <header>
    <div class="brand"><div class="logo">💬</div> iLink Chat</div>
    <div class="hdr-right">
      <span class="whoami" id="whoami"></span>
      <button class="btn ghost sm" id="btn-add-wx">＋ 绑定微信</button>
      <button class="btn ghost sm" id="btn-ai">⚙️ AI</button>
      <button class="btn ghost sm" id="btn-logout">退出登录</button>
    </div>
  </header>
  <div class="layout">
    <div class="col" id="wxcol">
      <div class="col-head">我的微信 <span id="wx-count" class="qr-hint"></span></div>
      <div id="wx-list" style="flex:1;overflow-y:auto"></div>
    </div>
    <div class="col" id="peercol">
      <div class="col-head" id="peercol-title">会话</div>
      <div id="peer-list" style="flex:1;overflow-y:auto"></div>
    </div>
    <div class="col" id="chatcol">
      <div class="empty-chat" id="empty-chat">
        <div style="font-size:42px">💬</div>
        <div>选择左侧微信与会话开始聊天<br><span style="font-size:12px">对方先发一条消息后，你才能回复对方（iLink 协议要求）</span></div>
      </div>
      <div id="GLM-5.3-Flash" style="display:none;flex:1;flex-direction:column;min-height:0">
        <div class="col-head"><span id="chat-title">对话</span><span class="qr-hint" id="chat-wx"></span></div>
        <div class="msgs" id="msgs"></div>
        <div class="composer">
          <button class="icon-btn" id="btn-file" title="发送文件/图片/视频">📎</button>
          <input type="text" id="input" placeholder="输入消息，回车发送…" autocomplete="off">
          <button class="btn" id="btn-send">发送</button>
        </div>
      </div>
    </div>
  </div>
</div>

<div class="modal-mask" id="qr-mask">
  <div class="modal card qr-modal">
    <h3>绑定新微信</h3>
    <div class="qr-box"><canvas id="qr-canvas" width="200" height="200"></canvas></div>
    <div class="qr-status" id="qr-status">正在获取二维码…</div>
    <p class="qr-hint" id="qr-hint">iOS 微信扫码并确认连接。一个账号最多绑定 5 个微信。</p>
    <div class="btn-row" style="justify-content:center">
      <button class="btn ghost" id="qr-cancel">取消</button>
      <button class="btn green" id="qr-refresh">刷新二维码</button>
    </div>
  </div>
</div>

<div class="modal-mask" id="ai-mask">
  <div class="modal card">
    <h3>🤖 AI 自动回复 <span class="qr-hint" id="ai-wx-label"></span></h3>
    <div class="switch"><input type="checkbox" id="ai-enabled"><span style="font-size:13px;color:var(--dim)">收到消息后自动用 AI 生成并回复</span></div>
    <div><label>API 地址（OpenAI 兼容）</label><input type="text" id="ai-url" placeholder="https://api.openai.com/v1/chat/completions"></div>
    <div><label>API Key</label><input type="password" id="ai-key" placeholder="sk-…"></div>
    <div><label>模型</label><input type="text" id="ai-model" placeholder="gpt-4o-mini"></div>
    <div><label>系统提示词（人设）</label><textarea id="ai-prompt" placeholder="你是一个微信聊天助手…"></textarea></div>
    <div class="btn-row"><button class="btn ghost" id="ai-cancel">取消</button><button class="btn" id="ai-save">保存</button></div>
  </div>
</div>

<div class="toast" id="toast"></div>
`;
}

function JS() {
  return `
var $ = function(id){ return document.getElementById(id); };
var ME = null, WX = [], ACTIVE_WID = null, ACTIVE_PEER = null, POLL_ON = false, QR_TIMER = null, QR_QK = null, UNREAD = {};
var COLORS = ['#f59e0b','#10b981','#3b82f6','#8b5cf6','#ef4444','#06b6d4','#ec4899','#84cc16'];

function toast(msg, err) {
  var t = $('toast');
  t.textContent = msg; t.classList.toggle('err', !!err); t.classList.add('show');
  clearTimeout(t._h); t._h = setTimeout(function(){ t.classList.remove('show'); }, 3200);
}
async function api(path, opts) {
  opts = opts || {};
  var headers = opts.headers || {};
  if (!(opts.body instanceof FormData)) headers['Content-Type'] = 'application/json';
  var r = await fetch(path, Object.assign({}, opts, { headers: headers, credentials: 'same-origin' }));
  var d;
  try { d = await r.json(); } catch(e) { d = { ok:false, message:'响应解析失败' }; }
  if (r.status === 401 && d.error === 'auth-required') { showAuth(); throw new Error('auth'); }
  if (r.status === 410) { d.expired = true; }
  if (!r.ok && !d.message) d.message = 'HTTP ' + r.status;
  return d;
}
function colorOf(s) { var h=0; for (var i=0;i<s.length;i++) h=(h*31+s.charCodeAt(i))>>>0; return COLORS[h%COLORS.length]; }
function shortOf(s) { return s.slice(-4).toUpperCase(); }
function esc(s) { var d = document.createElement('div'); d.textContent = String(s); return d.innerHTML; }

/* ---------- 认证 ---------- */
var AUTH_MODE = 'login';
function showAuth() {
  $('app-view').classList.remove('show');
  $('auth-view').classList.add('show');
}
function showApp() {
  $('auth-view').classList.remove('show');
  $('app-view').classList.add('show');
}
function setAuthMode(m) {
  AUTH_MODE = m;
  $('tab-login').classList.toggle('active', m === 'login');
  $('tab-register').classList.toggle('active', m === 'register');
  $('auth-title').textContent = m === 'login' ? '登录' : '注册';
  $('auth-submit').textContent = m === 'login' ? '登录' : '创建账号';
}
$('tab-login').onclick = function(){ setAuthMode('login'); };
$('tab-register').onclick = function(){ setAuthMode('register'); };
$('auth-submit').onclick = async function() {
  var u = $('auth-user').value.trim(), p = $('auth-pass').value;
  if (!u || !p) { toast('请输入用户名和密码', true); return; }
  var btn = this; btn.disabled = true;
  try {
    var d = await api('/api/' + AUTH_MODE, { method:'POST', body: JSON.stringify({ username: u, password: p }) });
    if (d.ok) { toast(AUTH_MODE === 'login' ? '登录成功' : '注册成功，已自动登录'); boot(); }
    else toast(d.message || '操作失败', true);
  } catch(e) { if (e.message !== 'auth') toast('网络错误', true); }
  btn.disabled = false;
};
$('auth-pass').addEventListener('keydown', function(e){ if (e.key === 'Enter') $('auth-submit').click(); });

$('btn-logout').onclick = async function() {
  await api('/api/logout', { method:'POST' }).catch(function(){});
  location.reload();
};

/* ---------- 启动 ---------- */
async function boot() {
  try {
    var d = await api('/api/me');
    if (!d.ok) { showAuth(); return; }
    ME = d.user; WX = d.wx || [];
    $('whoami').textContent = '👤 ' + ME;
    showApp();
    renderWx();
    startPollDaemon();
  } catch(e) { if (e.message !== 'auth') showAuth(); }
}

function renderWx() {
  var box = $('wx-list');
  box.innerHTML = '';
  $('wx-count').textContent = WX.length ? '(' + WX.length + '/' + 5 + ')' : '';
  if (!WX.length) {
    box.innerHTML = '<div class="wx-empty">还没有绑定微信<br>点右上角「＋ 绑定微信」<br>扫码即可开始</div>';
    renderPeers([]);
    return;
  }
  var anyAlive = false;
  WX.forEach(function(w) {
    var el = document.createElement('div');
    el.className = 'wx-item' + (w.wid === ACTIVE_WID ? ' active' : '') + (w.alive ? '' : ' expired');
    el.innerHTML = '<div class="wx-badge">🟢</div><div style="min-width:0"><div class="nm">' + esc(w.label) + '</div><div class="sub">' + (w.alive ? '#' + String(w.botId || '').slice(0, 8) || '' : '已过期 · 点此重绑') + '</div></div>';
    el.onclick = function() { openWx(w.wid); };
    box.appendChild(el);
    if (w.alive) anyAlive = true;
  });
  if (!ACTIVE_WID && anyAlive) {
    var first = WX.find(function(w){ return w.alive; });
    if (first) openWx(first.wid);
  }
}

async function openWx(wid) {
  var w = WX.find(function(x){ return x.wid === wid; });
  if (!w) return;
  if (!w.alive) {
    if (confirm('「' + w.label + '」的连接已过期（微信 token 有效期约 7 天）。\\n是否删除该条目并重新扫码绑定？')) {
      await api('/api/wx/unbind', { method:'POST', body: JSON.stringify({ wid: wid }) });
      WX = WX.filter(function(x){ return x.wid !== wid; });
      if (ACTIVE_WID === wid) { ACTIVE_WID = null; ACTIVE_PEER = null; renderChatEmpty(); }
      renderWx();
    }
    return;
  }
  ACTIVE_WID = wid; ACTIVE_PEER = null;
  UNREAD[wid] = {};
  renderWx();
  renderChatEmpty();
  await refreshPeers();
}
$('peercol-title').onclick = null;

async function refreshPeers() {
  if (!ACTIVE_WID) return;
  var d = await api('/api/contacts?wid=' + encodeURIComponent(ACTIVE_WID));
  if (d.ok) {
    renderPeers(d.contacts || []);
  }
}
function renderPeers(contacts) {
  var box = $('peer-list');
  box.innerHTML = '';
  if (!contacts.length) {
    box.innerHTML = '<div class="wx-empty">暂无会话<br>让微信好友先给你发一条消息</div>';
    return;
  }
  contacts.forEach(function(c) {
    var hasNew = UNREAD[ACTIVE_WID] && UNREAD[ACTIVE_WID][c.peer];
    var el = document.createElement('div');
    el.className = 'contact' + (c.peer === ACTIVE_PEER ? ' active' : '');
    el.innerHTML = '<div class="avatar" style="background:' + colorOf(c.peer) + '">' + shortOf(c.peer) + '</div>' +
      '<div style="min-width:0"><div class="nm">' + esc(c.peer) + '</div><div class="prev">' + esc(c.lastText || '') + '</div></div>' +
      (hasNew ? '<div class="dot-new"></div>' : '');
    el.onclick = function() { openPeer(c.peer); };
    box.appendChild(el);
  });
}

function renderChatEmpty() {
  $('GLM-5.3-Flash').style.display = 'none';
  $('empty-chat').style.display = 'flex';
  if (ACTIVE_PEER) $('empty-chat').style.display = 'none';
}

async function openPeer(peer) {
  ACTIVE_PEER = peer;
  if (UNREAD[ACTIVE_WID]) UNREAD[ACTIVE_WID][peer] = false;
  $('empty-chat').style.display = 'none';
  $('GLM-5.3-Flash').style.display = 'flex';
  $('chat-title').textContent = peer;
  var w = WX.find(function(x){ return x.wid === ACTIVE_WID; });
  $('chat-wx').textContent = w ? 'via ' + w.label : '';
  var d = await api('/api/history?wid=' + encodeURIComponent(ACTIVE_WID) + '&user=' + encodeURIComponent(peer));
  var box = $('msgs');
  box.innerHTML = '';
  (d.msgs || []).forEach(function(m){ addBubble(m); });
  box.scrollTop = box.scrollHeight;
  refreshPeers();
}

function addBubble(m) {
  var box = $('msgs');
  var el = document.createElement('div');
  el.className = 'msg ' + (m.dir === 'out' ? 'out' : 'in');
  var t = new Date(m.ts || Date.now());
  var hh = ('0'+t.getHours()).slice(-2) + ':' + ('0'+t.getMinutes()).slice(-2);
  var bubble = document.createElement('div');
  bubble.className = 'bubble';
  if (m.mediaUid && m.kind === 'image') {
    var img = document.createElement('img');
    img.className = 'media-img'; img.src = '/api/media/' + m.mediaUid; img.alt = '图片';
    img.onclick = function(){ window.open(img.src, '_blank'); };
    bubble.appendChild(img);
  } else if (m.mediaUid && m.kind === 'video') {
    var v = document.createElement('video');
    v.className = 'media-video'; v.src = '/api/media/' + m.mediaUid; v.controls = true; v.preload = 'metadata';
    bubble.appendChild(v);
  } else if (m.mediaUid) {
    var a = document.createElement('a');
    a.className = 'media-file'; a.href = '/api/media/' + m.mediaUid; a.download = ''; a.target = '_blank';
    a.textContent = (m.kind === 'voice' ? '🎤 ' : '📄 ') + (m.text || '媒体文件');
    bubble.appendChild(a);
  } else {
    bubble.textContent = m.text || '';
  }
  var time = document.createElement('span');
  time.className = 'time'; time.textContent = hh;
  el.appendChild(bubble); el.appendChild(time);
  box.appendChild(el);
  if (box.scrollHeight - box.scrollTop - box.clientHeight < 200) box.scrollTop = box.scrollHeight;
}

/* ---------- 发送 ---------- */
async function sendMsg() {
  var inp = $('input');
  var text = inp.value.trim();
  if (!text || !ACTIVE_PEER || !ACTIVE_WID) return;
  inp.value = '';
  addBubble({ peer: ACTIVE_PEER, text: text, dir: 'out', ts: Date.now() });
  try {
    var d = await api('/api/send', { method:'POST', body: JSON.stringify({ wid: ACTIVE_WID, user: ACTIVE_PEER, text: text }) });
    if (!d.ok) { toast(d.message || '发送失败', true); addBubble({ peer: ACTIVE_PEER, text: '⚠️ ' + (d.message || '发送失败'), dir: 'in', ts: Date.now() }); }
    if (d.expired) { toast('该微信连接已过期，请重新绑定', true); await reloadMe(); }
  } catch(e) { toast('网络错误', true); }
}
$('btn-send').onclick = sendMsg;
$('input').addEventListener('keydown', function(e){ if (e.key === 'Enter') sendMsg(); });

$('btn-file').onclick = function(){ $('file-input').click(); };
var fileInput = document.createElement('input');
fileInput.type = 'file'; fileInput.id = 'file-input'; fileInput.style.display = 'none';
document.body.appendChild(fileInput);
fileInput.onchange = async function() {
  var file = fileInput.files[0];
  fileInput.value = '';
  if (!file || !ACTIVE_PEER || !ACTIVE_WID) return;
  if (file.size > 8*1024*1024) { toast('文件超过 8MB 上限', true); return; }
  toast('正在加密上传「' + file.name + '」…');
  var fd = new FormData();
  fd.append('wid', ACTIVE_WID);
  fd.append('user', ACTIVE_PEER);
  fd.append('file', file);
  try {
    var r = await fetch('/api/sendmedia', { method:'POST', body: fd, credentials:'same-origin' });
    var d = await r.json().catch(function(){ return { ok:false, message:'响应解析失败' }; });
    if (d.ok) {
      var kind = /^(image)\\//.test(file.type) ? 'image' : (/^video\\//.test(file.type) ? 'video' : 'file');
      addBubble({ peer: ACTIVE_PEER, text: file.name, dir: 'out', ts: Date.now(), kind: kind, mediaUid: d.mediaUid });
      toast('已发送 ✓');
    } else {
      toast(d.message || '发送失败', true);
      if (d.expired) await reloadMe();
    }
  } catch(e) { toast('上传失败', true); }
};

/* ---------- 轮询守护 ---------- */
async function startPollDaemon() {
  if (POLL_ON) return;
  POLL_ON = true;
  (async function loop() {
    while (POLL_ON) {
      var alive = WX.filter(function(w){ return w.alive; });
      if (!alive.length) { await sleep(3000); continue; }
      var jobs = alive.map(function(w){ return pollOne(w.wid); });
      await Promise.all(jobs);
      await sleep(800);
    }
  })();
}
function sleep(ms) { return new Promise(function(r){ setTimeout(r, ms); }); }

async function pollOne(wid) {
  try {
    var body = { wid: wid };
    if (wid === ACTIVE_WID && ACTIVE_PEER) body.user = ACTIVE_PEER;
    var d = await api('/api/messages', { method:'POST', body: JSON.stringify(body) });
    if (!d.ok) { if (d.expired) await reloadMe(); return; }
    if (d.msgs && d.msgs.length) {
      if (!UNREAD[wid]) UNREAD[wid] = {};
      d.msgs.forEach(function(m){
        if (m.dir === 'in' && m.peer !== ACTIVE_PEER) UNREAD[wid][m.peer] = true;
      });
      if (wid === ACTIVE_WID) {
        if (ACTIVE_PEER) {
          var hist = d.history && d.history.length ? d.history : null;
          if (hist) {
            var box = $('msgs');
            var nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 200;
            box.innerHTML = '';
            hist.forEach(function(m){ addBubble(m); });
            if (nearBottom) box.scrollTop = box.scrollHeight;
          } else {
            d.msgs.forEach(function(m){ if (m.peer === ACTIVE_PEER) addBubble(m); });
          }
        }
        await refreshPeers();
      }
    }
  } catch(e) { /* 网络错误静默 */ }
}

async function reloadMe() {
  try {
    var d = await api('/api/me');
    if (d.ok) { ME = d.user; WX = d.wx || []; renderWx(); renderChatEmpty(); }
  } catch(e) {}
}

/* ---------- 绑定微信 ---------- */
$('btn-add-wx').onclick = function(){ startBind(); };
$('qr-cancel').onclick = function(){ stopBind(); };
$('qr-refresh').onclick = function(){ startBind(); };

function renderQR(canvas, text) {
  var qr = qrcode(0, 'M');
  qr.addData(text); qr.make();
  var n = qr.getModuleCount(), scale = Math.max(1, Math.floor(190/n)), size = n*scale;
  canvas.width = size; canvas.height = size;
  var ctx = canvas.getContext('2d');
  ctx.fillStyle = '#fff'; ctx.fillRect(0,0,size,size);
  ctx.fillStyle = '#000';
  for (var r=0;r<n;r++) for (var c=0;c<n;c++) if (qr.isDark(r,c)) ctx.fillRect(c*scale, r*scale, scale, scale);
}
async function startBind() {
  clearInterval(QR_TIMER);
  $('qr-mask').classList.add('show');
  $('qr-status').textContent = '正在获取二维码…';
  $('qr-hint').textContent = 'iOS 微信扫码并确认连接。一个账号最多绑定 5 个微信。';
  try {
    var d = await api('/api/wx/bind', { method:'POST' });
    if (!d.ok) { $('qr-status').textContent = d.message || '获取失败'; return; }
    QR_QK = d.qk;
    renderQR($('qr-canvas'), d.url);
    $('qr-hint').innerHTML = '微信扫一扫上方二维码。' + (d.weixinDeeplink ? '或 <a href="' + esc(d.weixinDeeplink) + '" style="color:var(--accent)">点此在微信内直接授权 →</a>' : '');
    $('qr-status').textContent = '等待扫码…';
    QR_TIMER = setInterval(pollBind, 2000);
  } catch(e) { $('qr-status').textContent = '网络错误'; }
}
async function pollBind() {
  if (!QR_QK) return;
  try {
    var d = await api('/api/wx/status', { method:'POST', body: JSON.stringify({ qk: QR_QK }) });
    if (d.status === 'scaned') $('qr-status').textContent = '已扫码，请在手机上确认…';
    else if (d.status === 'confirmed') {
      $('qr-status').textContent = '绑定成功 ✓';
      clearInterval(QR_TIMER); QR_QK = null;
      setTimeout(function(){ $('qr-mask').classList.remove('show'); reloadMe(); }, 700);
    }
    else if (d.status === 'expired') { clearInterval(QR_TIMER); $('qr-status').textContent = '二维码已过期，请点下方刷新'; }
  } catch(e) {}
}
function stopBind() {
  clearInterval(QR_TIMER); QR_QK = null;
  $('qr-mask').classList.remove('show');
}

/* ---------- AI 设置 ---------- */
$('btn-ai').onclick = async function() {
  if (!ACTIVE_WID) { toast('请先选择一个微信连接', true); return; }
  var w = WX.find(function(x){ return x.wid === ACTIVE_WID; });
  $('ai-wx-label').textContent = w ? '· ' + w.label : '';
  var d = await api('/api/ai?wid=' + encodeURIComponent(ACTIVE_WID));
  var c = d.config || {};
  $('ai-enabled').checked = !!c.enabled;
  $('ai-url').value = c.url || '';
  $('ai-key').value = c.key || '';
  $('ai-model').value = c.model || '';
  $('ai-prompt').value = c.prompt || '';
  $('ai-mask').classList.add('show');
};
$('ai-cancel').onclick = function(){ $('ai-mask').classList.remove('show'); };
$('ai-save').onclick = async function() {
  var d = await api('/api/ai', { method:'POST', body: JSON.stringify({
    wid: ACTIVE_WID, enabled: $('ai-enabled').checked, url: $('ai-url').value, key: $('ai-key').value,
    model: $('ai-model').value, prompt: $('ai-prompt').value,
  })});
  $('ai-mask').classList.remove('show');
  toast(d.ok ? 'AI 设置已保存' : (d.message || '保存失败'), !d.ok);
};

boot();
`.trim();
}

export default { fetch: handleRequest };
