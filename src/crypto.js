/**
 * crypto.js — 纯 JS 加密工具（Cloudflare Workers 无内置 AES-ECB / MD5）
 * AES-128-ECB + PKCS7（iLink CDN 媒体加解密），MD5（上传协议要求）
 */

// ---------- MD5 (public-domain 实现，Joseph Myers 风格) ----------

function safeAdd(x, y) { return (x + y) | 0; }
function cmn(q, a, b, x, s, t) {
  a = (((a + q) | 0) + ((x + t) | 0)) | 0;
  return (((a << s) | (a >>> (32 - s))) + b) | 0;
}
function ff(a, b, c, d, x, s, t) { return cmn((b & c) | (~b & d), a, b, x, s, t); }
function gg(a, b, c, d, x, s, t) { return cmn((b & d) | (c & ~d), a, b, x, s, t); }
function hh(a, b, c, d, x, s, t) { return cmn(b ^ c ^ d, a, b, x, s, t); }
function ii(a, b, c, d, x, s, t) { return cmn(c ^ (b | ~d), a, b, x, s, t); }

function md5cycle(x, k) {
  let a = x[0], b = x[1], c = x[2], d = x[3];
  a = ff(a, b, c, d, k[0], 7, -680876936); d = ff(d, a, b, c, k[1], 12, -389564586); c = ff(c, d, a, b, k[2], 17, 606105819); b = ff(b, c, d, a, k[3], 22, -1044525330);
  a = ff(a, b, c, d, k[4], 7, -176418897); d = ff(d, a, b, c, k[5], 12, 1200080426); c = ff(c, d, a, b, k[6], 17, -1473231341); b = ff(b, c, d, a, k[7], 22, -45705983);
  a = ff(a, b, c, d, k[8], 7, 1770035416); d = ff(d, a, b, c, k[9], 12, -1958414417); c = ff(c, d, a, b, k[10], 17, -42063); b = ff(b, c, d, a, k[11], 22, -1990404162);
  a = ff(a, b, c, d, k[12], 7, 1804603682); d = ff(d, a, b, c, k[13], 12, -40341101); c = ff(c, d, a, b, k[14], 17, -1502002290); b = ff(b, c, d, a, k[15], 22, 1236535329);
  a = gg(a, b, c, d, k[1], 5, -165796510); d = gg(d, a, b, c, k[6], 9, -1069501632); c = gg(c, d, a, b, k[11], 14, 643717713); b = gg(b, c, d, a, k[0], 20, -373897302);
  a = gg(a, b, c, d, k[5], 5, -701558691); d = gg(d, a, b, c, k[10], 9, 38016083); c = gg(c, d, a, b, k[15], 14, -660478335); b = gg(b, c, d, a, k[4], 20, -405537848);
  a = gg(a, b, c, d, k[9], 5, 568446438); d = gg(d, a, b, c, k[14], 9, -1019803690); c = gg(c, d, a, b, k[3], 14, -187363961); b = gg(b, c, d, a, k[8], 20, 1163531501);
  a = gg(a, b, c, d, k[13], 5, -1444681467); d = gg(d, a, b, c, k[2], 9, -51403784); c = gg(c, d, a, b, k[7], 14, 1735328473); b = gg(b, c, d, a, k[12], 20, -1926607734);
  a = hh(a, b, c, d, k[5], 4, -378558); d = hh(d, a, b, c, k[8], 11, -2022574463); c = hh(c, d, a, b, k[11], 16, 1839030562); b = hh(b, c, d, a, k[14], 23, -35309556);
  a = hh(a, b, c, d, k[1], 4, -1530992060); d = hh(d, a, b, c, k[4], 11, 1272893353); c = hh(c, d, a, b, k[7], 16, -155497632); b = hh(b, c, d, a, k[10], 23, -1094730640);
  a = hh(a, b, c, d, k[13], 4, 681279174); d = hh(d, a, b, c, k[0], 11, -358537222); c = hh(c, d, a, b, k[3], 16, -722521979); b = hh(b, c, d, a, k[6], 23, 76029189);
  a = hh(a, b, c, d, k[9], 4, -640364487); d = hh(d, a, b, c, k[12], 11, -421815835); c = hh(c, d, a, b, k[15], 16, 530742520); b = hh(b, c, d, a, k[2], 23, -995338651);
  a = ii(a, b, c, d, k[0], 6, -198630844); d = ii(d, a, b, c, k[7], 10, 1126891415); c = ii(c, d, a, b, k[14], 15, -1416354905); b = ii(b, c, d, a, k[5], 21, -57434055);
  a = ii(a, b, c, d, k[12], 6, 1700485571); d = ii(d, a, b, c, k[3], 10, -1894986606); c = ii(c, d, a, b, k[10], 15, -1051523); b = ii(b, c, d, a, k[1], 21, -2054922799);
  a = ii(a, b, c, d, k[8], 6, 1873313359); d = ii(d, a, b, c, k[15], 10, -30611744); c = ii(c, d, a, b, k[6], 15, -1560198380); b = ii(b, c, d, a, k[13], 21, 1309151649);
  a = ii(a, b, c, d, k[4], 6, -145523070); d = ii(d, a, b, c, k[11], 10, -1120210379); c = ii(c, d, a, b, k[2], 15, 718787259); b = ii(b, c, d, a, k[9], 21, -343485551);
  x[0] = safeAdd(a, x[0]); x[1] = safeAdd(b, x[1]); x[2] = safeAdd(c, x[2]); x[3] = safeAdd(d, x[3]);
}

function md5blk(s, off) {
  const blk = new Array(16);
  for (let i = 0; i < 16; i++) {
    const j = off + i * 4;
    blk[i] = (s[j] | (s[j + 1] << 8) | (s[j + 2] << 16) | (s[j + 3] << 24)) | 0;
  }
  return blk;
}

function md51(s) {
  const n = s.length;
  const state = [1732584193, -271733879, -1732584194, 271733878];
  let i;
  for (i = 64; i <= n; i += 64) md5cycle(state, md5blk(s, i - 64));
  const tailBytes = s.slice(i - 64);
  const tail = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  for (i = 0; i < tailBytes.length; i++) tail[i >> 2] |= tailBytes[i] << ((i % 4) << 3);
  tail[i >> 2] |= 0x80 << ((i % 4) << 3);
  if (i > 55) {
    md5cycle(state, tail);
    for (i = 0; i < 16; i++) tail[i] = 0;
  }
  tail[14] = n * 8;
  md5cycle(state, tail);
  return state;
}

function rhex(n) {
  let s = '';
  for (let j = 0; j < 4; j++) s += ((n >> (j * 8 + 4)) & 0x0f).toString(16) + ((n >> (j * 8)) & 0x0f).toString(16);
  return s;
}

export function md5(bytes) {
  const st = md51(bytes);
  return rhex(st[0]) + rhex(st[1]) + rhex(st[2]) + rhex(st[3]);
}

// ---------- AES-128-ECB + PKCS7 ----------

const SBOX_HEX =
  '637c777bf26b6fc53001672bfed7ab76' + 'ca82c97dfa5947f0add4a2af9ca472c0' +
  'b7fd9326363ff7cc34a5e5f171d83115' + '04c723c31896059a071280e2eb27b275' +
  '09832c1a1b6e5aa0523bd6b329e32f84' + '53d100ed20fcb15b6acbbe394a4c58cf' +
  'd0efaafb434d338545f9027f503c9fa8' + '51a3408f929d38f5bcb6da2110fff3d2' +
  'cd0c13ec5f974417c4a77e3d645d1973' + '60814fdc222a908846eeb814de5e0bdb' +
  'e0323a0a4906245cc2d3ac629195e479' + 'e7c8376d8dd54ea96c56f4ea657aae08' +
  'ba78252e1ca6b4c6e8dd741f4bbd8b8a' + '703eb5664803f60e613557b986c11d9e' +
  'e1f8981169d98e949b1e87e9ce5528df' + '8ca1890dbfe6426841992d0fb054bb16';

const SBOX = new Uint8Array(256);
const INV_SBOX = new Uint8Array(256);
for (let i = 0; i < 256; i++) SBOX[i] = parseInt(SBOX_HEX.substr(i * 2, 2), 16);
for (let i = 0; i < 256; i++) INV_SBOX[SBOX[i]] = i;

function xtime(a) { return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff; }
function gmul(a, b) {
  let r = 0;
  for (let i = 0; i < 8; i++) { if (b & 1) r ^= a; b >>= 1; a = xtime(a); }
  return r & 0xff;
}

function expandKey(key) {
  if (key.length !== 16) throw new Error('AES-128 key must be 16 bytes');
  const w = new Uint8Array(176);
  w.set(key);
  let rcon = 1;
  for (let i = 16; i < 176; i += 4) {
    let t0 = w[i - 4], t1 = w[i - 3], t2 = w[i - 2], t3 = w[i - 1];
    if (i % 16 === 0) {
      const n0 = SBOX[t1] ^ rcon, n1 = SBOX[t2], n2 = SBOX[t3], n3 = SBOX[t0];
      t0 = n0; t1 = n1; t2 = n2; t3 = n3;
      rcon = xtime(rcon);
    }
    w[i] = w[i - 16] ^ t0;
    w[i + 1] = w[i - 15] ^ t1;
    w[i + 2] = w[i - 14] ^ t2;
    w[i + 3] = w[i - 13] ^ t3;
  }
  return w;
}

function addRoundKey(s, w, off) { for (let i = 0; i < 16; i++) s[i] ^= w[off + i]; }
function subBytes(s) { for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]]; }
function invSubBytes(s) { for (let i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]]; }

function shiftRows(s) {
  let t;
  t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
  t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
  t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
}
function invShiftRows(s) {
  let t;
  t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
  t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
  t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
}

function mixColumns(s) {
  for (let c = 0; c < 4; c++) {
    const b = c * 4;
    const a0 = s[b], a1 = s[b + 1], a2 = s[b + 2], a3 = s[b + 3];
    s[b] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
    s[b + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
    s[b + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
    s[b + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
  }
}
function invMixColumns(s) {
  for (let c = 0; c < 4; c++) {
    const b = c * 4;
    const a0 = s[b], a1 = s[b + 1], a2 = s[b + 2], a3 = s[b + 3];
    s[b] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
    s[b + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
    s[b + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
    s[b + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
  }
}

function encryptBlock(s, w) {
  addRoundKey(s, w, 0);
  for (let r = 1; r <= 9; r++) {
    subBytes(s); shiftRows(s); mixColumns(s); addRoundKey(s, w, r * 16);
  }
  subBytes(s); shiftRows(s); addRoundKey(s, w, 160);
}
function decryptBlock(s, w) {
  addRoundKey(s, w, 160);
  for (let r = 9; r >= 1; r--) {
    invShiftRows(s); invSubBytes(s); addRoundKey(s, w, r * 16); invMixColumns(s);
  }
  invShiftRows(s); invSubBytes(s); addRoundKey(s, w, 0);
}

export function aesEcbEncrypt(key, data) {
  const w = expandKey(key);
  const padLen = 16 - (data.length % 16);
  const total = data.length + padLen;
  const buf = new Uint8Array(total);
  buf.set(data);
  buf.fill(padLen, data.length);
  for (let off = 0; off < total; off += 16) {
    const blk = buf.slice(off, off + 16);
    encryptBlock(blk, w);
    buf.set(blk, off);
  }
  return buf;
}

export function aesEcbDecrypt(key, cipher) {
  if (cipher.length === 0 || cipher.length % 16 !== 0) throw new Error('invalid cipher length');
  const w = expandKey(key);
  const buf = cipher.slice();
  for (let off = 0; off < buf.length; off += 16) {
    const blk = buf.slice(off, off + 16);
    decryptBlock(blk, w);
    buf.set(blk, off);
  }
  const padLen = buf[buf.length - 1];
  if (padLen >= 1 && padLen <= 16) {
    let valid = true;
    for (let i = buf.length - padLen; i < buf.length; i++) if (buf[i] !== padLen) { valid = false; break; }
    if (valid) return buf.slice(0, buf.length - padLen);
  }
  return buf;
}
