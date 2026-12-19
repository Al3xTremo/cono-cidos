// Vercel Serverless Function: almacenamiento cifrado sin conocimiento para CONOCIDOS.
// - Nunca recibe ni la contraseña ni la clave de cifrado ni datos en claro.
// - Nunca expone el texto cifrado (ct) sin prueba criptográfica válida (X-Vault-Auth).
// - Rate-limiting persistente por IP (8 fallos / 15 min).
// - Soporta automáticamente Upstash Redis (REST) o Vercel Blob privado (@vercel/blob).
const crypto = require('node:crypto');

const VAULT_KEY = 'conocidos/vault-v3.json';
const MAX_BODY = 2 * 1024 * 1024; // 2 MB
const MAX_FAILS = 8;
const WINDOW_SEC = 15 * 60; // 15 min
const B64_RE = /^[A-Za-z0-9+/]+=*$/;

function redisConfig() {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  return url && token ? { url: url.replace(/\/$/, ''), token } : null;
}

function hasBlob() {
  return !!(process.env.BLOB_READ_WRITE_TOKEN || process.env.BLOB_STORE_ID);
}

let _blob = null;
function blobSdk() {
  if (!_blob) _blob = require('@vercel/blob');
  return _blob;
}

async function redis(cmd) {
  const cfg = redisConfig();
  const r = await fetch(cfg.url, {
    method: 'POST',
    headers: { Authorization: `Bearer ${cfg.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.error) throw new Error(j.error || `REDIS_${r.status}`);
  return j.result;
}

async function blobGet(pathname) {
  try {
    const res = await blobSdk().get(pathname, { access: 'private', useCache: false });
    if (!res || res.statusCode !== 200 || !res.stream) return null;
    return await new Response(res.stream).text();
  } catch (e) {
    if (e && (e.name === 'BlobNotFoundError' || e.status === 404)) return null;
    throw e;
  }
}

async function blobPut(pathname, text) {
  await blobSdk().put(pathname, text, {
    access: 'private',
    allowOverwrite: true,
    addRandomSuffix: false,
    contentType: 'application/json',
  });
}

async function storeGet(key) {
  if (redisConfig()) return await redis(['GET', key]);
  return await blobGet(key);
}

async function storeSet(key, val) {
  if (redisConfig()) return await redis(['SET', key, val]);
  return await blobPut(key, val);
}

const sha256 = s => crypto.createHash('sha256').update(String(s)).digest('base64');
const sha256Hex = s => crypto.createHash('sha256').update(String(s)).digest('hex');

function sameHash(a, b) {
  const A = Buffer.from(String(a || ''), 'utf8');
  const B = Buffer.from(String(b || ''), 'utf8');
  return A.length === B.length && A.length > 0 && crypto.timingSafeEqual(A, B);
}

function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || 'unknown';
  return String(fwd).split(',')[0].trim().slice(0, 64);
}

function send(res, status, data, extraHeaders = {}) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  for (const [k, v] of Object.entries(extraHeaders)) res.setHeader(k, v);
  res.end(JSON.stringify(data));
}

async function readJson(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  const chunks = [];
  let total = 0;
  for await (const ch of req) {
    total += ch.length;
    if (total > MAX_BODY) throw new Error('TOO_LARGE');
    chunks.push(ch);
  }
  const txt = Buffer.concat(chunks).toString('utf8');
  return txt ? JSON.parse(txt) : {};
}

async function getStored() {
  const raw = await storeGet(VAULT_KEY);
  return raw ? JSON.parse(raw) : null;
}

async function checkRate(ip) {
  const id = sha256Hex(ip).slice(0, 24);
  if (redisConfig()) {
    const key = `conocidos:rl:${id}`;
    const n = Number(await redis(['GET', key])) || 0;
    return { key, blocked: n >= MAX_FAILS, fails: n };
  }
  const key = `conocidos/rl-${id}.json`;
  const raw = await blobGet(key);
  if (!raw) return { key, blocked: false, fails: 0 };
  try {
    const o = JSON.parse(raw);
    if (!o.exp || Date.now() > o.exp) return { key, blocked: false, fails: 0 };
    return { key, blocked: (o.n || 0) >= MAX_FAILS, fails: o.n || 0 };
  } catch {
    return { key, blocked: false, fails: 0 };
  }
}

async function bumpRate(rl) {
  if (redisConfig()) {
    const n = await redis(['INCR', rl.key]);
    if (Number(n) === 1) await redis(['EXPIRE', rl.key, String(WINDOW_SEC)]);
  } else {
    const n = (rl.fails || 0) + 1;
    await blobPut(rl.key, JSON.stringify({ n, exp: Date.now() + WINDOW_SEC * 1000 }));
  }
  await new Promise(r => setTimeout(r, 400));
}

async function clearRate(rl) {
  if (!rl.fails) return;
  if (redisConfig()) await redis(['DEL', rl.key]).catch(() => {});
  else await blobPut(rl.key, JSON.stringify({ n: 0, exp: 0 })).catch(() => {});
}

function validPayload(b) {
  if (!b || typeof b !== 'object') return false;
  if (b.v !== 3 || b.kdf !== 'PBKDF2-SHA256') return false;
  if (!Number.isInteger(b.it) || b.it < 1000000 || b.it > 5000000) return false;
  if (typeof b.salt !== 'string' || b.salt.length < 16 || b.salt.length > 64 || !B64_RE.test(b.salt)) return false;
  if (typeof b.iv !== 'string' || b.iv.length < 12 || b.iv.length > 32 || !B64_RE.test(b.iv)) return false;
  if (typeof b.ct !== 'string' || b.ct.length < 24 || b.ct.length > MAX_BODY || !B64_RE.test(b.ct)) return false;
  if (typeof b.ts !== 'number' || !Number.isFinite(b.ts) || b.ts <= 0) return false;
  const allowed = new Set(['v', 'kdf', 'it', 'salt', 'iv', 'ct', 'ts', 'prevTs']);
  for (const k of Object.keys(b)) if (!allowed.has(k)) return false;
  return true;
}

module.exports = async function handler(req, res) {
  if (!redisConfig() && !hasBlob()) {
    return send(res, 503, { ok: false, error: 'Almacenamiento no configurado en Vercel Storage.' });
  }

  try {
    // 1) Metadatos públicos mínimos: solo indica si existe y devuelve salt + it (NUNCA ct ni iv)
    if (req.method === 'GET') {
      const st = await getStored();
      if (!st) return send(res, 200, { ok: true, exists: false });
      return send(res, 200, { ok: true, exists: true, v: st.v, it: st.it, salt: st.salt, ts: st.ts });
    }

    const auth = String(req.headers['x-vault-auth'] || '').trim();
    if (!auth || auth.length < 32 || auth.length > 128 || !B64_RE.test(auth)) {
      return send(res, 401, { ok: false, error: 'Autenticación requerida.' });
    }
    const authHash = sha256(auth);
    const rl = await checkRate(clientIp(req));
    if (rl.blocked) {
      return send(res, 429, { ok: false, error: 'Demasiados intentos. Espera 15 minutos.' }, { 'Retry-After': String(WINDOW_SEC) });
    }

    // 2) Abrir bóveda: solo entrega el texto cifrado (iv + ct) si la prueba criptográfica coincide
    if (req.method === 'POST') {
      const body = await readJson(req);
      if (body.action !== 'open') return send(res, 400, { ok: false, error: 'Acción no válida.' });
      const st = await getStored();
      if (!st) return send(res, 404, { ok: false, error: 'No existe universo todavía.' });
      if (!sameHash(authHash, st.authHash)) {
        await bumpRate(rl);
        return send(res, 401, { ok: false, error: 'Contraseña incorrecta.' });
      }
      await clearRate(rl);
      return send(res, 200, {
        ok: true,
        vault: { v: st.v, kdf: st.kdf, it: st.it, salt: st.salt, iv: st.iv, ct: st.ct, ts: st.ts },
      });
    }

    // 3) Guardar / inicializar bóveda cifrada
    if (req.method === 'PUT') {
      const body = await readJson(req);
      if (!validPayload(body)) return send(res, 400, { ok: false, error: 'Formato cifrado no válido.' });
      const st = await getStored();
      if (st) {
        if (!sameHash(authHash, st.authHash)) {
          await bumpRate(rl);
          return send(res, 401, { ok: false, error: 'No autorizado.' });
        }
        await clearRate(rl);
        if (typeof body.prevTs === 'number' && st.ts > body.prevTs) {
          return send(res, 409, { ok: false, conflict: true, ts: st.ts });
        }
      }
      const ts = Math.max(Date.now(), (st?.ts || 0) + 1);
      const next = {
        v: body.v,
        kdf: body.kdf,
        it: body.it,
        salt: st ? st.salt : body.salt,
        iv: body.iv,
        ct: body.ct,
        ts,
        authHash: st ? st.authHash : authHash,
      };
      await storeSet(VAULT_KEY, JSON.stringify(next));
      return send(res, 200, { ok: true, ts });
    }

    return send(res, 405, { ok: false, error: 'Método no permitido.' }, { Allow: 'GET, POST, PUT' });
  } catch (e) {
    if (e.message === 'TOO_LARGE') return send(res, 413, { ok: false, error: 'Archivo demasiado grande.' });
    return send(res, 500, { ok: false, error: 'Error interno del servidor.' });
  }
};
