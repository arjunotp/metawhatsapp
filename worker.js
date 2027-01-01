/**
 * Looco's Campaign Studio — 100% Standalone Cloudflare Worker + D1 Backend
 *
 * Replaces Google Apps Script & Google Drive completely!
 * Handles:
 *   - User & Admin auth (PBKDF2-SHA256 passwords, SHA-256 session hashes)
 *   - AES-GCM encrypted Meta Access Tokens at rest in D1
 *   - Campaign launch, template creation/approval Cron Trigger, Cloud Turbo dispatch
 *   - Multi-machine Python worker enrollment, heartbeats, queue, lease fencing
 *   - Live Meta webhooks (sent/delivered/read/failed, STOP opt-outs, Inbox)
 *   - Direct Meta Inbox replies & Global/Per-Campaign auto-replies (zero Apps Script hop!)
 *   - 20,000 contacts per user (keyset pagination, indexed prefix search, minimal rows!)
 *   - Click tracking redirects (/go/<code>) with bot/prefetch/pre-send filtering
 *
 * Required D1 Binding:
 *   DB -> loocos-campaign-db
 *
 * Required Encrypted Secrets (Settings -> Variables and Secrets -> Type: Secret):
 *   META_APP_SECRET       = Meta App Dashboard -> Settings -> Basic -> App Secret
 *   WEBHOOK_VERIFY_TOKEN  = Random secret string matching Meta Webhook Verify Token
 *   INTERNAL_API_SECRET   = Random secret for /api/bootstrap & /api/setup-github-worker
 *   GITHUB_TOKEN          = Fine-grained PAT (Actions: Read and write on private runner repo)
 *   MASTER_ENCRYPTION_KEY = (Recommended) 32+ char random secret for encrypting Meta tokens
 *
 * Required Plain Variables:
 *   GITHUB_REPO           = e.g. arjunotp/loocos-campaign-runner
 *   GITHUB_BRANCH         = main (optional, defaults to main)
 *   GITHUB_WORKFLOW_FILE  = campaign_worker.yml (optional)
 *   BUSINESS_ID           = Meta Business ID (optional, for Admin Billing view)
 *
 * Required Cron Trigger (Settings -> Trigger Events -> Add Cron Trigger):
 *   * * * * *   (Every 1 minute — checks template approvals & dispatches Cloud Turbo!)
 */

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Internal-Secret, X-Report-Token',
  'Access-Control-Max-Age': '86400',
};

const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const APPROVAL_TIMEOUT_MS = 24 * 60 * 60 * 1000;
const WORKER_ONLINE_THRESHOLD_MS = 120 * 1000;
const WORKER_LEASE_TIMEOUT_MS = 5 * 60 * 1000;
const WORKER_KEY_PICKUP_TTL_MS = 15 * 60 * 1000;
const RE_HELPER_ONLINE_MS = 150 * 1000; // Helper heartbeats every ~60s
const RE_QUERY_TTL_MS = 5 * 60 * 1000;
const RE_MAX_ROWS = 2000;
const RE_MAX_RESULT_BYTES = 900 * 1024;
const RE_SQL_FORBIDDEN = /\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|ATTACH|DETACH|VACUUM|REINDEX|REPLACE\s+INTO|PRAGMA|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE|ANALYZE|LOAD_EXTENSION)\b/i;
const MAX_IMAGE_BYTES = 1200 * 1024; // Keep base64 safely below D1's 2 MB row limit
const MAX_CONTACTS_PER_USER = 20000;
const CONTACTS_DEFAULT_PAGE = 100;
const CONTACTS_MAX_PAGE = 200;
const CRON_WEBAPP_BATCH = 20; // Safely below Cloudflare Free's 50 subrequests/invocation limit

const STATUS_RANKS = { sent: 1, delivered: 2, read: 3, failed: 4 };

const UNDELIVERABLE_ERROR_CODES = new Set(['131026', '131049', '131051', '131009', '130472']);

const OPT_OUT_PATTERNS = [
  /^\s*stop\s*[.!]*\s*$/i,
  /^\s*unsubscribe\s*[.!]*\s*$/i,
  /^\s*opt\s*out\s*[.!]*\s*$/i,
  /^\s*remove\s*me\s*[.!]*\s*$/i,
  /^\s*stop\s+promotions?\s*[.!]*\s*$/i,
  /^\s*stop\s+messages?\s*[.!]*\s*$/i,
];

const BOT_UA_PATTERN = /facebookexternalhit|facebookcatalog|facebot|meta-external|meta-webindexer|googlebot|bingbot|yandex|duckduckbot|slurp|baiduspider|twitterbot|linkedinbot|slackbot|telegrambot|discordbot|applebot|semrush|ahrefs|mj12bot|bytespider|gptbot|claudebot|perplexity|headless|phantomjs|playwright|puppeteer|selenium|lighthouse|pagespeed|urlscan|safebrowsing|curl\/|wget\/|python-requests|python-urllib|go-http-client|java\/|okhttp|axios\/|node-fetch|undici|scrapy|httpclient|preview|scanner|checker|monitor|probe/i;

/* =========================================================================
 * CORE UTILITIES & CRYPTO (WebCrypto — PBKDF2, AES-GCM, HMAC, SHA-256)
 * ========================================================================= */

function nowIstIso(ms) {
  const d = ms ? new Date(ms) : new Date();
  const istMs = d.getTime() + (330 * 60 * 1000);
  return new Date(istMs).toISOString().slice(0, 19) + '+05:30';
}

function unixToIstIso(unixSec) {
  const n = Number(unixSec);
  if (!Number.isFinite(n) || n <= 0) return nowIstIso();
  return nowIstIso(n * 1000);
}

function istStampCompact() {
  return nowIstIso().replace(/[-:T+]/g, '').slice(0, 14);
}

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS },
  });
}

function apiOk(message, data = null) {
  return jsonResp({ success: true, message: message || 'OK', data });
}

function apiErr(message, data = null, status = 200) {
  return jsonResp({ success: false, message: message || 'Error', data }, status);
}

function constantTimeEqual(a, b) {
  const sA = String(a || '');
  const sB = String(b || '');
  let diff = sA.length ^ sB.length;
  const maxLen = Math.max(sA.length, sB.length);
  for (let i = 0; i < maxLen; i++) {
    diff |= (i < sA.length ? sA.charCodeAt(i) : 0) ^ (i < sB.length ? sB.charCodeAt(i) : 0);
  }
  return diff === 0;
}

function toHex(buf) {
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(hex) {
  const s = String(hex || '');
  const out = new Uint8Array(Math.floor(s.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function randomHex(bytes = 16) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return toHex(arr);
}

function bytesToBase64(bytes) {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytes(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  return base64ToBytes(padded);
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(str || '')));
  return toHex(buf);
}

async function hmacSha256(secret, dataBytes) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, dataBytes));
}

// PBKDF2-SHA256 (10,000 iterations: fast ~1-2ms under 10ms Free CPU cap, salted per user)
async function hashPassword(plain) {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(plain)), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 10000, hash: 'SHA-256' }, key, 256);
  return `pbkdf2$${toHex(salt)}$${toHex(bits)}`;
}

async function verifyPassword(plain, stored) {
  const s = String(stored || '');
  if (!plain || !s) return false;
  if (s.startsWith('pbkdf2$')) {
    const parts = s.split('$');
    if (parts.length !== 3) return false;
    const salt = fromHex(parts[1]);
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(plain)), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 10000, hash: 'SHA-256' }, key, 256);
    return constantTimeEqual(toHex(bits), parts[2]);
  }
  return constantTimeEqual(plain, s);
}

async function getEncryptionKey(env) {
  const raw = String(env.MASTER_ENCRYPTION_KEY || env.INTERNAL_API_SECRET || '').trim();
  if (!raw) throw new Error('MASTER_ENCRYPTION_KEY or INTERNAL_API_SECRET must be set.');
  const keyBytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`wacs-aes-v1:${raw}`));
  return crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function encryptSecret(env, plaintext) {
  const val = String(plaintext || '').trim();
  if (!val) return '';
  const key = await getEncryptionKey(env);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(val));
  return `aes$${toHex(iv)}$${toHex(ct)}`;
}

async function decryptSecret(env, stored) {
  const s = String(stored || '').trim();
  if (!s) return '';
  if (!s.startsWith('aes$')) return s; // Legacy fallback
  const parts = s.split('$');
  if (parts.length !== 3) return '';
  const key = await getEncryptionKey(env);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromHex(parts[1]) }, key, fromHex(parts[2]));
  return new TextDecoder().decode(pt);
}

async function signReportToken(env, username, role) {
  const secret = env.INTERNAL_API_SECRET || '';
  if (!secret || !username) return '';
  const payloadJson = JSON.stringify({ u: String(username), role: String(role || 'user'), exp: Date.now() + SESSION_TTL_MS });
  const payloadB64 = bytesToBase64Url(new TextEncoder().encode(payloadJson));
  const sig = await hmacSha256(secret, new TextEncoder().encode(payloadB64));
  return `${payloadB64}.${bytesToBase64Url(sig)}`;
}

async function verifyReportToken(request, secret) {
  if (!secret) return null;
  let token = '';
  const auth = request.headers.get('Authorization') || '';
  if (auth.startsWith('Bearer ')) token = auth.slice(7).trim();
  if (!token) token = (request.headers.get('X-Report-Token') || '').trim();
  if (!token || !token.includes('.')) return null;

  const [payloadB64, sigB64] = token.split('.', 2);
  if (!payloadB64 || !sigB64) return null;
  const mac = await hmacSha256(secret, new TextEncoder().encode(payloadB64));
  if (!constantTimeEqual(sigB64, bytesToBase64Url(mac))) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(base64UrlToBytes(payloadB64)));
    if (!payload || !payload.u || !payload.exp || Date.now() > Number(payload.exp)) return null;
    return { username: String(payload.u), role: String(payload.role || 'user') };
  } catch {
    return null;
  }
}

function verifyInternalSecret(request, secret) {
  if (!secret) return false;
  const provided = (request.headers.get('X-Internal-Secret') || '').trim();
  return Boolean(provided) && constantTimeEqual(provided, secret);
}

async function verifyMetaSignature(rawBytes, sigHeader, appSecret) {
  if (!appSecret || !sigHeader || !sigHeader.startsWith('sha256=')) return false;
  const expectedHex = sigHeader.slice(7).trim().toLowerCase();
  const mac = await hmacSha256(appSecret, rawBytes);
  return constantTimeEqual(toHex(mac), expectedHex);
}

function normalizeDigits(raw) {
  return String(raw || '').replace(/\D+/g, '');
}

function normalizePhoneStrict(raw) {
  const t = String(raw == null ? '' : raw).trim();
  if (!t || /^[+-]?\d+(?:\.\d+)?[eE][+-]?\d+$/.test(t)) return '';
  const d = t.replace(/[\s()+.\-]/g, '');
  return /^\d{7,15}$/.test(d) ? d : '';
}

function cleanGraphVersion(v) {
  const s = String(v || 'v22.0').trim().replace(/^\/+|\/+$/g, '');
  return /^v\d+\.\d+$/.test(s) ? s : 'v22.0';
}

function graphUrl(version, path) {
  return `https://graph.facebook.com/${cleanGraphVersion(version)}/${String(path).replace(/^\/+/, '')}`;
}

function buildLockedTemplateName(username, userSuffix) {
  const safeUser = String(username || 'user').toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '') || 'user';
  const istIso = nowIstIso();
  const istDate = istIso.slice(0, 10).replace(/-/g, '_'); // YYYY_MM_DD (IST)
  const istTime = istIso.slice(11, 19).replace(/:/g, '');  // HHMMSS (IST)
  const lockedPrefix = `${safeUser}_${istDate}_`;
  let suffix = String(userSuffix || '').toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '');
  if (suffix.startsWith(lockedPrefix)) suffix = suffix.slice(lockedPrefix.length);
  suffix = suffix.replace(/^_+|_+$/g, '');
  const body = suffix ? suffix.slice(0, 120) : 'campaign';
  return `${lockedPrefix}${body}_${istTime}`.slice(0, 512);
}

function compressSeqRanges(seqs) {
  if (!Array.isArray(seqs) || !seqs.length) return { text: '', start: 0, end: 0 };
  const sorted = Array.from(new Set(seqs.map((n) => parseInt(n, 10)).filter((n) => n > 0))).sort((a, b) => a - b);
  if (!sorted.length) return { text: '', start: 0, end: 0 };
  const ranges = [];
  let s = sorted[0], prev = sorted[0];
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i] === prev + 1) { prev = sorted[i]; continue; }
    ranges.push(s === prev ? String(s) : `${s}-${prev}`);
    s = prev = sorted[i];
  }
  ranges.push(s === prev ? String(s) : `${s}-${prev}`);
  return { text: ranges.join(', ').slice(0, 240), start: sorted[0], end: sorted[sorted.length - 1] };
}

const VALID_ENGINE_PREFS = new Set(['auto', 'webapp', 'worker', 'github']);
function normalizeEnginePrefs(row) {
  const rawTh = parseInt(row && row.engine_threshold, 10);
  const threshold = Number.isFinite(rawTh) && rawTh >= 1 ? Math.min(rawTh, 100000) : 200;
  const below = VALID_ENGINE_PREFS.has(String((row && row.engine_below) || '').toLowerCase()) ? String(row.engine_below).toLowerCase() : 'webapp';
  const above = VALID_ENGINE_PREFS.has(String((row && row.engine_above) || '').toLowerCase()) ? String(row.engine_above).toLowerCase() : 'auto';
  return { threshold, below, above };
}

function resolvePreferredEngine(userRow, count, workerSnap) {
  const prefs = normalizeEnginePrefs(userRow);
  const desired = count < prefs.threshold ? prefs.below : prefs.above;
  const workerOk = Boolean(workerSnap && workerSnap.online);
  const turboOk = Boolean(workerSnap && workerSnap.cloud_turbo_available);
  if (desired === 'webapp') return 'webapp';
  if (desired === 'worker') return workerOk ? 'worker' : (turboOk ? 'github' : 'webapp');
  if (desired === 'github') return turboOk ? 'github' : (workerOk ? 'worker' : 'webapp');
  // 'auto': Local Worker -> Cloud Turbo -> Cloud Background
  return workerOk ? 'worker' : (turboOk ? 'github' : 'webapp');
}

function buildTemplateHeaderSendComponent(headerType, mediaId, filename) {
  const ht = String(headerType || '').toUpperCase();
  if (!ht || ht === 'NONE' || ht === 'TEXT' || !mediaId) return [];
  if (ht === 'VIDEO') return [{ type: 'header', parameters: [{ type: 'video', video: { id: mediaId } }] }];
  if (ht === 'DOCUMENT') return [{ type: 'header', parameters: [{ type: 'document', document: { id: mediaId, filename: filename || 'document.pdf' } }] }];
  return [{ type: 'header', parameters: [{ type: 'image', image: { id: mediaId } }] }];
}

function buildTemplateButtonSendComponents(templateComponents, copyCodeOverride = '') {
  const out = [];
  const comps = Array.isArray(templateComponents) ? templateComponents : [];
  for (const c of comps) {
    if (String((c && c.type) || '').toUpperCase() !== 'BUTTONS') continue;
    const btns = Array.isArray(c.buttons) ? c.buttons : [];
    btns.forEach((bt, idx) => {
      if (String((bt && bt.type) || '').toUpperCase() === 'COPY_CODE') {
        const ex = Array.isArray(bt.example) ? bt.example[0] : bt.example;
        const code = String(copyCodeOverride || ex || '').trim();
        if (code) {
          out.push({
            type: 'button',
            sub_type: 'copy_code',
            index: String(idx),
            parameters: [{ type: 'coupon_code', coupon_code: code }],
          });
        }
      }
    });
  }
  return out;
}

async function fetchTemplateMetaDef(version, wabaId, token, templateName) {
  const res = await metaFetchJson('GET', graphUrl(version, `${wabaId}/message_templates?name=${encodeURIComponent(templateName)}&fields=name,status,components`), token);
  if (!res.ok) return { ok: false, status: 'ERROR', components: [], headerFormat: 'NONE', error: res.error };
  const items = Array.isArray(res.data.data) ? res.data.data : [];
  const match = items.find((x) => x && x.name === templateName) || items[0];
  if (!match) return { ok: true, status: 'NOT_FOUND', components: [], headerFormat: 'NONE' };
  const comps = Array.isArray(match.components) ? match.components : [];
  const hComp = comps.find((c) => String((c && c.type) || '').toUpperCase() === 'HEADER');
  const headerFormat = hComp ? String(hComp.format || 'TEXT').toUpperCase() : 'NONE';
  return { ok: true, status: String(match.status || 'UNKNOWN').toUpperCase(), components: comps, headerFormat };
}

function validateHeaderFileBytes(bytes, filename, maxBytes = MAX_IMAGE_BYTES) {
  if (!bytes || bytes.length < 8) return { ok: false, error: 'Uploaded file is empty or invalid.' };
  if (bytes.length > maxBytes) {
    const mb = (maxBytes / (1024 * 1024)).toFixed(1).replace(/\.0$/, '');
    return { ok: false, error: `Header file must be ${mb} MB or smaller.` };
  }
  const isJpeg = bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  const isPng = bytes.length >= 4 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47;
  const isPdf = bytes.length >= 4 && bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46; // %PDF
  const isFtyp = bytes.length >= 12 && bytes[4] === 0x66 && bytes[5] === 0x74 && bytes[6] === 0x79 && bytes[7] === 0x70; // ftyp
  const brand = isFtyp ? String.fromCharCode(bytes[8], bytes[9], bytes[10], bytes[11]).toLowerCase() : '';
  const is3gp = isFtyp && brand.startsWith('3g');
  const isMp4 = isFtyp && !is3gp;

  let headerType = '', ext = '', contentType = '';
  if (isJpeg) { headerType = 'IMAGE'; ext = '.jpg'; contentType = 'image/jpeg'; }
  else if (isPng) { headerType = 'IMAGE'; ext = '.png'; contentType = 'image/png'; }
  else if (isPdf) { headerType = 'DOCUMENT'; ext = '.pdf'; contentType = 'application/pdf'; }
  else if (is3gp) { headerType = 'VIDEO'; ext = '.3gp'; contentType = 'video/3gpp'; }
  else if (isMp4) { headerType = 'VIDEO'; ext = '.mp4'; contentType = 'video/mp4'; }
  else {
    return { ok: false, error: 'Supported Meta header files: JPEG, PNG (image), MP4, 3GP (video), or PDF (document).' };
  }
  const cleanName = String(filename || `campaign${ext}`).replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 80);
  return { ok: true, headerType, ext, contentType, filename: cleanName };
}

function parseIstDateTimeLocal(raw) {
  const s = String(raw || '').trim();
  if (!s) return { ok: true, iso: '', ms: 0 };
  const m = s.match(/^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})(?::(\d{2}))?$/);
  if (!m) return { ok: false, error: 'Invalid schedule date/time format.' };
  const iso = `${m[1]}T${m[2]}:${m[3] || '00'}+05:30`;
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return { ok: false, error: 'Invalid schedule date/time.' };
  if (ms <= Date.now() + 30000) return { ok: false, error: 'Scheduled time must be at least 1 minute in the future (IST).' };
  return { ok: true, iso, ms };
}

async function deleteR2Safe(env, key) {
  if (!env || !env.MEDIA_BUCKET || !key) return;
  try { await env.MEDIA_BUCKET.delete(String(key)); } catch (err) { console.error('R2 delete warn:', key, err); }
}

async function signMediaToken(env, jobId, expMs) {
  const secret = env.INTERNAL_API_SECRET || '';
  const payload = `media|${jobId}|${expMs}`;
  return `${expMs}.${toHex(await hmacSha256(secret, payload))}`;
}

async function verifyMediaToken(env, jobId, tok) {
  const secret = env.INTERNAL_API_SECRET || '';
  if (!secret || !tok || !tok.includes('.')) return false;
  const [expStr, sig] = tok.split('.');
  const expMs = Number(expStr);
  if (!Number.isFinite(expMs) || expMs < Date.now()) return false;
  const expected = toHex(await hmacSha256(secret, `media|${jobId}|${expMs}`));
  return constantTimeEqual(sig, expected);
}

async function logAdminAudit(db, actor, action, target = '', detail = '') {
  try {
    const now = Date.now();
    await db.prepare('INSERT INTO admin_audit_logs (actor, action, target, detail, created_at, created_at_ms) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(String(actor || 'system'), String(action || ''), String(target || '').slice(0, 120), String(detail || '').slice(0, 400), nowIstIso(now), now).run();
  } catch (err) {
    console.error('Audit log warn:', err);
  }
}

async function runHousekeeping(db, env) {
  const now = Date.now();
  const orphanCut = nowIstIso(now - 7 * 86400000);
  const arCutMs = now - 30 * 86400000;
  const r2CutMs = now - 48 * 3600000;
  const delSess = await db.prepare('DELETE FROM sessions WHERE expires_at_ms < ?').bind(now).run();
  const delOrph = await db.prepare('DELETE FROM pending_orphan_statuses WHERE received_at < ?').bind(orphanCut).run();
  let delReQ = { meta: { changes: 0 } };
  try { delReQ = await db.prepare('DELETE FROM re_queries WHERE created_at_ms < ?').bind(now - RE_QUERY_TTL_MS).run(); } catch {}
  let delAr = { meta: { changes: 0 } };
  try { delAr = await db.prepare('DELETE FROM auto_reply_log WHERE sent_at_ms < ?').bind(arCutMs).run(); } catch {}
  let delR2 = 0;
  if (env && env.MEDIA_BUCKET) {
    try {
      const listed = await env.MEDIA_BUCKET.list({ prefix: 'temp_headers/', limit: 200 });
      for (const obj of listed.objects || []) {
        const upMs = obj.uploaded ? obj.uploaded.getTime() : 0;
        if (upMs && upMs < r2CutMs) {
          const inUse = await db.prepare("SELECT 1 AS ok FROM campaign_jobs WHERE r2_key = ? AND phase IN ('awaiting_approval','scheduled','sending') LIMIT 1").bind(obj.key).first();
          if (!inUse) { await env.MEDIA_BUCKET.delete(obj.key); delR2++; }
        }
      }
    } catch (err) { console.error('R2 cleanup warn:', err); }
  }
  // Auto-archive up to 500 message_events older than 90 days to keep table small & reads low
  let archivedEvents = 0;
  try {
    const evCutIso = nowIstIso(now - 90 * 86400000);
    const nowIso = nowIstIso(now);
    const oldRes = await db.prepare('SELECT message_id FROM message_events WHERE updated_at < ? ORDER BY updated_at ASC LIMIT 500').bind(evCutIso).all();
    const oldIds = (oldRes.results || []).map((r) => r.message_id);
    for (let i = 0; i < oldIds.length; i += 80) {
      const sl = oldIds.slice(i, i + 80);
      const ph = sl.map(() => '?').join(',');
      await db.prepare(`
        INSERT OR IGNORE INTO message_events_archive
        SELECT message_id, username, campaign_id, template_name, phone, status, status_rank,
               sent_at, delivered_at, read_at, failed_at, error_code, error_message, updated_at, ?
        FROM message_events WHERE message_id IN (${ph})
      `).bind(nowIso, ...sl).run();
      await db.prepare(`DELETE FROM message_events WHERE message_id IN (${ph})`).bind(...sl).run();
      archivedEvents += sl.length;
    }
  } catch (err) { console.error('Auto-archive warn:', err); }
  return {
    sessions_deleted: Number((delSess && delSess.meta && delSess.meta.changes) || 0),
    orphans_deleted: Number((delOrph && delOrph.meta && delOrph.meta.changes) || 0),
    auto_reply_logs_deleted: Number((delAr && delAr.meta && delAr.meta.changes) || 0),
    re_queries_deleted: Number((delReQ && delReQ.meta && delReQ.meta.changes) || 0),
    events_archived: archivedEvents,
    r2_files_deleted: delR2,
  };
}

/* =========================================================================
 * META GRAPH API & GITHUB ACTIONS HELPERS
 * ========================================================================= */

async function metaFetchJson(method, url, token, bodyObj = null) {
  const headers = { Authorization: `Bearer ${token}` };
  const opts = { method: method.toUpperCase(), headers };
  if (bodyObj !== null && opts.method !== 'GET') {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(bodyObj);
  }
  try {
    const resp = await fetch(url, opts);
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data.error) {
      const e = data.error || {};
      const msg = e.error_user_msg || e.message || `HTTP ${resp.status}`;
      return { ok: false, error: e.code ? `${msg} (code ${e.code})` : String(msg), status: resp.status, data };
    }
    return { ok: true, data };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

async function uploadTemplateHeaderHandle(version, appId, token, bytes, contentType, filename) {
  if (!appId) return { ok: false, error: 'Meta App ID is missing for this account.' };
  const startUrl = graphUrl(version, `${appId}/uploads?file_name=${encodeURIComponent(filename)}&file_length=${bytes.length}&file_type=${encodeURIComponent(contentType)}`);
  const start = await metaFetchJson('POST', startUrl, token, {});
  if (!start.ok || !start.data.id) return { ok: false, error: start.error || 'Upload session failed.' };

  const upResp = await fetch(graphUrl(version, start.data.id), {
    method: 'POST',
    headers: { Authorization: `OAuth ${token}`, file_offset: '0', 'Content-Type': contentType },
    body: bytes,
  });
  const upData = await upResp.json().catch(() => ({}));
  if (!upResp.ok || !upData.h) {
    return { ok: false, error: (upData.error && upData.error.message) || `Header upload failed (HTTP ${upResp.status})` };
  }
  return { ok: true, handle: String(upData.h) };
}

async function uploadMediaBytes(version, phoneId, token, bytes, contentType, filename) {
  const form = new FormData();
  form.append('messaging_product', 'whatsapp');
  form.append('type', contentType);
  form.append('file', new Blob([bytes], { type: contentType }), filename);
  try {
    const resp = await fetch(graphUrl(version, `${phoneId}/media`), {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: form,
    });
    const body = await resp.json().catch(() => ({}));
    if (!resp.ok || !body.id) {
      return { ok: false, error: (body.error && body.error.message) || `Media upload HTTP ${resp.status}` };
    }
    return { ok: true, media_id: String(body.id) };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

async function sendWhatsAppText(env, user, phoneDigits, textBody) {
  const token = await decryptSecret(env, user.access_token_enc);
  const phoneId = String(user.phone_number_id || '').trim();
  if (!token || !phoneId) return { ok: false, error: 'Missing WhatsApp credentials for account.' };
  const res = await metaFetchJson('POST', graphUrl(user.graph_version, `${phoneId}/messages`), token, {
    messaging_product: 'whatsapp',
    recipient_type: 'individual',
    to: phoneDigits,
    type: 'text',
    text: { preview_url: false, body: textBody },
  });
  if (!res.ok) return { ok: false, error: res.error };
  const msgs = Array.isArray(res.data.messages) ? res.data.messages : [];
  return { ok: true, message_id: msgs.length ? String(msgs[0].id || '') : '' };
}

function isGitHubTurboConfigured(env) {
  return Boolean(String(env.GITHUB_REPO || '').trim() && String(env.GITHUB_TOKEN || '').trim());
}

async function dispatchGitHubWorker(env, campaignId) {
  const repo = String(env.GITHUB_REPO || '').trim();
  const token = String(env.GITHUB_TOKEN || '').trim();
  const wf = String(env.GITHUB_WORKFLOW_FILE || 'campaign_worker.yml').trim() || 'campaign_worker.yml';
  const branch = String(env.GITHUB_BRANCH || 'main').trim() || 'main';
  if (!repo || !token) return { ok: false, error: 'GITHUB_REPO or GITHUB_TOKEN not configured.' };
  const url = `https://api.github.com/repos/${repo}/actions/workflows/${encodeURIComponent(wf)}/dispatches`;
  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'LoocosCampaignStudio/1.0',
      },
      body: JSON.stringify({ ref: branch, inputs: { campaign_id: String(campaignId) } }),
    });
    if (resp.status === 204 || resp.ok) return { ok: true };
    const text = await resp.text().catch(() => '');
    return { ok: false, error: `HTTP ${resp.status}: ${text.slice(0, 180)}` };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

/* =========================================================================
 * SESSION, JOB & WORKER SNAPSHOT HELPERS
 * ========================================================================= */

async function createSession(db, username, role) {
  const rawToken = randomHex(32);
  const tokenHash = await sha256Hex(rawToken);
  const sessionId = `sid_${randomHex(6)}`;
  const now = Date.now();
  const nowIso = nowIstIso(now);
  await db.prepare(`
    INSERT INTO sessions (token_hash, session_id, username, role, created_at, last_seen_at, last_seen_ms, expires_at_ms)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).bind(tokenHash, sessionId, username, role || 'user', nowIso, nowIso, now, now + SESSION_TTL_MS).run();
  return rawToken;
}

async function requireSession(db, req, requireAdmin = false) {
  const rawToken = typeof req.session_token === 'string' ? req.session_token.trim() : '';
  if (!rawToken) return { ok: false, unauthorized: true, message: 'Authentication required. Please sign in.' };
  const tokenHash = await sha256Hex(rawToken);
  const sess = await db.prepare('SELECT * FROM sessions WHERE token_hash = ?').bind(tokenHash).first();
  const now = Date.now();
  if (!sess || now > Number(sess.expires_at_ms)) {
    if (sess) await db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    return { ok: false, unauthorized: true, message: 'Session expired. Please sign in again.' };
  }
  const user = await db.prepare('SELECT * FROM users WHERE username = ?').bind(sess.username).first();
  if (!user || user.account_status !== 'enable') {
    await db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    return { ok: false, unauthorized: true, message: 'Account is disabled or not found.' };
  }
  if (requireAdmin && user.account_type !== 'admin') {
    return { ok: false, unauthorized: true, message: 'Access denied. Admin account required.' };
  }
  // Sliding expiry (update at most once per 5 minutes to conserve D1 writes)
  if (now - Number(sess.last_seen_ms) > 5 * 60 * 1000) {
    await db.prepare('UPDATE sessions SET last_seen_ms = ?, last_seen_at = ?, expires_at_ms = ? WHERE token_hash = ?')
      .bind(now, nowIstIso(now), now + SESSION_TTL_MS, tokenHash).run();
  }
  return { ok: true, user, tokenHash, sessionId: sess.session_id };
}

function addJobLogArray(logsJson, message, level = 'info') {
  let arr = [];
  try { arr = JSON.parse(logsJson || '[]'); if (!Array.isArray(arr)) arr = []; } catch { arr = []; }
  arr.push({ time: nowIstIso(), level, message: String(message || '').slice(0, 400) });
  if (arr.length > 200) arr = arr.slice(-200);
  return JSON.stringify(arr);
}

function publicJobSnapshot(j) {
  if (!j) return null;
  let logs = [];
  try { logs = JSON.parse(j.logs_json || '[]'); } catch { logs = []; }
  return {
    id: j.id,
    username: j.username,
    phase: j.phase,
    executor: j.executor,
    worker_id: j.worker_id || '',
    mode: j.mode || 'new',
    template_name: j.template_name || '',
    approval_status: j.approval_status || '',
    language: j.language || 'en_US',
    source: j.source || 'csv_upload',
    seq_ranges: j.seq_ranges || '',
    filter_summary: j.filter_summary || '',
    total_count: Number(j.total_count) || 0,
    sent_count: Number(j.sent_count) || 0,
    failed_count: Number(j.failed_count) || 0,
    refund_count: Number(j.refund_count) || 0,
    remaining_balance: Number(j.remaining_balance) || 0,
    checks_done: Number(j.checks_done) || 0,
    scheduled_at: j.scheduled_at || '',
    started_at: j.started_at || '',
    updated_at: j.updated_at || '',
    finished_at: j.finished_at || '',
    error: j.error || '',
    logs: Array.isArray(logs) ? logs : [],
  };
}

async function getUserJobState(db, username) {
  const active = await db
    .prepare("SELECT * FROM campaign_jobs WHERE username = ? AND phase IN ('awaiting_approval','scheduled','sending','uploading_image') ORDER BY started_at DESC LIMIT 1")
    .bind(username).first();
  const last = await db
    .prepare("SELECT * FROM campaign_jobs WHERE username = ? AND phase NOT IN ('awaiting_approval','scheduled','sending','uploading_image') ORDER BY started_at DESC LIMIT 1")
    .bind(username).first();
  return { active_job: publicJobSnapshot(active), last_job: publicJobSnapshot(last) };
}

async function getWorkerStatusSnapshot(db, env) {
  const { results } = await db.prepare('SELECT * FROM worker_devices LIMIT 100').all();
  const list = results || [];
  const now = Date.now();
  const todayIst = nowIstIso(now).slice(0, 10);
  const workers = [];
  const pending = [];
  let onlineCount = 0, busyCount = 0, totalSentToday = 0;

  for (const s of list) {
    if (s.status === 'pending') {
      pending.push({
        device_id: s.device_id, worker_id: s.worker_id || s.hostname || s.device_id,
        hostname: s.hostname || '', os_info: s.os_info || '',
        pairing_code: s.pairing_code || '', requested_at: s.requested_at || '',
      });
      continue;
    }
    const lastMs = Number(s.last_heartbeat_ms) || 0;
    const ageMs = lastMs ? Math.max(0, now - lastMs) : Infinity;
    const online = s.status === 'approved' && ageMs <= WORKER_ONLINE_THRESHOLD_MS;
    const isBusy = online && Number(s.busy) === 1;
    const sentToday = s.sent_day === todayIst ? (Number(s.sent_today) || 0) : 0;
    if (online) { onlineCount++; if (isBusy) busyCount++; }
    totalSentToday += sentToday;
    workers.push({
      device_id: s.device_id, worker_id: s.worker_id || s.device_id,
      hostname: s.hostname || '', os_info: s.os_info || '',
      status: s.status || 'approved', online, busy: isBusy,
      key_pending_pickup: Boolean(s.pending_api_key_enc && Number(s.pending_key_exp_ms) > now),
      active_campaign_id: online ? (s.active_campaign_id || '') : '',
      last_heartbeat_at: s.last_heartbeat_at || '',
      age_seconds: isFinite(ageMs) ? Math.floor(ageMs / 1000) : null,
      sent_today: sentToday,
      approved_by: s.approved_by || '', approved_at: s.approved_at || '',
      revoked_by: s.revoked_by || '', revoked_at: s.revoked_at || '',
    });
  }
  workers.sort((a, b) => (a.online !== b.online ? (a.online ? -1 : 1) : (a.age_seconds ?? 1e9) - (b.age_seconds ?? 1e9)));
  const primary = workers.find((w) => w.online) || workers[0] || null;
  return {
    online: onlineCount > 0,
    online_count: onlineCount,
    busy_count: busyCount,
    idle_count: Math.max(0, onlineCount - busyCount),
    pending_count: pending.length,
    total_registered: workers.filter((w) => w.status === 'approved').length,
    total_sent_today: totalSentToday,
    cloud_turbo_available: isGitHubTurboConfigured(env),
    pending_workers: pending,
    workers,
    worker_id: primary ? primary.worker_id : '',
    hostname: primary ? primary.hostname : '',
    busy: onlineCount > 0 && busyCount === onlineCount,
    active_campaign_id: primary ? primary.active_campaign_id : '',
    last_heartbeat_at: primary ? primary.last_heartbeat_at : '',
    age_seconds: primary ? primary.age_seconds : null,
    sent_today: totalSentToday,
  };
}

async function markContactsSent(db, username, campaignId, phones, sentIso) {
  const unique = Array.from(new Set((phones || []).map(normalizeDigits).filter(Boolean))).slice(0, 2000);
  if (!unique.length) return { updated: 0, newly_sent: 0 };
  let updated = 0, newlySent = 0;
  for (let i = 0; i < unique.length; i += 80) {
    const slice = unique.slice(i, i + 80);
    const ph = slice.map(() => '?').join(',');
    const prev = await db.prepare(`SELECT COUNT(*) AS cnt FROM contacts WHERE username = ? AND phone IN (${ph}) AND last_sent_at = ''`)
      .bind(username, ...slice).first();
    newlySent += Number(prev && prev.cnt) || 0;
    const res = await db.prepare(`UPDATE contacts SET last_sent_at = ?, last_campaign_id = ?, campaign_count = campaign_count + 1 WHERE username = ? AND phone IN (${ph})`)
      .bind(sentIso, campaignId, username, ...slice).run();
    updated += Number((res && res.meta && res.meta.changes) || 0);
  }
  if (newlySent > 0) {
    await db.prepare('UPDATE contact_meta SET never_sent_count = MAX(0, never_sent_count - ?), updated_at = ? WHERE username = ?')
      .bind(newlySent, nowIstIso(), username).run();
  }
  return { updated, newly_sent: newlySent };
}

async function registerMessageEvents(db, items) {
  const nowIso = nowIstIso();
  const clean = [];
  const ids = [];
  for (const it of (items || []).slice(0, 250)) {
    const msgId = String(it.message_id || '').trim();
    const username = String(it.username || '').trim();
    const campaignId = String(it.campaign_id || '').trim();
    const phone = normalizeDigits(it.phone);
    if (!msgId || !username || !phone) continue;
    ids.push(msgId);
    clean.push({
      msgId, username, campaignId,
      templateName: String(it.template_name || '').slice(0, 200),
      phone,
      status: it.status === 'failed' ? 'failed' : 'sent',
      rank: it.status === 'failed' ? 4 : 1,
      sentAt: it.status === 'failed' ? '' : String(it.sent_at || nowIso),
      failedAt: it.status === 'failed' ? String(it.sent_at || nowIso) : '',
      error: String(it.error || '').slice(0, 200),
    });
  }
  if (!clean.length) return { registered: 0, reconciled: 0 };

  // Multi-row INSERT (8 rows * 11 params = 88 params < D1 100-param limit) in 1 single db.batch() subrequest!
  const insertStmts = [];
  for (let i = 0; i < clean.length; i += 8) {
    const sl = clean.slice(i, i + 8);
    const ph = sl.map(() => '(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').join(', ');
    const b = [];
    for (const r of sl) b.push(r.msgId, r.username, r.campaignId, r.templateName, r.phone, r.status, r.rank, r.sentAt, r.failedAt, r.error, nowIso);
    insertStmts.push(db.prepare(`
      INSERT OR IGNORE INTO message_events (message_id, username, campaign_id, template_name, phone, status, status_rank, sent_at, failed_at, error_message, updated_at)
      VALUES ${ph}
    `).bind(...b));
  }
  await db.batch(insertStmts);

  // Batched orphan reconciliation (1 SELECT per 80 IDs + 1 batch UPDATE/DELETE — replaces 100+ individual queries!)
  const acceptedIds = clean.filter((r) => r.status === 'sent').map((r) => r.msgId);
  const reconcileStmts = [];
  let reconciled = 0;
  for (let i = 0; i < acceptedIds.length; i += 80) {
    const sl = acceptedIds.slice(i, i + 80);
    const ph = sl.map(() => '?').join(',');
    const orphRes = await db.prepare(`
      SELECT message_id, status, event_ts, error_code, error_message
      FROM pending_orphan_statuses WHERE message_id IN (${ph})
    `).bind(...sl).all();
    for (const orph of orphRes.results || []) {
      const rank = STATUS_RANKS[orph.status] || 1;
      reconcileStmts.push(db.prepare(`
        UPDATE message_events
        SET status = ?, status_rank = ?,
            sent_at = CASE WHEN ? = 'sent' AND sent_at = '' THEN ? ELSE sent_at END,
            delivered_at = CASE WHEN ? = 'delivered' THEN ? ELSE delivered_at END,
            read_at = CASE WHEN ? = 'read' THEN ? ELSE read_at END,
            failed_at = CASE WHEN ? = 'failed' THEN ? ELSE failed_at END,
            error_code = COALESCE(NULLIF(?, ''), error_code),
            error_message = COALESCE(NULLIF(?, ''), error_message),
            updated_at = ?
        WHERE message_id = ? AND (? > status_rank OR (? = 'failed' AND status_rank < 3))
      `).bind(orph.status, rank, orph.status, orph.event_ts, orph.status, orph.event_ts, orph.status, orph.event_ts, orph.status, orph.event_ts, orph.error_code || '', orph.error_message || '', nowIso, orph.message_id, rank, orph.status));
      reconcileStmts.push(db.prepare('DELETE FROM pending_orphan_statuses WHERE message_id = ?').bind(orph.message_id));
      reconciled++;
      if (campaignId && (orph.status === 'delivered' || orph.status === 'read')) {
        const dInc = orph.status === 'delivered' || orph.status === 'read' ? 1 : 0;
        const rInc = orph.status === 'read' ? 1 : 0;
        try {
          await db.prepare('UPDATE campaign_jobs SET delivered_count = delivered_count + ?, read_count = read_count + ? WHERE id = ?')
            .bind(dInc, rInc, campaignId).run();
        } catch {}
      }
    }
  }
  if (reconcileStmts.length) await db.batch(reconcileStmts);
  return { registered: clean.length, reconciled };
}

async function finalizeJob(db, job, finalEvent, errorMsg = '', env = null) {
  const nowIso = nowIstIso();
  const totalCount = Number(job.total_count) || 0;
  const sentCount = Number(job.sent_count) || 0;
  const failedCount = Number(job.failed_count) || 0;
  const unsentCount = Math.max(0, totalCount - sentCount - failedCount);
  let refundCount = 0;
  let newBal = Number(job.remaining_balance) || 0;

  // Atomically claim refund eligibility BEFORE crediting balance (prevents double-refund races!)
  const toRefund = finalEvent === 'completed'
    ? Math.min(totalCount, failedCount)
    : Math.min(totalCount, Math.max(0, totalCount - sentCount));
  if (toRefund > 0) {
    const claim = await db.prepare('UPDATE campaign_jobs SET refund_processed = 1 WHERE id = ? AND refund_processed = 0')
      .bind(job.id).run();
    if (Number((claim && claim.meta && claim.meta.changes) || 0) === 1) {
      await db.prepare('UPDATE users SET message_balance = message_balance + ?, updated_at = ? WHERE username = ?')
        .bind(toRefund, nowIso, job.username).run();
      const u = await db.prepare('SELECT message_balance FROM users WHERE username = ?').bind(job.username).first();
      newBal = Number(u && u.message_balance) || 0;
      refundCount = toRefund;
    } else {
      const u = await db.prepare('SELECT message_balance FROM users WHERE username = ?').bind(job.username).first();
      if (u) newBal = Number(u.message_balance) || newBal;
    }
  }

  const finalPhase = Number(job.stopped_by_admin) === 1 ? 'stopped_by_admin' : finalEvent;
  const logsJson = addJobLogArray(
    job.logs_json,
    `Campaign ${finalPhase}: ${sentCount} accepted, ${failedCount} failed${unsentCount > 0 ? ` (${unsentCount} unsent)` : ''}${refundCount > 0 ? `, refunded ${refundCount} -> balance: ${newBal}.` : '.'}`,
    finalEvent === 'completed' ? 'info' : 'warning'
  );

  // Free temp image, R2 object & phone list immediately to keep D1 & R2 lean!
  if (job.r2_key && env) await deleteR2Safe(env, job.r2_key);
  await db.batch([
    db.prepare(`
      UPDATE campaign_jobs
      SET phase = ?, error = ?, refund_count = ?, refund_processed = 1, remaining_balance = ?,
          temp_image_b64 = '', r2_key = '', phones_json = '[]', finished_at = ?, updated_at = ?, logs_json = ?
      WHERE id = ?
    `).bind(finalPhase, String(errorMsg || '').slice(0, 400), refundCount, newBal, nowIso, nowIso, logsJson, job.id),
    db.prepare('DELETE FROM worker_queue WHERE campaign_id = ?').bind(job.id),
  ]);

  // Contact history is now updated incrementally per batch inside worker_progress/worker_complete & Cron
  // (avoids hitting Cloudflare Free's 50-subrequest limit on 20k-contact campaigns!).
  return { status: finalPhase, sent_count: sentCount, failed_count: failedCount, refund_count: refundCount, remaining_balance: newBal };
}

function emptyTemplateDefaults(defaultLang = 'en_US') {
  return {
    category: 'MARKETING',
    language: defaultLang || 'en_US',
    header_text: '',
    footer_text: '',
    call_button_text: '',
    call_phone: '',
    website_button_text: '',
    website_url: '',
    copy_code: '',
    qr_btn_1: '',
    qr_btn_2: '',
    qr_btn_3: '',
    saved: false,
  };
}

async function getUserTemplateDefaults(db, username, defaultLang = 'en_US') {
  try {
    const row = await db.prepare('SELECT * FROM user_template_defaults WHERE username = ?').bind(username).first();
    if (!row) return emptyTemplateDefaults(defaultLang);
    return {
      category: String(row.category || 'MARKETING').toUpperCase() === 'UTILITY' ? 'UTILITY' : 'MARKETING',
      language: String(row.language || defaultLang || 'en_US'),
      header_text: String(row.header_text || ''),
      footer_text: String(row.footer_text || ''),
      call_button_text: String(row.call_button_text || ''),
      call_phone: String(row.call_phone || ''),
      website_button_text: String(row.website_button_text || ''),
      website_url: String(row.website_url || ''),
      copy_code: String(row.copy_code || ''),
      qr_btn_1: String(row.qr_btn_1 || ''),
      qr_btn_2: String(row.qr_btn_2 || ''),
      qr_btn_3: String(row.qr_btn_3 || ''),
      updated_at: String(row.updated_at || ''),
      saved: true,
    };
  } catch (_) {
    // Graceful fallback if table hasn't been created yet
    return emptyTemplateDefaults(defaultLang);
  }
}

function serializeAdminUsers(rows) {
  return (rows || []).map((u) => {
    const ep = normalizeEnginePrefs(u);
    return {
      original_username: u.username,
      username: u.username,
      password: '', // Never expose password hashes; leaving blank keeps existing password
      account_type: u.account_type || 'user',
      account_status: u.account_status || 'enable',
      message_balance: Number(u.message_balance) || 0,
      engine_threshold: ep.threshold,
      engine_below: ep.below,
      engine_above: ep.above,
      show_engine_selector: Number(u.show_engine_selector) === 1 ? 1 : 0,
      rule_engine_enabled: Number(u.rule_engine_enabled) === 1 ? 1 : 0,
    };
  });
}

function validateReadOnlySql(rawSql) {
  const src = String(rawSql || '').trim();
  if (!src) return { ok: false, error: 'SQL query cannot be empty.' };
  if (src.length > 50000) return { ok: false, error: 'SQL query is too long.' };
  // Strip single/double quoted literals and comments before checking keywords & semicolons
  let stripped = src
    .replace(/--[^\n]*/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/'(?:''|[^'])*'/g, "''")
    .replace(/"(?:""|[^"])*"/g, '""')
    .trim();
  // Allow a single optional trailing semicolon
  stripped = stripped.replace(/;\s*$/, '').trim();
  if (stripped.includes(';')) return { ok: false, error: 'Multiple SQL statements are not allowed.' };
  if (!/^(SELECT|WITH)\b/i.test(stripped)) return { ok: false, error: 'Only read-only SELECT / WITH queries are allowed.' };
  const bad = stripped.match(RE_SQL_FORBIDDEN);
  if (bad) return { ok: false, error: `Forbidden SQL keyword: ${bad[1].toUpperCase()}` };
  return { ok: true, sql: src.replace(/;\s*$/, '').trim() };
}

async function verifyReHelperDevice(db, req) {
  const deviceId = String(req.device_id || '').trim();
  const key = String(req.helper_key || '').trim();
  if (!deviceId || !key) return { ok: false, revoked: true, message: 'Helper device_id and API key required.' };
  const dev = await db.prepare('SELECT * FROM re_helpers WHERE device_id = ?').bind(deviceId).first();
  if (!dev) return { ok: false, revoked: true, message: 'Helper device is not registered.' };
  if (dev.status !== 'approved' || !dev.api_key_hash) return { ok: false, revoked: true, message: `Helper access is ${dev.status}.` };
  const h = await sha256Hex(key);
  if (!constantTimeEqual(h, dev.api_key_hash)) return { ok: false, revoked: true, message: 'Invalid helper API key.' };
  return { ok: true, device: dev };
}

async function getReHelperSnapshot(db, username = null) {
  try {
    const res = username
      ? await db.prepare('SELECT device_id, username, label, hostname, os_info, db_name, status, pairing_code, last_heartbeat_ms, last_heartbeat_at, schema_json, requested_at, approved_by, approved_at, revoked_by, revoked_at, pending_api_key_enc, pending_key_exp_ms FROM re_helpers WHERE username = ? ORDER BY requested_at DESC LIMIT 50').bind(username).all()
      : await db.prepare('SELECT device_id, username, label, hostname, os_info, db_name, status, pairing_code, last_heartbeat_ms, last_heartbeat_at, schema_json, requested_at, approved_by, approved_at, revoked_by, revoked_at, pending_api_key_enc, pending_key_exp_ms FROM re_helpers ORDER BY requested_at DESC LIMIT 100').all();
    const list = res.results || [];
    const now = Date.now();
    const pending = [];
    const helpers = [];
    let onlineCount = 0;
    for (const s of list) {
      if (s.status === 'pending') {
        pending.push({
          device_id: s.device_id,
          username: s.username,
          label: s.label || s.hostname || s.device_id,
          hostname: s.hostname || '',
          os_info: s.os_info || '',
          db_name: s.db_name || '',
          pairing_code: s.pairing_code || '',
          requested_at: s.requested_at || '',
        });
        continue;
      }
      const lastMs = Number(s.last_heartbeat_ms) || 0;
      const ageMs = lastMs ? Math.max(0, now - lastMs) : Infinity;
      const online = s.status === 'approved' && ageMs <= RE_HELPER_ONLINE_MS;
      if (online) onlineCount++;
      let schema = null;
      if (s.schema_json) {
        try { schema = JSON.parse(s.schema_json); } catch {}
      }
      helpers.push({
        device_id: s.device_id,
        username: s.username,
        label: s.label || s.hostname || s.device_id,
        hostname: s.hostname || '',
        os_info: s.os_info || '',
        db_name: s.db_name || '',
        status: s.status || 'approved',
        online,
        key_pending_pickup: Boolean(s.pending_api_key_enc && Number(s.pending_key_exp_ms) > now),
        last_heartbeat_at: s.last_heartbeat_at || '',
        age_seconds: isFinite(ageMs) ? Math.floor(ageMs / 1000) : null,
        schema,
        approved_by: s.approved_by || '',
        approved_at: s.approved_at || '',
        revoked_by: s.revoked_by || '',
        revoked_at: s.revoked_at || '',
      });
    }
    helpers.sort((a, b) => (a.online !== b.online ? (a.online ? -1 : 1) : (a.age_seconds ?? 1e9) - (b.age_seconds ?? 1e9)));
    return {
      online: onlineCount > 0,
      online_count: onlineCount,
      pending_count: pending.length,
      approved_count: helpers.filter((h) => h.status === 'approved').length,
      pending_helpers: pending,
      helpers,
    };
  } catch (err) {
    console.error('re_helpers snapshot warn:', err);
    return { online: false, online_count: 0, pending_count: 0, approved_count: 0, pending_helpers: [], helpers: [] };
  }
}

function normalizeRePhone(raw) {
  const digits = String(raw || '').replace(/\D+/g, '');
  if (digits.length < 7) return '';
  return digits.length > 10 ? digits.slice(-10) : digits;
}

async function verifyWorkerDevice(db, req) {
  const deviceId = String(req.device_id || '').trim();
  const key = String(req.worker_key || '').trim();
  if (!deviceId || !key) return { ok: false, revoked: true, message: 'Worker device_id and API key required.' };
  const dev = await db.prepare('SELECT * FROM worker_devices WHERE device_id = ?').bind(deviceId).first();
  if (!dev) return { ok: false, revoked: true, message: 'Worker device is not enrolled.' };
  if (dev.status !== 'approved' || !dev.api_key_hash) return { ok: false, revoked: true, message: `Worker access is ${dev.status}.` };
  const h = await sha256Hex(key);
  if (!constantTimeEqual(h, dev.api_key_hash)) return { ok: false, revoked: true, message: 'Invalid worker API key.' };
  return { ok: true, device: dev };
}

/* =========================================================================
 * UNIFIED ACTION ROUTER (POST / — Drop-in replacement for Apps Script!)
 * ========================================================================= */

async function handleAction(req, env, origin) {
  const db = env.DB;
  const action = String(req.action || '').trim();

  // --- USER AUTH ---
  if (action === 'login') {
    const username = String(req.username || '').trim();
    const password = String(req.password || '');
    if (!username || !password) return apiErr('Username and password are required.');
    const user = await db.prepare('SELECT * FROM users WHERE username = ?').bind(username).first();
    if (!user || !(await verifyPassword(password, user.password_hash))) return apiErr('Invalid username or password.');
    if (user.account_status !== 'enable') return apiErr('Account is disabled. Contact your administrator.');
    const sessionToken = await createSession(db, user.username, user.account_type);
    const reportToken = await signReportToken(env, user.username, user.account_type);
    const jobState = await getUserJobState(db, user.username);
    return apiOk('Login successful', {
      session_token: sessionToken,
      report_token: reportToken,
      webhook_base_url: origin,
      user: {
        username: user.username,
        default_language: user.default_language || 'en_US',
        message_balance: Number(user.message_balance) || 0,
        engine_prefs: normalizeEnginePrefs(user),
        show_engine_selector: Number(user.show_engine_selector) === 1,
        rule_engine_enabled: Number(user.rule_engine_enabled) === 1,
        template_defaults: await getUserTemplateDefaults(db, user.username, user.default_language || 'en_US'),
      },
      active_job: jobState.active_job,
      last_job: jobState.last_job,
      worker_status: await getWorkerStatusSnapshot(db, env),
      features: { r2_media: Boolean(env.MEDIA_BUCKET) },
    });
  }

  if (action === 'me') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const reportToken = await signReportToken(env, auth.user.username, auth.user.account_type);
    const jobState = await getUserJobState(db, auth.user.username);
    return apiOk('Session active', {
      report_token: reportToken,
      webhook_base_url: origin,
      user: {
        username: auth.user.username,
        default_language: auth.user.default_language || 'en_US',
        message_balance: Number(auth.user.message_balance) || 0,
        engine_prefs: normalizeEnginePrefs(auth.user),
        show_engine_selector: Number(auth.user.show_engine_selector) === 1,
        rule_engine_enabled: Number(auth.user.rule_engine_enabled) === 1,
        template_defaults: await getUserTemplateDefaults(db, auth.user.username, auth.user.default_language || 'en_US'),
      },
      active_job: jobState.active_job,
      last_job: jobState.last_job,
      worker_status: await getWorkerStatusSnapshot(db, env),
      features: { r2_media: Boolean(env.MEDIA_BUCKET) },
    });
  }

  if (action === 'logout') {
    const raw = typeof req.session_token === 'string' ? req.session_token.trim() : '';
    if (raw) await db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256Hex(raw)).run();
    return apiOk('Signed out.');
  }

  if (action === 'get_template_defaults') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const defaults = await getUserTemplateDefaults(db, auth.user.username, auth.user.default_language || 'en_US');
    return apiOk('Template defaults loaded.', { defaults });
  }

  if (action === 'save_template_defaults') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const u = auth.user;
    if (req.delete === true) {
      await db.prepare('DELETE FROM user_template_defaults WHERE username = ?').bind(u.username).run();
      return apiOk('Template defaults deleted.', { defaults: emptyTemplateDefaults(u.default_language || 'en_US') });
    }
    const category = String(req.category || 'MARKETING').toUpperCase() === 'UTILITY' ? 'UTILITY' : 'MARKETING';
    const language = String(req.language || u.default_language || 'en_US').trim().slice(0, 20) || 'en_US';
    const headerText = String(req.header_text || '').trim();
    const footerText = String(req.footer_text || '').trim();
    const callButtonText = String(req.call_button_text || '').trim();
    const callPhone = String(req.call_phone || '').trim();
    const websiteButtonText = String(req.website_button_text || '').trim();
    const websiteUrl = String(req.website_url || '').trim();
    const copyCode = String(req.copy_code || '').trim();
    const qr1 = String(req.qr_btn_1 || '').trim();
    const qr2 = String(req.qr_btn_2 || '').trim();
    const qr3 = String(req.qr_btn_3 || '').trim();

    if (headerText.length > 60 || /[\r\n]/.test(headerText) || headerText.includes('{{') || headerText.includes('}}')) {
      return apiErr('Default header text must be a single line, ≤ 60 chars, with no {{...}} variables.');
    }
    if (footerText.length > 60 || /[\r\n]/.test(footerText) || footerText.includes('{{') || footerText.includes('}}')) {
      return apiErr('Default footer text must be a single line, ≤ 60 chars, with no {{...}} variables.');
    }
    if (callButtonText.length > 25) return apiErr('Call button label must be 25 characters or fewer.');
    if (callPhone && !/^\+\d+$/.test(callPhone)) return apiErr('Call phone number must be international format, e.g. +919876543210.');
    if (websiteButtonText.length > 25) return apiErr('Website button label must be 25 characters or fewer.');
    if (websiteUrl && !websiteUrl.startsWith('https://')) return apiErr('Website URL must start with https://.');
    if (copyCode.length > 15) return apiErr('Copy offer code must be 15 characters or fewer.');
    for (const q of [qr1, qr2, qr3]) {
      if (q.length > 25) return apiErr(`Quick reply button "${q}" must be 25 characters or fewer.`);
    }

    const nowIso = nowIstIso();
    await db.prepare(`
      INSERT INTO user_template_defaults (
        username, category, language, header_text, footer_text,
        call_button_text, call_phone, website_button_text, website_url,
        copy_code, qr_btn_1, qr_btn_2, qr_btn_3, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(username) DO UPDATE SET
        category = excluded.category, language = excluded.language,
        header_text = excluded.header_text, footer_text = excluded.footer_text,
        call_button_text = excluded.call_button_text, call_phone = excluded.call_phone,
        website_button_text = excluded.website_button_text, website_url = excluded.website_url,
        copy_code = excluded.copy_code, qr_btn_1 = excluded.qr_btn_1,
        qr_btn_2 = excluded.qr_btn_2, qr_btn_3 = excluded.qr_btn_3,
        updated_at = excluded.updated_at
    `).bind(
      u.username, category, language, headerText, footerText,
      callButtonText, callPhone, websiteButtonText, websiteUrl,
      copyCode, qr1, qr2, qr3, nowIso
    ).run();
    const saved = await getUserTemplateDefaults(db, u.username, u.default_language || 'en_US');
    return apiOk('Template defaults saved.', { defaults: saved });
  }

  // --- CAMPAIGN STUDIO ---
  if (action === 'validate_connection') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const u = auth.user;
    const token = await decryptSecret(env, u.access_token_enc);
    const wabaRes = await metaFetchJson('GET', graphUrl(u.graph_version, `${u.waba_id}?fields=name`), token);
    if (!wabaRes.ok) return apiErr(wabaRes.error);
    const phoneRes = await metaFetchJson('GET', graphUrl(u.graph_version, `${u.phone_number_id}?fields=display_phone_number,quality_rating,verified_name`), token);
    if (!phoneRes.ok) return apiErr(phoneRes.error);
    return apiOk('Connection valid', {
      status: 'connected',
      waba_name: wabaRes.data.name || '—',
      display_phone_number: phoneRes.data.display_phone_number || '—',
      verified_name: phoneRes.data.verified_name || '—',
      quality_rating: phoneRes.data.quality_rating || '—',
    });
  }

  if (action === 'list_templates') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const u = auth.user;
    const ownedRes = await db.prepare('SELECT template_name FROM user_templates WHERE username = ?').bind(u.username).all();
    const owned = new Set((ownedRes.results || []).map((r) => r.template_name));
    const token = await decryptSecret(env, u.access_token_enc);
    const metaRes = await metaFetchJson('GET', graphUrl(u.graph_version, `${u.waba_id}/message_templates?fields=id,name,status,language,category,rejected_reason,components&limit=200`), token);
    if (!metaRes.ok) return apiErr(metaRes.error);
    const prefix = `${u.username.toLowerCase()}_`;
    const templates = (metaRes.data.data || []).filter((t) => owned.has(t.name) || String(t.name || '').toLowerCase().startsWith(prefix));
    return apiOk(`Loaded ${templates.length} template(s).`, { templates });
  }

  if (action === 'delete_template') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const u = auth.user;
    const name = String(req.template_name || '').trim();
    if (!name) return apiErr('Template name is required.');
    const own = await db.prepare('SELECT 1 AS ok FROM user_templates WHERE username = ? AND template_name = ?').bind(u.username, name).first();
    if (!own && !name.toLowerCase().startsWith(`${u.username.toLowerCase()}_`)) {
      return apiErr('You can only delete templates belonging to your own account.');
    }
    const token = await decryptSecret(env, u.access_token_enc);
    const delRes = await metaFetchJson('DELETE', graphUrl(u.graph_version, `${u.waba_id}/message_templates?name=${encodeURIComponent(name)}`), token);
    if (!delRes.ok) return apiErr(`Meta delete failed: ${delRes.error}`);
    await db.prepare('DELETE FROM user_templates WHERE username = ? AND template_name = ?').bind(u.username, name).run();
    return apiOk(`Deleted template "${name}".`);
  }

  if (action === 'send_test_message') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const u = auth.user;
    const templateName = String(req.template_name || '').trim();
    const language = String(req.language || u.default_language || 'en_US').trim() || 'en_US';
    const testPhone = normalizePhoneStrict(req.test_phone);
    if (!templateName) return apiErr('Select an approved template first.');
    if (!testPhone) return apiErr('Enter a valid international phone number (digits only, e.g. 919876543210).');
    const own = await db.prepare('SELECT 1 AS ok FROM user_templates WHERE username = ? AND template_name = ?').bind(u.username, templateName).first();
    if (!own && !templateName.toLowerCase().startsWith(`${u.username.toLowerCase()}_`)) {
      return apiErr('You can only test templates belonging to your own account.');
    }
    const token = await decryptSecret(env, u.access_token_enc);
    // Check Meta template definition BEFORE uploading media (skips wasted uploads & catches missing files early!)
    const tplDef = await fetchTemplateMetaDef(u.graph_version, u.waba_id, token, templateName);
    const needsMedia = tplDef.ok && ['IMAGE', 'VIDEO', 'DOCUMENT'].includes(tplDef.headerFormat);
    let mediaId = '', headerType = 'NONE', filename = '';
    let b64 = String(req.image_base64 || '').trim();
    if (needsMedia) {
      if (!b64) {
        return apiErr(`This template has a ${tplDef.headerFormat} header. Attach the ${tplDef.headerFormat.toLowerCase()} file in Campaign Studio (Existing template mode) and click Send Test.`);
      }
      if (b64.startsWith('data:') && b64.includes(',')) b64 = b64.split(',')[1];
      const bytes = base64ToBytes(b64);
      const fc = validateHeaderFileBytes(bytes, req.image_filename);
      if (!fc.ok) return apiErr(fc.error);
      const up = await uploadMediaBytes(u.graph_version, u.phone_number_id, token, bytes, fc.contentType, fc.filename);
      if (!up.ok) return apiErr(`Test media upload failed: ${up.error}`);
      mediaId = up.media_id; headerType = fc.headerType; filename = fc.filename;
    }

    const campaignId = randomHex(5);
    const nowIso = nowIstIso();
    const balBeforeRow = await db.prepare('SELECT message_balance FROM users WHERE username = ?').bind(u.username).first();
    const startBal = Number(balBeforeRow && balBeforeRow.message_balance) || 0;
    const ded = await db.prepare('UPDATE users SET message_balance = message_balance - 1, updated_at = ? WHERE username = ? AND message_balance >= 1')
      .bind(nowIso, u.username).run();
    if (!Number(ded && ded.meta && ded.meta.changes)) return apiErr('Insufficient message balance (need 1 credit for test send).');
    const newBal = Math.max(0, startBal - 1);

    const tplObj = { name: templateName, language: { code: language } };
    const comps = [
      ...buildTemplateHeaderSendComponent(headerType, mediaId, filename),
      ...buildTemplateButtonSendComponents(tplDef.ok ? tplDef.components : [], req.copy_code || ''),
    ];
    if (comps.length) tplObj.components = comps;
    const sendRes = await metaFetchJson('POST', graphUrl(u.graph_version, `${u.phone_number_id}/messages`), token, {
      messaging_product: 'whatsapp', recipient_type: 'individual', to: testPhone, type: 'template', template: tplObj,
    });
    if (!sendRes.ok) {
      await db.prepare('UPDATE users SET message_balance = message_balance + 1, updated_at = ? WHERE username = ?').bind(nowIso, u.username).run();
      const errMsg = String(sendRes.error || 'Test send failed').slice(0, 400);
      await db.batch([
        db.prepare(`
          INSERT INTO campaign_jobs (
            id, username, phase, executor, mode, template_name, approval_status, language,
            header_type, source, filter_summary, total_count, next_index, sent_count, failed_count,
            refund_count, refund_processed, starting_balance, remaining_balance,
            started_at, updated_at, finished_at, error, logs_json
          ) VALUES (?, ?, 'error', 'webapp', 'existing', ?, 'APPROVED', ?, ?, 'test_send', ?, 1, 1, 0, 1, 1, 1, ?, ?, ?, ?, ?, ?, ?)
        `).bind(
          campaignId, u.username, templateName, language,
          headerType !== 'NONE' ? headerType : (tplDef.ok ? tplDef.headerFormat : 'NONE'),
          `Test send to ${testPhone}`, startBal, startBal,
          nowIso, nowIso, nowIso, errMsg,
          JSON.stringify([{ time: nowIso, level: 'error', message: `Test send to ${testPhone} failed (${errMsg}). Refunded 1 credit.` }])
        ),
      ]);
      await registerMessageEvents(db, [{
        message_id: `fail_${campaignId}_${testPhone}`, username: u.username, campaign_id: campaignId,
        template_name: templateName, phone: testPhone, status: 'failed', sent_at: nowIso, error: errMsg,
      }]);
      return apiErr(`Test send failed (1 credit refunded): ${sendRes.error}`);
    }
    const msgId = (sendRes.data.messages && sendRes.data.messages[0] && sendRes.data.messages[0].id) || '';
    await db.prepare(`
      INSERT INTO campaign_jobs (
        id, username, phase, executor, mode, template_name, approval_status, language,
        header_type, source, filter_summary, total_count, next_index, sent_count, failed_count,
        refund_count, refund_processed, starting_balance, remaining_balance,
        started_at, updated_at, finished_at, logs_json
      ) VALUES (?, ?, 'completed', 'webapp', 'existing', ?, 'APPROVED', ?, ?, 'test_send', ?, 1, 1, 1, 0, 0, 1, ?, ?, ?, ?, ?, ?)
    `).bind(
      campaignId, u.username, templateName, language,
      headerType !== 'NONE' ? headerType : (tplDef.ok ? tplDef.headerFormat : 'NONE'),
      `Test send to ${testPhone}`, startBal, newBal,
      nowIso, nowIso, nowIso,
      JSON.stringify([{ time: nowIso, level: 'info', message: `Test message sent to ${testPhone} (deducted 1 credit -> balance: ${newBal}).` }])
    ).run();
    if (msgId) {
      await registerMessageEvents(db, [{
        message_id: msgId, username: u.username, campaign_id: campaignId,
        template_name: templateName, phone: testPhone, status: 'sent', sent_at: nowIso,
      }]);
    }
    const balRow = await db.prepare('SELECT message_balance FROM users WHERE username = ?').bind(u.username).first();
    return apiOk(`Test message sent to ${testPhone}!`, { campaign_id: campaignId, message_id: msgId, message_balance: Number(balRow && balRow.message_balance) || newBal });
  }

  if (action === 'submit_and_test_template') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const u = auth.user;
    const testPhone = normalizePhoneStrict(req.test_phone);
    if (!testPhone) return apiErr('Enter a valid international test phone number (e.g. 919876543210).');

    const active = await db.prepare("SELECT id FROM campaign_jobs WHERE username = ? AND phase IN ('awaiting_approval','scheduled','sending','uploading_image') LIMIT 1")
      .bind(u.username).first();
    if (active) return apiErr(`You already have an active job (${active.id}). Wait for it to finish or cancel it first.`);

    const language = String(req.language || u.default_language || 'en_US').trim() || 'en_US';
    const category = String(req.category || 'MARKETING').toUpperCase() === 'UTILITY' ? 'UTILITY' : 'MARKETING';
    const headerText = String(req.header_text || '').trim();
    const messageText = String(req.message_text || '').trim();
    const footerText = String(req.footer_text || '').trim();
    const rawTplSuffix = String(req.template_prefix || '').trim();
    const callPhone = String(req.call_phone || '').trim();
    const callButtonText = String(req.call_button_text || '').trim();
    const websiteUrl = String(req.website_url || '').trim();
    const websiteButtonText = String(req.website_button_text || '').trim();
    const copyCode = String(req.copy_code || '').trim();
    const quickReplies = (Array.isArray(req.quick_replies) ? req.quick_replies : []).map((q) => String(q || '').trim()).filter(Boolean).slice(0, 3);

    const sanitizedTplName = rawTplSuffix.toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '');
    if (!sanitizedTplName) return apiErr('Template name is required.');
    if (!messageText || messageText.length > 1024) return apiErr('Body message must be 1–1024 characters.');
    if (messageText.includes('{{') || messageText.includes('}}')) return apiErr('Remove {{...}} placeholders from body; use static template text.');
    if (headerText && (headerText.length > 60 || /[\r\n]/.test(headerText) || headerText.includes('{{') || headerText.includes('}}'))) {
      return apiErr('Header text must be a single line, ≤ 60 chars, with no {{...}} variables.');
    }
    if (footerText && (footerText.length > 60 || /[\r\n]/.test(footerText) || footerText.includes('{{') || footerText.includes('}}'))) {
      return apiErr('Footer text must be a single line, ≤ 60 chars, with no {{...}} variables.');
    }
    if (callPhone && !/^\+\d+$/.test(callPhone)) return apiErr('Call phone number must be international format, e.g. +919876543210.');
    if (callPhone && (!callButtonText || callButtonText.length > 25)) return apiErr('Enter a Call button label (max 25 chars).');
    if (websiteUrl && !websiteUrl.startsWith('https://')) return apiErr('Website URL must start with https://.');
    if (websiteUrl && (!websiteButtonText || websiteButtonText.length > 25)) return apiErr('Enter a Website button label (max 25 chars).');
    if (copyCode && copyCode.length > 15) return apiErr('Copy offer code must be 15 characters or fewer.');
    for (const qr of quickReplies) if (qr.length > 25) return apiErr(`Quick reply "${qr}" must be 25 chars or fewer.`);

    let b64 = String(req.image_base64 || '').trim();
    let r2Key = String(req.media_r2_key || '').trim();
    let imgBytes = null;
    let headerMeta = { headerType: 'NONE', contentType: '', filename: '' };
    if (r2Key && env.MEDIA_BUCKET) {
      if (!r2Key.startsWith(`temp_headers/${u.username}/`)) return apiErr('Invalid media upload reference.');
      const obj = await env.MEDIA_BUCKET.get(r2Key);
      if (!obj) return apiErr('Uploaded header file expired. Please re-upload.');
      imgBytes = new Uint8Array(await obj.arrayBuffer());
      const fc = validateHeaderFileBytes(imgBytes, req.image_filename || obj.customMetadata?.filename || 'header', 16 * 1024 * 1024);
      if (!fc.ok) return apiErr(fc.error);
      headerMeta = fc; b64 = '';
    } else if (b64) {
      if (b64.startsWith('data:') && b64.includes(',')) b64 = b64.split(',')[1];
      imgBytes = base64ToBytes(b64);
      const fc = validateHeaderFileBytes(imgBytes, req.image_filename);
      if (!fc.ok) return apiErr(fc.error);
      headerMeta = fc; r2Key = '';
    } else if (headerText) {
      headerMeta = { headerType: 'TEXT', contentType: '', filename: '' };
    }

    const freshUser = await db.prepare('SELECT message_balance FROM users WHERE username = ?').bind(u.username).first();
    const currentBal = Number(freshUser && freshUser.message_balance) || 0;
    if (currentBal < 1) return apiErr('Insufficient message balance (need 1 credit for test send).', { current_balance: currentBal, insufficient_balance: true });
    const ded = await db.prepare('UPDATE users SET message_balance = message_balance - 1, updated_at = ? WHERE username = ? AND message_balance >= 1')
      .bind(nowIstIso(), u.username).run();
    if (!Number(ded && ded.meta && ded.meta.changes)) return apiErr('Insufficient message balance.');
    const newBal = currentBal - 1;

    const campaignId = randomHex(5);
    const nowIso = nowIstIso();
    const token = await decryptSecret(env, u.access_token_enc);
    const components = [];
    if (headerMeta.headerType === 'TEXT' && headerText) {
      components.push({ type: 'HEADER', format: 'TEXT', text: headerText });
    } else if (headerMeta.headerType !== 'NONE' && imgBytes) {
      const hRes = await uploadTemplateHeaderHandle(u.graph_version, u.meta_app_id, token, imgBytes, headerMeta.contentType, headerMeta.filename);
      if (!hRes.ok) {
        await db.prepare('UPDATE users SET message_balance = message_balance + 1 WHERE username = ?').bind(u.username).run();
        return apiErr(`Template header upload failed: ${hRes.error}`, { current_balance: currentBal });
      }
      components.push({ type: 'HEADER', format: headerMeta.headerType, example: { header_handle: [hRes.handle] } });
    }
    const templateName = buildLockedTemplateName(u.username, rawTplSuffix);
    components.push({ type: 'BODY', text: messageText });
    if (footerText) components.push({ type: 'FOOTER', text: footerText });
    const tplButtons = [];
    for (const qr of quickReplies) tplButtons.push({ type: 'QUICK_REPLY', text: qr });
    if (callPhone) tplButtons.push({ type: 'PHONE_NUMBER', text: callButtonText, phone_number: callPhone });
    if (websiteUrl) {
      let buttonUrl = websiteUrl;
      const baseOrigin = origin.replace(/\/+$/, '');
      if (!websiteUrl.startsWith(`${baseOrigin}/go/`)) {
        await db.prepare(`INSERT INTO campaign_links (code, username, campaign_id, template_name, target_url, click_count, created_at) VALUES (?, ?, ?, ?, ?, 0, ?) ON CONFLICT(code) DO UPDATE SET target_url = excluded.target_url, template_name = excluded.template_name`)
          .bind(`c_${campaignId}`, u.username, campaignId, templateName, websiteUrl, nowIso).run();
        buttonUrl = `${baseOrigin}/go/c_${campaignId}`;
      }
      tplButtons.push({ type: 'URL', text: websiteButtonText, url: buttonUrl });
    }
    if (copyCode) tplButtons.push({ type: 'COPY_CODE', example: copyCode });
    if (tplButtons.length) components.push({ type: 'BUTTONS', buttons: tplButtons });

    const tplRes = await metaFetchJson('POST', graphUrl(u.graph_version, `${u.waba_id}/message_templates`), token, {
      name: templateName, language, category, components,
    });
    if (!tplRes.ok) {
      await db.prepare('UPDATE users SET message_balance = message_balance + 1 WHERE username = ?').bind(u.username).run();
      await db.prepare('DELETE FROM campaign_links WHERE code = ?').bind(`c_${campaignId}`).run();
      return apiErr(`Template submission failed: ${tplRes.error}`, { current_balance: currentBal });
    }
    const templateId = String(tplRes.data.id || '');
    const approvalStatus = String(tplRes.data.status || 'PENDING').toUpperCase();
    await db.prepare('INSERT OR IGNORE INTO user_templates (username, template_name, template_id, created_at) VALUES (?, ?, ?, ?)')
      .bind(u.username, templateName, templateId, nowIso).run();

    const logsJson = JSON.stringify([
      { time: nowIso, level: 'info', message: `Submitted "${templateName}" for Meta approval & queued 1 test send to ${testPhone}.` },
    ]);
    await db.prepare(`
      INSERT INTO campaign_jobs (
        id, username, phase, executor, mode, template_name, template_id, approval_status, language,
        header_type, r2_key, image_filename, image_content_type, temp_image_b64, phones_json,
        source, seq_ranges, seq_start, seq_end, filter_summary,
        total_count, starting_balance, remaining_balance,
        scheduled_at, scheduled_at_ms, started_at, updated_at, deadline_ms, logs_json
      ) VALUES (?, ?, 'awaiting_approval', 'webapp', 'new', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'test_send', '', 0, 0, ?, 1, ?, ?, '', 0, ?, ?, ?, ?)
    `).bind(
      campaignId, u.username, templateName, templateId, approvalStatus, language,
      headerMeta.headerType, r2Key, headerMeta.filename, headerMeta.contentType, b64, JSON.stringify([testPhone]),
      `Test send to ${testPhone}`, currentBal, newBal,
      nowIso, nowIso, Date.now() + APPROVAL_TIMEOUT_MS, logsJson
    ).run();

    const jobState = await getUserJobState(db, u.username);
    return apiOk(`Template "${templateName}" submitted! Test message will be sent ONLY to ${testPhone} once approved.`, {
      template_name: templateName,
      language,
      campaign_id: campaignId,
      message_balance: newBal,
      active_job: jobState.active_job,
    });
  }

  if (action === 'get_retry_candidates') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const cid = String(req.campaign_id || '').trim();
    if (!cid) return apiErr('campaign_id required.');
    const job = await db.prepare('SELECT id, template_name, language FROM campaign_jobs WHERE id = ? AND username = ?').bind(cid, auth.user.username).first();
    if (!job) return apiErr('Campaign not found.');
    const failedRes = await db.prepare("SELECT DISTINCT phone FROM message_events WHERE username = ? AND campaign_id = ? AND status = 'failed' LIMIT 5000").bind(auth.user.username, cid).all();
    const supRes = await db.prepare('SELECT phone FROM suppressions WHERE username = ?').bind(auth.user.username).all();
    const supSet = new Set((supRes.results || []).map((r) => r.phone));
    const retryPhones = [];
    let skipped = 0;
    for (const r of failedRes.results || []) {
      const p = normalizePhoneStrict(r.phone);
      if (!p) continue;
      if (supSet.has(p)) { skipped++; continue; }
      retryPhones.push(p);
    }
    return apiOk(`Found ${retryPhones.length} eligible failed recipient(s).`, {
      campaign_id: cid, template_name: job.template_name || '', language: job.language || 'en_US',
      retry_phones: retryPhones, skipped_suppressed: skipped,
    });
  }

  if (action === 'start_campaign') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const u = auth.user;
    if (!req.confirm_opt_in) return apiErr('Please confirm all recipients opted in to WhatsApp marketing messages.');

    const rawPhones = Array.isArray(req.phones) ? req.phones : [];
    const validatedPhones = [];
    for (const p of rawPhones) {
      const cleaned = normalizePhoneStrict(p);
      if (!cleaned) return apiErr(`Invalid international phone number: ${p}`);
      validatedPhones.push(cleaned);
    }
    if (!validatedPhones.length) return apiErr('Confirm at least one valid phone number.');

    // Auto-skip STOP opt-outs & permanently undeliverable numbers BEFORE balance deduction!
    let skippedSuppressed = 0;
    let phones = validatedPhones;
    try {
      const supRes = await db.prepare('SELECT phone FROM suppressions WHERE username = ?').bind(u.username).all();
      const supSet = new Set((supRes.results || []).map((r) => r.phone));
      if (supSet.size > 0) {
        phones = validatedPhones.filter((p) => {
          if (supSet.has(p)) { skippedSuppressed++; return false; }
          return true;
        });
      }
    } catch (err) {
      console.error('Suppression check warn:', err);
    }
    if (!phones.length) {
      return apiErr(`All ${skippedSuppressed} recipient(s) are on your suppression list (STOP opt-out or undeliverable). No balance was deducted.`);
    }

    const active = await db.prepare("SELECT id FROM campaign_jobs WHERE username = ? AND phase IN ('awaiting_approval','scheduled','sending','uploading_image') LIMIT 1")
      .bind(u.username).first();
    if (active) return apiErr(`You already have an active or scheduled campaign (${active.id}). Wait for it to finish or cancel it first.`);

    const schedCheck = parseIstDateTimeLocal(req.scheduled_at_ist);
    if (!schedCheck.ok) return apiErr(schedCheck.error);
    const scheduledAt = schedCheck.iso;
    const scheduledAtMs = schedCheck.ms;

    const mode = String(req.mode || 'new').toLowerCase() === 'existing' ? 'existing' : 'new';
    const language = String(req.language || u.default_language || 'en_US').trim() || 'en_US';
    const category = String(req.category || 'MARKETING').toUpperCase() === 'UTILITY' ? 'UTILITY' : 'MARKETING';
    let templateName = mode === 'existing' ? String(req.template_name || '').trim() : '';
    const headerText = String(req.header_text || '').trim();
    const messageText = String(req.message_text || '').trim();
    const footerText = String(req.footer_text || '').trim();
    const rawTplSuffix = String(req.template_prefix || '').trim();
    const callPhone = String(req.call_phone || '').trim();
    const callButtonText = String(req.call_button_text || '').trim();
    const websiteUrl = String(req.website_url || '').trim();
    const websiteButtonText = String(req.website_button_text || '').trim();
    const copyCode = String(req.copy_code || '').trim();
    const rawQuickReplies = Array.isArray(req.quick_replies) ? req.quick_replies : [];
    const quickReplies = rawQuickReplies.map((q) => String(q || '').trim()).filter(Boolean).slice(0, 3);

    if (mode !== 'existing') {
      const sanitizedTplName = rawTplSuffix.toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '');
      if (!sanitizedTplName) return apiErr('Template name is required when creating a new template.');
      if (!messageText || messageText.length > 1024) return apiErr('Body message must be 1–1024 characters (required by Meta).');
      if (messageText.includes('{{') || messageText.includes('}}')) return apiErr('Remove {{...}} placeholders from body; use static template text.');
      if (headerText) {
        if (headerText.length > 60) return apiErr('Header text must be 60 characters or fewer.');
        if (/[\r\n]/.test(headerText) || headerText.includes('{{') || headerText.includes('}}')) return apiErr('Header text must be a single line with no {{...}} variables.');
      }
      if (footerText) {
        if (footerText.length > 60) return apiErr('Footer text must be 60 characters or fewer.');
        if (/[\r\n]/.test(footerText) || footerText.includes('{{') || footerText.includes('}}')) return apiErr('Footer text must be a single line with no {{...}} variables.');
      }
      if (callPhone && !/^\+\d+$/.test(callPhone)) return apiErr('Call phone number must be international format, e.g. +919876543210.');
      if (callPhone && !callButtonText) return apiErr('Enter a Call button label for the phone number.');
      if (callPhone && callButtonText.length > 25) return apiErr('Call button label must be 25 characters or fewer.');
      if (websiteUrl && !websiteUrl.startsWith('https://')) return apiErr('Website URL must start with https://.');
      if (websiteUrl && !websiteButtonText) return apiErr('Enter a Website button label for the URL.');
      if (websiteUrl && websiteButtonText.length > 25) return apiErr('Website button label must be 25 characters or fewer.');
      if (copyCode && copyCode.length > 15) return apiErr('Coupon / offer code must be 15 characters or fewer.');
      for (const qr of quickReplies) {
        if (qr.length > 25) return apiErr(`Quick reply button "${qr}" must be 25 characters or fewer.`);
      }
    } else if (!templateName) {
      return apiErr('Select or enter an existing approved template name.');
    } else {
      const own = await db.prepare('SELECT 1 AS ok FROM user_templates WHERE username = ? AND template_name = ?').bind(u.username, templateName).first();
      if (!own && !templateName.toLowerCase().startsWith(`${u.username.toLowerCase()}_`)) {
        return apiErr('You can only use templates created by your own account.');
      }
      // Pre-check whether existing approved template requires a media header before deducting balance!
      const preTok = await decryptSecret(env, u.access_token_enc);
      const preDef = await fetchTemplateMetaDef(u.graph_version, u.waba_id, preTok, templateName);
      if (preDef.ok && ['IMAGE', 'VIDEO', 'DOCUMENT'].includes(preDef.headerFormat) && !String(req.image_base64 || '').trim() && !String(req.media_r2_key || '').trim()) {
        return apiErr(`This template has a ${preDef.headerFormat} header. Please attach the ${preDef.headerFormat.toLowerCase()} file in Step 1 before submitting.`);
      }
    }

    let b64 = String(req.image_base64 || '').trim();
    let r2Key = String(req.media_r2_key || '').trim();
    let imgBytes = null;
    let headerMeta = { headerType: 'NONE', contentType: '', filename: '' };
    if (r2Key && env.MEDIA_BUCKET) {
      if (!r2Key.startsWith(`temp_headers/${u.username}/`)) return apiErr('Invalid media upload reference.');
      const obj = await env.MEDIA_BUCKET.get(r2Key);
      if (!obj) return apiErr('Uploaded header file not found or expired. Please re-upload.');
      imgBytes = new Uint8Array(await obj.arrayBuffer());
      const maxSz = 16 * 1024 * 1024;
      const fileCheck = validateHeaderFileBytes(imgBytes, req.image_filename || (obj.customMetadata && obj.customMetadata.filename) || 'header', maxSz);
      if (!fileCheck.ok) return apiErr(fileCheck.error);
      if (fileCheck.headerType === 'IMAGE' && imgBytes.length > 5 * 1024 * 1024) return apiErr('Meta image headers must be 5 MB or smaller.');
      headerMeta = fileCheck;
      b64 = ''; // Keep D1 row tiny — bytes stay in R2!
    } else if (b64) {
      if (b64.startsWith('data:') && b64.includes(',')) b64 = b64.split(',')[1];
      imgBytes = base64ToBytes(b64);
      const fileCheck = validateHeaderFileBytes(imgBytes, req.image_filename);
      if (!fileCheck.ok) return apiErr(fileCheck.error);
      headerMeta = fileCheck;
      r2Key = '';
    } else if (headerText && mode !== 'existing') {
      headerMeta = { headerType: 'TEXT', contentType: '', filename: '' };
    }

    const requestedExec = String(req.executor || 'auto').toLowerCase();
    const workerSnap = await getWorkerStatusSnapshot(db, env);
    let resolvedExecutor = 'webapp';
    if (requestedExec === 'worker') {
      if (!workerSnap.online) return apiErr('Local worker is currently offline. Please switch to Cloud Turbo or Cloud Background.', { worker_status: workerSnap });
      resolvedExecutor = 'worker';
    } else if (requestedExec === 'github') {
      if (!workerSnap.cloud_turbo_available) return apiErr('Cloud Turbo is not configured yet.', { worker_status: workerSnap });
      resolvedExecutor = 'github';
    } else if (requestedExec === 'auto') {
      resolvedExecutor = resolvePreferredEngine(u, phones.length, workerSnap);
    }

    // Atomic balance check & immediate deduction
    const freshUser = await db.prepare('SELECT message_balance FROM users WHERE username = ?').bind(u.username).first();
    const currentBal = Number(freshUser && freshUser.message_balance) || 0;
    if (currentBal < phones.length) {
      return apiErr(`Insufficient message balance: ${currentBal} remaining, need ${phones.length}.`, { current_balance: currentBal, insufficient_balance: true });
    }
    const ded = await db.prepare('UPDATE users SET message_balance = message_balance - ?, updated_at = ? WHERE username = ? AND message_balance >= ?')
      .bind(phones.length, nowIstIso(), u.username, phones.length).run();
    if (!Number(ded && ded.meta && ded.meta.changes)) {
      return apiErr('Insufficient message balance.', { current_balance: currentBal, insufficient_balance: true });
    }
    const newBal = currentBal - phones.length;

    const campaignId = randomHex(5);
    const nowIso = nowIstIso();
    const token = await decryptSecret(env, u.access_token_enc);
    let templateId = '';
    let approvalStatus = 'CHECKING';

    if (mode !== 'existing') {
      const components = [];
      if (headerMeta.headerType === 'TEXT' && headerText) {
        components.push({ type: 'HEADER', format: 'TEXT', text: headerText });
      } else if (headerMeta.headerType !== 'NONE' && imgBytes) {
        const hRes = await uploadTemplateHeaderHandle(u.graph_version, u.meta_app_id, token, imgBytes, headerMeta.contentType, headerMeta.filename);
        if (!hRes.ok) {
          await db.prepare('UPDATE users SET message_balance = message_balance + ? WHERE username = ?').bind(phones.length, u.username).run();
          return apiErr(`Template header file upload failed: ${hRes.error}`, { current_balance: currentBal });
        }
        components.push({ type: 'HEADER', format: headerMeta.headerType, example: { header_handle: [hRes.handle] } });
      }
      templateName = buildLockedTemplateName(u.username, req.template_prefix);
      components.push({ type: 'BODY', text: messageText });
      if (footerText) {
        components.push({ type: 'FOOTER', text: footerText });
      }
      // Build optional buttons (Quick Replies grouped first per Meta best practice)
      const tplButtons = [];
      for (const qr of quickReplies) {
        tplButtons.push({ type: 'QUICK_REPLY', text: qr });
      }
      if (callPhone) {
        tplButtons.push({ type: 'PHONE_NUMBER', text: callButtonText, phone_number: callPhone });
      }
      if (websiteUrl) {
        let buttonUrl = websiteUrl;
        const baseOrigin = origin.replace(/\/+$/, '');
        if (!websiteUrl.startsWith(`${baseOrigin}/go/`)) {
          await db.prepare(`
            INSERT INTO campaign_links (code, username, campaign_id, template_name, target_url, click_count, created_at)
            VALUES (?, ?, ?, ?, ?, 0, ?)
            ON CONFLICT(code) DO UPDATE SET target_url = excluded.target_url, template_name = excluded.template_name
          `).bind(`c_${campaignId}`, u.username, campaignId, templateName, websiteUrl, nowIso).run();
          buttonUrl = `${baseOrigin}/go/c_${campaignId}`;
        }
        tplButtons.push({ type: 'URL', text: websiteButtonText, url: buttonUrl });
      }
      if (copyCode) {
        tplButtons.push({ type: 'COPY_CODE', example: copyCode });
      }
      if (tplButtons.length > 0) {
        components.push({ type: 'BUTTONS', buttons: tplButtons });
      }
      const tplRes = await metaFetchJson('POST', graphUrl(u.graph_version, `${u.waba_id}/message_templates`), token, {
        name: templateName,
        language,
        category,
        components,
      });
      if (!tplRes.ok) {
        await db.prepare('UPDATE users SET message_balance = message_balance + ? WHERE username = ?').bind(phones.length, u.username).run();
        await db.prepare('DELETE FROM campaign_links WHERE code = ?').bind(`c_${campaignId}`).run();
        return apiErr(`Template submission failed: ${tplRes.error}`, { current_balance: currentBal });
      }
      templateId = String(tplRes.data.id || '');
      approvalStatus = String(tplRes.data.status || 'PENDING').toUpperCase();
      await db.prepare('INSERT OR IGNORE INTO user_templates (username, template_name, template_id, created_at) VALUES (?, ?, ?, ?)')
        .bind(u.username, templateName, templateId, nowIso).run();
    } else {
      // If reusing an approved template originally created via a 1-person test send, re-point its tracked link to this full campaign!
      try {
        const prevLink = await db.prepare('SELECT code, campaign_id FROM campaign_links WHERE username = ? AND template_name = ? LIMIT 1').bind(u.username, templateName).first();
        if (prevLink && prevLink.campaign_id && prevLink.campaign_id !== campaignId) {
          const prevJob = await db.prepare('SELECT source FROM campaign_jobs WHERE id = ? AND username = ?').bind(prevLink.campaign_id, u.username).first();
          if (prevJob && prevJob.source === 'test_send') {
            await db.prepare('UPDATE campaign_links SET campaign_id = ? WHERE code = ?').bind(campaignId, prevLink.code).run();
          }
        }
      } catch (err) {
        console.error('Link rebind warn:', err);
      }
    }

    const seqMeta = compressSeqRanges(req.contact_seqs);
    const logsJson = JSON.stringify([
      { time: nowIso, level: 'info', message: `Balance verified (${currentBal}) & deducted ${phones.length} immediately -> ${newBal} remaining.` },
      ...(skippedSuppressed > 0 ? [{ time: nowIso, level: 'warning', message: `Auto-skipped ${skippedSuppressed} suppressed number(s) (opt-out / undeliverable) — saved ${skippedSuppressed} balance credit(s).` }] : []),
      ...(scheduledAt ? [{ time: nowIso, level: 'info', message: `Scheduled to send at ${scheduledAt.replace('T', ' ').slice(0, 19)} IST.` }] : []),
      { time: nowIso, level: 'info', message: `Queued template "${templateName}" via ${resolvedExecutor === 'worker' ? 'Local Worker' : (resolvedExecutor === 'github' ? 'Cloud Turbo' : 'Cloud Background')}${r2Key ? ' (R2 media)' : ''}.` },
    ]);

    await db.prepare(`
      INSERT INTO campaign_jobs (
        id, username, phase, executor, mode, template_name, template_id, approval_status, language,
        header_type, r2_key, image_filename, image_content_type, temp_image_b64, phones_json,
        source, seq_ranges, seq_start, seq_end, filter_summary,
        total_count, starting_balance, remaining_balance,
        scheduled_at, scheduled_at_ms, started_at, updated_at, deadline_ms, logs_json
      ) VALUES (?, ?, 'awaiting_approval', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      campaignId, u.username, resolvedExecutor, mode, templateName, templateId, approvalStatus, language,
      headerMeta.headerType, r2Key, headerMeta.filename, headerMeta.contentType, b64, JSON.stringify(phones),
      String(req.source || 'csv_upload'), seqMeta.text, seqMeta.start, seqMeta.end, String(req.filter_summary || '').slice(0, 240),
      phones.length, currentBal, newBal,
      scheduledAt, scheduledAtMs, nowIso, nowIso, Date.now() + APPROVAL_TIMEOUT_MS, logsJson
    ).run();

    if (resolvedExecutor === 'worker' && scheduledAtMs <= Date.now()) {
      await db.prepare(`
        INSERT INTO worker_queue (campaign_id, username, status, worker_id, lease_expires_ms, queued_at_ms, updated_at)
        VALUES (?, ?, 'queued', '', 0, ?, ?)
      `).bind(campaignId, u.username, Date.now(), nowIso).run();
    } else if (mode === 'existing') {
      // Existing approved template: kick off approval check / schedule / dispatch immediately!
      const newJob = await db.prepare('SELECT * FROM campaign_jobs WHERE id = ?').bind(campaignId).first();
      if (newJob) await processSingleCronJob(db, env, newJob);
    }

    const jobState = await getUserJobState(db, u.username);
    const skipNote = skippedSuppressed > 0 ? ` (auto-skipped ${skippedSuppressed} suppressed number(s) — saved ${skippedSuppressed} credit(s))` : '';
    return apiOk(
      (resolvedExecutor === 'worker'
        ? 'Campaign queued for Local Worker! Balance deducted.'
        : (resolvedExecutor === 'github' ? 'Campaign queued via Cloud Turbo! Approval checked automatically before launching sender.' : 'Campaign queued! Balance deducted.')) + skipNote,
      { message_balance: newBal, skipped_suppressed: skippedSuppressed, active_job: jobState.active_job, worker_status: workerSnap }
    );
  }

  if (action === 'get_campaign_status') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const jobState = await getUserJobState(db, auth.user.username);
    return apiOk('Status loaded', {
      message_balance: Number(auth.user.message_balance) || 0,
      active_job: jobState.active_job,
      last_job: jobState.last_job,
      worker_status: await getWorkerStatusSnapshot(db, env),
    });
  }

  if (action === 'check_approval_now') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const active = await db.prepare("SELECT * FROM campaign_jobs WHERE username = ? AND phase = 'awaiting_approval' LIMIT 1").bind(auth.user.username).first();
    if (active) await processSingleCronJob(db, env, active);
    const jobState = await getUserJobState(db, auth.user.username);
    const freshU = await db.prepare('SELECT message_balance FROM users WHERE username = ?').bind(auth.user.username).first();
    return apiOk('Approval checked', { message_balance: Number(freshU && freshU.message_balance) || 0, active_job: jobState.active_job, last_job: jobState.last_job });
  }

  if (action === 'cancel_campaign') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const active = await db.prepare("SELECT * FROM campaign_jobs WHERE username = ? AND phase IN ('awaiting_approval','scheduled','sending','uploading_image') LIMIT 1").bind(auth.user.username).first();
    if (!active) return apiErr('No active or scheduled campaign to cancel.');
    await db.prepare('UPDATE campaign_jobs SET cancel_requested = 1 WHERE id = ?').bind(active.id).run();
    const fin = await finalizeJob(db, { ...active, cancel_requested: 1 }, 'cancelled', 'Cancelled by user');
    const jobState = await getUserJobState(db, auth.user.username);
    return apiOk('Campaign cancelled & unsent messages refunded.', {
      message_balance: fin.remaining_balance,
      active_job: jobState.active_job,
      last_job: jobState.last_job,
    });
  }

  if (action === 'get_batch_history') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const { results } = await db.prepare('SELECT * FROM campaign_jobs WHERE username = ? ORDER BY started_at DESC LIMIT 150')
      .bind(auth.user.username).all();
    const batches = (results || []).map((j) => ({
      campaign_id: j.id, template_name: j.template_name, mode: j.mode, source: j.source,
      seq_ranges: j.seq_ranges, seq_start: j.seq_start, seq_end: j.seq_end, filter_summary: j.filter_summary,
      status: j.phase, total_count: j.total_count, sent_count: j.sent_count, failed_count: j.failed_count,
      refund_count: j.refund_count, started_at: j.started_at, finished_at: j.finished_at, error: j.error,
    }));
    const meta = await getContactMetaRow(db, auth.user.username);
    const maxEnd = batches.reduce((m, b) => Math.max(m, Number(b.seq_end) || 0), 0);
    return apiOk('Batch history loaded', {
      batches,
      summary: {
        total_batches: batches.length,
        total_sent: batches.reduce((s, b) => s + (Number(b.sent_count) || 0), 0),
        total_failed: batches.reduce((s, b) => s + (Number(b.failed_count) || 0), 0),
        covered_ranges: batches.map((b) => b.seq_ranges).filter(Boolean).join(', ').slice(0, 240),
        unique_seq_processed: maxEnd,
        last_seq_used: maxEnd,
        max_contact_seq: meta.max_seq,
        suggested_next_seq: maxEnd > 0 && maxEnd < meta.max_seq ? maxEnd + 1 : 0,
      },
    });
  }

  if (action === 'get_reports') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const rowsRes = await db.prepare(`
      SELECT message_id, campaign_id, template_name, phone, status AS delivery_status, error_message, updated_at
      FROM message_events WHERE username = ? ORDER BY updated_at DESC LIMIT 1000
    `).bind(auth.user.username).all();
    const rows = rowsRes.results || [];
    const counts = { total: rows.length, sent: 0, failed: 0, queued: 0, refunded: 0 };
    for (const r of rows) {
      if (r.delivery_status === 'failed') counts.failed++;
      else counts.sent++;
    }
    return apiOk('Reports loaded', { rows, counts });
  }

  if (action === 'inbox_send_reply') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const phone = normalizePhoneStrict(req.phone);
    const text = String(req.text || '').trim().slice(0, 4096);
    const campaignId = String(req.campaign_id || '').trim();
    if (!phone || !text) return apiErr('Valid phone and reply text are required.');
    const sendRes = await sendWhatsAppText(env, auth.user, phone, text);
    if (!sendRes.ok) return apiErr(sendRes.error);
    const nowIso = nowIstIso();
    const msgId = sendRes.message_id || `out_${Date.now()}_${randomHex(4)}`;
    await db.batch([
      db.prepare("INSERT OR IGNORE INTO inbox_messages (id, username, phone, direction, body, msg_type, campaign_id, is_auto_reply, is_read, created_at) VALUES (?, ?, ?, 'out', ?, 'text', ?, 0, 1, ?)")
        .bind(msgId, auth.user.username, phone, text, campaignId, nowIso),
      db.prepare(`
        INSERT INTO inbox_conversations (username, phone, profile_name, last_message, last_direction, last_campaign_id, last_message_at, last_inbound_at, unread_count)
        VALUES (?, ?, '', ?, 'out', ?, ?, '', 0)
        ON CONFLICT(username, phone) DO UPDATE SET last_message = excluded.last_message, last_direction = 'out', last_message_at = excluded.last_message_at, unread_count = 0
      `).bind(auth.user.username, phone, text.slice(0, 200), campaignId, nowIso),
    ]);
    return apiOk('Reply sent.', { message_id: msgId, created_at: nowIso });
  }

  // --- ADMIN CONSOLE ---
  if (action === 'admin_login') {
    const username = String(req.username || '').trim();
    const password = String(req.password || '');
    const user = await db.prepare('SELECT * FROM users WHERE username = ?').bind(username).first();
    if (!user || !(await verifyPassword(password, user.password_hash))) return apiErr('Invalid username or password.');
    if (user.account_status !== 'enable') return apiErr('Account is disabled.');
    if (user.account_type !== 'admin') return apiErr('Access denied. Admin account required.');
    const token = await createSession(db, user.username, 'admin');
    const allUsers = await db.prepare('SELECT * FROM users ORDER BY username ASC').all();
    return apiOk('Admin login successful', { session_token: token, admin_username: user.username, users: serializeAdminUsers(allUsers.results) });
  }

  if (action === 'admin_me') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const allUsers = await db.prepare('SELECT * FROM users ORDER BY username ASC').all();
    return apiOk('Admin session active', { admin_username: auth.user.username, users: serializeAdminUsers(allUsers.results) });
  }

  if (action === 'admin_update_users') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const updates = Array.isArray(req.users) ? req.users : [];
    if (!updates.length) return apiErr('No user updates provided.');
    const nowIso = nowIstIso();
    for (const upd of updates) {
      const orig = String(upd.original_username || '').trim();
      const nu = String(upd.username || '').trim();
      if (!orig || !nu) continue;
      const existing = await db.prepare('SELECT * FROM users WHERE username = ?').bind(orig).first();
      if (!existing) continue;
      const status = String(upd.account_status || 'enable').toLowerCase() === 'disable' ? 'disable' : 'enable';
      const type = String(upd.account_type || 'user').toLowerCase() === 'admin' ? 'admin' : 'user';
      const bal = Math.max(0, parseInt(upd.message_balance, 10) || 0);
      const nextPassHash = (upd.password && String(upd.password).trim() !== '' && String(upd.password) !== '••••••••')
        ? await hashPassword(String(upd.password))
        : existing.password_hash;
      const ep = normalizeEnginePrefs({
        engine_threshold: upd.engine_threshold !== undefined ? upd.engine_threshold : existing.engine_threshold,
        engine_below: upd.engine_below !== undefined ? upd.engine_below : existing.engine_below,
        engine_above: upd.engine_above !== undefined ? upd.engine_above : existing.engine_above,
      });
      const showEngSel = upd.show_engine_selector !== undefined
        ? (Number(upd.show_engine_selector) === 1 || upd.show_engine_selector === true ? 1 : 0)
        : (Number(existing.show_engine_selector) === 1 ? 1 : 0);
      const reEnabled = upd.rule_engine_enabled !== undefined
        ? (Number(upd.rule_engine_enabled) === 1 || upd.rule_engine_enabled === true ? 1 : 0)
        : (Number(existing.rule_engine_enabled) === 1 ? 1 : 0);
      if (nu !== orig) {
        const collision = await db.prepare('SELECT 1 AS ok FROM users WHERE username = ?').bind(nu).first();
        if (collision) return apiErr(`Username "${nu}" is already taken.`);
      }
      await db.prepare('UPDATE users SET username = ?, password_hash = ?, account_type = ?, account_status = ?, message_balance = ?, engine_threshold = ?, engine_below = ?, engine_above = ?, show_engine_selector = ?, rule_engine_enabled = ?, updated_at = ? WHERE username = ?')
        .bind(nu, nextPassHash, type, status, bal, ep.threshold, ep.below, ep.above, showEngSel, reEnabled, nowIso, orig).run();
      if (nu !== orig) {
        // Cascade username rename per table safely (so one missing optional table never aborts the rest!)
        const userTables = [
          'contacts', 'contact_meta', 'campaign_jobs', 'message_events', 'message_events_archive',
          'inbox_conversations', 'inbox_messages', 'suppressions', 'campaign_links',
          'user_templates', 'user_template_defaults', 'auto_replies', 'auto_reply_log', 'worker_queue',
          're_helpers', 're_queries', 're_saved_rules', 're_custom_dnt', 're_execution_logs', 're_offer_status', 're_scheduled_rules',
        ];
        for (const t of userTables) {
          try { await db.prepare(`UPDATE ${t} SET username = ? WHERE username = ?`).bind(nu, orig).run(); } catch (err) { console.error(`Rename warn (${t}):`, err); }
        }
        // Keep the renaming admin logged in seamlessly; revoke old sessions for other users
        if (orig === auth.user.username) {
          try { await db.prepare('UPDATE sessions SET username = ? WHERE username = ?').bind(nu, orig).run(); } catch (err) { console.error('Rename warn (sessions):', err); }
        } else {
          await db.prepare('DELETE FROM sessions WHERE username = ?').bind(orig).run();
        }
      }
      const changes = [];
      if (nu !== orig) changes.push(`username ${orig}→${nu}`);
      if (Number(existing.message_balance) !== bal) changes.push(`balance ${existing.message_balance}→${bal}`);
      if (existing.account_status !== status) changes.push(`status ${existing.account_status}→${status}`);
      if (existing.account_type !== type) changes.push(`role ${existing.account_type}→${type}`);
      if (nextPassHash !== existing.password_hash) changes.push('password reset');
      if (Number(existing.engine_threshold || 200) !== ep.threshold || (existing.engine_below || 'webapp') !== ep.below || (existing.engine_above || 'auto') !== ep.above) {
        changes.push(`engine <${ep.threshold}:${ep.below}, ≥${ep.threshold}:${ep.above}`);
      }
      if ((Number(existing.show_engine_selector) === 1 ? 1 : 0) !== showEngSel) {
        changes.push(`engine_picker ${showEngSel ? 'shown' : 'hidden'}`);
      }
      if ((Number(existing.rule_engine_enabled) === 1 ? 1 : 0) !== reEnabled) {
        changes.push(`rule_engine ${reEnabled ? 'enabled' : 'disabled'}`);
      }
      if (changes.length) await logAdminAudit(db, auth.user.username, 'update_user', nu, changes.join('; '));
      if (orig !== auth.user.username && (status !== 'enable' || nu !== orig)) {
        await db.prepare('DELETE FROM sessions WHERE username = ?').bind(orig).run();
      }
    }
    const allUsers = await db.prepare('SELECT * FROM users ORDER BY username ASC').all();
    return apiOk(`Updated ${updates.length} user record(s).`, { admin_username: auth.user.username, users: serializeAdminUsers(allUsers.results) });
  }

  if (action === 'admin_create_user') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const newU = String(req.username || '').trim();
    const newP = String(req.password || '');
    const mirrorU = String(req.mirror_username || '').trim();
    if (!newU || !newP) return apiErr('New username and password are required.');
    const exists = await db.prepare('SELECT 1 AS ok FROM users WHERE username = ?').bind(newU).first();
    if (exists) return apiErr(`Username already exists: ${newU}`);
    const mirror = await db.prepare('SELECT * FROM users WHERE username = ?').bind(mirrorU).first();
    if (!mirror) return apiErr(`Mirror user not found: ${mirrorU}`);
    const passHash = await hashPassword(newP);
    const bal = req.message_balance !== undefined && String(req.message_balance).trim() !== '' ? Math.max(0, parseInt(req.message_balance, 10) || 0) : Number(mirror.message_balance) || 0;
    const type = req.account_type ? (String(req.account_type).toLowerCase() === 'admin' ? 'admin' : 'user') : mirror.account_type;
    const status = req.account_status ? (String(req.account_status).toLowerCase() === 'disable' ? 'disable' : 'enable') : 'enable';
    const nowIso = nowIstIso();
    await db.prepare(`
      INSERT INTO users (username, password_hash, access_token_enc, graph_version, default_language, phone_number_id, waba_id, meta_app_id, business_id, message_balance, account_type, account_status, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(newU, passHash, mirror.access_token_enc, mirror.graph_version, mirror.default_language, mirror.phone_number_id, mirror.waba_id, mirror.meta_app_id, mirror.business_id, bal, type, status, nowIso, nowIso).run();
    await logAdminAudit(db, auth.user.username, 'create_user', newU, `mirrored from ${mirrorU}; balance=${bal}; role=${type}`);
    const allUsers = await db.prepare('SELECT * FROM users ORDER BY username ASC').all();
    return apiOk(`Created user "${newU}" mirrored from "${mirrorU}".`, { created_username: newU, users: serializeAdminUsers(allUsers.results) });
  }

  if (action === 'admin_get_billing') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const businessId = String(env.BUSINESS_ID || auth.user.business_id || '').trim();
    if (!businessId) return apiErr('BUSINESS_ID is not configured.');
    const token = await decryptSecret(env, auth.user.access_token_enc);
    const res = await metaFetchJson('GET', graphUrl(auth.user.graph_version, `${businessId}/extendedcredits?fields=id,legal_entity_name,currency,credit_available,credit_used,status`), token);
    if (!res.ok) return apiErr(res.error);
    return apiOk('Billing loaded', { business_id: businessId, credit_lines: res.data.data || [] });
  }

  if (action === 'admin_get_overview') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const now = Date.now();
    const sessRes = await db.prepare('SELECT session_id, username, role, created_at, last_seen_at, expires_at_ms, token_hash FROM sessions WHERE expires_at_ms > ? ORDER BY last_seen_ms DESC LIMIT 200').bind(now).all();
    const activeSessions = (sessRes.results || []).map((s) => ({
      session_id: s.session_id, username: s.username, role: s.role,
      created_at: s.created_at, last_seen_at: s.last_seen_at,
      expires_at: nowIstIso(Number(s.expires_at_ms)), is_current: s.token_hash === auth.tokenHash,
    }));
    const activeRes = await db.prepare("SELECT * FROM campaign_jobs WHERE phase IN ('awaiting_approval','scheduled','sending','uploading_image') ORDER BY started_at DESC LIMIT 50").all();
    const recentRes = await db.prepare('SELECT * FROM campaign_jobs ORDER BY started_at DESC LIMIT 80').all();
    const recentCampaigns = (recentRes.results || []).map((j) => ({
      campaign_id: j.id, username: j.username, template_name: j.template_name, mode: j.mode, source: j.source,
      seq_ranges: j.seq_ranges, filter_summary: j.filter_summary, status: j.phase,
      total_count: j.total_count, sent_count: j.sent_count, failed_count: j.failed_count,
      refund_count: j.refund_count, scheduled_at: j.scheduled_at || '',
      started_at: j.started_at, finished_at: j.finished_at, error: j.error,
    }));
    const workerSnap = await getWorkerStatusSnapshot(db, env);
    // Compute live Health Alerts
    const healthAlerts = [];
    const lowUsers = await db.prepare("SELECT username, message_balance FROM users WHERE account_status = 'enable' AND message_balance <= 50 ORDER BY message_balance ASC LIMIT 10").all();
    for (const lu of lowUsers.results || []) {
      healthAlerts.push({ level: Number(lu.message_balance) <= 10 ? 'error' : 'warn', title: `Low balance: ${lu.username}`, detail: `${lu.message_balance} message(s) remaining.` });
    }
    const dayAgoIso = nowIstIso(now - 86400000);
    for (const rc of recentRes.results || []) {
      if ((rc.started_at || '') < dayAgoIso) continue;
      if (String(rc.logs_json || '').includes('Cloud Turbo dispatch failed')) {
        healthAlerts.push({ level: 'error', title: `Cloud Turbo dispatch failed (#${rc.id})`, detail: `User ${rc.username} fell back to Cloud Background. Check GITHUB_TOKEN / runner repo.` });
      }
      if (rc.phase === 'completed' && Number(rc.sent_count) >= 5 && rc.finished_at) {
        const finMs = Date.parse(rc.finished_at);
        if (Number.isFinite(finMs) && (now - finMs) > 15 * 60000) {
          const ev = await db.prepare("SELECT 1 AS ok FROM message_events WHERE campaign_id = ? AND status IN ('delivered','read') LIMIT 1").bind(rc.id).first();
          if (!ev) {
            healthAlerts.push({ level: 'warn', title: `No delivery webhooks for #${rc.id}`, detail: `${rc.sent_count} sent for ${rc.username} (>15m ago) with 0 delivered/read events.` });
          }
        }
      }
    }
    if (!workerSnap.online) {
      const needW = await db.prepare("SELECT username FROM users WHERE account_status = 'enable' AND (engine_below = 'worker' OR engine_above = 'worker') LIMIT 5").all();
      if ((needW.results || []).length) {
        healthAlerts.push({ level: 'warn', title: 'Local Worker offline', detail: `Users set to prefer Local Worker: ${(needW.results || []).map((x) => x.username).join(', ')}` });
      }
    }
    let auditLogs = [];
    try {
      const aRes = await db.prepare('SELECT id, actor, action, target, detail, created_at FROM admin_audit_logs ORDER BY created_at_ms DESC LIMIT 100').all();
      auditLogs = aRes.results || [];
    } catch {}
    return apiOk('Loaded live overview.', {
      active_sessions: activeSessions,
      active_campaigns: (activeRes.results || []).map(publicJobSnapshot),
      recent_campaigns: recentCampaigns,
      worker_status: workerSnap,
      re_helper_status: await getReHelperSnapshot(db, null),
      health_alerts: healthAlerts,
      audit_logs: auditLogs,
      r2_enabled: Boolean(env.MEDIA_BUCKET),
    });
  }

  if (action === 'admin_get_audit_logs') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    let auditLogs = [];
    try {
      const aRes = await db.prepare('SELECT id, actor, action, target, detail, created_at FROM admin_audit_logs ORDER BY created_at_ms DESC LIMIT 200').all();
      auditLogs = aRes.results || [];
    } catch {}
    return apiOk('Audit logs loaded.', { audit_logs: auditLogs });
  }

  if (action === 'admin_run_housekeeping') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const stats = await runHousekeeping(db, env);
    await logAdminAudit(db, auth.user.username, 'housekeeping', 'system', JSON.stringify(stats));
    return apiOk(`Cleanup done (sessions: ${stats.sessions_deleted}, orphans: ${stats.orphans_deleted}, auto-reply logs: ${stats.auto_reply_logs_deleted}, R2 files: ${stats.r2_files_deleted}).`, stats);
  }

  if (action === 'admin_archive_events') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const days = Math.max(7, Math.min(365, parseInt(req.older_than_days, 10) || 90));
    const cutoffIso = nowIstIso(Date.now() - days * 86400000);
    const deleteOnly = Boolean(req.delete_only);
    const nowIso = nowIstIso();
    const res = await db.prepare('SELECT message_id FROM message_events WHERE updated_at < ? ORDER BY updated_at ASC LIMIT 500').bind(cutoffIso).all();
    const ids = (res.results || []).map((r) => r.message_id);
    if (!ids.length) return apiOk(`No message events older than ${days} days to archive.`, { archived: 0, remaining_old: 0 });
    let moved = 0;
    for (let i = 0; i < ids.length; i += 80) {
      const sl = ids.slice(i, i + 80);
      const ph = sl.map(() => '?').join(',');
      if (!deleteOnly) {
        await db.prepare(`
          INSERT OR IGNORE INTO message_events_archive
          SELECT message_id, username, campaign_id, template_name, phone, status, status_rank,
                 sent_at, delivered_at, read_at, failed_at, error_code, error_message, updated_at, ?
          FROM message_events WHERE message_id IN (${ph})
        `).bind(nowIso, ...sl).run();
      }
      await db.prepare(`DELETE FROM message_events WHERE message_id IN (${ph})`).bind(...sl).run();
      moved += sl.length;
    }
    const remRow = await db.prepare('SELECT COUNT(*) AS cnt FROM message_events WHERE updated_at < ?').bind(cutoffIso).first();
    const remainingOld = Number(remRow && remRow.cnt) || 0;
    await logAdminAudit(db, auth.user.username, deleteOnly ? 'delete_old_events' : 'archive_events', `>${days}d`, `${moved} rows (${remainingOld} remaining)`);
    return apiOk(`${deleteOnly ? 'Deleted' : 'Archived'} ${moved} event(s) older than ${days}d${remainingOld ? ` (${remainingOld} more remaining — run again)` : ''}.`, { archived: moved, remaining_old: remainingOld });
  }

  if (action === 'admin_terminate_session') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    if (req.session_id) {
      await db.prepare('DELETE FROM sessions WHERE session_id = ?').bind(String(req.session_id)).run();
      await logAdminAudit(db, auth.user.username, 'terminate_session', String(req.session_id), 'Single session revoked');
      return apiOk('Session terminated.');
    }
    if (req.username) {
      await db.prepare('DELETE FROM sessions WHERE username = ?').bind(String(req.username)).run();
      await logAdminAudit(db, auth.user.username, 'terminate_user_sessions', String(req.username), 'All sessions revoked');
      return apiOk(`Terminated sessions for ${req.username}.`);
    }
    return apiErr('session_id or username required.');
  }

  if (action === 'admin_stop_campaign') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const cid = String(req.campaign_id || '').trim();
    const job = await db.prepare('SELECT * FROM campaign_jobs WHERE id = ?').bind(cid).first();
    if (!job) return apiErr('Campaign not found.');
    await db.prepare('UPDATE campaign_jobs SET cancel_requested = 1, stopped_by_admin = 1 WHERE id = ?').bind(cid).run();
    const fin = await finalizeJob(db, { ...job, cancel_requested: 1, stopped_by_admin: 1 }, 'stopped_by_admin', `Stopped by admin (${auth.user.username})`, env);
    await logAdminAudit(db, auth.user.username, 'stop_campaign', `#${cid} (${job.username})`, `sent=${fin.sent_count}, refunded=${fin.refund_count}`);
    return apiOk(`Stopped campaign #${cid}.`, fin);
  }

  if (action === 'admin_get_user_logs') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const cid = String(req.campaign_id || '').trim();
    const uname = String(req.username || '').trim();
    const job = cid ? await db.prepare('SELECT * FROM campaign_jobs WHERE id = ?').bind(cid).first() : null;
    const conds = [];
    const binds = [];
    if (uname) { conds.push('username = ?'); binds.push(uname); }
    if (cid) { conds.push('campaign_id = ?'); binds.push(cid); }
    const where = conds.length ? `WHERE ${conds.join(' AND ')}` : '';
    const rowsRes = await db.prepare(`SELECT updated_at, campaign_id, template_name, phone, status AS delivery_status, message_id, error_message FROM message_events ${where} ORDER BY updated_at DESC LIMIT 500`).bind(...binds).all();
    return apiOk('Logs loaded.', {
      activity_logs: job ? JSON.parse(job.logs_json || '[]') : [],
      recipient_logs: rowsRes.results || [],
    });
  }

  // --- WORKER ENROLLMENT & ADMIN APPROVAL ---
  if (action === 'worker_register') {
    const deviceId = String(req.device_id || '').trim();
    const pairingCode = String(req.pairing_code || '').trim().slice(0, 20);
    const enrollHash = String(req.enroll_secret_hash || '').trim();
    if (!deviceId || !pairingCode || !enrollHash) return apiErr('Invalid enrollment request.');
    const existing = await db.prepare('SELECT status FROM worker_devices WHERE device_id = ?').bind(deviceId).first();
    if (existing && existing.status === 'approved') return apiOk('Already approved.', { status: 'approved' });
    await db.prepare(`
      INSERT INTO worker_devices (device_id, worker_id, hostname, os_info, status, pairing_code, enroll_secret_hash, requested_at)
      VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)
      ON CONFLICT(device_id) DO UPDATE SET hostname = excluded.hostname, os_info = excluded.os_info, status = 'pending', pairing_code = excluded.pairing_code, enroll_secret_hash = excluded.enroll_secret_hash, requested_at = excluded.requested_at
    `).bind(deviceId, String(req.hostname || deviceId).slice(0, 64), String(req.hostname || '').slice(0, 80), String(req.os_info || '').slice(0, 80), pairingCode, enrollHash, nowIstIso()).run();
    return apiOk('Registered. Waiting for admin approval.', { status: 'pending' });
  }

  if (action === 'worker_poll_enrollment') {
    const deviceId = String(req.device_id || '').trim();
    const secretHash = await sha256Hex(String(req.enroll_secret || '').trim());
    const dev = await db.prepare('SELECT * FROM worker_devices WHERE device_id = ?').bind(deviceId).first();
    if (!dev) return apiOk('Not registered.', { status: 'unknown' });
    if (!dev.enroll_secret_hash || !constantTimeEqual(secretHash, dev.enroll_secret_hash)) return apiErr('Enrollment verification failed.');
    if (dev.status === 'pending') return apiOk('Waiting for admin approval.', { status: 'pending' });
    if (dev.status === 'rejected' || dev.status === 'revoked') return apiOk(`Device ${dev.status}.`, { status: dev.status });
    if (dev.status === 'approved' && dev.pending_api_key_enc && Number(dev.pending_key_exp_ms) > Date.now()) {
      const apiKey = await decryptSecret(env, dev.pending_api_key_enc);
      await db.prepare("UPDATE worker_devices SET pending_api_key_enc = '', pending_key_exp_ms = 0, enroll_secret_hash = '' WHERE device_id = ?").bind(deviceId).run();
      return apiOk('Device approved!', { status: 'approved', worker_id: dev.worker_id, device_id: dev.device_id, api_key: apiKey, heartbeat_url: `${origin}/api/worker/heartbeat` });
    }
    return apiOk('Key already picked up.', { status: 'key_already_collected' });
  }

  if (action === 'admin_approve_worker') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const deviceId = String(req.device_id || '').trim();
    const label = String(req.worker_id || '').trim().replace(/[^a-zA-Z0-9_.-]/g, '_').slice(0, 64);
    const dev = await db.prepare('SELECT * FROM worker_devices WHERE device_id = ?').bind(deviceId).first();
    if (!dev) return apiErr('Device not found.');
    const apiKey = `wk_${randomHex(24)}`;
    const now = Date.now();
    await db.prepare(`
      UPDATE worker_devices SET status = 'approved', worker_id = ?, api_key_hash = ?, pending_api_key_enc = ?, pending_key_exp_ms = ?, approved_by = ?, approved_at = ?, revoked_by = '', revoked_at = '' WHERE device_id = ?
    `).bind(label || dev.worker_id || dev.hostname || deviceId, await sha256Hex(apiKey), await encryptSecret(env, apiKey), now + WORKER_KEY_PICKUP_TTL_MS, auth.user.username, nowIstIso(now), deviceId).run();
    await logAdminAudit(db, auth.user.username, 'approve_worker', label || deviceId, `host=${dev.hostname || ''}`);
    return apiOk('Worker approved.', { worker_status: await getWorkerStatusSnapshot(db, env) });
  }

  if (action === 'admin_reject_worker' || action === 'admin_revoke_worker') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const st = action === 'admin_reject_worker' ? 'rejected' : 'revoked';
    await db.prepare("UPDATE worker_devices SET status = ?, api_key_hash = '', pending_api_key_enc = '', pending_key_exp_ms = 0, busy = 0, active_campaign_id = '', last_heartbeat_ms = 0, revoked_by = ?, revoked_at = ? WHERE device_id = ?")
      .bind(st, auth.user.username, nowIstIso(), String(req.device_id || '').trim()).run();
    await logAdminAudit(db, auth.user.username, `${st}_worker`, String(req.device_id || ''), '');
    return apiOk(`Worker ${st}.`, { worker_status: await getWorkerStatusSnapshot(db, env) });
  }

  if (action === 'admin_remove_worker') {
    const auth = await requireSession(db, req, true);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    await db.prepare('DELETE FROM worker_devices WHERE device_id = ?').bind(String(req.device_id || '').trim()).run();
    await logAdminAudit(db, auth.user.username, 'remove_worker', String(req.device_id || ''), '');
    return apiOk('Worker removed.', { worker_status: await getWorkerStatusSnapshot(db, env) });
  }

  // --- WORKER HEARTBEAT / CLAIM / PROGRESS / COMPLETE ---
  if (action === 'worker_heartbeat') {
    const auth = await verifyWorkerDevice(db, req);
    if (!auth.ok) return apiErr(auth.message, { revoked: Boolean(auth.revoked) });
    const now = Date.now();
    const nowIso = nowIstIso(now);
    await db.prepare("UPDATE worker_devices SET hostname = COALESCE(NULLIF(?, ''), hostname), os_info = COALESCE(NULLIF(?, ''), os_info), busy = ?, active_campaign_id = ?, sent_today = ?, sent_day = ?, last_heartbeat_ms = ?, last_heartbeat_at = ? WHERE device_id = ?")
      .bind(String(req.hostname || '').slice(0, 80), String(req.os_info || '').slice(0, 80), req.busy ? 1 : 0, String(req.active_campaign_id || '').slice(0, 32), Math.max(0, Number(req.sent_today) || 0), nowIso.slice(0, 10), now, nowIso, auth.device.device_id).run();
    let pending = await db.prepare("SELECT campaign_id FROM worker_queue WHERE status = 'queued' AND lease_expires_ms = 0 ORDER BY queued_at_ms ASC LIMIT 1").first();
    if (!pending) pending = await db.prepare("SELECT campaign_id FROM worker_queue WHERE status = 'leased' AND lease_expires_ms < ? ORDER BY lease_expires_ms ASC LIMIT 1").bind(now).first();
    return apiOk('Heartbeat recorded.', { has_pending_job: Boolean(pending && pending.campaign_id), server_time: nowIso, heartbeat_url: `${origin}/api/worker/heartbeat` });
  }

  if (action === 'worker_claim_job') {
    const auth = await verifyWorkerDevice(db, req);
    if (!auth.ok) return apiErr(auth.message, { revoked: Boolean(auth.revoked) });
    const targetCid = String(req.target_campaign_id || '').trim();
    const workerId = String(auth.device.worker_id || req.hostname || 'worker').slice(0, 64);
    const now = Date.now();
    let job = null;
    if (targetCid) {
      job = await db.prepare("SELECT * FROM campaign_jobs WHERE id = ? AND phase IN ('awaiting_approval','sending') AND cancel_requested = 0").bind(targetCid).first();
    } else {
      const candidates = await db.prepare("SELECT * FROM campaign_jobs WHERE executor = 'worker' AND phase IN ('awaiting_approval','sending') AND cancel_requested = 0 ORDER BY started_at ASC LIMIT 10").all();
      job = (candidates.results || []).find((j) => !j.worker_id || j.worker_id === workerId || !j.lease_ms || (now - Number(j.lease_ms)) > WORKER_LEASE_TIMEOUT_MS) || null;
    }
    if (!job) return apiOk('No claimable jobs.', { job: null });
    const user = await db.prepare('SELECT * FROM users WHERE username = ?').bind(job.username).first();
    if (!user) return apiErr('User account not found.');

    const leaseToken = `lt_${randomHex(8)}`;
    const allPhones = JSON.parse(job.phones_json || '[]');
    const startIdx = Number(job.next_index) || 0;
    const logsJson = addJobLogArray(job.logs_json, `Claimed by ${workerId} (resuming at ${startIdx}/${allPhones.length}).`);
    await db.batch([
      db.prepare('UPDATE campaign_jobs SET worker_id = ?, lease_token = ?, lease_ms = ?, updated_at = ?, logs_json = ? WHERE id = ?')
        .bind(workerId, leaseToken, now, nowIstIso(now), logsJson, job.id),
      db.prepare("UPDATE worker_queue SET status = 'leased', worker_id = ?, lease_expires_ms = ?, updated_at = ? WHERE campaign_id = ?")
        .bind(workerId, now + WORKER_LEASE_TIMEOUT_MS, nowIstIso(now), job.id),
    ]);
    const userTok = await decryptSecret(env, user.access_token_enc);
    const tplMeta = await fetchTemplateMetaDef(user.graph_version, user.waba_id, userTok, job.template_name);
    const extraBtnComps = tplMeta.ok ? buildTemplateButtonSendComponents(tplMeta.components) : [];
    const resolvedHeaderType = (tplMeta.ok && tplMeta.headerFormat && tplMeta.headerFormat !== 'NONE')
      ? tplMeta.headerFormat
      : String(job.header_type || (job.image_content_type ? 'IMAGE' : 'NONE')).toUpperCase();
    return apiOk('Job claimed.', {
      job: {
        id: job.id, username: job.username, lease_token: leaseToken, phase: job.phase, mode: job.mode,
        template_name: job.template_name, approval_status: job.approval_status, language: job.language,
        media_id: job.media_id || '', header_type: resolvedHeaderType,
        extra_button_components: extraBtnComps,
        image_filename: job.image_filename || '',
        image_content_type: job.image_content_type || '',
        image_base64: (!job.media_id && !job.r2_key) ? (job.temp_image_b64 || '') : '',
        media_download_url: (!job.media_id && job.r2_key && env.MEDIA_BUCKET) ? `${origin.replace(/\/+$/, '')}/api/media/${job.id}?token=${encodeURIComponent(await signMediaToken(env, job.id, now + 3600000))}` : '',
        total_count: allPhones.length || Number(job.total_count) || 0, start_index: startIdx,
        sent_count: Number(job.sent_count) || 0, failed_count: Number(job.failed_count) || 0,
        checks_done: Number(job.checks_done) || 0, deadline_ms: Number(job.deadline_ms) || (now + APPROVAL_TIMEOUT_MS),
        remaining_phones: allPhones.slice(startIdx),
      },
      meta_config: {
        access_token: userTok,
        graph_version: cleanGraphVersion(user.graph_version),
        waba_id: user.waba_id || '',
        phone_number_id: user.phone_number_id || '',
      },
      webhook_config: null, // Worker registers wamid events directly inside D1 on progress/complete!
    });
  }

  if (action === 'worker_progress' || action === 'worker_complete') {
    const auth = await verifyWorkerDevice(db, req);
    if (!auth.ok) return apiErr(auth.message, { revoked: Boolean(auth.revoked) });
    const cid = String(req.campaign_id || '').trim();
    const providedLease = String(req.lease_token || '').trim();
    const batchId = String(req.batch_id || '').trim();
    const job = await db.prepare('SELECT * FROM campaign_jobs WHERE id = ?').bind(cid).first();
    if (!job) return apiOk('Job already finalized.', { already_finalized: true, cancel_requested: true });
    if (job.lease_token && providedLease !== job.lease_token) return apiOk('Lease lost.', { lease_lost: true, cancel_requested: true });

    const isDup = Boolean(batchId && job.last_batch_id === batchId);
    let logsJson = job.logs_json;
    if (!isDup && Array.isArray(req.new_logs)) {
      for (const l of req.new_logs) if (l && l.message) logsJson = addJobLogArray(logsJson, l.message, l.level || 'info');
    }
    const now = Date.now();
    const nowIso = nowIstIso(now);

    // Register batch results directly in D1 using batched multi-row inserts + batched orphan reconcile
    // AND update contact sent history incrementally (stays safely under 50 subrequests even on 20k campaigns!)
    if (!isDup && Array.isArray(req.batch_results) && req.batch_results.length > 0) {
      const regItems = req.batch_results.map((r) => ({
        message_id: r.message_id || (r.status === 'failed' ? `fail_${cid}_${normalizeDigits(r.phone)}_${now}` : ''),
        username: job.username,
        campaign_id: cid,
        template_name: job.template_name,
        phone: r.phone,
        status: r.status === 'failed' ? 'failed' : 'sent',
        sent_at: r.time || nowIso,
        error: r.error || '',
      })).filter((e) => e.message_id);
      if (regItems.length) {
        await registerMessageEvents(db, regItems);
      }
      const batchSentPhones = req.batch_results.filter((r) => r.status === 'sent' && r.phone).map((r) => r.phone);
      if (batchSentPhones.length) {
        try { await markContactsSent(db, job.username, cid, batchSentPhones, nowIso); } catch (err) { console.error('Batch contact history warn:', err); }
      }
    }

    const nextIdx = isDup ? Number(job.next_index) : Math.max(Number(job.next_index) || 0, parseInt(req.next_index, 10) || 0);
    const sentCnt = isDup ? Number(job.sent_count) : Math.max(Number(job.sent_count) || 0, parseInt(req.sent_count, 10) || 0);
    const failCnt = isDup ? Number(job.failed_count) : Math.max(Number(job.failed_count) || 0, parseInt(req.failed_count, 10) || 0);
    const nextMediaId = req.media_id || job.media_id || '';
    const clearTempImg = nextMediaId ? '' : job.temp_image_b64;

    await db.prepare(`
      UPDATE campaign_jobs SET phase = ?, approval_status = ?, media_id = ?, temp_image_b64 = ?, checks_done = ?,
          next_index = ?, sent_count = ?, failed_count = ?, last_batch_id = ?, lease_ms = ?, updated_at = ?, logs_json = ?
      WHERE id = ?
    `).bind(
      req.phase || job.phase, String(req.approval_status || job.approval_status || '').toUpperCase(),
      nextMediaId, clearTempImg, req.checks_done !== undefined ? Math.max(0, parseInt(req.checks_done, 10) || 0) : job.checks_done,
      nextIdx, sentCnt, failCnt, isDup ? job.last_batch_id : (batchId || job.last_batch_id),
      now, nowIso, logsJson, cid
    ).run();

    if (action === 'worker_complete') {
      const updatedJob = { ...job, sent_count: sentCnt, failed_count: failCnt, logs_json: logsJson };
      const fin = await finalizeJob(db, updatedJob, String(req.final_event || 'completed').toLowerCase(), req.error_message || '');
      return apiOk(`Campaign finalized (${fin.status}).`, fin);
    }

    await db.prepare("UPDATE worker_queue SET status = 'leased', lease_expires_ms = ?, updated_at = ? WHERE campaign_id = ?")
      .bind(now + WORKER_LEASE_TIMEOUT_MS, nowIso, cid).run();
    return apiOk('Progress saved.', { cancel_requested: Number(job.cancel_requested) === 1, lease_lost: false, duplicate_ignored: isDup });
  }

  /* =======================================================================
   * RULE ENGINE — LOCAL DB HELPER ENROLLMENT, APPROVAL & READ-ONLY SQL RELAY
   * ======================================================================= */

  // Helper PC: register for first-time pairing (requires valid username + password with Rule Engine enabled)
  if (action === 're_helper_register') {
    const deviceId = String(req.device_id || '').trim().slice(0, 80);
    const username = String(req.username || '').trim();
    const password = String(req.password || '');
    const pairingCode = String(req.pairing_code || '').trim().slice(0, 20);
    const enrollHash = String(req.enroll_secret_hash || '').trim();
    if (!deviceId || !username || !password || !pairingCode || !enrollHash) {
      return apiErr('username, password, device_id, pairing_code, and enroll_secret_hash are required.');
    }
    const targetUser = await db.prepare('SELECT username, password_hash, account_status, rule_engine_enabled FROM users WHERE username = ?').bind(username).first();
    if (!targetUser || !(await verifyPassword(password, targetUser.password_hash))) {
      return apiErr('Invalid username or password.');
    }
    if (targetUser.account_status !== 'enable') return apiErr('This user account is disabled.');
    if (Number(targetUser.rule_engine_enabled) !== 1) return apiErr('Rule Engine is not enabled for this user. Ask your administrator to enable it.');
    const existing = await db.prepare('SELECT status, username FROM re_helpers WHERE device_id = ?').bind(deviceId).first();
    if (existing && existing.status === 'approved' && existing.username === username) {
      return apiOk('Already approved.', { status: 'approved' });
    }
    const dbName = String(req.db_name || 'customer.db').replace(/.*[\\/]/, '').slice(0, 80);
    const label = String(req.label || req.hostname || deviceId).trim().slice(0, 64);
    await db.prepare(`
      INSERT INTO re_helpers (device_id, username, label, hostname, os_info, db_name, status, pairing_code, enroll_secret_hash, requested_at)
      VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
      ON CONFLICT(device_id) DO UPDATE SET
        username = excluded.username,
        label = excluded.label,
        hostname = excluded.hostname,
        os_info = excluded.os_info,
        db_name = excluded.db_name,
        status = 'pending',
        pairing_code = excluded.pairing_code,
        enroll_secret_hash = excluded.enroll_secret_hash,
        api_key_hash = '',
        pending_api_key_enc = '',
        pending_key_exp_ms = 0,
        requested_at = excluded.requested_at
    `).bind(
      deviceId, username, label,
      String(req.hostname || '').slice(0, 80),
      String(req.os_info || '').slice(0, 80),
      dbName, pairingCode, enrollHash, nowIstIso()
    ).run();
    return apiOk('Pairing request sent. Accept it inside Rule Engine or Admin Console.', { status: 'pending', username });
  }

  // Helper PC: poll for user/admin approval and pick up one-time API key
  if (action === 're_helper_poll_enrollment') {
    const deviceId = String(req.device_id || '').trim();
    const secretHash = await sha256Hex(String(req.enroll_secret || '').trim());
    const dev = await db.prepare('SELECT * FROM re_helpers WHERE device_id = ?').bind(deviceId).first();
    if (!dev) return apiOk('Not registered.', { status: 'unknown' });
    if (!dev.enroll_secret_hash || !constantTimeEqual(secretHash, dev.enroll_secret_hash)) {
      return apiErr('Enrollment verification failed.');
    }
    if (dev.status === 'pending') return apiOk('Waiting for approval.', { status: 'pending' });
    if (dev.status === 'rejected' || dev.status === 'revoked') return apiOk(`Helper ${dev.status}.`, { status: dev.status });
    if (dev.status === 'approved' && dev.pending_api_key_enc && Number(dev.pending_key_exp_ms) > Date.now()) {
      const apiKey = await decryptSecret(env, dev.pending_api_key_enc);
      await db.prepare("UPDATE re_helpers SET pending_api_key_enc = '', pending_key_exp_ms = 0, enroll_secret_hash = '' WHERE device_id = ?").bind(deviceId).run();
      return apiOk('Helper approved!', {
        status: 'approved',
        username: dev.username,
        device_id: dev.device_id,
        label: dev.label,
        api_key: apiKey,
      });
    }
    return apiOk('Key already picked up.', { status: 'key_already_collected' });
  }

  // Helper PC: heartbeat + optional schema structure upload (NO customer data!)
  if (action === 're_helper_heartbeat') {
    const auth = await verifyReHelperDevice(db, req);
    if (!auth.ok) return apiErr(auth.message, { revoked: Boolean(auth.revoked) });
    const now = Date.now();
    const nowIso = nowIstIso(now);
    const dbName = req.db_name ? String(req.db_name).replace(/.*[\\/]/, '').slice(0, 80) : '';
    let schemaStr = '';
    if (req.schema && typeof req.schema === 'object') {
      const s = JSON.stringify(req.schema);
      if (s.length <= 200000) schemaStr = s;
    }
    if (schemaStr) {
      await db.prepare("UPDATE re_helpers SET hostname = COALESCE(NULLIF(?, ''), hostname), os_info = COALESCE(NULLIF(?, ''), os_info), db_name = COALESCE(NULLIF(?, ''), db_name), schema_json = ?, last_heartbeat_ms = ?, last_heartbeat_at = ? WHERE device_id = ?")
        .bind(String(req.hostname || '').slice(0, 80), String(req.os_info || '').slice(0, 80), dbName, schemaStr, now, nowIso, auth.device.device_id).run();
    } else {
      await db.prepare("UPDATE re_helpers SET hostname = COALESCE(NULLIF(?, ''), hostname), os_info = COALESCE(NULLIF(?, ''), os_info), db_name = COALESCE(NULLIF(?, ''), db_name), last_heartbeat_ms = ?, last_heartbeat_at = ? WHERE device_id = ?")
        .bind(String(req.hostname || '').slice(0, 80), String(req.os_info || '').slice(0, 80), dbName, now, nowIso, auth.device.device_id).run();
    }
    return apiOk('Heartbeat recorded.', { username: auth.device.username, server_time: nowIso });
  }

  // Helper PC: poll for pending SQL query (0 D1 writes when idle!)
  if (action === 're_helper_poll_query') {
    const auth = await verifyReHelperDevice(db, req);
    if (!auth.ok) return apiErr(auth.message, { revoked: Boolean(auth.revoked) });
    const now = Date.now();
    const q = await db.prepare("SELECT query_id, sql_text, params_json, query_kind, max_rows, created_at_ms FROM re_queries WHERE helper_device_id = ? AND status = 'pending' ORDER BY created_at_ms ASC LIMIT 1")
      .bind(auth.device.device_id).first();
    if (!q) return apiOk('Idle', { query: null });
    if (now - Number(q.created_at_ms) > RE_QUERY_TTL_MS) {
      await db.prepare("DELETE FROM re_queries WHERE query_id = ?").bind(q.query_id).run();
      return apiOk('Idle', { query: null });
    }
    await db.prepare("UPDATE re_queries SET status = 'running' WHERE query_id = ? AND status = 'pending'").bind(q.query_id).run();
    let params = [];
    try { params = JSON.parse(q.params_json || '[]'); } catch {}
    return apiOk('Query assigned.', {
      query: {
        query_id: q.query_id,
        sql: q.sql_text,
        params: Array.isArray(params) ? params : [],
        query_kind: q.query_kind || 'sql',
        max_rows: Number(q.max_rows) || 500,
      },
    });
  }

  // Helper PC: submit query result back transiently for frontend pickup
  if (action === 're_helper_submit_result') {
    const auth = await verifyReHelperDevice(db, req);
    if (!auth.ok) return apiErr(auth.message, { revoked: Boolean(auth.revoked) });
    const qid = String(req.query_id || '').trim();
    if (!qid) return apiErr('query_id required.');
    const row = await db.prepare('SELECT query_id, helper_device_id FROM re_queries WHERE query_id = ?').bind(qid).first();
    if (!row || row.helper_device_id !== auth.device.device_id) return apiErr('Query not found or expired.');
    const now = Date.now();
    if (req.error) {
      await db.prepare("UPDATE re_queries SET status = 'error', error_text = ?, elapsed_ms = ?, completed_at_ms = ? WHERE query_id = ?")
        .bind(String(req.error).slice(0, 1000), Math.max(0, Number(req.elapsed_ms) || 0), now, qid).run();
      return apiOk('Error recorded.');
    }
    const payloadObj = {
      columns: Array.isArray(req.columns) ? req.columns : [],
      rows: Array.isArray(req.rows) ? req.rows : [],
      truncated: Boolean(req.truncated),
      schema: req.schema || null,
      meta: req.meta || null,
    };
    const encoded = JSON.stringify(payloadObj);
    if (encoded.length > RE_MAX_RESULT_BYTES) {
      await db.prepare("UPDATE re_queries SET status = 'error', error_text = ?, elapsed_ms = ?, completed_at_ms = ? WHERE query_id = ?")
        .bind(`Result too large (${Math.round(encoded.length / 1024)} KB). Narrow your filter or lower row limit.`, Math.max(0, Number(req.elapsed_ms) || 0), now, qid).run();
      return apiErr('Result exceeds relay size limit.');
    }
    await db.prepare("UPDATE re_queries SET status = 'done', result_json = ?, row_count = ?, elapsed_ms = ?, completed_at_ms = ? WHERE query_id = ?")
      .bind(encoded, Number(req.row_count ?? payloadObj.rows.length) || 0, Math.max(0, Number(req.elapsed_ms) || 0), now, qid).run();
    return apiOk('Result stored for pickup.');
  }

  // User / Admin: check Rule Engine status & pending/connected helpers
  if (action === 're_get_status') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const isAdmin = auth.user.account_type === 'admin';
    const enabled = Number(auth.user.rule_engine_enabled) === 1 || isAdmin;
    const scopeUser = (isAdmin && req.all_users) ? null : (isAdmin && req.username ? String(req.username).trim() : auth.user.username);
    const snap = await getReHelperSnapshot(db, scopeUser);
    return apiOk('Rule Engine status loaded.', {
      username: auth.user.username,
      is_admin: isAdmin,
      rule_engine_enabled: enabled,
      helper_status: snap,
    });
  }

  // User (for OWN helper) OR Admin (for ANY helper): approve pending helper
  if (action === 're_approve_helper') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const isAdmin = auth.user.account_type === 'admin';
    const deviceId = String(req.device_id || '').trim();
    const dev = await db.prepare('SELECT * FROM re_helpers WHERE device_id = ?').bind(deviceId).first();
    if (!dev) return apiErr('Helper device not found.');
    if (!isAdmin && dev.username !== auth.user.username) {
      return apiErr('You can only approve helper connections for your own account.');
    }
    if (!isAdmin && Number(auth.user.rule_engine_enabled) !== 1) {
      return apiErr('Rule Engine is not enabled for your account.');
    }
    const label = String(req.label || dev.label || dev.hostname || deviceId).trim().replace(/[^a-zA-Z0-9_.\- ]/g, '_').slice(0, 64);
    const apiKey = `reh_${randomHex(24)}`;
    const now = Date.now();
    await db.prepare(`
      UPDATE re_helpers SET status = 'approved', label = ?, api_key_hash = ?, pending_api_key_enc = ?, pending_key_exp_ms = ?, approved_by = ?, approved_at = ?, revoked_by = '', revoked_at = ''
      WHERE device_id = ?
    `).bind(label, await sha256Hex(apiKey), await encryptSecret(env, apiKey), now + WORKER_KEY_PICKUP_TTL_MS, auth.user.username, nowIstIso(now), deviceId).run();
    if (isAdmin) {
      await logAdminAudit(db, auth.user.username, 'approve_re_helper', `${dev.username}/${label}`, `host=${dev.hostname || ''}`);
    }
    const snap = await getReHelperSnapshot(db, (isAdmin && req.all_users) ? null : dev.username);
    return apiOk(`Helper "${label}" approved for ${dev.username}.`, { helper_status: snap });
  }

  // User (for OWN helper) OR Admin (for ANY helper): reject / revoke / remove
  if (action === 're_reject_helper' || action === 're_revoke_helper' || action === 're_remove_helper') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const isAdmin = auth.user.account_type === 'admin';
    const deviceId = String(req.device_id || '').trim();
    const dev = await db.prepare('SELECT * FROM re_helpers WHERE device_id = ?').bind(deviceId).first();
    if (!dev) return apiErr('Helper device not found.');
    if (!isAdmin && dev.username !== auth.user.username) {
      return apiErr('You can only manage helper connections for your own account.');
    }
    if (action === 're_remove_helper') {
      await db.prepare('DELETE FROM re_helpers WHERE device_id = ?').bind(deviceId).run();
      await db.prepare('DELETE FROM re_queries WHERE helper_device_id = ?').bind(deviceId).run();
      if (isAdmin) await logAdminAudit(db, auth.user.username, 'remove_re_helper', `${dev.username}/${dev.label || deviceId}`, '');
    } else {
      const st = action === 're_reject_helper' ? 'rejected' : 'revoked';
      await db.prepare("UPDATE re_helpers SET status = ?, api_key_hash = '', pending_api_key_enc = '', pending_key_exp_ms = 0, last_heartbeat_ms = 0, revoked_by = ?, revoked_at = ? WHERE device_id = ?")
        .bind(st, auth.user.username, nowIstIso(), deviceId).run();
      await db.prepare('DELETE FROM re_queries WHERE helper_device_id = ?').bind(deviceId).run();
      if (isAdmin) await logAdminAudit(db, auth.user.username, `${st}_re_helper`, `${dev.username}/${dev.label || deviceId}`, '');
    }
    const snap = await getReHelperSnapshot(db, (isAdmin && req.all_users) ? null : dev.username);
    return apiOk(`Helper updated.`, { helper_status: snap });
  }

  // User: submit read-only SQL / schema / meta query to own approved local helper
  if (action === 're_submit_query') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    if (Number(auth.user.rule_engine_enabled) !== 1 && auth.user.account_type !== 'admin') {
      return apiErr('Rule Engine is disabled for your account.');
    }
    const kind = ['sql', 'schema', 'meta', 'customers'].includes(String(req.query_kind || 'sql')) ? String(req.query_kind || 'sql') : 'sql';
    let sqlToRun = '';
    if (kind === 'sql') {
      const v = validateReadOnlySql(req.sql);
      if (!v.ok) return apiErr(v.error);
      sqlToRun = v.sql;
    } else {
      sqlToRun = kind; // 'schema', 'meta', or 'customers' handled directly inside helper
    }
    const now = Date.now();
    // Pick online approved helper (or specified device_id belonging to user)
    let helper = null;
    if (req.device_id) {
      helper = await db.prepare("SELECT * FROM re_helpers WHERE device_id = ? AND username = ? AND status = 'approved'").bind(String(req.device_id).trim(), auth.user.username).first();
    } else {
      const res = await db.prepare("SELECT * FROM re_helpers WHERE username = ? AND status = 'approved' ORDER BY last_heartbeat_ms DESC LIMIT 10").bind(auth.user.username).all();
      const rows = res.results || [];
      helper = rows.find((h) => (now - (Number(h.last_heartbeat_ms) || 0)) <= RE_HELPER_ONLINE_MS) || rows[0] || null;
    }
    if (!helper) return apiErr('No approved local Rule Engine helper connected. Start rule_engine_helper.py on your PC and accept the pairing request.', { needs_helper: true });
    if ((now - (Number(helper.last_heartbeat_ms) || 0)) > RE_HELPER_ONLINE_MS) {
      return apiErr(`Local helper "${helper.label || helper.device_id}" is offline. Please start rule_engine_helper.py on that PC.`, { helper_offline: true });
    }
    // Clean expired queries opportunistically
    try { await db.prepare('DELETE FROM re_queries WHERE username = ? AND created_at_ms < ?').bind(auth.user.username, now - RE_QUERY_TTL_MS).run(); } catch {}
    const qid = `req_${randomHex(10)}`;
    const params = Array.isArray(req.params) ? req.params.slice(0, 200) : [];
    const maxRows = Math.max(1, Math.min(RE_MAX_ROWS, parseInt(req.max_rows, 10) || 500));
    await db.prepare(`
      INSERT INTO re_queries (query_id, username, helper_device_id, sql_text, params_json, query_kind, max_rows, status, created_at_ms)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
    `).bind(qid, auth.user.username, helper.device_id, sqlToRun, JSON.stringify(params), kind, maxRows, now).run();
    return apiOk('Query queued for local helper.', { query_id: qid, helper_label: helper.label || helper.device_id });
  }

  // User: poll query result & DELETE immediately upon pickup (zero permanent customer data in D1!)
  if (action === 're_poll_query') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const qid = String(req.query_id || '').trim();
    if (!qid) return apiErr('query_id required.');
    const row = await db.prepare('SELECT * FROM re_queries WHERE query_id = ? AND username = ?').bind(qid, auth.user.username).first();
    if (!row) return apiErr('Query expired or not found.');
    if (row.status === 'pending' || row.status === 'running') {
      return apiOk('Waiting for local helper…', { status: row.status });
    }
    // Immediately purge ephemeral row after delivery!
    await db.prepare('DELETE FROM re_queries WHERE query_id = ?').bind(qid).run();
    if (row.status === 'error') {
      return apiErr(row.error_text || 'Query failed on local helper.', { status: 'error', elapsed_ms: Number(row.elapsed_ms) || 0 });
    }
    let payload = { columns: [], rows: [], truncated: false, schema: null, meta: null };
    try { payload = JSON.parse(row.result_json || '{}'); } catch {}
    return apiOk('Query completed.', {
      status: 'done',
      row_count: Number(row.row_count) || 0,
      elapsed_ms: Number(row.elapsed_ms) || 0,
      ...payload,
    });
  }

  // --- RULE ENGINE SAVED RULES / DNT / LOGS (Per-user metadata in D1) ---
  if (action === 're_get_rules') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    if (Number(auth.user.rule_engine_enabled) !== 1 && auth.user.account_type !== 'admin') return apiErr('Rule Engine is disabled for your account.');
    const res = await db.prepare('SELECT * FROM re_saved_rules WHERE username = ? ORDER BY updated_at DESC').bind(auth.user.username).all();
    const rules = (res.results || []).map((r) => ({
      rule_id: r.rule_id, name: r.name, description: r.description, match_mode: r.match_mode,
      exclude_dnd: Number(r.exclude_dnd) === 1,
      conditions: (() => { try { return JSON.parse(r.conditions_json || '[]'); } catch { return []; } })(),
      source_method: r.source_method || 'builder',
      is_template: Number(r.is_template) === 1,
      custom_sql: r.custom_sql || '',
      created_at: r.created_at, updated_at: r.updated_at,
    }));
    return apiOk('Rules loaded.', { rules });
  }

  if (action === 're_save_rule') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    if (Number(auth.user.rule_engine_enabled) !== 1 && auth.user.account_type !== 'admin') return apiErr('Rule Engine is disabled for your account.');
    const name = String(req.name || '').trim().slice(0, 120);
    if (!name) return apiErr('Rule name is required.');
    const rid = String(req.rule_id || '').trim().replace(/[^a-zA-Z0-9_-]/g, '') || randomHex(5);
    const matchMode = String(req.match_mode || 'all').toLowerCase() === 'any' ? 'any' : 'all';
    const exclDnd = req.exclude_dnd === false || Number(req.exclude_dnd) === 0 ? 0 : 1;
    const conds = Array.isArray(req.conditions) ? req.conditions : [];
    const customSql = String(req.custom_sql || '').trim().slice(0, 50000);
    if (customSql) {
      const v = validateReadOnlySql(customSql);
      if (!v.ok) return apiErr(v.error);
    }
    const nowIso = nowIstIso();
    const existing = await db.prepare('SELECT created_at FROM re_saved_rules WHERE username = ? AND rule_id = ?').bind(auth.user.username, rid).first();
    await db.prepare(`
      INSERT INTO re_saved_rules (username, rule_id, name, description, match_mode, exclude_dnd, conditions_json, source_method, is_template, custom_sql, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(username, rule_id) DO UPDATE SET
        name=excluded.name, description=excluded.description, match_mode=excluded.match_mode,
        exclude_dnd=excluded.exclude_dnd, conditions_json=excluded.conditions_json,
        source_method=excluded.source_method, is_template=excluded.is_template,
        custom_sql=excluded.custom_sql, updated_at=excluded.updated_at
    `).bind(
      auth.user.username, rid, name, String(req.description || '').trim().slice(0, 400),
      matchMode, exclDnd, JSON.stringify(conds), String(req.source_method || 'builder').slice(0, 32),
      req.is_template ? 1 : 0, customSql, (existing && existing.created_at) || nowIso, nowIso
    ).run();
    const all = await db.prepare('SELECT * FROM re_saved_rules WHERE username = ? ORDER BY updated_at DESC').bind(auth.user.username).all();
    return apiOk('Rule saved.', { rule_id: rid, rules: (all.results || []).map((r) => ({ ...r, exclude_dnd: Number(r.exclude_dnd) === 1, is_template: Number(r.is_template) === 1, conditions: (() => { try { return JSON.parse(r.conditions_json || '[]'); } catch { return []; } })() })) });
  }

  if (action === 're_duplicate_rule') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    if (Number(auth.user.rule_engine_enabled) !== 1 && auth.user.account_type !== 'admin') return apiErr('Rule Engine is disabled for your account.');
    const row = await db.prepare('SELECT * FROM re_saved_rules WHERE username = ? AND rule_id = ?').bind(auth.user.username, String(req.rule_id || '')).first();
    if (!row) return apiErr('Rule not found.');
    const newId = randomHex(5);
    const nowIso = nowIstIso();
    await db.prepare(`INSERT INTO re_saved_rules (username, rule_id, name, description, match_mode, exclude_dnd, conditions_json, source_method, is_template, custom_sql, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(auth.user.username, newId, `${row.name} (Copy)`.slice(0, 120), row.description, row.match_mode, row.exclude_dnd, row.conditions_json, row.source_method, row.is_template, row.custom_sql || '', nowIso, nowIso).run();
    return apiOk('Rule duplicated.', { rule_id: newId });
  }

  if (action === 're_delete_rule') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    if (Number(auth.user.rule_engine_enabled) !== 1 && auth.user.account_type !== 'admin') return apiErr('Rule Engine is disabled for your account.');
    await db.prepare('DELETE FROM re_saved_rules WHERE username = ? AND rule_id = ?').bind(auth.user.username, String(req.rule_id || '')).run();
    return apiOk('Rule deleted.');
  }

  if (action === 're_get_dnt') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    if (Number(auth.user.rule_engine_enabled) !== 1 && auth.user.account_type !== 'admin') return apiErr('Rule Engine is disabled for your account.');
    const res = await db.prepare('SELECT phone_number, reason, added_on FROM re_custom_dnt WHERE username = ? ORDER BY added_on DESC, phone_number ASC').bind(auth.user.username).all();
    return apiOk('DNT loaded.', { rows: res.results || [] });
  }

  if (action === 're_add_dnt') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    if (Number(auth.user.rule_engine_enabled) !== 1 && auth.user.account_type !== 'admin') return apiErr('Rule Engine is disabled for your account.');
    const phone = normalizeRePhone(req.phone_number);
    if (!phone) return apiErr('Enter a valid phone number.');
    await db.prepare(`INSERT INTO re_custom_dnt (username, phone_number, reason, added_on) VALUES (?, ?, ?, ?) ON CONFLICT(username, phone_number) DO UPDATE SET reason=excluded.reason, added_on=excluded.added_on`)
      .bind(auth.user.username, phone, String(req.reason || '').trim().slice(0, 255), nowIstIso().slice(0, 10)).run();
    return apiOk('Added to DNT list.', { phone_number: phone });
  }

  if (action === 're_remove_dnt') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    if (Number(auth.user.rule_engine_enabled) !== 1 && auth.user.account_type !== 'admin') return apiErr('Rule Engine is disabled for your account.');
    const phone = normalizeRePhone(req.phone_number) || String(req.phone_number || '').trim();
    await db.prepare('DELETE FROM re_custom_dnt WHERE username = ? AND phone_number = ?').bind(auth.user.username, phone).run();
    return apiOk('Removed from DNT list.');
  }

  if (action === 're_log_execution') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    if (Number(auth.user.rule_engine_enabled) !== 1 && auth.user.account_type !== 'admin') return apiErr('Rule Engine is disabled for your account.');
    const phones = Array.isArray(req.phones) ? req.phones.slice(0, 5000).map((p) => normalizeRePhone(p)).filter(Boolean) : [];
    const nowIso = nowIstIso();
    await db.prepare(`INSERT INTO re_execution_logs (username, rule_id, rule_name, execution_time, records_count, total_value, phones_json, message) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(auth.user.username, String(req.rule_id || 'preview').slice(0, 64), String(req.rule_name || 'Rule Export').slice(0, 120), nowIso, Math.max(0, Number(req.records_count) || phones.length), Number(req.total_value) || 0, JSON.stringify(phones), String(req.message || '').slice(0, 255)).run();
    return apiOk('Execution logged.');
  }

  if (action === 're_get_logs') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    if (Number(auth.user.rule_engine_enabled) !== 1 && auth.user.account_type !== 'admin') return apiErr('Rule Engine is disabled for your account.');
    const res = await db.prepare('SELECT execution_id, rule_id, rule_name, execution_time, records_count, total_value, message FROM re_execution_logs WHERE username = ? ORDER BY execution_id DESC LIMIT 50').bind(auth.user.username).all();
    return apiOk('Logs loaded.', { logs: res.results || [] });
  }

  // --- RECURRING SCHEDULED RULES (auto-fetch live DB + auto-trigger campaign) ---
  if (action === 're_get_schedules') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    if (Number(auth.user.rule_engine_enabled) !== 1 && auth.user.account_type !== 'admin') return apiErr('Rule Engine is disabled for your account.');
    const res = await db.prepare(`
      SELECT schedule_id, username, name, rule_id, conditions_json, match_mode, exclude_dnd, skip_suppressed,
             frequency, interval_days, day_of_week, day_of_month, run_time_ist, enabled,
             mode, template_name, language, header_type, image_filename, image_content_type,
             (CASE WHEN temp_image_b64 != '' OR r2_key != '' THEN 1 ELSE 0 END) AS has_image,
             executor, max_recipients, next_run_ms, next_run_at, pending_query_id,
             last_run_at, last_run_count, last_campaign_id, last_status, last_error,
             run_count, created_at, updated_at
      FROM re_scheduled_rules WHERE username = ? ORDER BY updated_at DESC LIMIT 100
    `).bind(auth.user.username).all();
    const schedules = (res.results || []).map((r) => ({
      ...r,
      enabled: Number(r.enabled) === 1,
      exclude_dnd: Number(r.exclude_dnd) === 1,
      skip_suppressed: Number(r.skip_suppressed) === 1,
      has_image: Number(r.has_image) === 1,
      conditions: (() => { try { return JSON.parse(r.conditions_json || '[]'); } catch { return []; } })(),
    }));
    return apiOk('Schedules loaded.', { schedules });
  }

  if (action === 're_save_schedule') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const u = auth.user;
    if (Number(u.rule_engine_enabled) !== 1 && u.account_type !== 'admin') return apiErr('Rule Engine is disabled for your account.');

    const name = String(req.name || '').trim().slice(0, 120);
    if (!name) return apiErr('Schedule name is required.');
    const frequency = ['daily', 'weekly', 'monthly', 'every_n_days'].includes(String(req.frequency || 'daily')) ? String(req.frequency || 'daily') : 'daily';
    const intervalDays = Math.max(1, Math.min(90, parseInt(req.interval_days, 10) || 1));
    const dayOfWeek = Math.max(0, Math.min(6, parseInt(req.day_of_week, 10) || 0));
    const dayOfMonth = Math.max(1, Math.min(28, parseInt(req.day_of_month, 10) || 1));
    const rawTime = String(req.run_time_ist || '18:00').trim();
    const tmMatch = rawTime.match(/^(\d{1,2}):(\d{2})$/);
    if (!tmMatch || Number(tmMatch[1]) > 23 || Number(tmMatch[2]) > 59) return apiErr('Run time must be valid HH:MM (IST).');
    const runTimeIst = `${String(Number(tmMatch[1])).padStart(2, '0')}:${tmMatch[2]}`;

    const mode = String(req.template_mode || 'existing').toLowerCase() === 'new' ? 'new' : 'existing';
    const language = String(req.language || u.default_language || 'en_US').trim() || 'en_US';
    const matchMode = String(req.match_mode || 'all').toLowerCase() === 'any' ? 'any' : 'all';
    const exclDnd = req.exclude_dnd === true || Number(req.exclude_dnd) === 1 ? 1 : 0;
    const skipSup = req.skip_suppressed === true || Number(req.skip_suppressed) === 1 ? 1 : 0;
    const conds = Array.isArray(req.conditions) ? req.conditions : [];
    const maxRecipients = Math.max(1, Math.min(5000, parseInt(req.max_recipients, 10) || 2000));
    const schedId = String(req.schedule_id || '').trim().replace(/[^a-zA-Z0-9_-]/g, '') || `rs_${randomHex(5)}`;
    const now = Date.now();
    const nowIso = nowIstIso(now);

    // Optional header file (stored in D1 base64 <= 1.2 MB so it auto-attaches forever, even past Meta's 30-day media expiry!)
    let b64 = String(req.image_base64 || '').trim();
    let imgBytes = null;
    let headerMeta = { headerType: 'NONE', contentType: '', filename: '' };
    if (b64) {
      if (b64.startsWith('data:') && b64.includes(',')) b64 = b64.split(',')[1];
      imgBytes = base64ToBytes(b64);
      const fileCheck = validateHeaderFileBytes(imgBytes, req.image_filename);
      if (!fileCheck.ok) return apiErr(fileCheck.error);
      headerMeta = fileCheck;
    }

    let templateName = String(req.template_name || '').trim();
    const token = await decryptSecret(env, u.access_token_enc);

    if (mode === 'new') {
      const sanitizedSuffix = String(req.template_prefix || '').toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '');
      const messageText = String(req.message_text || '').trim();
      const headerText = String(req.header_text || '').trim();
      const footerText = String(req.footer_text || '').trim();
      const category = String(req.category || 'MARKETING').toUpperCase() === 'UTILITY' ? 'UTILITY' : 'MARKETING';
      const callPhone = String(req.call_phone || '').trim();
      const callButtonText = String(req.call_button_text || '').trim();
      const websiteUrl = String(req.website_url || '').trim();
      const websiteButtonText = String(req.website_button_text || '').trim();
      if (!sanitizedSuffix) return apiErr('Template name is required when creating a new template.');
      if (!messageText || messageText.length > 1024) return apiErr('Body message must be 1–1024 characters.');
      if (messageText.includes('{{') || messageText.includes('}}')) return apiErr('Remove {{...}} placeholders from body; use static template text.');
      if (callPhone && !/^\+\d+$/.test(callPhone)) return apiErr('Call phone must be international format, e.g. +919876543210.');
      if (callPhone && !callButtonText) return apiErr('Enter a Call button label.');
      if (websiteUrl && !websiteUrl.startsWith('https://')) return apiErr('Website URL must start with https://.');
      if (websiteUrl && !websiteButtonText) return apiErr('Enter a Website button label.');

      const components = [];
      if (imgBytes && headerMeta.headerType !== 'NONE') {
        const hRes = await uploadTemplateHeaderHandle(u.graph_version, u.meta_app_id, token, imgBytes, headerMeta.contentType, headerMeta.filename);
        if (!hRes.ok) return apiErr(`Template header file upload failed: ${hRes.error}`);
        components.push({ type: 'HEADER', format: headerMeta.headerType, example: { header_handle: [hRes.handle] } });
      } else if (headerText) {
        headerMeta.headerType = 'TEXT';
        components.push({ type: 'HEADER', format: 'TEXT', text: headerText });
      }
      templateName = buildLockedTemplateName(u.username, req.template_prefix);
      components.push({ type: 'BODY', text: messageText });
      if (footerText) components.push({ type: 'FOOTER', text: footerText });
      const tplButtons = [];
      if (callPhone) tplButtons.push({ type: 'PHONE_NUMBER', text: callButtonText, phone_number: callPhone });
      if (websiteUrl) tplButtons.push({ type: 'URL', text: websiteButtonText, url: websiteUrl });
      if (tplButtons.length) components.push({ type: 'BUTTONS', buttons: tplButtons });

      const tplRes = await metaFetchJson('POST', graphUrl(u.graph_version, `${u.waba_id}/message_templates`), token, {
        name: templateName, language, category, components,
      });
      if (!tplRes.ok) return apiErr(`Template submission failed: ${tplRes.error}`);
      const tplId = String((tplRes.data && tplRes.data.id) || '');
      await db.prepare('INSERT OR REPLACE INTO user_templates (username, template_name, template_id, created_at) VALUES (?, ?, ?, ?)')
        .bind(u.username, templateName, tplId, nowIso).run();
    } else {
      if (!templateName) return apiErr('Select an existing approved template.');
      const own = await db.prepare('SELECT 1 AS ok FROM user_templates WHERE username = ? AND template_name = ?').bind(u.username, templateName).first();
      if (!own && !templateName.toLowerCase().startsWith(`${u.username.toLowerCase()}_`)) {
        return apiErr('You can only schedule templates created by your own account.');
      }
      const preDef = await fetchTemplateMetaDef(u.graph_version, u.waba_id, token, templateName);
      if (preDef.ok && ['IMAGE', 'VIDEO', 'DOCUMENT'].includes(preDef.headerFormat) && !b64) {
        return apiErr(`This template has a ${preDef.headerFormat} header. Please attach the ${preDef.headerFormat.toLowerCase()} file while scheduling.`);
      }
      if (preDef.ok && ['IMAGE', 'VIDEO', 'DOCUMENT'].includes(preDef.headerFormat)) {
        headerMeta.headerType = preDef.headerFormat;
      }
    }

    const nextRunMs = computeNextRunIstMs({ frequency, interval_days: intervalDays, day_of_week: dayOfWeek, day_of_month: dayOfMonth, run_time_ist: runTimeIst }, now);
    const nextRunAt = nowIstIso(nextRunMs);
    const existing = await db.prepare('SELECT created_at FROM re_scheduled_rules WHERE schedule_id = ? AND username = ?').bind(schedId, u.username).first();

    await db.prepare(`
      INSERT INTO re_scheduled_rules (
        schedule_id, username, name, rule_id, conditions_json, match_mode, exclude_dnd, skip_suppressed,
        frequency, interval_days, day_of_week, day_of_month, run_time_ist, enabled,
        mode, template_name, language, header_type, media_id, image_filename, image_content_type, temp_image_b64, r2_key,
        executor, max_recipients, next_run_ms, next_run_at, last_status, last_error, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, '', ?, ?, ?, '', 'auto', ?, ?, ?, 'scheduled', '', ?, ?)
      ON CONFLICT(schedule_id) DO UPDATE SET
        name=excluded.name, rule_id=excluded.rule_id, conditions_json=excluded.conditions_json,
        match_mode=excluded.match_mode, exclude_dnd=excluded.exclude_dnd, skip_suppressed=excluded.skip_suppressed,
        frequency=excluded.frequency, interval_days=excluded.interval_days,
        day_of_week=excluded.day_of_week, day_of_month=excluded.day_of_month,
        run_time_ist=excluded.run_time_ist, mode=excluded.mode,
        template_name=excluded.template_name, language=excluded.language,
        header_type=excluded.header_type, image_filename=excluded.image_filename,
        image_content_type=excluded.image_content_type, temp_image_b64=excluded.temp_image_b64,
        max_recipients=excluded.max_recipients, next_run_ms=excluded.next_run_ms,
        next_run_at=excluded.next_run_at, last_status='scheduled', last_error='', updated_at=excluded.updated_at
    `).bind(
      schedId, u.username, name, String(req.rule_id || '').slice(0, 64), JSON.stringify(conds), matchMode, exclDnd, skipSup,
      frequency, intervalDays, dayOfWeek, dayOfMonth, runTimeIst,
      mode, templateName, language, headerMeta.headerType || 'NONE', headerMeta.filename || '', headerMeta.contentType || '', b64,
      maxRecipients, nextRunMs, nextRunAt, (existing && existing.created_at) || nowIso, nowIso
    ).run();

    return apiOk(
      mode === 'new'
        ? `Schedule saved & template "${templateName}" submitted for approval! Next run: ${nextRunAt}`
        : `Rule scheduled (${frequency} at ${runTimeIst} IST). Next run: ${nextRunAt}`,
      { schedule_id: schedId, template_name: templateName, next_run_at: nextRunAt }
    );
  }

  if (action === 're_toggle_schedule') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const sid = String(req.schedule_id || '').trim();
    const row = await db.prepare('SELECT * FROM re_scheduled_rules WHERE schedule_id = ? AND username = ?').bind(sid, auth.user.username).first();
    if (!row) return apiErr('Schedule not found.');
    const nextEn = req.enabled ? 1 : 0;
    const now = Date.now();
    const nextMs = nextEn ? computeNextRunIstMs(row, now) : row.next_run_ms;
    await db.prepare('UPDATE re_scheduled_rules SET enabled = ?, next_run_ms = ?, next_run_at = ?, last_status = ?, pending_query_id = \'\', updated_at = ? WHERE schedule_id = ? AND username = ?')
      .bind(nextEn, nextMs, nowIstIso(nextMs), nextEn ? 'scheduled' : 'paused', nowIstIso(now), sid, auth.user.username).run();
    return apiOk(nextEn ? 'Schedule resumed.' : 'Schedule paused.');
  }

  if (action === 're_delete_schedule') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const sid = String(req.schedule_id || '').trim();
    const row = await db.prepare('SELECT pending_query_id FROM re_scheduled_rules WHERE schedule_id = ? AND username = ?').bind(sid, auth.user.username).first();
    if (row && row.pending_query_id) {
      try { await db.prepare('DELETE FROM re_queries WHERE query_id = ?').bind(row.pending_query_id).run(); } catch {}
    }
    await db.prepare('DELETE FROM re_scheduled_rules WHERE schedule_id = ? AND username = ?').bind(sid, auth.user.username).run();
    return apiOk('Schedule deleted.');
  }

  if (action === 're_run_schedule_now') {
    const auth = await requireSession(db, req, false);
    if (!auth.ok) return apiErr(auth.message, { unauthorized: true });
    const sid = String(req.schedule_id || '').trim();
    const row = await db.prepare('SELECT schedule_id FROM re_scheduled_rules WHERE schedule_id = ? AND username = ?').bind(sid, auth.user.username).first();
    if (!row) return apiErr('Schedule not found.');
    const now = Date.now();
    await db.prepare("UPDATE re_scheduled_rules SET enabled = 1, next_run_ms = ?, next_run_at = ?, pending_query_id = '', last_status = 'waiting_helper', last_error = 'Queued to run on next tick (~1 min)…', updated_at = ? WHERE schedule_id = ? AND username = ?")
      .bind(now - 1000, nowIstIso(now), nowIstIso(now), sid, auth.user.username).run();
    return apiOk('Schedule queued! It will fetch live customers and trigger within ~1 minute.');
  }

  return apiErr(`Unknown action: ${action}`);
}

/* =========================================================================
 * CRON TRIGGER (1-MINUTE TEMPLATE APPROVAL & CLOUD TURBO DISPATCH)
 * ========================================================================= */

async function processSingleCronJob(db, env, job) {
  const user = await db.prepare('SELECT * FROM users WHERE username = ?').bind(job.username).first();
  if (!user) { await finalizeJob(db, job, 'error', 'User account not found.'); return; }
  if (Number(job.cancel_requested) === 1) { await finalizeJob(db, job, 'cancelled', 'Cancelled by user.'); return; }

  const token = await decryptSecret(env, user.access_token_enc);
  const now = Date.now();
  const nowIso = nowIstIso(now);

  if (job.phase === 'scheduled') {
    const schedMs = Number(job.scheduled_at_ms) || 0;
    if (schedMs > now) return; // Still waiting for scheduled IST time
    let logs = addJobLogArray(job.logs_json, `Scheduled time reached (${job.scheduled_at || nowIso})! Starting delivery now.`);
    if (job.executor === 'worker') {
      await db.batch([
        db.prepare("UPDATE campaign_jobs SET phase = 'sending', approval_status = 'APPROVED', updated_at = ?, logs_json = ? WHERE id = ?").bind(nowIso, logs, job.id),
        db.prepare("INSERT OR IGNORE INTO worker_queue (campaign_id, username, status, worker_id, lease_expires_ms, queued_at_ms, updated_at) VALUES (?, ?, 'queued', '', 0, ?, ?)").bind(job.id, job.username, now, nowIso),
      ]);
      return;
    }
    const headerType = String(job.header_type || ((job.temp_image_b64 || job.r2_key) ? 'IMAGE' : 'NONE')).toUpperCase();
    let mediaId = job.media_id || '';
    if (headerType !== 'NONE' && headerType !== 'TEXT' && !mediaId) {
      let imgBytes = null;
      if (job.r2_key && env.MEDIA_BUCKET) {
        const obj = await env.MEDIA_BUCKET.get(job.r2_key);
        if (obj) imgBytes = new Uint8Array(await obj.arrayBuffer());
      } else if (job.temp_image_b64) {
        imgBytes = base64ToBytes(job.temp_image_b64);
      }
      if (!imgBytes) { await finalizeJob(db, job, 'error', 'Scheduled campaign header file missing.', env); return; }
      const up = await uploadMediaBytes(user.graph_version, user.phone_number_id, token, imgBytes, job.image_content_type || 'application/octet-stream', job.image_filename || 'header_file');
      if (!up.ok) { await finalizeJob(db, job, 'error', `Media upload failed: ${up.error}`, env); return; }
      mediaId = up.media_id;
      if (job.r2_key) await deleteR2Safe(env, job.r2_key);
      logs = addJobLogArray(logs, `Uploaded scheduled ${headerType.toLowerCase()} (media_id: ${mediaId}).`);
    }
    let nextExec = job.executor, dispatched = 0, dispMs = 0;
    if (job.executor === 'github') {
      const d = await dispatchGitHubWorker(env, job.id);
      if (d.ok) { dispatched = 1; dispMs = now; logs = addJobLogArray(logs, 'Cloud Turbo sender dispatched!'); }
      else { nextExec = 'webapp'; logs = addJobLogArray(logs, `Cloud Turbo dispatch failed (${d.error}). Falling back to Cloud Background.`, 'warning'); }
    }
    await db.prepare("UPDATE campaign_jobs SET phase = 'sending', executor = ?, approval_status = 'APPROVED', media_id = ?, temp_image_b64 = '', r2_key = '', github_dispatched = ?, github_dispatched_ms = ?, updated_at = ?, logs_json = ? WHERE id = ?")
      .bind(nextExec, mediaId, dispatched, dispMs, nowIso, logs, job.id).run();
    return;
  }

  if (job.phase === 'awaiting_approval') {
    const res = await metaFetchJson('GET', graphUrl(user.graph_version, `${user.waba_id}/message_templates?name=${encodeURIComponent(job.template_name)}&fields=name,status`), token);
    if (!res.ok) {
      await db.prepare('UPDATE campaign_jobs SET logs_json = ?, updated_at = ? WHERE id = ?')
        .bind(addJobLogArray(job.logs_json, `Approval check warning: ${res.error}`, 'warning'), nowIso, job.id).run();
      return;
    }
    const items = Array.isArray(res.data.data) ? res.data.data : [];
    const st = items.length ? String(items[0].status || 'UNKNOWN').toUpperCase() : 'NOT_FOUND';
    const checks = (Number(job.checks_done) || 0) + 1;
    let logs = addJobLogArray(job.logs_json, `Approval check #${checks}: ${st}`);

    if (st === 'APPROVED') {
      const schedMs = Number(job.scheduled_at_ms) || 0;
      if (schedMs > now) {
        logs = addJobLogArray(logs, `Template APPROVED! Holding until scheduled time: ${job.scheduled_at || ''} IST.`);
        await db.prepare("UPDATE campaign_jobs SET phase = 'scheduled', approval_status = 'APPROVED', checks_done = ?, updated_at = ?, logs_json = ? WHERE id = ?")
          .bind(checks, nowIso, logs, job.id).run();
        return;
      }
      const headerType = String(job.header_type || ((job.temp_image_b64 || job.r2_key) ? 'IMAGE' : 'NONE')).toUpperCase();
      let mediaId = job.media_id || '';
      if (headerType !== 'NONE' && headerType !== 'TEXT') {
        let imgBytes = null;
        if (job.r2_key && env.MEDIA_BUCKET) {
          const obj = await env.MEDIA_BUCKET.get(job.r2_key);
          if (obj) imgBytes = new Uint8Array(await obj.arrayBuffer());
        } else if (job.temp_image_b64) {
          imgBytes = base64ToBytes(job.temp_image_b64);
        }
        if (!imgBytes) { await finalizeJob(db, job, 'error', 'Campaign header file missing.', env); return; }
        const up = await uploadMediaBytes(user.graph_version, user.phone_number_id, token, imgBytes, job.image_content_type || 'application/octet-stream', job.image_filename || 'header_file');
        if (!up.ok) { await finalizeJob(db, job, 'error', `Media upload failed: ${up.error}`, env); return; }
        mediaId = up.media_id;
        if (job.r2_key) await deleteR2Safe(env, job.r2_key);
        logs = addJobLogArray(logs, `Template APPROVED! Uploaded ${headerType.toLowerCase()} (media_id: ${mediaId}).`);
      } else {
        logs = addJobLogArray(logs, `Template APPROVED! Starting ${headerType === 'TEXT' ? 'text-header' : 'text-only'} delivery.`);
      }

      let nextExec = job.executor;
      let dispatched = 0, dispMs = 0;
      if (job.executor === 'github') {
        const d = await dispatchGitHubWorker(env, job.id);
        if (d.ok) {
          dispatched = 1; dispMs = now;
          logs = addJobLogArray(logs, 'Cloud Turbo sender dispatched! Starting high-speed delivery (~15-30s startup).');
        } else {
          nextExec = 'webapp';
          logs = addJobLogArray(logs, `Cloud Turbo dispatch failed (${d.error}). Falling back to Cloud Background.`, 'warning');
        }
      }
      await db.prepare(`
        UPDATE campaign_jobs SET phase = 'sending', executor = ?, approval_status = 'APPROVED', media_id = ?, temp_image_b64 = '', r2_key = '',
            checks_done = ?, github_dispatched = ?, github_dispatched_ms = ?, updated_at = ?, logs_json = ? WHERE id = ?
      `).bind(nextExec, mediaId, checks, dispatched, dispMs, nowIso, logs, job.id).run();
      return;
    }

    if (['REJECTED', 'PAUSED', 'DISABLED', 'NOT_FOUND'].includes(st)) {
      await finalizeJob(db, { ...job, checks_done: checks, logs_json: logs }, 'rejected', `Template status is ${st}`);
      return;
    }
    if (now > Number(job.deadline_ms || 0)) {
      await finalizeJob(db, { ...job, checks_done: checks, logs_json: logs }, 'error', 'Template approval timed out after 24 hours.');
      return;
    }
    await db.prepare('UPDATE campaign_jobs SET approval_status = ?, checks_done = ?, updated_at = ?, logs_json = ? WHERE id = ?')
      .bind(st, checks, nowIso, logs, job.id).run();
    return;
  }

  if (job.phase === 'sending' && job.executor === 'github') {
    if (job.worker_id) return; // Runner already claimed & owns sending
    if (Number(job.github_dispatched) === 1 && (now - Number(job.github_dispatched_ms)) < WORKER_LEASE_TIMEOUT_MS) return;
    if (Number(job.github_dispatched) === 0) {
      const d = await dispatchGitHubWorker(env, job.id);
      if (d.ok) {
        await db.prepare('UPDATE campaign_jobs SET github_dispatched = 1, github_dispatched_ms = ?, logs_json = ?, updated_at = ? WHERE id = ?')
          .bind(now, addJobLogArray(job.logs_json, 'Cloud Turbo dispatched!'), nowIso, job.id).run();
        return;
      }
    }
    // Fallback to Cloud Background only if unclaimed >5 min
    await db.prepare("UPDATE campaign_jobs SET executor = 'webapp', logs_json = ?, updated_at = ? WHERE id = ?")
      .bind(addJobLogArray(job.logs_json, 'Cloud Turbo unclaimed >5 min; falling back to Cloud Background.', 'warning'), nowIso, job.id).run();
    job.executor = 'webapp';
  }

  if (job.phase === 'sending' && job.executor === 'webapp') {
    const allPhones = JSON.parse(job.phones_json || '[]');
    const startIdx = Number(job.next_index) || 0;
    const chunk = allPhones.slice(startIdx, startIdx + CRON_WEBAPP_BATCH);
    if (!chunk.length) { await finalizeJob(db, job, 'completed'); return; }
    let bSent = 0, bFail = 0;
    const events = [];
    const sentPhones = [];
    const headerComps = buildTemplateHeaderSendComponent(job.header_type || (job.media_id ? 'IMAGE' : 'NONE'), job.media_id, job.image_filename);
    const tplDefSend = await fetchTemplateMetaDef(user.graph_version, user.waba_id, token, job.template_name);
    const btnComps = tplDefSend.ok ? buildTemplateButtonSendComponents(tplDefSend.components) : [];
    const sendComps = [...headerComps, ...btnComps];
    let firstErr = '';
    for (const phone of chunk) {
      const tplObj = { name: job.template_name, language: { code: job.language } };
      if (sendComps.length) tplObj.components = sendComps;
      const res = await metaFetchJson('POST', graphUrl(user.graph_version, `${user.phone_number_id}/messages`), token, {
        messaging_product: 'whatsapp', recipient_type: 'individual', to: phone, type: 'template',
        template: tplObj,
      });
      if (res.ok) {
        bSent++;
        sentPhones.push(phone);
        const msgId = (res.data.messages && res.data.messages[0] && res.data.messages[0].id) || '';
        if (msgId) events.push({ message_id: msgId, username: job.username, campaign_id: job.id, template_name: job.template_name, phone, status: 'sent', sent_at: nowIso });
      } else {
        bFail++;
        const errMsg = String(res.error || 'Send failed').slice(0, 200);
        if (!firstErr) firstErr = errMsg;
        events.push({ message_id: `fail_${job.id}_${normalizeDigits(phone)}_${now}`, username: job.username, campaign_id: job.id, template_name: job.template_name, phone, status: 'failed', sent_at: nowIso, error: errMsg });
      }
    }
    if (events.length) {
      await registerMessageEvents(db, events);
    }
    if (sentPhones.length) {
      try { await markContactsSent(db, job.username, job.id, sentPhones, nowIso); } catch (err) { console.error('Cron contact history warn:', err); }
    }
    const nextIdx = startIdx + chunk.length;
    const sentCnt = (Number(job.sent_count) || 0) + bSent;
    const failCnt = (Number(job.failed_count) || 0) + bFail;
    const logs = addJobLogArray(job.logs_json, `Sent batch ${startIdx + 1}-${nextIdx} of ${allPhones.length} (${sentCnt} accepted, ${failCnt} failed).${firstErr ? ` Last err: ${firstErr}` : ''}`, firstErr ? 'warning' : 'info');
    await db.prepare('UPDATE campaign_jobs SET next_index = ?, sent_count = ?, failed_count = ?, updated_at = ?, logs_json = ? WHERE id = ?')
      .bind(nextIdx, sentCnt, failCnt, nowIso, logs, job.id).run();
    if (nextIdx >= allPhones.length) {
      await finalizeJob(db, { ...job, sent_count: sentCnt, failed_count: failCnt, logs_json: logs }, 'completed');
    }
  }
}

function computeNextRunIstMs(sched, fromMs = Date.now()) {
  const IST_OFF = 330 * 60 * 1000;
  const parts = String((sched && sched.run_time_ist) || '18:00').split(':');
  const hh = Math.max(0, Math.min(23, parseInt(parts[0], 10) || 18));
  const mm = Math.max(0, Math.min(59, parseInt(parts[1], 10) || 0));
  const freq = String((sched && sched.frequency) || 'daily');
  const intDays = Math.max(1, Math.min(90, parseInt(sched && sched.interval_days, 10) || 1));
  const targetDow = Math.max(0, Math.min(6, parseInt(sched && sched.day_of_week, 10) || 0));
  const targetDom = Math.max(1, Math.min(28, parseInt(sched && sched.day_of_month, 10) || 1));

  // Work in IST-shifted UTC calendar components
  const baseIst = new Date(fromMs + IST_OFF);
  const mkIstUtcMs = (y, m, d) => Date.UTC(y, m, d, hh, mm, 0, 0) - IST_OFF;

  let y = baseIst.getUTCFullYear();
  let m = baseIst.getUTCMonth();
  let d = baseIst.getUTCDate();

  if (freq === 'weekly') {
    let candidate = mkIstUtcMs(y, m, d);
    const curDow = baseIst.getUTCDay();
    let delta = (targetDow - curDow + 7) % 7;
    candidate = mkIstUtcMs(y, m, d + delta);
    if (candidate <= fromMs + 30000) candidate = mkIstUtcMs(y, m, d + delta + 7);
    return candidate;
  }
  if (freq === 'monthly') {
    let candidate = mkIstUtcMs(y, m, targetDom);
    if (candidate <= fromMs + 30000) candidate = mkIstUtcMs(y, m + 1, targetDom);
    return candidate;
  }
  if (freq === 'every_n_days') {
    let candidate = mkIstUtcMs(y, m, d);
    if (candidate <= fromMs + 30000) candidate = mkIstUtcMs(y, m, d + intDays);
    return candidate;
  }
  // daily
  let candidate = mkIstUtcMs(y, m, d);
  if (candidate <= fromMs + 30000) candidate = mkIstUtcMs(y, m, d + 1);
  return candidate;
}

async function processDueRuleSchedules(db, env) {
  const now = Date.now();
  const nowIso = nowIstIso(now);
  let rows = [];
  try {
    const res = await db.prepare("SELECT * FROM re_scheduled_rules WHERE enabled = 1 AND (next_run_ms <= ? OR pending_query_id != '') ORDER BY next_run_ms ASC LIMIT 3").bind(now).all();
    rows = res.results || [];
  } catch {
    return; // Table not created yet
  }
  for (const s of rows) {
    try {
      // Phase A: Schedule due -> dispatch live customer query to user's local helper
      if (!s.pending_query_id) {
        const hRes = await db.prepare("SELECT device_id, label, last_heartbeat_ms FROM re_helpers WHERE username = ? AND status = 'approved' ORDER BY last_heartbeat_ms DESC LIMIT 5").bind(s.username).all();
        const helper = (hRes.results || []).find((h) => (now - (Number(h.last_heartbeat_ms) || 0)) <= RE_HELPER_ONLINE_MS);
        if (!helper) {
          // Local PC offline at due time -> SKIP this run, advance to next scheduled time, and log it!
          const nextMs = computeNextRunIstMs(s, now);
          const nextAt = nowIstIso(nextMs);
          await db.prepare("UPDATE re_scheduled_rules SET next_run_ms = ?, next_run_at = ?, last_run_at = ?, last_run_count = 0, last_status = 'skipped', last_error = 'Skipped: local helper PC was offline at due time.', updated_at = ? WHERE schedule_id = ?")
            .bind(nextMs, nextAt, nowIso, nowIso, s.schedule_id).run();
          await db.prepare("INSERT INTO re_execution_logs (username, rule_id, rule_name, execution_time, records_count, total_value, phones_json, message) VALUES (?, ?, ?, ?, 0, 0, '[]', ?)")
            .bind(s.username, s.rule_id || s.schedule_id, `[Scheduled] ${s.name}`, nowIso, 'Skipped: local helper PC was offline at due time.').run();
          continue;
        }
        let customDnt = [];
        try {
          const dRes = await db.prepare('SELECT phone_number FROM re_custom_dnt WHERE username = ?').bind(s.username).all();
          customDnt = (dRes.results || []).map((r) => r.phone_number);
        } catch {}
        let conds = [];
        try { conds = JSON.parse(s.conditions_json || '[]'); } catch {}
        const qid = `rsq_${randomHex(8)}`;
        const spec = {
          preset: 'all',
          conditions: conds,
          match_mode: s.match_mode || 'all',
          exclude_dnd: Number(s.exclude_dnd) === 1,
          phones_only: true,
          export_all: true,
          custom_dnt: customDnt,
        };
        await db.prepare(`INSERT INTO re_queries (query_id, username, helper_device_id, sql_text, params_json, query_kind, max_rows, status, created_at_ms) VALUES (?, ?, ?, 'customers', ?, 'customers', 2000, 'pending', ?)`)
          .bind(qid, s.username, helper.device_id, JSON.stringify([spec]), now).run();
        await db.prepare("UPDATE re_scheduled_rules SET pending_query_id = ?, pending_started_ms = ?, last_status = 'waiting_helper', last_error = 'Fetching latest customers from local DB…', updated_at = ? WHERE schedule_id = ?")
          .bind(qid, now, nowIso, s.schedule_id).run();
        continue;
      }

      // Phase B: Poll pending helper result
      const qRow = await db.prepare('SELECT * FROM re_queries WHERE query_id = ?').bind(s.pending_query_id).first();
      if (!qRow) {
        await db.prepare("UPDATE re_scheduled_rules SET pending_query_id = '', pending_started_ms = 0, last_error = 'Query expired — retrying shortly.', updated_at = ? WHERE schedule_id = ?")
          .bind(nowIso, s.schedule_id).run();
        continue;
      }
      if (qRow.status === 'pending' || qRow.status === 'running') {
        if (now - (Number(s.pending_started_ms) || 0) > 180000) {
          await db.prepare('DELETE FROM re_queries WHERE query_id = ?').bind(s.pending_query_id).run();
          await db.prepare("UPDATE re_scheduled_rules SET pending_query_id = '', pending_started_ms = 0, last_error = 'Local helper timed out — retrying.', updated_at = ? WHERE schedule_id = ?")
            .bind(nowIso, s.schedule_id).run();
        }
        continue;
      }
      // Immediately purge ephemeral relay row
      await db.prepare('DELETE FROM re_queries WHERE query_id = ?').bind(s.pending_query_id).run();
      const nextMs = computeNextRunIstMs(s, now);
      const nextAt = nowIstIso(nextMs);

      if (qRow.status === 'error') {
        await db.prepare("UPDATE re_scheduled_rules SET pending_query_id = '', pending_started_ms = 0, next_run_ms = ?, next_run_at = ?, last_status = 'error', last_error = ?, updated_at = ? WHERE schedule_id = ?")
          .bind(nextMs, nextAt, String(qRow.error_text || 'Helper query failed').slice(0, 300), nowIso, s.schedule_id).run();
        continue;
      }

      let payload = { rows: [] };
      try { payload = JSON.parse(qRow.result_json || '{}'); } catch {}
      const rawPhones = (payload.rows || []).map((r) => (Array.isArray(r) ? r[0] : r)).filter(Boolean);
      const cap = Math.max(1, Math.min(5000, Number(s.max_recipients) || 2000));
      const cleanSet = new Set();
      for (const p of rawPhones) {
        const digits = String(p).replace(/\D+/g, '');
        if (!digits) continue;
        // Auto-prepend 91 for 10-digit Indian numbers when coming straight from customer.db
        const full = digits.length === 10 ? `91${digits}` : digits;
        const norm = normalizePhoneStrict(full);
        if (norm) cleanSet.add(norm);
        if (cleanSet.size >= cap) break;
      }
      let phones = Array.from(cleanSet);
      // Only skip suppressed / opt-out numbers when explicitly checked on the schedule!
      if (Number(s.skip_suppressed) === 1) {
        try {
          const supRes = await db.prepare('SELECT phone FROM suppressions WHERE username = ?').bind(s.username).all();
          const supSet = new Set((supRes.results || []).map((r) => r.phone));
          if (supSet.size) phones = phones.filter((p) => !supSet.has(p));
        } catch {}
      }

      if (!phones.length) {
        await db.prepare("UPDATE re_scheduled_rules SET pending_query_id = '', pending_started_ms = 0, next_run_ms = ?, next_run_at = ?, last_run_at = ?, last_run_count = 0, last_status = 'skipped', last_error = '0 eligible recipients matched as of execution date.', updated_at = ? WHERE schedule_id = ?")
          .bind(nextMs, nextAt, nowIso, nowIso, s.schedule_id).run();
        continue;
      }

      const u = await db.prepare('SELECT * FROM users WHERE username = ?').bind(s.username).first();
      if (!u || u.account_status !== 'enable') {
        await db.prepare("UPDATE re_scheduled_rules SET pending_query_id = '', pending_started_ms = 0, enabled = 0, last_status = 'error', last_error = 'User account disabled or missing.', updated_at = ? WHERE schedule_id = ?")
          .bind(nowIso, s.schedule_id).run();
        continue;
      }
      // If user already has an active campaign, defer 2 minutes cleanly
      const busy = await db.prepare("SELECT id FROM campaign_jobs WHERE username = ? AND phase IN ('awaiting_approval','sending','uploading_image') LIMIT 1").bind(u.username).first();
      if (busy) {
        await db.prepare("UPDATE re_scheduled_rules SET pending_query_id = '', pending_started_ms = 0, next_run_ms = ?, next_run_at = ?, last_status = 'waiting_helper', last_error = 'Another campaign is active — will retry in 2 min.', updated_at = ? WHERE schedule_id = ?")
          .bind(now + 120000, nowIstIso(now + 120000), nowIso, s.schedule_id).run();
        continue;
      }

      const token = await decryptSecret(env, u.access_token_enc);
      // Verify template is APPROVED before deducting balance!
      const tplDef = await fetchTemplateMetaDef(u.graph_version, u.waba_id, token, s.template_name);
      if (tplDef.ok && tplDef.status && tplDef.status !== 'APPROVED') {
        if (tplDef.status === 'REJECTED') {
          await db.prepare("UPDATE re_scheduled_rules SET pending_query_id = '', pending_started_ms = 0, enabled = 0, last_status = 'error', last_error = ?, updated_at = ? WHERE schedule_id = ?")
            .bind(`Template rejected by Meta: ${tplDef.rejectedReason || 'Check Templates tab'}`.slice(0, 300), nowIso, s.schedule_id).run();
        } else {
          await db.prepare("UPDATE re_scheduled_rules SET pending_query_id = '', pending_started_ms = 0, next_run_ms = ?, next_run_at = ?, last_status = 'waiting_helper', last_error = ?, updated_at = ? WHERE schedule_id = ?")
            .bind(now + 15 * 60000, nowIstIso(now + 15 * 60000), `Template status is ${tplDef.status} — rechecking in 15 min.`, nowIso, s.schedule_id).run();
        }
        continue;
      }

      // Atomic balance check & deduction
      const curBal = Number(u.message_balance) || 0;
      if (curBal < phones.length) {
        await db.prepare("UPDATE re_scheduled_rules SET pending_query_id = '', pending_started_ms = 0, next_run_ms = ?, next_run_at = ?, last_status = 'error', last_error = ?, updated_at = ? WHERE schedule_id = ?")
          .bind(nextMs, nextAt, `Insufficient balance: need ${phones.length}, have ${curBal}.`, nowIso, s.schedule_id).run();
        continue;
      }
      const ded = await db.prepare('UPDATE users SET message_balance = message_balance - ?, updated_at = ? WHERE username = ? AND message_balance >= ?')
        .bind(phones.length, nowIso, u.username, phones.length).run();
      if (!Number(ded && ded.meta && ded.meta.changes)) {
        await db.prepare("UPDATE re_scheduled_rules SET pending_query_id = '', pending_started_ms = 0, next_run_ms = ?, next_run_at = ?, last_status = 'error', last_error = 'Insufficient balance.', updated_at = ? WHERE schedule_id = ?")
          .bind(nextMs, nextAt, nowIso, s.schedule_id).run();
        continue;
      }

      // Upload saved header media fresh if needed
      const workerSnap = await getWorkerStatusSnapshot(db, env);
      const resolvedExecutor = resolvePreferredEngine(u, phones.length, workerSnap);
      const campaignId = randomHex(5);
      let mediaId = '';
      if (s.temp_image_b64 && ['IMAGE', 'VIDEO', 'DOCUMENT'].includes(String(s.header_type || '').toUpperCase())) {
        const bytes = base64ToBytes(s.temp_image_b64);
        const mRes = await uploadMediaBytes(u.graph_version, u.phone_number_id, token, bytes, s.image_content_type || 'image/jpeg', s.image_filename || 'header.jpg');
        if (!mRes.ok) {
          await db.prepare('UPDATE users SET message_balance = message_balance + ? WHERE username = ?').bind(phones.length, u.username).run();
          await db.prepare("UPDATE re_scheduled_rules SET pending_query_id = '', pending_started_ms = 0, next_run_ms = ?, next_run_at = ?, last_status = 'error', last_error = ?, updated_at = ? WHERE schedule_id = ?")
            .bind(nextMs, nextAt, `Header media upload failed: ${mRes.error}`.slice(0, 300), nowIso, s.schedule_id).run();
          continue;
        }
        mediaId = mRes.id;
      }

      const logs = addJobLogArray('[]', `Auto-triggered by Scheduled Rule "${s.name}" (${s.frequency}) with ${phones.length} live matched customer(s).`);
      await db.prepare(`
        INSERT INTO campaign_jobs (
          id, username, phase, executor, mode, template_name, approval_status, language,
          media_id, header_type, image_filename, image_content_type, temp_image_b64,
          phones_json, source, filter_summary, total_count, next_index, sent_count, failed_count,
          starting_balance, remaining_balance, started_at, updated_at, deadline_ms, logs_json
        ) VALUES (?, ?, 'sending', ?, 'existing', ?, 'APPROVED', ?, ?, ?, ?, ?, ?, ?, 'rule_schedule', ?, ?, 0, 0, 0, ?, ?, ?, ?, ?, ?)
      `).bind(
        campaignId, u.username, resolvedExecutor, s.template_name, s.language || 'en_US',
        mediaId, s.header_type || 'NONE', s.image_filename || '', s.image_content_type || '', s.temp_image_b64 || '',
        JSON.stringify(phones), `Scheduled Rule: ${s.name} (${s.frequency})`,
        phones.length, curBal, curBal - phones.length, nowIso, nowIso, now + APPROVAL_TIMEOUT_MS, logs
      ).run();

      if (resolvedExecutor === 'worker') {
        await db.prepare("INSERT OR IGNORE INTO worker_queue (campaign_id, username, status, worker_id, lease_expires_ms, queued_at_ms, updated_at) VALUES (?, ?, 'queued', '', 0, ?, ?)")
          .bind(campaignId, u.username, now, nowIso).run();
      } else if (resolvedExecutor === 'github') {
        try { await dispatchGitHubWorker(env, campaignId); } catch {}
      }

      await db.prepare(`
        UPDATE re_scheduled_rules SET
          pending_query_id = '', pending_started_ms = 0, next_run_ms = ?, next_run_at = ?,
          last_run_at = ?, last_run_count = ?, last_campaign_id = ?, last_status = 'triggered',
          last_error = '', run_count = run_count + 1, updated_at = ?
        WHERE schedule_id = ?
      `).bind(nextMs, nextAt, nowIso, phones.length, campaignId, nowIso, s.schedule_id).run();

      await db.prepare(`INSERT INTO re_execution_logs (username, rule_id, rule_name, execution_time, records_count, total_value, phones_json, message) VALUES (?, ?, ?, ?, ?, 0, ?, ?)`)
        .bind(u.username, s.rule_id || s.schedule_id, `[Scheduled] ${s.name}`, nowIso, phones.length, JSON.stringify(phones.slice(0, 2000)), `Auto-triggered campaign #${campaignId}`).run();
    } catch (err) {
      console.error('Rule schedule tick err:', s.schedule_id, err);
    }
  }
}

async function runScheduledTick(env) {
  const db = env.DB;
  // 1 indexed query — returns in ~1ms when idle! Includes scheduled campaigns when due.
  const { results } = await db.prepare("SELECT * FROM campaign_jobs WHERE (phase IN ('awaiting_approval','sending') AND executor != 'worker') OR (phase = 'scheduled' AND scheduled_at_ms <= ?) ORDER BY started_at ASC LIMIT 5").bind(Date.now()).all();
  for (const job of results || []) {
    try { await processSingleCronJob(db, env, job); } catch (err) { console.error('Cron job err:', job.id, err); }
  }
  await processDueRuleSchedules(db, env);
  const d = new Date();
  // Hourly lightweight session cleanup (only when minute === 0)
  if (d.getUTCMinutes() === 0) {
    await db.prepare('DELETE FROM sessions WHERE expires_at_ms < ?').bind(Date.now()).run();
  }
  // Automatic weekly housekeeping (Sundays 22:00 UTC = Monday 03:30 IST)
  if (d.getUTCDay() === 0 && d.getUTCHours() === 22 && d.getUTCMinutes() === 0) {
    try {
      const stats = await runHousekeeping(db, env);
      await logAdminAudit(db, 'system_cron', 'weekly_housekeeping', 'system', JSON.stringify(stats));
    } catch (err) { console.error('Housekeeping warn:', err); }
  }
}

/* =========================================================================
 * WEBHOOKS, AUTO-REPLIES & CLICK TRACKING
 * ========================================================================= */

function phoneMatchVariants(rawPhone) {
  const d = normalizeDigits(rawPhone);
  if (!d) return [];
  const out = [d];
  if (d.length > 10) out.push(d.slice(-10));
  return out;
}

async function findLatestTemplateSender(db, rawPhone) {
  const vars = phoneMatchVariants(rawPhone);
  if (!vars.length) return null;
  const ph = vars.map(() => '?').join(',');
  // Prefer non-failed template sends ordered by actual send time (fallback to updated_at)
  const res = await db.prepare(`
    SELECT username, template_name, campaign_id, status, COALESCE(NULLIF(sent_at, ''), updated_at) AS eff_ts
    FROM message_events
    WHERE phone IN (${ph}) AND status != 'failed'
    ORDER BY eff_ts DESC LIMIT 1
  `).bind(...vars).first();
  return res || null;
}

function extractInboundMessageBody(msg) {
  const t = String((msg && msg.type) || 'text').toLowerCase();
  if (t === 'text') return String((msg.text && msg.text.body) || '').trim();
  if (t === 'button') return String((msg.button && (msg.button.text || msg.button.payload)) || '[Button Reply]').trim();
  if (t === 'interactive') {
    const inter = msg.interactive || {};
    if (inter.button_reply) return String(inter.button_reply.title || inter.button_reply.id || '[Button]').trim();
    if (inter.list_reply) return String(inter.list_reply.title || inter.list_reply.id || '[List Selection]').trim();
    return '[Interactive Reply]';
  }
  if (t === 'image') return String((msg.image && msg.image.caption) || '[Image]');
  if (t === 'video') return String((msg.video && msg.video.caption) || '[Video]');
  if (t === 'document') return `[Document: ${String((msg.document && msg.document.filename) || 'file')}]`;
  if (t === 'audio') return '[Voice / Audio Message]';
  if (t === 'sticker') return '[Sticker]';
  if (t === 'location') return `[Location${msg.location && msg.location.name ? ': ' + msg.location.name : ''}]`;
  if (t === 'reaction') return `[Reaction: ${String((msg.reaction && msg.reaction.emoji) || '')}]`;
  return `[${t || 'Message'}]`;
}

async function triggerAutoReplyDirect(db, env, username, fromPhone, campaignId) {
  // Priority: per-campaign rule -> global fallback (2 PK reads)
  let rule = null;
  if (campaignId) {
    const cr = await db.prepare('SELECT campaign_id, enabled, reply_text, cooldown_minutes FROM auto_replies WHERE username = ? AND campaign_id = ?').bind(username, campaignId).first();
    if (cr && Number(cr.enabled) === 1 && String(cr.reply_text || '').trim()) rule = cr;
  }
  if (!rule) {
    const gr = await db.prepare("SELECT campaign_id, enabled, reply_text, cooldown_minutes FROM auto_replies WHERE username = ? AND campaign_id = '__global__'").bind(username).first();
    if (gr && Number(gr.enabled) === 1 && String(gr.reply_text || '').trim()) rule = gr;
  }
  if (!rule) return;

  const cooldownMin = Math.max(0, Number(rule.cooldown_minutes) || 0);
  const nowMs = Date.now();
  if (cooldownMin > 0) {
    const last = await db.prepare('SELECT sent_at_ms FROM auto_reply_log WHERE username = ? AND phone = ? AND campaign_id = ?').bind(username, fromPhone, rule.campaign_id).first();
    if (last && (nowMs - (Number(last.sent_at_ms) || 0)) < (cooldownMin * 60000)) return;
  }

  const user = await db.prepare('SELECT * FROM users WHERE username = ?').bind(username).first();
  if (!user || user.account_status !== 'enable') return;
  await db.prepare('INSERT INTO auto_reply_log (username, phone, campaign_id, sent_at_ms) VALUES (?, ?, ?, ?) ON CONFLICT(username, phone, campaign_id) DO UPDATE SET sent_at_ms = excluded.sent_at_ms')
    .bind(username, fromPhone, rule.campaign_id, nowMs).run();

  const replyText = String(rule.reply_text || '').trim().slice(0, 4096);
  // Direct Meta API call — zero Apps Script hop!
  const sent = await sendWhatsAppText(env, user, fromPhone, replyText);
  if (sent.ok) {
    const sentIso = nowIstIso();
    const msgId = sent.message_id || `auto_${nowMs}_${randomHex(3)}`;
    await db.batch([
      db.prepare("INSERT OR IGNORE INTO inbox_messages (id, username, phone, direction, body, msg_type, campaign_id, is_auto_reply, is_read, created_at) VALUES (?, ?, ?, 'out', ?, 'text', ?, 1, 1, ?)")
        .bind(msgId, username, fromPhone, replyText, campaignId || '', sentIso),
      db.prepare("UPDATE inbox_conversations SET last_message = ?, last_direction = 'out', last_message_at = ? WHERE username = ? AND phone = ?")
        .bind(replyText.slice(0, 200), sentIso, username, fromPhone),
    ]);
  } else {
    console.error('Direct auto-reply failed:', sent.error);
  }
}

async function processWebhookPayload(payload, env) {
  const entries = Array.isArray(payload && payload.entry) ? payload.entry : [];
  const db = env.DB;
  const nowIso = nowIstIso();

  for (const entry of entries) {
    for (const change of (Array.isArray(entry.changes) ? entry.changes : [])) {
      const value = (change && change.value) || {};
      const statuses = Array.isArray(value.statuses) ? value.statuses : [];
      const messages = Array.isArray(value.messages) ? value.messages : [];
      const metaPhoneId = String((value.metadata && value.metadata.phone_number_id) || '').trim();
      console.log('webhook_received', { field: change.field || '', phone_number_id: metaPhoneId, statuses: statuses.length, messages: messages.length });

      for (const st of statuses) {
        const msgId = String(st.id || '').trim();
        const status = String(st.status || '').trim().toLowerCase();
        if (!msgId || !(status in STATUS_RANKS)) continue;
        const rank = STATUS_RANKS[status];
        const eventIso = unixToIstIso(st.timestamp);
        const recipient = normalizeDigits(st.recipient_id);
        let errCode = '', errMsg = '';
        if (Array.isArray(st.errors) && st.errors.length) {
          errCode = String(st.errors[0].code || '');
          errMsg = String(st.errors[0].title || st.errors[0].message || (st.errors[0].error_data && st.errors[0].error_data.details) || '');
        }
        const existing = await db.prepare('SELECT username, campaign_id, phone, status, status_rank FROM message_events WHERE message_id = ?').bind(msgId).first();
        if (!existing) {
          await db.prepare(`
            INSERT INTO pending_orphan_statuses (message_id, status, event_ts, error_code, error_message, recipient_id, received_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(message_id) DO UPDATE SET
              status = CASE WHEN excluded.status = 'failed' OR (CASE excluded.status WHEN 'read' THEN 3 WHEN 'delivered' THEN 2 WHEN 'sent' THEN 1 ELSE 0 END >= CASE pending_orphan_statuses.status WHEN 'read' THEN 3 WHEN 'delivered' THEN 2 WHEN 'sent' THEN 1 ELSE 0 END) THEN excluded.status ELSE pending_orphan_statuses.status END,
              event_ts = excluded.event_ts, error_code = COALESCE(NULLIF(excluded.error_code,''), pending_orphan_statuses.error_code),
              error_message = COALESCE(NULLIF(excluded.error_message,''), pending_orphan_statuses.error_message), received_at = excluded.received_at
          `).bind(msgId, status, eventIso, errCode, errMsg, recipient, nowIso).run();
          continue;
        }
        const prevRank = Number(existing.status_rank) || 0;
        const advance = (status === 'failed' && prevRank < 3) || rank > prevRank;
        await db.prepare(`
          UPDATE message_events SET status = ?, status_rank = ?,
            sent_at = CASE WHEN ? = 'sent' AND sent_at = '' THEN ? ELSE sent_at END,
            delivered_at = CASE WHEN ? = 'delivered' AND delivered_at = '' THEN ? ELSE delivered_at END,
            read_at = CASE WHEN ? = 'read' AND read_at = '' THEN ? ELSE read_at END,
            failed_at = CASE WHEN ? = 'failed' AND failed_at = '' THEN ? ELSE failed_at END,
            error_code = CASE WHEN ? != '' THEN ? ELSE error_code END,
            error_message = CASE WHEN ? != '' THEN ? ELSE error_message END,
            updated_at = ?
          WHERE message_id = ?
        `).bind(advance ? status : existing.status, advance ? rank : prevRank, status, eventIso, status, eventIso, status, eventIso, status, eventIso, errCode, errCode, errMsg, errMsg, nowIso, msgId).run();
        // Incrementally maintain delivered_count / read_count on campaign_jobs (zero GROUP BY scans on Reports!)
        if (advance && existing.campaign_id && (status === 'delivered' || status === 'read')) {
          const dInc = (status === 'delivered' && prevRank < 2) || (status === 'read' && prevRank < 2) ? 1 : 0;
          const rInc = (status === 'read' && prevRank < 3) ? 1 : 0;
          if (dInc || rInc) {
            try {
              await db.prepare('UPDATE campaign_jobs SET delivered_count = delivered_count + ?, read_count = read_count + ? WHERE id = ?')
                .bind(dInc, rInc, existing.campaign_id).run();
            } catch {}
          }
        }
        if (status === 'failed' && errCode && UNDELIVERABLE_ERROR_CODES.has(errCode) && existing.username) {
          await db.prepare(`
            INSERT INTO suppressions (username, phone, reason, detail, source_campaign_id, created_at) VALUES (?, ?, 'undeliverable', ?, ?, ?)
            ON CONFLICT(username, phone) DO UPDATE SET detail = excluded.detail, source_campaign_id = excluded.source_campaign_id
          `).bind(existing.username, existing.phone || recipient, `Meta ${errCode}: ${errMsg}`.slice(0, 200), existing.campaign_id || '', nowIso).run();
        }
      }

      const profileMap = {};
      for (const ct of (Array.isArray(value.contacts) ? value.contacts : [])) {
        const wa = normalizeDigits(ct && ct.wa_id);
        const nm = String((ct && ct.profile && ct.profile.name) || '').trim().slice(0, 120);
        if (wa && nm) profileMap[wa] = nm;
      }

      for (const msg of messages) {
        const fromPhone = normalizeDigits(msg.from);
        if (!fromPhone) continue;
        const msgId = String(msg.id || `in_${Date.now()}_${randomHex(3)}`).trim();
        const msgType = String(msg.type || 'text').toLowerCase().slice(0, 32);
        const bodyText = extractInboundMessageBody(msg);
        if (!bodyText) continue;
        const msgIso = unixToIstIso(msg.timestamp);

        let ownerUser = '', ownerCampaign = '', lastOutAt = '';
        // 1. If the customer directly quoted/replied to a specific message ID, attribute strictly to its sender!
        const replyCtxId = String((msg.context && msg.context.id) || '').trim();
        if (replyCtxId) {
          const ctxMsg = await db.prepare('SELECT username, campaign_id, updated_at FROM message_events WHERE message_id = ? LIMIT 1').bind(replyCtxId).first();
          if (ctxMsg && ctxMsg.username) {
            const ctxCheck = await db.prepare("SELECT username FROM users WHERE username = ? AND account_status = 'enable'").bind(ctxMsg.username).first();
            if (ctxCheck) {
              ownerUser = ctxMsg.username;
              ownerCampaign = ctxMsg.campaign_id || '';
              lastOutAt = ctxMsg.updated_at || '';
            }
          }
          if (!ownerUser) {
            const ctxInbox = await db.prepare("SELECT username, campaign_id, created_at FROM inbox_messages WHERE id = ? AND direction = 'out' LIMIT 1").bind(replyCtxId).first();
            if (ctxInbox && ctxInbox.username) {
              const ctxCheck2 = await db.prepare("SELECT username FROM users WHERE username = ? AND account_status = 'enable'").bind(ctxInbox.username).first();
              if (ctxCheck2) {
                ownerUser = ctxInbox.username;
                ownerCampaign = ctxInbox.campaign_id || '';
                lastOutAt = ctxInbox.created_at || '';
              }
            }
          }
        }
        // 2. Otherwise always route to the enabled user who sent the LAST template message to this phone!
        if (!ownerUser) {
          const lastOut = await findLatestTemplateSender(db, fromPhone);
          if (lastOut && lastOut.username) {
            const uCheck = await db.prepare("SELECT username FROM users WHERE username = ? AND account_status = 'enable'").bind(lastOut.username).first();
            if (uCheck) {
              ownerUser = lastOut.username;
              ownerCampaign = lastOut.campaign_id || '';
              lastOutAt = lastOut.eff_ts || '';
            }
          }
        }
        // Fallback: active user matching Meta's phone_number_id (cold inbound messages)
        if (!ownerUser && metaPhoneId) {
          const uRow = await db.prepare("SELECT username FROM users WHERE phone_number_id = ? AND account_status = 'enable' ORDER BY updated_at DESC LIMIT 1").bind(metaPhoneId).first();
          if (uRow && uRow.username) ownerUser = uRow.username;
        }
        // Legacy compatibility fallback
        if (!ownerUser && metaPhoneId) {
          const pRow = await db.prepare('SELECT username FROM phone_user_map WHERE phone_number_id = ? LIMIT 1').bind(metaPhoneId).first();
          if (pRow && pRow.username) {
            const pCheck = await db.prepare("SELECT username FROM users WHERE username = ? AND account_status = 'enable'").bind(pRow.username).first();
            if (pCheck) ownerUser = pRow.username;
          }
        }
        if (!ownerUser) { console.warn('webhook_unattributed_inbound', { from: fromPhone, phone_number_id: metaPhoneId }); continue; }

        const ins = await db.prepare("INSERT OR IGNORE INTO inbox_messages (id, username, phone, direction, body, msg_type, campaign_id, is_auto_reply, is_read, created_at) VALUES (?, ?, ?, 'in', ?, ?, ?, 0, 0, ?)")
          .bind(msgId, ownerUser, fromPhone, bodyText.slice(0, 4096), msgType, ownerCampaign, msgIso).run();
        const isNew = Number((ins && ins.meta && ins.meta.changes) || 0) > 0;
        console.log('webhook_inbound_saved', { user: ownerUser, from: fromPhone, campaign_id: ownerCampaign, is_new: isNew });
        if (isNew) {
          await db.prepare(`
            INSERT INTO inbox_conversations (username, phone, profile_name, last_message, last_direction, last_campaign_id, last_message_at, last_inbound_at, unread_count)
            VALUES (?, ?, ?, ?, 'in', ?, ?, ?, 1)
            ON CONFLICT(username, phone) DO UPDATE SET
              profile_name = CASE WHEN excluded.profile_name != '' THEN excluded.profile_name ELSE inbox_conversations.profile_name END,
              last_message = excluded.last_message, last_direction = 'in',
              last_campaign_id = CASE WHEN excluded.last_campaign_id != '' THEN excluded.last_campaign_id ELSE inbox_conversations.last_campaign_id END,
              last_message_at = excluded.last_message_at, last_inbound_at = excluded.last_inbound_at,
              unread_count = inbox_conversations.unread_count + 1
          `).bind(ownerUser, fromPhone, profileMap[fromPhone] || '', bodyText.slice(0, 200), ownerCampaign, msgIso, msgIso).run();
        }
        if (msgType === 'text' && OPT_OUT_PATTERNS.some((re) => re.test(bodyText))) {
          await db.prepare(`
            INSERT INTO suppressions (username, phone, reason, detail, source_campaign_id, created_at) VALUES (?, ?, 'opt_out', ?, ?, ?)
            ON CONFLICT(username, phone) DO UPDATE SET reason = 'opt_out', detail = excluded.detail, source_campaign_id = excluded.source_campaign_id, created_at = excluded.created_at
          `).bind(ownerUser, fromPhone, `Customer replied: "${bodyText.slice(0, 60)}"`, ownerCampaign, nowIso).run();
          continue;
        }
        if (isNew) await triggerAutoReplyDirect(db, env, ownerUser, fromPhone, ownerCampaign);
      }
    }
  }
}

function classifyClickIgnoreReason(request) {
  const ua = (request.headers.get('User-Agent') || '').trim();
  if (!ua) return 'empty_ua';
  const purpose = ['Purpose', 'Sec-Purpose', 'X-Purpose', 'X-Moz'].map((h) => request.headers.get(h) || '').join(' ').toLowerCase();
  if (purpose.includes('prefetch') || purpose.includes('preview') || purpose.includes('prerender')) return 'prefetch_header';
  const fm = (request.headers.get('Sec-Fetch-Mode') || '').trim().toLowerCase();
  if (fm && fm !== 'navigate') return `fetch_mode_${fm}`;
  if (BOT_UA_PATTERN.test(ua)) return 'bot_ua';
  const ul = ua.toLowerCase();
  if (/^whatsapp\//.test(ul) || (ul.includes('whatsapp') && !ul.includes('mozilla/5.0'))) return 'whatsapp_preview_bot';
  if (/\b(bot|crawler|spider)\b/i.test(ua)) return 'generic_bot_ua';
  const accept = (request.headers.get('Accept') || '').toLowerCase();
  if (accept && !accept.includes('text/html') && !accept.includes('*/*')) return 'non_html_accept';
  return '';
}

async function handleClickRedirect(code, request, env, ctx) {
  const cleanCode = String(code || '').trim().replace(/[^a-zA-Z0-9_-]/g, '');
  if (!cleanCode) return new Response('Not found', { status: 404 });
  const row = await env.DB.prepare('SELECT target_url, campaign_id FROM campaign_links WHERE code = ?').bind(cleanCode).first();
  if (!row || !String(row.target_url || '').startsWith('https://')) return new Response('Link not found', { status: 404 });

  const ignoreReason = classifyClickIgnoreReason(request);
  const nowIso = nowIstIso();
  const ua = (request.headers.get('User-Agent') || '').slice(0, 120);
  const ip = (request.headers.get('CF-Connecting-IP') || '').trim();

  ctx.waitUntil((async () => {
    try {
      if (ignoreReason) return;
      if (row.campaign_id) {
        const sentRow = await env.DB.prepare('SELECT 1 AS ok FROM message_events WHERE campaign_id = ? LIMIT 1').bind(row.campaign_id).first();
        if (!sentRow) return;
      }
      if (ip && typeof caches !== 'undefined' && caches.default) {
        const key = new Request(`https://click-dedup.local/${await sha256Hex(`${cleanCode}|${ip}|${ua}`)}`);
        if (await caches.default.match(key)) return;
        await caches.default.put(key, new Response('1', { headers: { 'Cache-Control': 'public, max-age=15' } }));
      }
      await env.DB.prepare('UPDATE campaign_links SET click_count = click_count + 1, last_clicked_at = ? WHERE code = ?').bind(nowIso, cleanCode).run();
    } catch {}
  })());
  return Response.redirect(row.target_url, 302);
}

/* =========================================================================
 * CONTACTS (20k D1), REPORTS, INBOX & AUTO-REPLIES BROWSER APIs
 * ========================================================================= */

async function getContactMetaRow(db, username) {
  const row = await db.prepare('SELECT * FROM contact_meta WHERE username = ?').bind(username).first();
  if (!row) return { username, list_name: 'Contacts', total_count: 0, never_sent_count: 0, max_seq: 0, next_seq: 1, tags: [], updated_at: '' };
  let tags = [];
  try { tags = JSON.parse(row.tags_json || '[]'); if (!Array.isArray(tags)) tags = []; } catch { tags = []; }
  return {
    username: row.username, list_name: row.list_name || 'Contacts',
    total_count: Number(row.total_count) || 0, never_sent_count: Number(row.never_sent_count) || 0,
    max_seq: Number(row.max_seq) || 0, next_seq: Math.max(1, Number(row.next_seq) || 1),
    tags, updated_at: row.updated_at || '',
  };
}

function mergeTags(existing, additions) {
  const set = new Set((existing || []).filter(Boolean));
  for (const t of additions || []) { const c = String(t || '').trim().slice(0, 60); if (c && set.size < 200) set.add(c); }
  return Array.from(set).sort((a, b) => a.localeCompare(b));
}

function prefixUpperBound(prefix) {
  const chars = Array.from(prefix);
  for (let i = chars.length - 1; i >= 0; i--) {
    const code = chars[i].charCodeAt(0);
    if (code < 0xffff) { chars[i] = String.fromCharCode(code + 1); return chars.slice(0, i + 1).join(''); }
  }
  return prefix + '\uffff';
}

function buildContactFilterWhere(username, params) {
  const conds = ['username = ?'], binds = [username];
  const sf = params.seq_from !== '' && params.seq_from != null ? parseInt(params.seq_from, 10) : null;
  const st = params.seq_to !== '' && params.seq_to != null ? parseInt(params.seq_to, 10) : null;
  const tag = String(params.tag || '').trim();
  const hist = String(params.history || '').trim().toLowerCase();
  const notDays = Number(params.not_sent_days) || 0;
  const q = String(params.q || '').trim();
  if (tag) { conds.push('tag = ?'); binds.push(tag); }
  if (hist === 'never') conds.push("last_sent_at = ''");
  else if (hist === 'sent') conds.push("last_sent_at > ''");
  else if (hist === 'stale30') { conds.push('last_sent_at < ?'); binds.push(nowIstIso(Date.now() - 30 * 86400000)); }
  if (notDays > 0) { conds.push('last_sent_at < ?'); binds.push(nowIstIso(Date.now() - notDays * 86400000)); }
  if (sf > 0) { conds.push('seq >= ?'); binds.push(sf); }
  if (st > 0) { conds.push('seq <= ?'); binds.push(st); }
  if (q) {
    if (/^#\d+$/.test(q)) { conds.push('seq = ?'); binds.push(parseInt(q.slice(1), 10)); }
    else if (/^\+?\d{4,15}$/.test(q)) { const d = normalizeDigits(q); conds.push('phone >= ? AND phone < ?'); binds.push(d, prefixUpperBound(d)); }
    else if (/^\d{1,3}$/.test(q)) { conds.push('seq = ?'); binds.push(parseInt(q, 10)); }
    else { return { conds, binds, error: 'Search supports #seq (e.g. #12), seq number, or 4+ digit phone prefix. Use the Tag dropdown to filter by tag.' }; }
  }
  return { conds, binds, error: '' };
}

/* =========================================================================
 * ONE-TIME BOOTSTRAP & SETUP ENDPOINTS (X-Internal-Secret)
 * ========================================================================= */

async function handleBootstrapUsers(request, env) {
  if (!verifyInternalSecret(request, env.INTERNAL_API_SECRET || '')) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
  const body = await request.json().catch(() => ({}));
  const list = Array.isArray(body.users) ? body.users : [];
  if (!list.length) return apiErr('users array required.');
  const nowIso = nowIstIso();
  let count = 0;
  for (const u of list) {
    const username = String(u.username || '').trim();
    const password = String(u.password || '');
    if (!username || !password) continue;
    const passHash = await hashPassword(password);
    const tokenEnc = u.access_token ? await encryptSecret(env, u.access_token) : '';
    await env.DB.prepare(`
      INSERT INTO users (username, password_hash, access_token_enc, graph_version, default_language, phone_number_id, waba_id, meta_app_id, business_id, message_balance, account_type, account_status, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(username) DO UPDATE SET
        password_hash = excluded.password_hash,
        access_token_enc = CASE WHEN excluded.access_token_enc != '' THEN excluded.access_token_enc ELSE users.access_token_enc END,
        graph_version = excluded.graph_version, default_language = excluded.default_language,
        phone_number_id = excluded.phone_number_id, waba_id = excluded.waba_id, meta_app_id = excluded.meta_app_id,
        business_id = excluded.business_id, message_balance = excluded.message_balance,
        account_type = excluded.account_type, account_status = excluded.account_status, updated_at = excluded.updated_at
    `).bind(
      username, passHash, tokenEnc, cleanGraphVersion(u.graph_version), String(u.default_language || 'en_US'),
      String(u.phone_number_id || '').trim(), String(u.waba_id || '').trim(), String(u.meta_app_id || '').trim(),
      String(u.business_id || '').trim(), Math.max(0, parseInt(u.message_balance, 10) || 0),
      String(u.account_type || 'user').toLowerCase() === 'admin' ? 'admin' : 'user',
      String(u.account_status || 'enable').toLowerCase() === 'disable' ? 'disable' : 'enable',
      nowIso, nowIso
    ).run();
    count++;
  }
  return apiOk(`Bootstrapped ${count} user(s) with hashed passwords & encrypted tokens.`);
}

async function handleSetupGitHubWorker(request, env) {
  if (!verifyInternalSecret(request, env.INTERNAL_API_SECRET || '')) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
  const deviceId = 'gh_cloud_turbo';
  const apiKey = `wk_${randomHex(24)}`;
  const nowIso = nowIstIso();
  await env.DB.prepare(`
    INSERT INTO worker_devices (device_id, worker_id, hostname, os_info, status, api_key_hash, approved_by, approved_at)
    VALUES (?, 'cloud-turbo', 'github-actions', 'Ubuntu Runner (On-Demand)', 'approved', ?, 'setup', ?)
    ON CONFLICT(device_id) DO UPDATE SET status = 'approved', api_key_hash = excluded.api_key_hash, approved_at = excluded.approved_at
  `).bind(deviceId, await sha256Hex(apiKey), nowIso).run();
  return apiOk('Copy these into GitHub Private Repo -> Settings -> Secrets -> Actions.', { GH_WORKER_DEVICE_ID: deviceId, GH_WORKER_API_KEY: apiKey });
}

/* =========================================================================
 * MAIN WORKER EXPORT (fetch + scheduled Cron Trigger)
 * ========================================================================= */

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(runScheduledTick(env).catch((err) => console.error('scheduled error:', err)));
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const origin = url.origin;
    const db = env.DB;

    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS_HEADERS });

    try {
      // Health check
      if (path === '/' && request.method === 'GET') {
        return jsonResp({ ok: true, service: "Looco's Campaign Studio API", mode: 'standalone-cloudflare', time_ist: nowIstIso() });
      }
      // Unified JSON action endpoint (drop-in replacement for Apps Script Web App URL!)
      if (path === '/' && request.method === 'POST') {
        const body = await request.json().catch(() => null);
        if (!body || typeof body !== 'object') return apiErr('Invalid JSON payload.', null, 400);
        return await handleAction(body, env, origin);
      }
      // Meta Webhook
      if (path === '/webhook') {
        if (request.method === 'GET') {
          const mode = url.searchParams.get('hub.mode') || '';
          const tok = url.searchParams.get('hub.verify_token') || '';
          const ch = url.searchParams.get('hub.challenge') || '';
          if (mode === 'subscribe' && env.WEBHOOK_VERIFY_TOKEN && constantTimeEqual(tok, env.WEBHOOK_VERIFY_TOKEN)) {
            return new Response(ch, { status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
          }
          return new Response('Forbidden', { status: 403 });
        }
        if (request.method === 'POST') {
          const rawBytes = new Uint8Array(await request.arrayBuffer());
          const sig = request.headers.get('X-Hub-Signature-256') || '';
          if (!(await verifyMetaSignature(rawBytes, sig, env.META_APP_SECRET || ''))) {
            console.warn('webhook_invalid_sig', { has_sig: Boolean(sig), has_secret: Boolean(env.META_APP_SECRET) });
            return new Response('Invalid signature', { status: 403 });
          }
          let payload;
          try { payload = JSON.parse(new TextDecoder().decode(rawBytes)); } catch { return new Response('Bad JSON', { status: 400 }); }
          ctx.waitUntil(processWebhookPayload(payload, env).catch((err) => console.error('Webhook processing error:', err)));
          return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
        }
      }
      // Click tracking redirect
      if (path.startsWith('/go/') && request.method === 'GET') {
        return await handleClickRedirect(path.slice(4), request, env, ctx);
      }
      // R2 streaming header media upload (up to 16 MB for video/PDF, 5 MB for images)
      if (path === '/api/media/upload' && request.method === 'POST') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        if (!env.MEDIA_BUCKET) return jsonResp({ success: false, message: 'R2 media bucket is not configured.' }, 503);
        const filename = String(url.searchParams.get('filename') || 'header_file').replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 80);
        const ctype = String(request.headers.get('Content-Type') || 'application/octet-stream').split(';')[0].trim();
        const len = Number(request.headers.get('Content-Length') || 0);
        if (len > 16 * 1024 * 1024) return jsonResp({ success: false, message: 'File exceeds 16 MB limit.' }, 413);
        const key = `temp_headers/${user.username}/${Date.now()}_${randomHex(4)}_${filename}`;
        await env.MEDIA_BUCKET.put(key, request.body, { httpMetadata: { contentType: ctype }, customMetadata: { username: user.username, filename } });
        return jsonResp({ success: true, data: { r2_key: key, filename, content_type: ctype } });
      }
      // Signed R2 media download for Local Worker / Cloud Turbo
      if (path.startsWith('/api/media/') && request.method === 'GET') {
        const jobId = path.slice('/api/media/'.length).replace(/[^a-zA-Z0-9_-]/g, '');
        const tok = url.searchParams.get('token') || '';
        if (!jobId || !(await verifyMediaToken(env, jobId, tok))) return new Response('Forbidden', { status: 403 });
        if (!env.MEDIA_BUCKET) return new Response('Storage unavailable', { status: 503 });
        const job = await db.prepare('SELECT r2_key, image_content_type, image_filename FROM campaign_jobs WHERE id = ?').bind(jobId).first();
        if (!job || !job.r2_key) return new Response('Not found', { status: 404 });
        const obj = await env.MEDIA_BUCKET.get(job.r2_key);
        if (!obj) return new Response('Expired', { status: 404 });
        return new Response(obj.body, {
          status: 200,
          headers: { 'Content-Type': job.image_content_type || 'application/octet-stream', 'Cache-Control': 'private, no-store' },
        });
      }
      // One-time bootstrap & runner setup
      if (path === '/api/bootstrap' && request.method === 'POST') return await handleBootstrapUsers(request, env);
      if (path === '/api/setup-github-worker' && request.method === 'POST') return await handleSetupGitHubWorker(request, env);

      // Fast per-device worker heartbeat (uses worker_devices directly!)
      if (path === '/api/worker/heartbeat' && request.method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const auth = await verifyWorkerDevice(db, body);
        if (!auth.ok) return jsonResp({ success: false, message: auth.message, data: { revoked: true } }, 401);
        const now = Date.now(), nowIso = nowIstIso(now);
        await db.prepare("UPDATE worker_devices SET hostname = COALESCE(NULLIF(?, ''), hostname), os_info = COALESCE(NULLIF(?, ''), os_info), busy = ?, active_campaign_id = ?, sent_today = ?, sent_day = ?, last_heartbeat_ms = ?, last_heartbeat_at = ? WHERE device_id = ?")
          .bind(String(body.hostname || '').slice(0, 80), String(body.os_info || '').slice(0, 80), body.busy ? 1 : 0, String(body.active_campaign_id || '').slice(0, 32), Math.max(0, Number(body.sent_today) || 0), nowIso.slice(0, 10), now, nowIso, auth.device.device_id).run();
        let pending = await db.prepare("SELECT campaign_id FROM worker_queue WHERE status = 'queued' AND lease_expires_ms = 0 ORDER BY queued_at_ms ASC LIMIT 1").first();
        if (!pending) pending = await db.prepare("SELECT campaign_id FROM worker_queue WHERE status = 'leased' AND lease_expires_ms < ? ORDER BY lease_expires_ms ASC LIMIT 1").bind(now).first();
        return jsonResp({ success: true, message: 'Heartbeat recorded.', data: { has_pending_job: Boolean(pending && pending.campaign_id), server_time: nowIso } });
      }

      // Live Delivery Reports (with campaign filter + dropdown list + cursor pagination)
      if (path === '/api/reports' && request.method === 'GET') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized or expired token.' }, 401);
        const fromD = (url.searchParams.get('from_date') || '').trim();
        const toD = (url.searchParams.get('to_date') || '').trim();
        const stF = (url.searchParams.get('status') || '').trim().toLowerCase();
        const campF = (url.searchParams.get('campaign_id') || '').trim();
        const beforeTs = (url.searchParams.get('before_updated_at') || '').trim();
        const limit = Math.max(50, Math.min(1000, parseInt(url.searchParams.get('limit') || '100', 10) || 100));
        const conds = ['username = ?'], binds = [user.username];
        if (fromD) { conds.push('updated_at >= ?'); binds.push(`${fromD}T00:00:00`); }
        if (toD) { conds.push('updated_at <= ?'); binds.push(`${toD}T23:59:59+05:30`); }
        if (stF) { conds.push('status = ?'); binds.push(stF); }
        if (campF) { conds.push('campaign_id = ?'); binds.push(campF); }
        if (beforeTs) { conds.push('updated_at < ?'); binds.push(beforeTs); }
        const rowsRes = await db.prepare(`SELECT message_id, campaign_id, template_name, phone, status AS delivery_status, sent_at, delivered_at, read_at, failed_at, error_code, error_message, updated_at FROM message_events WHERE ${conds.join(' AND ')} ORDER BY updated_at DESC LIMIT ?`).bind(...binds, limit + 1).all();
        let pageRows = rowsRes.results || [];
        const hasMore = pageRows.length > limit;
        if (hasMore) pageRows = pageRows.slice(0, limit);
        const nextCursor = pageRows.length ? String(pageRows[pageRows.length - 1].updated_at || '') : '';
        // Skip expensive aggregate/dropdown queries when paginating older rows
        if (beforeTs) {
          return jsonResp({ success: true, data: { rows: pageRows, has_more: hasMore, next_cursor: nextCursor, paginated: true } });
        }
        // Compute funnel/card totals from campaign_jobs (1 row per campaign instead of scanning 20k+ message_events!)
        let counts = { total: 0, sent: 0, delivered: 0, read: 0, failed: 0, queued: 0, refunded: 0 };
        let funnel = null;
        let usedJobCounters = false;
        if (!fromD && !toD) {
          try {
            const jSql = campF
              ? 'SELECT COALESCE(SUM(total_count), 0) AS total, COALESCE(SUM(sent_count), 0) AS sent, COALESCE(SUM(delivered_count), 0) AS delivered, COALESCE(SUM(read_count), 0) AS read, COALESCE(SUM(failed_count), 0) AS failed FROM campaign_jobs WHERE username = ? AND id = ?'
              : 'SELECT COALESCE(SUM(total_count), 0) AS total, COALESCE(SUM(sent_count), 0) AS sent, COALESCE(SUM(delivered_count), 0) AS delivered, COALESCE(SUM(read_count), 0) AS read, COALESCE(SUM(failed_count), 0) AS failed FROM campaign_jobs WHERE username = ?';
            const jRow = campF
              ? await db.prepare(jSql).bind(user.username, campF).first()
              : await db.prepare(jSql).bind(user.username).first();
            if (jRow) {
              const s = Number(jRow.sent) || 0;
              const d = Number(jRow.delivered) || 0;
              const r = Number(jRow.read) || 0;
              const f = Number(jRow.failed) || 0;
              const tot = Number(jRow.total) || (s + f);
              counts = { total: tot, sent: s, delivered: d, read: r, failed: f, queued: 0, refunded: 0 };
              funnel = { sent: s, delivered: d, read: r, failed: f, clicks: 0 };
              usedJobCounters = true;
            }
          } catch {}
        }
        if (!usedJobCounters) {
          const cConds = ['username = ?'], cBinds = [user.username];
          if (fromD) { cConds.push('updated_at >= ?'); cBinds.push(`${fromD}T00:00:00`); }
          if (toD) { cConds.push('updated_at <= ?'); cBinds.push(`${toD}T23:59:59+05:30`); }
          if (campF) { cConds.push('campaign_id = ?'); cBinds.push(campF); }
          const agg = await db.prepare(`SELECT status, COUNT(*) AS cnt FROM message_events WHERE ${cConds.join(' AND ')} GROUP BY status`).bind(...cBinds).all();
          for (const r of agg.results || []) { const k = String(r.status || '').toLowerCase(); const n = Number(r.cnt) || 0; counts.total += n; if (k in counts) counts[k] = n; }
          funnel = { sent: counts.sent + counts.delivered + counts.read, delivered: counts.delivered + counts.read, read: counts.read, failed: counts.failed, clicks: 0 };
        }
        const lConds = ['username = ?'], lBinds = [user.username];
        if (campF) { lConds.push('campaign_id = ?'); lBinds.push(campF); }
        const linksRes = await db.prepare(`SELECT code, campaign_id, template_name, target_url, click_count, last_clicked_at, created_at FROM campaign_links WHERE ${lConds.join(' AND ')} ORDER BY created_at DESC LIMIT 50`).bind(...lBinds).all();
        const links = linksRes.results || [];
        funnel.clicks = links.reduce((s, l) => s + (Number(l.click_count) || 0), 0);
        // Build campaign dropdown from campaign_jobs (1 row/campaign) instead of full GROUP BY on message_events!
        const campList = await db.prepare('SELECT id AS campaign_id, template_name, total_count AS total, updated_at AS last_updated FROM campaign_jobs WHERE username = ? ORDER BY started_at DESC LIMIT 100').bind(user.username).all();
        const supCnt = await db.prepare('SELECT COUNT(*) AS cnt FROM suppressions WHERE username = ?').bind(user.username).first();
        return jsonResp({
          success: true,
          data: {
            rows: pageRows, counts, has_more: hasMore, next_cursor: nextCursor,
            funnel, used_job_counters: usedJobCounters,
            links, campaigns: campList.results || [], suppressions_count: Number(supCnt && supCnt.cnt) || 0,
          },
        });
      }

      // Suppressions
      if (path === '/api/suppressions' && request.method === 'GET') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const { results } = await db.prepare('SELECT phone, reason, detail, source_campaign_id, created_at FROM suppressions WHERE username = ? ORDER BY created_at DESC LIMIT 500').bind(user.username).all();
        return jsonResp({ success: true, data: { suppressions: results || [] } });
      }
      if (path === '/api/suppressions/remove' && request.method === 'POST') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const body = await request.json().catch(() => ({}));
        const phone = normalizeDigits(body.phone);
        if (!phone) return apiErr('Valid phone required.');
        await db.prepare('DELETE FROM suppressions WHERE username = ? AND phone = ?').bind(user.username, phone).run();
        return apiOk(`Removed ${phone}.`);
      }

      // Contacts (20k D1 — keyset pagination & minimal reads)
      if (path === '/api/contacts/meta' && request.method === 'GET') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        return jsonResp({ success: true, data: { meta: await getContactMetaRow(db, user.username), max_contacts_limit: MAX_CONTACTS_PER_USER } });
      }
      if (path === '/api/contacts' && request.method === 'GET') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const limit = Math.max(10, Math.min(CONTACTS_MAX_PAGE, parseInt(url.searchParams.get('limit') || String(CONTACTS_DEFAULT_PAGE), 10) || CONTACTS_DEFAULT_PAGE));
        const afterSeq = parseInt(url.searchParams.get('after_seq') || '0', 10) || 0;
        const beforeSeq = parseInt(url.searchParams.get('before_seq') || '0', 10) || 0;
        const { conds, binds, error: filterErr } = buildContactFilterWhere(user.username, {
          seq_from: url.searchParams.get('seq_from'), seq_to: url.searchParams.get('seq_to'),
          tag: url.searchParams.get('tag'), history: url.searchParams.get('history'),
          not_sent_days: url.searchParams.get('not_sent_days'), q: url.searchParams.get('q'),
        });
        if (filterErr) return jsonResp({ success: false, message: filterErr }, 400);
        let dir = 'ASC';
        if (beforeSeq > 0) { conds.push('seq < ?'); binds.push(beforeSeq); dir = 'DESC'; }
        else if (afterSeq > 0) { conds.push('seq > ?'); binds.push(afterSeq); }
        const res = await db.prepare(`SELECT seq, phone, name, tag, last_sent_at, campaign_count, notes FROM contacts WHERE ${conds.join(' AND ')} ORDER BY seq ${dir} LIMIT ?`).bind(...binds, limit + 1).all();
        let rows = res.results || [];
        const hasMore = rows.length > limit;
        if (hasMore) rows = rows.slice(0, limit);
        if (dir === 'DESC') rows.reverse();
        const data = {
          rows_compact: rows.map((r) => [Number(r.seq) || 0, r.phone || '', r.name || '', r.tag || '', r.last_sent_at || '', Number(r.campaign_count) || 0, r.notes || '']),
          has_next: beforeSeq > 0 ? true : hasMore, has_prev: afterSeq > 0 ? true : (beforeSeq > 0 ? hasMore : false),
          first_seq: rows.length ? Number(rows[0].seq) : 0, last_seq: rows.length ? Number(rows[rows.length - 1].seq) : 0,
          max_contacts_limit: MAX_CONTACTS_PER_USER,
        };
        if (url.searchParams.get('include_meta') === '1') data.meta = await getContactMetaRow(db, user.username);
        return jsonResp({ success: true, data });
      }
      if (path === '/api/contacts/select' && request.method === 'POST') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const body = await request.json().catch(() => ({}));
        if (body.manual_spec) {
          const tokens = String(body.manual_spec).split(/[\s,;]+/).filter(Boolean).slice(0, 500);
          const seen = new Set(), out = [], seqs = [], phones = [];
          for (const tok of tokens) {
            const m = tok.match(/^#?(\d+)-#?(\d+)$/);
            if (m) {
              const r = await db.prepare('SELECT seq, phone FROM contacts WHERE username = ? AND seq >= ? AND seq <= ? ORDER BY seq ASC LIMIT 5000').bind(user.username, Math.min(+m[1], +m[2]), Math.max(+m[1], +m[2])).all();
              for (const row of r.results || []) if (!seen.has(row.seq)) { seen.add(row.seq); out.push([row.seq, row.phone]); }
            } else {
              const d = tok.replace(/\D+/g, '');
              if (d.length >= 7) phones.push(d); else if (/^\d+$/.test(d)) seqs.push(+d);
            }
          }
          for (let i = 0; i < seqs.length; i += 80) {
            const sl = seqs.slice(i, i + 80), ph = sl.map(() => '?').join(',');
            const r = await db.prepare(`SELECT seq, phone FROM contacts WHERE username = ? AND seq IN (${ph})`).bind(user.username, ...sl).all();
            for (const row of r.results || []) if (!seen.has(row.seq)) { seen.add(row.seq); out.push([row.seq, row.phone]); }
          }
          for (let i = 0; i < phones.length; i += 80) {
            const sl = phones.slice(i, i + 80), ph = sl.map(() => '?').join(',');
            const r = await db.prepare(`SELECT seq, phone FROM contacts WHERE username = ? AND phone IN (${ph})`).bind(user.username, ...sl).all();
            for (const row of r.results || []) if (!seen.has(row.seq)) { seen.add(row.seq); out.push([row.seq, row.phone]); }
          }
          out.sort((a, b) => a[0] - b[0]);
          return jsonResp({ success: true, data: { rows: out, count: out.length } });
        }
        const { conds, binds, error: filterErr } = buildContactFilterWhere(user.username, body);
        if (filterErr) return jsonResp({ success: false, message: filterErr }, 400);
        const maxRows = Math.max(1, Math.min(MAX_CONTACTS_PER_USER, parseInt(body.limit || String(MAX_CONTACTS_PER_USER), 10) || MAX_CONTACTS_PER_USER));
        const res = await db.prepare(`SELECT seq, phone FROM contacts WHERE ${conds.join(' AND ')} ORDER BY seq ASC LIMIT ?`).bind(...binds, maxRows).all();
        const rows = (res.results || []).map((r) => [Number(r.seq) || 0, r.phone || '']);
        return jsonResp({ success: true, data: { rows, count: rows.length } });
      }
      if (path === '/api/contacts/import' && request.method === 'POST') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const body = await request.json().catch(() => ({}));
        const mode = String(body.mode || 'append').toLowerCase() === 'replace' ? 'replace' : 'append';
        const rawList = Array.isArray(body.contacts) ? body.contacts.slice(0, 1000) : [];
        if (!rawList.length) return apiErr('No contacts provided.');
        const isLast = body.is_last !== false;
        const batchStamp = String(body.upload_id || nowIstIso()).slice(0, 40);
        const meta = await getContactMetaRow(db, user.username);
        const nowIso = nowIstIso();
        let nextSeq = meta.next_seq, added = 0, skippedInvalid = 0, skippedDup = 0, limitHit = false;
        const cap = mode === 'replace' ? MAX_CONTACTS_PER_USER : Math.max(0, MAX_CONTACTS_PER_USER - meta.total_count);
        const seen = new Set(), clean = [], newTags = [];
        for (const it of rawList) {
          const phone = normalizeDigits(it && it.phone);
          if (!phone || phone.length < 7 || phone.length > 15) { skippedInvalid++; continue; }
          if (seen.has(phone)) { skippedDup++; continue; }
          if (clean.length >= cap) { limitHit = true; break; }
          seen.add(phone);
          const tag = String((it && it.tag) || '').trim().slice(0, 60);
          if (tag) newTags.push(tag);
          clean.push({ seq: nextSeq++, phone, name: String((it && it.name) || '').trim().slice(0, 120), tag, notes: String((it && it.notes) || '').trim().slice(0, 240), added_at: mode === 'replace' ? batchStamp : nowIso });
        }
        const stmts = [];
        for (let i = 0; i < clean.length; i += 8) {
          const sl = clean.slice(i, i + 8);
          const ph = sl.map(() => "(?, ?, ?, ?, ?, ?, '', '', 0, ?)").join(', ');
          const b = [];
          for (const r of sl) b.push(user.username, r.seq, r.phone, r.name, r.tag, r.notes, r.added_at);
          stmts.push(db.prepare(mode === 'replace'
            ? `INSERT INTO contacts (username, seq, phone, name, tag, notes, last_sent_at, last_campaign_id, campaign_count, added_at) VALUES ${ph} ON CONFLICT(username, phone) DO UPDATE SET name=excluded.name, tag=excluded.tag, notes=excluded.notes, added_at=excluded.added_at`
            : `INSERT OR IGNORE INTO contacts (username, seq, phone, name, tag, notes, last_sent_at, last_campaign_id, campaign_count, added_at) VALUES ${ph}`).bind(...b));
        }
        if (stmts.length) {
          for (const br of await db.batch(stmts)) added += Number((br && br.meta && br.meta.changes) || 0);
          if (mode === 'append') skippedDup += Math.max(0, clean.length - added);
        }
        let updMeta = { list_name: String(body.list_name || meta.list_name || 'Contacts').slice(0, 100), total_count: meta.total_count + (mode === 'append' ? added : 0), never_sent_count: meta.never_sent_count + (mode === 'append' ? added : 0), max_seq: Math.max(meta.max_seq, nextSeq - 1), next_seq: nextSeq, tags: mergeTags(meta.tags, newTags) };
        if (mode === 'replace' && isLast) {
          await db.prepare('DELETE FROM contacts WHERE username = ? AND added_at != ?').bind(user.username, batchStamp).run();
          const sr = await db.prepare("SELECT COUNT(*) AS total, SUM(CASE WHEN last_sent_at = '' THEN 1 ELSE 0 END) AS never_sent, COALESCE(MAX(seq),0) AS max_seq FROM contacts WHERE username = ?").bind(user.username).first();
          updMeta = { ...updMeta, total_count: Number(sr.total) || 0, never_sent_count: Number(sr.never_sent) || 0, max_seq: Number(sr.max_seq) || 0, next_seq: (Number(sr.max_seq) || 0) + 1, tags: mergeTags([], newTags) };
        }
        await db.prepare(`INSERT INTO contact_meta (username, list_name, total_count, never_sent_count, max_seq, next_seq, tags_json, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(username) DO UPDATE SET list_name=excluded.list_name, total_count=excluded.total_count, never_sent_count=excluded.never_sent_count, max_seq=excluded.max_seq, next_seq=excluded.next_seq, tags_json=excluded.tags_json, updated_at=excluded.updated_at`)
          .bind(user.username, updMeta.list_name, updMeta.total_count, updMeta.never_sent_count, updMeta.max_seq, updMeta.next_seq, JSON.stringify(updMeta.tags), nowIso).run();
        return apiOk(`Imported ${added} contact(s).`, { added, skipped_duplicates: skippedDup, skipped_invalid: skippedInvalid, limit_hit: limitHit, total: updMeta.total_count, meta: updMeta });
      }
      if (path === '/api/contacts/add' && request.method === 'POST') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const body = await request.json().catch(() => ({}));
        const phone = normalizeDigits(body.phone);
        if (!phone || phone.length < 7 || phone.length > 15) return apiErr('Enter a valid international phone number (7–15 digits).');
        const meta = await getContactMetaRow(db, user.username);
        if (meta.total_count >= MAX_CONTACTS_PER_USER) return apiErr('Contact limit reached (20,000).');
        const dup = await db.prepare('SELECT seq FROM contacts WHERE username = ? AND phone = ?').bind(user.username, phone).first();
        if (dup) return apiErr(`Phone ${phone} already exists as Seq #${dup.seq}.`);
        const seq = meta.next_seq, nowIso = nowIstIso();
        const tag = String(body.tag || '').trim().slice(0, 60);
        await db.batch([
          db.prepare("INSERT INTO contacts (username, seq, phone, name, tag, notes, last_sent_at, last_campaign_id, campaign_count, added_at) VALUES (?, ?, ?, ?, ?, ?, '', '', 0, ?)")
            .bind(user.username, seq, phone, String(body.name || '').trim().slice(0, 120), tag, String(body.notes || '').trim().slice(0, 240), nowIso),
          db.prepare(`INSERT INTO contact_meta (username, list_name, total_count, never_sent_count, max_seq, next_seq, tags_json, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(username) DO UPDATE SET total_count=excluded.total_count, never_sent_count=excluded.never_sent_count, max_seq=excluded.max_seq, next_seq=excluded.next_seq, tags_json=excluded.tags_json, updated_at=excluded.updated_at`)
            .bind(user.username, meta.list_name, meta.total_count + 1, meta.never_sent_count + 1, Math.max(meta.max_seq, seq), seq + 1, JSON.stringify(mergeTags(meta.tags, tag ? [tag] : [])), nowIso),
        ]);
        return apiOk(`Added contact #${seq}.`, { contact: { seq, phone, name: body.name || '', tag, notes: body.notes || '' } });
      }
      if (path === '/api/contacts/update' && request.method === 'POST') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const body = await request.json().catch(() => ({}));
        const seq = parseInt(body.seq, 10);
        const existing = await db.prepare('SELECT * FROM contacts WHERE username = ? AND seq = ?').bind(user.username, seq).first();
        if (!existing) return apiErr(`Contact #${seq} not found.`);
        const phone = body.phone !== undefined ? normalizeDigits(body.phone) : existing.phone;
        if (!phone || phone.length < 7 || phone.length > 15) return apiErr('Invalid phone number.');
        if (phone !== existing.phone) {
          const dup = await db.prepare('SELECT seq FROM contacts WHERE username = ? AND phone = ? AND seq != ?').bind(user.username, phone, seq).first();
          if (dup) return apiErr(`Phone ${phone} already exists as Seq #${dup.seq}.`);
        }
        const tag = body.tag !== undefined ? String(body.tag || '').trim().slice(0, 60) : existing.tag;
        await db.prepare('UPDATE contacts SET phone = ?, name = ?, tag = ?, notes = ? WHERE username = ? AND seq = ?')
          .bind(phone, body.name !== undefined ? String(body.name || '').trim().slice(0, 120) : existing.name, tag, body.notes !== undefined ? String(body.notes || '').trim().slice(0, 240) : existing.notes, user.username, seq).run();
        if (tag && tag !== existing.tag) {
          const meta = await getContactMetaRow(db, user.username);
          await db.prepare('UPDATE contact_meta SET tags_json = ?, updated_at = ? WHERE username = ?').bind(JSON.stringify(mergeTags(meta.tags, [tag])), nowIstIso(), user.username).run();
        }
        return apiOk(`Updated contact #${seq}.`);
      }
      if (path === '/api/contacts/delete' && request.method === 'POST') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const body = await request.json().catch(() => ({}));
        const seqs = Array.from(new Set((Array.isArray(body.seqs) ? body.seqs : []).map((x) => parseInt(x, 10)).filter((n) => n > 0))).slice(0, 500);
        if (!seqs.length) return apiErr('No contact IDs provided.');
        let removed = 0, neverRemoved = 0;
        for (let i = 0; i < seqs.length; i += 80) {
          const sl = seqs.slice(i, i + 80), ph = sl.map(() => '?').join(',');
          const f = await db.prepare(`SELECT seq, last_sent_at FROM contacts WHERE username = ? AND seq IN (${ph})`).bind(user.username, ...sl).all();
          const rows = f.results || [];
          if (!rows.length) continue;
          removed += rows.length; neverRemoved += rows.filter((r) => !r.last_sent_at).length;
          await db.prepare(`DELETE FROM contacts WHERE username = ? AND seq IN (${ph})`).bind(user.username, ...sl).run();
        }
        if (removed > 0) await db.prepare('UPDATE contact_meta SET total_count = MAX(0, total_count - ?), never_sent_count = MAX(0, never_sent_count - ?), updated_at = ? WHERE username = ?').bind(removed, neverRemoved, nowIstIso(), user.username).run();
        return apiOk(`Deleted ${removed} contact(s).`, { deleted: removed });
      }
      if (path === '/api/contacts/export' && request.method === 'GET') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const afterSeq = parseInt(url.searchParams.get('after_seq') || '0', 10) || 0;
        const res = await db.prepare('SELECT seq, phone, name, tag, last_sent_at, campaign_count, notes FROM contacts WHERE username = ? AND seq > ? ORDER BY seq ASC LIMIT 2001').bind(user.username, afterSeq).all();
        let rows = res.results || [];
        const hasMore = rows.length > 2000;
        if (hasMore) rows = rows.slice(0, 2000);
        return jsonResp({ success: true, data: { rows_compact: rows.map((r) => [r.seq, r.phone, r.name || '', r.tag || '', r.last_sent_at || '', r.campaign_count || 0, r.notes || '']), has_more: hasMore, last_seq: rows.length ? Number(rows[rows.length - 1].seq) : afterSeq } });
      }

      // Inbox & Auto-Replies (strictly scoped by latest template sender using send time + 10-digit matching!)
      if (path === '/api/inbox/conversations' && request.method === 'GET') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const q = (url.searchParams.get('q') || '').trim().toLowerCase();
        const res = q
          ? await db.prepare('SELECT phone, profile_name, last_message, last_direction, last_campaign_id, last_message_at, last_inbound_at, unread_count FROM inbox_conversations WHERE username = ? AND (lower(phone) LIKE ? OR lower(profile_name) LIKE ? OR lower(last_message) LIKE ? OR lower(last_campaign_id) LIKE ?) ORDER BY last_message_at DESC LIMIT 100').bind(user.username, `%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`).all()
          : await db.prepare('SELECT phone, profile_name, last_message, last_direction, last_campaign_id, last_message_at, last_inbound_at, unread_count FROM inbox_conversations WHERE username = ? ORDER BY last_message_at DESC LIMIT 100').bind(user.username).all();
        const rawConvs = res.results || [];
        // Batch-fetch latest template sender for all conversations (handles 10-digit vs country-code mismatch & avoids 100 sequential queries!)
        const allKeys = new Set();
        for (const c of rawConvs) for (const v of phoneMatchVariants(c.phone)) allKeys.add(v);
        const keyList = Array.from(allKeys);
        const latestByKey = new Map();
        for (let i = 0; i < keyList.length; i += 80) {
          const sl = keyList.slice(i, i + 80);
          const ph = sl.map(() => '?').join(',');
          const evRes = await db.prepare(`
            SELECT phone, username, template_name, campaign_id, COALESCE(NULLIF(sent_at, ''), updated_at) AS eff_ts
            FROM message_events
            WHERE phone IN (${ph}) AND status != 'failed'
            ORDER BY eff_ts DESC
          `).bind(...sl).all();
          for (const ev of evRes.results || []) {
            const pNorm = normalizeDigits(ev.phone);
            const shortKey = pNorm.length > 10 ? pNorm.slice(-10) : pNorm;
            const prevFull = latestByKey.get(pNorm);
            if (!prevFull || String(ev.eff_ts || '') > String(prevFull.eff_ts || '')) latestByKey.set(pNorm, ev);
            const prevShort = latestByKey.get(shortKey);
            if (!prevShort || String(ev.eff_ts || '') > String(prevShort.eff_ts || '')) latestByKey.set(shortKey, ev);
          }
        }
        const convs = [];
        for (const c of rawConvs) {
          const pNorm = normalizeDigits(c.phone);
          const shortKey = pNorm.length > 10 ? pNorm.slice(-10) : pNorm;
          const latestTpl = latestByKey.get(pNorm) || latestByKey.get(shortKey) || null;
          // If template messages exist for this phone, ONLY show to the user who sent the latest template!
          if (latestTpl && latestTpl.username !== user.username) continue;
          convs.push({
            ...c,
            last_template_name: (latestTpl && latestTpl.template_name) || '',
            last_campaign_id: c.last_campaign_id || (latestTpl && latestTpl.campaign_id) || '',
          });
        }
        return jsonResp({ success: true, data: { conversations: convs, unread_total: convs.reduce((s, c) => s + (Number(c.unread_count) || 0), 0) } });
      }
      if (path === '/api/inbox/messages' && request.method === 'GET') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const phone = normalizeDigits(url.searchParams.get('phone') || '');
        if (!phone) return apiErr('Valid phone required.');
        const latestTpl = await findLatestTemplateSender(db, phone);
        if (latestTpl && latestTpl.username !== user.username) {
          return jsonResp({ success: false, message: 'Conversation is not assigned to your account.' }, 403);
        }
        const res = await db.prepare('SELECT id, phone, direction, body, msg_type, campaign_id, is_auto_reply, created_at FROM inbox_messages WHERE username = ? AND phone = ? ORDER BY created_at DESC LIMIT 150').bind(user.username, phone).all();
        await db.prepare('UPDATE inbox_conversations SET unread_count = 0 WHERE username = ? AND phone = ? AND unread_count > 0').bind(user.username, phone).run();
        const conv = await db.prepare('SELECT phone, profile_name, last_campaign_id, last_inbound_at FROM inbox_conversations WHERE username = ? AND phone = ?').bind(user.username, phone).first();
        return jsonResp({
          success: true,
          data: {
            messages: (res.results || []).slice().reverse(),
            conversation: {
              ...(conv || { phone }),
              last_template_name: (latestTpl && latestTpl.template_name) || '',
              last_campaign_id: (conv && conv.last_campaign_id) || (latestTpl && latestTpl.campaign_id) || '',
            },
          },
        });
      }
      if (path === '/api/inbox/auto-replies' && request.method === 'GET') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const rRes = await db.prepare('SELECT scope, campaign_id, enabled, reply_text, cooldown_minutes, updated_at FROM auto_replies WHERE username = ? ORDER BY updated_at DESC LIMIT 100').bind(user.username).all();
        const cRes = await db.prepare('SELECT id AS campaign_id, template_name, updated_at AS last_updated FROM campaign_jobs WHERE username = ? ORDER BY started_at DESC LIMIT 100').bind(user.username).all();
        const rules = rRes.results || [];
        return jsonResp({
          success: true,
          data: {
            global_rule: rules.find((r) => r.campaign_id === '__global__') || { scope: 'global', campaign_id: '__global__', enabled: 0, reply_text: '', cooldown_minutes: 60 },
            campaign_rules: rules.filter((r) => r.campaign_id !== '__global__'),
            campaigns: cRes.results || [],
          },
        });
      }
      if (path === '/api/inbox/auto-replies' && request.method === 'POST') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const body = await request.json().catch(() => ({}));
        const scope = String(body.scope || 'global').toLowerCase() === 'campaign' ? 'campaign' : 'global';
        const cid = scope === 'global' ? '__global__' : String(body.campaign_id || '').trim().slice(0, 40);
        if (!cid) return apiErr('Select a campaign.');
        if (body.action === 'delete') {
          await db.prepare('DELETE FROM auto_replies WHERE username = ? AND campaign_id = ?').bind(user.username, cid).run();
          return apiOk('Auto-reply rule deleted.');
        }
        const enabled = body.enabled ? 1 : 0;
        const replyText = String(body.reply_text || '').trim().slice(0, 4096);
        if (enabled && !replyText) return apiErr('Reply message text is required when enabled.');
        await db.prepare(`INSERT INTO auto_replies (username, scope, campaign_id, enabled, reply_text, cooldown_minutes, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(username, campaign_id) DO UPDATE SET scope=excluded.scope, enabled=excluded.enabled, reply_text=excluded.reply_text, cooldown_minutes=excluded.cooldown_minutes, updated_at=excluded.updated_at`)
          .bind(user.username, scope, cid, enabled, replyText, Math.max(0, Math.min(10080, parseInt(body.cooldown_minutes, 10) || 60)), nowIstIso()).run();
        return apiOk(scope === 'global' ? 'Global auto-reply saved.' : `Auto-reply saved for campaign #${cid}.`);
      }

      // Live Pulse: ultra-cheap 3-cursor poll (0 D1 writes, ~3-4 indexed reads!)
      if (path === '/api/live-pulse' && request.method === 'GET') {
        const user = await verifyReportToken(request, env.INTERNAL_API_SECRET || '');
        if (!user) return jsonResp({ success: false, message: 'Unauthorized' }, 401);
        const [convRow, unreadRow, repRow, jobRow] = await Promise.all([
          db.prepare('SELECT last_message_at FROM inbox_conversations WHERE username = ? ORDER BY last_message_at DESC LIMIT 1').bind(user.username).first(),
          db.prepare('SELECT COALESCE(SUM(unread_count), 0) AS cnt FROM inbox_conversations WHERE username = ? AND unread_count > 0').bind(user.username).first(),
          db.prepare('SELECT updated_at FROM message_events WHERE username = ? ORDER BY updated_at DESC LIMIT 1').bind(user.username).first(),
          db.prepare('SELECT id, phase, updated_at FROM campaign_jobs WHERE username = ? ORDER BY started_at DESC LIMIT 1').bind(user.username).first(),
        ]);
        return jsonResp({
          success: true,
          data: {
            inbox_last_at: (convRow && convRow.last_message_at) || '',
            inbox_unread: Number(unreadRow && unreadRow.cnt) || 0,
            reports_last_at: (repRow && repRow.updated_at) || '',
            job_id: (jobRow && jobRow.id) || '',
            job_phase: (jobRow && jobRow.phase) || '',
            job_updated_at: (jobRow && jobRow.updated_at) || '',
          },
        });
      }

      return jsonResp({ success: false, message: 'Not found' }, 404);
    } catch (err) {
      const msg = String((err && err.message) || err || 'Internal error');
      console.error('Worker error:', msg);
      return jsonResp({
        success: false,
        message: /no such table/i.test(msg) ? 'Database setup incomplete — run the latest schema.sql in D1 Console.' : 'Internal error',
      }, 500);
    }
  },
};
