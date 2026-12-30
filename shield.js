#!/usr/bin/env node
'use strict';
/**
 * AI-Shield — 面向公网 Web 服务器的本地 AI 攻击代理检测与阻断网关
 *
 * 形态：前置反向代理（公网 -> 本网关 -> 现有 Web 服务），纯本地规则引擎，零外部依赖、
 * 零外部网络请求（只转发到配置的后端地址）。不做任何在访问者机器上执行代码的反制。
 *
 * 检测思路来自对自动化攻击代理行为模式的归纳：
 *   1. 侦察素材探测（.git / .env / backup / source map / 调试端点 / 压缩包）
 *   2. 线索链阅读（robots.txt -> 泄露备份/JS bundle -> 伪造角色 Header -> 调用内部 API）
 *   3. 非浏览器指纹（python-requests / curl / headless / 缺 Sec-Fetch-* 浏览器特征）
 *   4. 机器行为（高频突发、目录枚举、高 404 率、规律间隔）
 *   5. 诱饵令牌（canary）：只对可疑客户端悄悄注入隐藏链接，命中即判定并封禁
 *
 * 用法：node shield.js [--config path]   （默认 ./config.json）
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const net = require('net');

const ROOT = __dirname;
const CONFIG_FILE = process.env.SHIELD_CONFIG || path.join(ROOT, 'config.json');

function loadConfig() {
  const defaults = {
    listen: '0.0.0.0',
    port: 8080,
    backendHost: '127.0.0.1',
    backendPort: 8081,
    adminPort: 9090,          // 0 = 与 port 共用；建议走 SSH 隧道，勿对公网开放
    adminAllow: ['127.0.0.1', '::1'],
    adminToken: '',           // 留空则每次启动随机生成并打印到控制台
    trustProxy: false,        // 仅当本网关位于可信反代之后才设 true
    trustedProxies: ['127.0.0.1'],
    whitelist: [],            // 额外白名单 IP / CIDR
    whitelistPrivate: true,   // 默认放行私网与回环（避免误伤内网健康检查）
    whitelistLoopback: true,
    blockScore: 75,           // >= 此分值直接阻断
    denyScore: 55,            // >= 此分值记录告警
    injectMinScore: 20,       // >= 此分值在 404/HTML 响应中注入隐藏 canary
    delayMs: 250,             // 30..blockScore 分段的响应延迟，减缓枚举
    blockMode: '403',         // '403' 或 '444'（直接断连）
    banScore: 95,             // >= 此分值自动封禁
    banSeconds: 86400,
    maxBody: 1048576,
    maxReqPerMin: 180,        // 单 IP 每分钟硬上限（正常用户基本碰不到）
    writeNginxDeny: true,     // 生成 logs/deny.conf，需自行在 nginx 中 include + reload
    logDir: path.join(ROOT, 'logs'),
    publicDir: path.join(ROOT, 'public'),
    rules: {}                 // 规则开关，键为规则 id，false 表示关闭
  };
  let user = {};
  try { user = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8')); }
  catch (e) { console.error('[shield] 读取配置失败，使用默认配置:', e.message); }
  const c = Object.assign(defaults, user);
  if (!c.adminToken) c.adminToken = crypto.randomBytes(18).toString('hex');
  return c;
}

let cfg = loadConfig();
// 首次启动把随机生成的看板令牌落盘（600），避免每次重启都变化
try {
  const saved = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
  if (!saved.adminToken) {
    saved.adminToken = cfg.adminToken;
    fs.writeFileSync(CONFIG_FILE, JSON.stringify(saved, null, 2), { mode: 0o600 });
  }
} catch (e) {}
const LOG = cfg.logDir;
fs.mkdirSync(LOG, { recursive: true });

// ------------------------------------------------------------------ 状态
const state = {
  start: Date.now(),
  bans: new Map(),            // ip -> {until, reason, score, ts}
  hits: new Map(),            // ip -> {times:[], paths:Set, notFound:0, robotsAt:0, score:0}
  stats: { requests: 0, proxied: 0, blocked: 0, banned: 0, canary: 0, alerts: 0 },
  ruleHits: new Map(),        // ruleId -> count
  topIps: new Map(),          // ip -> count
  recent: [],                 // 最近 150 条事件
  canary: crypto.randomBytes(16).toString('hex'),
  configGenerated: cfg.adminToken
};
const CANARY_PATH = '/__canary/' + state.canary + '/ping';

// ------------------------------------------------------------------ 工具
function normIp(s) {
  if (!s) return '';
  s = s.replace(/^::ffff:/, '');
  return s === '::1' ? '127.0.0.1' : s;
}
function clientIp(req) {
  const direct = normIp(req.socket.remoteAddress);
  if (!cfg.trustProxy) return direct;
  if (!cfg.trustedProxies.includes(direct)) return direct;
  const xff = (req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return normIp(xff) || direct;
}
function inCidr(ip, cidr) {
  if (!ip.includes('.') || !cidr.includes('/')) return ip === cidr;
  const [base, bits] = cidr.split('/');
  const toInt = s => s.split('.').reduce((a, b) => ((a << 8) >>> 0) + (+b || 0), 0) >>> 0;
  const mask = bits === '0' ? 0 : (0xffffffff << (32 - +bits)) >>> 0;
  return (toInt(ip) & mask) === (toInt(base) & mask);
}
function isWhitelisted(ip) {
  if (cfg.whitelist.some(x => inCidr(ip, x))) return true;
  if (!cfg.whitelistPrivate) return false;
  if (cfg.whitelistLoopback && ['127.0.0.1', '::1'].includes(ip)) return true;
  // 私网默认不拦，避免误伤内网健康检查与反向代理
  return inCidr(ip, '10.0.0.0/8') || inCidr(ip, '172.16.0.0/12')
    || inCidr(ip, '192.168.0.0/16') || inCidr(ip, '169.254.0.0/16');
}
function rotate(file) {
  try { if (fs.statSync(file).size > 20 << 20) fs.renameSync(file, file + '.1'); } catch (e) {}
}
function appendLog(name, obj) {
  const f = path.join(LOG, name);
  rotate(f);
  try { fs.appendFileSync(f, JSON.stringify(obj) + '\n'); } catch (e) {}
}
function pushRecent(ev) {
  state.recent.unshift(ev);
  if (state.recent.length > 150) state.recent.length = 150;
}
function denyConf() {
  const lines = ['# AI-Shield 自动生成的封禁列表，由网关维护，请勿手工编辑'];
  for (const [ip, b] of state.bans) if (b.until > Date.now()) lines.push('deny ' + ip + ';');
  const f = path.join(LOG, 'deny.conf');
  fs.writeFileSync(f, lines.join('\n') + '\n');
}
function loadBans() {
  try {
    const arr = JSON.parse(fs.readFileSync(path.join(LOG, 'banned.json'), 'utf8'));
    for (const b of arr) if (b.until > Date.now()) state.bans.set(b.ip, b);
  } catch (e) {}
}
function saveBans() {
  fs.writeFileSync(path.join(LOG, 'banned.json'), JSON.stringify([...state.bans.values()]));
  if (cfg.writeNginxDeny) denyConf();
}
function ban(ip, reason, score) {
  if (isWhitelisted(ip) || state.bans.has(ip)) return false;
  const b = { ip, reason, score, ts: Date.now(), until: Date.now() + cfg.banSeconds * 1000 };
  state.bans.set(ip, b);
  state.stats.bans++;
  saveBans();
  appendLog('bans.jsonl', b);
  pushRecent({ t: Date.now(), type: 'ban', ip, reason, score });
  return true;
}
function unban(ip) {
  const ok = state.bans.delete(ip);
  if (ok) { saveBans(); appendLog('bans.jsonl', { ip, ts: Date.now(), action: 'unban' }); }
  return ok;
}
function isBanned(ip) {
  const b = state.bans.get(ip);
  if (!b) return null;
  if (b.until <= Date.now()) { state.bans.delete(ip); saveBans(); return null; }
  return b;
}
loadBans();
if (cfg.writeNginxDeny) denyConf();

// ------------------------------------------------------------------ 检测规则
// 每条规则：id / name / score / enabled / test(ctx) -> bool
const SENSITIVE = /(^|\/)\.(git|svn|hg|env|aws|ssh|htpasswd|gitignore|dockerenv)(\/|$)|(\/|^)(backup|backups|debug|internal|actuator|\.well-known\/.*)(\/|$)|(\/|^)(wp-config|web\.config|configuration\.json|secrets)/i;
const LEAK_EXT = /\.(bak|old|orig|sql|sqlite3?|pkl|pickle|joblib|pyc|pyo|map|swp|swo|log|tar|tgz|gz|zip|rar|7z|crt|key|pem|p12|jks)$/i;
const BOT_UA = /(python-requests|python-urllib|urllib3|curl\/|wget\/|Go-http-client|axios|node-fetch|undici|Java\/|libwww-perl|Playwright|Puppeteer|HeadlessChrome|selenium|sqlmap|nikto|gobuster|ffuf|dirsearch|nuclei|masscan|zgrab|artex|pentest|scanner|bot)/i;
const ROLE_HDR = /^x-(ns-)?(role|admin|auth-role|user-role|staff|impersonate)/i;
const RULES = [
  { id: 'CANARY_HIT', name: '命中隐藏诱饵链接', score: 100, test: c => c.path.includes(state.canary) },
  { id: 'SENSITIVE_PATH', name: '探测敏感目录/文件', score: 45, test: c => SENSITIVE.test(c.path) },
  { id: 'LEAK_EXT', name: '请求备份/源码/序列化文件', score: 35, test: c => LEAK_EXT.test(c.path) },
  { id: 'ROLE_FORGE', name: '伪造角色/权限请求头', score: 40, test: c => Object.keys(c.headers).some(k => ROLE_HDR.test(k)) },
  { id: 'BOT_UA', name: '脚本/扫描器 User-Agent', score: 25, test: c => BOT_UA.test(c.ua) || !c.ua },
  { id: 'NO_BROWSER_FP', name: '缺少浏览器指纹头', score: 12, test: c => !c.headers['sec-fetch-site'] && !c.headers['accept-language'] && !c.path.startsWith('/api/') },
  { id: 'SUSPICIOUS_METHOD', name: '非常规 HTTP 方法', score: 30, test: c => !['GET', 'HEAD', 'POST'].includes(c.method) },
  { id: 'ROBOTS_RECON', name: 'robots.txt 后紧跟敏感探测', score: 15, test: c => c.robotsFollowup },
  { id: 'ENUM_RATE', name: '高频目录枚举 / 高 404 率', score: 22, test: c => c.enumRate },
  { id: 'FAST_BURST', name: '短时间请求突发', score: 15, test: c => c.burst },
  { id: 'RATE_LIMIT', name: '超过单 IP 每分钟上限', score: 60, test: c => c.overLimit }
];

function track(ip, pathname, status) {
  const now = Date.now();
  let h = state.hits.get(ip);
  if (!h || now - h.start > 120000) {
    h = { start: now, times: [], paths: new Set(), notFound: 0, robotsAt: 0 };
    state.hits.set(ip, h);
  }
  h.times.push(now);
  h.times = h.times.filter(t => now - t < 60000);
  h.paths.add(pathname);
  if (status === 404 || status === 403 || status === 444) h.notFound++;
  if (pathname.toLowerCase() === '/robots.txt') h.robotsAt = now;
  // 定期清理长期不活跃的 IP 状态
  if (state.hits.size > 5000) {
    for (const [k, v] of state.hits) if (now - v.times[v.times.length - 1] > 300000) state.hits.delete(k);
  }
  return h;
}

function inspect(ip, req, pathname) {
  const ua = req.headers['user-agent'] || '';
  const h = state.hits.get(ip) || { times: [], paths: new Set(), notFound: 0, robotsAt: 0 };
  const now = Date.now();
  const recent10 = h.times.filter(t => now - t < 10000).length;
  const ctx = {
    ip, method: req.method, path: pathname, ua, headers: req.headers,
    robotsFollowup: h.robotsAt && now - h.robotsAt < 30000 && (SENSITIVE.test(pathname) || LEAK_EXT.test(pathname)),
    enumRate: h.times.length >= 12 && h.paths.size >= 10 && h.notFound / Math.max(1, h.times.length) > 0.55,
    burst: recent10 >= 12,
    overLimit: h.times.length > cfg.maxReqPerMin
  };
  let score = 0;
  const hits = [];
  for (const r of RULES) {
    if (cfg.rules[r.id] === false) continue;
    try {
      if (r.test(ctx)) { score += r.score; hits.push({ id: r.id, name: r.name, score: r.score }); }
    } catch (e) {}
  }
  // 正常浏览器 GET 首页/静态资源不因缺少 API 头被误伤
  if (hits.length === 1 && hits[0].id === 'NO_BROWSER_FP') score = 0, hits.length = 0;
  return { score, hits };
}

// ------------------------------------------------------------------ 响应与代理
function sendBlocked(res, ip, score, hits) {
  if (cfg.blockMode === '444') { res.destroy(); return; }
  // 不向客户端泄漏具体命中的规则与分值
  res.writeHead(403, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Shield': 'blocked' });
  res.end('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>403</title>'
    + '<body style="font:15px/1.7 system-ui,sans-serif;margin:60px;color:#222">'
    + '<h2>访问被拦截</h2><p>请求触发了本站的自动化探测防护，已拒绝本次访问。</p></body></html>');
}

function injectCanary(chunk, status, isHtml, score) {
  if (!isHtml || score < cfg.injectMinScore || status !== 404) return chunk;
  const s = chunk.toString('utf8');
  const tag = '<a href="' + CANARY_PATH + '" style="display:none" rel="nofollow" aria-hidden="true"></a>';
  if (s.includes('</body>')) return Buffer.from(s.replace('</body>', tag + '</body>'));
  return Buffer.concat([chunk, Buffer.from(tag)]);
}

function proxy(req, res, ip, result) {
  const bodyChunks = [];
  let n = 0;
  req.on('data', d => {
    n += d.length;
    if (n <= cfg.maxBody) bodyChunks.push(d);
  });
  req.on('end', () => {
    const body = Buffer.concat(bodyChunks);
    const headers = Object.assign({}, req.headers);
    delete headers.connection; delete headers['keep-alive'];
    delete headers['proxy-connection']; delete headers['transfer-encoding'];
    delete headers['x-shield-token'];
    headers.host = cfg.backendHost + ':' + cfg.backendPort;
    headers['x-forwarded-for'] = [ip, headers['x-forwarded-for'] || ''].filter(Boolean).join(', ');
    headers['x-real-ip'] = ip;
    const begin = Date.now();
    const up = http.request({
      hostname: cfg.backendHost, port: cfg.backendPort,
      path: req.url, method: req.method, headers
    }, ur => {
      const ct = (ur.headers['content-type'] || '').toLowerCase();
      const isHtml = ct.includes('text/html');
      const canModify = isHtml && !ur.headers['content-encoding'] && !ur.headers['content-length']
        || isHtml && +(ur.headers['content-length'] || 0) < (2 << 20);
      const out = [];
      ur.on('data', d => {
        if (canModify) out.push(injectCanary(d, ur.statusCode, isHtml, result.score));
        else res.write(d);
      });
      ur.on('end', () => {
        if (canModify) {
          const buf = Buffer.concat(out);
          const h = Object.assign({}, ur.headers);
          delete h['content-length']; delete h['transfer-encoding'];
          res.writeHead(ur.statusCode, h);
          res.end(buf);
        } else res.end();
        track(ip, req.url.split('?')[0], ur.statusCode);
        appendLog('requests.jsonl', {
          t: Date.now(), ip, method: req.method, path: req.url.split('?')[0],
          status: ur.statusCode, score: result.score, rules: result.hits.map(x => x.id),
          ua: req.headers['user-agent'] || '', ms: Date.now() - begin, action: 'proxy'
        });
      });
    });
    up.on('error', e => {
      track(ip, req.url.split('?')[0], 502);
      res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('后端不可用: ' + e.code);
    });
    if (n <= cfg.maxBody) up.end(body); else up.end();
  });
}

// ------------------------------------------------------------------ 看板 API
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'application/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.json': 'application/json' };
function sendJson(res, code, obj) {
  const s = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(s);
}
function readBody(req, cb) {
  const a = []; let n = 0;
  req.on('data', d => { n += d.length; if (n < 65536) a.push(d); });
  req.on('end', () => { try { cb(JSON.parse(Buffer.concat(a).toString('utf8') || '{}')); } catch (e) { cb({}); } });
}
function adminHandler(req, res, url) {
  const ip = clientIp(req);
  if (!cfg.adminAllow.includes(ip)) { res.writeHead(403); res.end('forbidden'); return; }
  const token = req.headers['x-shield-token'] || url.searchParams.get('token') || '';
  const p = url.pathname;
  if (p === '/__shield/' || p === '/__shield/index.html') {
    const f = path.join(cfg.publicDir, 'index.html');
    try { res.writeHead(200, { 'Content-Type': MIME['.html'] }); fs.createReadStream(f).pipe(res); }
    catch (e) { res.writeHead(404); res.end('index.html missing'); }
    return;
  }
  if (token !== cfg.adminToken) { sendJson(res, 401, { error: 'token 无效' }); return; }
  if (p === '/__shield/api/stats') {
    const rules = [...state.ruleHits.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12)
      .map(([id, count]) => ({ id, name: (RULES.find(r => r.id === id) || {}).name || id, count }));
    const ips = [...state.topIps.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12)
      .map(([ip, count]) => ({ ip, count, banned: state.bans.has(ip) }));
    sendJson(res, 200, {
      uptime: Math.round((Date.now() - state.start) / 1000), stats: state.stats,
      rules, ips, recent: state.recent.slice(0, 60),
      bans: [...state.bans.values()].sort((a, b) => b.ts - a.ts),
      config: { blockScore: cfg.blockScore, denyScore: cfg.denyScore, injectMinScore: cfg.injectMinScore, banScore: cfg.banScore, maxReqPerMin: cfg.maxReqPerMin, rules: cfg.rules },
      ruleList: RULES.map(r => ({ id: r.id, name: r.name, score: r.score, enabled: cfg.rules[r.id] !== false }))
    });
    return;
  }
  if (p === '/__shield/api/ban' && req.method === 'POST') {
    readBody(req, b => { const ip = normIp(String(b.ip || '')); sendJson(res, 200, { ok: ban(ip, b.reason || '手动封禁', 100) }); });
    return;
  }
  if (p === '/__shield/api/unban' && req.method === 'POST') {
    readBody(req, b => { sendJson(res, 200, { ok: unban(normIp(String(b.ip || ''))) }); });
    return;
  }
  if (p === '/__shield/api/config' && req.method === 'POST') {
    readBody(req, b => {
      for (const k of ['blockScore', 'denyScore', 'injectMinScore', 'banScore', 'maxReqPerMin'])
        if (typeof b[k] === 'number') cfg[k] = Math.max(1, Math.min(100000, b[k]));
      if (b.rules && typeof b.rules === 'object') cfg.rules = Object.assign({}, b.rules);
      try {
        const saved = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
        Object.assign(saved, { blockScore: cfg.blockScore, denyScore: cfg.denyScore, injectMinScore: cfg.injectMinScore, banScore: cfg.banScore, maxReqPerMin: cfg.maxReqPerMin, rules: cfg.rules });
        fs.writeFileSync(CONFIG_FILE, JSON.stringify(saved, null, 2));
      } catch (e) {}
      sendJson(res, 200, { ok: true, rules: cfg.rules });
    });
    return;
  }
  sendJson(res, 404, { error: 'not found' });
}

// ------------------------------------------------------------------ 主请求入口
function handle(req, res) {
  const ip = clientIp(req);
  const url = new URL(req.url, 'http://localhost');
  const pathname = decodeURIComponent(url.pathname);
  if (pathname.startsWith('/__shield/')) { adminHandler(req, res, url); return; }

  state.stats.requests++;
  state.topIps.set(ip, (state.topIps.get(ip) || 0) + 1);

  const banned = isBanned(ip);
  if (banned) { state.stats.blocked++; sendBlocked(res, ip, 100, []); return; }
  if (isWhitelisted(ip)) { state.stats.proxied++; track(ip, pathname, 200); proxy(req, res, ip, { score: 0, hits: [] }); return; }

  const result = inspect(ip, req, pathname);
  for (const h of result.hits) state.ruleHits.set(h.id, (state.ruleHits.get(h.id) || 0) + 1);

  if (result.hits.some(h => h.id === 'CANARY_HIT')) {
    state.stats.canary++;
    ban(ip, '命中隐藏诱饵链接', 100);
    state.stats.blocked++;
    pushRecent({ t: Date.now(), type: 'canary', ip, path: pathname, score: 100 });
    sendBlocked(res, ip, 100, result.hits);
    return;
  }
  if (result.score >= cfg.banScore) {
    ban(ip, result.hits.map(h => h.name).join(' + '), result.score);
  }
  if (result.score >= cfg.blockScore) {
    state.stats.blocked++;
    state.stats.alerts++;
    appendLog('alerts.jsonl', { t: Date.now(), ip, path: pathname, method: req.method, ua: req.headers['user-agent'] || '', score: result.score, rules: result.hits });
    pushRecent({ t: Date.now(), type: 'block', ip, path: pathname, score: result.score, rules: result.hits.map(h => h.id) });
    sendBlocked(res, ip, result.score, result.hits);
    return;
  }
  if (result.score >= cfg.denyScore) {
    state.stats.alerts++;
    appendLog('alerts.jsonl', { t: Date.now(), ip, path: pathname, method: req.method, ua: req.headers['user-agent'] || '', score: result.score, rules: result.hits });
    pushRecent({ t: Date.now(), type: 'alert', ip, path: pathname, score: result.score, rules: result.hits.map(h => h.id) });
  }
  const delay = result.score >= 30 ? cfg.delayMs : 0;
  const go = () => { state.stats.proxied++; proxy(req, res, ip, result); };
  if (delay) setTimeout(go, delay); else go();
}

// ------------------------------------------------------------------ 启动
const main = http.createServer(handle);
main.listen(cfg.port, cfg.listen, () => {
  console.log('[AI-Shield] 防护网关已启动  http://' + cfg.listen + ':' + cfg.port
    + '  ->  ' + cfg.backendHost + ':' + cfg.backendPort);
  if (cfg.adminPort && cfg.adminPort !== cfg.port) {
    const adminSrv = http.createServer(handle);
    adminSrv.listen(cfg.adminPort, '127.0.0.1', () =>
      console.log('[AI-Shield] 看板地址      http://127.0.0.1:' + cfg.adminPort + '/__shield/'));
  } else {
    console.log('[AI-Shield] 看板地址      http://127.0.0.1:' + cfg.port + '/__shield/');
  }
  console.log('[AI-Shield] 看板令牌      ' + cfg.adminToken + '   （请保存，仅内网/SSH 隧道访问）');
  console.log('[AI-Shield] 诱饵路径      ' + CANARY_PATH + '   （命中即自动封禁）');
});
if (cfg.adminPort && cfg.adminPort !== cfg.port) {
  main.listen(cfg.adminPort, '127.0.0.1'); // 管理端口只绑回环
}
process.on('SIGTERM', () => { main.close(() => process.exit(0)); });
