#!/usr/bin/env node
'use strict';
// 零依赖端到端自测：模拟后端 + 启动网关 + 验证放行/拦截/诱饵/封禁/看板 API
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ai-shield-test-'));
let backend, child, out = '';

function req(port, p, headers = {}, method = 'GET') {
  return new Promise((resolve, reject) => {
    const r = http.request({ hostname: '127.0.0.1', port, path: p, method, headers }, res => {
      const a = [];
      res.on('data', d => a.push(d));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(a).toString('utf8'), headers: res.headers }));
    });
    r.on('error', reject);
    r.end();
  });
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
function check(name, ok, detail) {
  console.log((ok ? '  PASS  ' : '  FAIL  ') + name + (detail ? '  — ' + detail : ''));
  if (!ok) process.exitCode = 1;
}

(async () => {
  // 1. 模拟一个普通 Web 服务
  backend = http.createServer((q, s) => {
    if (q.url === '/') {
      s.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      s.end('<!doctype html><html><body><h1>Company Portal</h1></body></html>');
    } else {
      s.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
      s.end('<!doctype html><html><body><h1>404</h1></body></html>');
    }
  });
  await new Promise(r => backend.listen(0, '127.0.0.1', r));
  const backendPort = backend.address().port;

  // 2. 写临时配置，避免影响交付目录
  const cfgPath = path.join(tmp, 'config.json');
  fs.writeFileSync(cfgPath, JSON.stringify({
    listen: '127.0.0.1', port: 0, backendHost: '127.0.0.1', backendPort,
    adminPort: 0, adminToken: 'selftest-token', trustProxy: false,
    whitelistPrivate: false, whitelistLoopback: false, // 让本机模拟公网客户端
    logDir: path.join(tmp, 'logs'), publicDir: path.join(ROOT, 'public'),
    blockScore: 75, denyScore: 55, injectMinScore: 20, banScore: 95,
    delayMs: 0, writeNginxDeny: true, rules: {}
  }));

  // 选两个确实可绑定的端口（避开 Windows 保留端口段）
  async function pickPort() {
    for (let i = 0; i < 200; i++) {
      const p = 20000 + Math.floor(Math.random() * 35000);
      const s = http.createServer();
      try {
        await new Promise((res, rej) => { s.once('error', rej); s.listen(p, '127.0.0.1', res); });
        await new Promise(r => s.close(r));
        return p;
      } catch (e) {}
    }
    throw new Error('找不到可用端口');
  }
  const port = await pickPort();
  const c = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  c.port = port; c.adminPort = 0; // 看板与主端口共用，仅 127.0.0.1 可访问
  fs.writeFileSync(cfgPath, JSON.stringify(c));

  child = spawn(process.execPath, [path.join(ROOT, 'shield.js')], {
    env: Object.assign({}, process.env, { SHIELD_CONFIG: cfgPath }),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  child.stdout.on('data', d => out += d.toString());
  child.stderr.on('data', d => out += d.toString());
  for (let i = 0; i < 40 && !out.includes('诱饵路径'); i++) await sleep(100);
  const m = out.match(/(__canary\/[a-f0-9]+\/ping)/);
  const canaryPath = m && ('/' + m[1]);
  await sleep(300); // 等待管理端口完成绑定

  console.log('\nAI-Shield 端到端自测\n' + '-'.repeat(46));
  check('网关启动并生成诱饵路径', !!canaryPath, canaryPath || out.slice(0, 200));

  // 3. 正常浏览器访问
  const browserHeaders = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537.36',
    'Accept-Language': 'zh-CN,zh;q=0.9', 'Sec-Fetch-Site': 'none'
  };
  const ok = await req(port, '/', browserHeaders);
  check('正常浏览器请求放行', ok.status === 200 && ok.body.includes('Company Portal'));

  // 4. AI 代理探测 .git（SENSITIVE 45 + BOT_UA 25 + NO_BROWSER_FP 12 = 82 >= 75）
  const probeRes = await req(port, '/.git/config', { 'User-Agent': 'python-requests/2.32.3' });
  check('AI 代理探测 .git 被拦截', probeRes.status === 403, 'HTTP ' + probeRes.status);

  // 5. 可疑但不阻断的请求 -> 404 响应注入隐藏 canary
  await sleep(100);
  const miss = await req(port, '/nonexistent-page.html', { 'User-Agent': 'curl/8.0' });
  check('404 响应向可疑客户端注入诱饵', miss.status === 404 && miss.body.includes(canaryPath));

  // 6. 触发诱饵 -> 100 分自动封禁
  const hit = await req(port, canaryPath, browserHeaders);
  check('命中诱饵立即阻断并封禁', hit.status === 403);
  const after = await req(port, '/', browserHeaders);
  check('封禁后该 IP 全部请求被拒', after.status === 403, 'HTTP ' + after.status);

  // 7. 看板 API 与日志
  const stats = await req(port, '/__shield/api/stats', { 'X-Shield-Token': 'selftest-token' });
  const j = stats.status === 200 ? JSON.parse(stats.body) : {};
  check('看板 API 鉴权与统计', stats.status === 200 && j.stats.blocked >= 2 && j.bans.length >= 1,
    stats.status === 200 ? 'blocked=' + j.stats.blocked + ' bans=' + j.bans.length : 'HTTP ' + stats.status);
  const logs = fs.readdirSync(path.join(tmp, 'logs'));
  check('审计日志与 deny.conf 已生成', logs.includes('requests.jsonl') && logs.includes('alerts.jsonl') && logs.includes('deny.conf'), logs.join(', '));
  const deny = fs.readFileSync(path.join(tmp, 'logs', 'deny.conf'), 'utf8');
  check('deny.conf 含封禁 IP', /deny 127\.0\.0\.1;/.test(deny));

  console.log('-'.repeat(46));
  child.kill('SIGTERM');
  backend.close();
  fs.rmSync(tmp, { recursive: true, force: true });
  setTimeout(() => process.exit(process.exitCode || 0), 200);
})().catch(e => { console.error(e); console.error('--- shield output ---\n' + out); child && child.kill(); backend && backend.close(); process.exit(1); });
