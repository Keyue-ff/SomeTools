/**
 * Edge headless 验证工具（CDP over WebSocket，零依赖，仅用 Node 内置能力）。
 *
 * 用法：node .verify/edge_check.mjs <url> <outDir>
 *   - 收集 console 错误与未捕获异常
 *   - 检查关键 DOM 节点是否存在
 *   - 逐个视图截图
 *   - 打印报告，进程退出码非 0 表示有错误
 */
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { mkdirSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const URL_ARG = process.argv[2] || 'http://127.0.0.1:8791/';
const OUT_DIR = resolve(process.argv[3] || join(HERE, 'edge-out'));
const PORT = Number(process.env.CDP_PORT || 9333);
const EDGE_CANDIDATES = [
  process.env['PROGRAMFILES(X86)'] && `${process.env['PROGRAMFILES(X86)']}\\Microsoft\\Edge\\Application\\msedge.exe`,
  process.env.LOCALAPPDATA && `${process.env.LOCALAPPDATA}\\Microsoft\\Edge\\Application\\msedge.exe`,
  process.env.PROGRAMFILES && `${process.env.PROGRAMFILES}\\Microsoft\\Edge\\Application\\msedge.exe`,
].filter(Boolean);
const EDGE = EDGE_CANDIDATES.find((p) => existsSync(p)) || EDGE_CANDIDATES[0];

const PROFILE = join(HERE, `edge-cdp-${Date.now()}`);
const VIEWS = ['overview', 'capture', 'packets', 'analysis', 'guard', 'defense', 'visitors'];

mkdirSync(OUT_DIR, { recursive: true });

let edge = null;

async function tryFetchVersion() {
  try {
    const res = await fetch(`http://127.0.0.1:${PORT}/json/version`);
    return await res.json();
  } catch {
    return null;
  }
}

async function connect() {
  // 优先复用已经在运行的 Edge 实例（Windows 上从 Node 拉起 Edge 偶发失败）
  for (let i = 0; i < 80; i++) {
    const info = await tryFetchVersion();
    if (info) return info.webSocketDebuggerUrl;
    await sleep(250);
  }
  throw new Error(`无法连接 Edge 调试端口 ${PORT}`);
}

let ws = null;
let nextId = 1;
const pending = new Map();
const consoleErrors = [];
const pageErrors = [];
const failedRequests = [];

function send(method, params = {}, sessionId, timeoutMs = 30000) {
  const id = nextId++;
  const payload = { id, method, params };
  if (sessionId) payload.sessionId = sessionId;
  ws.send(JSON.stringify(payload));
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    setTimeout(() => {
      if (pending.has(id)) {
        pending.delete(id);
        reject(new Error(`CDP timeout: ${method}`));
      }
    }, timeoutMs);
  });
}

function handle(msg) {
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    if (msg.error) reject(new Error(`${msg.error.message} (${JSON.stringify(msg.error.data ?? '')})`));
    else resolve(msg.result);
    return;
  }
  switch (msg.method) {
    case 'Runtime.consoleAPICalled': {
      const type = msg.params.type;
      if (type === 'error' || type === 'warning') {
        const text = (msg.params.args || [])
          .map((a) => a.value ?? a.description ?? a.unserializableValue ?? '')
          .join(' ');
        consoleErrors.push(`[${type}] ${text}`);
      }
      break;
    }
    case 'Runtime.exceptionThrown': {
      const d = msg.params.exceptionDetails;
      pageErrors.push(`${d.text} ${d.exception?.description || ''}`.trim());
      break;
    }
    case 'Log.entryAdded': {
      const e = msg.params.entry;
      if (e.level === 'error') {
        consoleErrors.push(`[${e.source}] ${e.text} ${e.url || ''}`);
      }
      break;
    }
    case 'Network.loadingFailed': {
      failedRequests.push(`${msg.params.type} ${msg.params.errorText}`);
      break;
    }
    default:
      break;
  }
}

async function evaluate(sessionId, expression) {
  const res = await send('Runtime.evaluate', {
    expression, returnByValue: true, awaitPromise: true,
  }, sessionId);
  if (res.exceptionDetails) {
    throw new Error(res.exceptionDetails.text + ' ' +
      (res.exceptionDetails.exception?.description || ''));
  }
  return res.result.value;
}

async function main() {
  // 没有已运行的实例时自己拉一个
  if (!(await tryFetchVersion())) {
    edge = spawn(EDGE, [
      '--headless=new',
      '--disable-gpu',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-extensions',
      '--disable-background-networking',
      '--disable-sync',
      '--no-sandbox',
      '--window-size=1440,1000',
      `--user-data-dir=${PROFILE}`,
      `--remote-debugging-port=${PORT}`,
      'about:blank',
    ], { stdio: ['ignore', 'ignore', 'pipe'] });
    edge.stderr.on('data', () => { /* 忽略 Edge 的噪声日志 */ });
  }

  const wsUrl = await connect();
  ws = new WebSocket(wsUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', reject, { once: true });
  });
  ws.addEventListener('message', (ev) => {
    try { handle(JSON.parse(ev.data)); } catch { /* ignore */ }
  });

  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });

  await send('Runtime.enable', {}, sessionId);
  await send('Log.enable', {}, sessionId);
  await send('Page.enable', {}, sessionId);
  await send('Network.enable', {}, sessionId);

  await send('Page.navigate', { url: URL_ARG }, sessionId);
  await sleep(2500);

  const report = { url: URL_ARG, views: {}, checks: [], consoleErrors, pageErrors, failedRequests };

  // 1) 关键 DOM 节点检查
  const domCheck = await evaluate(sessionId, `(() => {
    const ids = ['page-title','page-desc','btn-theme','status-pill','btn-top-toggle',
      'nav-guard-count','guard-summary','guard-stats','guard-enabled','guard-dry-run',
      'guard-mode','guard-rules','guard-rules-count','guard-save','guard-enforcers',
      'guard-rollback','guard-block','guard-block-ip','guard-violations',
      'guard-violations-count','guard-empty','overview-state','overview-interface',
      'ov-flows','ov-sites','ov-proxy','stat-captured','stat-stored','stat-rate',
      'stat-bytes','stat-dropped','stat-protocols','trend-chart','packet-body',
      'analysis-body','flow-body','guide-detected','drawer','drawer-title','hex'];
    const missing = ids.filter((id) => !document.getElementById(id));
    const views = [...document.querySelectorAll('.view')].map((v) => v.getAttribute('data-view'));
    const navs = [...document.querySelectorAll('.nav-item')].map((v) => v.getAttribute('data-view'));
    return { missing, views, navs, theme: document.documentElement.getAttribute('data-theme') };
  })()`);
  report.checks.push({ name: '关键 DOM 节点', missing: domCheck.missing });
  report.checks.push({ name: '视图列表', value: domCheck.views.join(',') });
  report.checks.push({ name: '导航项', value: domCheck.navs.join(',') });
  report.checks.push({ name: '主题', value: domCheck.theme });

  // 2) 逐视图截图
  for (const view of VIEWS) {
    await evaluate(sessionId, `(() => {
      const btn = document.querySelector('.nav-item[data-view="${view}"]');
      if (btn) btn.click();
      return true;
    })()`);
    await sleep(1400);
    const shot = await send('Page.captureScreenshot', {
      format: 'png', captureBeyondViewport: false,
    }, sessionId, 90000);
    const file = join(OUT_DIR, `${view}.png`);
    writeFileSync(file, Buffer.from(shot.data, 'base64'));

    const info = await evaluate(sessionId, `(() => {
      const v = document.getElementById('view-${view}');
      if (!v) return { error: 'view missing' };
      return {
        hidden: v.hidden,
        height: v.getBoundingClientRect().height,
        scrollHeight: v.scrollHeight,
        panels: v.querySelectorAll('.panel').length,
        text: (v.innerText || '').trim().length,
      };
    })()`);
    report.views[view] = { file, ...info };
  }

  // 3) 浅色主题截图
  await evaluate(sessionId, `document.getElementById('btn-theme').click()`);
  await sleep(700);
  const lightShot = await send('Page.captureScreenshot', { format: 'png' }, sessionId);
  writeFileSync(join(OUT_DIR, 'overview-light.png'), Buffer.from(lightShot.data, 'base64'));

  writeFileSync(join(OUT_DIR, 'report.json'), JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report, null, 2));

  ws.close();
  const problems = [];
  if (domCheck.missing.length) problems.push(`缺失节点: ${domCheck.missing.join(', ')}`);
  if (pageErrors.length) problems.push(`未捕获异常: ${pageErrors.length}`);
  if (consoleErrors.length) problems.push(`console 错误: ${consoleErrors.length}`);
  if (problems.length) {
    console.error('\n=== FAIL ===\n' + problems.join('\n'));
    await cleanup();
    process.exit(1);
  }
  console.log('\n=== PASS ===');
  await cleanup();
  process.exit(0);
}

async function cleanup() {
  try { if (edge) edge.kill(); } catch { /* ignore */ }
  // 自己拉起的 Edge 会留下十几 MB 的用户配置目录（含 Cookies / 历史记录），
  // 顺手清掉；复用了已运行实例时不要动它的配置。
  if (!edge || !existsSync(PROFILE)) return;
  // Edge 退出前还在写配置文件，直接删会因文件被占用而失败 —— 等它退干净
  for (let i = 0; i < 12; i++) {
    await sleep(300);
    try {
      rmSync(PROFILE, { recursive: true, force: true });
    } catch { /* 文件还被占用，继续等 */ }
    if (!existsSync(PROFILE)) return;
  }
}

main().catch(async (err) => {
  console.error('验证失败:', err.message);
  await cleanup();
  process.exit(2);
});
