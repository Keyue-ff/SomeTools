/* webkit —— 工具箱各工具共用的前端底座。
 *
 * 每个工具都是「同一套壳 + 自己的业务」：
 *   壳     取令牌、发请求、弹提示、格式化数字
 *   业务   扫什么、怎么画、点一下干什么
 *
 * 以前壳的部分在每个工具里各抄一份：六个 app.js 里抄了六遍 el()、
 * 六遍 toast()、六遍 api()，改一个提示文案要改六个地方。
 * 现在改一处就行。
 *
 * **这是母本**。各工具 `web/webkit.js` 是它的分发副本：
 *
 *     python _meta/sync_kit.py --check    # 看有没有漂移
 *     python _meta/sync_kit.py            # 把母本同步下去
 *
 * 故意用「复制分发」而不是「共享导入」——工具必须能单独拷走运行。
 *
 * 页面要提供三个 meta：
 *   <meta name="app-token" content="...">   访问令牌（服务端注入）
 *   <meta name="app-base"  content="...">   自己的地址（端口漂移时以服务端给的为准）
 *   <meta name="app-name"  content="...">   自己的名字，报错时用得上
 */

/* ---------------------------------------------------------------- 基础 */

const TOKEN = (document.querySelector('meta[name="app-token"]') || {}).content || '';
const BASE = (document.querySelector('meta[name="app-base"]') || {}).content || location.origin;
const APP_NAME = (document.querySelector('meta[name="app-name"]') || {}).content || '服务';

const $ = (id) => document.getElementById(id);

/* 建元素。text 用 textContent 赋值，天然防注入。 */
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

/* 转义成 HTML 文本——拼 innerHTML 时用。 */
function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
  ));
}

/* 值没变就别碰 DOM。页面每两秒多轮询一次，绝大多数字段是不动的。 */
function setText(node, value) {
  if (!node) return;
  const text = value === undefined || value === null ? '' : String(value);
  if (node.textContent !== text) node.textContent = text;
}

/* 合并连续触发：连着来十次也只跑最后一次。 */
function debounce(fn, ms) {
  let timer = null;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

/* ---------------------------------------------------------------- 提示 */

function toast(message, kind = '') {
  const host = $('toasts');
  if (!host) return;
  const box = el('div', 'toast' + (kind ? ' ' + kind : ''), message);
  host.appendChild(box);
  setTimeout(() => {
    box.style.transition = 'opacity .25s, transform .25s';
    box.style.opacity = '0';
    box.style.transform = 'translateY(6px)';
    setTimeout(() => box.remove(), 250);
  }, kind === 'err' ? 6000 : 2800);
}

/* ---------------------------------------------------------------- 接口 */

async function api(path, body, method = 'POST') {
  const options = { method, headers: { 'X-Auth-Token': TOKEN } };
  if (body !== undefined && body !== null) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }

  let resp;
  try {
    resp = await fetch(BASE + path, options);
  } catch (err) {
    throw new Error(`连不上 ${APP_NAME}，请确认它还在运行`);
  }

  let payload = {};
  try {
    payload = await resp.json();
  } catch (err) {
    throw new Error(`服务返回了无法解析的内容（HTTP ${resp.status}）`);
  }
  if (!resp.ok || payload.ok === false) {
    throw new Error(payload.error || `请求失败（HTTP ${resp.status}）`);
  }
  return payload.data;
}

/* 下载文件（导出用）。 */
async function download(path, filename) {
  const resp = await fetch(BASE + path, { headers: { 'X-Auth-Token': TOKEN } });
  if (!resp.ok) throw new Error(`下载失败（HTTP ${resp.status}）`);
  const blob = await resp.blob();
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 4000);
}

/* ---------------------------------------------------------------- 格式化 */

function fmtBytes(value) {
  const n = Number(value) || 0;
  const neg = n < 0 ? '-' : '';
  const abs = Math.abs(n);
  if (abs < 1024) return `${neg}${abs} B`;
  if (abs < 1024 ** 2) return `${neg}${(abs / 1024).toFixed(0)} KB`;
  if (abs < 1024 ** 3) return `${neg}${(abs / 1024 ** 2).toFixed(1)} MB`;
  if (abs < 1024 ** 4) return `${neg}${(abs / 1024 ** 3).toFixed(2)} GB`;
  return `${neg}${(abs / 1024 ** 4).toFixed(2)} TB`;
}

/* 2026-12-03 11:49 */
function fmtTime(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  const pad = (x) => String(x).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} `
       + `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/* 12-03 11:49 */
function fmtTimeShort(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  const pad = (x) => String(x).padStart(2, '0');
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/* 2 小时 50 分 */
function fmtUptime(seconds) {
  if (!seconds) return '—';
  if (seconds < 60) return `${seconds} 秒`;
  const m = Math.floor(seconds / 60);
  if (m < 60) return `${m} 分`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} 小时 ${m % 60} 分`;
  return `${Math.floor(h / 24)} 天 ${h % 24} 小时`;
}
