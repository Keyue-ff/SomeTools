/* SomeTools 总控制台 —— 前端逻辑（无框架、无外部依赖） */

const TOKEN = document.querySelector('meta[name="app-token"]').content;
const BASE = (document.querySelector('meta[name="app-base"]') || {}).content || location.origin;

const $ = (id) => document.getElementById(id);
const cards = new Map();
const haystacks = new Map();
const busy = new Set();

let state = null;
let filter = 'all';
let query = '';
let editing = null;      // 正在编辑的 tool；null 表示新建
let logTool = null;      // 日志抽屉对应工具
let logTimer = null;

const STATE_TEXT = {
  running: '运行中',
  stopped: '已停止',
  starting: '启动中',
  stopping: '停止中',
  error: '异常',
};

const esc = (value) =>
  String(value ?? '').replace(/[&<>"']/g, (ch) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
  ));

// 值没变就别碰 DOM——每 2.5 秒轮询一次，绝大多数字段是不动的
function setText(node, value) {
  if (!node) return;
  const text = value === undefined || value === null ? '' : String(value);
  if (node.textContent !== text) node.textContent = text;
}

/* ---------------------------------------------------------------- 主题 */

const THEMES = ['auto', 'light', 'dark'];
const THEME_LABEL = { auto: '跟随系统', light: '浅色', dark: '深色' };
const THEME_ICON = { auto: '◐', light: '☀', dark: '☾' };

function currentTheme() {
  try { return localStorage.getItem('sometools-theme') || 'auto'; } catch (err) { return 'auto'; }
}

function applyTheme(theme) {
  const root = document.documentElement;
  if (theme === 'auto') root.removeAttribute('data-theme');
  else root.setAttribute('data-theme', theme);
  try { localStorage.setItem('sometools-theme', theme); } catch (err) { /* 隐私模式存不了，无所谓 */ }
  setText($('themeIcon'), THEME_ICON[theme]);
  setText($('themeText'), THEME_LABEL[theme]);
}

function cycleTheme() {
  const next = THEMES[(THEMES.indexOf(currentTheme()) + 1) % THEMES.length];
  applyTheme(next);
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
    throw new Error('连不上控制台服务，请确认 console.py 还在运行');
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

function toast(message, kind = '') {
  const box = document.createElement('div');
  box.className = 'toast' + (kind ? ' ' + kind : '');
  box.textContent = message;
  $('toasts').appendChild(box);
  setTimeout(() => {
    box.style.transition = 'opacity .25s, transform .25s';
    box.style.opacity = '0';
    box.style.transform = 'translateY(6px)';
    setTimeout(() => box.remove(), 260);
  }, kind === 'err' ? 6200 : 3200);
}

/* ---------------------------------------------------------------- 渲染 */

function fmtUptime(seconds) {
  if (!seconds) return '—';
  if (seconds < 60) return `${seconds} 秒`;
  const m = Math.floor(seconds / 60);
  if (m < 60) return `${m} 分`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} 小时 ${m % 60} 分`;
  return `${Math.floor(h / 24)} 天 ${h % 24} 小时`;
}

// 渲染合并到下一帧：一轮输入里连着触发多次也只画一次
let renderPending = false;
function scheduleRender() {
  if (renderPending) return;
  renderPending = true;
  requestAnimationFrame(() => {
    renderPending = false;
    render();
  });
}

function render() {
  if (!state) return;
  const rows = state.tools || [];
  const running = rows.filter((r) => r.status.running).length;

  $('countAll').textContent = rows.length;
  $('countRunning').textContent = running;
  $('countStopped').textContent = rows.length - running;
  $('topSub').textContent = `共 ${rows.length} 个工具 · ${running} 个在运行`;

  const info = state.console || {};
  $('sysHost').textContent = info.hostname || '—';
  $('sysPort').textContent = info.port || '—';
  $('sysUptime').textContent = fmtUptime(info.uptime);
  $('switchAutostart').checked = !!info.autostart;

  const visible = rows.filter(match);

  rows.forEach((item) => {
    let node = cards.get(item.tool.id);
    if (!node) {
      node = createCard(item);
      cards.set(item.tool.id, node);
      $('grid').appendChild(node);
    }
    updateCard(node, item);
    node.hidden = !match(item);
  });

  for (const [id, node] of cards) {
    if (!rows.some((r) => r.tool.id === id)) {
      node.remove();
      cards.delete(id);
    }
  }

  const empty = $('empty');
  empty.hidden = visible.length > 0;
  if (!rows.length) {
    $('emptyText').textContent = '还没有登记任何工具，添加一个开始总控';
    $('emptyAdd').hidden = false;
  } else if (!visible.length) {
    $('emptyText').textContent = query ? `没有匹配「${query}」的工具` : '这个分类下没有工具';
    $('emptyAdd').hidden = true;
  }
}

function match(item) {
  const { tool, status } = item;
  if (filter === 'running' && !status.running) return false;
  if (filter === 'stopped' && status.running) return false;
  if (!query) return true;
  // 检索用的文本拼一次就够，别每轮都重新拼
  let hay = haystacks.get(tool.id);
  if (hay === undefined) {
    hay = [tool.name, tool.summary, tool.dir, (tool.tags || []).join(' '), tool.command.join(' ')]
      .join(' ')
      .toLowerCase();
    haystacks.set(tool.id, hay);
  }
  return hay.includes(query);
}

function createCard(item) {
  const node = document.createElement('article');
  node.className = 'card';
  node.dataset.id = item.tool.id;
  node.innerHTML = `
    <div class="card-top">
      <div class="tile"><span class="tile-char"></span></div>
      <div class="card-head">
        <div class="card-title">
          <span class="name"></span>
          <span class="pill"><i class="dot"></i><span class="pill-text"></span></span>
        </div>
        <div class="card-sum"></div>
      </div>
      <label class="toggle" title="启动 / 停止">
        <input type="checkbox"><i></i>
      </label>
    </div>
    <div class="facts">
      <div class="fact"><span>PID</span><b data-f="pid" class="muted">—</b></div>
      <div class="fact"><span>端口</span><b data-f="port" class="muted">—</b></div>
      <div class="fact"><span>运行时长</span><b data-f="uptime" class="muted">—</b></div>
      <div class="fact"><span>内存</span><b data-f="mem" class="muted">—</b></div>
    </div>
    <div class="card-alert" hidden></div>
    <div class="card-foot">
      <button class="link primary" data-act="open">打开界面</button>
      <button class="link" data-act="restart">重启</button>
      <button class="link" data-act="logs">日志</button>
      <button class="link" data-act="settings">设置</button>
      <span class="spacer"></span>
      <span class="tagline"></span>
    </div>`;

  node.querySelector('.toggle input').addEventListener('change', (event) => {
    const want = event.target.checked;
    event.target.checked = !want; // 等真实状态回来再勾上
    act(item.tool.id, want ? 'start' : 'stop');
  });

  node.querySelectorAll('[data-act]').forEach((btn) => {
    btn.addEventListener('click', () => onCardAction(item.tool.id, btn.dataset.act));
  });

  // 把要反复用的节点抓在手里：每 2.5 秒一次轮询，
  // 每次都 querySelector 一遍纯属浪费
  node.$ = {
    tile: node.querySelector('.tile'),
    tileChar: node.querySelector('.tile-char'),
    name: node.querySelector('.name'),
    pill: node.querySelector('.pill'),
    pillText: node.querySelector('.pill-text'),
    alert: node.querySelector('.card-alert'),
    toggle: node.querySelector('.toggle'),
    toggleInput: node.querySelector('.toggle input'),
    open: node.querySelector('[data-act="open"]'),
    restart: node.querySelector('[data-act="restart"]'),
    tagline: node.querySelector('.tagline'),
    fact: {
      pid: node.querySelector('[data-f="pid"]'),
      port: node.querySelector('[data-f="port"]'),
      uptime: node.querySelector('[data-f="uptime"]'),
      mem: node.querySelector('[data-f="mem"]'),
    },
  };
  return node;
}

function updateCard(node, item) {
  const { tool, status } = item;
  const visual = status.state === 'error' ? 'error' : status.state;
  node.dataset.state = visual;
  node.classList.toggle('is-off', !status.running);

  const ref = node.$;
  ref.tile.className = 'tile tile-' + (tool.color || 'indigo');
  setText(ref.tileChar, (tool.name || '?').trim().slice(0, 1));

  ref.name.textContent = tool.name;
  ref.name.classList.toggle('has-origin', tool.origin === 'external');
  if (tool.origin === 'external' && !ref.name.querySelector('.origin')) {
    const tag = document.createElement('span');
    tag.className = 'origin';
    tag.textContent = '外部';
    tag.title = '这不是工具箱自研的组件，是从别处收纳进来的项目';
    ref.name.append(tag);
  }

  ref.pill.dataset.state = visual;
  setText(ref.pillText, STATE_TEXT[visual] || '未知');

  const pid = status.pids && status.pids.length ? String(status.pids[0]) : '—';
  setFact(ref.fact.pid, pid, !status.pids || !status.pids.length);

  // 运行时显示真实端口；没运行时显示配置里写的那个（那才是它下次会用的端口）
  const shownPort = status.port || status.declaredPort || '';
  setFact(ref.fact.port, shownPort, !shownPort);

  // 端口漂移：清单写的端口被占了，工具自己顺延到了别的端口。
  // 这时候「端口」这一栏要显示真实端口，并标出它是从哪儿挪过来的。
  const portCell = ref.fact.port;
  if (status.running && status.portDrift && status.declaredPort) {
    setText(portCell, `${status.port} ← ${status.declaredPort}`);
    portCell.classList.remove('muted');
    portCell.classList.add('is-drift');
    portCell.title = `清单里写的是 ${status.declaredPort}，实际改用 ${status.port}`;
  } else {
    portCell.classList.remove('is-drift');
    portCell.title = '';
  }
  setFact(ref.fact.uptime, status.running ? fmtUptime(status.uptime) : '—', !status.running);
  setFact(ref.fact.mem, status.memoryText || '—', !status.memoryText);

  const alert = ref.alert;
  const conflict = status.portConflict;
  let message = status.error || '';
  let warn = false;
  if (!message && conflict) {
    const who = conflict.name || '别的程序';
    warn = true;
    message = `端口 ${conflict.port} 被 ${who}（pid ${conflict.pid}）占着`
      + (status.portDrift ? `，已改用 ${status.port}` : '');
  } else if (!message && status.portDrift) {
    warn = true;
    message = `端口从 ${status.declaredPort} 改到了 ${status.port}`;
  }
  alert.hidden = !message;
  setText(alert, message);
  alert.classList.toggle('is-warn', warn);

  const transitional = status.state === 'starting' || status.state === 'stopping';
  ref.toggleInput.checked = status.running || status.state === 'starting';
  ref.toggleInput.disabled = busy.has(tool.id) || transitional;
  ref.toggle.title = ref.toggleInput.checked ? '点击停止' : '点击启动';

  const openUrl = status.open || tool.open;
  ref.open.disabled = !tool.open ? false : !status.running && tool.kind === 'web';
  ref.open.title = tool.open
    ? status.running ? openUrl : '先启动再打开'
    : '在资源管理器里打开工作目录';
  ref.restart.disabled = !status.running || transitional;

  const tags = (tool.tags || []).join(' · ');
  const external = status.running && (status.source === 'port' || status.source === 'http');
  setText(ref.tagline, external ? '外部实例' + (tags ? ' · ' + tags : '') : tags);

  setText(ref.open, tool.open ? '打开界面' : '打开目录');

  if (!tool.enabled) node.style.opacity = '0.72';
  else node.style.opacity = '';
}

function setFact(cell, text, muted) {
  if (!cell) return;
  setText(cell, text);
  cell.classList.toggle('muted', !!muted);
}

/* ---------------------------------------------------------------- 操作 */

async function act(id, action) {
  busy.add(id);
  const card = cards.get(id);
  if (card) {
    card.dataset.state = action === 'start' ? 'starting' : 'stopping';
    card.$.pill.dataset.state = card.dataset.state;
    setText(card.$.pillText, STATE_TEXT[card.dataset.state]);
    card.$.toggleInput.disabled = true;
  }
  const labels = { start: '启动', stop: '停止', restart: '重启' };
  try {
    const data = await api(`/api/tools/${encodeURIComponent(id)}/${action}`);
    const note = data && data.note ? `${data.note}` : `${labels[action] || '操作'}完成`;
    toast(note, 'ok');
  } catch (err) {
    toast(err.message, 'err');
  } finally {
    busy.delete(id);
    await refresh(true);
  }
}

async function onCardAction(id, action) {
  const item = (state?.tools || []).find((row) => row.tool.id === id);
  if (!item) return;
  if (action === 'open') {
    if (item.tool.open) {
      // 用状态里的真实地址：工具端口漂移时，清单里的地址指向的是别的程序
      window.open(item.status.open || item.tool.open, '_blank', 'noopener');
    } else {
      try {
        await api(`/api/tools/${encodeURIComponent(id)}/reveal`, {});
      } catch (err) {
        toast(err.message, 'err');
      }
    }
    return;
  }
  if (action === 'restart') return act(id, 'restart');
  if (action === 'logs') return openLogs(item.tool);
  if (action === 'settings') return openEditor(item.tool);
}

async function refresh(quiet) {
  try {
    state = await api('/api/state', null, 'GET');
    render();
  } catch (err) {
    if (!quiet) toast(err.message, 'err');
    $('topSub').textContent = '与控制台的连接中断，正在重试…';
  }
}

/* ---------------------------------------------------------------- 日志 */

async function openLogs(tool) {
  logTool = tool;
  $('drawer').hidden = false;
  $('scrim').hidden = false;
  $('drawerTitle').textContent = `${tool.name} · 运行日志`;
  $('drawerPath').textContent = tool.id;
  $('logBody').textContent = '读取中…';
  await loadLog();
  clearInterval(logTimer);
  logTimer = setInterval(loadLog, 1600);
}

async function loadLog() {
  if (!logTool) return;
  try {
    const data = await api(`/api/tools/${encodeURIComponent(logTool.id)}/logs?lines=400`, null, 'GET');
    const body = $('logBody');
    const atBottom = body.scrollTop + body.clientHeight >= body.scrollHeight - 40;
    body.textContent = data.text || '（还没有输出）';
    const size = data.size || 0;
    const sizeText = size < 1024 ? `${size} B` : size < 1024 * 1024 ? `${(size / 1024).toFixed(1)} KB` : `${(size / 1048576).toFixed(1)} MB`;
    $('drawerPath').textContent = `${data.path} · ${sizeText}`;
    if ($('logFollow').checked && atBottom) body.scrollTop = body.scrollHeight;
  } catch (err) {
    $('logBody').textContent = `读取日志失败：${err.message}`;
  }
}

function closeLogs() {
  clearInterval(logTimer);
  logTimer = null;
  logTool = null;
  $('drawer').hidden = true;
  $('scrim').hidden = true;
}

/* ---------------------------------------------------------------- 编辑 */

function splitArgs(text) {
  const out = [];
  let current = '';
  let quote = null;
  for (const ch of text || '') {
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current) { out.push(current); current = ''; }
    } else {
      current += ch;
    }
  }
  if (current) out.push(current);
  return out;
}

function openEditor(tool) {
  editing = tool || null;
  $('modalTitle').textContent = tool ? `设置 · ${tool.name}` : '添加工具';
  $('fName').value = tool?.name || '';
  $('fSummary').value = tool?.summary || '';
  $('fTags').value = (tool?.tags || []).join(', ');
  $('fDir').value = tool?.dir || '';
  $('fExe').value = tool?.command?.[0] || '';
  $('fArgs').value = tool?.command?.slice(1).join(' ') || '';
  $('fPort').value = tool?.port ?? '';
  $('fOpen').value = tool?.open || '';
  $('fHealth').value = tool?.health || '';
  $('fStop').value = tool?.stop?.mode || 'close';
  $('fReady').value = tool?.readyTimeout ?? 15;
  $('fAuto').checked = !!tool?.autoStart;
  $('fEnabled').checked = tool ? tool.enabled !== false : true;
  $('btnDelete').hidden = !tool;
  $('modalHint').hidden = true;
  $('modal').hidden = false;
  setTimeout(() => $('fName').focus(), 30);
}

function closeEditor() {
  $('modal').hidden = true;
  editing = null;
}

async function saveEditor() {
  const name = $('fName').value.trim();
  const dir = $('fDir').value.trim();
  const exe = $('fExe').value.trim();
  if (!name) return toast('请填写工具名称', 'err');
  if (!dir) return toast('请填写工作目录', 'err');
  if (!exe) return toast('请填写启动程序', 'err');

  const payload = {
    name,
    summary: $('fSummary').value.trim(),
    tags: $('fTags').value.split(/[,，]/).map((s) => s.trim()).filter(Boolean),
    dir,
    command: [exe, ...splitArgs($('fArgs').value)],
    port: $('fPort').value.trim() ? Number($('fPort').value.trim()) : null,
    open: $('fOpen').value.trim(),
    health: $('fHealth').value.trim(),
    stop: { mode: $('fStop').value },
    readyTimeout: Number($('fReady').value.trim() || 15),
    autoStart: $('fAuto').checked,
    enabled: $('fEnabled').checked,
  };

  const btn = $('btnSave');
  btn.disabled = true;
  try {
    if (editing) await api(`/api/tools/${encodeURIComponent(editing.id)}/update`, payload);
    else await api('/api/tools', payload);
    haystacks.clear();          // 清单变了，检索用的文本要重新拼
    toast(editing ? '设置已保存' : `已添加「${name}」`, 'ok');
    closeEditor();
    await refresh(true);
  } catch (err) {
    toast(err.message, 'err');
  } finally {
    btn.disabled = false;
  }
}

async function removeTool() {
  if (!editing) return;
  if (!confirm(`确定要删除「${editing.name}」吗？只删除清单记录，不会动它的文件。`)) return;
  try {
    await api(`/api/tools/${encodeURIComponent(editing.id)}/delete`);
    toast('已删除', 'ok');
    closeEditor();
    await refresh(true);
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function guessFromDir() {
  const dir = $('fDir').value.trim();
  if (!dir) return toast('先填工作目录，再自动识别', 'err');
  try {
    const data = await api('/api/discover', { dir });
    if (!data.command || !data.command.length) {
      toast('这个目录里没找到能启动的东西，请手动填写', 'err');
      return;
    }
    if (!editing || !$('fName').value.trim()) $('fName').value = data.name || '';
    if (!editing) $('fSummary').value = $('fSummary').value || '';
    $('fExe').value = data.command[0];
    $('fArgs').value = data.command.slice(1).join(' ');
    if (data.port) {
      $('fPort').value = data.port;
      $('fOpen').value = data.open;
      $('fHealth').value = data.health;
      $('fStop').value = 'quit';
    }
    const hint = $('modalHint');
    hint.hidden = false;
    hint.textContent = data.note || '已识别启动方式，请核对参数后再保存。';
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function pickFolder() {
  try {
    const data = await api('/api/pick-folder', {});
    if (data && data.path) $('fDir').value = data.path;
  } catch (err) {
    toast(err.message, 'err');
  }
}

/* ---------------------------------------------------------------- 事件 */

function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).split(",")[1] || "");
    reader.onerror = () => reject(new Error("读取文件失败"));
    reader.readAsDataURL(file);
  });
}

async function exportConfig() {
  try {
    const resp = await fetch(BASE + "/api/config/export", { headers: { "X-Auth-Token": TOKEN } });
    if (!resp.ok) throw new Error(`导出失败（HTTP ${resp.status}）`);
    const blob = await resp.blob();
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `sometools-config-${new Date().toISOString().slice(0, 10)}.zip`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 4000);
    toast("配置已导出", "ok");
  } catch (err) {
    toast(err.message, "err");
  }
}

async function importConfig(file) {
  if (!file) return;
  if (!confirm(`从「${file.name}」导入配置？\n\n会覆盖各工具已有的配置文件，原文件先备份为 .bak。`)) return;
  try {
    const data = await fileToBase64(file);
    const res = await api("/api/config/import", { data });
    const written = res.written || [];
    const skipped = res.skipped || [];
    toast(written.length ? `已导入 ${written.length} 个配置` : "没有可导入的配置", written.length ? "ok" : "err");
    if (skipped.length) console.warn("跳过的条目", skipped);
  } catch (err) {
    toast(err.message, "err");
  }
}

/* ---------------------------------------------------------------- 配置中心 */

let vaultData = null;
let restoreTarget = null;

function fmtBytes(value) {
  const n = Number(value) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

function vnode(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

async function openVault() {
  $('vaultModal').hidden = false;
  $('vaultDiff').innerHTML = '';
  closeRestore();
  await loadVault();
}

async function loadVault() {
  try {
    vaultData = await api('/api/vault/state', null, 'GET');
    $('vaultPath').textContent = vaultData.dir || '';
    renderVault();
  } catch (err) {
    toast(err.message, 'err');
  }
}

function renderVault() {
  const filesBox = $('vaultFiles');
  filesBox.innerHTML = '';
  const files = (vaultData && vaultData.files) || [];
  if (!files.length) {
    filesBox.append(vnode('p', 'vault-empty', '暂时没有可管的配置文件'));
  }
  files.forEach((f) => {
    const row = vnode('div', 'vault-row');
    row.append(vnode('span', 'vault-name', f.name));
    row.append(vnode('span', 'vault-sub', f.toolName));
    row.append(vnode('span', 'vault-size', fmtBytes(f.size)));
    filesBox.append(row);
  });

  const snapBox = $('vaultSnaps');
  snapBox.innerHTML = '';
  const snaps = (vaultData && vaultData.snapshots) || [];
  if (!snaps.length) {
    snapBox.append(vnode('p', 'vault-empty', '还没有快照，点「建立快照」留一份'));
  }
  snaps.forEach((snap, idx) => {
    const row = vnode('div', 'vault-row');
    row.append(vnode('span', 'vault-name', snap.createdText));
    row.append(vnode('span', 'vault-sub', `${snap.count} 个文件 · ${fmtBytes(snap.size)}`));
    const acts = vnode('span', 'vault-acts');
    const older = snaps[idx + 1];
    if (older) {
      const diffBtn = vnode('button', 'link', '对比上一份');
      diffBtn.addEventListener('click', () => showVaultDiff(older.id, snap.id));
      acts.append(diffBtn);
    }
    const restoreBtn = vnode('button', 'link', '还原');
    restoreBtn.addEventListener('click', () => openRestore(snap));
    acts.append(restoreBtn);
    row.append(acts);
    snapBox.append(row);
  });
}

async function showVaultDiff(a, b) {
  try {
    const data = await api(
      `/api/vault/diff?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`, null, 'GET');
    renderVaultDiff(data);
  } catch (err) {
    toast(err.message, 'err');
  }
}

function renderVaultDiff(data) {
  const box = $('vaultDiff');
  box.innerHTML = '';
  const rows = (data && data.rows) || [];
  const counts = (data && data.counts) || {};
  if (!rows.length) {
    box.append(vnode('p', 'vault-empty', '两份快照没有可比的文件'));
    return;
  }
  box.append(vnode('p', 'vault-summary',
    `新增 ${counts.added || 0} · 删除 ${counts.removed || 0} · 变更 ${counts.changed || 0} · 未变 ${counts.same || 0}`));
  const labels = { added: '新增', removed: '删除', changed: '变更', same: '未变' };
  rows.forEach((row) => {
    const item = vnode('div', 'vault-diff-item is-' + row.status);
    const head = vnode('div', 'vault-diff-head');
    head.append(vnode('span', 'vault-badge', labels[row.status] || row.status));
    head.append(vnode('span', 'vault-name', row.arc));
    item.append(head);
    if (row.diff && row.diff.length) {
      item.append(vnode('pre', 'vault-pre', row.diff.join('\n')));
    }
    box.append(item);
  });
}

function openRestore(snap) {
  restoreTarget = snap;
  const list = $('vaultRestoreList');
  list.innerHTML = '';
  (snap.entries || []).forEach((entry) => {
    const label = vnode('label', 'vault-check');
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.checked = true;
    box.dataset.arc = entry.arc;
    label.append(box);
    label.append(vnode('span', 'vault-name', entry.arc));
    label.append(vnode('span', 'vault-sub', entry.toolName || ''));
    list.append(label);
  });
  $('vaultRestoreHead').hidden = false;
  list.hidden = false;
  $('vaultFoot').hidden = false;
  $('vaultFootText').textContent = `将从「${snap.createdText}」这份快照还原`;
}

function closeRestore() {
  restoreTarget = null;
  $('vaultRestoreHead').hidden = true;
  $('vaultRestoreList').hidden = true;
  $('vaultRestoreList').innerHTML = '';
  $('vaultFoot').hidden = true;
}

async function doRestore() {
  if (!restoreTarget) return;
  const picked = [...document.querySelectorAll('#vaultRestoreList input:checked')]
    .map((box) => box.dataset.arc);
  if (!picked.length) return toast('一个文件都没勾', 'err');
  const warn = picked.includes('tools.json')
    ? '\n\n注意：工具清单还原后需要重启控制台才生效。' : '';
  if (!confirm(`按勾选还原 ${picked.length} 个文件？\n当前版本会先备份成 .bak。${warn}`)) return;

  let ok = 0;
  for (const arc of picked) {
    try {
      await api('/api/vault/restore', { snapshot: restoreTarget.id, arc });
      ok += 1;
    } catch (err) {
      toast(`${arc}：${err.message}`, 'err');
    }
  }
  toast(`已还原 ${ok} 个文件`, 'ok');
  closeRestore();
  await loadVault();
}

/* ---------------------------------------------------------------- 日志总览 */

let logSources = [];
let logPicked = new Set();
let logScopeTimer = null;

async function openLogScope() {
  $('logModal').hidden = false;
  await loadLogSources();
  await loadLogLines();
  clearInterval(logScopeTimer);
  logScopeTimer = setInterval(() => {
    if ($('logModal').hidden || !$('logScopeFollow').checked) return;
    loadLogLines(true);
  }, 2500);
}

async function loadLogSources() {
  try {
    logSources = await api('/api/logs/sources', null, 'GET');
    if (!logPicked.size) logSources.forEach((row) => logPicked.add(row.id));
    renderLogSources();
  } catch (err) {
    toast(err.message, 'err');
  }
}

function renderLogSources() {
  const box = $('logScopeSources');
  box.innerHTML = '';
  logSources.forEach((row) => {
    const label = document.createElement('label');
    label.className = 'vault-check';
    const check = document.createElement('input');
    check.type = 'checkbox';
    check.checked = logPicked.has(row.id);
    check.addEventListener('change', () => {
      if (check.checked) logPicked.add(row.id);
      else logPicked.delete(row.id);
      loadLogLines();
    });
    label.append(check);
    const name = vnode('span', 'vault-name', row.name);
    name.title = row.path;
    label.append(name);
    if (!row.exists) label.append(vnode('span', 'vault-sub', '（还没有日志）'));
    box.append(label);

    if (row.removable) {
      const del = vnode('button', 'icon-btn', '✕');
      del.title = '移除这个来源';
      del.addEventListener('click', async () => {
        try {
          await api('/api/logs/sources/remove', { id: row.id });
          logPicked.delete(row.id);
          await loadLogSources();
          loadLogLines();
        } catch (err) { toast(err.message, 'err'); }
      });
      label.append(del);
    }
  });
}

async function loadLogLines(quiet) {
  const picked = [...logPicked].join(',');
  const filter = $('logScopeFilter').value.trim();
  try {
    const data = await api(
      `/api/logs/tail?sources=${encodeURIComponent(picked)}&filter=${encodeURIComponent(filter)}&limit=500`,
      null, 'GET');
    renderLogLines(data);
  } catch (err) {
    if (!quiet) toast(err.message, 'err');
  }
}

function renderLogLines(data) {
  const box = $('logScopeLines');
  box.innerHTML = '';
  const lines = data.lines || [];
  $('logScopeMeta').textContent =
    `共 ${data.total || 0} 行 · 命中 ${data.matched || 0} 行 · 错误 ${(data.levels || {}).错误 || 0} · 警告 ${(data.levels || {}).警告 || 0}`;

  if (!lines.length) {
    box.append(vnode('p', 'vault-empty', '这个范围里没有日志'));
    return;
  }
  lines.forEach((row) => {
    const levelClass = row.level === '错误' ? ' is-error' : (row.level === '警告' ? ' is-warn' : '');
    const item = vnode('div', 'log-line' + levelClass);
    item.append(vnode('span', 'log-time', row.time || ''));
    item.append(vnode('span', 'log-src', row.sourceName || ''));
    item.append(vnode('span', 'log-text', row.text || ''));
    box.append(item);
  });
  if (data.truncated) box.append(vnode('p', 'vault-empty', '只显示了最后一部分'));
  box.scrollTop = box.scrollHeight;
}

async function addLogSource() {
  const path = $('logScopeNewPath').value.trim();
  if (!path) return toast('先填路径', 'err');
  try {
    await api('/api/logs/sources', { path });
    $('logScopeNewPath').value = '';
    await loadLogSources();
    loadLogLines();
    toast('已添加来源', 'ok');
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function exportLogScope() {
  const picked = [...logPicked].join(',');
  const filter = $('logScopeFilter').value.trim();
  try {
    const resp = await fetch(
      `${BASE}/api/logs/export?sources=${encodeURIComponent(picked)}&filter=${encodeURIComponent(filter)}`,
      { headers: { 'X-Auth-Token': TOKEN } });
    if (!resp.ok) throw new Error(`导出失败（HTTP ${resp.status}）`);
    const blob = await resp.blob();
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `sometools-logs-${new Date().toISOString().slice(0, 10)}.txt`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 4000);
    toast('已导出', 'ok');
  } catch (err) {
    toast(err.message, 'err');
  }
}

function bind() {
  $('nav').addEventListener('click', (event) => {
    const btn = event.target.closest('.nav-item');
    if (!btn) return;
    filter = btn.dataset.filter;
    document.querySelectorAll('.nav-item').forEach((n) => n.classList.toggle('is-active', n === btn));
    render();
  });

  $('search').addEventListener('input', (event) => {
    query = event.target.value.trim().toLowerCase();
    scheduleRender();
  });

  $('btnTheme').addEventListener('click', cycleTheme);

  $('btnRefresh').addEventListener('click', () => refresh(false));
  $('btnAdd').addEventListener('click', () => openEditor(null));
  $('emptyAdd').addEventListener('click', () => openEditor(null));

  $('btnStartAll').addEventListener('click', async () => {
    $('btnStartAll').disabled = true;
    try {
      const rows = await api('/api/tools/all/start');
      const bad = rows.filter((r) => r.state === 'error');
      toast(bad.length ? `已启动 ${rows.length - bad.length} 个，${bad.length} 个失败` : '全部启动完成', bad.length ? 'err' : 'ok');
    } catch (err) {
      toast(err.message, 'err');
    } finally {
      $('btnStartAll').disabled = false;
      await refresh(true);
    }
  });

  $('btnStopAll').addEventListener('click', async () => {
    $('btnStopAll').disabled = true;
    try {
      const rows = await api('/api/tools/all/stop');
      const bad = rows.filter((r) => r.state === 'error');
      toast(bad.length ? `${bad.length} 个没停下来` : '全部停止完成', bad.length ? 'err' : 'ok');
    } catch (err) {
      toast(err.message, 'err');
    } finally {
      $('btnStopAll').disabled = false;
      await refresh(true);
    }
  });

  $('switchAutostart').addEventListener('change', async (event) => {
    const want = event.target.checked;
    try {
      await api('/api/console/autostart', { enabled: want });
      toast(want ? '控制台已加入开机自启' : '已取消开机自启', 'ok');
    } catch (err) {
      event.target.checked = !want;
      toast(err.message, 'err');
    }
  });

  $('btnExportCfg').addEventListener('click', exportConfig);
  $('btnImportCfg').addEventListener('click', () => $('importFile').click());
  $('btnVault').addEventListener('click', openVault);
  $('btnLogScope').addEventListener('click', openLogScope);
  $('logScopeClose').addEventListener('click', () => {
    $('logModal').hidden = true;
    clearInterval(logScopeTimer);
  });
  $('logScopeAdd').addEventListener('click', addLogSource);
  $('logScopeExport').addEventListener('click', exportLogScope);
  let logFilterTimer = null;
  $('logScopeFilter').addEventListener('input', () => {
    clearTimeout(logFilterTimer);
    logFilterTimer = setTimeout(() => loadLogLines(), 260);
  });
  $('vaultClose').addEventListener('click', () => {
    $('vaultModal').hidden = true;
    closeRestore();
  });
  $('btnSnapshot').addEventListener('click', async () => {
    try {
      const rec = await api('/api/vault/snapshot', {});
      toast(`已建立快照（${rec.count} 个文件）`, 'ok');
      await loadVault();
    } catch (err) {
      toast(err.message, 'err');
    }
  });
  $('vaultDoRestore').addEventListener('click', doRestore);
  $('vaultCancelRestore').addEventListener('click', closeRestore);
  $('importFile').addEventListener('change', (ev) => {
    const file = ev.target.files && ev.target.files[0];
    ev.target.value = '';
    importConfig(file);
  });

  $('btnQuit').addEventListener('click', async () => {
    if (!confirm('退出控制台？已启动的工具会继续在后台运行。')) return;
    try {
      await api('/api/console/quit', {});
    } catch (err) {
      /* 服务正在关闭，请求可能拿不到响应，属正常 */
    }
    document.body.innerHTML =
      '<div style="height:100vh;display:grid;place-items:center;color:#8a93a8;' +
      'font:14px \'Microsoft YaHei UI\',system-ui;text-align:center;line-height:2">' +
      '控制台已退出<br><span style="font-size:12.5px">已启动的工具仍在后台运行，可以关闭这个标签页了。</span></div>';
  });

  $('logClose').addEventListener('click', closeLogs);
  $('scrim').addEventListener('click', closeLogs);  $('modalClose').addEventListener('click', closeEditor);
  $('btnCancel').addEventListener('click', closeEditor);
  $('btnSave').addEventListener('click', saveEditor);
  $('btnDelete').addEventListener('click', removeTool);
  $('btnPick').addEventListener('click', pickFolder);
  $('btnGuess').addEventListener('click', guessFromDir);

  $('modal').addEventListener('click', (event) => {
    if (event.target === $('modal')) closeEditor();
  });

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    if (!$('modal').hidden) closeEditor();
    else if (!$('drawer').hidden) closeLogs();
  });

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) refresh(true);
  });
}

/* ---------------------------------------------------------------- 启动 */

async function boot() {
  applyTheme(currentTheme());
  bind();
  await refresh(false);
  const deep = location.hash.match(/^#log=(.+)$/);
  if (deep) {
    const item = (state?.tools || []).find((row) => row.tool.id === deep[1]);
    if (item) openLogs(item.tool);
  }
}

// 系统主题变了，跟着变（用户手动选过就不跟）
window.matchMedia?.('(prefers-color-scheme: dark)').addEventListener?.('change', () => {
  if (currentTheme() === 'auto') applyTheme('auto');
});

boot();
setInterval(() => {
  if (!document.hidden && $('modal').hidden) refresh(true);
}, 2500);
