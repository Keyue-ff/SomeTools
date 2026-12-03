/* SomeTools 总控制台 —— 前端逻辑（无框架、无外部依赖） */

const TOKEN = document.querySelector('meta[name="app-token"]').content;
const BASE = (document.querySelector('meta[name="app-base"]') || {}).content || location.origin;

const $ = (id) => document.getElementById(id);
const cards = new Map();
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
  const hay = [tool.name, tool.summary, tool.dir, (tool.tags || []).join(' '), tool.command.join(' ')]
    .join(' ')
    .toLowerCase();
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
  return node;
}

function updateCard(node, item) {
  const { tool, status } = item;
  const visual = status.state === 'error' ? 'error' : status.state;
  node.dataset.state = visual;
  node.classList.toggle('is-off', !status.running);

  const tile = node.querySelector('.tile');
  tile.className = 'tile tile-' + (tool.color || 'indigo');
  node.querySelector('.tile-char').textContent = (tool.name || '?').trim().slice(0, 1);

  const nameBox = node.querySelector('.name');
  nameBox.textContent = tool.name;
  nameBox.classList.toggle('has-origin', tool.origin === 'external');
  if (tool.origin === 'external' && !nameBox.querySelector('.origin')) {
    const tag = document.createElement('span');
    tag.className = 'origin';
    tag.textContent = '外部';
    tag.title = '这不是工具箱自研的组件，是从别处收纳进来的项目';
    nameBox.append(tag);
  }

  const pill = node.querySelector('.pill');
  pill.dataset.state = visual;
  node.querySelector('.pill-text').textContent = STATE_TEXT[visual] || '未知';

  const pid = status.pids && status.pids.length ? String(status.pids[0]) : '—';
  setFact(node, 'pid', pid, !status.pids || !status.pids.length);
  setFact(node, 'port', status.port ? String(status.port) : '—', !status.port);
  setFact(node, 'uptime', status.running ? fmtUptime(status.uptime) : '—', !status.running);
  setFact(node, 'mem', status.memoryText || '—', !status.memoryText);

  const alert = node.querySelector('.card-alert');
  const message = status.error || '';
  alert.hidden = !message;
  if (message) alert.textContent = message;

  const toggle = node.querySelector('.toggle input');
  const transitional = status.state === 'starting' || status.state === 'stopping';
  toggle.checked = status.running || status.state === 'starting';
  toggle.disabled = busy.has(tool.id) || transitional;
  node.querySelector('.toggle').title = toggle.checked ? '点击停止' : '点击启动';

  node.querySelector('[data-act="open"]').disabled =
    !tool.open ? false : !status.running && tool.kind === 'web';
  node.querySelector('[data-act="open"]').title = tool.open
    ? status.running ? tool.open : '先启动再打开'
    : '在资源管理器里打开工作目录';
  node.querySelector('[data-act="restart"]').disabled = !status.running || transitional;

  const tags = (tool.tags || []).join(' · ');
  const external = status.running && (status.source === 'port' || status.source === 'http');
  node.querySelector('.tagline').textContent = external ? '外部实例' + (tags ? ' · ' + tags : '') : tags;

  node.querySelector('[data-act="open"]').textContent = tool.open ? '打开界面' : '打开目录';

  if (!tool.enabled) node.style.opacity = '0.72';
  else node.style.opacity = '';
}

function setFact(node, key, text, muted) {
  const cell = node.querySelector(`[data-f="${key}"]`);
  cell.textContent = text;
  cell.classList.toggle('muted', !!muted);
}

/* ---------------------------------------------------------------- 操作 */

async function act(id, action) {
  busy.add(id);
  const card = cards.get(id);
  if (card) {
    card.dataset.state = action === 'start' ? 'starting' : 'stopping';
    const pill = card.querySelector('.pill');
    pill.dataset.state = card.dataset.state;
    card.querySelector('.pill-text').textContent = STATE_TEXT[card.dataset.state];
    card.querySelector('.toggle input').disabled = true;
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
      window.open(item.tool.open, '_blank', 'noopener');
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
    render();
  });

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
  bind();
  await refresh(false);
  const deep = location.hash.match(/^#log=(.+)$/);
  if (deep) {
    const item = (state?.tools || []).find((row) => row.tool.id === deep[1]);
    if (item) openLogs(item.tool);
  }
}

boot();
setInterval(() => {
  if (!document.hidden && $('modal').hidden) refresh(true);
}, 2500);
