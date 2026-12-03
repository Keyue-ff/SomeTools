/* SnippetBox 前端 —— 无框架 */

const TOKEN = document.querySelector('meta[name="app-token"]').content;
const BASE = (document.querySelector('meta[name="app-base"]') || {}).content || location.origin;

const $ = (id) => document.getElementById(id);

let snippets = [];
let filter = '';
let editing = null;
let pollTimer = null;
let lastLen = 0;

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

function toast(msg, kind = '') {
  const box = el('div', 'toast' + (kind ? ' ' + kind : ''), msg);
  $('toasts').appendChild(box);
  setTimeout(() => {
    box.style.transition = 'opacity .25s, transform .25s';
    box.style.opacity = '0';
    box.style.transform = 'translateY(6px)';
    setTimeout(() => box.remove(), 250);
  }, kind === 'err' ? 6000 : 2800);
}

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
    throw new Error('连不上 SnippetBox，请确认它还在运行');
  }
  let payload = {};
  try { payload = await resp.json(); } catch (err) { throw new Error(`服务返回了无法解析的内容（HTTP ${resp.status}）`); }
  if (!resp.ok || payload.ok === false) throw new Error(payload.error || `请求失败（HTTP ${resp.status}）`);
  return payload.data;
}

/* ---------------------------------------------------------------- 渲染 */

function cmdText(snippet) {
  return snippet.cmd.join(snippet.mode === 'shell' ? ' ' : ' ');
}

function visible(snippet) {
  if (!filter) return true;
  const hay = `${snippet.name} ${snippet.group} ${cmdText(snippet)} ${snippet.note}`.toLowerCase();
  return hay.includes(filter);
}

function render() {
  const host = $('groups');
  host.innerHTML = '';
  const list = snippets.filter(visible);
  $('empty').hidden = snippets.length > 0;

  const groups = new Map();
  list.forEach((s) => {
    const key = s.group || '未分组';
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(s);
  });

  groups.forEach((items, name) => {
    const block = el('section', 'group-block');
    const title = el('div', 'group-title', name);
    title.append(el('span', null, `${items.length} 条`));
    block.append(title);

    const cards = el('div', 'cards');
    items.forEach((snippet) => cards.append(renderCard(snippet)));
    block.append(cards);
    host.append(block);
  });

  if (!list.length && snippets.length) {
    host.append(el('p', 'empty', '没有匹配的命令。'));
  }
}

function renderCard(snippet) {
  const card = el('article', 'card');

  const head = el('div', 'card-head');
  head.append(el('strong', null, snippet.name));
  if (snippet.mode === 'shell') head.append(el('span', 'badge', '经过 shell'));
  if (snippet.danger) head.append(el('span', 'badge danger', '危险'));
  card.append(head);

  if (snippet.note) card.append(el('div', 'card-note', snippet.note));

  card.append(el('pre', 'cmd', cmdText(snippet)));

  const cwd = el('div', 'cwd', snippet.cwd);
  cwd.title = snippet.cwd;
  card.append(cwd);

  const paramInputs = new Map();
  if (snippet.params && snippet.params.length) {
    const box = el('div', 'params');
    snippet.params.forEach((p) => {
      const label = el('label');
      label.append(el('span', null, p.label));
      const input = document.createElement('input');
      input.value = p.default || '';
      input.placeholder = p.key;
      input.spellcheck = false;
      paramInputs.set(p.key, input);
      label.append(input);
      box.append(label);
    });
    card.append(box);
  }

  const actions = el('div', 'card-actions');
  const runBtn = el('button', 'btn btn-primary btn-sm run', '运行');
  runBtn.addEventListener('click', () => {
    const params = {};
    paramInputs.forEach((input, key) => { params[key] = input.value; });
    runSnippet(snippet, params);
  });

  const editBtn = el('button', 'btn btn-ghost btn-sm', '编辑');
  editBtn.addEventListener('click', () => openEditor(snippet));

  const batBtn = el('button', 'btn btn-ghost btn-sm', '导出 .bat');
  batBtn.addEventListener('click', () => exportBat(snippet));

  const delBtn = el('button', 'btn btn-ghost btn-sm btn-danger-text', '删除');
  delBtn.addEventListener('click', async () => {
    if (!confirm(`删除命令「${snippet.name}」？`)) return;
    try {
      await api(`/api/snippets/${encodeURIComponent(snippet.id)}/delete`, {});
      snippets = snippets.filter((s) => s.id !== snippet.id);
      render();
      toast('已删除', 'ok');
    } catch (err) { toast(err.message, 'err'); }
  });

  actions.append(runBtn, editBtn, batBtn, delBtn);
  card.append(actions);
  return card;
}

/* ---------------------------------------------------------------- 执行 */

function openDrawer() {
  $('drawer').classList.add('is-open');
  $('main').style.paddingBottom = 'calc(42vh + 20px)';
}

function closeDrawer() {
  $('drawer').classList.remove('is-open');
  $('main').style.paddingBottom = '';
}

async function runSnippet(snippet, params) {
  if (snippet.danger) {
    const ok = confirm(`「${snippet.name}」被标记为危险操作。\n\n${cmdText(snippet)}\n\n确认执行？`);
    if (!ok) return;
  }
  openDrawer();
  $('terminal').textContent = '';
  lastLen = 0;
  $('outTitle').textContent = snippet.name;
  $('outMeta').textContent = '';
  $('dot').className = 'dot running';
  $('btnStop').hidden = false;
  $('runChip').hidden = false;
  $('runChipText').textContent = snippet.name;

  try {
    await api(`/api/snippets/${encodeURIComponent(snippet.id)}/run`, {
      params,
      confirm: snippet.danger ? true : undefined,
    });
  } catch (err) {
    $('dot').className = 'dot bad';
    $('btnStop').hidden = true;
    $('runChip').hidden = true;
    return toast(err.message, 'err');
  }

  clearInterval(pollTimer);
  pollTimer = setInterval(pollRun, 250);
  pollRun();
}

async function pollRun() {
  let data;
  try { data = await api('/api/run', null, 'GET'); } catch (err) { return; }

  const term = $('terminal');
  if (data.output && data.output.length !== lastLen) {
    term.textContent = data.output;
    lastLen = data.output.length;
    term.scrollTop = term.scrollHeight;
  }

  $('outMeta').textContent = `${data.command}  ·  ${data.elapsed}s`;
  if (data.running) return;

  clearInterval(pollTimer);
  $('btnStop').hidden = true;
  $('runChip').hidden = true;
  $('dot').className = 'dot ' + (data.error || (data.code !== 0) ? 'bad' : 'ok');

  const bits = [];
  if (data.error) bits.push(data.error);
  if (typeof data.code === 'number' && data.code !== 0) bits.push(`退出码 ${data.code}`);
  if (data.truncated) bits.push('输出过长，已截断');
  $('outMeta').textContent = `${data.elapsed}s${bits.length ? '  ·  ' + bits.join(' · ') : '  ·  完成'}`;
}

async function stopRun() {
  try { await api('/api/run/stop', {}); } catch (err) { toast(err.message, 'err'); }
}

async function exportBat(snippet) {
  try {
    const resp = await fetch(`${BASE}/api/snippets/${encodeURIComponent(snippet.id)}/bat`, {
      headers: { 'X-Auth-Token': TOKEN },
    });
    if (!resp.ok) throw new Error(`导出失败（HTTP ${resp.status}）`);
    const blob = await resp.blob();
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `${snippet.id}.bat`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 4000);
    toast('已导出 .bat，双击即可运行', 'ok');
  } catch (err) {
    toast(err.message, 'err');
  }
}

/* ---------------------------------------------------------------- 编辑器 */

function openEditor(snippet) {
  editing = snippet || null;
  $('editorTitle').textContent = snippet ? '编辑命令' : '新建命令';
  $('fName').value = snippet ? snippet.name : '';
  $('fGroup').value = snippet ? snippet.group : '';
  $('fCwd').value = snippet ? snippet.cwd : '';
  $('fMode').value = snippet ? snippet.mode : 'argv';
  $('fTimeout').value = snippet ? snippet.timeout : 30;
  $('fCmd').value = snippet ? (snippet.mode === 'shell' ? snippet.cmd.join(' ') : snippet.cmd.join('\n')) : '';
  $('fParams').value = snippet
    ? (snippet.params || []).map((p) => `${p.key}:${p.label}:${p.default}`).join('\n')
    : '';
  $('fNote').value = snippet ? snippet.note : '';
  $('fDanger').checked = snippet ? !!snippet.danger : false;

  const groups = [...new Set(snippets.map((s) => s.group))];
  $('groupList').innerHTML = '';
  groups.forEach((g) => {
    const opt = document.createElement('option');
    opt.value = g;
    $('groupList').append(opt);
  });

  syncModeHint();
  $('editor').hidden = false;
  $('fName').focus();
}

function syncModeHint() {
  const shell = $('fMode').value === 'shell';
  $('fCmdLabel').textContent = shell ? '命令（一整行，会交给 shell 解析）' : '命令（一行一个参数）';
  $('fCmd').placeholder = shell ? 'git log --oneline | head -5' : 'git\nstatus\n-sb';
}

async function saveEditor() {
  const mode = $('fMode').value;
  const raw = {
    name: $('fName').value.trim(),
    group: $('fGroup').value.trim() || '未分组',
    cwd: $('fCwd').value.trim(),
    mode,
    timeout: Number($('fTimeout').value) || 30,
    note: $('fNote').value.trim(),
    danger: $('fDanger').checked,
    params: $('fParams').value
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const [key, label, def] = line.split(':');
        return { key: key.trim(), label: (label || key).trim(), default: (def || '').trim() };
      }),
  };
  if (!raw.name) return toast('给它起个名字', 'err');

  const cmdText = $('fCmd').value;
  raw.cmd = mode === 'shell'
    ? cmdText.split('\n').map((s) => s.trim()).filter(Boolean)
    : cmdText.split('\n').map((s) => s.trim()).filter(Boolean);

  if (!raw.cmd.length) return toast('命令不能为空', 'err');
  if (editing) raw.id = editing.id;

  try {
    const data = await api('/api/snippets', raw);
    const saved = data.snippet;
    const idx = snippets.findIndex((s) => s.id === saved.id);
    if (idx >= 0) snippets[idx] = saved;
    else snippets.push(saved);
    $('editor').hidden = true;
    render();
    toast('已保存', 'ok');
  } catch (err) {
    toast(err.message, 'err');
  }
}

/* ---------------------------------------------------------------- 绑定 */

function bind() {
  $('search').addEventListener('input', (ev) => {
    filter = ev.target.value.trim().toLowerCase();
    render();
  });

  $('btnNew').addEventListener('click', () => openEditor(null));
  $('editorClose').addEventListener('click', () => { $('editor').hidden = true; });
  $('editorCancel').addEventListener('click', () => { $('editor').hidden = true; });
  $('editorSave').addEventListener('click', saveEditor);
  $('fMode').addEventListener('change', syncModeHint);

  $('fPick').addEventListener('click', async () => {
    try {
      const data = await api('/api/pick-folder', {});
      if (data && data.path) $('fCwd').value = data.path;
    } catch (err) { toast(err.message, 'err'); }
  });

  $('btnStop').addEventListener('click', stopRun);
  $('btnCollapse').addEventListener('click', closeDrawer);
  $('btnCopy').addEventListener('click', async () => {
    const text = $('terminal').textContent;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      toast('已复制输出', 'ok');
    } catch (err) {
      toast('复制失败，请手动选中', 'err');
    }
  });

  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      if (!$('editor').hidden) $('editor').hidden = true;
      else closeDrawer();
    }
    if ((ev.ctrlKey || ev.metaKey) && ev.key === 'Enter' && !$('editor').hidden) saveEditor();
  });
}

async function boot() {
  bind();
  try {
    const data = await api('/api/snippets', null, 'GET');
    snippets = data.snippets || [];
    render();
  } catch (err) {
    toast(err.message, 'err');
  }
}

boot();
