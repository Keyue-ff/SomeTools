/* DevDoctor 前端 —— 无框架、无外部依赖 */

const TOKEN = document.querySelector('meta[name="app-token"]').content;
const BASE = (document.querySelector('meta[name="app-base"]') || {}).content || location.origin;

const $ = (id) => document.getElementById(id);

let report = null;
let filter = 'all';
let pollTimer = null;
let roots = [];
let curGroup = 'all';
let mirrorData = null;
let mirrorTests = { pip: [], npm: [] };
let venvPoll = null;

const SEV = {
  error: { mark: '×', label: '严重' },
  warn: { mark: '!', label: '警告' },
  ok: { mark: '√', label: '正常' },
  info: { mark: 'i', label: '提示' },
};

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
  }, kind === 'err' ? 6000 : 3000);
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
    throw new Error('连不上 DevDoctor，请确认 doctor.py 还在运行');
  }
  let payload = {};
  try { payload = await resp.json(); } catch (err) { throw new Error(`服务返回了无法解析的内容（HTTP ${resp.status}）`); }
  if (!resp.ok || payload.ok === false) throw new Error(payload.error || `请求失败（HTTP ${resp.status}）`);
  return payload.data;
}

/* ---------------------------------------------------------------- 目录 */

function renderRoots() {
  const box = $('rootChips');
  box.innerHTML = '';
  roots.forEach((path) => {
    const chip = el('div', 'root-chip');
    const label = el('span', null, path);
    label.title = path;
    const del = el('button', null, '×');
    del.title = '移除这个目录';
    del.addEventListener('click', async () => {
      const next = roots.filter((r) => r !== path);
      try {
        const data = await api('/api/roots', { roots: next });
        roots = data.roots;
        renderRoots();
      } catch (err) { toast(err.message, 'err'); }
    });
    chip.append(label, del);
    box.append(chip);
  });
  if (!roots.length) box.append(el('span', 'roots-label', '（未设置，只用默认目录）'));
}

async function addRoot() {
  try {
    const data = await api('/api/pick-folder', {});
    if (!data || !data.path) return;
    const next = roots.concat([data.path]);
    const saved = await api('/api/roots', { roots: next });
    roots = saved.roots;
    renderRoots();
  } catch (err) {
    toast(err.message, 'err');
  }
}

/* ---------------------------------------------------------------- 体检 */

async function runReport() {
  $('hero').hidden = true;
  $('report').hidden = true;
  $('running').hidden = false;
  $('btnRefresh').disabled = true;

  try {
    await api('/api/report/run', { roots });
  } catch (err) {
    $('running').hidden = true;
    $('hero').hidden = false;
    $('btnRefresh').disabled = false;
    return toast(err.message, 'err');
  }

  clearInterval(pollTimer);
  pollTimer = setInterval(poll, 400);
  poll();
}

async function poll() {
  let data;
  try { data = await api('/api/report', null, 'GET'); } catch (err) { return; }
  $('runningHint').textContent = `已用 ${data.elapsed.toFixed(1)} 秒 · 正在检查 ${data.roots.length} 个目录下的虚拟环境`;

  if (data.state === 'running') return;
  clearInterval(pollTimer);
  $('running').hidden = true;
  $('btnRefresh').disabled = false;

  if (data.state === 'error') {
    $('hero').hidden = false;
    return toast(data.error || '体检失败', 'err');
  }

  report = data.report;
  $('report').hidden = false;
  render();
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

/* ---------------------------------------------------------------- 渲染 */

function render() {
  if (!report) return;
  const s = report.summary;

  const box = $('summary');
  box.innerHTML = '';
  [['error', '严重'], ['warn', '警告'], ['ok', '正常'], ['info', '提示']].forEach(([key, label]) => {
    const card = el('div', 'card-stat ' + key);
    card.append(el('span', null, label), el('b', null, String(s[key] || 0)));
    box.append(card);
  });

  $('meta').textContent = `${report.at} · 用时 ${report.duration} 秒 · ${report.roots.length} 个目录`;

  renderGroupNav();
  renderGroups();
}

function renderGroupNav() {
  const nav = $('groupNav');
  nav.innerHTML = '';
  const groups = (report && report.groups) || [];

  const totalIssues = groups.reduce(
    (sum, g) => sum + g.items.filter((it) => it.severity === 'error' || it.severity === 'warn').length, 0);

  const chips = [{ id: 'all', name: '全部', issues: totalIssues }].concat(
    groups.map((g) => ({
      id: g.id,
      name: g.name,
      issues: g.items.filter((it) => it.severity === 'error' || it.severity === 'warn').length,
    }))
  );

  chips.forEach((chip) => {
    const btn = el('button', 'gnav' + (curGroup === chip.id ? ' is-active' : '') + (chip.issues ? ' has-issue' : ''));
    btn.append(el('span', null, chip.name));
    if (chip.issues) btn.append(el('i', null, String(chip.issues)));
    btn.addEventListener('click', () => {
      curGroup = chip.id;
      render();
    });
    nav.append(btn);
  });
}

function renderGroups() {
  const host = $('groups');
  host.innerHTML = '';

  const groups = (report.groups || []).filter((g) => curGroup === 'all' || g.id === curGroup);

  groups.forEach((group) => {
    const items = group.items.filter((it) => (filter === 'issue' ? it.severity === 'error' || it.severity === 'warn' : true));
    if (filter === 'issue' && !items.length) return;

    const issues = group.items.filter((it) => it.severity === 'error' || it.severity === 'warn').length;
    const card = el('section', 'group');

    const head = el('div', 'group-head');
    head.append(el('h2', null, group.name));
    head.append(el('span', 'group-badge' + (issues ? ' has-issue' : ''),
      issues ? `${issues} 个问题` : (group.items.length ? '正常' : '无数据')));
    card.append(head);

    items.forEach((it) => card.append(renderItem(it)));
    host.append(card);
  });

  if (!host.children.length) {
    host.append(el('p', 'foot-note', filter === 'issue' ? '这一类没有需要关注的问题。' : '没有内容。'));
  }
}

function renderItem(it) {
  const node = el('div', 'item');
  node.dataset.sev = it.severity;

  const icon = el('div', 'icon', SEV[it.severity].mark);
  icon.title = SEV[it.severity].label;

  const main = el('div', 'item-main');
  main.append(el('div', 'item-title', it.title));
  if (it.detail) main.append(el('div', 'item-detail', it.detail));

  if (it.evidence && it.evidence.length) {
    const pre = el('pre', 'evidence', it.evidence.join('\n'));
    main.append(pre);
  }

  if (it.fix) {
    const row = el('div', 'fix');
    row.append(el('code', null, it.fix));
    const btn = el('button', null, '复制');
    btn.addEventListener('click', async () => {
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(it.fix);
        } else {
          const area = document.createElement('textarea');
          area.value = it.fix;
          area.style.position = 'fixed';
          area.style.opacity = '0';
          document.body.append(area);
          area.select();
          document.execCommand('copy');
          area.remove();
        }
        btn.textContent = '已复制';
        setTimeout(() => { btn.textContent = '复制'; }, 1400);
      } catch (err) {
        toast('复制失败，请手动选中', 'err');
      }
    });
    row.append(btn);
    main.append(row);
  }

  node.append(icon, main);
  return node;
}


/* ---------------------------------------------------------------- 软件源 */

function openDrawer(which) {
  $('scrim').hidden = false;
  $('mirrorPanel').hidden = which !== 'mirror';
  $('venvPanel').hidden = which !== 'venv';
}

function closeDrawer() {
  $('scrim').hidden = true;
  $('mirrorPanel').hidden = true;
  $('venvPanel').hidden = true;
  clearInterval(venvPoll);
  venvPoll = null;
}

async function openMirrors() {
  openDrawer('mirror');
  $('mirrorBody').innerHTML = '<p class="soft">正在读取 pip / npm 配置…</p>';
  try {
    mirrorData = await api('/api/mirrors', null, 'GET');
    renderMirrors();
  } catch (err) {
    $('mirrorBody').innerHTML = '';
    $('mirrorBody').append(el('p', 'soft', err.message));
  }
}

function renderMirrors() {
  if (!mirrorData) return;
  const body = $('mirrorBody');
  body.innerHTML = '';

  ['pip', 'npm'].forEach((kind) => {
    const info = mirrorData[kind];
    const block = el('div', 'mirror-block');

    const head = el('div', 'mirror-head');
    head.append(el('div', 'mirror-title', `${kind} 当前生效：${info.label}`));
    const now = el('div', 'mirror-now', info.effective);
    head.append(now);
    const src = el('div', 'mirror-now', `来自 ${info.source}`);
    head.append(src);
    if (info.conflicts && info.conflicts.length) {
      const warn = el('div', 'mirror-now mirror-warn',
        `另有 ${info.conflicts.length} 处配置被覆盖（值不同）：` +
        info.conflicts.map((c) => c.layer).join('、'));
      head.append(warn);
    }
    block.append(head);

    const tested = mirrorTests[kind] || [];
    const rows = (tested.length ? tested : info.candidates);
    rows.forEach((cand) => {
      const row = el('div', 'src-row');
      if (cand.url && cand.url.replace(/\/$/, '') === info.effective.replace(/\/$/, '')) row.classList.add('is-current');

      row.append(el('span', 'src-name', cand.name));

      const url = el('span', 'src-url', cand.url);
      url.title = cand.url;
      row.append(url);

      if (typeof cand.ms === 'number' && cand.ms >= 0) {
        const ok = cand.ok;
        const cls = !ok ? 'bad' : cand.ms < 400 ? 'good' : cand.ms < 1200 ? 'mid' : 'bad';
        row.append(el('span', 'lat ' + cls, ok ? `${cand.ms} ms` : '失败'));
      } else {
        row.append(el('span', 'lat', '未测'));
      }

      const apply = el('button', null, '使用');
      apply.disabled = cand.url.replace(/\/$/, '') === info.effective.replace(/\/$/, '');
      apply.addEventListener('click', () => applyMirror(kind, cand.url, cand.name));
      row.append(apply);
      block.append(row);
    });

    body.append(block);
  });

  body.append(el('p', 'soft',
    `pip 写 ${mirrorData.pip.configPath}；npm 写 ${mirrorData.npm.configPath}。两处都会先备份 .bak 再改。`));
}

async function testMirrors(kind) {
  const kinds = kind ? [kind] : ['pip', 'npm'];
  $('btnTestAll').disabled = true;
  try {
    for (const k of kinds) {
      const data = await api('/api/mirrors/test', { kind: k });
      mirrorTests[k] = data.results;
    }
    renderMirrors();
    toast('测速完成', 'ok');
  } catch (err) {
    toast(err.message, 'err');
  } finally {
    $('btnTestAll').disabled = false;
  }
}

async function applyMirror(kind, url, name) {
  if (!confirm(`把 ${kind} 源切到「${name}」？\n\n${url}\n\n会先备份原配置文件。`)) return;
  try {
    const data = await api('/api/mirrors/apply', { kind, url });
    mirrorData = data.current;
    renderMirrors();
    toast(`${kind} 已切到 ${name}`, 'ok');
  } catch (err) {
    toast(err.message, 'err');
  }
}

/* ---------------------------------------------------------------- 建环境 */

async function openVenv() {
  openDrawer('venv');
  $('vLog').hidden = true;
  $('vLog').textContent = '';
  try {
    const [list, venvs] = await Promise.all([
      api('/api/interpreters', null, 'GET'),
      api('/api/venvs', null, 'GET'),
    ]);

    const py = $('vPython');
    py.innerHTML = '';
    list.forEach((item) => {
      if (!item.usable) return;
      const opt = document.createElement('option');
      opt.value = item.path;
      const tail = item.path.split('\\').slice(-2).join('\\');
      opt.textContent = `Python ${item.version}  ·  ${tail}`;
      opt.title = item.path;
      py.append(opt);
    });

    const ref = $('vRef');
    ref.innerHTML = '';
    ref.append(new Option('（不使用参考）', ''));
    venvs.forEach((v) => {
      const opt = document.createElement('option');
      opt.value = v.path;
      opt.textContent = `${v.version || '?'}  ${v.path}`;
      opt.dataset.parent = v.parent;
      opt.dataset.python = v.basePython || '';
      opt.dataset.req = /node_modules/.test(v.parent) ? '' : v.parent + '\\requirements.txt';
      ref.append(opt);
    });
  } catch (err) {
    toast(err.message, 'err');
  }
}

function applyVenvRef() {
  const ref = $('vRef');
  const opt = ref.options[ref.selectedIndex];
  if (!opt || !opt.dataset.parent) return;
  $('vParent').value = opt.dataset.parent;
  if (opt.dataset.python && [...$('vPython').options].some((o) => o.value === opt.dataset.python)) {
    $('vPython').value = opt.dataset.python;
  }
  $('vReq').value = opt.dataset.req || '';
}

async function createVenv() {
  const parent = $('vParent').value.trim();
  if (!parent) return toast('先选一个目录', 'err');
  $('vCreate').disabled = true;
  $('vLog').hidden = false;
  $('vLog').textContent = '正在创建…';

  try {
    await api('/api/venv/create', {
      parent,
      name: $('vName').value.trim() || '.venv',
      python: $('vPython').value,
      systemSite: $('vSystemSite').checked,
      requirements: $('vReq').value.trim(),
    });
  } catch (err) {
    $('vCreate').disabled = false;
    $('vLog').textContent = err.message;
    return toast(err.message, 'err');
  }

  clearInterval(venvPoll);
  venvPoll = setInterval(async () => {
    let data;
    try { data = await api('/api/venv/status', null, 'GET'); } catch (e) { return; }
    $('vLog').textContent = data.log || '…';
    $('vLog').scrollTop = $('vLog').scrollHeight;
    if (data.state === 'running') return;

    clearInterval(venvPoll);
    $('vCreate').disabled = false;
    if (data.state === 'error') {
      toast(data.error || '创建失败', 'err');
    } else {
      toast(`环境已创建：${data.target}`, 'ok');
      // 建完顺手把它加进体检范围
      const parentDir = data.target.replace(/\\[^\\]+$/, '');
      if (parentDir && !roots.includes(parentDir)) {
        try {
          const saved = await api('/api/roots', { roots: roots.concat([parentDir]) });
          roots = saved.roots;
          renderRoots();
        } catch (e) { /* 加不进去不影响环境本身 */ }
      }
    }
  }, 600);
}

/* ---------------------------------------------------------------- 绑定 */

function bind() {
  $('btnRun').addEventListener('click', runReport);
  $('btnRefresh').addEventListener('click', runReport);
  $('btnAddRoot').addEventListener('click', addRoot);

  $('btnMirrors').addEventListener('click', openMirrors);
  $('btnVenv').addEventListener('click', openVenv);
  $('scrim').addEventListener('click', closeDrawer);
  $('mirrorClose').addEventListener('click', closeDrawer);
  $('venvClose').addEventListener('click', closeDrawer);
  $('btnTestAll').addEventListener('click', () => testMirrors(null));

  $('vRef').addEventListener('change', applyVenvRef);
  $('vPick').addEventListener('click', async () => {
    try {
      const data = await api('/api/pick-folder', {});
      if (data && data.path) $('vParent').value = data.path;
    } catch (err) { toast(err.message, 'err'); }
  });
  $('vCreate').addEventListener('click', createVenv);

  $('filters').addEventListener('click', (ev) => {
    const btn = ev.target.closest('.filter');
    if (!btn) return;
    filter = btn.dataset.filter;
    document.querySelectorAll('.filter').forEach((b) => b.classList.toggle('is-active', b === btn));
    renderGroups();
  });
}

async function boot() {
  bind();
  try {
    const status = await api('/api/status', null, 'GET');
    roots = status.roots || [];
    renderRoots();

    const snap = await api('/api/report', null, 'GET');
    if (snap.state === 'running') {
      $('hero').hidden = true;
      $('running').hidden = false;
      $('btnRefresh').disabled = true;
      clearInterval(pollTimer);
      pollTimer = setInterval(poll, 400);
    } else if (snap.state === 'done' && snap.report) {
      // 刷新页面时把上一次的报告直接铺出来，不用重跑
      report = snap.report;
      $('hero').hidden = true;
      $('report').hidden = false;
      render();
    }
  } catch (err) {
    toast(err.message, 'err');
  }

  // 深链：#mirrors / #venv 直接打开对应面板
  if (location.hash === '#mirrors') openMirrors();
  else if (location.hash === '#venv') openVenv();
}

boot();
