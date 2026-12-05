/* DevDoctor 前端 —— 无框架、无外部依赖 */

let report = null;
let filter = 'all';
let pollTimer = null;
let roots = [];
let curGroup = 'all';
let mirrorData = null;
let mirrorTests = { pip: {}, npm: {} };
let mirrorBusy = { pip: false, npm: false };
let mirrorTTL = 1800;
let cfgData = null;
let venvPoll = null;

const SEV = {
  error: { mark: '×', label: '严重' },
  warn: { mark: '!', label: '警告' },
  ok: { mark: '√', label: '正常' },
  info: { mark: 'i', label: '提示' },
};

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
  $('configPanel').hidden = which !== 'config';
}

function closeDrawer() {
  $('scrim').hidden = true;
  $('mirrorPanel').hidden = true;
  $('venvPanel').hidden = true;
  $('configPanel').hidden = true;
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

function agoText(ts) {
  const sec = Math.max(0, Math.floor((Date.now() / 1000) - (ts || 0)));
  if (sec < 60) return `${sec} 秒前`;
  if (sec < 3600) return `${Math.floor(sec / 60)} 分钟前`;
  return `${Math.floor(sec / 3600)} 小时前`;
}

function isStale(rec) {
  return (Date.now() / 1000) - (rec.checkedAt || 0) > mirrorTTL;
}

/* 一个候选源一行：名字、用途、测试按钮、使用按钮、测试结果 */
function mirrorRow(kind, info, cand) {
  const url = cand.url || '';
  const key = url.replace(/\/$/, '');
  const rec = (mirrorTests[kind] || {})[key];
  const isCurrent = key === (info.effective || '').replace(/\/$/, '');

  const row = el('div', 'src-row');
  if (isCurrent) row.classList.add('is-current');

  const main = el('div', 'src-main');
  main.append(el('span', 'src-name', cand.name || url));
  if (cand.official) main.append(el('span', 'tag tag-official', '官方'));
  if (cand.use) main.append(el('span', 'src-use', cand.use));

  const actions = el('div', 'src-actions');
  const testBtn = el('button', 'btn-test', rec ? '重测' : '测试');
  testBtn.disabled = !!mirrorBusy[kind];
  testBtn.addEventListener('click', () => testOneMirror(kind, cand));
  actions.append(testBtn);

  /* 能不能用：测过 + 测通 + 没过期，三条都得满足 */
  let why = '';
  if (isCurrent) why = '已经是当前生效的源';
  else if (!rec) why = '还没测过——先点「测试」';
  else if (!rec.ok) why = `没测通：${rec.error || '原因不明'}`;
  else if (isStale(rec)) why = `测试已过期（${agoText(rec.checkedAt)}测的），重新测一下`;

  const useBtn = el('button', 'btn-use', '使用');
  useBtn.disabled = !!why;
  useBtn.title = why || '切换到这个源';
  useBtn.addEventListener('click', () => applyMirror(kind, url, cand.name));
  actions.append(useBtn);

  main.append(actions);
  row.append(main);

  const meta = el('div', 'src-meta');
  meta.append(el('span', 'src-url', url));
  if (!rec) {
    meta.append(el('span', 'lat', '未测'));
    meta.append(el('span', 'src-result', '还没测过——先测再用'));
  } else if (!rec.ok) {
    meta.append(el('span', 'lat bad', '失败'));
    meta.append(el('span', 'src-result bad', `失败：${rec.error || '原因不明'}`));
  } else {
    const cls = rec.ms < 400 ? 'good' : rec.ms < 1200 ? 'mid' : 'bad';
    meta.append(el('span', 'lat ' + cls, `${rec.ms} ms`));
    meta.append(el('span', 'src-result ok',
      `通过 · ${agoText(rec.checkedAt)}测的${isStale(rec) ? '（已过期，要重测）' : ''}`));
    if (rec.detail) meta.append(el('span', 'src-detail', rec.detail));
  }
  row.append(meta);
  return row;
}

function renderMirrors() {
  if (!mirrorData) return;
  const body = $('mirrorBody');
  body.innerHTML = '';

  body.append(el('p', 'soft',
    '先测后用：只有测通过的源才允许切换。测试只发请求，不会改任何配置文件。'));

  ['pip', 'npm'].forEach((kind) => {
    const info = mirrorData[kind];
    if (!info) return;
    const block = el('div', 'mirror-block');

    const head = el('div', 'mirror-head');
    head.append(el('div', 'mirror-title', `${kind} 当前生效：${info.label}`));
    head.append(el('div', 'mirror-now', info.effective));
    head.append(el('div', 'mirror-now', `来自 ${info.source}`));
    if (info.conflicts && info.conflicts.length) {
      head.append(el('div', 'mirror-now mirror-warn',
        `另有 ${info.conflicts.length} 处配置被覆盖（值不同）：` +
        info.conflicts.map((c) => c.layer).join('、')));
    }
    block.append(head);

    (info.candidates || []).forEach((cand) => block.append(mirrorRow(kind, info, cand)));

    const foot = el('div', 'mirror-foot');
    foot.append(el('span', 'mirror-now', `写入 ${info.configPath}（先备份 .bak 再改）`));
    const restore = el('button', 'btn btn-sm', '恢复备份');
    restore.addEventListener('click', () => restoreMirror(kind));
    foot.append(restore);
    block.append(foot);

    body.append(block);
  });
}

function rememberTests(kind, results) {
  (results || []).forEach((rec) => {
    mirrorTests[kind] = mirrorTests[kind] || {};
    mirrorTests[kind][(rec.url || '').replace(/\/$/, '')] = rec;
  });
}

async function testOneMirror(kind, cand) {
  mirrorBusy[kind] = true;
  renderMirrors();
  try {
    const data = await api('/api/mirrors/test', { kind, ids: [cand.id] });
    if (data.ttl) mirrorTTL = data.ttl;
    rememberTests(data.kind || kind, data.results);
    renderMirrors();
    const rec = (mirrorTests[kind] || {})[(cand.url || '').replace(/\/$/, '')];
    if (rec && rec.ok) toast(`${cand.name} 通过：${rec.ms} ms`, 'ok');
    else toast(`${cand.name} 没测通：${rec ? rec.error : '原因不明'}`, 'err');
  } catch (err) {
    toast(err.message, 'err');
  } finally {
    mirrorBusy[kind] = false;
    renderMirrors();
  }
}

async function testMirrors(kind) {
  const kinds = kind ? [kind] : ['pip', 'npm'];
  $('btnTestAll').disabled = true;
  kinds.forEach((k) => { mirrorBusy[k] = true; });
  renderMirrors();
  try {
    // pip 和 npm 一起测，谁也不等谁
    const replies = await Promise.all(kinds.map((k) => api('/api/mirrors/test', { kind: k })));
    let okCount = 0;
    let all = 0;
    replies.forEach((data) => {
      if (data.ttl) mirrorTTL = data.ttl;
      rememberTests(data.kind, data.results);
      all += (data.results || []).length;
      okCount += (data.results || []).filter((r) => r.ok).length;
    });
    renderMirrors();
    toast(`${okCount}/${all} 个源测通了`, okCount ? 'ok' : 'err');
  } catch (err) {
    toast(err.message, 'err');
  } finally {
    kinds.forEach((k) => { mirrorBusy[k] = false; });
    $('btnTestAll').disabled = false;
    renderMirrors();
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

async function restoreMirror(kind) {
  if (!confirm(`把 ${kind} 的配置恢复成备份（.bak）？`)) return;
  try {
    const data = await api('/api/mirrors/restore', { kind });
    mirrorData = data.current;
    renderMirrors();
    toast(`${kind} 已恢复备份`, 'ok');
  } catch (err) {
    toast(err.message, 'err');
  }
}

/* ---------------------------------------------------------------- 配置 */

async function openConfig() {
  openDrawer('config');
  $('configBody').innerHTML = '<p class="soft">正在读取配置…</p>';
  try {
    cfgData = await api('/api/config', null, 'GET');
    renderConfig();
  } catch (err) {
    $('configBody').innerHTML = '';
    $('configBody').append(el('p', 'soft', err.message));
  }
}

function renderConfig() {
  if (!cfgData) return;
  const body = $('configBody');
  body.innerHTML = '';

  body.append(el('h3', 'sec-title', '模板'));
  body.append(el('p', 'soft', '套用前先看清楚会检查什么。项目目录不会被模板改掉。'));

  (cfgData.templates || []).forEach((tpl) => {
    const prev = tpl.preview || {};
    const card = el('div', 'tpl-card');

    const head = el('div', 'tpl-head');
    head.append(el('strong', null, tpl.name || tpl.id));
    const btn = el('button', 'btn btn-sm', '套用');
    btn.addEventListener('click', () => applyTemplate(tpl));
    head.append(btn);
    card.append(head);

    card.append(el('div', 'tpl-desc', tpl.desc || prev.description || ''));
    const will = (prev.included || []).length ? prev.included.join('、') : '全部';
    card.append(el('div', 'tpl-preview', `会检查：${will}`));
    if ((prev.excluded || []).length) {
      card.append(el('div', 'tpl-preview muted', `不检查：${prev.excluded.join('、')}`));
    }
    card.append(el('div', 'tpl-preview muted',
      prev.venvScan ? '会扫描虚拟环境' : '不扫描虚拟环境'));
    body.append(card);
  });

  const active = cfgData.active || {};
  const now = el('div', 'tpl-card');
  now.append(el('strong', null, '当前这份配置'));
  now.append(el('div', 'tpl-preview',
    `会检查：${(active.included || []).join('、') || '全部'}`));
  if ((active.excluded || []).length) {
    now.append(el('div', 'tpl-preview muted', `不检查：${active.excluded.join('、')}`));
  }
  now.append(el('div', 'tpl-preview muted',
    `项目目录：${(active.roots || []).join('、') || '（未设置）'}`));
  body.append(now);

  body.append(el('h3', 'sec-title', '配置项说明'));
  (cfgData.schema || []).forEach((row) => {
    const card = el('div', 'key-card');
    const head = el('div', 'key-head');
    head.append(el('code', null, row.key));
    head.append(el('span', 'key-type', `${row.type} · 默认 ${row.default}`));
    card.append(head);
    card.append(el('div', 'key-desc', row.desc || ''));
    const cur = (cfgData.config || {})[row.key];
    card.append(el('div', 'key-now',
      `当前值：${cur === undefined || (Array.isArray(cur) && !cur.length) ? '（空）' : JSON.stringify(cur)}`));
    if (row.example) card.append(el('div', 'key-example', `例：${row.example}`));
    body.append(card);
  });

  body.append(el('h3', 'sec-title', 'config.json'));
  body.append(el('pre', 'evidence',
    JSON.stringify(cfgData.config || {}, null, 2)));
  body.append(el('p', 'soft', `文件位置：${cfgData.path || ''}`));
}

async function applyTemplate(tpl) {
  const prev = tpl.preview || {};
  const will = (prev.included || []).length ? prev.included.join('、') : '全部';
  const roots = (prev.rootsKept || []).join('、') || '（未设置）';
  if (!confirm(`套用「${tpl.name}」？\n\n会检查：${will}\n`
    + `${prev.venvScan ? '会扫描虚拟环境' : '不扫描虚拟环境'}\n\n项目目录保持不变：${roots}`)) return;
  try {
    cfgData = await api('/api/config/template', { id: tpl.id });
    renderConfig();
    closeDrawer();
    toast(`已套用「${tpl.name}」，正在重新体检`, 'ok');
    runReport();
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

  $('btnConfig').addEventListener('click', openConfig);
  $('btnMirrors').addEventListener('click', openMirrors);
  $('btnVenv').addEventListener('click', openVenv);
  $('scrim').addEventListener('click', closeDrawer);
  $('mirrorClose').addEventListener('click', closeDrawer);
  $('venvClose').addEventListener('click', closeDrawer);
  $('configClose').addEventListener('click', closeDrawer);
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

  // 深链：#mirrors / #venv / #config 直接打开对应面板
  if (location.hash === '#mirrors') openMirrors();
  else if (location.hash === '#venv') openVenv();
  else if (location.hash === '#config') openConfig();
}

boot();
