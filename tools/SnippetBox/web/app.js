/* SnippetBox 前端 —— 无框架
 *
 * 整个界面裹在一个 IIFE 里：webkit.js 已经在全局声明了 const $ / el / api / toast，
 * 这里再来一次同名声明整个页面就白屏（Classic script 重复 const 是语法错误，
 * 控制台里可能什么都看不到）。所以模块内的变量一律关进作用域。
 *
 * 卡片上直接显示工作目录，点一下就能改——不用先进「编辑」弹窗。
 */

(async function boot() {
  let snippets = [];
  let history = [];
  let filter = '';
  let editing = null;
  let pollTimer = null;
  let lastLen = 0;
  let cwdEditing = null;          // 正在改目录的那张卡：{row, input, shown, snippet}
  const cwdHints = new Map();     // snippet id -> 「上次跑在哪个目录」那个元素

  /* ---------------------------------------------------------------- 渲染 */

  function cmdText(snippet) {
    return snippet.cmd.join(' ');
  }

  function visible(snippet) {
    if (!filter) return true;
    const hay = `${snippet.name} ${snippet.group} ${cmdText(snippet)} ${snippet.note}`.toLowerCase();
    return hay.includes(filter);
  }

  function render() {
    const host = $('groups');
    host.innerHTML = '';
    cwdHints.clear();
    cwdEditing = null;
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
    if (snippet.builtin) head.append(el('span', 'badge builtin', '内置'));
    if (snippet.mode === 'shell') head.append(el('span', 'badge', '经过 shell'));
    if (snippet.danger) head.append(el('span', 'badge danger', '危险'));
    card.append(head);

    if (snippet.note) card.append(el('div', 'card-note', snippet.note));

    card.append(el('pre', 'cmd', cmdText(snippet)));

    card.append(cwdRow(snippet));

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

  /* ---------------------------------------------------------------- 工作目录 */

  /* 路径太长就把中间省掉，留最后两级——照样认得出是哪个目录，
     完整路径挂在 title 上，鼠标一停就能看到。 */
  function shortPath(path, keep) {
    const text = String(path || '');
    const limit = 40;
    if (!text || text.length <= limit) return text;
    const sep = text.includes('\\') ? '\\' : '/';
    const parts = text.split(/[\\/]/).filter(Boolean);
    const tail = parts.slice(-(keep || 2)).join(sep);
    return `…${sep}${tail}`;
  }

  function lastRun(id) {
    return history.find((h) => h && h.id === id) || null;
  }

  function hintText(id) {
    const last = lastRun(id);
    if (!last) return '还没跑过';
    const at = String(last.at || '').slice(0, 16);
    return `上次：${shortPath(last.cwd || '')} · ${at}`;
  }

  function hintTitle(id) {
    const last = lastRun(id);
    if (!last || !last.cwd) return '';
    return `上次运行目录：${last.cwd}`;
  }

  function cwdRow(snippet) {
    const row = el('div', 'cwd-row');
    const label = el('span', 'cwd-label', '工作目录');

    const shown = el('button', 'cwd-path', shortPath(snippet.cwdPath || snippet.cwd));
    shown.type = 'button';
    shown.title = `${snippet.cwdPath || snippet.cwd}\n存的是：${snippet.cwd}\n点一下就能改`;
    shown.addEventListener('click', () => editCwd(snippet, row));

    const pick = el('button', 'btn btn-ghost btn-sm', '选择…');
    pick.type = 'button';
    pick.addEventListener('click', () => pickCwd(snippet, row));

    const hint = el('span', 'cwd-last', hintText(snippet.id));
    hint.title = hintTitle(snippet.id);

    row.append(label, shown, pick, hint);
    cwdHints.set(snippet.id, hint);
    return row;
  }

  function editCwd(snippet, row) {
    if (cwdEditing && cwdEditing.row === row) return;
    const shown = row.querySelector('.cwd-path');
    if (!shown) return;

    const input = document.createElement('input');
    input.className = 'cwd-input';
    input.value = snippet.cwdPath || snippet.cwd || '';
    input.spellcheck = false;
    input.title = '回车保存，Esc 取消；相对路径相对工具目录';

    let closed = false;
    const close = (save) => {
      if (closed) return;
      closed = true;
      const value = input.value.trim();
      if (row.contains(input)) row.replaceChild(shown, input);
      if (cwdEditing && cwdEditing.input === input) cwdEditing = null;
      if (save && value) saveCwd(snippet, value);
    };

    input.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') { ev.preventDefault(); close(true); }
      if (ev.key === 'Escape') { ev.preventDefault(); close(false); }
    });
    input.addEventListener('blur', () => close(true));

    row.replaceChild(input, shown);
    cwdEditing = { row, input, shown, snippet };
    input.focus();
    input.select();
  }

  async function pickCwd(snippet, row) {
    try {
      const data = await api('/api/pick-folder', {});
      if (!data || !data.path) return;
      if (cwdEditing && cwdEditing.row === row) {
        cwdEditing.input.value = data.path;
        cwdEditing.input.focus();
        return;
      }
      await saveCwd(snippet, data.path);
    } catch (err) { toast(err.message, 'err'); }
  }

  async function saveCwd(snippet, value) {
    try {
      const data = await api(`/api/snippets/${encodeURIComponent(snippet.id)}/cwd`, { cwd: value });
      const saved = data.snippet;
      const idx = snippets.findIndex((s) => s.id === saved.id);
      if (idx >= 0) snippets[idx] = saved; else snippets.push(saved);
      render();
      toast(`工作目录已改成 ${shortPath(saved.cwdPath || saved.cwd)}`, 'ok');
    } catch (err) { toast(err.message, 'err'); }
  }

  /* 跑完之后刷新历史：「上次跑在哪个目录」要跟上。 */
  async function refreshHistory() {
    try {
      const data = await api('/api/snippets', null, 'GET');
      history = data.history || [];
      if (Array.isArray(data.snippets)) snippets = data.snippets;
      snippets.forEach((s) => {
        const hint = cwdHints.get(s.id);
        if (!hint) return;
        hint.textContent = hintText(s.id);
        hint.title = hintTitle(s.id);
      });
    } catch (err) {
      // 刷新失败不影响刚才那次运行的结果，忽略
    }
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

    $('outMeta').textContent = `${data.cwd || ''}  ·  ${data.elapsed}s`;
    $('outMeta').title = data.command || '';
    if (data.running) return;

    clearInterval(pollTimer);
    $('btnStop').hidden = true;
    $('runChip').hidden = true;
    $('dot').className = 'dot ' + (data.error || (data.code !== 0) ? 'bad' : 'ok');

    const bits = [];
    if (data.error) bits.push(data.error);
    if (typeof data.code === 'number' && data.code !== 0) bits.push(`退出码 ${data.code}`);
    if (data.truncated) bits.push('输出过长，已截断');
    $('outMeta').textContent = `${data.cwd || ''}  ·  ${data.elapsed}s${bits.length ? '  ·  ' + bits.join(' · ') : '  ·  完成'}`;

    refreshHistory();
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
    $('fCwd').value = snippet ? (snippet.cwdPath || snippet.cwd) : '';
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

    raw.cmd = $('fCmd').value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);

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

  bind();
  try {
    const data = await api('/api/snippets', null, 'GET');
    snippets = data.snippets || [];
    history = data.history || [];
    render();
  } catch (err) {
    toast(err.message, 'err');
  }
})();
