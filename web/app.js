/* FileUnlock · 文件解锁 —— 前端
 *
 * 整个界面裹在一个 IIFE 里：webkit.js 已经在全局声明了 const $ / el / api / toast，
 * 这里再来一次同名声明整个页面就白屏（Classic script 重复 const 是语法错误，
 * 控制台里可能什么都看不到）。所以模块内的变量一律关进作用域。
 */

(async function boot() {
  let result = null;                // 最近一次成功查询的结果
  let state = 'idle';               // idle 还没查 / ok 查到了 / error 路径不合用
  let errorText = '';
  const picked = new Set();         // 选中的进程号

  // ---------------------------------------------------------------- 查询
  async function doQuery() {
    const input = $('pathInput');
    const path = (input.value || '').trim();
    if (!path) {
      toast('先给一个文件或目录路径', 'err');
      input.focus();
      return;
    }

    const btn = $('btnQuery');
    btn.disabled = true;
    btn.textContent = '查询中…';
    try {
      result = await api('/api/query', { path });
      state = 'ok';
      errorText = '';
      render(false);        // 新结果来了，旧的勾选作废（进程可能已经变了）
      const n = (result.counts || {}).holders || 0;
      toast(n ? `有 ${n} 个进程占着它` : '没有任何进程占用它', n ? 'ok' : '');
    } catch (err) {
      // 路径不存在 / 网络路径 / 太长：服务端给了人话，直接摆在空态里
      result = null;
      state = 'error';
      errorText = err.message || '查询失败';
      render(false);
      toast(errorText, 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '查询';
    }
  }

  async function pickFolder() {
    const btn = $('btnPick');
    btn.disabled = true;
    try {
      const out = await api('/api/pick', {});
      if (out && out.path) {
        $('pathInput').value = out.path;
        await doQuery();
      }
    } catch (err) {
      toast(err.message || '打不开目录选择', 'err');
    } finally {
      btn.disabled = false;
    }
  }

  // ---------------------------------------------------------------- 渲染
  function render(保留勾选) {
    const counts = (result && result.counts) || {};
    setText($('stHolders'), result ? counts.holders ?? 0 : '—');
    setText($('stCanEnd'), result ? counts.canEnd ?? 0 : '—');
    setText($('stFiles'), result ? result.filesScanned : '—');
    setText($('stDuration'), result ? fmtDuration(result.duration) : '—');

    if (!保留勾选) picked.clear();

    const rows = $('rows');
    rows.textContent = '';
    const all = (result && result.holders) || [];
    for (const item of all) rows.appendChild(buildRow(item));

    $('tablewrap').hidden = all.length === 0;
    $('empty').hidden = all.length !== 0;
    if (all.length === 0) setText($('empty'), emptyText());

    renderNotes();
    $('queryChip').hidden = !result;
    if (result) setText($('queryChipText'), `${result.isDir ? '目录' : '文件'} · ${fmtTime(result.queriedAt)}`);

    syncHeaderCheck();
    updatePickInfo();
  }

  /* 三种空态必须分清：还没查 / 路径不合用 / 真的没人占 */
  function emptyText() {
    if (state === 'error') return errorText;
    if (!result) return '还没查。给一个文件或目录路径，点「查询」。';
    const 范围 = result.isDir ? `查了 ${result.filesScanned} 个文件。` : '';
    if (result.error) return `${result.error}。${范围}`;
    return `没有任何进程占用它。${范围}`;
  }

  function renderNotes() {
    const box = $('notes');
    const notes = (result && result.notes) || [];
    box.textContent = '';
    box.hidden = notes.length === 0;
    for (const text of notes) box.appendChild(el('p', 'note', text));
  }

  function buildRow(item) {
    const tr = el('tr', 'row');
    const isPicked = picked.has(item.pid);
    if (isPicked) tr.classList.add('is-picked');
    if (!item.alive) tr.classList.add('is-gone');

    const tdCheck = el('td', 'col-check');
    const chk = el('input');
    chk.type = 'checkbox';
    chk.dataset.pid = String(item.pid);
    chk.checked = isPicked;
    chk.disabled = !item.canEnd;
    if (!item.canEnd) chk.title = item.endBlocked || '不能安全结束';
    chk.addEventListener('change', () => {
      if (chk.checked) picked.add(item.pid); else picked.delete(item.pid);
      tr.classList.toggle('is-picked', chk.checked);
      syncHeaderCheck();
      updatePickInfo();
    });
    tdCheck.appendChild(chk);
    tr.appendChild(tdCheck);

    const tdName = el('td', 'col-name');
    tdName.appendChild(el('span', 'pname', item.name || '(未知)'));
    const cmd = item.cmdline || item.exe || '';
    if (cmd) {
      const line = el('span', 'pcmd', cmd);
      line.title = cmd;
      tdName.appendChild(line);
    }
    tr.appendChild(tdName);

    tr.appendChild(el('td', 'col-num mono', String(item.pid)));
    tr.appendChild(el('td', 'col-service', item.serviceName || '—'));
    tr.appendChild(el('td', 'col-time', item.started
      ? fmtTime(item.started) + (item.alive ? '' : '（已不在）')
      : '—'));
    // 内存读不到就显示「—」，别让 0 B 冒充「占得很少」
    tr.appendChild(el('td', 'col-num', item.memory ? fmtBytes(item.memory) : '—'));
    tr.appendChild(el('td', 'col-type', item.typeLabel || String(item.type)));
    tr.appendChild(el('td', 'col-flag', item.restartable ? '是' : '否'));

    return tr;
  }

  /* 查询用时：不到一秒给毫秒，否则给秒——一次查询常在 5~60 毫秒之间 */
  function fmtDuration(seconds) {
    const n = Number(seconds) || 0;
    return n < 1 ? `${Math.round(n * 1000)} 毫秒` : `${n.toFixed(2)} 秒`;
  }

  function syncHeaderCheck() {
    const boxes = Array.from(document.querySelectorAll('#rows input[type=checkbox]'));
    const 可选 = boxes.filter((b) => !b.disabled);
    $('chkAll').checked = 可选.length > 0 && 可选.every((b) => b.checked);
    $('chkAll').disabled = 可选.length === 0;
  }

  function updatePickInfo() {
    setText($('pickInfo'), `已选 ${picked.size} 个`);
    $('actionbar').hidden = picked.size === 0;
    $('btnEnd').disabled = picked.size === 0;
  }

  // ---------------------------------------------------------------- 结束
  async function endPicked() {
    if (!picked.size || !result) return;
    const names = (result.holders || [])
      .filter((p) => picked.has(p.pid))
      .map((p) => `${p.name} (${p.pid})`);
    const msg = `确认结束这 ${picked.size} 个进程？\n\n${names.join('\n')}\n\n`
      + '结束之后它们占着的文件就能删了。有些后台服务会自动被重新拉起来。';
    if (!confirm(msg)) return;

    const btn = $('btnEnd');
    btn.disabled = true;
    btn.textContent = '结束中…';
    try {
      const out = await api('/api/end', {
        confirm: true,
        queryId: result.queryId || '',
        pids: Array.from(picked),
        graceful: $('chkGraceful').checked,
      });
      const skipped = (out.results || []).filter((r) => !r.ok);
      if (out.ended) toast(`已结束 ${out.ended} 个进程`, 'ok');
      if (skipped.length) toast(`${skipped.length} 个没动：${skipped[0].message}`, 'err');
      await doQuery();       // 重新查一遍：谁还占着、文件能不能删了
    } catch (err) {
      toast(err.message || '结束失败', 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '结束所选';
    }
  }

  // ---------------------------------------------------------------- 事件
  function bind() {
    $('btnQuery').addEventListener('click', doQuery);
    $('btnPick').addEventListener('click', pickFolder);
    $('btnEnd').addEventListener('click', endPicked);
    $('pathInput').addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') doQuery();
    });
    $('btnCancel').addEventListener('click', () => {
      picked.clear();
      for (const chk of document.querySelectorAll('#rows input[type=checkbox]')) chk.checked = false;
      for (const tr of document.querySelectorAll('#rows tr')) tr.classList.remove('is-picked');
      syncHeaderCheck();
      updatePickInfo();
    });

    $('chkAll').addEventListener('change', (ev) => {
      const on = ev.target.checked;
      for (const chk of document.querySelectorAll('#rows input[type=checkbox]')) {
        if (chk.disabled) continue;
        chk.checked = on;
        const pid = Number(chk.dataset.pid);
        if (on) picked.add(pid); else picked.delete(pid);
        const tr = chk.closest ? chk.closest('tr') : null;
        if (tr) tr.classList.toggle('is-picked', on);
      }
      updatePickInfo();
    });
  }

  /* 上限是服务端量的（路径 259 字符、目录 2000 个文件），别在前端写死一份 */
  async function 拉上限() {
    try {
      const st = await api('/api/status', null, 'GET');
      const limits = (st && st.limits) || {};
      if (!limits.maxPathChars) return;
      setText($('hint'), `文件直接粘路径；「选择…」只能选目录。`
        + `路径最长 ${limits.maxPathChars} 字符，目录一次最多查 ${limits.maxFiles} 个文件。`);
    } catch (err) {
      // 拿不到就留着页面上的默认说明，不打扰用户
    }
  }

  /* 刷新页面不该丢掉刚查到的结果 */
  async function 恢复上次() {
    try {
      const last = await api('/api/query', null, 'GET');
      if (!last || !last.path) return;
      result = last;
      state = 'ok';
      $('pathInput').value = last.path;
      render(false);
    } catch (err) {
      // 第一次打开时没有结果，正常
    }
  }

  // 启动
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => { bind(); render(false); 拉上限(); 恢复上次(); });
  } else {
    bind();
    render(false);
    拉上限();
    恢复上次();
  }
})();
