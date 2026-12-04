/* StartupAudit · 启动项审计 —— 前端
 *
 * 整个界面裹在一个 IIFE 里：webkit.js 已经在全局声明了 const $ / el / api / toast，
 * 这里再来一次同名声明整个页面就白屏（Classic script 重复 const 是语法错误，
 * 控制台里可能什么都看不到）。所以模块内的变量一律关进作用域。
 */

(async function boot() {
  const SOURCE_LABEL = { registry: '注册表', folder: '启动文件夹', task: '计划任务', service: '服务' };
  const TRIGGER_LABEL = { logon: '登录时', boot: '开机时', both: '登录时 + 开机时' };
  const MATCH_LABEL = { path: '按路径对上', name: '按文件名对上', service: '按服务对上' };

  let scan = null;                 // 最近一次扫描结果
  let filter = 'all';
  let enabledOnly = false;
  let query = '';                  // 搜索框里的原文
  let 请求序号 = 0;                 // 只认最后一次请求的结果（打字很快时会有旧结果后到）
  const picked = new Set();        // 选中的启动项 id
  let byId = new Map();            // id -> 条目（全量，不受筛选影响）

  const node = (id) => document.getElementById(id);

  // ---------------------------------------------------------------- 扫描
  async function doScan() {
    const btn = node('btnScan');
    btn.disabled = true;
    btn.textContent = '扫描中…';
    try {
      scan = await api('/api/scan', {});
      renderStats();          // 统计先亮出来，别等筛选那一趟
      await applyView(false); // 新扫描来了，旧的勾选作废（启动项可能已经变了）
      const counts = scan.counts || {};
      toast(`扫到 ${scan.total} 个启动项，已禁用 ${scan.disabled} 个`, 'ok');
      if (counts.registry === 0 && counts.folder === 0 && counts.task === 0 && counts.service === 0) {
        toast('四类来源一条都没采到，看下面的告警', 'err');
      }
    } catch (err) {
      toast(err.message || '扫描失败', 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '重新扫描';
    }
  }

  // ---------------------------------------------------------------- 搜索
  function searchPath() {
    const parts = [];
    if (query) parts.push('q=' + encodeURIComponent(query));
    if (filter !== 'all') parts.push('source=' + encodeURIComponent(filter));
    if (enabledOnly) parts.push('enabledOnly=1');
    return '/api/search' + (parts.length ? '?' + parts.join('&') : '');
  }

  // 搜索 + 来源 + 只看已启用，三个条件叠在一起由服务端算好。
  // 服务端只在**已扫到的结果里**过滤——搜索不会又扫一遍。
  async function applyView(保留勾选) {
    const seq = ++请求序号;
    let out;
    try {
      out = await api(searchPath(), undefined, 'GET');
    } catch (err) {
      toast(err.message || '筛选失败', 'err');
      return;
    }
    if (seq !== 请求序号) return;    // 已经有更新的请求了，这次的结果作废
    renderItems(out || {}, 保留勾选);
  }

  // 输入即生效，但别每个字都打一次接口
  const 搜索延时 = debounce(() => applyView(true), 120);

  // ---------------------------------------------------------------- 渲染
  function renderStats() {
    const counts = (scan && scan.counts) || {};
    setText(node('stRegistry'), scan ? (counts.registry ?? 0) : '—');
    setText(node('stFolder'), scan ? (counts.folder ?? 0) : '—');
    setText(node('stTask'), scan ? (counts.task ?? 0) : '—');
    setText(node('stService'), scan ? (counts.service ?? 0) : '—');
    setText(node('stDisabled'), scan ? (scan.disabled ?? 0) : '—');
    setText(node('stDuration'), scan ? `${scan.duration} 秒` : '—');
  }

  function renderItems(out, 保留勾选) {
    const items = out.items || [];
    const shown = typeof out.shown === 'number' ? out.shown : items.length;

    renderStats();

    byId = new Map(((scan && scan.items) || []).map((item) => [item.id, item]));
    if (!保留勾选) picked.clear();

    renderProblems();

    const rows = node('rows');
    rows.textContent = '';
    for (const item of items) rows.appendChild(buildRow(item));

    node('tablewrap').hidden = shown === 0;
    node('empty').hidden = shown !== 0;
    if (shown === 0) {
      setText(node('empty'), emptyText(out));
    }

    const total = scan ? (scan.total ?? 0) : 0;
    setText(node('filterMeta'), scan
      ? `共 ${total} 条 · 显示 ${shown} 条 · 进程采集 ${scan.source} · ${scan.duration} 秒`
      : '');
    syncHeaderCheck();
    updatePickInfo();
  }

  function emptyText(out) {
    if (!scan) return '还没扫描。';
    if (out && out.message) return out.message;
    // 服务端没给文案时的兜底
    if (query.trim()) return `没有匹配「${query.trim()}」的启动项。`;
    if (enabledOnly && filter !== 'all') return `${SOURCE_LABEL[filter]}里没有已启用的。`;
    if (enabledOnly) return '没有已启用的启动项。';
    if (filter !== 'all') return `${SOURCE_LABEL[filter]}这一类一条都没采到。`;
    return '一条启动项都没扫到。';
  }

  function renderProblems() {
    const box = node('problems');
    const problems = (scan && scan.problems) || [];
    const stale = (scan && scan.staleLedger) || [];
    box.textContent = '';
    box.hidden = problems.length === 0 && stale.length === 0;
    for (const p of problems) {
      box.appendChild(el('div', 'problem', `${SOURCE_LABEL[p.source] || p.source}：${p.message}`));
    }
    if (stale.length) {
      box.appendChild(el('div', 'problem',
        `有 ${stale.length} 条备份记录对应的启动项又活了（被程序写回或被别的工具恢复），记录已作废。`));
    }
  }

  function buildRow(item) {
    const tr = el('tr');
    const isPicked = picked.has(item.id);
    if (isPicked) tr.classList.add('is-picked');
    if (!item.enabled) tr.classList.add('is-off');

    const tdCheck = el('td', 'col-check');
    const chk = el('input');
    chk.type = 'checkbox';
    chk.dataset.id = item.id;
    chk.checked = isPicked;
    chk.disabled = !(item.canDisable || item.canRestore);
    if (chk.disabled) chk.title = item.note || '这条不能动';
    chk.addEventListener('change', () => {
      if (chk.checked) picked.add(item.id); else picked.delete(item.id);
      tr.classList.toggle('is-picked', chk.checked);
      syncHeaderCheck();
      updatePickInfo();
    });
    tdCheck.appendChild(chk);
    tr.appendChild(tdCheck);

    const tdName = el('td', 'col-name');
    tdName.appendChild(el('span', 'iname', item.name || '(无名)'));
    if (item.location) {
      const loc = el('span', 'ilocation', item.location);
      loc.title = item.location;
      tdName.appendChild(loc);
    }
    tr.appendChild(tdName);

    const tdSource = el('td', 'col-source');
    tdSource.appendChild(el('span', 'tag tag-' + item.source, SOURCE_LABEL[item.source] || item.source));
    tdSource.appendChild(el('span', 'scope', item.scope || ''));
    tr.appendChild(tdSource);

    const tdCmd = el('td', 'col-cmd');
    const cmd = el('span', 'cmd', item.command || '—');
    cmd.title = item.command || '';
    tdCmd.appendChild(cmd);
    if (item.detail) tdCmd.appendChild(el('span', 'idetail', item.detail));
    tr.appendChild(tdCmd);

    tr.appendChild(el('td', 'col-trigger', TRIGGER_LABEL[item.trigger] || item.trigger || '—'));

    const tdState = el('td', 'col-state');
    tdState.appendChild(el('span', 'tag ' + (item.enabled ? 'tag-ok' : 'tag-bad'),
      item.enabled ? '已启用' : '已禁用'));
    if (item.disabledByTool) tdState.appendChild(el('span', 'bytool', '本工具禁的'));
    if (item.note) tdState.appendChild(el('span', 'note', item.note));
    tr.appendChild(tdState);

    const tdRun = el('td', 'col-run');
    tdRun.appendChild(runText(item));
    tr.appendChild(tdRun);

    return tr;
  }

  function runText(item) {
    const wrap = el('span');
    if (item.running === null || item.running === undefined) {
      wrap.appendChild(el('span', 'run-unknown', '未知'));
      wrap.appendChild(el('span', 'run-how', '没法确定该找哪个进程'));
      return wrap;
    }
    if (!item.running) {
      wrap.appendChild(el('span', 'run-no', '没在跑'));
      return wrap;
    }
    wrap.appendChild(el('span', 'run-yes', '在跑'));
    const pids = (item.pids || []).slice(0, 4).join(', ');
    const more = (item.pids || []).length > 4 ? ' 等' : '';
    const how = MATCH_LABEL[item.matchBy] || '';
    wrap.appendChild(el('span', 'run-how', `PID ${pids}${more}${how ? ' · ' + how : ''}`));
    return wrap;
  }

  function syncHeaderCheck() {
    const boxes = Array.from(document.querySelectorAll('#rows input[type=checkbox]'));
    const 可选 = boxes.filter((b) => !b.disabled);
    const allOn = 可选.length > 0 && 可选.every((b) => b.checked);
    node('chkAll').checked = allOn;
    node('chkAll').disabled = 可选.length === 0;
  }

  function updatePickInfo() {
    let 可禁用 = 0;
    let 可恢复 = 0;
    for (const id of picked) {
      const item = byId.get(id);
      if (!item) continue;
      if (item.canDisable) 可禁用 += 1;
      if (item.canRestore) 可恢复 += 1;
    }
    setText(node('pickInfo'), `已选 ${picked.size} 个（可禁用 ${可禁用} · 可恢复 ${可恢复}）`);
    node('btnDisable').disabled = 可禁用 === 0;
    node('btnRestore').disabled = 可恢复 === 0;
  }

  // ---------------------------------------------------------------- 动手
  function pickedNames() {
    return Array.from(picked)
      .map((id) => byId.get(id))
      .filter(Boolean)
      .map((item) => `${item.name}（${SOURCE_LABEL[item.source] || item.source}）`);
  }

  async function disablePicked() {
    const 目标 = Array.from(picked).filter((id) => byId.get(id) && byId.get(id).canDisable);
    if (!目标.length) return;
    const msg = `确认禁用这 ${目标.length} 个启动项？\n\n${pickedNames().join('\n')}\n\n`
      + '禁用是可逆的：注册表值会先记下来再删，启动文件夹的文件会挪进工具的 backup/ 目录（不删），'
      + '计划任务用 /disable，服务改成「手动」。每一笔都记在 startup.json，随时可以用「恢复所选」还原。';
    if (!confirm(msg)) return;

    const btn = node('btnDisable');
    btn.disabled = true;
    btn.textContent = '禁用中…';
    try {
      const out = await api('/api/disable', {
        confirm: true,
        scanId: scan ? scan.scanId : '',
        ids: 目标,
      });
      report(out, 'disabled', '已禁用');
      await doScan();
    } catch (err) {
      toast(err.message || '禁用失败', 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '禁用所选';
      updatePickInfo();
    }
  }

  async function restorePicked() {
    const 目标 = Array.from(picked).filter((id) => byId.get(id) && byId.get(id).canRestore);
    if (!目标.length) return;
    const msg = `确认恢复这 ${目标.length} 个启动项？\n\n${pickedNames().join('\n')}\n\n`
      + '会按备份记录原样还原：注册表值写回原值，文件挪回启动文件夹，任务 /enable，服务改回「自动」。';
    if (!confirm(msg)) return;

    const btn = node('btnRestore');
    btn.disabled = true;
    btn.textContent = '恢复中…';
    try {
      const out = await api('/api/restore', {
        confirm: true,
        scanId: scan ? scan.scanId : '',
        ids: 目标,
      });
      report(out, 'restored', '已恢复');
      await doScan();
    } catch (err) {
      toast(err.message || '恢复失败', 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '恢复所选';
      updatePickInfo();
    }
  }

  function report(out, key, 动词) {
    const 失败 = (out.results || []).filter((r) => !r.ok);
    if (out[key]) toast(`${动词} ${out[key]} 个`, 'ok');
    if (失败.length) toast(`${失败.length} 个没动：${失败[0].message}`, 'err');
  }

  // ---------------------------------------------------------------- 事件
  function bind() {
    node('btnScan').addEventListener('click', doScan);
    node('btnDisable').addEventListener('click', disablePicked);
    node('btnRestore').addEventListener('click', restorePicked);
    node('btnCancel').addEventListener('click', () => {
      picked.clear();
      for (const chk of document.querySelectorAll('#rows input[type=checkbox]')) chk.checked = false;
      for (const tr of document.querySelectorAll('#rows tr')) tr.classList.remove('is-picked');
      syncHeaderCheck();
      updatePickInfo();
    });

    node('chkAll').addEventListener('change', (ev) => {
      const on = ev.target.checked;
      for (const chk of document.querySelectorAll('#rows input[type=checkbox]')) {
        if (chk.disabled) continue;
        chk.checked = on;
        const id = chk.dataset.id;
        if (on) picked.add(id); else picked.delete(id);
        const tr = chk.closest ? chk.closest('tr') : null;
        if (tr) tr.classList.toggle('is-picked', on);
      }
      updatePickInfo();
    });

    node('chkEnabledOnly').addEventListener('change', (ev) => {
      enabledOnly = ev.target.checked;
      applyView(true);     // 换个筛选不该把已经勾好的弄丢
    });

    for (const chip of document.querySelectorAll('.chip[data-filter]')) {
      chip.addEventListener('click', () => {
        filter = chip.dataset.filter;
        for (const other of document.querySelectorAll('.chip[data-filter]')) {
          other.classList.toggle('is-active', other === chip);
        }
        applyView(true);
      });
    }

    // 搜索框：输入即生效（不用点按钮），Esc 清空
    const input = node('searchInput');
    input.addEventListener('input', (ev) => {
      query = ev.target.value || '';
      搜索延时();
    });
    input.addEventListener('keydown', (ev) => {
      if (ev.key !== 'Escape') return;
      ev.preventDefault();
      query = '';
      input.value = '';
      applyView(true);     // Esc 立刻生效，不等那个延时
    });
  }

  // 启动
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => { bind(); doScan(); });
  } else {
    bind();
    doScan();
  }
})();
