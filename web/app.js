/* ZombieSweep · 僵尸扫描 —— 前端
 *
 * 整个界面裹在一个 IIFE 里：webkit.js 已经在全局声明了 const $ / el / api / toast，
 * 这里再来一次同名声明整个页面就白屏（Classic script 重复 const 是语法错误，
 * 控制台里可能什么都看不到）。所以模块内的变量一律关进作用域。
 */

(async function boot() {
  const KIND_LABEL = { zombie: '僵尸', orphan: '无主残留' };
  const KIND_ORDER = { zombie: 0, orphan: 1 };
  const RETENTION_KEY = 'zombiesweep.retention';

  let scan = null;                 // 最近一次扫描结果
  let filter = 'all';
  let retention = 读期限();        // null = 用服务端默认
  const picked = new Set();        // 选中的进程号

  const node = (id) => document.getElementById(id);

  // 期限记在本地：用户选了就别每次回来都重选
  function 读期限() {
    try {
      const raw = localStorage.getItem(RETENTION_KEY);
      if (raw === null) return null;
      const n = Number(raw);
      return Number.isFinite(n) && n >= 0 ? n : null;
    } catch (err) {
      return null;                  // 存不了就用服务端默认，不影响用
    }
  }

  function 记期限(值) {
    try { localStorage.setItem(RETENTION_KEY, String(值)); } catch (err) { /* 存不下就算了 */ }
  }

  // ---------------------------------------------------------------- 扫描
  async function doScan() {
    const btn = node('btnScan');
    btn.disabled = true;
    btn.textContent = '扫描中…';
    try {
      scan = await api('/api/scan', { retention: retention });
      retention = scan.retention;          // 服务端给的生效值
      render(false);          // 新扫描来了，旧的勾选作废（进程可能已经变了）
      const counts = scan.counts || {};
      const total = (counts.zombie || 0) + (counts.orphan || 0);
      const 藏 = scan.hidden || 0;
      const 藏话 = 藏 ? `（按「${scan.retentionLabel}」期限藏起 ${藏} 个更早退出的）` : '';
      toast(total ? `扫到 ${total} 个可疑进程${藏话}` : '没发现可疑进程', total ? 'ok' : '');
    } catch (err) {
      toast(err.message || '扫描失败', 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '重新扫描';
    }
  }

  // ---------------------------------------------------------------- 渲染
  function render(保留勾选) {
    const counts = (scan && scan.counts) || {};
    setText(node('stTotal'), scan ? scan.total : '—');
    setText(node('stZombie'), counts.zombie ?? 0);
    setText(node('stOrphan'), counts.orphan ?? 0);
    setText(node('stDuration'), scan ? `${scan.duration} 秒` : '—');

    if (!保留勾选) picked.clear();

    填期限下拉(scan && scan.retentionOptions, scan && scan.retention);

    const all = ((scan && scan.processes) || []).slice()
      .sort((a, b) => (KIND_ORDER[a.kind] ?? 9) - (KIND_ORDER[b.kind] ?? 9));

    const rows = node('rows');
    rows.textContent = '';
    let shown = 0;

    for (const p of all) {
      if (filter !== 'all' && p.kind !== filter) continue;
      shown += 1;
      rows.appendChild(buildRow(p));
    }

    node('tablewrap').hidden = shown === 0;
    node('empty').hidden = shown !== 0;
    if (shown === 0) {
      let label;
      if (filter !== 'all') {
        label = `这一类没有：${KIND_LABEL[filter] || filter}`;
      } else if (scan && scan.hidden) {
        label = `按「${scan.retentionLabel}」期限筛掉了全部 ${scan.hidden} 个僵尸——它们退出都超过 ${scan.retentionLabel} 了`;
      } else {
        label = '没发现可疑进程';
      }
      setText(node('empty'), scan ? `${label}。${scan.total ? `扫了 ${scan.total} 个进程。` : ''}` : '还没扫描。');
    }

    setText(node('filterMeta'), scan ? metaText(scan, all.length) : '');
    syncHeaderCheck();
    updatePickInfo();
  }

  // 「找到多少」和「显示多少」两个数都要写出来——
  // 少显示了几条却不说，那是这工具最招人烦的地方。
  function metaText(结果, 显示数) {
    const found = (结果.found || {});
    const 找到 = found.total ?? 显示数;
    let 的话 = `找到 ${找到} 个 · 显示 ${显示数} 个`;
    const 藏 = 结果.hidden || 0;
    的话 += `（保留期限 ${结果.retentionLabel}`;
    的话 += 藏 ? `，藏起 ${藏} 个更早退出的）` : '）';
    的话 += ` · 采集方式 ${结果.source} · ${结果.duration} 秒`;
    return 的话;
  }

  // 下拉框的选项由服务端给，**不在前端再抄一份**——
  // 两份清单各改各的，早晚对不上。
  function 填期限下拉(选项, 当前) {
    const sel = node('selRetention');
    if (!sel) return;
    const list = 选项 || [];
    const key = list.map((o) => o.value).join(',');
    if (sel.dataset.key !== key) {
      sel.textContent = '';
      for (const opt of list) {
        const o = el('option', '', opt.label);
        o.value = String(opt.value);
        sel.appendChild(o);
      }
      sel.dataset.key = key;
    }
    sel.value = String(当前);
  }

  function buildRow(p) {
    const tr = el('tr', 'row row-' + p.kind);
    const isPicked = picked.has(p.pid);
    if (isPicked) tr.classList.add('is-picked');

    const tdCheck = el('td', 'col-check');
    const chk = el('input');
    chk.type = 'checkbox';
    chk.dataset.pid = String(p.pid);
    chk.checked = isPicked;
    chk.disabled = !p.canEnd;
    if (!p.canEnd) {
      chk.title = p.kind === 'zombie'
        ? '已经退出了，结束不了——要回收得关掉握着它句柄的那个进程'
        : '读不到创建时间，没法确认身份，不能安全结束';
    }
    chk.addEventListener('change', () => {
      if (chk.checked) picked.add(p.pid); else picked.delete(p.pid);
      tr.classList.toggle('is-picked', chk.checked);
      syncHeaderCheck();
      updatePickInfo();
    });
    tdCheck.appendChild(chk);
    tr.appendChild(tdCheck);

    const tdKind = el('td', 'col-kind');
    tdKind.appendChild(el('span', 'tag tag-' + kindClass(p.kind), KIND_LABEL[p.kind] || p.kind));
    tr.appendChild(tdKind);

    const tdName = el('td', 'col-name');
    tdName.appendChild(el('span', 'pname', p.name || '(未知)'));
    if (p.exe) {
      const exe = el('span', 'pexe', p.exe);
      exe.title = p.exe;
      tdName.appendChild(exe);
    }
    tr.appendChild(tdName);

    tr.appendChild(el('td', 'col-num mono', String(p.pid)));
    tr.appendChild(el('td', 'col-parent',
      p.kind === 'zombie' ? '—' : (p.parentAlive ? `${p.parentName || '?'} (${p.ppid})` : `已退出 (${p.ppid})`)));
    // 内存读不到就显示「—」，别让 0 B 冒充「占得很少」
    tr.appendChild(el('td', 'col-num', p.memory ? fmtBytes(p.memory) : '—'));
    tr.appendChild(el('td', 'col-time', timeText(p)));
    tr.appendChild(el('td', 'col-ports', (p.ports && p.ports.length) ? p.ports.join(', ') : '—'));
    tr.appendChild(el('td', 'col-flag', p.kind === 'zombie' ? '—' : (p.hasWindow ? '有' : '无')));
    tr.appendChild(el('td', 'col-why', p.reason || ''));

    return tr;
  }

  function timeText(p) {
    if (!p.started) return '—';
    if (p.kind === 'zombie' && p.exited) {
      // 僵尸已经死了，写「活了多久」比写两个时间戳有用得多
      const 寿命 = Math.max(0, Math.round(p.exited - p.started));
      const 活法 = 寿命 < 60 ? `${寿命} 秒`
        : 寿命 < 3600 ? `${Math.round(寿命 / 60)} 分`
        : `${(寿命 / 3600).toFixed(1)} 小时`;
      return `退出 ${fmtTimeShort(p.exited)}（活了 ${活法}）`;
    }
    return fmtTime(p.started);
  }

  function kindClass(kind) {
    return kind === 'zombie' ? 'bad' : 'info';
  }

  function syncHeaderCheck() {
    const boxes = Array.from(document.querySelectorAll('#rows input[type=checkbox]'));
    const 可选 = boxes.filter((b) => !b.disabled);
    const allOn = 可选.length > 0 && 可选.every((b) => b.checked);
    node('chkAll').checked = allOn;
    node('chkAll').disabled = 可选.length === 0;
  }

  function updatePickInfo() {
    setText(node('pickInfo'), `已选 ${picked.size} 个`);
    node('actionbar').hidden = picked.size === 0;
    node('btnEnd').disabled = picked.size === 0;
  }

  // ---------------------------------------------------------------- 结束
  async function endPicked() {
    if (!picked.size) return;
    const names = ((scan && scan.processes) || [])
      .filter((p) => picked.has(p.pid))
      .map((p) => `${p.name} (${p.pid})`);
    const msg = `确认结束这 ${picked.size} 个进程？\n\n${names.join('\n')}\n\n`
      + '结束之后它们占的内存和端口会释放。有些后台服务会自动被重新拉起来。';
    if (!confirm(msg)) return;

    const btn = node('btnEnd');
    btn.disabled = true;
    btn.textContent = '结束中…';
    try {
      const out = await api('/api/end', {
        confirm: true,
        scanId: scan ? scan.scanId : '',
        pids: Array.from(picked),
        graceful: node('chkGraceful').checked,
      });
      const skipped = (out.results || []).filter((r) => !r.ok);
      if (out.ended) toast(`已结束 ${out.ended} 个进程`, 'ok');
      if (skipped.length) toast(`${skipped.length} 个没动：${skipped[0].message}`, 'err');
      await doScan();
    } catch (err) {
      toast(err.message || '结束失败', 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '结束所选';
    }
  }

  // ---------------------------------------------------------------- 事件
  function bind() {
    node('btnScan').addEventListener('click', doScan);
    node('btnEnd').addEventListener('click', endPicked);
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
        const pid = Number(chk.dataset.pid);
        if (on) picked.add(pid); else picked.delete(pid);
        const tr = chk.closest ? chk.closest('tr') : null;
        if (tr) tr.classList.toggle('is-picked', on);
      }
      updatePickInfo();
    });

    for (const chip of document.querySelectorAll('.chip[data-filter]')) {
      chip.addEventListener('click', () => {
        filter = chip.dataset.filter;
        for (const other of document.querySelectorAll('.chip[data-filter]')) {
          other.classList.toggle('is-active', other === chip);
        }
        render(true);       // 换个筛选不该把已经勾好的弄丢
      });
    }

    // 改保留期限：**不重扫**。完整结果服务器还留着，重扫要遍历 PID 空间，
    // 为了换个下拉框重来一遍不值当。
    node('selRetention').addEventListener('change', async (ev) => {
      const 值 = Number(ev.target.value);
      if (!Number.isFinite(值)) return;
      retention = 值;
      记期限(值);
      try {
        scan = await api('/api/filter', { retention: 值 });
        render(true);       // 换期限不该把已经勾好的弄丢
      } catch (err) {
        toast(err.message || '改保留期限失败', 'err');
      }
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
