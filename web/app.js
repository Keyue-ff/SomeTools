/* DiskMate 前端 —— 四个工具合并成一个单页多标签应用。
 *
 *   空间图   map     源 tools/SpaceMap/web
 *   清扫     sweep   源 tools/FileSweep/web
 *   重复文件 dup     源 tools/DupFinder/web
 *   下载归档 sort    源 tools/DownloadSorter/web
 *
 * 规矩：
 *   - 四个模块各自关在 IIFE 里，状态不串、变量不撞名。
 *   - 顶层只留一个 boot()；el / toast / api / fmtBytes 等一律用 webkit.js 的。
 *   - 接口按命名空间走：/api/map/*、/api/sweep/*、/api/dup/*、/api/sort/*。
 *   - 切走的标签停掉自己的轮询：activate() 起，deactivate() 停。
 */

window.DiskMate = (() => {
  'use strict';

  const modules = {};

  /* ---------------------------------------------------------------- 公共 */

  /* 清空一个容器。replaceChildren 在老浏览器上不一定有，退回 innerHTML。 */
  function clearNode(node) {
    if (!node) return;
    if (typeof node.replaceChildren === 'function') node.replaceChildren();
    else node.innerHTML = '';
  }

  /* 标签调度：切一个，另一个就停。 */
  const nav = {
    current: null,
    order: ['map', 'sweep', 'dup', 'sort'],
    go(name) {
      if (this.current === name) return;
      const prev = this.current;
      this.current = name;
      if (prev && modules[prev]) modules[prev].deactivate();
      document.querySelectorAll('#tabbar .tabbtn').forEach((btn) => {
        btn.classList.toggle('is-active', btn.dataset.tab === name);
      });
      document.querySelectorAll('.view').forEach((view) => {
        view.hidden = view.dataset.view !== name;
      });
      if (modules[name]) modules[name].activate();
    },
  };

  /* ================================================================ 空间图
   * 源：tools/SpaceMap/web
   * 磁盘列表、目录树方块图、点方块逐层下钻、大文件 top 列表
   */
  modules.map = (() => {
    let node = null;            // 当前节点数据
    let trail = [];             // [{id, name}] 面包屑
    let rects = [];             // 当前绘制的矩形
    let selectedId = -1;
    let scanTimer = null;       // 扫描中的高频轮询
    let statusTimer = null;     // 空闲时的低频轮询
    let cache = new Map();      // id -> 节点数据
    let topLoaded = false;
    let started = 0;
    let loaded = false;

    const canvas = document.getElementById('mp-map');
    const ctx = canvas.getContext('2d');

    /* -------------------------------------------------------------- 工具 */

    function pct(v) {
      if (v >= 0.995) return '100%';
      if (v < 0.001) return '<0.1%';
      return `${(v * 100).toFixed(1)}%`;
    }

    /* -------------------------------------------------------------- 布局 */

    /**
     * squarified treemap（Bruls 等）：把总值切成一堆长宽比尽量接近 1 的矩形。
     * items 需按 value 降序，value 之和等于矩形的面积。
     */
    function squarify(items, x, y, w, h) {
      const out = [];
      const queue = items.slice();
      let fx = x, fy = y, fw = w, fh = h;

      const worst = (row, side) => {
        const sum = row.reduce((a, b) => a + b.value, 0);
        if (sum <= 0) return Infinity;
        let max = 0, min = Infinity;
        for (const r of row) { if (r.value > max) max = r.value; if (r.value < min) min = r.value; }
        const s2 = sum * sum;
        return Math.max((side * side * max) / s2, s2 / (side * side * min));
      };

      while (queue.length) {
        const side = Math.min(fw, fh);
        if (side <= 0.5) break;
        const row = [];
        while (queue.length) {
          const test = row.concat([queue[0]]);
          if (row.length && worst(test, side) > worst(row, side)) break;
          row.push(queue.shift());
        }
        const sum = row.reduce((a, b) => a + b.value, 0);
        if (sum <= 0) break;

        if (fw >= fh) {
          const strip = sum / fh;
          let cy = fy;
          for (const it of row) {
            const ih = it.value / strip;
            out.push({ ...it, x: fx, y: cy, w: strip, h: ih });
            cy += ih;
          }
          fx += strip; fw -= strip;
        } else {
          const strip = sum / fw;
          let cx = fx;
          for (const it of row) {
            const iw = it.value / strip;
            out.push({ ...it, x: cx, y: fy, w: iw, h: strip });
            cx += iw;
          }
          fy += strip; fh -= strip;
        }
      }
      return out;
    }

    /* -------------------------------------------------------------- 绘制 */

    function hueOf(name) {
      let h = 0;
      for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0;
      return h % 360;
    }

    function colorOf(item, depth) {
      if (!item.isDir) return `hsl(${hueOf(item.name)} 52% 66%)`;
      return `hsl(${hueOf(item.name)} ${44 + (depth % 3) * 5}% ${63 - (depth % 3) * 3}%)`;
    }

    function resize() {
      const wrap = $('mp-canvasWrap');
      const dpr = window.devicePixelRatio || 1;
      const w = wrap.clientWidth;
      const h = wrap.clientHeight;
      if (!w || !h) return;
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      draw();
    }

    function draw() {
      const wrap = $('mp-canvasWrap');
      const W = wrap.clientWidth || 0;
      const H = wrap.clientHeight || 0;
      ctx.clearRect(0, 0, W, H);
      rects = [];
      $('mp-mapEmpty').hidden = !(node && (!node.children || !node.children.length));

      if (!node || !node.children || !node.children.length) {
        ctx.fillStyle = '#f4f6fa';
        ctx.fillRect(0, 0, W, H);
        return;
      }

      const pad = 10;
      const area = (W - pad * 2) * (H - pad * 2);
      const total = node.children.reduce((s, c) => s + c.size, 0) || 1;

      const items = node.children
        .filter((c) => c.size > 0)
        .map((c) => ({ ...c, value: (c.size / total) * area }))
        .sort((a, b) => b.value - a.value);

      const placed = squarify(items, pad, pad, W - pad * 2, H - pad * 2);

      for (const rect of placed) {
        const gap = rect.w > 6 && rect.h > 6 ? 1.5 : 0.5;
        const x = rect.x + gap, y = rect.y + gap;
        const w = Math.max(0.5, rect.w - gap * 2);
        const h = Math.max(0.5, rect.h - gap * 2);

        ctx.fillStyle = rect.id === -1 ? '#dfe3ec' : colorOf(rect, trail.length);
        ctx.beginPath();
        ctx.rect(x, y, w, h);
        ctx.fill();

        if (rect.id === selectedId) {
          ctx.strokeStyle = '#101828';
          ctx.lineWidth = 2;
          ctx.stroke();
        }

        // 标签：只有在放得下的时候才画
        if (w > 46 && h > 18) {
          const name = rect.name.length > 22 ? rect.name.slice(0, 21) + '…' : rect.name;
          ctx.fillStyle = 'rgba(16, 24, 40, .82)';
          ctx.font = '600 11px "Segoe UI", "Microsoft YaHei UI", sans-serif';
          ctx.textBaseline = 'top';
          let label = name;
          while (label.length > 2 && ctx.measureText(label).width > w - 8) label = label.slice(0, -2) + '…';
          ctx.fillText(label, x + 4, y + 3);

          if (h > 34) {
            ctx.fillStyle = 'rgba(16, 24, 40, .55)';
            ctx.font = '10.5px "Segoe UI", "Microsoft YaHei UI", sans-serif';
            ctx.fillText(fmtBytes(rect.size), x + 4, y + 17);
          }
        }
        rects.push({ ...rect, x, y, w, h });
      }
    }

    /* -------------------------------------------------------------- 交互 */

    function hitTest(px, py) {
      for (let i = rects.length - 1; i >= 0; i--) {
        const r = rects[i];
        if (px >= r.x && px <= r.x + r.w && py >= r.y && py <= r.y + r.h) return r;
      }
      return null;
    }

    function onMove(ev) {
      const box = canvas.getBoundingClientRect();
      const hit = hitTest(ev.clientX - box.left, ev.clientY - box.top);
      const tip = $('mp-tip');
      if (!hit) { tip.hidden = true; canvas.style.cursor = 'default'; return; }
      tip.hidden = false;
      tip.innerHTML = '';
      const title = document.createElement('b');
      title.textContent = hit.name;
      const meta = document.createElement('span');
      const share = node && node.size ? hit.size / node.size : 0;
      meta.textContent = `${fmtBytes(hit.size)} · 占当前 ${pct(share)}${hit.isDir ? ' · 目录' : ''}`;
      tip.append(title, meta);
      tip.style.left = Math.max(4, Math.min(ev.clientX - box.left + 14, box.width - 320)) + 'px';
      tip.style.top = Math.max(4, Math.min(ev.clientY - box.top + 14, box.height - 74)) + 'px';
      canvas.style.cursor = hit.isDir ? 'zoom-in' : 'pointer';
    }

    function onClick(ev) {
      const box = canvas.getBoundingClientRect();
      const hit = hitTest(ev.clientX - box.left, ev.clientY - box.top);
      if (!hit) return;
      if (hit.id === -1) {
        toast('这一块是零散小文件的合计，没有单独的目录可以进');
        return;
      }
      if (hit.isDir) {
        openNode(hit.id, { id: hit.id, name: hit.name });
      } else {
        selectedId = hit.id;
        draw();
        toast(`${hit.name}\n${fmtBytes(hit.size)}`);
      }
    }

    async function openNode(id, trailItem) {
      try {
        let data = cache.get(id);
        if (!data) {
          data = await api(`/api/map/tree?id=${id}&limit=120`, null, 'GET');
          cache.set(id, data);
        }
        node = data;
        selectedId = -1;
        if (trailItem) {
          const idx = trail.findIndex((t) => t.id === trailItem.id);
          if (idx >= 0) trail = trail.slice(0, idx + 1);
          else trail.push(trailItem);
        }
        renderAll();
      } catch (err) {
        toast(err.message, 'err');
      }
    }

    function renderAll() {
      renderCrumb();
      renderSide();
      resize();
    }

    function renderCrumb() {
      const box = $('mp-crumb');
      box.innerHTML = '';
      trail.forEach((item, i) => {
        if (i) {
          const sep = document.createElement('span');
          sep.className = 'sep';
          sep.textContent = '›';
          box.append(sep);
        }
        const btn = document.createElement('button');
        btn.textContent = i === 0 ? (item.name || '根目录') : item.name;
        btn.title = item.name;
        if (i === trail.length - 1) btn.classList.add('is-last');
        btn.addEventListener('click', () => {
          if (i === trail.length - 1) return;
          trail = trail.slice(0, i + 1);
          openNode(item.id, null);
        });
        box.append(btn);
      });
    }

    function renderSide() {
      if (!node) return;
      setText($('mp-nName'), node.name || '—');
      setText($('mp-nPath'), node.path || '');
      setText($('mp-nSize'), fmtBytes(node.size || 0));
      setText($('mp-nFiles'), Number(node.files || 0).toLocaleString());
      setText($('mp-nChild'), Number(node.childCount || 0).toLocaleString());

      const list = $('mp-childList');
      list.innerHTML = '';
      const kids = (node.children || []).slice(0, 60);
      setText($('mp-listNote'), node.hiddenChildren ? '仅显示前 60 项' : `共 ${kids.length} 项`);

      kids.forEach((item) => {
        const row = document.createElement('button');
        row.className = 'row';
        const top = document.createElement('div');
        top.className = 'row-top';

        const name = document.createElement('span');
        name.className = 'row-name';
        const ico = document.createElement('span');
        ico.className = 'ico';
        ico.textContent = item.isDir ? '▸' : '·';
        name.append(ico, document.createTextNode(item.name));

        const size = document.createElement('span');
        size.className = 'row-size';
        size.textContent = fmtBytes(item.size);

        top.append(name, size);

        const bar = document.createElement('div');
        bar.className = 'row-bar';
        const fill = document.createElement('i');
        fill.style.width = `${Math.max(0.6, Math.min(100, (item.ratio || 0) * 100))}%`;
        bar.append(fill);

        row.append(top, bar);
        row.title = node.path ? `${node.path}\\${item.name}` : item.name;
        row.addEventListener('click', () => {
          if (item.id === -1) return toast('零散小文件的合计，没有单独的目录');
          if (item.isDir) openNode(item.id, { id: item.id, name: item.name });
          else {
            selectedId = item.id;
            draw();
          }
        });
        list.append(row);
      });
    }

    /* -------------------------------------------------------------- 扫描 */

    async function startScan(root) {
      const target = (root || $('mp-root').value || '').trim();
      if (!target) return toast('先填一个目录，或点下面的磁盘卡片', 'err');
      $('mp-idle').hidden = true;
      $('mp-workspace').hidden = true;
      $('mp-scanning').hidden = false;
      $('mp-btnScan').disabled = true;
      trail = [];
      cache.clear();
      node = null;
      topLoaded = false;

      started = Date.now();
      try {
        await api('/api/map/scan', { root: target });
      } catch (err) {
        $('mp-scanning').hidden = true;
        $('mp-idle').hidden = false;
        $('mp-btnScan').disabled = false;
        return toast(err.message, 'err');
      }

      startScanPolling();
      pollScan();
    }

    function startScanPolling() {
      if (scanTimer) return;
      scanTimer = setInterval(pollScan, 450);
    }

    function stopScanPolling() {
      if (!scanTimer) return;
      clearInterval(scanTimer);
      scanTimer = null;
    }

    async function pollScan() {
      let data;
      try { data = await api('/api/map/scan', null, 'GET'); } catch (err) { return; }
      if (!data || typeof data !== 'object') return;

      const prog = data.progress || {};
      setText($('mp-sEntries'), Number(prog.entries || 0).toLocaleString());
      setText($('mp-sFiles'), Number(prog.files || 0).toLocaleString());
      setText($('mp-sBytes'), fmtBytes(prog.bytes || 0));
      setText($('mp-sTime'), `${Math.round((Date.now() - (started || Date.now())) / 1000)} s`);
      if (prog.current) setText($('mp-scanCurrent'), prog.current);

      if (data.state === 'running') return;

      stopScanPolling();
      $('mp-btnScan').disabled = false;
      $('mp-scanning').hidden = true;

      if (data.state === 'error') {
        $('mp-idle').hidden = false;
        toast(data.error || '扫描失败', 'err');
        return;
      }

      $('mp-workspace').hidden = false;
      if (data.root) $('mp-root').value = data.root;
      if (data.truncated) toast(data.truncateReason || '扫描被截断', 'err');

      trail = [{ id: 0, name: data.root }];
      await openNode(0, null);
    }

    async function cancelScan() {
      try {
        await api('/api/map/scan/cancel', {});
        $('mp-btnCancel').disabled = true;
        setTimeout(() => { $('mp-btnCancel').disabled = false; }, 1200);
      } catch (err) {
        toast(err.message, 'err');
      }
    }

    /* -------------------------------------------------------------- 磁盘 */

    async function loadDrives() {
      let drives;
      try { drives = await api('/api/map/drives', null, 'GET'); } catch (err) {
        toast(err.message, 'err');
        return;
      }
      const list = Array.isArray(drives) ? drives : [];
      const box = $('mp-drives');
      box.innerHTML = '';
      list.forEach((d) => {
        const ratio = d.total ? d.used / d.total : 0;
        const card = document.createElement('button');
        card.className = 'drive';
        card.innerHTML = `
          <div class="drive-top"><span class="drive-name">${String(d.path || '').replace('\\', '')}</span><span class="drive-type">${d.type || ''}</span></div>
          <div class="drive-bar ${ratio > 0.92 ? 'danger' : ratio > 0.8 ? 'warn' : ''}"><i style="width:${(ratio * 100).toFixed(1)}%"></i></div>
          <div class="drive-foot"><span><b>${fmtBytes(d.used || 0)}</b> / ${fmtBytes(d.total || 0)}</span><span>剩 ${fmtBytes(d.free || 0)}</span></div>`;
        card.addEventListener('click', () => {
          $('mp-root').value = d.path;
          startScan(d.path);
        });
        box.append(card);
      });
    }

    async function loadTop() {
      if (topLoaded) return;
      let rows;
      try { rows = await api('/api/map/top?limit=100', null, 'GET'); } catch (err) {
        toast(err.message, 'err');
        return;
      }
      const list = Array.isArray(rows) ? rows : [];
      topLoaded = true;
      const box = $('mp-topList');
      box.innerHTML = '';
      list.forEach((item) => {
        const row = document.createElement('button');
        row.className = 'row';
        const top = document.createElement('div');
        top.className = 'row-top';
        const name = document.createElement('span');
        name.className = 'row-name';
        name.textContent = String(item.path || '').split('\\').pop();
        name.title = item.path;
        const size = document.createElement('span');
        size.className = 'row-size';
        size.textContent = fmtBytes(item.size || 0);
        top.append(name, size);
        row.append(top);
        row.title = item.path;
        row.addEventListener('click', async () => {
          try { await api('/api/reveal', { path: item.path }); } catch (err) { toast(err.message, 'err'); }
        });
        box.append(row);
      });
      if (!list.length) box.innerHTML = '<div class="muted" style="padding:14px 8px">没有超过 100 KB 的文件</div>';
    }

    /* -------------------------------------------------------------- 轮询 */

    /* 空闲时 2 秒一次：看看有没有别的窗口正在扫描。 */
    async function poll() {
      let data;
      try { data = await api('/api/map/scan', null, 'GET'); } catch (err) { return; }
      if (!data || typeof data !== 'object') return;

      if (data.state === 'running') {
        $('mp-idle').hidden = true;
        $('mp-workspace').hidden = true;
        $('mp-scanning').hidden = false;
        startScanPolling();
        return;
      }
      if (data.state === 'done' && data.root && !node) {
        if (!$('mp-root').value) $('mp-root').value = data.root;
        $('mp-idle').hidden = true;
        $('mp-scanning').hidden = true;
        $('mp-workspace').hidden = false;
        trail = [{ id: 0, name: data.root }];
        await openNode(0, null);
      }
    }

    /* 首次进入：把家目录写进占位符，源工具的行为。 */
    async function loadHome() {
      let status;
      try { status = await api('/api/status', null, 'GET'); } catch (err) { return; }
      if (status && status.home) $('mp-root').placeholder = `要分析的目录，默认 ${status.home}`;
    }

    function activate() {
      if (!loaded) {
        loaded = true;
        loadHome();
      }
      if (!statusTimer) statusTimer = setInterval(poll, 2000);
      poll();
      resize();
      loadDrives();
    }

    function deactivate() {
      if (statusTimer) { clearInterval(statusTimer); statusTimer = null; }
      stopScanPolling();
    }

    /* -------------------------------------------------------------- 绑定 */

    function bind() {
      $('mp-btnScan').addEventListener('click', () => startScan());
      $('mp-btnCancel').addEventListener('click', cancelScan);
      $('mp-btnPick').addEventListener('click', async () => {
        try {
          const data = await api('/api/pick-folder', {});
          if (data && data.path) $('mp-root').value = data.path;
        } catch (err) { toast(err.message, 'err'); }
      });

      $('mp-btnUp').addEventListener('click', () => {
        if (trail.length <= 1) return;
        trail = trail.slice(0, -1);
        openNode(trail[trail.length - 1].id, null);
      });

      /* 源工具这里是「把这一层交给 FileSweep」，合并后就在本页：切到清扫标签。 */
      $('mp-btnCheck').addEventListener('click', async () => {
        if (!node) return;
        // 文件节点没有「里面」，交给它所在的目录
        const target = node.isDir ? node.path : String(node.path || '').replace(/\\[^\\]+$/, '');
        const btn = $('mp-btnCheck');
        btn.disabled = true;
        try {
          nav.go('sweep');
          await modules.sweep.checkClean(target);
          toast('已把这一层交给「清扫」扫描', 'ok');
        } catch (err) {
          toast(err.message, 'err');
        } finally {
          btn.disabled = false;
        }
      });

      $('mp-btnReveal').addEventListener('click', async () => {
        if (!node) return;
        try { await api('/api/reveal', { path: node.path }); } catch (err) { toast(err.message, 'err'); }
      });

      document.querySelectorAll('#view-map .tab').forEach((tab) => {
        tab.addEventListener('click', () => {
          document.querySelectorAll('#view-map .tab').forEach((t) => t.classList.toggle('is-active', t === tab));
          const here = tab.dataset.tab === 'here';
          $('mp-tabHere').hidden = !here;
          $('mp-tabTop').hidden = here;
          if (!here) loadTop();
        });
      });

      canvas.addEventListener('mousemove', onMove);
      canvas.addEventListener('mouseleave', () => { $('mp-tip').hidden = true; });
      canvas.addEventListener('click', onClick);

      canvas.addEventListener('dblclick', async (ev) => {
        const box = canvas.getBoundingClientRect();
        const hit = hitTest(ev.clientX - box.left, ev.clientY - box.top);
        if (!hit || hit.isDir || hit.id === -1) return;
        const base = node.path || '';
        const path = `${base}${base.endsWith('\\') ? '' : '\\'}${hit.name}`;
        try { await api('/api/reveal', { path }); } catch (err) { toast(err.message, 'err'); }
      });

      new ResizeObserver(() => resize()).observe($('mp-canvasWrap'));
      window.addEventListener('keydown', (ev) => {
        if (ev.key === 'Backspace' && !['INPUT', 'TEXTAREA'].includes(document.activeElement.tagName)) {
          ev.preventDefault();
          $('mp-btnUp').click();
        }
      });
    }

    return { init: bind, activate, deactivate, poll };
  })();

  /* ================================================================ 清扫
   * 源：tools/FileSweep/web
   * 类目列表、特征 / 全量扫描、文件清单勾选、进回收站、导出 json/csv、扫描进度
   */
  modules.sweep = (() => {
    let mode = 'feature';
    let totalCats = 1;
    let scan = null;              // 最近一次扫描快照
    const selected = new Set();
    let filter = 'all';
    let sortBy = 'size';
    let shown = 200;
    let scanTimer = null;         // 扫描进度
    let cleanTimer = null;        // 清理进度
    let deepTimer = null;         // 深度复核进度
    let statusTimer = null;       // 空闲轮询
    let pendingPaths = [];
    let pendingScanId = '';
    let started = 0;
    let cleaning = false;         // 本页正在清理（切标签时据此接着看）

    /* -------------------------------------------------------------- 模式 */

    /* 三档的标签：跟后端 core/sweep/deep.py 里的 TIER_LABELS 一致 */
    const 档位标签 = {
      safe: '可以放心删',
      risky: '有风险',
      keep: '不该删',
    };

    function setMode(next) {
      mode = next;
      document.querySelectorAll('#view-sweep .mode').forEach((b) => {
        b.classList.toggle('is-active', b.dataset.mode === next);
      });
      $('sw-featureBox').hidden = next !== 'feature';
      $('sw-rootBox').hidden = next === 'feature';
      $('sw-fullBox').hidden = next !== 'full';
      $('sw-folderBox').hidden = next !== 'folder';
      if (next === 'feature') {
        setText($('sw-setupTitle'), '特征扫描：只看已知的缓存与临时目录');
        setText($('sw-setupLead'), '按目录特征直接命中系统缓存、浏览器缓存、开发工具缓存，不遍历全盘，几秒到十几秒结束。');
        setText($('sw-barNote'), '只翻已知缓存目录，几秒钟出结果');
      } else if (next === 'full') {
        setText($('sw-setupTitle'), '全量扫描：一个目录一个目录走过去');
        setText($('sw-setupLead'), '从你指定的目录开始逐层遍历，命中体积门槛的文件才进列表。系统目录、程序目录、.git 会直接跳过。');
        setText($('sw-barNote'), '按目录逐层遍历，可设体积/深度/时间上限');
      } else {
        setText($('sw-setupTitle'), '文件夹扫描：把一个文件夹整个摊开看');
        setText($('sw-setupLead'), '只翻你指定的这一个目录，里面所有文件都列出来（不按体积过滤）。底层走的和「全量扫描」是同一套遍历，区别只是这里把体积门槛关掉、深度不限。');
        setText($('sw-barNote'), '指定一个目录，把里面所有文件都列出来');
      }
      if (next !== 'feature' && !$('sw-root').value) {
        $('sw-root').value = $('sw-root').dataset.home || '';
      }
    }

    /* -------------------------------------------------------------- 扫描 */

    async function startScan() {
      const payload = { mode: mode === 'feature' ? 'feature' : 'full', options: {} };
      if (mode !== 'feature') {
        const root = $('sw-root').value.trim();
        if (!root) return toast('先填一个要扫描的目录', 'err');
        payload.root = root;
        if (mode === 'folder') {
          // 文件夹扫描 = 全量扫描把体积门槛关掉、深度不限
          payload.options.minSize = 0;
          payload.options.maxDepth = 0;
          payload.options.maxSeconds = 900;
        } else {
          payload.options.minSize = Number($('sw-minSize').value);
          payload.options.maxDepth = Number($('sw-maxDepth').value);
          payload.options.maxSeconds = Number($('sw-maxSeconds').value);
        }
      }
      $('sw-setup').hidden = true;
      $('sw-results').hidden = true;
      $('sw-actionbar').hidden = true;
      $('sw-deepBox').hidden = true;
      clearNode($('sw-rows'));
      $('sw-scanning').hidden = false;
      setText($('sw-scanTitle'), mode === 'feature' ? '正在扫描缓存目录…' : '正在遍历目录…');
      $('sw-scanBar').style.width = '0%';
      setText($('sw-lbl1'), '已遍历条目');
      setText($('sw-lbl2'), '文件');
      setText($('sw-sEntries'), '0');
      setText($('sw-sFiles'), '0');
      setText($('sw-sBytes'), '0');
      setText($('sw-sTime'), '0 s');
      selected.clear();

      started = Date.now();
      try {
        await api('/api/sweep/scan', payload);
      } catch (err) {
        $('sw-scanning').hidden = true;
        $('sw-setup').hidden = false;
        return toast(err.message, 'err');
      }

      startScanPolling();
      pollScan();
    }

    function startScanPolling() {
      if (scanTimer) return;
      scanTimer = setInterval(pollScan, 500);
    }

    function stopScanPolling() {
      if (!scanTimer) return;
      clearInterval(scanTimer);
      scanTimer = null;
    }

    async function pollScan() {
      let data;
      try {
        data = await api('/api/sweep/scan?limit=3000', null, 'GET');
      } catch (err) {
        return;
      }
      if (!data || typeof data !== 'object') return;
      scan = data;

      const prog = data.progress || {};
      const elapsed = Math.round((Date.now() - (started || Date.now())) / 1000);
      setText($('sw-sEntries'), Number(prog.entries || 0).toLocaleString());
      setText($('sw-sFiles'), Number(prog.files || 0).toLocaleString());
      setText($('sw-sBytes'), fmtBytes(prog.bytes || 0));
      setText($('sw-sTime'), `${elapsed} s`);
      if (prog.current) setText($('sw-scanCurrent'), prog.current);

      const cats = Array.isArray(data.categories) ? data.categories : [];
      let pct;
      if (data.mode === 'feature') {
        pct = (cats.length / Math.max(1, totalCats)) * 100;
      } else {
        pct = 100 * (1 - Math.exp(-(prog.entries || 0) / 60000));
      }
      $('sw-scanBar').style.width = Math.min(96, Math.max(3, pct)).toFixed(1) + '%';

      if (data.state === 'running') return;

      stopScanPolling();
      $('sw-scanBar').style.width = '100%';
      await new Promise((r) => setTimeout(r, 260));

      if (data.state === 'error') {
        $('sw-scanning').hidden = true;
        $('sw-setup').hidden = false;
        toast(data.error || '扫描失败', 'err');
        return;
      }
      renderResults();
    }

    async function cancelScan() {
      try {
        await api('/api/sweep/scan/cancel', {});
        $('sw-btnCancel').disabled = true;
        setTimeout(() => { $('sw-btnCancel').disabled = false; }, 1200);
      } catch (err) {
        toast(err.message, 'err');
      }
    }

    /* -------------------------------------------------------------- 深度复核 */

    async function startDeep() {
      if (!scan || !scan.scanId) return toast('先扫描一次再复核', 'err');
      $('sw-deepBox').hidden = false;
      $('sw-btnDeepCancel').hidden = false;
      $('sw-deepFill').style.width = '0%';
      setText($('sw-deepText'), '正在深度复核…');
      try {
        await api('/api/sweep/deep', { scanId: scan.scanId });
      } catch (err) {
        $('sw-deepBox').hidden = true;
        return toast(err.message, 'err');
      }
      startDeepPolling();
      pollDeep();
    }

    function startDeepPolling() {
      if (deepTimer) return;
      deepTimer = setInterval(pollDeep, 500);
    }

    function stopDeepPolling() {
      if (!deepTimer) return;
      clearInterval(deepTimer);
      deepTimer = null;
    }

    async function pollDeep() {
      let data;
      try {
        data = await api('/api/sweep/deep', null, 'GET');
      } catch (err) {
        return;
      }
      if (!data || typeof data !== 'object') return;
      const total = Number(data.total || 0);
      const index = Number(data.index || 0);
      $('sw-deepFill').style.width = total
        ? Math.min(100, (index / total) * 100).toFixed(1) + '%'
        : '0%';
      if (data.state === 'running') {
        setText($('sw-deepText'), `正在深度复核 ${index.toLocaleString()} / ${total.toLocaleString()}`);
        return;
      }
      stopDeepPolling();
      $('sw-btnDeepCancel').hidden = true;
      if (data.state === 'error') {
        setText($('sw-deepText'), `深度复核出错：${data.error || '未知错误'}`);
        return;
      }
      if (data.state === 'cancelled') {
        setText($('sw-deepText'), '深度复核已取消');
        return;
      }
      if (data.state !== 'done') {
        setText($('sw-deepText'), '深度复核已结束（结果可能已随新扫描作废）');
        return;
      }
      const counts = data.counts || {};
      setText($('sw-deepText'),
        `深度复核完成：可以放心删 ${Number(counts.safe || 0).toLocaleString()} 个 · ` +
        `有风险 ${Number(counts.risky || 0).toLocaleString()} 个 · ` +
        `不该删 ${Number(counts.keep || 0).toLocaleString()} 个 · 用时 ${data.elapsed || 0} 秒`);

      // 结论已经写回扫描结果，重新拉一遍带档位的清单
      await reloadScan();
      // 默认只勾「可以放心删」：有风险的留给用户自己决定，不该删的勾不上
      selected.clear();
      const items = (scan && Array.isArray(scan.items)) ? scan.items : [];
      items.forEach((it) => { if (it.tier === 'safe') selected.add(it.path); });
      renderResults();
      updateBar();
      syncPickAll();
    }

    async function reloadScan() {
      try {
        scan = await api('/api/sweep/scan?limit=3000', null, 'GET');
      } catch (err) {
        /* 拉不到就还用旧快照 */
      }
    }

    async function cancelDeep() {
      try {
        await api('/api/sweep/deep/cancel', {});
        $('sw-btnDeepCancel').disabled = true;
        setTimeout(() => { $('sw-btnDeepCancel').disabled = false; }, 1200);
      } catch (err) {
        toast(err.message, 'err');
      }
    }

    /* -------------------------------------------------------------- 结果 */

    function filtered() {
      if (!scan) return [];
      const items = Array.isArray(scan.items) ? scan.items : [];
      let list = items.slice();
      if (filter !== 'all') list = list.filter((it) => it.category === filter);
      if (sortBy === 'size') list.sort((a, b) => (b.size || 0) - (a.size || 0));
      else list.sort((a, b) => (b.mtime || 0) - (a.mtime || 0));
      return list;
    }

    function renderResults() {
      if (!scan) return;
      $('sw-setup').hidden = true;
      $('sw-scanning').hidden = true;
      $('sw-results').hidden = false;
      $('sw-actionbar').hidden = false;

      const items = Array.isArray(scan.items) ? scan.items : [];
      const cats = Array.isArray(scan.categories) ? scan.categories : [];
      const stats = scan.stats || {};
      const cleanable = scan.cleanableBytes || items.reduce((sum, it) => sum + (it.size || 0), 0);
      const sum = $('sw-sum');
      sum.innerHTML = '';
      sum.append(
        document.createTextNode('可清理 '),
        el('b', null, String(scan.itemCount || items.length)),
        document.createTextNode(' 个文件 · '),
        el('b', null, fmtBytes(cleanable)),
        document.createTextNode(` · 遍历 ${Number(stats.files || 0).toLocaleString()} 个文件`)
      );

      const notice = $('sw-notice');
      if (scan.truncated) {
        notice.hidden = false;
        notice.className = 'notice';
        notice.textContent = `扫描被提前收住：${scan.truncateReason || '达到上限'}。当前结果只覆盖已遍历的部分。`;
      } else if ((scan.itemCount || 0) > 3000) {
        notice.hidden = false;
        notice.className = 'notice info';
        notice.textContent =
          `一共命中 ${Number(scan.itemCount || 0).toLocaleString()} 个文件、合计 ${fmtBytes(cleanable)}；页面只加载了体积最大的 3000 条，` +
          '更小的文件清完这一批重新扫描就会出来。';
      } else {
        notice.hidden = true;
      }

      renderCats();
      shown = 200;
      renderRows();
      updateBar();
    }

    function renderCats() {
      if (!scan) return;
      const items = Array.isArray(scan.items) ? scan.items : [];
      const cats = Array.isArray(scan.categories) ? scan.categories : [];
      const box = $('sw-catList');
      box.innerHTML = '';

      const allBytes = scan.cleanableBytes || items.reduce((sum, it) => sum + (it.size || 0), 0);
      const total = el('button', 'cat' + (filter === 'all' ? ' is-active' : ''));
      total.dataset.cat = 'all';
      const totalMain = el('div', 'cat-main');
      totalMain.append(
        el('div', 'cat-name', '全部可清理'),
        el('div', 'cat-sub', `${scan.itemCount || items.length} 个文件`)
      );
      total.append(totalMain, el('div', 'cat-size', fmtBytes(allBytes)));
      box.appendChild(total);

      cats.forEach((cat) => {
        const locked = cat.locked || cat.readonly;
        const node = el('button', 'cat' + (filter === cat.id ? ' is-active' : '') + (locked ? ' locked' : ''));
        node.dataset.cat = cat.id;
        const main = el('div', 'cat-main');
        const name = el('div', 'cat-name');
        name.append(el('span', null, cat.name));
        if (locked) name.append(el('span', 'lock', '锁死'));
        const sub = el('div', 'cat-sub', locked
          ? `${Number(cat.files || 0).toLocaleString()} 个 · 不提供清理`
          : `${Number(cat.files || 0).toLocaleString()} 个文件${cat.lockedFiles ? ` · 锁定 ${cat.lockedFiles}` : ''}`);
        main.append(name, sub);
        node.append(main, el('div', 'cat-size', fmtBytes(cat.bytes || 0)));
        box.appendChild(node);
      });

      box.querySelectorAll('.cat').forEach((node) => {
        node.addEventListener('click', () => {
          filter = node.dataset.cat;
          shown = 200;
          renderCats();
          renderRows();
          syncPickAll();
        });
      });
    }

    function renderRows() {
      const body = $('sw-rows');
      body.innerHTML = '';

      const cats = scan && Array.isArray(scan.categories) ? scan.categories : [];
      const cat = cats.find((c) => c.id === filter);
      if (cat && (cat.locked || cat.readonly)) {
        body.append(el('div', 'empty-rows', `「${cat.name}」已被锁死：${cat.readonly ? '由系统管理，本工具只统计不清理' : '其中的文件受保护'}。`));
        $('sw-more').hidden = true;
        return;
      }

      const list = filtered();
      if (!list.length) {
        const count = (scan && scan.itemCount) || 0;
        body.append(el('div', 'empty-rows', count ? '这个类目下没有可清理的文件' : '这次扫描没有找到可清理的文件'));
        $('sw-more').hidden = true;
        return;
      }

      const slice = list.slice(0, shown);
      const frag = document.createDocumentFragment();

      slice.forEach((item) => {
        const tier = item.tier || '';
        const keep = tier === 'keep';
        const row = el('div', 'trow' + (selected.has(item.path) ? ' is-picked' : '') + (keep ? ' is-keep' : ''));
        row.dataset.path = item.path;

        const box = document.createElement('input');
        box.type = 'checkbox';
        box.checked = selected.has(item.path);
        if (keep) {
          // 「不该删」的连勾都不给勾
          box.disabled = true;
          box.title = item.reason || '深度复核判定为不该删';
        }
        box.addEventListener('change', () => {
          if (keep) {
            box.checked = false;
            return;
          }
          if (box.checked) selected.add(item.path);
          else selected.delete(item.path);
          row.classList.toggle('is-picked', box.checked);
          updateBar();
          syncPickAll();
        });

        const pathCell = el('div', 'c-path');
        const parts = String(item.path || '').split('\\');
        const name = el('div', 'fname', parts.pop());
        if (tier) {
          const tag = el('span', 'tag tag-' + tier, 档位标签[tier] || tier);
          tag.title = item.reason || '';
          name.appendChild(tag);
        } else if (item.risky) {
          const tag = el('span', 'tag', '可能是资料');
          tag.title = '位于 AppData\\Roaming、文档、桌面等位置，删前请确认';
          name.appendChild(tag);
        }
        const dir = el('div', 'fdir', parts.join('\\'));
        dir.title = item.path;
        pathCell.append(name, dir);
        if (tier && item.reason) {
          // 依据直接显示出来，鼠标悬停看全文
          const why = el('div', 'fwhy', item.reason);
          why.title = item.reason;
          pathCell.appendChild(why);
        }

        row.append(box, pathCell, el('div', 'c-size', fmtBytes(item.size || 0)), el('div', 'c-time', fmtTime(item.mtime)));
        frag.appendChild(row);
      });

      body.append(frag);
      $('sw-more').hidden = list.length <= shown;
      setText($('sw-more'), `显示更多（还有 ${(list.length - shown).toLocaleString()} 个）`);
    }

    function syncPickAll() {
      const list = filtered();
      // 「不该删」的永远不参与全选
      const 可选 = list.filter((it) => it.tier !== 'keep');
      const chosen = 可选.filter((it) => selected.has(it.path)).length;
      const box = $('sw-pickAll');
      box.checked = 可选.length > 0 && chosen === 可选.length;
      box.indeterminate = chosen > 0 && chosen < 可选.length;
    }

    function updateBar() {
      const items = scan && Array.isArray(scan.items) ? scan.items : [];
      const map = new Map(items.map((it) => [it.path, it]));
      let bytes = 0;
      selected.forEach((p) => { bytes += (map.get(p) || {}).size || 0; });
      if (!selected.size) {
        setText($('sw-selInfo'), '还没有选择文件');
      } else {
        $('sw-selInfo').innerHTML = `已选 <b>${selected.size}</b> 个 · <b>${fmtBytes(bytes)}</b>`;
      }
      $('sw-btnClean').disabled = selected.size === 0;
      setText($('sw-btnClean'), selected.size ? `清理选中项（${selected.size}）` : '清理选中项');
    }

    /* -------------------------------------------------------------- 导出 */

    async function exportResult(fmt) {
      const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
      try {
        await download(`/api/sweep/export?format=${fmt}`, `diskmate-sweep-${stamp}.${fmt}`);
        toast(`已导出 ${(scan && scan.itemCount) || 0} 条记录（${fmt.toUpperCase()}）`, 'ok');
      } catch (err) {
        toast(err.message, 'err');
      }
    }

    /* -------------------------------------------------------------- 清理 */

    function openConfirm() {
      const items = scan && Array.isArray(scan.items) ? scan.items : [];
      const cats = scan && Array.isArray(scan.categories) ? scan.categories : [];
      const map = new Map(items.map((it) => [it.path, it]));
      pendingPaths = Array.from(selected);
      pendingScanId = (scan && scan.scanId) || '';
      let bytes = 0;
      const byCat = new Map();
      pendingPaths.forEach((p) => {
        const item = map.get(p);
        if (!item) return;
        bytes += item.size || 0;
        const cat = cats.find((c) => c.id === item.category);
        const key = cat ? cat.name : '其它';
        const acc = byCat.get(key) || { size: 0, count: 0 };
        acc.size += item.size || 0;
        acc.count += 1;
        byCat.set(key, acc);
      });

      setText($('sw-cCount'), pendingPaths.length);
      setText($('sw-cSize'), fmtBytes(bytes));
      const catsBox = $('sw-cCats');
      catsBox.innerHTML = '';
      byCat.forEach((acc, name) => {
        const row = el('div');
        row.append(el('span', null, `${name}（${acc.count}）`), el('b', null, fmtBytes(acc.size)));
        catsBox.appendChild(row);
      });

      const needType = pendingPaths.length > 50 || bytes > 500 * 1024 * 1024;
      $('sw-cTypeBox').hidden = !needType;
      setText($('sw-cTypeBox').querySelector('span'), pendingPaths.length > 50
        ? `这次要删 ${pendingPaths.length} 个文件，请输入「清理」二字继续`
        : `这次涉及 ${fmtBytes(bytes)}，请输入「清理」二字继续`);
      $('sw-cType').value = '';
      $('sw-cAgree').checked = false;
      $('sw-cOk').disabled = true;
      $('sw-confirm').hidden = false;
      syncConfirm(needType);
    }

    function syncConfirm(needType) {
      const agreed = $('sw-cAgree').checked;
      const typed = !needType || $('sw-cType').value.trim() === '清理';
      $('sw-cOk').disabled = !(agreed && typed);
    }

    async function doClean() {
      if (!pendingPaths.length) return;
      $('sw-cOk').disabled = true;
      try {
        await api('/api/sweep/clean', { paths: pendingPaths, scanId: pendingScanId, confirm: true });
      } catch (err) {
        $('sw-cOk').disabled = false;
        return toast(err.message, 'err');
      }
      $('sw-confirm').hidden = true;
      $('sw-scanning').hidden = false;
      cleaning = true;
      setText($('sw-scanTitle'), '正在清理…');
      setText($('sw-scanCurrent'), '文件会被移到回收站');
      $('sw-scanBar').style.width = '0%';
      setText($('sw-lbl1'), '已处理');
      setText($('sw-lbl2'), '待处理');
      startCleanPolling();
      pollClean();
    }

    function startCleanPolling() {
      if (cleanTimer) return;
      cleanTimer = setInterval(pollClean, 400);
    }

    function stopCleanPolling() {
      if (!cleanTimer) return;
      clearInterval(cleanTimer);
      cleanTimer = null;
    }

    async function pollClean() {
      let data;
      try {
        data = await api('/api/sweep/clean', null, 'GET');
      } catch (err) {
        return;
      }
      if (!data || typeof data !== 'object') return;
      if (data.total) {
        $('sw-scanBar').style.width = `${Math.round((data.index / data.total) * 100)}%`;
        setText($('sw-scanCurrent'), data.current || '');
        setText($('sw-sEntries'), String(data.index));
        setText($('sw-sFiles'), String(data.total));
      }
      if (data.state === 'running') return;

      stopCleanPolling();
      $('sw-scanning').hidden = true;
      cleaning = false;

      if (data.state === 'error') {
        toast(data.error || '清理失败', 'err');
        renderResults();
        return;
      }
      showReport(data.result);
    }

    function showReport(result) {
      if (!result) {
        toast('清理没有返回结果，请重新扫描确认', 'err');
        return;
      }
      const s = result.summary || {};
      setText($('sw-rDeleted'), s.deleted || 0);
      setText($('sw-rFreed'), s.freedText || fmtBytes(s.freed || 0));
      setText($('sw-rFailed'), s.failed || 0);

      const rows = Array.isArray(result.results) ? result.results : [];
      const failed = rows.filter((r) => !r.ok);
      const box = $('sw-rErrors');
      const list = $('sw-rErrorList');
      list.innerHTML = '';
      box.hidden = failed.length === 0;
      failed.slice(0, 200).forEach((item) => {
        const node = el('div', 'err-item');
        node.append(el('code', null, item.path), el('span', null, item.error));
        list.appendChild(node);
      });
      if (failed.length > 200) list.append(el('div', 'err-item', `…另有 ${failed.length - 200} 条`));

      $('sw-report').hidden = false;

      // 本地同步：把已经进回收站的文件从结果里摘掉，并修正类目体积
      if (scan) {
        const oldMap = new Map((Array.isArray(scan.items) ? scan.items : []).map((it) => [it.path, it]));
        const catBytes = {};
        const catCount = {};
        const done = new Set();
        rows.forEach((r) => {
          if (!r.ok) return;
          done.add(r.path);
          const item = oldMap.get(r.path);
          if (!item) return;
          catBytes[item.category] = (catBytes[item.category] || 0) + (item.size || 0);
          catCount[item.category] = (catCount[item.category] || 0) + 1;
        });
        if (done.size) {
          scan.items = (Array.isArray(scan.items) ? scan.items : []).filter((it) => !done.has(it.path));
          scan.itemCount = scan.items.length;
          (Array.isArray(scan.categories) ? scan.categories : []).forEach((cat) => {
            cat.bytes = Math.max(0, (cat.bytes || 0) - (catBytes[cat.id] || 0));
            cat.files = Math.max(0, (cat.files || 0) - (catCount[cat.id] || 0));
          });
          done.forEach((p) => selected.delete(p));
          renderResults();
          updateBar();
          syncPickAll();
        }
      }
    }

    /* -------------------------------------------------------------- 轮询 */

    async function poll() {
      let status;
      try { status = await api('/api/status', null, 'GET'); } catch (err) { return; }
      if (!status || typeof status !== 'object') return;
      $('sw-root').dataset.home = status.home || '';
      const mod = (status.modules && status.modules.sweep) || {};
      if (mod.state === 'running') {
        $('sw-setup').hidden = true;
        $('sw-scanning').hidden = false;
        startScanPolling();
      } else if (mod.cleanState === 'running') {
        startCleanPolling();
      }
    }

    function deactivate() {
      if (statusTimer) { clearInterval(statusTimer); statusTimer = null; }
      stopScanPolling();
      stopCleanPolling();
      stopDeepPolling();
    }

    /* 空间图「检查能否清理」用：把一个目录交给清扫的全量扫描。 */
    function checkClean(target) {
      setMode('full');
      $('sw-root').value = target;
      $('sw-minSize').value = '0';
      $('sw-maxDepth').value = '0';
      return startScan();
    }

    /* -------------------------------------------------------------- 绑定 */

    function bind() {
      document.querySelectorAll('#view-sweep .mode').forEach((btn) => {
        btn.addEventListener('click', () => setMode(btn.dataset.mode));
      });

      $('sw-btnScan').addEventListener('click', startScan);
      $('sw-btnRescan').addEventListener('click', () => {
        $('sw-results').hidden = true;
        $('sw-actionbar').hidden = true;
        $('sw-setup').hidden = false;
        startScan();
      });
      $('sw-btnCancel').addEventListener('click', cancelScan);

      $('sw-btnDeep').addEventListener('click', startDeep);
      $('sw-btnDeepCancel').addEventListener('click', cancelDeep);

      $('sw-sort').addEventListener('change', (e) => {
        sortBy = e.target.value;
        shown = 200;
        renderRows();
      });

      $('sw-pickAll').addEventListener('change', (e) => {
        const list = filtered();
        const target = e.target.checked;
        list.forEach((it) => {
          if (it.tier === 'keep') return;   // 不该删的勾不上
          if (target) selected.add(it.path);
          else selected.delete(it.path);
        });
        renderRows();
        updateBar();
      });

      $('sw-more').addEventListener('click', () => {
        shown += 400;
        renderRows();
      });

      $('sw-btnClear').addEventListener('click', () => {
        selected.clear();
        renderRows();
        updateBar();
        syncPickAll();
      });

      $('sw-btnExport').addEventListener('click', (ev) => {
        ev.stopPropagation();
        $('sw-exportMenu').hidden = !$('sw-exportMenu').hidden;
      });
      $('sw-exportMenu').addEventListener('click', (ev) => {
        const btn = ev.target.closest('[data-fmt]');
        if (!btn) return;
        $('sw-exportMenu').hidden = true;
        exportResult(btn.dataset.fmt);
      });
      document.addEventListener('click', () => { $('sw-exportMenu').hidden = true; });

      $('sw-btnClean').addEventListener('click', openConfirm);
      $('sw-confirmClose').addEventListener('click', () => { $('sw-confirm').hidden = true; });
      $('sw-cCancel').addEventListener('click', () => { $('sw-confirm').hidden = true; });
      $('sw-cAgree').addEventListener('change', () => syncConfirm(!$('sw-cTypeBox').hidden));
      $('sw-cType').addEventListener('input', () => syncConfirm(!$('sw-cTypeBox').hidden));
      $('sw-cOk').addEventListener('click', doClean);

      $('sw-reportClose').addEventListener('click', () => { $('sw-report').hidden = true; });
      $('sw-rDone').addEventListener('click', () => { $('sw-report').hidden = true; });
      $('sw-rRescan').addEventListener('click', () => {
        $('sw-report').hidden = true;
        $('sw-results').hidden = true;
        $('sw-actionbar').hidden = true;
        startScan();
      });

      $('sw-btnPickRoot').addEventListener('click', async () => {
        try {
          const data = await api('/api/pick-folder', {});
          if (data && data.path) $('sw-root').value = data.path;
        } catch (err) {
          toast(err.message, 'err');
        }
      });

      document.addEventListener('keydown', (e) => {
        if (e.key !== 'Escape') return;
        if (!$('sw-confirm').hidden) $('sw-confirm').hidden = true;
        else if (!$('sw-report').hidden) $('sw-report').hidden = true;
      });
    }

    /* 首次进入清扫标签：把类目清单拉出来。 */
    async function loadCategories() {
      let cats;
      try { cats = await api('/api/sweep/categories', null, 'GET'); } catch (err) {
        toast(err.message, 'err');
        return;
      }
      const list = Array.isArray(cats) ? cats : [];
      totalCats = Math.max(1, list.length);
      const box = $('sw-catChips');
      clearNode(box);
      list.forEach((cat) => {
        const chip = el('span', 'chip' + (cat.readonly ? ' locked' : ''));
        chip.append(el('i'), el('span', null, cat.name));
        const paths = Array.isArray(cat.paths) ? cat.paths : [];
        if (paths.length) chip.append(el('span', 'n', `${paths.length} 处`));
        chip.title = paths.length ? paths.join('\n') : cat.hint;
        box.appendChild(chip);
      });
    }

    let loaded = false;

    function activate() {
      if (!loaded) {
        loaded = true;
        loadCategories();
      }
      if (!statusTimer) statusTimer = setInterval(poll, 2000);
      poll();
      // 上次切走时正在清理：接着把进度看完
      if (cleaning) pollClean();
    }

    return { init: bind, activate, deactivate, poll, checkClean };
  })();

  /* ================================================================ 重复文件
   * 源：tools/DupFinder/web
   * 目录选择、扫描进度、分组结果、移入隔离区、撤销、彻底删除
   */
  modules.dup = (() => {
    let groups = [];
    let scanTimer = null;         // 扫描进度
    let statusTimer = null;       // 空闲轮询
    let defaults = [];

    /* 每组：keep = 保留哪个文件；skip = 整组不处理 */
    const keepOf = new Map();
    const skipOf = new Set();

    /* -------------------------------------------------------------- 渲染 */

    function keepPath(group) {
      const remembered = keepOf.get(group.id);
      if (remembered && group.files.some((f) => f.path === remembered)) return remembered;
      const first = group.files.find((f) => f.keep) || group.files[0];
      return first ? first.path : '';
    }

    function selectedWaste() {
      let count = 0;
      let bytes = 0;
      groups.forEach((group) => {
        if (skipOf.has(group.id)) return;
        const keep = keepPath(group);
        group.files.forEach((file) => {
          if (file.path === keep) return;
          count += 1;
          bytes += file.size || 0;
        });
      });
      return { count, bytes };
    }

    function renderGroups() {
      const host = $('dp-groups');
      host.innerHTML = '';
      $('dp-empty').hidden = groups.length > 0;

      groups.forEach((group) => {
        const card = el('article', 'group');

        const head = el('header', 'group-head');
        const title = el('div', 'group-title');
        title.append(el('strong', null, `${group.count} 份重复`));
        title.append(el('span', 'group-sub', `每份 ${fmtBytes(group.size || 0)}`));
        head.append(title);

        const waste = el('div', 'group-waste', `可回收 ${fmtBytes(group.waste || 0)}`);
        head.append(waste);

        const skipBox = el('label', 'check skip');
        const skipInput = document.createElement('input');
        skipInput.type = 'checkbox';
        skipInput.checked = !skipOf.has(group.id);
        skipInput.addEventListener('change', () => {
          if (skipInput.checked) skipOf.delete(group.id);
          else skipOf.add(group.id);
          updateActionBar();
        });
        skipBox.append(skipInput);
        skipBox.append(el('span', null, '处理这一组'));
        head.append(skipBox);
        card.append(head);

        const list = el('div', 'group-files');
        group.files.forEach((file) => {
          const row = el('label', 'file-row');
          const radio = document.createElement('input');
          radio.type = 'radio';
          radio.name = `keep-${group.id}`;
          radio.checked = keepPath(group) === file.path;
          radio.addEventListener('change', () => {
            keepOf.set(group.id, file.path);
            updateActionBar();
          });
          row.append(radio);

          const nameBox = el('div', 'file-info');
          nameBox.append(el('span', 'file-name', file.name));
          nameBox.append(el('span', 'file-path', file.folder));
          row.append(nameBox);

          row.append(el('span', 'file-time', fmtTime(file.mtime)));

          const act = el('button', 'icon-btn', '📂');
          act.title = '打开所在文件夹';
          act.addEventListener('click', async (ev) => {
            ev.preventDefault();
            try {
              await api('/api/reveal', { path: file.path });
            } catch (err) { toast(err.message, 'err'); }
          });
          row.append(act);

          list.append(row);
        });
        card.append(list);
        host.append(card);
      });

      updateActionBar();
    }

    function updateActionBar() {
      const { count, bytes } = selectedWaste();
      $('dp-actionbar').hidden = count === 0;
      setText($('dp-actionText'), count
        ? `勾选的重复文件共 ${count} 个 · ${fmtBytes(bytes)}（移入隔离区后仍可整批撤销）`
        : '');
      $('dp-chipWaste').hidden = count === 0;
      setText($('dp-chipWaste'), `可回收 ${fmtBytes(bytes)}`);
    }

    /* -------------------------------------------------------------- 扫描 */

    async function startScan() {
      const root = $('dp-root').value.trim();
      if (!root) return toast('先选一个目录', 'err');

      const options = { minSize: Number($('dp-minSize').value) || 1 };
      if ($('dp-optCustom').checked) {
        options.excludes = $('dp-excludes').value.split('\n').map((s) => s.trim()).filter(Boolean);
      }

      try {
        await api('/api/dup/scan', { root, options });
      } catch (err) {
        toast(err.message, 'err');
        return;
      }
      groups = [];
      keepOf.clear();
      skipOf.clear();
      renderGroups();
      $('dp-progress').hidden = false;
      $('dp-summary').hidden = true;
      startScanPolling();
      pollScan();
    }

    function startScanPolling() {
      if (scanTimer) return;
      scanTimer = setInterval(pollScan, 700);
    }

    function stopScanPolling() {
      if (!scanTimer) return;
      clearInterval(scanTimer);
      scanTimer = null;
    }

    async function pollScan() {
      let data;
      try { data = await api('/api/dup/scan', null, 'GET'); } catch (err) { return; }
      if (!data || typeof data !== 'object') return;

      const state = data.state || 'idle';
      const total = data.total || 0;
      const done = data.done || 0;
      const pct = total ? Math.min(100, Math.round((done / total) * 100)) : 0;

      $('dp-progress').hidden = state === 'idle';
      setText($('dp-phase'), data.phase || '');
      setText($('dp-counter'), total ? `${done} / ${total}` : '');
      $('dp-barFill').style.width = `${pct}%`;
      setText($('dp-current'), data.current || '');

      if (state === 'running') return;

      stopScanPolling();
      $('dp-progress').hidden = true;

      if (state === 'error') {
        toast(data.error || '扫描出错', 'err');
        return;
      }
      if (state === 'cancelled') {
        toast('已取消扫描', '');
        return;
      }
      if (state !== 'done') return;

      groups = Array.isArray(data.groups) ? data.groups : [];
      renderGroups();

      const stats = data.stats || {};
      const box = $('dp-summary');
      box.hidden = false;
      box.innerHTML = '';
      const bits = [
        `扫描 ${stats.scanned || 0} 个文件（${fmtBytes(stats.scannedBytes || 0)}）`,
        `同大小候选 ${stats.sizeCandidates || 0} 个`,
        `全文校验 ${stats.fullVerified || 0} 个`,
        `找到 ${stats.groups || 0} 组重复`,
        `可回收 ${fmtBytes(stats.waste || 0)}`,
        `耗时 ${stats.seconds || 0} 秒`,
      ];
      box.append(el('span', null, bits.join(' · ')));
      if (data.truncated) box.append(el('span', 'warn', `（只显示了前 ${groups.length} 组）`));
    }

    /* -------------------------------------------------------------- 隔离区 */

    async function openVault() {
      $('dp-drawer').hidden = false;
      $('dp-drawerBody').innerHTML = '<p class="empty">读取中…</p>';

      let data = null;
      let failed = false;
      try {
        data = await api('/api/dup/quarantine', null, 'GET');
      } catch (err) {
        failed = true;
      }

      if (failed || !data || typeof data !== 'object') {
        // 兜底：/api/status 里带着隔离区的统计（批次明细要服务端给列表接口）
        let stats = null;
        try {
          const status = await api('/api/status', null, 'GET');
          stats = (status.modules && status.modules.dup && status.modules.dup.quarantine) || null;
        } catch (err) { stats = null; }
        const body = $('dp-drawerBody');
        clearNode(body);
        body.append(el('p', 'empty', stats
          ? `隔离区里现在有 ${stats.batches || 0} 批、${stats.files || 0} 个文件（${fmtBytes(stats.bytes || 0)}）。服务端还没有提供批次明细列表。`
          : '读取隔离区失败。'));
        if (stats) {
          setText($('dp-drawerMeta'), `${stats.batches || 0} 批 · ${stats.files || 0} 个文件 · ${fmtBytes(stats.bytes || 0)}`);
        }
        return;
      }

      const stats = data.stats || {};
      setText($('dp-drawerMeta'), `${stats.batches || 0} 批 · ${stats.files || 0} 个文件 · ${fmtBytes(stats.bytes || 0)}`);
      renderBatches(Array.isArray(data.batches) ? data.batches : []);
    }

    function renderBatches(batches) {
      const body = $('dp-drawerBody');
      body.innerHTML = '';
      if (!batches.length) {
        body.append(el('p', 'empty', '隔离区是空的。移进来的文件会出现在这里，随时可以放回去。'));
        return;
      }
      batches.forEach((batch) => {
        const card = el('article', 'batch');
        const head = el('div', 'batch-head');
        head.append(el('strong', null, batch.createdText));
        head.append(el('span', 'group-sub', `${batch.count} 个文件 · ${fmtBytes(batch.bytes || 0)}`));
        card.append(head);

        const acts = el('div', 'batch-acts');
        const undoBtn = el('button', 'btn btn-sm btn-primary', '整批放回原处');
        undoBtn.addEventListener('click', async () => {
          if (!confirm(`把「${batch.createdText}」这一批 ${batch.count} 个文件放回原处？`)) return;
          try {
            const out = await api('/api/dup/quarantine/undo', { batch: batch.id });
            const skipped = (out.skipped || []).length;
            toast(`已放回 ${(out.restored || []).length} 个文件${skipped ? `，${skipped} 个没放回` : ''}`, skipped ? 'err' : 'ok');
            openVault();
          } catch (err) { toast(err.message, 'err'); }
        });
        const clearBtn = el('button', 'btn btn-sm btn-danger', '彻底删除');
        clearBtn.addEventListener('click', async () => {
          if (!confirm(`彻底删除「${batch.createdText}」这一批？\n\n这一步不可撤销。`)) return;
          try {
            await api('/api/dup/quarantine/clear', { batch: batch.id, confirm: true });
            toast('已彻底删除', 'ok');
            openVault();
          } catch (err) { toast(err.message, 'err'); }
        });
        acts.append(undoBtn, clearBtn);
        card.append(acts);
        body.append(card);
      });
    }

    async function quarantineSelected() {
      const { count, bytes } = selectedWaste();
      if (!count) return toast('没有勾选任何文件', 'err');

      const paths = [];
      groups.forEach((group) => {
        if (skipOf.has(group.id)) return;
        const keep = keepPath(group);
        group.files.forEach((file) => {
          if (file.path !== keep) paths.push(file.path);
        });
      });
      if (!paths.length) return toast('没有勾选任何文件', 'err');

      if (!confirm(`把 ${paths.length} 个重复文件（${fmtBytes(bytes)}）移入隔离区？\n\n文件不会被删除，随时可以整批放回原处。`)) return;

      try {
        const out = await api('/api/dup/quarantine', { paths, confirm: true });
        const failed = (out.failed || []).length;
        toast(`已移入隔离区 ${out.moved || 0} 个文件${failed ? `，${failed} 个没挪动` : ''}`, failed ? 'err' : 'ok');
        groups = [];
        keepOf.clear();
        skipOf.clear();
        renderGroups();
        startScan();
      } catch (err) {
        toast(err.message, 'err');
      }
    }

    /* -------------------------------------------------------------- 轮询 */

    async function poll() {
      let status;
      try { status = await api('/api/status', null, 'GET'); } catch (err) { return; }
      if (!status || typeof status !== 'object') return;
      const mod = (status.modules && status.modules.dup) || {};
      if (mod.state === 'running') {
        $('dp-progress').hidden = false;
        startScanPolling();
        return;
      }
      // 隔离区统计（服务端 status 里带着）
      const q = mod.quarantine;
      if (q && typeof q === 'object') {
        setText($('dp-drawerMeta'), `${q.batches || 0} 批 · ${q.files || 0} 个文件 · ${fmtBytes(q.bytes || 0)}`);
      }
    }

    function deactivate() {
      if (statusTimer) { clearInterval(statusTimer); statusTimer = null; }
      stopScanPolling();
    }

    /* -------------------------------------------------------------- 绑定 */

    function bind() {
      $('dp-btnScan').addEventListener('click', startScan);
      $('dp-btnPick').addEventListener('click', async () => {
        try {
          const data = await api('/api/pick-folder', {});
          if (data && data.path) $('dp-root').value = data.path;
        } catch (err) { toast(err.message, 'err'); }
      });
      $('dp-btnCancel').addEventListener('click', async () => {
        try { await api('/api/dup/scan/cancel', {}); } catch (err) { toast(err.message, 'err'); }
      });
      $('dp-optCustom').addEventListener('change', (ev) => {
        $('dp-excludes').hidden = !ev.target.checked;
      });
      $('dp-btnQuarantine').addEventListener('click', quarantineSelected);
      $('dp-btnSelectAll').addEventListener('click', () => {
        groups.forEach((group) => skipOf.delete(group.id));
        renderGroups();
      });
      $('dp-btnSelectNone').addEventListener('click', () => {
        groups.forEach((group) => skipOf.add(group.id));
        renderGroups();
      });
      $('dp-btnVault').addEventListener('click', openVault);
      $('dp-drawerClose').addEventListener('click', () => { $('dp-drawer').hidden = true; });

      document.addEventListener('keydown', (ev) => {
        if (ev.key === 'Escape' && !$('dp-drawer').hidden) $('dp-drawer').hidden = true;
      });
    }

    /* 默认排除名单 */
    async function loadExcludes() {
      let data;
      try { data = await api('/api/dup/excludes', null, 'GET'); } catch (err) {
        /* 排除清单拿不到不影响主流程 */
        return;
      }
      defaults = (data && Array.isArray(data.default)) ? data.default : [];
      $('dp-excludes').value = defaults.join('\n');
    }

    let loaded = false;

    function activate() {
      if (!loaded) {
        loaded = true;
        loadExcludes();
      }
      if (!statusTimer) statusTimer = setInterval(poll, 2000);
      poll();
    }

    return { init: bind, activate, deactivate, poll };
  })();

  /* ================================================================ 下载归档
   * 源：tools/DownloadSorter/web
   * 规则配置、试算、执行、撤销、历史
   */
  modules.sort = (() => {
    let cfg = { rules: [], default: '其它', minAgeMinutes: 10, watch: '' };
    let plan = null;
    const picked = new Set();
    let lastRun = null;
    let statusTimer = null;

    /* -------------------------------------------------------------- 规则 */

    function renderRules() {
      const box = $('ds-rules');
      box.innerHTML = '';

      const rules = Array.isArray(cfg.rules) ? cfg.rules : [];
      rules.forEach((rule, index) => {
        const node = el('div', 'rule');

        const top = el('div', 'rule-top');
        const name = document.createElement('input');
        name.className = 'rule-name';
        name.value = rule.name;
        name.addEventListener('input', () => { rule.name = name.value; });

        const ops = el('div', 'rule-ops');
        const up = el('button', null, '↑');
        up.title = '上移（更先生效）';
        up.disabled = index === 0;
        up.addEventListener('click', () => {
          if (index === 0) return;
          const list = cfg.rules;
          [list[index - 1], list[index]] = [list[index], list[index - 1]];
          renderRules();
        });
        const down = el('button', null, '↓');
        down.disabled = index === rules.length - 1;
        down.addEventListener('click', () => {
          if (index === rules.length - 1) return;
          const list = cfg.rules;
          [list[index + 1], list[index]] = [list[index], list[index + 1]];
          renderRules();
        });
        const del = el('button', 'del', '✕');
        del.addEventListener('click', () => {
          cfg.rules.splice(index, 1);
          renderRules();
        });
        ops.append(up, down, del);
        top.append(name, ops);

        const ext = document.createElement('input');
        ext.className = 'rule-ext';
        ext.value = (rule.ext || []).join(', ');
        ext.placeholder = '.exe, .msi';
        ext.addEventListener('input', () => {
          rule.ext = ext.value.split(/[,\s]+/).map((e) => e.trim()).filter(Boolean);
        });

        const to = el('div', 'rule-to');
        to.append(el('span', null, '→'));
        const toInput = document.createElement('input');
        toInput.value = rule.to;
        toInput.placeholder = '软件/安装包';
        toInput.addEventListener('input', () => { rule.to = toInput.value; });
        to.append(toInput);

        node.append(top, ext, to);
        box.append(node);
      });
    }

    async function saveConfig() {
      try {
        const saved = await api('/api/sort/config', {
          watch: $('ds-watch').value.trim(),
          default: $('ds-defaultDir').value.trim(),
          minAgeMinutes: Number($('ds-minAge').value) || 0,
          rules: Array.isArray(cfg.rules) ? cfg.rules : [],
        });
        if (saved && typeof saved === 'object') cfg = saved;
        if (!Array.isArray(cfg.rules)) cfg.rules = [];
        $('ds-watch').value = cfg.watch || '';
        $('ds-defaultDir').value = cfg.default || '其它';
        $('ds-minAge').value = cfg.minAgeMinutes || 0;
        renderRules();
        toast('设置已保存', 'ok');
      } catch (err) {
        toast(err.message, 'err');
      }
    }

    /* -------------------------------------------------------------- 预览 */

    async function doPlan() {
      $('ds-btnPlan').disabled = true;
      try {
        plan = await api('/api/sort/plan', null, 'POST');
      } catch (err) {
        toast(err.message, 'err');
        $('ds-btnPlan').disabled = false;
        return;
      }
      const items = plan && Array.isArray(plan.items) ? plan.items : [];
      picked = new Set(items.filter((i) => i.status === 'ready').map((i) => i.src));
      renderPlan();
      const summary = (plan && plan.summary) || {};
      toast(`扫到 ${summary.total || 0} 个文件，可归档 ${summary.ready || 0} 个`, 'ok');
      $('ds-btnPlan').disabled = false;
    }

    function renderPlan() {
      const rows = $('ds-rows');
      rows.innerHTML = '';
      if (!plan) return;

      const summary = plan.summary || {};
      const sum = $('ds-sum');
      sum.innerHTML = `可归档 <b>${summary.ready || 0}</b> 个 · <b>${fmtBytes(summary.readyBytes || 0)}</b>`
        + (summary.skipped ? ` · 跳过 ${summary.skipped} 个` : '');

      const notice = $('ds-notice');
      if (summary.skipped) {
        notice.hidden = false;
        notice.textContent = `有 ${summary.skipped} 个文件没纳入：正在下载、刚落地不久，或者状态不稳定。它们会在下次预览时重新判断。`;
      } else {
        notice.hidden = true;
      }

      const items = Array.isArray(plan.items) ? plan.items : [];
      if (!items.length) {
        rows.append(el('div', 'empty-rows', '下载目录是空的，或者都已经归档好了'));
        $('ds-btnApply').disabled = true;
        return;
      }

      items.forEach((item) => {
        const row = el('div', 'trow');
        const ready = item.status === 'ready';
        if (!ready) row.classList.add('is-skip');
        if (picked.has(item.src)) row.classList.add('is-picked');

        const box = document.createElement('input');
        box.type = 'checkbox';
        box.checked = picked.has(item.src);
        box.disabled = !ready;
        box.addEventListener('change', () => {
          if (box.checked) picked.add(item.src);
          else picked.delete(item.src);
          row.classList.toggle('is-picked', box.checked);
          updateBar();
          syncPickAll();
        });

        const nameCell = el('div');
        nameCell.append(el('div', 'fname', item.name));
        if (item.note) nameCell.append(el('div', 'fnote', item.note));
        nameCell.querySelector('.fname').title = item.src;

        const dest = el('div', 'c-dest', item.target);
        dest.title = item.dest;

        row.append(
          box,
          nameCell,
          el('div', 'c-size', fmtBytes(item.size || 0)),
          el('div', 'c-time', fmtTimeShort(item.modified)),
          el('span', 'c-rule', item.ruleName),
          dest
        );
        rows.append(row);
      });

      updateBar();
      syncPickAll();
    }

    function updateBar() {
      const items = plan && Array.isArray(plan.items) ? plan.items : [];
      const ready = items.filter((i) => i.status === 'ready' && picked.has(i.src));
      const bytes = ready.reduce((sum, i) => sum + (i.size || 0), 0);
      const btn = $('ds-btnApply');
      btn.disabled = !ready.length;
      setText(btn, ready.length ? `开始归档（${ready.length}）` : '开始归档');
      setText($('ds-statChip'), ready.length ? `已选 ${ready.length} · ${fmtBytes(bytes)}` : '未选择');
    }

    function syncPickAll() {
      if (!plan) return;
      const items = Array.isArray(plan.items) ? plan.items : [];
      const ready = items.filter((i) => i.status === 'ready');
      const box = $('ds-pickAll');
      box.checked = ready.length > 0 && ready.every((i) => picked.has(i.src));
      box.indeterminate = ready.some((i) => picked.has(i.src)) && !box.checked;
    }

    /* -------------------------------------------------------------- 执行 */

    function openConfirm() {
      const items = plan && Array.isArray(plan.items) ? plan.items : [];
      const ready = items.filter((i) => i.status === 'ready' && picked.has(i.src));
      if (!ready.length) return;
      setText($('ds-cCount'), ready.length);
      setText($('ds-cSize'), fmtBytes(ready.reduce((s, i) => s + (i.size || 0), 0)));
      $('ds-cAgree').checked = false;
      $('ds-cOk').disabled = true;
      $('ds-confirm').hidden = false;
    }

    async function doApply() {
      const items = plan && Array.isArray(plan.items) ? plan.items : [];
      const paths = items.filter((i) => i.status === 'ready' && picked.has(i.src)).map((i) => i.src);
      $('ds-cOk').disabled = true;
      try {
        const data = await api('/api/sort/apply', { paths, confirm: true });
        $('ds-confirm').hidden = true;
        lastRun = data.run;
        showReport(data);
        await refreshRuns();
        await doPlan();
      } catch (err) {
        $('ds-cOk').disabled = false;
        toast(err.message, 'err');
      }
    }

    function showReport(data) {
      const s = (data && data.summary) || {};
      setText($('ds-rMoved'), s.moved || 0);
      setText($('ds-rBytes'), fmtBytes(s.bytes || 0));
      setText($('ds-rFailed'), s.failed || 0);

      const rows = data && Array.isArray(data.results) ? data.results : [];
      const failed = rows.filter((r) => !r.ok);
      $('ds-rErrors').hidden = !failed.length;
      const list = $('ds-rErrorList');
      list.innerHTML = '';
      failed.slice(0, 60).forEach((item) => {
        const node = el('div', 'err-item');
        node.append(el('code', null, item.src), el('span', null, item.error));
        list.appendChild(node);
      });

      $('ds-rUndo').hidden = !data.run;
      setText($('ds-rHint'), data.run
        ? '可以在左侧「最近归档」里撤销这次操作，文件会搬回下载目录。'
        : '没有文件被移动。');
      $('ds-report').hidden = false;
    }

    async function undoRun(runId, fromModal) {
      if (!confirm('把这些文件搬回下载目录？')) return;
      try {
        const data = await api('/api/sort/undo', { runId, run: runId });
        if (fromModal) $('ds-report').hidden = true;
        showUndoReport(data);
        await refreshRuns();
        await doPlan();
      } catch (err) {
        toast(err.message, 'err');
      }
    }

    function showUndoReport(data) {
      const d = data || {};
      setText($('ds-uSummary'), `本次已恢复 ${d.restored || 0} 个，之前已恢复 ${d.alreadyRestored || 0} 个，待恢复 ${d.remaining || 0} 个。`
        + (d.warning || ''));
      const list = $('ds-uItems');
      clearNode(list);
      const rows = Array.isArray(d.results) ? d.results : [];
      rows.forEach((item) => {
        const row = el('div', 'err-item');
        row.append(el('code', null, item.original));
        if (item.ok) {
          row.append(el('div', 'soft', item.state === 'already-restored' ? '之前已恢复' : '本次已恢复'));
        } else {
          row.append(el('span', null, `待恢复 · ${item.error}`), el('code', null, item.archived));
        }
        list.appendChild(row);
      });
      $('ds-undoReport').hidden = false;
      $('ds-uDone').focus();
    }

    /* -------------------------------------------------------------- 历史 */

    async function refreshRuns() {
      let runs;
      try { runs = await api('/api/sort/history', null, 'GET'); } catch (err) { return; }
      const list = Array.isArray(runs) ? runs : [];
      const box = $('ds-runs');
      box.innerHTML = '';
      if (!list.length) {
        box.append(el('p', 'soft', '还没有归档记录'));
        return;
      }
      list.forEach((run) => {
        const node = el('div', 'run');
        const main = el('div', 'run-main');
        const status = run.undone ? ' · 已撤销' : run.restoredCount ? ` · 已恢复 ${run.restoredCount}/${run.moved}` : '';
        main.append(
          el('div', 'run-at', run.at),
          el('div', 'run-sub', `${run.moved} 个 · ${fmtBytes(run.bytes || 0)}${status}`)
        );
        const btn = el('button', null, run.undone ? '已撤销' : run.restoredCount ? '继续撤销' : '撤销');
        btn.disabled = !!run.undone;
        btn.addEventListener('click', () => undoRun(run.id, false));
        node.append(main, btn);
        box.append(node);
      });
    }

    /* -------------------------------------------------------------- 轮询 */

    async function poll() {
      let status;
      try { status = await api('/api/status', null, 'GET'); } catch (err) { return; }
      if (!status || typeof status !== 'object') return;
      const mod = (status.modules && status.modules.sort) || {};
      if (mod.watch && !$('ds-watch').value) $('ds-watch').value = mod.watch;
      if (mod.watch) {
        $('ds-watch').placeholder = mod.watch;
      }
      await refreshRuns();
    }

    function deactivate() {
      if (statusTimer) { clearInterval(statusTimer); statusTimer = null; }
    }

    /* -------------------------------------------------------------- 绑定 */

    function bind() {
      $('ds-btnPlan').addEventListener('click', doPlan);
      $('ds-btnApply').addEventListener('click', openConfirm);
      $('ds-btnAddRule').addEventListener('click', () => {
        cfg.rules.push({ id: `r${Date.now()}`, name: '新规则', ext: [], to: '未分类' });
        renderRules();
      });
      $('ds-btnSaveCfg').addEventListener('click', saveConfig);
      $('ds-btnPick').addEventListener('click', async () => {
        try {
          const data = await api('/api/pick-folder', {});
          if (data && data.path) $('ds-watch').value = data.path;
        } catch (err) { toast(err.message, 'err'); }
      });

      $('ds-pickAll').addEventListener('change', (ev) => {
        if (!plan) return;
        const items = Array.isArray(plan.items) ? plan.items : [];
        const ready = items.filter((i) => i.status === 'ready');
        if (ev.target.checked) ready.forEach((i) => picked.add(i.src));
        else ready.forEach((i) => picked.delete(i.src));
        renderPlan();
      });

      $('ds-cClose').addEventListener('click', () => { $('ds-confirm').hidden = true; });
      $('ds-cCancel').addEventListener('click', () => { $('ds-confirm').hidden = true; });
      $('ds-cAgree').addEventListener('change', () => { $('ds-cOk').disabled = !$('ds-cAgree').checked; });
      $('ds-cOk').addEventListener('click', doApply);

      $('ds-rClose').addEventListener('click', () => { $('ds-report').hidden = true; });
      $('ds-rDone').addEventListener('click', () => { $('ds-report').hidden = true; });
      $('ds-rUndo').addEventListener('click', () => { if (lastRun) undoRun(lastRun.id, true); });
      for (const id of ['ds-uClose', 'ds-uDone']) {
        $(id).addEventListener('click', () => { $('ds-undoReport').hidden = true; });
      }

      document.addEventListener('keydown', (ev) => {
        if (ev.key !== 'Escape') return;
        if (!$('ds-confirm').hidden) $('ds-confirm').hidden = true;
        else if (!$('ds-report').hidden) $('ds-report').hidden = true;
        else if (!$('ds-undoReport').hidden) $('ds-undoReport').hidden = true;
      });
    }

    let loaded = false;

    function activate() {
      if (!loaded) {
        loaded = true;
        loadConfig();
      }
      if (!statusTimer) statusTimer = setInterval(poll, 2000);
      poll();
    }

    async function loadConfig() {
      try {
        const data = await api('/api/sort/config', null, 'GET');
        if (data && typeof data === 'object') cfg = data;
        if (!Array.isArray(cfg.rules)) cfg.rules = [];
        $('ds-watch').value = cfg.watch || '';
        $('ds-defaultDir').value = cfg.default || '其它';
        $('ds-minAge').value = cfg.minAgeMinutes || 0;
        renderRules();
        await refreshRuns();
        if (location.hash === '#plan') await doPlan();
      } catch (err) {
        toast(err.message, 'err');
      }
    }

    return { init: bind, activate, deactivate, poll };
  })();

  /* ---------------------------------------------------------------- 启动 */

  function init() {
    modules.map.init();
    modules.sweep.init();
    modules.dup.init();
    modules.sort.init();

    document.querySelectorAll('#tabbar .tabbtn').forEach((btn) => {
      btn.addEventListener('click', () => nav.go(btn.dataset.tab));
    });

    /* 深链：#scan=<目录> 直接去清扫，#plan 直接去归档预览。 */
    const deep = location.hash.match(/^#scan=(.+)$/);
    if (deep) {
      let target = '';
      try { target = decodeURIComponent(deep[1]); } catch (e) { target = deep[1]; }
      try { history.replaceState(null, '', location.pathname); } catch (e) { /* 无所谓 */ }
      nav.go('sweep');
      if (target) modules.sweep.checkClean(target);
      return;
    }
    if (location.hash === '#plan') {
      nav.go('sort');
      return;
    }

    nav.go(nav.order[0]);
  }

  return { modules, nav, init };
})();

/* ---------------------------------------------------------------- 启动 */

async function boot() {
  window.DiskMate.init();
}

boot();
