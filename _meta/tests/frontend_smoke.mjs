/* 前端冒烟测试：把 webkit.js 与 app.js 真的加载一遍，看会不会炸。
 *
 * 为什么需要它：
 *   两个经典脚本里都写 `const $ = ...`，第二个会直接抛
 *   "Identifier has already been declared"——页面当场白屏，
 *   而且**控制台里可能什么都看不到**（脚本在解析阶段就挂了）。
 *   光靠「页面能打开」发现不了这个，得真的把脚本跑起来。
 *
 * 用法：
 *   node _meta/tests/frontend_smoke.mjs            测全部
 *   node _meta/tests/frontend_smoke.mjs DiskMate  只测一个
 */

import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');

/* ---------------------------------------------------------------- DOM 桩 */

function makeDom(state) {
  /* canvas 桩：SpaceMap 用它画树形图 */
  const ctx2d = new Proxy({}, {
    get(target, prop) {
      if (prop === 'measureText') return () => ({ width: 10 });
      if (prop === 'canvas') return makeEl('canvas');
      if (prop in target) return target[prop];
      if (typeof prop === 'string' && /^(fill|stroke|begin|end|close|move|line|arc|rect|clear|save|restore|translate|scale|rotate|set|draw|clip|quadratic|bezier)/.test(prop)) {
        return () => {};
      }
      return undefined;
    },
    set(target, prop, value) { target[prop] = value; return true; },
  });

  const el = (tag = 'div') => ({
    tagName: String(tag).toUpperCase(),
    className: '', id: '', textContent: '', innerHTML: '', value: '',
    hidden: false, checked: false, disabled: false, title: '', placeholder: '',
    href: '', src: '', type: 'text', name: '', download: '',
    dataset: {}, style: {}, files: [], width: 800, height: 600,
    getContext: () => ctx2d,
    classList: {
      _set: new Set(),
      add(...names) { names.forEach((n) => this._set.add(n)); },
      remove(...names) { names.forEach((n) => this._set.delete(n)); },
      toggle(name, force) {
        const on = force === undefined ? !this._set.has(name) : !!force;
        if (on) this._set.add(name); else this._set.delete(name);
        return on;
      },
      contains(name) { return this._set.has(name); },
    },
    addEventListener(type, fn) { state.listeners.push({ type, fn, el: this }); },
    removeEventListener() {},
    appendChild(child) { state.nodes.push(child); return child; },
    append(...children) { state.nodes.push(...children); },
    remove() {},
    removeChild() {},
    querySelector() { return makeEl(); },
    querySelectorAll() { return []; },
    setAttribute(name, value) { this[name] = value; },
    getAttribute(name) { return this[name] ?? null; },
    removeAttribute(name) { delete this[name]; },
    hasAttribute(name) { return this[name] !== undefined && this[name] !== null; },
    focus() {}, blur() {}, click() {},
    getBoundingClientRect() { return { x: 0, y: 0, width: 0, height: 0, top: 0, left: 0 }; },
    scrollIntoView() {},
    closest() { return null; },
    contains() { return false; },
  });

  const makeEl = el;

  const byId = new Map();
  const metas = {
    'meta[name="app-token"]': { content: 'TEST-TOKEN' },
    'meta[name="app-base"]': { content: 'http://127.0.0.1:1' },
    'meta[name="app-name"]': { content: '测试工具' },
  };

  const document = {
    title: '',
    hidden: false,
    body: makeEl('body'),
    documentElement: makeEl('html'),
    createElement: makeEl,
    createDocumentFragment: makeEl,
    getElementById(id) {
      if (!byId.has(id)) byId.set(id, makeEl());
      return byId.get(id);
    },
    querySelector(sel) {
      if (metas[sel]) return metas[sel];
      if (sel === 'canvas' || sel.endsWith('canvas')) {
        const node = makeEl('canvas');
        node.getContext = () => ctx2d;
        node.width = 800;
        node.height = 600;
        return node;
      }
      return makeEl();
    },
    querySelectorAll() { return []; },
    addEventListener(type, fn) { state.listeners.push({ type, fn }); },
    removeEventListener() {},
  };

  return { document, byId, makeEl };
}

/* -------------------------------------------------------------- 跑一个前端 */

/* async 的 boot() 出错不会同步抛出来——它变成一个没人接的 rejected promise。
   ���里把这类错误也收进来，不然「加载成功」是假的。 */
const asyncErrors = [];
process.on('unhandledRejection', (err) => { asyncErrors.push(err); });

async function run(target, label) {
  asyncErrors.length = 0;
  const state = { listeners: [], nodes: [], errors: [] };  const { document, byId, makeEl } = makeDom(state);

  const timers = [];
  const sandbox = {
    console,
    document,
    navigator: { clipboard: { writeText: async () => {} } },
    location: { origin: 'http://127.0.0.1:1', hash: '', href: 'http://127.0.0.1:1/' },
    localStorage: {
      store: {},
      getItem(k) { return this.store[k] ?? null; },
      setItem(k, v) { this.store[k] = String(v); },
      removeItem(k) { delete this.store[k]; },
    },
    fetch: async () => ({
      ok: true, status: 200,
      json: async () => ({ ok: true, data: {} }),
      blob: async () => ({}),
      text: async () => '',
    }),
    setTimeout: (fn, ms) => { timers.push(fn); return timers.length; },
    clearTimeout: () => {},
    setInterval: (fn, ms) => { timers.push(fn); return timers.length; },
    clearInterval: () => {},
    requestAnimationFrame: (fn) => { timers.push(fn); return timers.length; },
    cancelAnimationFrame: () => {},
    confirm: () => true,
    alert: () => {},
    Blob: class {},
    ResizeObserver: class {
      constructor(cb) { this.cb = cb; }
      observe() {}
      unobserve() {}
      disconnect() {}
    },
    IntersectionObserver: class {
      constructor(cb) { this.cb = cb; }
      observe() {}
      unobserve() {}
      disconnect() {}
    },
    URL: { createObjectURL: () => 'blob:x', revokeObjectURL: () => {} },
    matchMedia: () => ({ matches: false, addEventListener: () => {}, removeEventListener: () => {} }),
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => true,
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;

  const ctx = vm.createContext(sandbox);

  const load = (file) => {
    const full = path.join(target, file);
    if (!fs.existsSync(full)) throw new Error(`缺少文件：${file}`);
    vm.runInContext(fs.readFileSync(full, 'utf8'), ctx, { filename: file });
  };

  try {
    load('webkit.js');
    load('app.js');
  } catch (err) {
    return { ok: false, stage: '加载', error: err, listeners: state.listeners.length };
  }

  // 把排队的定时器跑一遍（boot() 里那些 setTimeout / setInterval）
  let guard = 0;
  while (timers.length && guard < 200) {
    const fn = timers.shift();
    try {
      fn();
    } catch (err) {
      return { ok: false, stage: '定时器', error: err, listeners: state.listeners.length };
    }
    guard += 1;
  }

  // 关键全局必须有。
  // 注意：经典脚本里的 `const $` 落在**全局词法环境**上，不是 globalThis 的属性，
  // 所以不能直接查 ctx['$']，要在脚本环境里问 typeof。
  for (const name of ['el', 'toast', 'api', 'fmtBytes', 'fmtTime', '$']) {
    const kind = vm.runInContext(`typeof ${name}`, ctx);
    if (kind === 'undefined') {
      return { ok: false, stage: '全局', error: new Error(`缺少全局 ${name}`), listeners: state.listeners.length };
    }
  }

  // 异步报错也要算：boot() 是 async 的，它抛错不会同步冒出来。
  // unhandledRejection 要等一拍才报，所以这里先让出一次事件循环。
  await new Promise((resolve) => setImmediate(resolve));
  if (asyncErrors.length) {
    const err = asyncErrors[0];
    return { ok: false, stage: '异步', error: err, listeners: state.listeners.length };
  }

  return { ok: true, stage: '', error: null, listeners: state.listeners.length };
}

/* ------------------------------------------------------------------ 主流程 */

const TARGETS = [
  ['DevDoctor', path.join(ROOT, 'tools', 'DevDoctor', 'web')],
  ['SnippetBox', path.join(ROOT, 'tools', 'SnippetBox', 'web')],
  ['DiskMate', path.join(ROOT, 'tools', 'DiskMate', 'web')],
  ['ZombieSweep', path.join(ROOT, 'tools', 'ZombieSweep', 'web')],
  ['StartupAudit', path.join(ROOT, 'tools', 'StartupAudit', 'web')],
  ['FileUnlock', path.join(ROOT, 'tools', 'FileUnlock', 'web')],
  ['PortLens', path.join(ROOT, 'tools', 'PortLens', 'web')],
  ['控制台', path.join(ROOT, 'web')],
];

const only = process.argv[2];
let failed = 0;
let checked = 0;

for (const [label, target] of TARGETS) {
  if (only && only !== label) continue;
  checked += 1;
  const result = await run(target, label);
  if (result.ok) {
    console.log(`  OK   ${label.padEnd(16)} 加载正常，绑定了 ${result.listeners} 个事件`);
  } else {
    failed += 1;
    console.log(`  FAIL ${label.padEnd(16)} ${result.stage}阶段出错：${result.error.message}`);
    const stack = String(result.error.stack || '').split('\n').slice(1, 4).join('\n');
    if (stack) console.log(`       ${stack.replace(/\n/g, '\n       ')}`);
  }
}

if (failed) {
  console.log(`\n${failed} 个前端加载失败。`);
  process.exit(1);
}
console.log(`\n${checked} 个前端全部加载正常。`);
