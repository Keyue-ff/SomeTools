(function () {
  'use strict';

  var tokenMeta = document.querySelector('meta[name="app-token"]');
  var TOKEN = tokenMeta ? tokenMeta.getAttribute('content') : '';
  var STREAM_LIMIT = 300;
  var MAX_ROWS = 1000;
  var SETTINGS_PREFIX = 'lta.settings.';
  var FILTER_HISTORY_KEY = 'lta.filterHistory';
  var FLOW_SORT_KEY = 'lta.flowSort';
  var MAX_FILTER_HISTORY = 8;
  var PCAP_LIMIT = 32 * 1024 * 1024;
  var SESSION_LIMIT = 64 * 1024 * 1024;
  var SVG_NS = 'http://www.w3.org/2000/svg';

  function $(id) { return document.getElementById(id); }

  var el = {
    // 外壳与导航
    pageTitle: $('page-title'),
    pageEyebrow: $('page-eyebrow'),
    pageDesc: $('page-desc'),
    navItems: document.querySelectorAll('.nav-item'),
    views: document.querySelectorAll('.view'),
    navPacketCount: $('nav-packet-count'),
    navFlowCount: $('nav-flow-count'),
    navCaptureDot: $('nav-capture-dot'),
    navGuardCount: $('nav-guard-count'),
    navVisitorCount: $('nav-visitor-count'),
    sideStatus: $('side-status'),
    sideStatusText: $('side-status-text'),
    sideStatusSub: $('side-status-sub'),
    adminNotice: $('admin-notice'),
    adminNoticeText: $('admin-notice-text'),
    btnElevate: $('btn-elevate'),
    topToggle: $('btn-top-toggle'),
    statusPill: $('status-pill'),
    statusText: $('status-text'),
    themeToggle: $('btn-theme'),
    guideDetected: $('guide-detected'),
    // 概览
    overviewSummary: $('overview-summary'),
    overviewState: $('overview-state'),
    overviewStateText: $('overview-state-text'),
    overviewInterface: $('overview-interface'),
    ovFlows: $('ov-flows'),
    ovSites: $('ov-sites'),
    ovProxy: $('ov-proxy'),
    overviewPackets: $('overview-packets'),
    overviewCategories: $('overview-categories'),
    overviewSites: $('overview-sites'),
    overviewStart: $('btn-overview-start'),
    overviewStop: $('btn-overview-stop'),
    statCaptured: $('stat-captured'),
    statCapturedSub: $('stat-captured-sub'),
    statStored: $('stat-stored'),
    statStoredSub: $('stat-stored-sub'),
    statRate: $('stat-rate'),
    statDropped: $('stat-dropped'),
    statDroppedSub: $('stat-dropped-sub'),
    statBytes: $('stat-bytes'),
    statProtocols: $('stat-protocols'),
    trendChart: $('trend-chart'),
    trendSvg: $('trend-svg'),
    trendTip: $('trend-tip'),
    trendEmpty: $('trend-empty'),
    // 抓包
    modeAuto: $('mode-auto'),
    modeManual: $('mode-manual'),
    autoPanel: $('auto-panel'),
    manualPanel: $('manual-panel'),
    autoSelectedName: $('auto-selected-name'),
    autoSelectedTag: $('auto-selected-tag'),
    autoSelectedReason: $('auto-selected-reason'),
    autoList: $('auto-list'),
    autoRefresh: $('auto-refresh'),
    autoHint: $('auto-hint'),
    iface: $('iface'),
    ifaceHelp: $('iface-help'),
    ifaceKind: $('iface-kind'),
    ifaceGuideName: $('iface-guide-name'),
    ifaceDefaultTag: $('iface-default-tag'),
    ifaceScope: $('iface-scope'),
    ifaceAddress: $('iface-address'),
    ifaceHint: $('iface-hint'),
    ifaceQuick: document.querySelectorAll('.iface-quick-btn'),
    ifaceMulti: $('iface-multi'),
    ifaceMultiList: $('iface-multi-list'),
    ifaceMultiCount: $('iface-multi-count'),
    captureActiveIfaces: $('capture-active-ifaces'),
    bpf: $('bpf'),
    snaplen: $('snaplen'),
    bufferSize: $('buffer-size'),
    promisc: $('promisc'),
    start: $('btn-start'),
    stop: $('btn-stop'),
    refreshIfaces: $('btn-refresh-ifaces'),
    ifaceNote: $('iface-note'),
    captureHint: $('capture-hint'),
    // 数据包
    filter: $('filter'),
    filterApply: $('btn-filter'),
    filterReset: $('btn-reset-filter'),
    filterError: $('filter-error'),
    pause: $('btn-pause'),
    clear: $('btn-clear'),
    csv: $('btn-csv'),
    json: $('btn-json'),
    pcap: $('btn-pcap'),
    importBtn: $('btn-import'),
    snapshotBtn: $('btn-snapshot'),
    importFile: $('import-file-input'),
    importConfirm: $('import-confirm'),
    importName: $('import-file-name'),
    importSize: $('import-file-size'),
    importType: $('import-file-type'),
    importNote: $('import-file-note'),
    importReplace: $('import-replace'),
    importAppend: $('import-append'),
    importCancel: $('import-cancel'),
    emptyImport: $('empty-import'),
    filterChips: document.querySelectorAll('.filter-chip'),
    filterHistory: $('filter-history'),
    densityCompact: $('density-compact'),
    densityComfort: $('density-comfort'),
    ribbonCaptured: $('ribbon-captured'),
    ribbonStored: $('ribbon-stored'),
    ribbonRate: $('ribbon-rate'),
    ribbonEvicted: $('ribbon-evicted'),
    ribbonAppDropped: $('ribbon-app-dropped'),
    bufferHint: $('buffer-hint'),
    captureDropHint: $('capture-drop-hint'),
    tableMeta: $('table-meta'),
    tablePaused: $('table-paused'),
    latestBtn: $('btn-latest'),
    body: $('packet-body'),
    empty: $('empty-state'),
    emptyTitle: $('empty-title'),
    emptyText: $('empty-text'),
    // 分析
    analysisRefresh: $('analysis-refresh'),
    analysisOverview: $('analysis-overview'),
    analysisUpdated: $('analysis-updated'),
    analysisEmpty: $('analysis-empty'),
    analysisBody: $('analysis-body'),
    analysisInsights: $('analysis-insights'),
    analysisBehaviors: $('analysis-behaviors'),
    analysisBehaviorsCount: $('analysis-behaviors-count'),
    analysisCategories: $('analysis-categories'),
    analysisApps: $('analysis-apps'),
    analysisSites: $('analysis-sites'),
    analysisSitesCount: $('analysis-sites-count'),
    analysisNotes: $('analysis-notes'),
    metricFlows: $('metric-flows'),
    metricApps: $('metric-apps'),
    metricSites: $('metric-sites'),
    metricProxy: $('metric-proxy'),
    metricEncrypted: $('metric-encrypted'),
    flowSearch: $('flow-search'),
    flowSort: $('flow-sort'),
    flowCategory: $('flow-category'),
    flowBody: $('flow-body'),
    flowEmpty: $('flow-empty'),
    reassemblyMessages: $('reassembly-messages'),
    reassemblyH2: $('reassembly-h2'),
    reassemblyPending: $('reassembly-pending'),
    reassemblyNote: $('reassembly-note'),
    analysisExport: $('analysis-export'),
    analysisExportButtons: document.querySelectorAll('[data-analysis-export]'),
    // 防护
    guardSummary: $('guard-summary'),
    guardStats: $('guard-stats'),
    guardEnabled: $('guard-enabled'),
    guardDryRun: $('guard-dry-run'),
    guardMode: $('guard-mode'),
    guardRules: $('guard-rules'),
    guardRulesCount: $('guard-rules-count'),
    guardSave: $('guard-save'),
    guardEgressList: $('guard-egress-list'),
    guardEgressInput: $('guard-egress-input'),
    guardEgressAdd: $('guard-egress-add'),
    guardImportProxy: $('guard-import-proxy'),
    guardEnforcers: $('guard-enforcers'),
    guardRollback: $('guard-rollback'),
    guardBlock: $('guard-block'),
    guardBlockIp: $('guard-block-ip'),
    guardBlockNote: $('guard-block-note'),
    guardViolations: $('guard-violations'),
    guardViolationsCount: $('guard-violations-count'),
    guardEmpty: $('guard-empty'),
    // 访客溯源
    visitorsSummary: $('visitors-summary'),
    visitorsMetrics: $('visitors-metrics'),
    visitorsBody: $('visitors-body'),
    visitorsEmpty: $('visitors-empty'),
    visitorsFoot: $('visitors-foot'),
    visitorsSource: $('visitors-source'),
    visitorsRisk: $('visitors-risk'),
    visitorsSort: $('visitors-sort'),
    visitorsLookup: $('visitors-lookup'),
    visitorsLookupAll: $('visitors-lookup-all'),
    clusterCount: $('cluster-count'),
    clusterBody: $('cluster-body'),
    clusterEmpty: $('cluster-empty'),
    clusterFoot: $('cluster-foot'),
    dnsTitle: $('dns-title'),
    dnsCount: $('dns-count'),
    dnsBody: $('dns-body'),
    dnsEmpty: $('dns-empty'),
    dnsFoot: $('dns-foot'),
    attributionConfig: $('attribution-config'),
    attributionQuota: $('attribution-quota'),
    attributionKey: $('attribution-key'),
    attributionSave: $('attribution-save'),
    weblogPath: $('weblog-path'),
    weblogFormat: $('weblog-format'),
    weblogImportBtn: $('weblog-import-btn'),
    weblogResult: $('weblog-result'),
    visitorDrawer: $('visitor-drawer'),
    visitorMask: $('visitor-mask'),
    visitorDrawerTitle: $('visitor-drawer-title'),
    visitorDrawerSub: $('visitor-drawer-sub'),
    visitorDrawerBody: $('visitor-drawer-body'),
    visitorDrawerClose: $('visitor-drawer-close'),
    // 阻断与告警
    hostsCount: $('hosts-count'),
    hostsPath: $('hosts-path'),
    hostsTotal: $('hosts-total'),
    hostsAdmin: $('hosts-admin'),
    hostsDetail: $('hosts-detail'),
    hostsWarning: $('hosts-warning'),
    hostsDomains: $('hosts-domains'),
    hostsAddress: $('hosts-address'),
    hostsNote: $('hosts-note'),
    hostsDryRun: $('hosts-dry-run'),
    hostsBlock: $('hosts-block'),
    hostsUnblock: $('hosts-unblock'),
    hostsClear: $('hosts-clear'),
    hostsBody: $('hosts-body'),
    hostsEmpty: $('hosts-empty'),
    hostsFoot: $('hosts-foot'),
    alertStatsCount: $('alert-stats-count'),
    alertEnabled: $('alert-enabled'),
    alertDedup: $('alert-dedup'),
    alertRuleGuard: $('alert-rule-guard'),
    alertRuleVisitor: $('alert-rule-visitor'),
    alertRuleCluster: $('alert-rule-cluster'),
    alertRuleHosts: $('alert-rule-hosts'),
    alertRuleSystem: $('alert-rule-system'),
    alertChannels: $('alert-channels'),
    alertChannelForm: $('alert-channel-form'),
    alertChannelType: $('alert-channel-type'),
    alertChannelName: $('alert-channel-name'),
    alertChannelUrl: $('alert-channel-url'),
    alertChannelTimeout: $('alert-channel-timeout'),
    alertChannelPath: $('alert-channel-path'),
    alertChannelSubmit: $('alert-channel-submit'),
    alertChannelCancel: $('alert-channel-cancel'),
    alertSave: $('alert-save'),
    alertTest: $('alert-test'),
    alertHint: $('alert-hint'),
    alertHistory: $('alert-history'),
    alertHistoryEmpty: $('alert-history-empty'),
    // 通用
    alert: $('alert'),
    alertText: $('alert-text'),
    alertAction: $('alert-action'),
    alertClose: $('alert-close'),
    quit: $('btn-quit'),
    quitOverlay: $('quit-overlay'),
    quitCloseWindow: $('quit-close-window'),
    drawer: $('drawer'),
    mask: $('drawer-mask'),
    drawerClose: $('drawer-close'),
    detailPrev: $('detail-prev'),
    detailNext: $('detail-next'),
    drawerTitle: $('drawer-title'),
    drawerSubtitle: $('drawer-subtitle'),
    detailSummary: $('detail-summary'),
    detailActions: $('detail-actions'),
    detailCopyButtons: document.querySelectorAll('[data-copy]'),
    detailFlow: $('detail-flow'),
    detailFields: $('detail-fields'),
    detailExtra: $('detail-extra'),
    textPreview: $('text-preview'),
    textPreviewTitle: $('text-preview-title'),
    hex: $('hex'),
    hexNote: $('hex-note')
  };

  var VIEW_META = {
    overview: {
      title: '概览',
      eyebrow: '工作台',
      desc: '实时流量概况与趋势'
    },
    capture: {
      title: '抓包',
      eyebrow: '采集',
      desc: '选择网卡与过滤条件'
    },
    packets: {
      title: '数据包',
      eyebrow: '观察',
      desc: '逐包查看原始字节与字段'
    },
    analysis: {
      title: '自动分析',
      eyebrow: '洞察',
      desc: '应用、服务与流量用途'
    },
    guard: {
      title: '防护',
      eyebrow: '合规',
      desc: '检测并截断绕过代理的出口流量'
    },
    defense: {
      title: '阻断与告警',
      eyebrow: '处置',
      desc: '按域名阻断访问，并把安全事件推送到外部渠道'
    },
    visitors: {
      title: '访客',
      eyebrow: '溯源',
      desc: '谁在访问这台机器'
    }
  };

  var state = {
    afterId: 0,
    filter: '',
    paused: false,
    capturing: false,
    busy: false,
    starting: false,
    storeSize: 0,
    selectedId: null,
    alertKey: '',
    alertDismissed: '',
    interfacesLoaded: false,
    interfaces: [],
    bufferCapacity: 20000,
    bufferPref: '',
    bufferHintShown: false,
    view: 'overview',
    captureMode: 'auto',
    autoInfo: null,
    autoLoading: false,
    autoRenderedStamp: '',
    analysis: null,
    analysisSearch: '',
    analysisCategory: '',
    analysisSort: 'recent',
    analysisExportBusy: false,
    analysisLoading: false,
    analysisLastAt: 0,
    overviewLoading: false,
    overviewLastAt: 0,
    trendLoading: false,
    trendLastAt: 0,
    trendData: null,
    trendResizeTimer: null,
    importing: false,
    pendingImport: null,
    snapshotBusy: false,
    density: 'comfort',
    savedIface: '',
    currentPacket: null,
    drawerTrigger: null,
    settings: {},
    quitting: false,
    guard: null,
    guardLoading: false,
    visitorsLoading: false,
    // 管理员权限状态：非管理员时给提权入口
    elevation: null,
    clustersLoading: false,
    clustersLastAt: 0,
    dnsLoading: false,
    dnsLastAt: 0,
    reassembly: null,
    reassemblyLastAt: 0,
    hosts: null,
    hostsBusy: false,
    alerts: null,
    alertsBusy: false,
    defenseLastAt: 0,
    alertChannels: [],
    alertEditIndex: -1,
    multiIfaces: []
  };

  var alertTimer = null;

  var DETAIL_LABELS = {
    tcp_flags: 'TCP 标志',
    tcp_seq: '序列号',
    tcp_ack: '确认号',
    ip_ttl: 'TTL',
    hop_limit: 'Hop Limit',
    ip_id: 'IP ID',
    ip_fragmented: 'IP 分片',
    vlan: 'VLAN',
    protocol_number: '协议号',
    ethertype: '以太类型',
    malformed: '格式异常',
    dns_qname: 'DNS 名称',
    dns_qtype: 'DNS 类型',
    dns_answers: 'DNS 回答数',
    dns_response: 'DNS 响应',
    http_kind: 'HTTP 类型',
    http_method: 'HTTP 方法',
    http_uri: 'HTTP URI',
    http_host: 'Host',
    http_status: 'HTTP 状态码',
    http_version: 'HTTP 版本',
    tls_version: 'TLS 版本',
    tls_record: 'TLS 记录',
    tls_handshake: 'TLS 握手',
    tls_sni: 'TLS SNI',
    arp_op: 'ARP 操作',
    arp_sender_mac: 'ARP 发送方 MAC',
    arp_sender_ip: 'ARP 发送方 IP',
    arp_target_mac: 'ARP 目标 MAC',
    arp_target_ip: 'ARP 目标 IP',
    icmp_type: 'ICMP 类型',
    icmp_code: 'ICMP 代码',
    icmp_id: 'ICMP 标识',
    icmp_seq: 'ICMP 序号',
    payload_len: '载荷长度',
    proxy_stage: '代理阶段',
    proxy_hint: '代理提示'
  };

  var DIRECTIONS = {
    outbound: '出站',
    inbound: '入站',
    local: '本机',
    unknown: '未知'
  };

  var LINKTYPES = {
    0: '回环 / Null',
    1: '以太网',
    101: '原始 IP',
    113: 'Linux SLL',
    276: 'Linux SLL2'
  };

  // ---------------------------------------------------------------- 工具
  function fmtInt(value) {
    var n = Number(value || 0);
    return n.toLocaleString('en-US');
  }

  function fmtBytes(value) {
    var n = Number(value || 0);
    if (n < 1024) return n.toFixed(0) + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + ' MB';
    return (n / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
  }

  function fmtMillis(value) {
    var n = Number(value || 0);
    if (!n) return '';
    if (n < 1000) return Math.round(n) + ' 毫秒';
    return (n / 1000).toFixed(1) + ' 秒';
  }

  function fmtRate(value) {
    var n = Number(value || 0);
    if (n < 1024) return n.toFixed(0) + ' B/s';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB/s';
    return (n / (1024 * 1024)).toFixed(2) + ' MB/s';
  }

  function fmtTime(value) {
    if (!value) return '—';
    var text = String(value);
    var idx = text.indexOf(' ');
    text = idx >= 0 ? text.slice(idx + 1) : text;
    var dot = text.lastIndexOf('.');
    if (dot > 0) text = text.slice(0, dot);
    return text;
  }

  function toneFor(protocol) {
    var text = String(protocol || '').toLowerCase();
    if (text.indexOf('http') >= 0) return 'http';
    if (text.indexOf('tls') >= 0) return 'tls';
    if (text.indexOf('dns') >= 0) return 'dns';
    if (text.indexOf('socks') >= 0) return 'socks';
    if (text === 'tcp') return 'tcp';
    if (text === 'udp') return 'udp';
    if (text === 'icmp' || text === 'icmpv6') return 'icmp';
    if (text === 'arp' || text === 'rarp') return 'arp';
    return 'other';
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function make(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function categoryBadge(category, label) {
    var badge = make('span', 'category-badge', label || category || '未识别');
    badge.dataset.category = category || 'unknown';
    return badge;
  }

  function percentBar(value, max) {
    return max > 0 ? Math.max(2, Math.min(100, value / max * 100)) : 0;
  }

  function defer(fn) {
    window.setTimeout(fn, 0);
  }

  async function api(path, options) {
    var opts = Object.assign({ method: 'GET' }, options || {});
    opts.headers = Object.assign({ 'X-Auth-Token': TOKEN }, opts.headers || {});
    if (opts.body !== undefined && opts.body !== null && typeof opts.body !== 'string') {
      opts.body = JSON.stringify(opts.body);
      opts.headers['Content-Type'] = 'application/json';
      if (!opts.method || opts.method === 'GET') opts.method = 'POST';
    }
    var resp = await fetch(path, opts);
    var contentType = resp.headers.get('Content-Type') || '';
    var data;
    if (contentType.indexOf('application/json') >= 0) {
      data = await resp.json();
    } else {
      data = await resp.text();
    }
    if (!resp.ok) {
      var message = (data && data.error) ? data.error : ('请求失败（HTTP ' + resp.status + '）');
      var err = new Error(message);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  async function upload(path, body, contentType) {
    // 二进制/原始请求体上传（导入 PCAP、导入会话快照）。
    var resp = await fetch(path, {
      method: 'POST',
      headers: { 'X-Auth-Token': TOKEN, 'Content-Type': contentType },
      body: body
    });
    var data = null;
    try { data = await resp.json(); } catch (e) { data = null; }
    if (!resp.ok) {
      var message = (data && data.error) ? data.error : ('导入失败（HTTP ' + resp.status + '）');
      var err = new Error(message);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  async function copyToClipboard(text) {
    if (!text) return false;
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {
      // 非 https / 权限受限环境下的回退方案
      try {
        var area = document.createElement('textarea');
        area.value = text;
        area.style.position = 'fixed';
        area.style.opacity = '0';
        document.body.appendChild(area);
        area.select();
        var ok = document.execCommand('copy');
        area.remove();
        return ok;
      } catch (e2) {
        return false;
      }
    }
  }

  // ---------------------------------------------------------------- 设置持久化
  function saveSettings() {
    try {
      var payload = {
        filter: el.filter.value.trim(),
        bpf: el.bpf.value.trim(),
        snaplen: el.snaplen.value,
        bufferSize: el.bufferSize.value,
        promisc: el.promisc.checked,
        captureMode: state.captureMode,
        iface: el.iface.value || '',
        density: state.density
      };
      window.localStorage.setItem(SETTINGS_PREFIX + 'ui', JSON.stringify(payload));
    } catch (e) { /* 隐私模式下忽略 */ }
  }

  function loadSettings() {
    try {
      var raw = window.localStorage.getItem(SETTINGS_PREFIX + 'ui');
      if (!raw) return {};
      var data = JSON.parse(raw);
      return (data && typeof data === 'object') ? data : {};
    } catch (e) {
      return {};
    }
  }

  function applySettings(settings) {
    if (!settings) return;
    if (typeof settings.filter === 'string' && settings.filter) el.filter.value = settings.filter;
    if (typeof settings.bpf === 'string' && settings.bpf) el.bpf.value = settings.bpf;
    if (settings.snaplen) el.snaplen.value = String(settings.snaplen);
    // 缓冲条数以服务端容量为准：本地只记录偏好，等 /api/status 回来后再比对提示。
    if (settings.bufferSize) state.bufferPref = String(settings.bufferSize);
    if (typeof settings.promisc === 'boolean') el.promisc.checked = settings.promisc;
    if (settings.captureMode === 'auto' || settings.captureMode === 'manual') {
      syncCaptureMode(settings.captureMode);
    }
    if (settings.density === 'compact' || settings.density === 'comfort') {
      setDensity(settings.density, { persist: false });
    }
    if (typeof settings.iface === 'string' && settings.iface) {
      state.savedIface = settings.iface;
    }
  }

  function loadFilterHistory() {
    try {
      var raw = window.localStorage.getItem(FILTER_HISTORY_KEY);
      var list = raw ? JSON.parse(raw) : [];
      return Array.isArray(list) ? list.filter(function (item) {
        return typeof item === 'string' && item.trim();
      }).slice(0, MAX_FILTER_HISTORY) : [];
    } catch (e) {
      return [];
    }
  }

  function saveFilterHistory(list) {
    try {
      window.localStorage.setItem(FILTER_HISTORY_KEY, JSON.stringify(list.slice(0, MAX_FILTER_HISTORY)));
    } catch (e) { /* 忽略 */ }
  }

  function pushFilterHistory(value) {
    value = (value || '').trim();
    if (!value) return;
    var list = loadFilterHistory();
    list = list.filter(function (item) { return item !== value; });
    list.unshift(value);
    saveFilterHistory(list);
  }

  function loadFlowSort() {
    try {
      var value = window.localStorage.getItem(FLOW_SORT_KEY) || '';
      return flowSortValid(value) ? value : 'recent';
    } catch (e) {
      return 'recent';
    }
  }

  function flowSortValid(value) {
    return value === 'recent' || value === 'bytes' || value === 'packets' || value === 'app';
  }

  function saveFlowSort(value) {
    try {
      window.localStorage.setItem(FLOW_SORT_KEY, value);
    } catch (e) { /* 忽略 */ }
  }

  // ---------------------------------------------------------------- 提示
  // 把后端技术文案映射成用户能直接行动的一句话；原始信息通过 title 保留。
  function friendlyAlertMessage(message) {
    var text = String(message || '');
    var low = text.toLowerCase();
    if (low.indexOf('npcap') >= 0 || low.indexOf('winpcap') >= 0 || low.indexOf('libpcap') >= 0) {
      return '未检测到可用的 Npcap 抓包驱动，请先安装 Npcap 并重启应用。';
    }
    if (text.indexOf('管理员') >= 0 || text.indexOf('权限') >= 0 || low.indexOf('permission') >= 0) {
      return '抓包需要管理员权限，请以管理员身份重启应用后再试。';
    }
    if (low.indexOf('pcapng') >= 0) {
      return '暂不支持 pcapng 格式，请先在 Wireshark 中另存为经典 pcap。';
    }
    return text;
  }

  function guideAction(label, kind) {
    return {
      label: label,
      onClick: function () { openGuideCard(kind); }
    };
  }

  function openGuideCard(kind) {
    // 网卡参考已经合并进「抓包」页的折叠面板
    setView('capture');
    var panel = document.querySelector('.guide-panel');
    if (panel && panel.tagName === 'DETAILS') panel.open = true;
    var target = kind
      ? document.querySelector('.guide-card[data-kind="' + kind + '"]')
      : null;
    if (!target && kind === 'offline') {
      target = document.querySelector('.guide-panel');
    }
    if (target && typeof target.scrollIntoView === 'function') {
      defer(function () { target.scrollIntoView({ behavior: 'smooth', block: 'center' }); });
    }
  }

  // 只有权限 / 驱动类错误才给后续动作，普通错误保持原样。
  function captureNextStep(message) {
    var text = String(message || '');
    var low = text.toLowerCase();
    if (text.indexOf('管理员') >= 0 || text.indexOf('权限') >= 0 ||
        low.indexOf('npcap') >= 0 || low.indexOf('winpcap') >= 0 ||
        low.indexOf('libpcap') >= 0 || low.indexOf('permission') >= 0) {
      // 非管理员时先给提权入口 —— 它比"查看网卡指南"更能真正解决问题
      if (state.elevation && !state.elevation.is_admin) {
        return { label: '以管理员身份重启', onClick: requestElevation };
      }
      return guideAction('查看网卡指南');
    }
    return null;
  }

  function importNextStep(message) {
    var text = String(message || '');
    var low = text.toLowerCase();
    if (low.indexOf('pcapng') >= 0 || text.indexOf('链路层') >= 0 || low.indexOf('linktype') >= 0) {
      return guideAction('查看支持格式', 'offline');
    }
    if (text.indexOf('MB') >= 0 || text.indexOf('过大') >= 0) {
      return guideAction('了解限制', 'offline');
    }
    return null;
  }

  function setAlertAction(action) {
    var hasAction = !!(action && action.label && typeof action.onClick === 'function');
    if (!hasAction) {
      el.alertAction.hidden = true;
      el.alertAction.textContent = '';
      el.alertAction.onclick = null;
      return;
    }
    el.alertAction.textContent = action.label;
    el.alertAction.hidden = false;
    el.alertAction.onclick = function () {
      hideAlert();
      try { action.onClick(); } catch (e) { /* 操作失败时只关闭提示 */ }
    };
  }

  function showAlert(message, kind, key, action) {
    if (!message) return;
    if (key === 'capture-error' &&
        (message === state.alertDismissed ||
         friendlyAlertMessage(message) === state.alertDismissed)) return;
    state.alertKey = key || '';
    el.alert.className = 'alert' + (kind === 'success' ? ' success' : (kind === 'info' ? ' info' : ''));
    el.alertText.textContent = message;
    el.alertText.title = message;
    setAlertAction(action);
    el.alert.hidden = false;
    if (alertTimer) { window.clearTimeout(alertTimer); alertTimer = null; }
    if (kind !== 'error') {
      alertTimer = window.setTimeout(hideAlert, 4600);
    }
  }

  // 错误提示统一入口：文案友好化，原始信息保留在 title 里便于排查。
  function showErrorAlert(message, key, action) {
    var friendly = friendlyAlertMessage(message);
    showAlert(friendly, 'error', key, action);
    el.alertText.title = String(message || friendly);
  }

  function hideAlert() {
    if (alertTimer) { window.clearTimeout(alertTimer); alertTimer = null; }
    state.alertDismissed = el.alertText.textContent;
    el.alert.hidden = true;
    el.alertAction.hidden = true;
    state.alertKey = '';
  }

  function setFilterError(message) {
    el.filterError.textContent = message;
    el.filterError.hidden = false;
    el.filter.classList.add('invalid');
  }

  function clearFilterError() {
    el.filterError.hidden = true;
    el.filterError.textContent = '';
    el.filter.classList.remove('invalid');
  }

  // ---------------------------------------------------------------- 导航
  function viewFromHash() {
    var hash = (window.location.hash || '').replace('#', '');
    return VIEW_META[hash] ? hash : 'overview';
  }

  function updateHash(view) {
    try {
      var target = '#' + view;
      if (window.location.hash === target) return;
      window.history.replaceState(null, '', window.location.pathname + window.location.search + target);
    } catch (e) { /* file:// 等环境忽略 */ }
  }

  function setView(view, options) {
    if (!VIEW_META[view]) view = 'overview';
    state.view = view;
    var i;
    for (i = 0; i < el.navItems.length; i++) {
      var item = el.navItems[i];
      var active = item.getAttribute('data-view') === view;
      item.classList.toggle('is-active', active);
      item.classList.toggle('active', active);
      if (active) item.setAttribute('aria-current', 'page');
      else item.removeAttribute('aria-current');
    }
    for (i = 0; i < el.views.length; i++) {
      el.views[i].hidden = el.views[i].getAttribute('data-view') !== view;
    }
    var meta = VIEW_META[view];
    el.pageTitle.textContent = meta.title;
    el.pageEyebrow.textContent = meta.eyebrow;
    if (el.pageDesc) el.pageDesc.textContent = meta.desc || '';
    document.body.dataset.view = view;
    if (!options || !options.preserveScroll) window.scrollTo(0, 0);
    updateHash(view);

    if (view === 'packets') {
      if (!options || !options.skipReload) {
        reloadLatest().catch(function (err) { showAlert(err.message, 'error', 'view'); });
      }
    } else if (view === 'analysis') {
      if (!state.analysis || Date.now() - state.analysisLastAt > 2500) {
        refreshAnalysis(true);
      } else {
        renderAnalysis(state.analysis);
      }
      refreshReassembly();
    } else if (view === 'overview') {
      refreshOverview();
    } else if (view === 'capture') {
      if (!state.autoInfo && !state.capturing) loadActiveInterface();
    } else if (view === 'guard') {
      refreshGuard().catch(function (err) { showAlert(err.message, 'error', 'guard'); });
    } else if (view === 'defense') {
      refreshHosts();
      refreshAlerts();
    } else if (view === 'visitors') {
      refreshVisitors();
      refreshAttributionConfig();
      refreshClusters();
      refreshDnsHistory();
    }
  }

  // ---------------------------------------------------------------- 状态
  async function refreshStatus() {
    var data = await api('/api/status');
    renderStats(data.stats || {});
    renderCapture(data.capture || {});
    renderElevation(data.elevation || {});
  }

  function renderElevation(elevation) {
    // 抓包、防火墙截断、hosts 域名阻断都要管理员权限。
    // 权限不够时明确说出来，别让人点下去才发现用不了。
    state.elevation = elevation || null;
    var isAdmin = !!elevation.is_admin;
    var canElevate = !!elevation.can_elevate;
    if (isAdmin || !canElevate) {
      el.adminNotice.hidden = true;
      return;
    }
    var features = elevation.admin_only_features || [];
    el.adminNoticeText.textContent = features.length
      ? '当前不是管理员：' + features[0] + '等 ' + features.length + ' 项功能不可用'
      : '当前不是管理员，部分功能不可用';
    el.adminNotice.hidden = false;
  }

  async function requestElevation() {
    if (state.busy) return;
    state.busy = true;
    el.btnElevate.disabled = true;
    try {
      var result = await api('/api/elevate', { body: {} });
      if (result && result.ok) {
        showAlert('已启动管理员实例，这个窗口即将关闭…', 'info', 'elevation');
      } else {
        var detail = (result && result.detail) || '提权失败';
        showAlert(detail, 'error', 'elevation');
        el.btnElevate.disabled = false;
      }
    } catch (err) {
      showAlert(err.message, 'error', 'elevation');
      el.btnElevate.disabled = false;
    } finally {
      state.busy = false;
    }
  }

  function renderCapture(capture) {
    state.capturing = !!capture.running;
    var hasInterface = !!(capture.interface_description || capture.interface);
    var label = capture.interface || capture.interface_description || '默认网卡';
    var liveIfaces = capture.interfaces || [];
    var liveCount = Number(capture.interface_count || liveIfaces.length || 0);

    if (capture.running) {
      el.statusPill.dataset.state = 'live';
      el.statusText.textContent = liveCount > 1
        ? '抓包中 · ' + liveCount + ' 块网卡'
        : '抓包中 · ' + label;
      el.sideStatus.dataset.state = 'live';
      el.sideStatusText.textContent = '抓包中';
      el.sideStatusSub.textContent = (capture.selected_by === 'auto' ? '自动 · ' : '') +
        (liveCount > 1 ? liveCount + ' 块网卡' : label);
      el.navCaptureDot.hidden = false;
    } else if (capture.error) {
      el.statusPill.dataset.state = 'error';
      el.statusText.textContent = '已停止（有错误）';
      el.sideStatus.dataset.state = 'error';
      el.sideStatusText.textContent = '抓包异常';
      el.sideStatusSub.textContent = capture.error;
      el.navCaptureDot.hidden = true;
    } else {
      el.statusPill.dataset.state = 'idle';
      el.statusText.textContent = '未启动';
      el.sideStatus.dataset.state = 'idle';
      el.sideStatusText.textContent = '未启动';
      el.sideStatusSub.textContent = '等待开始抓包';
      el.navCaptureDot.hidden = true;
    }

    el.start.disabled = state.capturing || state.busy;
    el.stop.disabled = !state.capturing || state.busy;
    el.start.textContent = state.starting ? '启动中…' : '开始抓包';
    el.overviewStart.disabled = state.capturing || state.busy;
    el.overviewStop.disabled = !state.capturing || state.busy;
    el.overviewStart.textContent = state.starting ? '启动中…' : '开始抓包';
    el.topToggle.disabled = state.busy;
    el.topToggle.textContent = state.capturing ? '停止抓包' : (state.starting ? '启动中…' : '开始抓包');
    el.topToggle.classList.toggle('primary', !state.capturing);
    el.topToggle.classList.toggle('danger', state.capturing);

    el.modeAuto.disabled = state.capturing || state.busy;
    el.modeManual.disabled = state.capturing || state.busy;
    el.iface.disabled = state.capturing;
    el.bpf.disabled = state.capturing;
    el.promisc.disabled = state.capturing;
    el.snaplen.disabled = state.capturing;
    el.bufferSize.disabled = state.busy;
    el.autoRefresh.disabled = state.capturing || state.autoLoading;
    for (var qi = 0; qi < el.ifaceQuick.length; qi++) {
      el.ifaceQuick[qi].disabled = state.capturing;
    }

    if (capture.running) {
      if (capture.selected_by === 'auto') {
        syncCaptureMode('auto');
        if (capture.auto) {
          var stamp = String(capture.started_at || '') + '|' + capture.auto.name + '|' + capture.auto.reason;
          if (stamp !== state.autoRenderedStamp) {
            state.autoRenderedStamp = stamp;
            state.autoInfo = capture.auto;
            renderAutoSelection(capture.auto, true);
          }
        }
        el.captureHint.textContent = '自动选择 ' + label + (capture.auto ? ' · ' + capture.auto.reason : '');
      } else {
        syncCaptureMode('manual');
        if (capture.interface && el.iface.value !== capture.interface) {
          for (var i = 0; i < el.iface.options.length; i++) {
            if (el.iface.options[i].value === capture.interface) {
              el.iface.value = capture.interface;
              break;
            }
          }
        }
        el.captureHint.textContent = '监听 ' + label + ' · BPF：' + (capture.bpf || '无') +
          ' · snaplen ' + capture.snaplen;
      }
      renderActiveInterfaces(liveIfaces, liveCount);
    } else if (state.captureMode === 'auto') {
      el.captureHint.textContent = '自动模式已就绪';
      renderActiveInterfaces([], 0);
    } else {
      el.captureHint.textContent = '请选择网卡后开始抓包';
      renderActiveInterfaces([], 0);
    }

    // 概览英雄区同步
    if (capture.running) {
      el.overviewState.dataset.state = 'live';
      el.overviewStateText.textContent = '正在抓包';
      el.overviewInterface.textContent = label;
      el.overviewSummary.textContent = '正在监听 ' + label + '，已捕获 ' +
        fmtInt(state.storeSize) + ' 个数据包；流量会自动归类到服务和用途。';
    } else if (capture.error) {
      el.overviewState.dataset.state = 'error';
      el.overviewStateText.textContent = '抓包异常';
      el.overviewInterface.textContent = label;
      el.overviewSummary.textContent = '抓包出现问题：' + capture.error;
    } else {
      el.overviewState.dataset.state = 'idle';
      el.overviewStateText.textContent = '待机';
      el.overviewInterface.textContent = hasInterface ? '上次：' + label : '尚未开始';
      el.overviewSummary.textContent = state.captureMode === 'auto'
        ? '自动模式会采样当前网卡流量，选择最活跃的一块开始抓包。'
        : '手动模式已就绪，请在「抓包」选择网卡后开始。';
    }

    if (capture.error) {
      showErrorAlert(capture.error, 'capture-error', captureNextStep(capture.error));
    } else if (state.alertKey === 'capture-error') {
      hideAlert();
    }
    if (capture.warning) {
      el.ifaceNote.textContent = capture.warning;
    } else if (!state.capturing) {
      el.ifaceNote.textContent = '';
    }

    // 应用层队列丢弃：只在 /api/status 返回该字段时更新，避免手工 renderCapture
    //（只带 running）时把计数清零。这里是页面常驻提示，不走 alert 轮询。
    if (capture.dropped_by_app !== undefined) {
      var appDropped = Number(capture.dropped_by_app || 0);
      el.ribbonAppDropped.textContent = fmtInt(appDropped);
      el.ribbonAppDropped.classList.toggle('warn', appDropped > 0);
      if (appDropped > 0) {
        el.captureDropHint.textContent = '解析队列已满，已丢弃 ' + fmtInt(appDropped) +
          ' 个包；可缩小 BPF 范围或降低速率。';
        el.captureDropHint.title = '队列 ' + fmtInt(capture.queue_depth || 0) + ' / ' +
          fmtInt(capture.queue_capacity || 0) + ' · 回调异常 ' +
          fmtInt(capture.callback_errors || 0) + ' 次';
        el.captureDropHint.hidden = false;
      } else {
        el.captureDropHint.hidden = true;
      }
    }
  }

  // 抓包进行中时把当前同时在抓的网卡列出来。
  function renderActiveInterfaces(list, count) {
    var items = list || [];
    if (!items.length) {
      el.captureActiveIfaces.hidden = true;
      el.captureActiveIfaces.textContent = '';
      return;
    }
    clearNode(el.captureActiveIfaces);
    el.captureActiveIfaces.appendChild(make('span', 'capture-active-label',
      count > 1 ? ('正在同时抓取 ' + count + ' 块网卡：') : '正在抓取：'));
    for (var i = 0; i < items.length; i++) {
      var item = items[i] || {};
      var chip = make('span', 'chip accent');
      chip.appendChild(make('span', '', item.description || item.name || '未知网卡'));
      if (item.name && item.description && item.description !== item.name) {
        chip.appendChild(make('small', 'mono', item.name));
      }
      el.captureActiveIfaces.appendChild(chip);
    }
    el.captureActiveIfaces.appendChild(make('span', 'tiny',
      '同一台设备的流量可能在多块网卡上各出现一次。'));
    el.captureActiveIfaces.hidden = false;
  }

  function syncBufferSelect(capacity) {
    var value = String(capacity);
    var exists = false;
    for (var i = 0; i < el.bufferSize.options.length; i++) {
      if (el.bufferSize.options[i].value === value) { exists = true; break; }
    }
    if (!exists && capacity > 0) {
      var option = document.createElement('option');
      option.value = value;
      option.textContent = fmtInt(capacity);
      el.bufferSize.appendChild(option);
    }
    if (el.bufferSize.value !== value && !state.busy) {
      el.bufferSize.value = value;
    }
  }

  // 服务端容量是唯一事实来源。本地只记偏好，偏好与实际不一致时在控件旁
  // 显示一次性说明（不弹 toast，也不反复刷新）。
  function maybeShowBufferHint() {
    var pref = String(state.bufferPref || '');
    if (!pref || state.bufferHintShown) return;
    if (Number(pref) === Number(state.bufferCapacity)) {
      el.bufferHint.hidden = true;
      return;
    }
    state.bufferHintShown = true;
    el.bufferHint.textContent = '服务端当前 ' + fmtInt(state.bufferCapacity) +
      '，已按实际值显示；调整后立即生效。';
    el.bufferHint.hidden = false;
  }

  function renderStats(stats) {
    el.statCaptured.textContent = fmtInt(stats.total_captured);
    el.statCapturedSub.textContent = stats.total_captured ? '本次会话累计' : '本次会话';
    el.statStored.textContent = fmtInt(stats.stored);
    state.bufferCapacity = Number(stats.capacity || state.bufferCapacity);
    el.statStoredSub.textContent = '上限 ' + fmtInt(state.bufferCapacity);
    el.statRate.textContent = Number(stats.packets_per_second || 0).toFixed(1);
    var evicted = Number(stats.buffer_evictions != null ? stats.buffer_evictions : stats.total_dropped) || 0;
    el.statDropped.textContent = fmtInt(evicted);
    el.statDropped.classList.toggle('warn', evicted > 0);
    el.statDropped.classList.remove('danger');
    el.statDroppedSub.textContent = evicted > 0
      ? '旧历史被覆盖 · 非抓包丢失'
      : '未发生缓冲覆盖';
    el.statBytes.textContent = fmtBytes(stats.bytes_per_second);
    state.storeSize = Number(stats.stored || 0);
    el.navPacketCount.textContent = fmtInt(state.storeSize);
    el.navFlowCount.textContent = fmtInt(stats.flows);
    syncBufferSelect(state.bufferCapacity);
    maybeShowBufferHint();

    el.ribbonCaptured.textContent = fmtInt(stats.total_captured);
    el.ribbonStored.textContent = fmtInt(stats.stored) + ' / ' + fmtInt(state.bufferCapacity);
    el.ribbonRate.textContent = Number(stats.packets_per_second || 0).toFixed(1) + ' /s';
    el.ribbonEvicted.textContent = fmtInt(evicted);

    clearNode(el.statProtocols);
    var counts = stats.protocol_counts || {};
    var keys = Object.keys(counts);
    if (!keys.length) {
      el.statProtocols.appendChild(make('span', 'tiny', '暂无数据'));
      return;
    }
    keys.slice(0, 5).forEach(function (key) {
      var chip = make('span', 'chip');
      chip.appendChild(make('span', '', key));
      chip.appendChild(make('b', '', fmtInt(counts[key])));
      el.statProtocols.appendChild(chip);
    });
  }

  // ---------------------------------------------------------------- 概览
  async function refreshOverview() {
    if (state.overviewLoading) return;
    state.overviewLoading = true;
    try {
      var results = await Promise.all([
        api('/api/packets?latest=1&limit=8').catch(function () { return null; }),
        api('/api/analysis?limit=40').catch(function () { return null; })
      ]);
      if (results[0]) renderOverviewPackets(results[0]);
      if (results[1]) renderOverviewAnalysis(results[1]);
    } finally {
      state.overviewLoading = false;
      state.overviewLastAt = Date.now();
    }
  }

  function renderOverviewPackets(data) {
    clearNode(el.overviewPackets);
    var packets = (data.packets || []).slice(0, 8);
    if (!packets.length) {
      el.overviewPackets.appendChild(make('p', 'mini-empty',
        state.capturing ? '正在等待数据包…' : '开始抓包后，最近的数据包会显示在这里。'));
      return;
    }
    packets.forEach(function (packet) {
      var row = make('button', 'mini-packet');
      row.type = 'button';
      row.title = '查看数据包 #' + packet.id + ' 详情';
      var top = make('span', 'mini-packet-top');
      top.appendChild(make('span', 'mini-time', fmtTime(packet.time)));
      top.appendChild(categoryBadge(packet.category, packet.category_label));
      row.appendChild(top);
      row.appendChild(make('span', 'mini-summary', packet.summary || '（无摘要）'));
      var route = (packet.src || '—') + (packet.src_port ? ':' + packet.src_port : '') +
        ' → ' + (packet.dst || '—') + (packet.dst_port ? ':' + packet.dst_port : '');
      row.appendChild(make('span', 'mini-route', route));
      row.addEventListener('click', function () { openDetail(packet.id); });
      el.overviewPackets.appendChild(row);
    });
  }

  function renderOverviewAnalysis(data) {
    var summary = data.summary || {};
    el.ovFlows.textContent = fmtInt(summary.flows);
    el.ovSites.textContent = fmtInt(summary.sites);
    el.ovProxy.textContent = fmtInt(summary.proxy_flows);

    var categories = (data.categories || []).slice(0, 4);
    clearNode(el.overviewCategories);
    if (!categories.length) {
      el.overviewCategories.appendChild(make('p', 'mini-empty', '暂无类别数据，开始抓包后自动归类。'));
    } else {
      categories.forEach(function (item) {
        var row = make('div', 'mini-category');
        var head = make('div', 'mini-category-head');
        var dot = make('span', 'mini-category-dot');
        dot.dataset.category = item.key;
        head.appendChild(dot);
        head.appendChild(make('span', '', item.label));
        head.appendChild(make('b', '', Number(item.percent).toFixed(1) + '%'));
        var track = make('span', 'mini-track');
        var fill = make('span', 'mini-fill');
        fill.dataset.category = item.key;
        fill.style.width = Math.max(1.5, Number(item.percent)).toFixed(1) + '%';
        track.appendChild(fill);
        row.appendChild(head);
        row.appendChild(track);
        row.addEventListener('click', function () {
          openAnalysisSearch('');
          filterAnalysisFlows({ category: item.key });
        });
        el.overviewCategories.appendChild(row);
      });
    }

    clearNode(el.overviewSites);
    var sites = (data.sites || []).slice(0, 4);
    if (!sites.length) {
      el.overviewSites.appendChild(make('span', 'tiny', '暂无可归组的网站或服务'));
    } else {
      sites.forEach(function (site) {
        var chip = make('button', 'mini-site');
        chip.type = 'button';
        chip.title = '查看 ' + (site.label || '该目标') + ' 的连接';
        chip.appendChild(make('span', '', site.label || '未知目标'));
        chip.appendChild(make('b', '', fmtInt(site.flows) + ' 连接'));
        chip.addEventListener('click', function () { openAnalysisSearch(site.label || ''); });
        el.overviewSites.appendChild(chip);
      });
    }
  }

  function openAnalysisSearch(term) {
    setView('analysis', { skipReload: true });
    state.analysisSearch = term || '';
    el.flowSearch.value = state.analysisSearch;
    renderFlows();
  }

  // ---------------------------------------------------------------- 趋势图
  async function refreshTrend() {
    if (state.trendLoading) return;
    state.trendLoading = true;
    try {
      state.trendData = await api('/api/trend?seconds=60');
      state.trendLastAt = Date.now();
      renderTrend();
    } catch (err) {
      /* 趋势失败不打断页面，下次轮询继续 */
    } finally {
      state.trendLoading = false;
    }
  }

  function renderTrend() {
    var data = state.trendData;
    if (!data || !data.series || !data.series.length) return;
    var series = data.series;
    var hasData = series.some(function (item) { return item.packets > 0 || item.bytes > 0; });
    el.trendEmpty.hidden = hasData;
    el.trendSvg.style.display = hasData ? '' : 'none';
    el.trendSvg.setAttribute('aria-label', trendAriaLabel(hasData ? series : null));
    if (!hasData) return;
    drawTrendSvg(series);
  }

  // 供 role="img" 容器描述当前趋势与峰值（全为数值摘要，不含抓包原文）。
  function trendAriaLabel(series) {
    if (!series || !series.length) return '近 60 秒流量趋势：暂无数据';
    var peakBytes = 0;
    var peakPackets = 0;
    series.forEach(function (item) {
      if (item.bytes > peakBytes) peakBytes = item.bytes;
      if (item.packets > peakPackets) peakPackets = item.packets;
    });
    return '近 60 秒流量趋势：峰值 ' + fmtBytes(peakBytes) + '/s、' +
      fmtInt(peakPackets) + ' 包/秒';
  }

  function drawTrendSvg(series) {
    var host = el.trendSvg;
    var width = Math.max(320, host.clientWidth || 640);
    var height = 156;
    var padLeft = 46;
    var padRight = 40;
    var padTop = 12;
    var padBottom = 20;
    var plotW = width - padLeft - padRight;
    var plotH = height - padTop - padBottom;

    var maxBytes = 0;
    var maxPackets = 0;
    series.forEach(function (item) {
      if (item.bytes > maxBytes) maxBytes = item.bytes;
      if (item.packets > maxPackets) maxPackets = item.packets;
    });
    var bytesScale = maxBytes > 0 ? maxBytes * 1.15 : 1;
    var packetsScale = maxPackets > 0 ? maxPackets * 1.2 : 1;

    function xAt(index) {
      return padLeft + (series.length <= 1 ? 0 : (index / (series.length - 1)) * plotW);
    }
    function yBytes(value) {
      return padTop + plotH - (value / bytesScale) * plotH;
    }
    function yPackets(value) {
      return padTop + plotH - (value / packetsScale) * plotH;
    }
    function pathFor(fn) {
      var d = '';
      series.forEach(function (item, index) {
        d += (index === 0 ? 'M' : 'L') + xAt(index).toFixed(1) + ' ' + fn(item).toFixed(1);
      });
      return d;
    }

    var bytesLine = pathFor(function (item) { return yBytes(item.bytes); });
    var packetsLine = pathFor(function (item) { return yPackets(item.packets); });
    var areaPath = bytesLine +
      'L' + xAt(series.length - 1).toFixed(1) + ' ' + (padTop + plotH).toFixed(1) +
      'L' + padLeft + ' ' + (padTop + plotH).toFixed(1) + 'Z';

    var ticks = [0, 0.5, 1];
    var parts = [];
    // 仅受控内容：以下 SVG 只插入由本地 series 计算出的数值坐标与固定色值，
    // 不拼接 packet.summary、域名等任何抓包文本。容器本身提供 role="img"。
    parts.push('<svg xmlns="' + SVG_NS + '" width="' + width + '" height="' + height + '" viewBox="0 0 ' + width + ' ' + height + '" aria-hidden="true" focusable="false">');
    parts.push('<defs><linearGradient id="trendFill" x1="0" y1="0" x2="0" y2="1">' +
      '<stop offset="0%" stop-color="#2f6fed" stop-opacity="0.28"/>' +
      '<stop offset="100%" stop-color="#2f6fed" stop-opacity="0.02"/></linearGradient></defs>');

    // 网格线与 y 轴刻度（左：字节，右：包）
    ticks.forEach(function (t) {
      var y = padTop + plotH - t * plotH;
      parts.push('<line x1="' + padLeft + '" y1="' + y.toFixed(1) + '" x2="' + (padLeft + plotW) + '" y2="' + y.toFixed(1) +
        '" stroke="#e6ecf5" stroke-width="1" stroke-dasharray="' + (t === 0 ? '' : '3 4') + '"/>');
      parts.push('<text x="' + (padLeft - 6) + '" y="' + (y + 3.5).toFixed(1) +
        '" text-anchor="end" class="t-axis">' + fmtBytes(bytesScale * t) + '/s</text>');
      parts.push('<text x="' + (padLeft + plotW + 6) + '" y="' + (y + 3.5).toFixed(1) +
        '" text-anchor="start" class="t-axis">' + Math.round(packetsScale * t) + 'p</text>');
    });

    // x 轴标签
    [0, Math.floor((series.length - 1) / 2), series.length - 1].forEach(function (index) {
      var label = index === series.length - 1 ? '现在' : '-' + (series.length - 1 - index) + 's';
      parts.push('<text x="' + xAt(index).toFixed(1) + '" y="' + (height - 5) + '" text-anchor="' +
        (index === 0 ? 'start' : (index === series.length - 1 ? 'end' : 'middle')) +
        '" class="t-axis">' + label + '</text>');
    });

    parts.push('<path d="' + areaPath + '" fill="url(#trendFill)"/>');
    parts.push('<path d="' + bytesLine + '" fill="none" stroke="#2f6fed" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>');
    parts.push('<path d="' + packetsLine + '" fill="none" stroke="#12a17a" stroke-width="1.4" stroke-dasharray="4 3" stroke-linejoin="round"/>');

    // 悬停捕获区（每秒一个透明竖条）
    var step = series.length > 1 ? plotW / (series.length - 1) : plotW;
    series.forEach(function (item, index) {
      var x0 = padLeft + (index === 0 ? 0 : index * step - step / 2);
      var x1 = index === series.length - 1 ? padLeft + plotW : padLeft + index * step + step / 2;
      parts.push('<rect x="' + x0.toFixed(1) + '" y="' + padTop + '" width="' + Math.max(1, x1 - x0).toFixed(1) +
        '" height="' + plotH + '" fill="transparent" class="t-hover" data-index="' + index + '"/>');
    });
    parts.push('</svg>');
    // 仅受控内容：字符串全部来自上面的数值坐标与常量。
    host.innerHTML = parts.join('');

    var rects = host.querySelectorAll('.t-hover');
    for (var i = 0; i < rects.length; i++) {
      rects[i].addEventListener('mousemove', function (event) {
        showTrendTip(this.getAttribute('data-index'), event);
      });
      rects[i].addEventListener('mouseleave', hideTrendTip);
    }
  }

  function showTrendTip(indexText, event) {
    var data = state.trendData;
    if (!data || !data.series) return;
    var index = Number(indexText);
    if (index < 0 || index >= data.series.length) return;
    var item = data.series[index];
    var date = new Date(item.t * 1000);
    var hh = String(date.getHours()).padStart(2, '0');
    var mm = String(date.getMinutes()).padStart(2, '0');
    var ss = String(date.getSeconds()).padStart(2, '0');
    el.trendTip.hidden = false;
    // 仅受控内容：时间与数值都经过格式化，不插入抓包文本。
    el.trendTip.innerHTML = '<b>' + hh + ':' + mm + ':' + ss + '</b>' +
      '<span>' + fmtBytes(item.bytes) + '/s · ' + fmtInt(item.packets) + ' 包</span>';
    var box = el.trendChart.getBoundingClientRect();
    var tipW = el.trendTip.offsetWidth || 150;
    var left = event.clientX - box.left + 12;
    if (left + tipW > box.width) left = Math.max(4, box.width - tipW - 8);
    el.trendTip.style.left = left + 'px';
    el.trendTip.style.top = Math.max(4, event.clientY - box.top - 34) + 'px';
  }

  function hideTrendTip() {
    el.trendTip.hidden = true;
  }

  function scheduleTrendResize() {
    if (state.trendResizeTimer) return;
    state.trendResizeTimer = window.setTimeout(function () {
      state.trendResizeTimer = null;
      if (state.trendData) drawTrendSvg(state.trendData.series);
    }, 180);
  }

  // ---------------------------------------------------------------- 自动分析
  async function refreshAnalysis(force) {
    if (state.analysisLoading) return;
    state.analysisLoading = true;
    el.analysisRefresh.disabled = true;
    el.analysisRefresh.textContent = '分析中…';
    try {
      var data = await api('/api/analysis?limit=300');
      state.analysis = data;
      state.analysisLastAt = Date.now();
      renderAnalysis(data);
    } catch (err) {
      showAlert(err.message, 'error', 'analysis');
      if (!state.analysis) {
        el.analysisOverview.textContent = '分析暂时不可用：' + err.message;
        el.analysisEmpty.hidden = false;
        el.analysisBody.hidden = true;
      }
    } finally {
      state.analysisLoading = false;
      el.analysisRefresh.disabled = false;
      el.analysisRefresh.textContent = '刷新分析';
    }
  }

  function renderAnalysis(data) {
    var summary = data.summary || {};
    var flows = Number(summary.flows || 0);
    el.metricFlows.textContent = fmtInt(flows);
    el.metricApps.textContent = fmtInt(summary.apps);
    el.metricSites.textContent = fmtInt(summary.sites);
    el.metricProxy.textContent = fmtInt(summary.proxy_flows);
    el.metricEncrypted.textContent = fmtInt(summary.encrypted_flows);
    el.analysisUpdated.textContent = data.generated_at ? ('更新于 ' + fmtTime(data.generated_at)) : '尚未生成分析';
    renderBehaviors(data.behaviors || []);

    if (!flows) {
      el.analysisOverview.textContent = '开始抓包后，这里会自动按应用、网站和流量用途整理连接。';
      el.analysisEmpty.hidden = false;
      el.analysisBody.hidden = true;
      renderFlowCategoryOptions([]);
      return;
    }

    el.analysisOverview.textContent =
      '已分析 ' + fmtInt(flows) + ' 条连接，覆盖 ' + fmtInt(summary.apps) + ' 个应用、' +
      fmtInt(summary.sites) + ' 个网站或服务；' + fmtInt(summary.active_flows) + ' 条连接最近仍有活动。';
    el.analysisEmpty.hidden = true;
    el.analysisBody.hidden = false;
    renderInsights(data.insights || []);
    renderCategoryList(data.categories || []);
    renderAppList(data.apps || []);
    renderSiteGroups(data.sites || []);
    renderAnalysisNotes(data.notes || []);
    renderFlowCategoryOptions(data.categories || []);
    renderFlows();
  }

  // ---------------------------------------------------------------- 流重组
  // 只在「分析」视图可见时请求：/api/reassembly 不参与全站轮询。
  async function refreshReassembly() {
    if (state.view !== 'analysis') return;
    try {
      var data = await api('/api/reassembly');
      state.reassembly = data;
      renderReassembly(data);
    } catch (err) {
      /* 读取失败时保留上一次内容 */
    }
  }

  function renderReassembly(data) {
    if (!data) return;
    el.reassemblyMessages.textContent = fmtInt(data.messages || 0);
    el.reassemblyH2.textContent = fmtInt(data.h2_connections || 0);
    el.reassemblyPending.textContent = fmtInt(data.pending_requests || 0);
    var note = 'HTTPS 上的 HTTP/2 请求头在加密里看不到，只能确认协商了 h2，拿不到具体路径。';
    if (Number(data.dropped || 0) > 0) {
      note += '本次有 ' + fmtInt(data.dropped) + ' 条连接因超出重组上限被丢弃。';
    }
    el.reassemblyNote.textContent = note;
  }

  var BEHAVIOR_STATUS_LABELS = {
    active: '进行中',
    recent: '最近',
    seen: '本次出现',
    idle: '未观察到'
  };
  var BEHAVIOR_STATUS_ORDER = { active: 0, recent: 1, seen: 2, idle: 3 };

  function behaviorTime(ts) {
    var number = Number(ts || 0);
    if (!number) return '—';
    var date = new Date(number * 1000);
    if (isNaN(date.getTime())) return '—';
    return date.toLocaleTimeString('zh-CN', { hour12: false });
  }

  function sortBehaviors(items) {
    return items.slice().sort(function (a, b) {
      var left = BEHAVIOR_STATUS_ORDER[a.status];
      var right = BEHAVIOR_STATUS_ORDER[b.status];
      if (left === undefined) left = 9;
      if (right === undefined) right = 9;
      if (left !== right) return left - right;
      return Number(b.bytes || 0) - Number(a.bytes || 0);
    });
  }

  function behaviorChips(label, values, className) {
    var row = make('div', 'behavior-chip-row');
    row.appendChild(make('span', 'behavior-chip-label', label));
    var list = make('span', 'behavior-chips');
    values.forEach(function (value) {
      list.appendChild(make('span', 'behavior-chip ' + className, value));
    });
    row.appendChild(list);
    return row;
  }

  function buildBehaviorCard(item) {
    var status = BEHAVIOR_STATUS_LABELS[item.status] ? item.status : 'idle';
    var hit = Number(item.flows || 0) > 0;
    var card = make('button', 'behavior-card' + (hit ? '' : ' is-idle'));
    card.type = 'button';
    card.dataset.behaviorId = item.id || '';
    if (!hit) {
      card.disabled = true;
    }

    var head = make('div', 'behavior-card-head');
    var titleWrap = make('div', 'behavior-title-wrap');
    titleWrap.appendChild(make('span', 'behavior-label', item.label || item.id || '未知行为'));
    titleWrap.appendChild(make('span', 'behavior-desc', item.description || ''));
    head.appendChild(titleWrap);
    head.appendChild(make('span', 'behavior-status ' + status, BEHAVIOR_STATUS_LABELS[status]));
    card.appendChild(head);

    if (!hit) {
      card.appendChild(make('p', 'behavior-idle-text', '本次会话未观察到'));
      card.setAttribute('aria-label', (item.label || '行为') + '，本次会话未观察到');
      return card;
    }

    var meta = make('div', 'behavior-meta');
    var traffic = make('span', 'behavior-traffic');
    traffic.appendChild(make('strong', '', fmtBytes(item.bytes)));
    traffic.appendChild(make('span', '', ' · ' + fmtInt(item.flows) + ' 条连接'));
    meta.appendChild(traffic);
    if (item.confidence) {
      meta.appendChild(make('span', 'behavior-confidence ' + item.confidence,
        item.confidence === 'high' ? '高置信度' : '中置信度'));
    }
    card.appendChild(meta);

    if ((item.processes || []).length) {
      card.appendChild(behaviorChips('进程', item.processes, 'process'));
    }
    if ((item.domains || []).length) {
      card.appendChild(behaviorChips('域名', item.domains, 'domain'));
    }

    var foot = make('div', 'behavior-foot');
    foot.appendChild(make('span', '', '首次 ' + behaviorTime(item.first_ts)));
    foot.appendChild(make('span', '', '最近活动 ' + behaviorTime(item.last_ts)));
    card.appendChild(foot);

    card.setAttribute('aria-label',
      (item.label || '行为') + '，' + BEHAVIOR_STATUS_LABELS[status] + '，' +
      fmtInt(item.flows) + ' 条连接，' + fmtBytes(item.bytes) + '，点击查看相关数据包');
    card.addEventListener('click', function () {
      openBehaviorPackets(item);
    });
    return card;
  }

  function renderBehaviors(items) {
    if (!el.analysisBehaviors) return;
    clearNode(el.analysisBehaviors);
    var list = sortBehaviors(items || []);
    var hits = list.filter(function (item) { return Number(item.flows || 0) > 0; }).length;
    if (el.analysisBehaviorsCount) {
      el.analysisBehaviorsCount.textContent = hits + ' 项命中';
    }
    list.forEach(function (item) {
      el.analysisBehaviors.appendChild(buildBehaviorCard(item));
    });
  }

  function openBehaviorPackets(item) {
    if (!item || !Number(item.flows || 0)) return;
    var domain = (item.domains || [])[0] || '';
    var process = (item.processes || [])[0] || '';
    var term = domain ? ('domain:' + domain) : (process ? ('process:' + process) : '');
    if (!term) return;

    state.analysisSearch = domain || process;
    state.analysisCategory = '';
    if (el.flowSearch) el.flowSearch.value = state.analysisSearch;
    if (el.flowCategory) el.flowCategory.value = '';
    renderFlows();

    if (el.filter) el.filter.value = term;
    setView('packets', { skipReload: true });
    applyFilter();
  }

  function renderInsights(insights) {
    clearNode(el.analysisInsights);
    insights.forEach(function (text, index) {
      var item = make('div', 'insight-item');
      item.appendChild(make('span', 'insight-index', String(index + 1).padStart(2, '0')));
      item.appendChild(make('p', '', text));
      el.analysisInsights.appendChild(item);
    });
    el.analysisInsights.hidden = insights.length === 0;
  }

  function renderCategoryList(categories) {
    clearNode(el.analysisCategories);
    if (!categories.length) {
      el.analysisCategories.appendChild(make('p', 'analysis-subtitle', '暂无类别数据'));
      return;
    }
    categories.forEach(function (item) {
      var row = make('button', 'category-row');
      row.type = 'button';
      row.title = '筛选 ' + item.label + ' 类别';
      var head = make('span', 'category-row-head');
      var dot = make('span', 'category-dot');
      dot.dataset.category = item.key;
      head.appendChild(dot);
      head.appendChild(make('span', 'category-name', item.label));
      head.appendChild(make('b', 'category-percent', Number(item.percent).toFixed(1) + '%'));
      var track = make('span', 'category-track');
      var fill = make('span', 'category-fill');
      fill.dataset.category = item.key;
      fill.style.width = Math.max(1.5, Number(item.percent)).toFixed(1) + '%';
      track.appendChild(fill);
      row.appendChild(head);
      row.appendChild(track);
      row.appendChild(make('span', 'category-meta',
        fmtBytes(item.bytes) + ' · ' + fmtInt(item.flows) + ' 条连接'));
      row.addEventListener('click', function () {
        filterAnalysisFlows({ category: item.key });
      });
      el.analysisCategories.appendChild(row);
    });
  }

  function renderAppList(apps) {
    clearNode(el.analysisApps);
    if (!apps.length) {
      el.analysisApps.appendChild(make('p', 'analysis-subtitle', '暂无应用数据'));
      return;
    }
    var maxBytes = apps[0].bytes || 1;
    apps.slice(0, 10).forEach(function (app) {
      var row = make('button', 'app-row');
      row.type = 'button';
      row.title = '查看 ' + app.name + ' 的相关连接';
      var avatar = make('span', 'app-avatar', (app.name || '?').charAt(0).toUpperCase());
      var main = make('span', 'app-main');
      var top = make('span', 'app-name-line');
      top.appendChild(make('span', 'app-name', app.name || '未知进程'));
      top.appendChild(make('span', 'app-value', fmtBytes(app.bytes)));
      main.appendChild(top);
      var serviceText = (app.services || []).slice(0, 3).join(' · ') ||
        (app.categories || []).slice(0, 2).join(' · ') || '未识别目标';
      main.appendChild(make('span', 'app-services', serviceText));
      var track = make('span', 'app-track');
      var fill = make('span', 'app-fill');
      fill.style.width = percentBar(app.bytes, maxBytes).toFixed(1) + '%';
      track.appendChild(fill);
      main.appendChild(track);
      main.appendChild(make('span', 'app-meta',
        fmtInt(app.flows) + ' 条连接 · ' + (app.pids && app.pids.length ? 'PID ' + app.pids.join(', ') : 'PID 未知')));
      row.appendChild(avatar);
      row.appendChild(main);
      row.addEventListener('click', function () {
        filterAnalysisFlows({ search: app.name });
      });
      el.analysisApps.appendChild(row);
    });
  }

  function renderSiteGroups(sites) {
    clearNode(el.analysisSites);
    el.analysisSitesCount.textContent = fmtInt(sites.length) + ' 个目标';
    if (!sites.length) {
      el.analysisSites.appendChild(make('p', 'analysis-subtitle', '暂无可归组的网站或服务'));
      return;
    }
    sites.slice(0, 12).forEach(function (site) {
      var card = make('button', 'site-card');
      card.type = 'button';
      card.dataset.category = site.category || 'unknown';
      card.title = '查看 ' + (site.label || '该目标') + ' 的相关连接';

      var head = make('span', 'site-card-head');
      var mark = make('span', 'site-mark', (site.label || '?').charAt(0).toUpperCase());
      mark.dataset.category = site.category || 'unknown';
      var nameWrap = make('span', 'site-name-wrap');
      nameWrap.appendChild(make('span', 'site-name', site.label || '未知目标'));
      nameWrap.appendChild(make('span', 'site-domain',
        (site.domains || []).slice(0, 2).join(' · ') || '按网络端点归组'));
      head.appendChild(mark);
      head.appendChild(nameWrap);
      if (site.via_proxy_flows) head.appendChild(make('span', 'mini-tag proxy', '代理'));
      card.appendChild(head);
      card.appendChild(categoryBadge(site.category, site.category_label));

      card.appendChild(make('span', 'site-apps',
        (site.apps || []).slice(0, 3).join(' · ') || '未知应用'));

      var foot = make('span', 'site-card-foot');
      foot.appendChild(make('span', '', fmtBytes(site.bytes)));
      foot.appendChild(make('span', '', fmtInt(site.flows) + ' 连接'));
      foot.appendChild(make('span', '', fmtInt(site.packets) + ' 包'));
      card.appendChild(foot);

      card.addEventListener('click', function () {
        filterAnalysisFlows({ search: site.label || '' });
      });
      el.analysisSites.appendChild(card);
    });
  }

  function renderAnalysisNotes(notes) {
    clearNode(el.analysisNotes);
    notes.forEach(function (text) {
      el.analysisNotes.appendChild(make('span', 'analysis-note', text));
    });
  }

  function renderFlowCategoryOptions(categories) {
    var selected = state.analysisCategory;
    var desired = [''].concat(categories.map(function (item) { return item.key; }));
    var current = [];
    for (var i = 0; i < el.flowCategory.options.length; i++) {
      current.push(el.flowCategory.options[i].value);
    }
    var same = desired.length === current.length && desired.every(function (value, index) {
      return value === current[index];
    });
    if (!same) {
      clearNode(el.flowCategory);
      var all = make('option', '', '全部类别');
      all.value = '';
      el.flowCategory.appendChild(all);
      categories.forEach(function (item) {
        var option = make('option', '', item.label);
        option.value = item.key;
        el.flowCategory.appendChild(option);
      });
    }
    var exists = false;
    for (var j = 0; j < el.flowCategory.options.length; j++) {
      if (el.flowCategory.options[j].value === selected) exists = true;
    }
    if (!exists) selected = '';
    state.analysisCategory = selected;
    if (el.flowCategory.value !== selected) el.flowCategory.value = selected;
  }

  function filterAnalysisFlows(options) {
    var opts = options || {};
    if (opts.category !== undefined) {
      state.analysisCategory = opts.category;
      el.flowCategory.value = opts.category;
    }
    if (opts.search !== undefined) {
      state.analysisSearch = opts.search;
      el.flowSearch.value = opts.search;
    }
    renderFlows();
    var panel = el.flowBody.closest('.flow-panel');
    if (panel) panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function flowMatches(flow, search, category) {
    if (category && flow.category !== category) return false;
    if (!search) return true;
    var http = flow.http || {};
    var haystack = [
      flow.process,
      flow.service_label,
      flow.site_label,
      flow.category_label,
      flow.activity,
      flow.proxy_type,
      flow.proxy_target,
      (flow.protocols || []).join(' '),
      (http.paths || []).join(' '),
      (http.methods || []).join(' '),
      (http.hosts || []).join(' '),
      (flow.client && flow.client.ip) || '',
      (flow.client && flow.client.port) || '',
      (flow.server && flow.server.ip) || '',
      (flow.server && flow.server.port) || '',
      (flow.server && flow.server.domain) || ''
    ].join(' ').toLowerCase();
    return haystack.indexOf(search.toLowerCase()) >= 0;
  }

  function compareRecent(a, b) {
    return String(b.last_time || '').localeCompare(String(a.last_time || ''));
  }

  function sortFlows(flows) {
    var list = flows.slice();
    var mode = state.analysisSort;
    if (mode === 'bytes') {
      list.sort(function (a, b) {
        return (Number(b.bytes || 0) - Number(a.bytes || 0)) || compareRecent(a, b);
      });
    } else if (mode === 'packets') {
      list.sort(function (a, b) {
        return (Number(b.packets || 0) - Number(a.packets || 0)) || compareRecent(a, b);
      });
    } else if (mode === 'app') {
      list.sort(function (a, b) {
        var byName = String(a.process || '').localeCompare(String(b.process || ''), 'zh-CN');
        return byName || (Number(b.bytes || 0) - Number(a.bytes || 0)) || compareRecent(a, b);
      });
    } else {
      list.sort(compareRecent);
    }
    return list;
  }

  function renderFlows() {
    if (!state.analysis) return;
    var search = state.analysisSearch.trim();
    var category = state.analysisCategory;
    var flows = (state.analysis.flows || []).filter(function (flow) {
      return flowMatches(flow, search, category);
    });
    flows = sortFlows(flows);
    clearNode(el.flowBody);
    flows.slice(0, 200).forEach(function (flow) {
      el.flowBody.appendChild(buildFlowRow(flow));
    });
    el.flowEmpty.hidden = flows.length > 0;
  }

  function buildFlowRow(flow) {
    var tr = document.createElement('tr');

    var timeCell = make('td', 'flow-time', fmtTime(flow.last_time));
    timeCell.title = flow.last_time || '';
    tr.appendChild(timeCell);

    var appCell = make('td', 'flow-app');
    appCell.appendChild(make('span', 'flow-primary', flow.process || '未知进程'));
    if (flow.pids && flow.pids.length) {
      appCell.appendChild(make('span', 'flow-secondary', 'PID ' + flow.pids.slice(0, 2).join(', ')));
    }
    tr.appendChild(appCell);

    var targetCell = make('td', 'flow-target');
    var targetName = flow.service_label || flow.site_label ||
      (flow.server && flow.server.domain) || (flow.server && flow.server.ip) || '未知目标';
    targetCell.appendChild(make('span', 'flow-primary', targetName));
    var endpoint = [];
    if (flow.server && (flow.server.domain || flow.server.ip)) {
      endpoint.push((flow.server.domain || flow.server.ip) +
        (flow.server.port ? ':' + flow.server.port : ''));
    }
    if (flow.client && flow.client.ip) {
      endpoint.push('来自 ' + flow.client.ip + (flow.client.port ? ':' + flow.client.port : ''));
    }
    targetCell.appendChild(make('span', 'flow-secondary', flow.activity || endpoint.join(' · ')));
    targetCell.title = endpoint.join(' · ');
    tr.appendChild(targetCell);

    tr.appendChild(buildFlowHttpCell(flow.http));

    var categoryCell = document.createElement('td');
    categoryCell.appendChild(categoryBadge(flow.category, flow.category_label));
    tr.appendChild(categoryCell);

    var protoCell = make('td', 'flow-proto', (flow.protocols || []).slice(0, 2).join(' / ') || '—');
    tr.appendChild(protoCell);

    var dataCell = make('td', 'right flow-data');
    dataCell.appendChild(make('strong', '', fmtBytes(flow.bytes)));
    dataCell.appendChild(make('span', 'flow-secondary', fmtInt(flow.packets) + ' 包'));
    tr.appendChild(dataCell);

    var stateCell = make('td', 'flow-state-cell');
    stateCell.appendChild(make('span', 'flow-state ' + (flow.active ? 'active' : ''),
      flow.active ? '活跃' : '已静止'));
    if (flow.via_proxy) {
      stateCell.appendChild(make('span', 'mini-tag proxy', flow.proxy_type || '代理'));
    } else if (flow.encrypted) {
      stateCell.appendChild(make('span', 'mini-tag', '加密'));
    }
    tr.appendChild(stateCell);

    var actionCell = make('td', 'flow-action-cell');
    var button = make('button', 'btn ghost small', '查看包');
    button.type = 'button';
    button.addEventListener('click', function (event) {
      event.stopPropagation();
      viewFlowPackets(flow);
    });
    actionCell.appendChild(button);
    tr.appendChild(actionCell);
    return tr;
  }

  // 重组出的真实 HTTP 路径：逐包解析只能看到首包，跨包的部分这里才有。
  function buildFlowHttpCell(http) {
    var cell = make('td', 'flow-http-cell');
    var info = http || {};
    var paths = info.paths || [];
    var methods = info.methods || [];
    var messages = Number(info.messages || 0);
    if (!messages && !paths.length) {
      cell.appendChild(make('span', 'flow-http-none', '—'));
      cell.title = '这条连接没有重组出完整的明文 HTTP 消息。';
      return cell;
    }
    var pathBox = make('div', 'flow-http-paths');
    var shown = Math.min(paths.length, 3);
    for (var i = 0; i < shown; i++) {
      var path = make('span', 'flow-http-path mono', paths[i]);
      path.title = paths[i];
      pathBox.appendChild(path);
    }
    if (paths.length > shown) {
      var more = make('span', 'flow-http-more', '…');
      more.title = paths.join('\n');
      pathBox.appendChild(more);
    }
    if (!paths.length) {
      pathBox.appendChild(make('span', 'flow-http-none', '仅响应，无完整路径'));
    }
    cell.appendChild(pathBox);
    var meta = make('div', 'flow-http-meta');
    if (methods.length) {
      meta.appendChild(make('span', 'mini-tag', methods.slice(0, 3).join(' / ')));
    }
    if (info.status) {
      meta.appendChild(make('span', 'flow-http-status ' + httpStatusTone(info.status), String(info.status)));
    }
    if (messages > 1) {
      meta.appendChild(make('span', 'flow-http-count', fmtInt(messages) + ' 条消息'));
    }
    cell.appendChild(meta);
    return cell;
  }

  function httpStatusTone(status) {
    var code = Number(status || 0);
    if (code >= 500) return 'danger';
    if (code >= 400) return 'warn';
    if (code >= 300) return 'info';
    if (code >= 200) return 'ok';
    return '';
  }

  function viewFlowPackets(flow) {
    if (!flow || !flow.id) return;
    el.filter.value = 'flow:' + flow.id;
    state.analysisSearch = '';
    state.analysisCategory = '';
    el.flowSearch.value = '';
    el.flowCategory.value = '';
    setView('packets', { skipReload: true });
    applyFilter();
  }

  // ---------------------------------------------------------------- 分析导出
  var ANALYSIS_EXPORTS = {
    'csv-flows': { format: 'csv', scope: 'flows', label: 'CSV 连接明细' },
    'csv-apps': { format: 'csv', scope: 'apps', label: 'CSV 应用汇总' },
    'csv-sites': { format: 'csv', scope: 'sites', label: 'CSV 网站汇总' },
    'csv-categories': { format: 'csv', scope: 'categories', label: 'CSV 类别汇总' },
    'csv-behaviors': { format: 'csv', scope: 'behaviors', label: 'CSV 行为分析' },
    'json': { format: 'json', scope: 'flows', label: 'JSON 完整分析' }
  };

  function analysisHasData() {
    return !!(state.analysis && Number((state.analysis.summary || {}).flows || 0) > 0);
  }

  function closeAnalysisExport() {
    if (el.analysisExport) el.analysisExport.open = false;
  }

  function setAnalysisExportBusy(busy, activeButton) {
    for (var i = 0; i < el.analysisExportButtons.length; i++) {
      el.analysisExportButtons[i].disabled = busy;
    }
    if (el.analysisExport) el.analysisExport.classList.toggle('is-busy', busy);
    if (activeButton) {
      if (!activeButton.dataset.idleLabel) {
        activeButton.dataset.idleLabel = activeButton.textContent;
      }
      activeButton.textContent = busy ? '导出中…' : activeButton.dataset.idleLabel;
    }
  }

  function saveBlob(blob, filename) {
    var url = URL.createObjectURL(blob);
    var link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    window.setTimeout(function () {
      URL.revokeObjectURL(url);
      link.remove();
    }, 800);
  }

  async function runAnalysisExport(kind, button) {
    if (kind === 'copy-insights') {
      copyAnalysisInsights();
      return;
    }
    var option = ANALYSIS_EXPORTS[kind];
    if (!option || state.analysisExportBusy) return;
    closeAnalysisExport();
    if (!analysisHasData()) {
      showAlert('当前没有可导出的分析数据', 'info', 'analysis-export-empty');
      return;
    }

    var params = new URLSearchParams();
    params.set('format', option.format);
    if (option.format === 'csv') params.set('scope', option.scope);
    var search = state.analysisSearch.trim();
    if (search) params.set('search', search);
    if (state.analysisCategory) params.set('category', state.analysisCategory);

    state.analysisExportBusy = true;
    setAnalysisExportBusy(true, button);
    try {
      var resp = await fetch('/api/analysis/export?' + params.toString(), {
        headers: { 'X-Auth-Token': TOKEN }
      });
      if (!resp.ok) {
        var message = '导出失败（HTTP ' + resp.status + '）';
        try {
          var data = await resp.json();
          if (data && data.error) message = data.error;
        } catch (e) { /* 非 JSON 响应 */ }
        throw new Error(message);
      }
      var blob = await resp.blob();
      if (!blob.size) throw new Error('当前没有可导出的分析数据');
      var disposition = resp.headers.get('Content-Disposition') || '';
      var match = /filename="([^"]+)"/.exec(disposition);
      var ext = option.format === 'csv' ? 'csv' : 'json';
      var filename = match ? match[1] : ('analysis.' + ext);
      saveBlob(blob, filename);
      showAlert('已导出 ' + option.label + '：' + filename, 'success', 'analysis-export');
    } catch (err) {
      showAlert(err.message, 'error', 'analysis-export-error');
    } finally {
      state.analysisExportBusy = false;
      setAnalysisExportBusy(false, button);
    }
  }

  function buildAnalysisSummaryText() {
    var data = state.analysis;
    if (!data) return '';
    var summary = data.summary || {};
    var lines = ['本地流量分析摘要（' + (data.generated_at || '尚未生成') + '）'];
    lines.push(
      '连接 ' + fmtInt(summary.flows) + ' 条 · 应用 ' + fmtInt(summary.apps) +
      ' 个 · 网站/服务 ' + fmtInt(summary.sites) + ' 个 · 经过代理 ' +
      fmtInt(summary.proxy_flows) + ' 条 · 加密连接 ' + fmtInt(summary.encrypted_flows) + ' 条'
    );
    (data.insights || []).forEach(function (text, index) {
      lines.push((index + 1) + '. ' + text);
    });
    var notes = data.notes || [];
    if (notes.length) {
      lines.push('备注：');
      notes.forEach(function (text) {
        lines.push('- ' + text);
      });
    }
    return lines.join('\n');
  }

  function copyAnalysisInsights() {
    closeAnalysisExport();
    if (!analysisHasData()) {
      showAlert('当前没有可导出的分析数据', 'info', 'analysis-export-empty');
      return;
    }
    var text = buildAnalysisSummaryText();
    copyToClipboard(text).then(function (ok) {
      if (!ok) {
        showAlert('复制失败：浏览器未授予剪贴板权限。', 'error', 'analysis-copy');
        return;
      }
      showAlert('已复制分析摘要', 'success', 'analysis-copy');
    });
  }

  // ---------------------------------------------------------------- 网卡
  function selectedInterface() {
    var name = el.iface.value;
    for (var i = 0; i < state.interfaces.length; i++) {
      if (state.interfaces[i].name === name) return state.interfaces[i];
    }
    return null;
  }

  function renderInterfaceGuide() {
    var item = selectedInterface();
    if (!item) {
      el.ifaceHelp.dataset.kind = 'unknown';
      el.ifaceKind.textContent = '网卡';
      el.ifaceGuideName.textContent = state.interfaces.length ? '请选择网卡' : '未检测到可用网卡';
      el.ifaceDefaultTag.hidden = true;
      el.ifaceScope.textContent = '—';
      el.ifaceAddress.textContent = '';
      el.ifaceHint.textContent = state.interfaces.length
        ? '选择网卡后，这里会说明它适合抓取哪类流量。'
        : '请确认 Npcap 已安装；当前无法读取可用网卡。';
    } else {
      el.ifaceHelp.dataset.kind = item.kind || 'unknown';
      el.ifaceKind.textContent = item.kind_label || '网卡';
      el.ifaceGuideName.textContent = item.description || item.name;
      el.ifaceDefaultTag.hidden = !item.is_default;
      el.ifaceScope.textContent = item.capture_scope || '通用抓包';
      el.ifaceAddress.textContent = (item.addresses && item.addresses.length)
        ? item.addresses.slice(0, 3).join(' · ')
        : '';
      el.ifaceHint.textContent = item.capture_hint ||
        '从名称无法判断可抓范围。建议先用小流量测试，本机代理优先尝试回环网卡。';
    }

    for (var i = 0; i < el.ifaceQuick.length; i++) {
      var pick = el.ifaceQuick[i].getAttribute('data-pick');
      var active = false;
      if (item) active = pick === 'default' ? !!item.is_default : item.kind === pick;
      el.ifaceQuick[i].setAttribute('aria-pressed', active ? 'true' : 'false');
    }
  }

  function pickInterface(kind) {
    var target = null;
    var i;
    if (kind === 'default') {
      for (i = 0; i < state.interfaces.length; i++) {
        if (state.interfaces[i].is_default) { target = state.interfaces[i]; break; }
      }
      if (!target) {
        for (i = 0; i < state.interfaces.length; i++) {
          if (state.interfaces[i].kind === 'wireless' || state.interfaces[i].kind === 'ethernet') {
            target = state.interfaces[i];
            break;
          }
        }
      }
    } else {
      for (i = 0; i < state.interfaces.length; i++) {
        if (kind === 'hotspot' && state.interfaces[i].hotspot_active) {
          target = state.interfaces[i];
          break;
        }
        if (state.interfaces[i].kind === kind) {
          if (!target) target = state.interfaces[i];
          if (kind !== 'hotspot') break;
        }
      }
    }

    if (!target) {
      if (kind === 'loopback') {
        showAlert('未找到回环网卡。请确认 Npcap 已安装并刷新网卡列表。', 'error', 'pick-iface');
      } else if (kind === 'hotspot') {
        showAlert('未检测到独立热点网卡。请先开启移动热点并刷新网卡；部分系统需要用当前 WLAN 网卡抓上游流量。', 'error', 'pick-iface');
      } else {
        showAlert('未找到当前默认上网网卡，请手动选择 WLAN 或有线网卡。', 'error', 'pick-iface');
      }
      return;
    }

    el.iface.value = target.name;
    renderInterfaceGuide();
    if (kind === 'hotspot') {
      if (target.hotspot_active) {
        showAlert('已选择当前活动热点网卡。客户端访问互联网的流量会经本机 NAT 转发。', 'info', 'pick-iface');
      } else {
        showAlert('已选择热点候选网卡。请先开启移动热点并刷新网卡；若抓不到客户端流量，可同时抓当前 WLAN/有线网卡。', 'info', 'pick-iface');
      }
    }
  }

  async function loadInterfaces() {
    var previous = el.iface.value;
    try {
      var data = await api('/api/interfaces');
      var list = data.interfaces || [];
      state.interfaces = list;
      clearNode(el.iface);
      if (!list.length) {
        var opt = document.createElement('option');
        opt.value = '';
        opt.textContent = '未检测到可用网卡';
        el.iface.appendChild(opt);
      } else {
        list.forEach(function (item) {
          var option = document.createElement('option');
          option.value = item.name;
          var kindLabel = item.kind_label ? '[' + item.kind_label + '] ' : '';
          var label = kindLabel + (item.description || item.name);
          if (item.is_default) label += ' · 当前上网';
          if (item.addresses && item.addresses.length) {
            label += ' · ' + item.addresses.slice(0, 2).join(', ');
          }
          option.textContent = label;
          if (item.is_default) option.dataset.default = '1';
          el.iface.appendChild(option);
        });
        var restore = null;
        if (previous) {
          for (var i = 0; i < el.iface.options.length; i++) {
            if (el.iface.options[i].value === previous) { restore = previous; break; }
          }
        }
        if (restore) {
          el.iface.value = restore;
        } else if (data.default) {
          el.iface.value = data.default;
        } else if (el.iface.options.length) {
          el.iface.selectedIndex = 0;
        }
      }
      renderInterfaceGuide();
      renderGuideDetected();
      renderMultiInterfaces();
      var note = '共 ' + list.length + ' 个网卡';
      if (data.backend === 'psutil') note += '（通过 psutil 列出，抓包需 Npcap）';
      el.ifaceNote.textContent = note;
      if (data.error) showAlert(data.error, 'error', 'iface');
      state.interfacesLoaded = true;
    } catch (err) {
      showAlert(err.message, 'error', 'iface');
    }
  }

  // 多网卡同时抓包：勾选的网卡与下拉框里选中的网卡合并成 interfaces 数组。
  function renderMultiInterfaces() {
    clearNode(el.ifaceMultiList);
    var list = state.interfaces || [];
    if (!list.length) {
      el.ifaceMultiList.appendChild(make('p', 'auto-placeholder', '未检测到可用网卡。'));
      updateMultiInterfaceCount();
      return;
    }
    var primary = el.iface.value;
    for (var i = 0; i < list.length; i++) {
      var item = list[i];
      var row = make('label', 'iface-multi-row');
      row.dataset.name = item.name || '';

      var box = document.createElement('input');
      box.type = 'checkbox';
      box.value = item.name || '';
      box.checked = state.multiIfaces.indexOf(item.name) >= 0;
      box.disabled = state.capturing;
      box.addEventListener('change', function () {
        toggleMultiInterface(this.value, this.checked);
      });
      row.appendChild(box);

      var text = make('span', 'iface-multi-text');
      var name = make('b', '', item.description || item.name || '未知网卡');
      text.appendChild(name);
      var facts = [];
      if (item.kind_label) facts.push(item.kind_label);
      if (item.addresses && item.addresses.length) {
        facts.push(item.addresses.slice(0, 2).join(', '));
      }
      if (facts.length) {
        text.appendChild(make('small', '', facts.join(' · ')));
      }
      row.appendChild(text);

      if (item.name && item.name === primary) {
        row.appendChild(make('span', 'iface-multi-primary', '主网卡'));
      }
      el.ifaceMultiList.appendChild(row);
    }
    updateMultiInterfaceCount();
  }

  function toggleMultiInterface(name, checked) {
    if (!name) return;
    var index = state.multiIfaces.indexOf(name);
    if (checked && index < 0) {
      state.multiIfaces.push(name);
    } else if (!checked && index >= 0) {
      state.multiIfaces.splice(index, 1);
    }
    updateMultiInterfaceCount();
  }

  function updateMultiInterfaceCount() {
    var primary = el.iface.value;
    var names = selectedCaptureInterfaces();
    if (names.length > 1) {
      el.ifaceMultiCount.textContent = '将同时抓取 ' + names.length + ' 块：' + names.join('、');
    } else if (names.length === 1 && primary) {
      el.ifaceMultiCount.textContent = '未选择其它网卡（当前主网卡：' + primary + '）';
    } else {
      el.ifaceMultiCount.textContent = '未选择';
    }
  }

  // 合并后的网卡列表：主网卡在前，勾选的追加在后面，同一块网卡只出现一次。
  // 自动模式由后端挑网卡，不走这个列表。
  function selectedCaptureInterfaces() {
    var names = [];
    if (state.captureMode !== 'manual') return names;
    var primary = el.iface.value || '';
    if (primary) names.push(primary);
    for (var i = 0; i < state.multiIfaces.length; i++) {
      var name = state.multiIfaces[i];
      if (name && names.indexOf(name) < 0) names.push(name);
    }
    return names.slice(0, 8);
  }

  function renderGuideDetected() {
    clearNode(el.guideDetected);
    if (!state.interfaces.length) {
      el.guideDetected.appendChild(make('span', 'guide-chip', '未检测到网卡'));
      return;
    }
    var order = [];
    var map = {};
    state.interfaces.forEach(function (item) {
      var key = item.kind || 'unknown';
      if (!map[key]) {
        map[key] = { label: item.kind_label || key, count: 0 };
        order.push(key);
      }
      map[key].count += 1;
    });
    order.forEach(function (key) {
      var info = map[key];
      var chip = make('span', 'guide-chip');
      chip.appendChild(make('span', '', info.label + ' '));
      chip.appendChild(make('b', '', String(info.count)));
      el.guideDetected.appendChild(chip);
    });
  }

  // ---------------------------------------------------------------- 自动检测
  function syncCaptureMode(mode) {
    if (mode !== 'auto' && mode !== 'manual') mode = 'auto';
    state.captureMode = mode;
    var auto = mode === 'auto';
    el.modeAuto.classList.toggle('is-active', auto);
    el.modeManual.classList.toggle('is-active', !auto);
    el.modeAuto.setAttribute('aria-pressed', auto ? 'true' : 'false');
    el.modeManual.setAttribute('aria-pressed', auto ? 'false' : 'true');
    el.autoPanel.hidden = !auto;
    el.manualPanel.hidden = auto;
  }

  function setCaptureMode(mode) {
    if (state.capturing) return;
    syncCaptureMode(mode);
    if (mode === 'auto' && !state.autoInfo && !state.autoLoading) loadActiveInterface();
  }

  async function loadActiveInterface(force) {
    if (state.autoLoading) return;
    if (state.capturing) return;
    state.autoLoading = true;
    el.autoRefresh.disabled = true;
    el.autoRefresh.textContent = '检测中…';
    try {
      var url = '/api/interfaces/active?sample=0.8' + (force ? '&refresh=1' : '');
      var data = await api(url);
      state.autoInfo = data.active;
      state.autoRenderedStamp = '';
      renderAutoSelection(data.active, false);
    } catch (err) {
      renderAutoError(err.message);
    } finally {
      state.autoLoading = false;
      el.autoRefresh.disabled = state.capturing;
      el.autoRefresh.textContent = '重新检测';
    }
  }

  function renderAutoSelection(active, live) {
    if (!active) return;
    el.autoSelectedName.textContent = active.name || active.description || '未知网卡';
    el.autoSelectedName.title = active.description || active.name || '';
    el.autoSelectedTag.textContent = (active.kind_label || '网卡') +
      (active.fallback ? ' · 回退' : (live ? ' · 本次使用' : ' · 最活跃'));
    el.autoSelectedReason.textContent = active.reason || '按当前网卡流量自动选择。';

    clearNode(el.autoList);
    var ranking = active.ranking || [];
    if (!ranking.length) {
      el.autoList.appendChild(make('p', 'auto-placeholder', '暂无网卡流量数据。'));
      return;
    }
    ranking.slice(0, 8).forEach(function (row) {
      var item = make('div', 'auto-row' +
        (row.selected ? ' is-selected' : '') +
        (row.excluded ? ' is-excluded' : ''));
      item.appendChild(make('span', 'auto-dot'));
      var main = make('span', 'auto-main');
      main.appendChild(make('b', '', row.name));
      var addresses = (row.addresses || []).slice(0, 2).join(' · ');
      var detail = '[' + (row.kind_label || '网卡') + ']';
      if (row.description && row.description !== row.name) detail += ' ' + row.description;
      if (addresses) detail += ' · ' + addresses;
      main.appendChild(make('span', '', detail));
      item.appendChild(main);
      var rate = make('span', 'auto-rate');
      rate.appendChild(make('strong', '', fmtRate(row.rate)));
      rate.appendChild(make('span', '', row.bytes ? '采样增量 ' + fmtBytes(row.bytes) : '无明显流量'));
      item.appendChild(rate);
      var flag;
      if (row.selected) flag = make('span', 'auto-flag', '已选择');
      else if (row.excluded) flag = make('span', 'auto-flag excluded', '跳过');
      else flag = make('span', 'auto-flag excluded', '候选');
      item.appendChild(flag);
      item.title = row.note || '';
      el.autoList.appendChild(item);
    });
  }

  function renderAutoError(message) {
    el.autoSelectedName.textContent = '检测失败';
    el.autoSelectedTag.textContent = '不可用';
    el.autoSelectedReason.textContent = message;
    clearNode(el.autoList);
    el.autoList.appendChild(make('p', 'auto-placeholder', '无法读取网卡流量。可以改用手动选择网卡。'));
  }

  // ---------------------------------------------------------------- 表格
  function buildRow(packet) {
    var tr = document.createElement('tr');
    tr.dataset.id = packet.id;
    tr.tabIndex = 0;

    var timeCell = document.createElement('td');
    timeCell.className = 'cell-time';
    timeCell.textContent = fmtTime(packet.time);
    tr.appendChild(timeCell);

    tr.appendChild(addressCell(packet.src, packet.src_port, packet.src_kind,
      packet.src_domain, packet.src_domain_source));
    tr.appendChild(addressCell(packet.dst, packet.dst_port, packet.dst_kind,
      packet.dst_domain, packet.dst_domain_source));

    var protoCell = document.createElement('td');
    var badge = document.createElement('span');
    badge.className = 'badge';
    badge.dataset.tone = toneFor(packet.protocol);
    badge.textContent = packet.protocol || '—';
    badge.title = '传输层：' + (packet.transport || '—') + ' · 应用层：' + (packet.app || '—');
    protoCell.appendChild(badge);
    tr.appendChild(protoCell);

    var categoryCell = document.createElement('td');
    categoryCell.className = 'cell-category';
    categoryCell.appendChild(categoryBadge(packet.category, packet.category_label));
    if (packet.service_label && packet.service_label !== packet.dst_domain) {
      categoryCell.title = packet.service_label + (packet.activity ? ' · ' + packet.activity : '');
    }
    tr.appendChild(categoryCell);

    var procCell = document.createElement('td');
    procCell.className = 'cell-proc';
    if (packet.process) {
      procCell.textContent = packet.process;
      if (packet.pid) {
        var pid = document.createElement('span');
        pid.className = 'pid';
        pid.textContent = 'PID ' + packet.pid;
        procCell.appendChild(pid);
      }
      procCell.title = packet.process + (packet.pid ? ' (PID ' + packet.pid + ')' : '');
    } else {
      procCell.textContent = '—';
      procCell.classList.add('dash');
    }
    tr.appendChild(procCell);

    var proxyCell = document.createElement('td');
    if (packet.proxy_type) {
      var proxyBadge = document.createElement('span');
      var confirmed = packet.proxy_confidence === 'confirmed';
      proxyBadge.className = 'badge proxy ' + (confirmed ? 'confirmed' : 'possible');
      proxyBadge.textContent = (confirmed ? '' : '可能 ') + packet.proxy_type;
      proxyBadge.title = packet.proxy_target
        ? '目标：' + packet.proxy_target
        : '基于端口或握手特征的提示，需结合上下文判断';
      proxyCell.appendChild(proxyBadge);
    } else {
      proxyCell.className = 'dash';
      proxyCell.textContent = '—';
    }
    tr.appendChild(proxyCell);

    var lenCell = document.createElement('td');
    lenCell.className = 'cell-len right';
    lenCell.textContent = fmtInt(packet.length);
    tr.appendChild(lenCell);

    var summaryCell = document.createElement('td');
    summaryCell.textContent = packet.summary || '';
    summaryCell.title = packet.summary || '';
    tr.appendChild(summaryCell);

    tr.addEventListener('click', function () { openDetail(packet.id); });
    tr.addEventListener('keydown', function (event) {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        openDetail(packet.id);
      }
    });
    return tr;
  }

  function addressCell(host, port, kind, domain, domainSource) {
    var td = document.createElement('td');
    td.className = 'cell-addr';
    var span = document.createElement('span');
    span.className = 'addr' + (kind === 'mac' ? ' mac' : '');
    span.textContent = host || '—';
    if (port !== null && port !== undefined && port !== '') {
      var portSpan = document.createElement('span');
      portSpan.className = 'port';
      portSpan.textContent = ':' + port;
      span.appendChild(portSpan);
    }
    td.appendChild(span);
    if (domain) {
      var domainSpan = document.createElement('span');
      domainSpan.className = 'addr-domain';
      domainSpan.textContent = domain;
      domainSpan.title = domainSource ? (domain + '（来源：' + domainSource + '）') : domain;
      td.appendChild(domainSpan);
    }
    td.title = (host || '') + (port ? ':' + port : '') +
      (domain ? ' · ' + domain + (domainSource ? '（' + domainSource + '）' : '') : '');
    return td;
  }

  function addPackets(packets) {
    if (!packets || !packets.length) return;
    var fragment = document.createDocumentFragment();
    for (var i = packets.length - 1; i >= 0; i--) {
      fragment.appendChild(buildRow(packets[i]));
    }
    el.body.insertBefore(fragment, el.body.firstChild);
    while (el.body.children.length > MAX_ROWS) {
      el.body.removeChild(el.body.lastElementChild);
    }
    updateEmpty();
    updateMeta();
    updateDetailNav();
  }

  function clearRows() {
    clearNode(el.body);
    state.selectedId = null;
    updateEmpty();
    updateMeta();
    updateDetailNav();
  }

  function updateEmpty() {
    var hasRows = el.body.children.length > 0;
    el.empty.hidden = hasRows;
    if (hasRows) return;
    if (state.filter) {
      el.emptyTitle.textContent = '没有匹配的数据包';
      el.emptyText.textContent = '当前过滤条件：' + state.filter + '。可修改条件或点击「重置」。';
    } else if (state.capturing) {
      el.emptyTitle.textContent = '正在等待数据包';
      el.emptyText.textContent = '抓包已启动。若长时间没有数据，请检查网卡选择与 BPF 过滤条件。';
    } else {
      el.emptyTitle.textContent = '尚未开始抓包';
      el.emptyText.textContent = '在「抓包」选择自动或手动网卡并开始抓包。';
    }
  }

  function updateMeta() {
    var rows = el.body.children.length;
    var text = '显示 ' + fmtInt(rows) + ' 条 · 缓冲 ' + fmtInt(state.storeSize) + ' 条';
    if (state.filter) text += ' · 过滤中';
    el.tableMeta.textContent = text;
  }

  async function fetchPackets() {
    if (state.paused) return;
    var params = new URLSearchParams();
    params.set('after_id', String(state.afterId));
    params.set('limit', String(STREAM_LIMIT));
    if (state.filter) params.set('filter', state.filter);
    var data = await api('/api/packets?' + params.toString());
    state.afterId = Number(data.next_after_id || state.afterId);
    state.storeSize = Number(data.store_size || 0);
    addPackets(data.packets || []);
    updateMeta();
  }

  async function reloadLatest() {
    var params = new URLSearchParams();
    params.set('latest', '1');
    params.set('limit', '500');
    if (state.filter) params.set('filter', state.filter);
    var data = await api('/api/packets?' + params.toString());
    state.afterId = Number(data.next_after_id || 0);
    state.storeSize = Number(data.store_size || 0);
    clearRows();
    addPackets(data.packets || []);
  }

  // ---------------------------------------------------------------- 操作
  async function startCapture() {
    if (state.busy || state.capturing) return;
    if (state.captureMode === 'manual' && !el.iface.value) {
      showAlert('当前没有可用网卡，请刷新网卡列表或改用自动模式。', 'error', 'start-error');
      return;
    }
    state.busy = true;
    state.starting = true;
    renderCapture({ running: state.capturing });
    try {
      var body = {
        bpf: el.bpf.value.trim(),
        promiscuous: el.promisc.checked,
        snaplen: Number(el.snaplen.value) || 262144
      };
      var multi = selectedCaptureInterfaces();
      if (multi.length > 1) {
        // 传了 interfaces 数组就以后端为准，单选字段不再发送。
        body.interfaces = multi;
      } else {
        body.interface = state.captureMode === 'auto' ? 'auto' : (el.iface.value || null);
      }
      var data = await api('/api/start', { body: body });
      state.alertDismissed = '';
      var info = data.capture || {};
      var label = info.interface_description || info.interface || '网卡';
      if (multi.length > 1) {
        showAlert('已开始抓包，正在同时接收 ' + fmtInt(multi.length) + ' 块网卡的流量…', 'success', 'start');
      } else if (info.selected_by === 'auto' && info.auto) {
        state.autoInfo = info.auto;
        showAlert('已自动选择 ' + label + '：' + (info.auto.reason || '按当前流量选择'), 'success', 'start');
      } else {
        showAlert('已开始抓包，正在接收数据…', 'success', 'start');
      }
      await refreshStatus();
      if (state.view === 'packets') {
        try { await fetchPackets(); } catch (e) { /* 单次拉取失败由轮询继续 */ }
      } else if (state.view === 'overview') {
        refreshOverview();
      }
    } catch (err) {
      showErrorAlert(err.message, 'start-error', captureNextStep(err.message));
    } finally {
      state.busy = false;
      state.starting = false;
      await refreshStatus().catch(function () {});
    }
  }

  async function stopCapture() {
    if (state.busy || !state.capturing) return;
    state.busy = true;
    renderCapture({ running: state.capturing });
    try {
      await api('/api/stop', { method: 'POST' });
      state.alertDismissed = '';
      showAlert('抓包已停止', 'info', 'stop');
      await refreshStatus();
    } catch (err) {
      showAlert(err.message, 'error', 'stop-error');
    } finally {
      state.busy = false;
      await refreshStatus().catch(function () {});
    }
  }

  function toggleCapture() {
    if (state.capturing) stopCapture();
    else startCapture();
  }

  async function clearBuffers() {
    if (!window.confirm('确定清空当前缓冲中的全部数据包与自动分析结果？该操作不可撤销。')) return;
    if (el.drawer.classList.contains('open')) closeDetail();
    try {
      await api('/api/clear', { method: 'POST' });
      clearRows();
      state.storeSize = 0;
      state.analysis = null;
      state.analysisLastAt = 0;
      state.overviewLastAt = 0;
      updateMeta();
      showAlert('缓冲与分析结果已清空', 'info', 'clear');
      await refreshStatus();
      if (state.view === 'analysis') refreshAnalysis(true);
      if (state.view === 'overview') refreshOverview();
    } catch (err) {
      showAlert(err.message, 'error', 'clear-error');
    }
  }

  async function changeBufferSize() {
    if (state.busy) return;
    var capacity = Number(el.bufferSize.value);
    if (!capacity || capacity === state.bufferCapacity) {
      // 选择与服务端一致的值：视为用户接受实际容量，收起一次性提示。
      if (capacity) {
        state.bufferPref = String(capacity);
        el.bufferHint.hidden = true;
      }
      return;
    }
    state.busy = true;
    el.bufferSize.disabled = true;
    try {
      var data = await api('/api/buffer', { body: { capacity: capacity } });
      state.bufferCapacity = Number(data.stats.capacity || capacity);
      // 用户明确调整后，偏好即当前服务端值，一次性提示不再出现。
      state.bufferPref = String(state.bufferCapacity);
      state.bufferHintShown = true;
      el.bufferHint.hidden = true;
      renderStats(data.stats);
      await reloadLatest();
      showAlert('缓冲条数已调整为 ' + fmtInt(state.bufferCapacity) +
        '；此项只影响历史保留量，不会改变抓包驱动行为。', 'success', 'buffer');
    } catch (err) {
      showAlert(err.message, 'error', 'buffer-error');
      syncBufferSelect(state.bufferCapacity);
    } finally {
      state.busy = false;
      el.bufferSize.disabled = false;
      syncBufferSelect(state.bufferCapacity);
    }
  }

  async function applyFilter() {
    var value = el.filter.value.trim();
    var params = new URLSearchParams();
    params.set('latest', '1');
    params.set('limit', '500');
    if (value) params.set('filter', value);
    try {
      var data = await api('/api/packets?' + params.toString());
      state.filter = value;
      state.afterId = Number(data.next_after_id || 0);
      state.storeSize = Number(data.store_size || 0);
      clearRows();
      addPackets(data.packets || []);
      clearFilterError();
      pushFilterHistory(value);
      renderFilterChips();
      renderFilterHistory();
      saveSettings();
      showAlert(value ? '已应用显示过滤' : '已清除显示过滤', 'info', 'filter');
    } catch (err) {
      setFilterError(err.message);
    }
  }

  async function resetFilter() {
    el.filter.value = '';
    await applyFilter();
  }

  function syncPauseUI() {
    el.pause.setAttribute('aria-pressed', state.paused ? 'true' : 'false');
    el.pause.textContent = state.paused ? '继续滚动' : '暂停滚动';
    el.tablePaused.hidden = !state.paused;
    el.latestBtn.hidden = !state.paused;
  }

  function togglePause() {
    state.paused = !state.paused;
    syncPauseUI();
    if (!state.paused) {
      fetchPackets().catch(function (err) { showAlert(err.message); });
    }
  }

  async function resumeLatest() {
    if (!state.paused) return;
    state.paused = false;
    syncPauseUI();
    if (el.drawer.classList.contains('open')) closeDetail();
    try {
      await reloadLatest();
    } catch (err) {
      showAlert(err.message, 'error', 'latest');
    }
  }

  async function exportData(format) {
    var params = new URLSearchParams();
    params.set('format', format);
    if (state.filter) params.set('filter', state.filter);
    var buttons = [el.csv, el.json, el.pcap];
    buttons.forEach(function (b) { b.disabled = true; });
    try {
      var resp = await fetch('/api/export?' + params.toString(), {
        headers: { 'X-Auth-Token': TOKEN }
      });
      if (!resp.ok) {
        var message = '导出失败（HTTP ' + resp.status + '）';
        try {
          var data = await resp.json();
          if (data && data.error) message = data.error;
        } catch (e) { /* 非 JSON 响应 */ }
        throw new Error(message);
      }
      var blob = await resp.blob();
      if (!blob.size) throw new Error('缓冲中没有可导出的数据包');
      var disposition = resp.headers.get('Content-Disposition') || '';
      var match = /filename="([^"]+)"/.exec(disposition);
      var filename = match ? match[1] : ('traffic.' + format);
      var url = URL.createObjectURL(blob);
      var link = document.createElement('a');
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      window.setTimeout(function () {
        URL.revokeObjectURL(url);
        link.remove();
      }, 800);
      showAlert('已导出 ' + format.toUpperCase() + '：' + filename, 'success', 'export');
    } catch (err) {
      showAlert(err.message, 'error', 'export-error');
    } finally {
      buttons.forEach(function (b) { b.disabled = false; });
    }
  }

  // ---------------------------------------------------------------- 离线导入 / 快照
  function pickImportFile() {
    el.importFile.click();
  }

  async function handleImportFile() {
    var file = el.importFile.files && el.importFile.files[0];
    if (!file) return;
    var name = file.name || '未命名文件';
    var lower = name.toLowerCase();
    var kind = 'pcap';
    if (lower.endsWith('.json')) {
      kind = 'session';
    } else if (lower.endsWith('.pcap') || lower.endsWith('.pcapng') || lower.endsWith('.cap')) {
      kind = 'pcap';
    } else {
      // 按内容判断：JSON 以 { 开头，pcap 有已知魔数
      try {
        var head = new Uint8Array(await file.slice(0, 4).arrayBuffer());
        if (head[0] === 0x7B) kind = 'session';
      } catch (e) { /* 无法读取时按 pcap 处理，后端会给出中文错误 */ }
    }

    var limit = kind === 'session' ? SESSION_LIMIT : PCAP_LIMIT;
    if (file.size > limit) {
      showErrorAlert('文件过大（' + fmtBytes(file.size) + '）：' +
        (kind === 'session' ? '会话快照' : 'PCAP') + ' 最大支持 ' + fmtBytes(limit) +
        '，请拆分后再导入。', 'import-size', guideAction('了解限制', 'offline'));
      el.importFile.value = '';
      return;
    }

    state.pendingImport = { file: file, kind: kind };
    el.importName.textContent = name;
    el.importName.title = name;
    el.importSize.textContent = fmtBytes(file.size);
    el.importType.textContent = kind === 'session' ? '会话快照（JSON）' : 'PCAP 捕获文件';
    el.importNote.textContent = kind === 'session'
      ? '将恢复数据包、域名识别和自动分析结果；原始字节仅保留导出时截断的部分。'
      : '导入后走完整解析管线（IP/域名/类别/连接归组）；pcapng 不受支持，需先另存为 pcap。';
    el.importConfirm.hidden = false;
    el.importReplace.disabled = false;
    el.importAppend.disabled = false;
  }

  function hideImportConfirm() {
    state.pendingImport = null;
    el.importConfirm.hidden = true;
    el.importFile.value = '';
  }

  async function performImport(mode) {
    var pending = state.pendingImport;
    if (!pending || state.importing) return;
    state.importing = true;
    el.importReplace.disabled = true;
    el.importAppend.disabled = true;
    el.importReplace.textContent = '导入中…';
    try {
      var path = pending.kind === 'session'
        ? '/api/import/session?mode=' + mode
        : '/api/import/pcap?mode=' + mode;
      var contentType = pending.kind === 'session'
        ? 'application/json'
        : 'application/octet-stream';
      var result = await upload(path, pending.file, contentType);
      state.alertDismissed = '';
      var summary = '导入完成：' + fmtInt(result.imported) + ' 包';
      var skipped = result.skipped != null ? result.skipped
        : ((result.skipped_errors || 0) + (result.skipped_unsupported || 0));
      if (skipped) summary += ' · 跳过 ' + fmtInt(skipped);
      if (result.elapsed_ms != null) summary += ' · 耗时 ' + result.elapsed_ms + ' ms';
      showAlert(summary, 'success', 'import');
      hideImportConfirm();
      await refreshStatus();
      try { await reloadLatest(); } catch (e) { /* 轮询会继续 */ }
      refreshAnalysis(true);
      refreshOverview();
    } catch (err) {
      showErrorAlert(err.message, 'import-error', importNextStep(err.message));
    } finally {
      state.importing = false;
      el.importReplace.disabled = false;
      el.importAppend.disabled = false;
      el.importReplace.textContent = '替换导入（清空当前）';
    }
  }

  async function exportSession() {
    if (state.snapshotBusy) return;
    if (!state.storeSize) {
      showAlert('缓冲中没有数据，先抓包或导入后再保存快照。', 'info', 'snapshot-empty');
      return;
    }
    state.snapshotBusy = true;
    el.snapshotBtn.disabled = true;
    el.snapshotBtn.textContent = '保存中…';
    try {
      // 超限不再静默降级：413 会给出“仅导出摘要”按钮，由用户决定。
      await downloadSession(1);
    } finally {
      state.snapshotBusy = false;
      el.snapshotBtn.disabled = false;
      el.snapshotBtn.textContent = '保存快照';
    }
  }

  async function downloadSession(includeRaw) {
    var resp = await fetch('/api/session/export?limit=20000&raw=' + includeRaw, {
      headers: { 'X-Auth-Token': TOKEN }
    });
    if (!resp.ok) {
      var message = '保存快照失败（HTTP ' + resp.status + '）';
      try {
        var data = await resp.json();
        if (data && data.error) message = data.error;
      } catch (e) { /* 非 JSON 响应 */ }
      if (includeRaw && resp.status === 413) {
        // 413：提供“仅导出摘要”作为下一步，复用同一个下载函数（raw=0）。
        showErrorAlert('会话快照的原始字节超过上限，无法直接保存；可改为仅导出摘要（不含原始字节）。',
          'snapshot-limit', {
            label: '仅导出摘要',
            onClick: function () {
              downloadSession(0).catch(function (err) {
                showErrorAlert(err.message, 'snapshot', null);
              });
            }
          });
        el.alertText.title = message;
        return;
      }
      throw new Error(message);
    }
    var blob = await resp.blob();
    if (!blob.size) throw new Error('缓冲中没有可保存的数据');
    var disposition = resp.headers.get('Content-Disposition') || '';
    var match = /filename="([^"]+)"/.exec(disposition);
    var filename = match ? match[1] : 'session.json';
    var url = URL.createObjectURL(blob);
    var link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    window.setTimeout(function () {
      URL.revokeObjectURL(url);
      link.remove();
    }, 800);
    showAlert((includeRaw ? '已保存会话快照：' : '已保存会话快照（仅摘要）：') + filename,
      'success', 'snapshot');
  }

  async function quitApplication() {
    if (state.quitting) return;
    var message = '确定停止抓包并退出应用？尚未导出的内存数据会丢失。';
    if (!window.confirm(message)) return;
    state.quitting = true;
    el.quit.disabled = true;
    try {
      await api('/api/quit', { method: 'POST' });
      el.quitOverlay.hidden = false;
    } catch (err) {
      state.quitting = false;
      el.quit.disabled = false;
      showAlert('退出失败：' + err.message, 'error', 'quit');
    }
  }

  // ---------------------------------------------------------------- 详情
  function renderFilterChips() {
    var current = el.filter.value.trim();
    for (var i = 0; i < el.filterChips.length; i++) {
      var chip = el.filterChips[i];
      var active = (chip.getAttribute('data-filter') || '') === current;
      chip.setAttribute('aria-pressed', active ? 'true' : 'false');
    }
  }

  function renderFilterHistory() {
    clearNode(el.filterHistory);
    var list = loadFilterHistory().slice(0, 4);
    if (!list.length) {
      el.filterHistory.hidden = true;
      return;
    }
    el.filterHistory.hidden = false;
    var label = make('span', 'filter-history-label', '最近');
    el.filterHistory.appendChild(label);
    list.forEach(function (text) {
      var chip = make('button', 'filter-chip history-chip');
      chip.type = 'button';
      var display = text.length > 24 ? text.slice(0, 24) + '…' : text;
      chip.textContent = display;
      chip.title = text;
      chip.addEventListener('click', function () {
        el.filter.value = text;
        applyFilter();
      });
      el.filterHistory.appendChild(chip);
    });
  }

  function setDensity(mode, options) {
    var opts = options || {};
    if (mode !== 'compact' && mode !== 'comfort') mode = 'comfort';
    state.density = mode;
    document.body.dataset.density = mode;
    el.densityCompact.setAttribute('aria-pressed', mode === 'compact' ? 'true' : 'false');
    el.densityComfort.setAttribute('aria-pressed', mode === 'comfort' ? 'true' : 'false');
    if (!opts.persist) return;
    saveSettings();
  }

  function copyPacketField(kind) {
    var packet = state.currentPacket;
    if (!packet) return;
    var text = '';
    if (kind === 'src') {
      text = (packet.src || '') + (packet.src_port ? ':' + packet.src_port : '');
    } else if (kind === 'dst') {
      text = (packet.dst || '') + (packet.dst_port ? ':' + packet.dst_port : '');
    } else if (kind === 'domain') {
      var parts = [];
      if (packet.src_domain) parts.push(packet.src_domain);
      if (packet.dst_domain) parts.push(packet.dst_domain);
      text = parts.join(' → ');
    } else if (kind === 'summary') {
      text = packet.summary || '';
    } else if (kind === 'hex') {
      text = packet.hex || '';
    } else if (kind === 'json') {
      var clone = {};
      Object.keys(packet).forEach(function (key) {
        if (key === 'hex' || key === 'text_preview') return;
        clone[key] = packet[key];
      });
      text = JSON.stringify(clone, null, 2);
    }
    if (!text) {
      showAlert('该项没有可复制的内容。', 'info', 'copy-empty');
      return;
    }
    copyToClipboard(text).then(function (ok) {
      if (!ok) {
        showAlert('复制失败：浏览器未授予剪贴板权限。', 'error', 'copy');
        return;
      }
      var button = el.drawer.querySelector('[data-copy="' + kind + '"]');
      if (button) {
        var original = button.textContent;
        button.textContent = '已复制';
        window.setTimeout(function () { button.textContent = original; }, 1200);
      }
    });
  }

  function viewDetailFlow() {
    var packet = state.currentPacket;
    if (!packet || !packet.flow_id) return;
    closeDetail();
    el.filter.value = 'flow:' + packet.flow_id;
    applyFilter();
  }

  async function openDetail(id) {
    try {
      var data = await api('/api/packets/' + id);
      if (!el.drawer.classList.contains('open')) {
        // 记录触发元素（数据包行或概览按钮），关闭后把焦点还回去。
        state.drawerTrigger = document.activeElement;
      }
      renderDetail(data.packet);
      state.selectedId = id;
      syncSelection();
      el.drawer.classList.add('open');
      el.drawer.setAttribute('aria-hidden', 'false');
      el.mask.hidden = false;
      el.drawerClose.focus();
      updateDetailNav();
    } catch (err) {
      showAlert(err.message, 'error', 'detail');
    }
  }

  function closeDetail() {
    var wasOpen = el.drawer.classList.contains('open');
    // 先移出焦点，再设置 aria-hidden，避免把焦点留在隐藏区域内。
    if (wasOpen) restoreDrawerFocus();
    el.drawer.classList.remove('open');
    el.drawer.setAttribute('aria-hidden', 'true');
    el.mask.hidden = true;
    state.selectedId = null;
    syncSelection();
    updateDetailNav();
  }

  // 关闭抽屉（按钮 / Esc / 遮罩）后把焦点交还触发元素；行可能已被缓冲移出。
  function restoreDrawerFocus() {
    var trigger = state.drawerTrigger;
    state.drawerTrigger = null;
    var active = document.activeElement;
    if (active && el.drawer.contains(active) && typeof active.blur === 'function') active.blur();
    if (!trigger || typeof trigger.focus !== 'function') return;
    if (!document.contains(trigger)) return;
    try { trigger.focus(); } catch (e) { /* 不可聚焦时保持当前焦点 */ }
  }

  function detailRowIndex() {
    var rows = el.body.children;
    for (var i = 0; i < rows.length; i++) {
      if (String(rows[i].dataset.id) === String(state.selectedId)) return i;
    }
    return -1;
  }

  function updateDetailNav() {
    var open = el.drawer.classList.contains('open');
    var index = open ? detailRowIndex() : -1;
    var total = el.body.children.length;
    el.detailPrev.disabled = !open || index <= 0;
    el.detailNext.disabled = !open || index < 0 || index >= total - 1;
  }

  function stepDetail(delta) {
    if (!el.drawer.classList.contains('open')) return;
    var index = detailRowIndex();
    if (index < 0) return;
    var rows = el.body.children;
    var target = rows[index + delta];
    if (!target) return;
    openDetail(Number(target.dataset.id));
  }

  function syncSelection() {
    var rows = el.body.children;
    for (var i = 0; i < rows.length; i++) {
      if (String(rows[i].dataset.id) === String(state.selectedId)) {
        rows[i].classList.add('selected');
      } else {
        rows[i].classList.remove('selected');
      }
    }
  }

  function addField(list, label, value, mono) {
    if (value === null || value === undefined || value === '' || value === '—') return;
    var dt = document.createElement('dt');
    dt.textContent = label;
    var dd = document.createElement('dd');
    if (mono) dd.className = 'mono';
    dd.textContent = typeof value === 'boolean' ? (value ? '是' : '否') : String(value);
    list.appendChild(dt);
    list.appendChild(dd);
  }

  function renderDetail(packet) {
    el.drawerTitle.textContent = '数据包 #' + packet.id;
    el.drawerSubtitle.textContent = (packet.transport || '—') + ' / ' + (packet.app || '—') +
      ' · ' + fmtInt(packet.length) + ' 字节';
    el.detailSummary.textContent = packet.summary || '（无摘要）';

    var fields = el.detailFields;
    clearNode(fields);
    addField(fields, '时间', packet.time);
    addField(fields, '方向', DIRECTIONS[packet.direction] || packet.direction || '未知');
    addField(fields, '源地址', (packet.src || '—') + (packet.src_port ? ':' + packet.src_port : ''), true);
    addField(fields, '目标地址', (packet.dst || '—') + (packet.dst_port ? ':' + packet.dst_port : ''), true);
    addField(fields, '源域名', packet.src_domain
      ? packet.src_domain + (packet.src_domain_source ? '（' + packet.src_domain_source + '）' : '')
      : '', true);
    addField(fields, '目标域名', packet.dst_domain
      ? packet.dst_domain + (packet.dst_domain_source ? '（' + packet.dst_domain_source + '）' : '')
      : '', true);
    addField(fields, '传输层', packet.transport);
    addField(fields, '应用层', packet.app);
    addField(fields, '协议', packet.protocol);
    addField(fields, '流量类别', packet.category_label);
    addField(fields, '服务识别', packet.service_label);
    addField(fields, '网站分组', packet.site_label);
    addField(fields, '用途判断', packet.activity);
    addField(fields, '进程', packet.process ? packet.process + (packet.pid ? ' (PID ' + packet.pid + ')' : '') : '');
    addField(fields, '代理类型', packet.proxy_type);
    addField(fields, '代理目标', packet.proxy_target, true);
    addField(fields, '代理判断', packet.proxy_confidence === 'confirmed' ? '确认（应用层特征）'
      : (packet.proxy_confidence === 'possible' ? '可能（端口/握手提示）' : ''));
    addField(fields, '链路类型', LINKTYPES[packet.linktype] || ('linktype ' + packet.linktype));
    addField(fields, '抓取长度', packet.captured_length + ' / ' + packet.length + ' 字节');
    if (packet.src_mac || packet.dst_mac) {
      addField(fields, '源 MAC', packet.src_mac, true);
      addField(fields, '目标 MAC', packet.dst_mac, true);
    }

    var extra = el.detailExtra;
    clearNode(extra);
    var details = packet.details || {};
    Object.keys(details).forEach(function (key) {
      var value = details[key];
      if (value === null || value === undefined || value === '') return;
      addField(extra, DETAIL_LABELS[key] || key, value, true);
    });
    if (!extra.children.length) {
      extra.appendChild(make('dt', '', '无'));
      extra.appendChild(make('dd', '', '该协议没有额外可解析字段'));
    }

    el.hex.textContent = packet.hex || '（未保留原始字节）';
    el.hexNote.textContent = packet.hex_truncated
      ? '显示前 ' + packet.hex_size + ' 字节，共 ' + packet.raw_size + ' 字节'
      : (packet.raw_size ? '共 ' + packet.raw_size + ' 字节' : '');

    // 文本预览（后端已把非可打印字符替换为 ·）
    var preview = (packet.text_preview || '').trim();
    if (preview) {
      el.textPreviewTitle.hidden = false;
      el.textPreview.hidden = false;
      el.textPreview.textContent = preview;
    } else {
      el.textPreviewTitle.hidden = true;
      el.textPreview.hidden = true;
    }

    // 同连接数据包快捷跳转
    if (packet.flow_id) {
      el.detailFlow.hidden = false;
    } else {
      el.detailFlow.hidden = true;
    }

    state.currentPacket = packet;
  }

  // ---------------------------------------------------------------- 轮询
  function loop() {
    if (state.quitting) return;
    refreshStatus()
      .then(function () {
        if (state.quitting) return null;
        if (state.view === 'packets') {
          if (!state.paused) return fetchPackets();
          return null;
        }
        if (state.view === 'analysis') {
          if (!state.analysisLoading && Date.now() - state.analysisLastAt >= 2200) {
            return refreshAnalysis();
          }
          // 流重组统计只在「分析」视图可见时请求，5 秒一次即可。
          if (Date.now() - state.reassemblyLastAt >= 5000) {
            state.reassemblyLastAt = Date.now();
            refreshReassembly();
          }
          return null;
        }
        if (state.view === 'guard') {
          if (!state.guardLoading) {
            return refreshGuardViolations();
          }
          return null;
        }
        if (state.view === 'defense') {
          // 阻断与告警变化较慢，用 3 秒节奏刷新，避免每秒打两次接口。
          if (Date.now() - state.defenseLastAt >= 3000) {
            state.defenseLastAt = Date.now();
            refreshHosts();
            refreshAlerts();
          }
          return null;
        }
        if (state.view === 'visitors') {
          if (!state.visitorsLoading) {
            // 关联组变化慢，5 秒刷新一次，不跟着访客列表每秒拉。
            if (Date.now() - state.clustersLastAt >= 5000) {
              state.clustersLastAt = Date.now();
              refreshClusters();
            }
            // 解析历史同样变化慢，跟关联组一个节奏。
            if (Date.now() - state.dnsLastAt >= 5000) {
              state.dnsLastAt = Date.now();
              refreshDnsHistory();
            }
            return refreshVisitors();
          }
          return null;
        }
        if (state.view === 'overview') {
          if (!state.trendLoading && Date.now() - state.trendLastAt >= 2000) {
            refreshTrend();
          }
          if (!state.overviewLoading && Date.now() - state.overviewLastAt >= 2600) {
            return refreshOverview();
          }
          return null;
        }
        return null;
      })
      .catch(function (err) {
        if (!state.quitting) showAlert(err.message, 'error', 'poll');
      })
      .finally(function () {
        if (!state.quitting) window.setTimeout(loop, 1000);
      });
  }

  // ---------------------------------------------------------------- 防护
  var GUARD_ACTIONS = [
    { value: 'alert', label: '仅记录' },
    { value: 'firewall', label: '防火墙阻断' }
  ];

  async function refreshGuard() {
    if (state.guardLoading) return;
    state.guardLoading = true;
    try {
      var data = await api('/api/guard');
      state.guard = data;
      renderGuard(data);
      await refreshGuardViolations();
    } finally {
      state.guardLoading = false;
    }
  }

  async function refreshGuardViolations() {
    try {
      var data = await api('/api/guard/violations?limit=200');
      state.guard = Object.assign({}, state.guard || {}, {
        violations: data.violations || [],
        stats: data.stats || (state.guard && state.guard.stats) || {}
      });
      renderGuardViolations(data.violations || []);
      renderGuardStats(data.stats || {});
    } catch (err) {
      /* 轮询失败时保留上一次内容 */
    }
  }

  function renderGuard(data) {
    var policy = data.policy || {};
    if (el.guardSummary) el.guardSummary.textContent = data.summary || '尚未配置防护策略。';
    el.guardEnabled.checked = policy.enabled !== false;
    el.guardDryRun.checked = policy.dry_run === true;
    el.guardMode.value = policy.mode || 'enforce';
    renderGuardEgress(policy.proxy_egress || []);
    renderGuardRules(policy.rules || []);
    renderGuardEnforcers(data.enforcers || {}, data.applied_targets || []);
    renderGuardStats(data.stats || {});
    if (el.guardBlockNote) {
      if (data.last_error) {
        el.guardBlockNote.textContent = data.last_error;
        el.guardBlockNote.classList.add('danger');
      } else {
        el.guardBlockNote.textContent = '防火墙阻断需要管理员权限，并会对本机所有进程生效。';
        el.guardBlockNote.classList.remove('danger');
      }
    }
  }

  function renderGuardEgress(endpoints) {
    clearNode(el.guardEgressList);
    if (!endpoints.length) {
      el.guardEgressList.appendChild(
        make('p', 'auto-placeholder', '还没有配置代理出口，将只依靠自检测判断。')
      );
      return;
    }
    for (var i = 0; i < endpoints.length; i++) {
      var item = endpoints[i];
      var chip = make('span', 'chip accent');
      var text = item.host + (item.port ? ':' + item.port : '');
      if (item.label) text += ' · ' + item.label;
      chip.appendChild(make('span', '', text));
      var remove = make('button', 'chip-remove', '×');
      remove.type = 'button';
      remove.dataset.role = 'egress-remove';
      remove.dataset.index = String(i);
      remove.setAttribute('aria-label', '移除代理出口 ' + text);
      chip.appendChild(remove);
      el.guardEgressList.appendChild(chip);
    }
  }

  function collectGuardEgress() {
    var current = (state.guard && state.guard.policy && state.guard.policy.proxy_egress) || [];
    var list = [];
    for (var i = 0; i < current.length; i++) {
      list.push({
        host: current[i].host,
        port: current[i].port || null,
        label: current[i].label || ''
      });
    }
    return list;
  }

  function renderGuardStats(stats) {
    clearNode(el.guardStats);
    var items = [
      { label: '越界事件', value: fmtInt(stats.total || 0), tone: (stats.total || 0) > 0 ? 'danger' : '' },
      { label: '已截断', value: fmtInt(stats.enforced || 0), tone: (stats.enforced || 0) > 0 ? 'ok' : '' },
      { label: '涉及域名', value: fmtInt(stats.unique_domains || 0), tone: '' },
      { label: '涉及进程', value: fmtInt(stats.unique_processes || 0), tone: '' }
    ];
    for (var i = 0; i < items.length; i++) {
      var card = make('div', 'guard-stat');
      if (items[i].tone) card.dataset.tone = items[i].tone;
      card.appendChild(make('span', 'guard-stat-label', items[i].label));
      card.appendChild(make('strong', 'guard-stat-value', items[i].value));
      el.guardStats.appendChild(card);
    }
    var total = Number(stats.total || 0);
    el.navGuardCount.hidden = total <= 0;
    el.navGuardCount.textContent = fmtInt(total);
  }

  function renderGuardRules(rules) {
    clearNode(el.guardRules);
    el.guardRulesCount.textContent = rules.length + ' 条';
    for (var i = 0; i < rules.length; i++) {
      el.guardRules.appendChild(buildGuardRuleCard(rules[i]));
    }
    if (!rules.length) {
      el.guardRules.appendChild(make('p', 'auto-placeholder', '还没有规则，所有出口流量都会被放行。'));
    }
  }

  function buildGuardRuleCard(rule) {
    var card = make('div', 'guard-rule');
    card.dataset.ruleId = rule.id || '';
    if (rule.enabled === false) card.classList.add('is-off');

    var head = make('div', 'guard-rule-head');
    var toggle = document.createElement('input');
    toggle.type = 'checkbox';
    toggle.className = 'guard-rule-toggle';
    toggle.checked = rule.enabled !== false;
    toggle.dataset.role = 'rule-toggle';
    toggle.setAttribute('aria-label', '启用规则 ' + (rule.label || rule.id));

    var titleWrap = make('div', 'guard-rule-title');
    titleWrap.appendChild(make('b', '', rule.label || rule.id || '未命名规则'));
    if (rule.description) titleWrap.appendChild(make('small', '', rule.description));

    var select = document.createElement('select');
    select.className = 'input guard-rule-action';
    select.dataset.role = 'rule-action';
    for (var a = 0; a < GUARD_ACTIONS.length; a++) {
      var option = document.createElement('option');
      option.value = GUARD_ACTIONS[a].value;
      option.textContent = GUARD_ACTIONS[a].label;
      if (rule.action === GUARD_ACTIONS[a].value) option.selected = true;
      select.appendChild(option);
    }

    head.appendChild(toggle);
    head.appendChild(titleWrap);
    head.appendChild(select);
    card.appendChild(head);

    // 作用域：作用程序
    card.appendChild(make('span', 'guard-scope-label', '作用程序（留空 = 全部程序）'));
    var procBox = make('div', 'guard-rule-domains');
    var procs = rule.scope_process || [];
    for (var p = 0; p < procs.length; p++) {
      procBox.appendChild(make('span', 'chip', procs[p]));
    }
    if (!procs.length) {
      procBox.appendChild(make('span', 'chip muted', '未限定'));
    }
    card.appendChild(procBox);

    var procRow = make('div', 'guard-rule-add');
    var procInput = document.createElement('input');
    procInput.type = 'text';
    procInput.className = 'input mono';
    procInput.dataset.role = 'rule-process-input';
    procInput.placeholder = '程序名或 exe 路径，如 claude';
    procInput.setAttribute('aria-label', '为规则添加作用程序');
    var procBtn = make('button', 'btn ghost small', '添加');
    procBtn.type = 'button';
    procBtn.dataset.role = 'rule-process-add';
    procRow.appendChild(procInput);
    procRow.appendChild(procBtn);
    card.appendChild(procRow);

    // 作用域：目标服务
    card.appendChild(make('span', 'guard-scope-label', '目标服务 / 域名（留空 = 全部目标）'));
    var domains = rule.scope_domains || rule.domains || [];
    var chips = make('div', 'guard-rule-domains');
    var shown = Math.min(domains.length, 8);
    for (var d = 0; d < shown; d++) {
      chips.appendChild(make('span', 'chip', domains[d]));
    }
    if (domains.length > shown) {
      chips.appendChild(make('span', 'chip muted', '+' + (domains.length - shown)));
    }
    if (!domains.length) {
      chips.appendChild(make('span', 'chip muted', '未限定'));
    }
    card.appendChild(chips);

    var addRow = make('div', 'guard-rule-add');
    var input = document.createElement('input');
    input.type = 'text';
    input.className = 'input mono';
    input.dataset.role = 'rule-domain-input';
    input.placeholder = '添加域名，如 example.com';
    input.setAttribute('aria-label', '为规则添加域名');
    var addBtn = make('button', 'btn ghost small', '添加');
    addBtn.type = 'button';
    addBtn.dataset.role = 'rule-domain-add';
    addRow.appendChild(input);
    addRow.appendChild(addBtn);
    card.appendChild(addRow);

    // 作用域：目标地址
    var ips = rule.scope_ips || [];
    if (ips.length) {
      card.appendChild(make('span', 'guard-scope-label', '目标地址'));
      var ipBox = make('div', 'guard-rule-domains');
      for (var i2 = 0; i2 < ips.length; i2++) {
        ipBox.appendChild(make('span', 'chip mono', ips[i2]));
      }
      card.appendChild(ipBox);
    }
    return card;
  }

  function renderGuardEnforcers(enforcers, applied) {
    clearNode(el.guardEnforcers);
    // 只展示"截断流量"的后端；结束程序会改变被监控程序的运行行为，不作为可选项暴露
    var order = ['firewall', 'alert'];
    var names = {
      firewall: '防火墙阻断',
      alert: '仅记录告警'
    };
    for (var i = 0; i < order.length; i++) {
      var key = order[i];
      var info = enforcers[key] || {};
      var card = make('div', 'guard-enforcer');
      card.dataset.available = info.available ? 'yes' : 'no';
      var head = make('div', 'guard-enforcer-head');
      head.appendChild(make('b', '', names[key] || key));
      head.appendChild(make('span', 'tag ' + (info.available ? 'ok' : 'warn'), info.available ? '可用' : '不可用'));
      card.appendChild(head);
      card.appendChild(make('p', 'guard-enforcer-note', info.note || ''));
      el.guardEnforcers.appendChild(card);
    }
    var appliedBox = make('div', 'guard-applied');
    appliedBox.appendChild(make('span', 'guard-applied-label', '已生效的截断目标'));
    if (!applied || !applied.length) {
      appliedBox.appendChild(make('p', 'auto-placeholder', '当前没有已生效的截断目标。'));
    } else {
      var list = make('div', 'guard-applied-list');
      for (var t = 0; t < applied.length; t++) {
        list.appendChild(make('span', 'chip danger', applied[t]));
      }
      appliedBox.appendChild(list);
    }
    el.guardEnforcers.appendChild(appliedBox);
  }

  function renderGuardViolations(violations) {
    clearNode(el.guardViolations);
    el.guardViolationsCount.textContent = violations.length + ' 条';
    el.guardEmpty.hidden = violations.length > 0;
    for (var i = 0; i < violations.length; i++) {
      var item = violations[i];
      var row = document.createElement('tr');
      row.className = 'violation-row';
      row.dataset.tone = item.enforced ? 'enforced' : 'alert';

      row.appendChild(make('td', 'mono', item.time || '—'));

      var target = make('td');
      target.appendChild(make('b', '', item.domain || item.remote_ip || '—'));
      if (item.remote_ip) {
        target.appendChild(make('small', 'mono', item.remote_ip +
          (item.remote_port ? ':' + item.remote_port : '')));
      }
      row.appendChild(target);

      var proc = make('td');
      proc.appendChild(make('span', '', item.process || '未知进程'));
      if (item.pid) {
        proc.appendChild(make('small', 'mono', 'PID ' + item.pid));
      }
      if (item.process_path) {
        proc.appendChild(make('small', 'mono ellipsis', item.process_path));
      }
      row.appendChild(proc);

      var route = make('td');
      route.appendChild(make('span', 'tag ' + (item.route === 'direct' ? 'danger' : ''),
        item.route_label || item.route || '—'));
      row.appendChild(route);

      var action = make('td');
      action.appendChild(make('span', 'tag ' + (item.enforced ? 'ok' : 'warn'),
        item.action_label || item.action || '—'));
      row.appendChild(action);

      var detail = make('td');
      detail.appendChild(make('span', '', item.reason || ''));
      if (item.scope) {
        detail.appendChild(make('small', '', '作用域：' + item.scope));
      }
      if (item.detail) {
        detail.appendChild(make('small', '', item.detail));
      }
      row.appendChild(detail);

      el.guardViolations.appendChild(row);
    }
  }

  function collectGuardPolicy() {
    var policy = (state.guard && state.guard.policy) || {};
    var rules = [];
    var cards = el.guardRules.querySelectorAll('.guard-rule');
    for (var i = 0; i < cards.length; i++) {
      var card = cards[i];
      var source = null;
      var originals = (policy.rules || []);
      for (var r = 0; r < originals.length; r++) {
        if (originals[r].id === card.dataset.ruleId) {
          source = originals[r];
          break;
        }
      }
      if (!source) continue;
      var toggle = card.querySelector('[data-role="rule-toggle"]');
      var action = card.querySelector('[data-role="rule-action"]');
      var boxes = card.querySelectorAll('.guard-rule-domains');
      var scopeProcess = [];
      var scopeDomains = [];
      if (boxes.length > 0) {
        scopeProcess = readScopeChips(boxes[0]);
      }
      if (boxes.length > 1) {
        scopeDomains = readScopeChips(boxes[1]);
      }
      rules.push({
        id: source.id,
        label: source.label,
        description: source.description,
        enabled: toggle ? toggle.checked : true,
        scope_process: scopeProcess,
        scope_domains: scopeDomains,
        scope_ips: source.scope_ips || [],
        domains: scopeDomains,
        processes: scopeProcess,
        action: action ? action.value : (source.action || 'firewall')
      });
    }
    return {
      enabled: el.guardEnabled.checked,
      mode: el.guardMode.value,
      dry_run: el.guardDryRun.checked,
      proxy_egress: collectGuardEgress(),
      trusted_processes: policy.trusted_processes || [],
      rules: rules
    };
  }

  function readScopeChips(box) {
    var out = [];
    var chips = box.querySelectorAll('.chip');
    for (var i = 0; i < chips.length; i++) {
      var text = (chips[i].textContent || '').trim();
      if (!text || text === '未限定' || text.charAt(0) === '+') continue;
      out.push(text);
    }
    return out;
  }

  async function saveGuardPolicy() {
    el.guardSave.disabled = true;
    try {
      var payload = collectGuardPolicy();
      var data = await api('/api/guard/policy', {
        method: 'POST',
        body: JSON.stringify(payload)
      });
      state.guard = data;
      renderGuard(data);
      showAlert('防护策略已保存。', 'ok', 'guard-saved');
    } catch (err) {
      showAlert(err.message, 'error', 'guard-save');
    } finally {
      el.guardSave.disabled = false;
    }
  }

  async function guardBlockTarget() {
    var ip = el.guardBlockIp.value.trim();
    if (!ip) {
      showAlert('请先填写要阻断的目标 IP。', 'warn', 'guard-block');
      return;
    }
    el.guardBlock.disabled = true;
    try {
      var data = await api('/api/guard/enforce', {
        method: 'POST',
        body: JSON.stringify({ action: 'block', ip: ip })
      });
      state.guard = data;
      renderGuard(data);
      el.guardBlockIp.value = '';
      showAlert(data.detail || '已提交阻断。', 'ok', 'guard-block');
    } catch (err) {
      showAlert(err.message, 'error', 'guard-block');
    } finally {
      el.guardBlock.disabled = false;
    }
  }

  async function guardRollbackAll() {
    el.guardRollback.disabled = true;
    try {
      var data = await api('/api/guard/enforce', {
        method: 'POST',
        body: JSON.stringify({ action: 'rollback' })
      });
      state.guard = data;
      renderGuard(data);
      showAlert(data.detail || '已回滚。', 'ok', 'guard-rollback');
    } catch (err) {
      showAlert(err.message, 'error', 'guard-rollback');
    } finally {
      el.guardRollback.disabled = false;
    }
  }

  function handleGuardRuleAction(event) {
    var target = event.target;
    if (!target) return;
    var role = target.getAttribute('data-role');
    if (role === 'rule-toggle') {
      var card = target.closest('.guard-rule');
      if (card) card.classList.toggle('is-off', !target.checked);
      return;
    }
    if (role === 'egress-remove') {
      var list = collectGuardEgress();
      var index = parseInt(target.getAttribute('data-index'), 10);
      if (!isNaN(index) && index >= 0 && index < list.length) {
        list.splice(index, 1);
        applyGuardEgress(list);
      }
      return;
    }
    if (role === 'rule-domain-add' || role === 'rule-process-add') {
      var holder = target.closest('.guard-rule');
      if (!holder) return;
      var isProcess = role === 'rule-process-add';
      var input = holder.querySelector(
        isProcess ? '[data-role="rule-process-input"]' : '[data-role="rule-domain-input"]'
      );
      if (!input) return;
      var value = (input.value || '').trim();
      if (!value) return;
      var boxes = holder.querySelectorAll('.guard-rule-domains');
      var box = isProcess ? boxes[0] : boxes[1];
      if (!box) return;
      var placeholder = null;
      var chips = box.querySelectorAll('.chip');
      for (var i = 0; i < chips.length; i++) {
        if ((chips[i].textContent || '').trim() === '未限定') {
          placeholder = chips[i];
          break;
        }
      }
      var chip = make('span', 'chip', value);
      if (placeholder) {
        box.replaceChild(chip, placeholder);
      } else {
        box.insertBefore(chip, box.firstChild);
      }
      input.value = '';
      return;
    }
  }

  function applyGuardEgress(list) {
    if (!state.guard) state.guard = {};
    if (!state.guard.policy) state.guard.policy = {};
    state.guard.policy.proxy_egress = list;
    renderGuardEgress(list);
  }

  function addGuardEgress() {
    var text = (el.guardEgressInput.value || '').trim();
    if (!text) {
      showAlert('请先填写代理出口地址，例如 127.0.0.1:7890。', 'warn', 'guard-egress');
      return;
    }
    var list = collectGuardEgress();
    for (var i = 0; i < list.length; i++) {
      if (list[i].host === text) {
        showAlert('这个代理出口已经存在。', 'warn', 'guard-egress');
        return;
      }
    }
    var host = text;
    var port = null;
    if (text.charAt(0) === '[') {
      var end = text.indexOf(']');
      if (end > 0) {
        host = text.slice(1, end);
        var rest = text.slice(end + 1);
        if (rest.charAt(0) === ':' && rest.slice(1).match(/^\d+$/)) {
          port = parseInt(rest.slice(1), 10);
        }
      }
    } else if (text.indexOf(':') >= 0 && text.split(':').length === 2) {
      var parts = text.split(':');
      host = parts[0];
      if (parts[1].match(/^\d+$/)) port = parseInt(parts[1], 10);
    }
    list.push({ host: host, port: port, label: '' });
    applyGuardEgress(list);
    el.guardEgressInput.value = '';
  }

  // ---------------------------------------------------------------- 访客
  var visitorRows = [];

  async function refreshVisitors() {
    if (state.visitorsLoading) return;
    state.visitorsLoading = true;
    try {
      var query = '?limit=200';
      if (el.visitorsSource && el.visitorsSource.value) {
        query += '&source=' + encodeURIComponent(el.visitorsSource.value);
      }
      if (el.visitorsRisk && el.visitorsRisk.value) {
        query += '&risk=' + encodeURIComponent(el.visitorsRisk.value);
      }
      query += '&sort=' + encodeURIComponent(
        (el.visitorsSort && el.visitorsSort.value) || 'recent'
      );
      var data = await api('/api/visitors' + query);
      visitorRows = data.visitors || [];
      renderVisitors(visitorRows);
      renderVisitorMetrics(data.stats || {});
      if (el.visitorsSummary) {
        var stats = data.stats || {};
        el.visitorsSummary.textContent =
          '共 ' + fmtInt(stats.total || 0) + ' 位访客，其中高危 '
          + fmtInt((stats.risks || {}).high || 0) + ' 位；画像在本机计算，不产生外部请求。';
      }
    } catch (err) {
      showAlert(err.message, 'error', 'visitors');
    } finally {
      state.visitorsLoading = false;
    }
  }

  // ---------------------------------------------------------------- 跨访客关联
  var CLUSTER_KIND_LABELS = {
    ja3: '同一 TLS 指纹',
    timing: '同一机械节奏',
    domain: '同一解析域名',
    user_agent: '同一 User-Agent',
    asn: '同一 ASN'
  };

  //: 依据强弱顺序：TLS 指纹 > 机械节奏 > 解析域名 > User-Agent > ASN
  var CLUSTER_STRENGTH_NOTE = '关联依据强弱依次是 TLS 指纹 > 机械节奏 > 解析域名 > '
    + 'User-Agent > ASN；ASN 只说明同机房，不等于同一个人；'
    + '共享域名也可能是 CDN 或虚拟主机。';

  var CLUSTER_CONFIDENCE_LABELS = { high: '高', medium: '中', low: '低' };

  //: 请求节奏的形态说法
  var TIMING_PATTERN_LABELS = {
    steady: '机械节奏（疑似自动化）',
    bursty: '突发型',
    mixed: '不规则（像真人）',
    unknown: '样本不足，暂无结论'
  };

  function clusterConfidenceClass(confidence) {
    if (confidence === 'high') return 'is-high';
    if (confidence === 'medium') return 'is-medium';
    if (confidence === 'low') return 'is-low';
    return 'is-unknown';
  }

  async function refreshClusters() {
    if (state.clustersLoading) return;
    if (state.view !== 'visitors') return;
    state.clustersLoading = true;
    try {
      var data = await api('/api/visitors/clusters?limit=50');
      renderClusters(data.clusters || [], data.stats || {});
    } catch (err) {
      /* 读取失败时保留上一次内容 */
    } finally {
      state.clustersLoading = false;
    }
  }

  function clusterValueText(value) {
    var text = String(value || '');
    if (!text) return '—';
    if (text.length <= 18) return text;
    return text.slice(0, 18) + '…';
  }

  function renderClusters(clusters, stats) {
    clearNode(el.clusterBody);
    el.clusterEmpty.hidden = clusters.length > 0;

    var ipTotal = 0;
    for (var s = 0; s < clusters.length; s++) {
      ipTotal += (clusters[s].ips || []).length;
    }
    var tracked = Number(stats.clustered_ips || 0);
    if (!tracked) tracked = ipTotal;
    el.clusterCount.textContent = clusters.length + ' 个关联组 · 涉及 ' +
      fmtInt(tracked) + ' 个 IP';

    for (var i = 0; i < clusters.length; i++) {
      var group = clusters[i];
      var tr = document.createElement('tr');
      tr.className = 'cluster-row';
      tr.dataset.kind = group.kind || '';

      var basisCell = make('td');
      basisCell.appendChild(make('span', 'cluster-basis',
        group.label || CLUSTER_KIND_LABELS[group.kind] || group.kind || '未知依据'));
      var valueText = clusterValueText(group.value);
      var valueEl = make('span', 'cluster-value mono', valueText);
      valueEl.title = String(group.value || '');
      basisCell.appendChild(valueEl);
      tr.appendChild(basisCell);

      // 置信度：只表达"有多可能是同一客户端"，不做"就是同一个人"的断言
      var confidenceCell = make('td', 'cluster-confidence-cell');
      var confidence = String(group.confidence || '').toLowerCase();
      var badge = make('span', 'cluster-confidence ' + clusterConfidenceClass(confidence),
        group.confidence_label || CLUSTER_CONFIDENCE_LABELS[confidence] || '未知');
      var reasons = group.confidence_reasons || [];
      badge.title = reasons.length ? reasons.join('；') : '没有更多说明';
      confidenceCell.appendChild(badge);
      var score = group.confidence_score;
      if (score !== undefined && score !== null && isFinite(Number(score))) {
        confidenceCell.appendChild(make('span', 'cluster-confidence-score mono',
          Number(score).toFixed(2)));
      }
      tr.appendChild(confidenceCell);

      tr.appendChild(make('td', 'cluster-count-cell', fmtInt(group.count || 0)));

      var ipCell = make('td', 'cluster-ips');
      var ips = group.ips || [];
      var shown = Math.min(ips.length, 6);
      for (var p = 0; p < shown; p++) {
        var ip = make('button', 'cluster-ip mono', ips[p]);
        ip.type = 'button';
        ip.dataset.ip = ips[p];
        ip.title = '查看 ' + ips[p] + ' 的访客画像';
        ipCell.appendChild(ip);
      }
      if (ips.length > shown) {
        ipCell.appendChild(make('span', 'cluster-more', '…'));
      }
      tr.appendChild(ipCell);

      var domainCell = make('td', 'cluster-domains');
      var domains = group.domains || [];
      var dShown = Math.min(domains.length, 3);
      for (var d = 0; d < dShown; d++) {
        var domain = make('span', 'cluster-domain', domains[d]);
        domain.title = domains[d];
        domainCell.appendChild(domain);
      }
      if (domains.length > dShown) {
        domainCell.appendChild(make('span', 'cluster-more', '…'));
      }
      if (!domains.length) {
        domainCell.appendChild(make('span', 'flow-http-none', '—'));
      }
      tr.appendChild(domainCell);

      var flagCell = make('td', 'cluster-flags');
      if (group.is_datacenter) {
        flagCell.appendChild(make('span', 'tag warn', '机房'));
      }
      if (group.is_vpn) {
        flagCell.appendChild(make('span', 'tag danger', 'VPN'));
      }
      var countries = group.countries || [];
      if (countries.length) {
        flagCell.appendChild(make('span', 'cluster-country', countries.join(' · ')));
      }
      if (!flagCell.childNodes.length) {
        flagCell.appendChild(make('span', 'flow-http-none', '—'));
      }
      tr.appendChild(flagCell);

      el.clusterBody.appendChild(tr);
    }

    var minMembers = Number(stats.min_members || 2);
    el.clusterFoot.textContent = clusters.length
      ? '关联组共 ' + fmtInt(clusters.length) + ' 组，涉及 ' + fmtInt(tracked) +
        ' 个 IP；至少需要 ' + fmtInt(minMembers) + ' 个 IP 共享同一特征才会成组。'
      : '至少需要 ' + fmtInt(minMembers) + ' 个 IP 共享同一特征才会成组。';
  }

  // ---------------------------------------------------------------- 解析历史
  // 本机被动 DNS：只覆盖这台机器抓到的解析，不发任何外部请求。
  async function refreshDnsHistory() {
    if (state.dnsLoading) return;
    if (state.view !== 'visitors') return;
    state.dnsLoading = true;
    try {
      var data = await api('/api/dns/history');
      renderDnsHistory(data || {});
    } catch (err) {
      /* 读取失败时保留上一次内容 */
    } finally {
      state.dnsLoading = false;
    }
  }

  function renderDnsHistory(data) {
    var stats = data.stats || {};
    var recent = data.recent || [];
    clearNode(el.dnsBody);
    el.dnsEmpty.hidden = recent.length > 0;

    var domains = Number(stats.domains || 0);
    var links = Number(stats.links || 0);
    el.dnsCount.textContent = fmtInt(domains) + ' 个域名 · ' + fmtInt(links) + ' 条解析';

    for (var i = 0; i < recent.length; i++) {
      var item = recent[i] || {};
      var tr = document.createElement('tr');
      tr.className = 'dns-row';

      var domainCell = make('td');
      var name = String(item.domain || '—');
      var domainTag = make('span', 'cluster-domain', name);
      domainTag.title = name;
      domainCell.appendChild(domainTag);
      tr.appendChild(domainCell);

      var ipCell = make('td', 'cluster-ips');
      var ips = item.ips || [];
      var shown = Math.min(ips.length, 6);
      for (var p = 0; p < shown; p++) {
        var ip = make('button', 'cluster-ip mono', ips[p]);
        ip.type = 'button';
        ip.dataset.ip = ips[p];
        ip.title = '查看 ' + ips[p] + ' 的访客画像';
        ipCell.appendChild(ip);
      }
      if (ips.length > shown) {
        ipCell.appendChild(make('span', 'cluster-more', '…'));
      }
      if (!ips.length) {
        ipCell.appendChild(make('span', 'flow-http-none', '—'));
      }
      tr.appendChild(ipCell);

      tr.appendChild(make('td', 'cluster-count-cell', fmtInt(item.count || 0)));
      tr.appendChild(make('td', 'dns-time', fmtHostTime(item.last_seen)));

      el.dnsBody.appendChild(tr);
    }

    el.dnsFoot.textContent = recent.length
      ? '本机共记到 ' + fmtInt(domains) + ' 个域名、' + fmtInt(links)
        + ' 条解析；只覆盖这台机器，不发任何外部请求。'
      : '解析历史只来自本机抓到的 DNS 应答，不发任何外部请求。';
  }

  function visitorRiskTag(risk) {
    var map = { high: 'danger', medium: 'warn', low: 'ok', unknown: '' };
    var labels = { high: '高危', medium: '可疑', low: '普通', unknown: '未知' };
    return make('span', 'tag ' + (map[risk] || ''), labels[risk] || risk || '—');
  }

  function visitorKindTags(attribution) {
    var box = make('span', 'visitor-kinds');
    if (!attribution) {
      box.appendChild(make('span', 'chip muted', '未查询'));
      return box;
    }
    var kinds = [];
    if (attribution.is_datacenter) kinds.push({ text: '机房', cls: 'warn' });
    if (attribution.is_vpn) kinds.push({ text: 'VPN', cls: 'danger' });
    if (attribution.is_proxy) kinds.push({ text: '代理', cls: 'danger' });
    if (attribution.is_tor) kinds.push({ text: 'Tor', cls: 'danger' });
    if (attribution.is_abuser) kinds.push({ text: '滥用源', cls: 'danger' });
    if (!kinds.length) {
      box.appendChild(make('span', 'chip muted', '未判定'));
      return box;
    }
    for (var i = 0; i < kinds.length; i++) {
      box.appendChild(make('span', 'chip ' + kinds[i].cls, kinds[i].text));
    }
    return box;
  }

  function visitorLocation(attribution) {
    if (!attribution) return '—';
    var bits = [];
    if (attribution.country) bits.push(attribution.country);
    if (attribution.city) bits.push(attribution.city);
    var place = bits.join(' · ') || '—';
    var org = attribution.org || attribution.asn || '';
    return org ? place + '（' + org + '）' : place;
  }

  function visitorBehavior(row) {
    var bits = [];
    if (row.port_count) bits.push(row.port_count + ' 端口');
    if (row.service_count) bits.push(row.service_count + ' 服务');
    if (row.path_count) bits.push(row.path_count + ' 路径');
    if (row.ja3 && row.ja3.length) bits.push(row.ja3.length + ' 指纹');
    var agents = row.user_agents || [];
    var text = bits.join(' · ') || '—';
    if (agents.length) text += ' · ' + agents[0].slice(0, 40);
    return text;
  }

  function renderVisitors(rows) {
    clearNode(el.visitorsBody);
    el.visitorsEmpty.hidden = rows.length > 0;
    for (var i = 0; i < rows.length; i++) {
      var row = rows[i];
      var tr = document.createElement('tr');
      tr.className = 'visitor-row';
      tr.dataset.ip = row.ip;

      var ipCell = make('td');
      ipCell.appendChild(make('b', 'mono', row.ip));
      var sources = row.sources || [];
      if (sources.length) {
        ipCell.appendChild(make('small', '', sources.join('、')));
      }
      if (row.ip_source === 'peer' && sources.indexOf('capture') < 0) {
        ipCell.appendChild(make('small', '', '直连对端'));
      }
      tr.appendChild(ipCell);

      var locCell = make('td');
      locCell.appendChild(make('span', '', visitorLocation(row.attribution)));
      if (row.attribution && row.attribution.ptr) {
        locCell.appendChild(make('small', 'mono ellipsis', row.attribution.ptr));
      }
      tr.appendChild(locCell);

      var kindCell = make('td');
      kindCell.appendChild(visitorKindTags(row.attribution));
      tr.appendChild(kindCell);

      var riskCell = make('td');
      riskCell.appendChild(visitorRiskTag(row.risk));
      if (row.risk_reasons && row.risk_reasons.length) {
        riskCell.appendChild(make('small', 'ellipsis', row.risk_reasons[0]));
      }
      tr.appendChild(riskCell);

      var behaviorCell = make('td');
      behaviorCell.appendChild(make('span', '', visitorBehavior(row)));
      tr.appendChild(behaviorCell);

      var dataCell = make('td', 'right');
      dataCell.appendChild(make('b', '', fmtInt(row.connections) + ' / ' + fmtBytes(row.bytes)));
      tr.appendChild(dataCell);

      var timeCell = make('td');
      timeCell.appendChild(make('span', 'mono', row.last_time || '—'));
      timeCell.appendChild(make('small', '', '首次 ' + (row.first_time || '—')));
      tr.appendChild(timeCell);

      el.visitorsBody.appendChild(tr);
    }
    if (el.visitorsFoot) {
      el.visitorsFoot.textContent = rows.length
        ? '共 ' + rows.length + ' 位访客。点击一行查看画像；勾选后可批量反查。'
        : '访客画像在本机计算，不产生任何外部请求。';
    }
  }

  function renderVisitorMetrics(stats) {
    clearNode(el.visitorsMetrics);
    var risks = stats.risks || {};
    var items = [
      { label: '访客总数', value: fmtInt(stats.total || 0), tone: '' },
      { label: '高危', value: fmtInt(risks.high || 0), tone: (risks.high || 0) > 0 ? 'danger' : '' },
      { label: '可疑', value: fmtInt(risks.medium || 0), tone: (risks.medium || 0) > 0 ? 'warn' : '' },
      { label: '机房来源', value: fmtInt(stats.datacenter || 0), tone: '' },
      { label: '待反查', value: fmtInt(stats.pending || 0), tone: '' }
    ];
    for (var i = 0; i < items.length; i++) {
      var card = make('div', 'visitor-metric');
      if (items[i].tone) card.dataset.tone = items[i].tone;
      card.appendChild(make('span', '', items[i].label));
      card.appendChild(make('strong', '', items[i].value));
      el.visitorsMetrics.appendChild(card);
    }
    var high = Number(risks.high || 0);
    el.navVisitorCount.hidden = high <= 0;
    el.navVisitorCount.textContent = fmtInt(high);
  }

  function visitorByIp(ip) {
    for (var i = 0; i < visitorRows.length; i++) {
      if (visitorRows[i].ip === ip) return visitorRows[i];
    }
    return null;
  }

  async function openVisitorDetail(ip) {
    try {
      var data = await api('/api/visitors/' + encodeURIComponent(ip));
      var row = data.visitor || visitorByIp(ip) || {};
      var attribution = row.attribution || {};
      el.visitorDrawerTitle.textContent = ip;
      el.visitorDrawerSub.textContent =
        (row.first_time || '') + ' → ' + (row.last_time || '');
      renderVisitorDetail(row);
      el.visitorMask.hidden = false;
      el.visitorDrawer.hidden = false;
      el.visitorDrawer.classList.add('open');
      el.visitorDrawerClose.focus();
    } catch (err) {
      showAlert(err.message, 'error', 'visitor-detail');
    }
  }

  function closeVisitorDetail() {
    el.visitorDrawer.classList.remove('open');
    el.visitorDrawer.hidden = true;
    el.visitorMask.hidden = true;
  }

  function detailBlock(title, rows) {
    var block = make('section', 'detail-block');
    block.appendChild(make('h3', '', title));
    var list = make('dl', 'detail-fields');
    for (var i = 0; i < rows.length; i++) {
      if (!rows[i][1]) continue;
      list.appendChild(make('dt', 'detail-k', rows[i][0]));
      list.appendChild(make('dd', 'detail-v', rows[i][1]));
    }
    block.appendChild(list);
    return block;
  }

  function renderVisitorDetail(row) {
    clearNode(el.visitorDrawerBody);
    var attribution = row.attribution || {};

    var actions = make('div', 'detail-actions');
    var lookupBtn = make('button', 'btn small', '反查归属');
    lookupBtn.type = 'button';
    lookupBtn.addEventListener('click', function () {
      runVisitorLookup([row.ip]);
    });
    var blockBtn = make('button', 'btn danger small', '加入防火墙阻断');
    blockBtn.type = 'button';
    blockBtn.addEventListener('click', function () {
      blockVisitor(row.ip);
    });
    actions.appendChild(lookupBtn);
    actions.appendChild(blockBtn);
    el.visitorDrawerBody.appendChild(actions);

    if (attribution.note) {
      var note = make('p', 'visitor-note', attribution.note);
      el.visitorDrawerBody.appendChild(note);
    }

    var reasons = row.risk_reasons || [];
    if (reasons.length) {
      var riskBlock = make('section', 'detail-block');
      riskBlock.appendChild(make('h3', '', '本地风险信号'));
      var list = make('ul', 'visitor-reasons');
      for (var i = 0; i < reasons.length; i++) {
        list.appendChild(make('li', '', reasons[i]));
      }
      riskBlock.appendChild(list);
      el.visitorDrawerBody.appendChild(riskBlock);
    }

    var profiles = row.tls_profiles || [];
    if (profiles.length) {
      var tlsBlock = make('section', 'detail-block');
      tlsBlock.appendChild(make('h3', '', 'TLS 客户端指纹'));
      for (var p = 0; p < profiles.length; p++) {
        var card = make('div', 'fingerprint-card');
        card.appendChild(make('b', '', profiles[p].label || '未知客户端'));
        card.appendChild(make('small', '', '置信度 ' + (profiles[p].label_confidence || 'low')));
        var facts = [];
        if (profiles[p].tls_version) facts.push(profiles[p].tls_version);
        if (profiles[p].cipher_count) facts.push(profiles[p].cipher_count + ' 个密码套件');
        if (profiles[p].alpn && profiles[p].alpn.length) facts.push('ALPN ' + profiles[p].alpn.join('/'));
        if (profiles[p].groups && profiles[p].groups.length) facts.push(profiles[p].groups.join('/'));
        card.appendChild(make('span', '', facts.join(' · ')));
        tlsBlock.appendChild(card);
      }
      if (row.ja3 && row.ja3.length) {
        tlsBlock.appendChild(make('p', 'tiny mono', 'JA3: ' + row.ja3.join('  ')));
      }
      el.visitorDrawerBody.appendChild(tlsBlock);
    }

    var clusters = row.clusters || [];
    if (clusters.length) {
      var clusterBlock = make('section', 'detail-block');
      clusterBlock.appendChild(make('h3', '', '跨访客关联'));
      var clusterList = make('div', 'cluster-detail-list');
      for (var c = 0; c < clusters.length; c++) {
        var group = clusters[c];
        var card = make('div', 'cluster-detail-card');
        var head = make('div', 'cluster-detail-head');
        head.appendChild(make('b', '', group.label || CLUSTER_KIND_LABELS[group.kind] || '未知依据'));
        head.appendChild(make('span', 'cluster-count-cell', fmtInt(group.count || 0) + ' 个 IP'));
        card.appendChild(head);
        var valueEl = make('span', 'cluster-value mono', clusterValueText(group.value));
        valueEl.title = String(group.value || '');
        card.appendChild(valueEl);
        var members = make('div', 'cluster-ips');
        var memberIps = group.ips || [];
        for (var m = 0; m < memberIps.length; m++) {
          var member = make('span', 'cluster-ip mono', memberIps[m]);
          member.title = memberIps[m] === row.ip ? '当前访客' : '同组 IP';
          if (memberIps[m] === row.ip) member.classList.add('is-self');
          members.appendChild(member);
        }
        card.appendChild(members);
        clusterList.appendChild(card);
      }
      clusterBlock.appendChild(clusterList);
      clusterBlock.appendChild(make('p', 'tiny', CLUSTER_STRENGTH_NOTE));
      el.visitorDrawerBody.appendChild(clusterBlock);
    }

    el.visitorDrawerBody.appendChild(detailBlock('访问行为', [
      ['连接数', String(row.connections || 0)],
      ['包数', String(row.packets || 0)],
      ['流量', fmtBytes(row.bytes || 0)],
      ['触达端口', (row.ports || []).join('、')],
      ['触达服务', (row.services || []).join('、')],
      ['请求方法', (row.methods || []).join('、')],
      ['访问路径', (row.paths || []).slice(0, 20).join('、')],
      ['状态码', (row.status_codes || []).join('、')],
      ['User-Agent', (row.user_agents || []).join(' | ')],
      ['来源', (row.sources || []).join('、')],
      ['IP 来源', row.ip_source === 'xff' ? '转发链（真实访客）' : '直连对端']
    ]));

    el.visitorDrawerBody.appendChild(detailBlock('归属信息', [
      ['国家 / 城市', [attribution.country, attribution.city].filter(Boolean).join(' · ')],
      ['ASN', attribution.asn],
      ['组织', attribution.org],
      ['网段', attribution.network],
      ['类型', attribution.company_type],
      ['机房', attribution.datacenter],
      ['PTR', attribution.ptr],
      ['分配时间', attribution.allocated],
      ['滥用评分', attribution.abuser_score !== undefined ? String(attribution.abuser_score) : ''],
      ['滥用邮箱', attribution.abuse_email],
      ['滥用电话', attribution.abuse_phone],
      ['数据来源', (attribution.sources || []).join('、')]
    ]));

    var errors = attribution.provider_errors || {};
    var errorKeys = Object.keys(errors);
    if (errorKeys.length) {
      var errBlock = make('section', 'detail-block');
      errBlock.appendChild(make('h3', '', '查询异常'));
      var errList = make('ul', 'visitor-reasons');
      for (var e = 0; e < errorKeys.length; e++) {
        errList.appendChild(make('li', '', errorKeys[e] + '：' + errors[errorKeys[e]]));
      }
      errBlock.appendChild(errList);
      el.visitorDrawerBody.appendChild(errBlock);
    }

    // 请求节奏：间隔像不像机器，只能说明"有多像自动化"
    var timing = row.timing || null;
    var timingBlock = make('section', 'detail-block');
    timingBlock.appendChild(make('h3', '', '请求节奏'));
    var timingSamples = Number((timing && timing.samples) || 0);
    var timingPattern = String((timing && timing.pattern) || 'unknown');
    if (!timing || !timingSamples || timingPattern === 'unknown') {
      timingBlock.appendChild(make('p', 'tiny', '连接次数还不够，暂无结论。'));
    } else {
      var timingList = make('dl', 'detail-fields');
      timingList.appendChild(make('dt', 'detail-k', '节奏形态'));
      timingList.appendChild(make('dd', 'detail-v',
        TIMING_PATTERN_LABELS[timingPattern] || timingPattern));
      timingList.appendChild(make('dt', 'detail-k', '样本数'));
      timingList.appendChild(make('dd', 'detail-v', fmtInt(timingSamples) + ' 个连接间隔'));
      var medianText = fmtMillis((timing && timing.median_ms) || 0);
      if (medianText) {
        timingList.appendChild(make('dt', 'detail-k', '中位间隔'));
        timingList.appendChild(make('dd', 'detail-v', medianText));
      }
      var cvValue = Number((timing && timing.cv) || 0);
      timingList.appendChild(make('dt', 'detail-k', '间隔波动'));
      timingList.appendChild(make('dd', 'detail-v', cvValue.toFixed(2) + '（越低越规律）'));
      timingBlock.appendChild(timingList);
      timingBlock.appendChild(make('p', 'tiny',
        '节奏只说明访问间隔像不像机器，不等于同一个人。'));
    }
    el.visitorDrawerBody.appendChild(timingBlock);

    // DNS 解析历史：这个 IP 解析自哪些域名、还与哪些 IP 共享域名
    var dnsBlock = make('section', 'detail-block');
    dnsBlock.appendChild(make('h3', '', 'DNS 解析历史'));
    var dnsDomains = row.dns_domains || [];
    var sharedIps = row.shared_ips || [];
    if (!dnsDomains.length && !sharedIps.length) {
      dnsBlock.appendChild(make('p', 'tiny', '本机没有抓到过相关解析。'));
    } else {
      if (dnsDomains.length) {
        dnsBlock.appendChild(make('p', 'detail-sublabel', '解析自这些域名'));
        var dnsDomainRow = make('div', 'cluster-ips');
        for (var dn = 0; dn < dnsDomains.length; dn++) {
          var dnsDomain = make('span', 'cluster-domain', dnsDomains[dn]);
          dnsDomain.title = dnsDomains[dn];
          dnsDomainRow.appendChild(dnsDomain);
        }
        dnsBlock.appendChild(dnsDomainRow);
      }
      if (sharedIps.length) {
        dnsBlock.appendChild(make('p', 'detail-sublabel', '共享过域名的其它 IP'));
        var dnsIpRow = make('div', 'cluster-ips');
        for (var sh = 0; sh < sharedIps.length; sh++) {
          var sharedIp = make('button', 'cluster-ip mono', sharedIps[sh]);
          sharedIp.type = 'button';
          sharedIp.dataset.ip = sharedIps[sh];
          sharedIp.title = '查看 ' + sharedIps[sh] + ' 的访客画像';
          dnsIpRow.appendChild(sharedIp);
        }
        dnsBlock.appendChild(dnsIpRow);
        dnsBlock.appendChild(make('p', 'tiny',
          '与它共享过域名的其它 IP —— 同一套基础设施的不同出口；'
          + '共享域名也可能来自 CDN 或虚拟主机，不等于同一个人。'));
      }
    }
    el.visitorDrawerBody.appendChild(dnsBlock);
  }

  async function runVisitorLookup(ips) {
    if (!ips.length) {
      showAlert('没有可反查的访客。', 'warn', 'visitor-lookup');
      return;
    }
    el.visitorsLookup.disabled = true;
    try {
      var data = await api('/api/visitors/lookup', {
        method: 'POST',
        body: JSON.stringify({ ips: ips })
      });
      showAlert(
        '已提交 ' + (data.submitted || []).length + ' 个查询'
        + ((data.reused || []).length ? '，' + data.reused.length + ' 个命中缓存' : '')
        + '。结果会在几秒内出现在列表里。',
        'ok', 'visitor-lookup'
      );
      setTimeout(refreshVisitors, 1500);
    } catch (err) {
      showAlert(err.message, 'error', 'visitor-lookup');
    } finally {
      el.visitorsLookup.disabled = false;
    }
  }

  async function blockVisitor(ip) {
    try {
      var data = await api('/api/visitors/' + encodeURIComponent(ip) + '/block', {
        method: 'POST',
        body: JSON.stringify({})
      });
      showAlert(data.detail || '已加入防火墙阻断。', 'ok', 'visitor-block');
    } catch (err) {
      showAlert(err.message, 'error', 'visitor-block');
    }
  }

  async function refreshAttributionConfig() {
    try {
      var data = await api('/api/attribution/config');
      clearNode(el.attributionConfig);
      var quota = data.quota || {};

      var autoRow = make('label', 'switch-field');
      var autoInput = document.createElement('input');
      autoInput.type = 'checkbox';
      autoInput.checked = !!data.auto_lookup;
      autoInput.addEventListener('change', function () {
        saveAttributionConfig({ auto_lookup: autoInput.checked });
      });
      autoRow.appendChild(autoInput);
      autoRow.appendChild(make('span', 'switch'));
      var autoText = make('span', 'switch-text');
      autoText.appendChild(make('b', '', '新访客自动反查'));
      autoText.appendChild(make('small', '', '关闭时不会产生任何外部请求'));
      autoRow.appendChild(autoText);
      el.attributionConfig.appendChild(autoRow);

      var blockRow = make('label', 'switch-field');
      var blockInput = document.createElement('input');
      blockInput.type = 'checkbox';
      blockInput.checked = !!data.auto_blacklist;
      blockInput.addEventListener('change', function () {
        saveAttributionConfig({ auto_blacklist: blockInput.checked });
      });
      blockRow.appendChild(blockInput);
      blockRow.appendChild(make('span', 'switch'));
      var blockText = make('span', 'switch-text');
      blockText.appendChild(make('b', '', '高风险访客自动拉黑'));
      blockText.appendChild(make('small', '', '机房来源且滥用评分高时自动阻断入站'));
      blockRow.appendChild(blockText);
      el.attributionConfig.appendChild(blockRow);

      el.attributionKey.value = '';
      el.attributionKey.placeholder = data.key_configured
        ? '已配置（留空保持不变）'
        : '未配置则只能查到归属与地理';

      el.attributionQuota.textContent =
        '今日剩余 ' + fmtInt(quota.remaining || 0) + ' / ' + fmtInt(quota.limit || 0)
        + (quota.exhausted ? ' · 已用尽' : '');
      el.attributionQuota.className = 'panel-count' + (quota.exhausted ? ' danger' : '');
    } catch (err) {
      /* 配置读取失败时保留上次内容 */
    }
  }

  async function saveAttributionConfig(payload) {
    try {
      await api('/api/attribution/config', {
        method: 'POST',
        body: JSON.stringify(payload)
      });
      await refreshAttributionConfig();
      showAlert('反查配置已保存。', 'ok', 'attribution-config');
    } catch (err) {
      showAlert(err.message, 'error', 'attribution-config');
    }
  }

  async function saveAttributionKey() {
    var key = (el.attributionKey.value || '').trim();
    if (!key) {
      showAlert('请输入 ipapi.is 的 API Key。', 'warn', 'attribution-key');
      return;
    }
    await saveAttributionConfig({ api_key: key });
    el.attributionKey.value = '';
  }

  async function importWebLog() {
    var path = (el.weblogPath.value || '').trim();
    if (!path) {
      showAlert('请先填写日志文件路径。', 'warn', 'weblog');
      return;
    }
    el.weblogImportBtn.disabled = true;
    el.weblogResult.textContent = '正在解析…';
    try {
      var data = await api('/api/visitors/import-log', {
        method: 'POST',
        body: JSON.stringify({ path: path, format: el.weblogFormat.value || 'auto' })
      });
      el.weblogResult.textContent =
        '解析 ' + fmtInt(data.total) + ' 行，纳入 ' + fmtInt(data.accepted)
        + ' 条访客记录' + (data.skipped ? '，跳过 ' + fmtInt(data.skipped) + ' 条内网地址' : '')
        + '。';
      showAlert('访问日志已导入。', 'ok', 'weblog');
      await refreshVisitors();
    } catch (err) {
      el.weblogResult.textContent = '导入失败：' + err.message;
      showAlert(err.message, 'error', 'weblog');
    } finally {
      el.weblogImportBtn.disabled = false;
    }
  }

  async function importSystemProxy() {
    el.guardImportProxy.disabled = true;
    try {
      var data = await api('/api/guard/system-proxy');
      var found = (data.endpoints || []).concat(data.winhttp || []);
      if (!found.length) {
        showAlert('没有读到系统代理设置，可以手动填写代理出口。', 'warn', 'guard-proxy');
        return;
      }
      var list = collectGuardEgress();
      for (var i = 0; i < found.length; i++) {
        var host = found[i].host;
        if (!host) continue;
        var exists = false;
        for (var j = 0; j < list.length; j++) {
          if (list[j].host === host && (list[j].port || null) === (found[i].port || null)) {
            exists = true;
            break;
          }
        }
        if (!exists) {
          list.push({ host: host, port: found[i].port || null, label: found[i].label || '' });
        }
      }
      applyGuardEgress(list);
      showAlert('已导入系统代理设置，记得保存策略。', 'ok', 'guard-proxy');
    } catch (err) {
      showAlert(err.message, 'error', 'guard-proxy');
    } finally {
      el.guardImportProxy.disabled = false;
    }
  }

  // ---------------------------------------------------------------- 域名阻断
  function parseDomainInput(text) {
    var raw = String(text || '');
    var parts = raw.split(/[\s,;]+/);
    var list = [];
    for (var i = 0; i < parts.length; i++) {
      var item = parts[i].trim();
      if (!item) continue;
      if (list.indexOf(item) < 0) list.push(item);
    }
    return list;
  }

  async function refreshHosts() {
    if (state.hostsBusy) return;
    state.hostsBusy = true;
    try {
      var data = await api('/api/hosts');
      state.hosts = data;
      renderHosts(data);
    } catch (err) {
      showAlert(err.message, 'error', 'hosts');
    } finally {
      state.hostsBusy = false;
    }
  }

  function renderHosts(data) {
    if (!data) return;
    var entries = data.entries || [];
    var admin = data.admin === true;
    el.hostsPath.textContent = data.path || '—';
    el.hostsPath.title = data.path || '';
    el.hostsTotal.textContent = fmtInt(data.count || entries.length);
    el.hostsCount.textContent = fmtInt(data.count || entries.length) + ' 条';
    el.hostsAdmin.className = 'tag ' + (admin ? 'ok' : 'danger');
    el.hostsAdmin.textContent = admin ? '管理员权限' : '无管理员权限';
    el.hostsDetail.textContent = data.detail || '';

    if (!admin) {
      el.hostsWarning.hidden = false;
      el.hostsWarning.textContent = '当前进程没有管理员权限，写入 hosts 会被系统拒绝。'
        + '请以管理员身份重启应用后再试；也可以先用「演练模式」确认要写什么。';
    } else {
      el.hostsWarning.hidden = true;
      el.hostsWarning.textContent = '';
    }

    // 写操作在没有权限时置灰，但给出明确原因而不是静默失败。
    el.hostsBlock.disabled = !admin;
    el.hostsUnblock.disabled = !admin;
    el.hostsClear.disabled = !admin;

    clearNode(el.hostsBody);
    el.hostsEmpty.hidden = entries.length > 0;
    for (var i = 0; i < entries.length; i++) {
      var entry = entries[i] || {};
      var tr = document.createElement('tr');
      tr.className = 'hosts-row';

      var domainCell = make('td');
      domainCell.appendChild(make('b', 'mono', entry.domain || '—'));
      tr.appendChild(domainCell);

      tr.appendChild(make('td', 'mono', entry.address || '0.0.0.0'));
      tr.appendChild(make('td', 'hosts-note-cell', entry.note || '—'));

      var timeCell = make('td', 'mono', fmtHostTime(entry.added_at));
      timeCell.title = entry.added_at ? String(entry.added_at) : '';
      tr.appendChild(timeCell);

      var actionCell = make('td', 'right');
      var button = make('button', 'btn ghost small', '解除');
      button.type = 'button';
      button.dataset.domain = entry.domain || '';
      button.disabled = !admin;
      actionCell.appendChild(button);
      tr.appendChild(actionCell);

      el.hostsBody.appendChild(tr);
    }

    el.hostsFoot.textContent = entries.length
      ? '受管区块共 ' + fmtInt(entries.length) + ' 条；区块之外的原有条目不受影响。'
      : '受管区块是空的；本工具只管理带标记的区块，不会动你自己写的条目。';
  }

  function fmtHostTime(value) {
    var number = Number(value || 0);
    if (!number) return '—';
    var date = new Date(number * 1000);
    if (isNaN(date.getTime())) return '—';
    return date.toLocaleString('zh-CN', { hour12: false });
  }

  function hostsRequest(path, body, label) {
    if (state.hostsBusy) return;
    state.hostsBusy = true;
    el.hostsBlock.disabled = true;
    el.hostsUnblock.disabled = true;
    el.hostsClear.disabled = true;
    api(path, { body: body })
      .then(function (data) {
        showAlert(data.detail || label, data.ok === false ? 'warn' : 'ok', 'hosts');
        return refreshHosts();
      })
      .catch(function (err) {
        showAlert(err.message, 'error', 'hosts');
        return refreshHosts();
      })
      .then(function () {
        state.hostsBusy = false;
        renderHosts(state.hosts || {});
      });
  }

  function hostsBlockDomains() {
    var domains = parseDomainInput(el.hostsDomains.value);
    if (!domains.length) {
      showAlert('请先填写要阻断的域名，多个域名用逗号、空格或换行分隔。', 'warn', 'hosts');
      return;
    }
    hostsRequest('/api/hosts/block', {
      domains: domains,
      address: (el.hostsAddress.value || '').trim() || '0.0.0.0',
      note: (el.hostsNote.value || '').trim(),
      dry_run: el.hostsDryRun.checked
    }, '已提交阻断。');
  }

  function hostsUnblockDomains() {
    var domains = parseDomainInput(el.hostsDomains.value);
    if (!domains.length) {
      showAlert('请先填写要解除的域名，多个域名用逗号、空格或换行分隔。', 'warn', 'hosts');
      return;
    }
    hostsRequest('/api/hosts/unblock', {
      domains: domains,
      dry_run: el.hostsDryRun.checked
    }, '已提交解除。');
  }

  function hostsClearAll() {
    if (!window.confirm('确定清空 hosts 受管区块里的全部记录吗？区块之外的原有条目不受影响。')) return;
    hostsRequest('/api/hosts/clear', {
      dry_run: el.hostsDryRun.checked
    }, '已提交清空。');
  }

  // ---------------------------------------------------------------- 告警推送
  var ALERT_RULE_LABELS = {
    guard: '绕过代理',
    visitor: '访客拉黑',
    cluster: '关联攻击组',
    hosts: '域名阻断',
    system: '系统事件'
  };

  var ALERT_TYPE_LABELS = {
    webhook: 'Webhook',
    file: '本地文件',
    console: '终端'
  };

  var ALERT_LEVEL_LABELS = {
    info: '提示',
    warning: '警告',
    critical: '严重'
  };

  var ALERT_STATUS_LABELS = {
    sent: '已投递',
    partial: '部分成功',
    failed: '失败',
    dropped: '已丢弃',
    pending: '等待中',
    no_channel: '无渠道'
  };

  async function refreshAlerts() {
    if (state.alertsBusy) return;
    state.alertsBusy = true;
    try {
      var data = await api('/api/alerts?limit=100');
      state.alerts = data;
      renderAlerts(data);
    } catch (err) {
      showAlert(err.message, 'error', 'alerts');
    } finally {
      state.alertsBusy = false;
    }
  }

  function renderAlerts(data) {
    if (!data) return;
    var stats = data.stats || {};
    el.alertEnabled.checked = data.enabled !== false;
    el.alertStatsCount.textContent = fmtInt(stats.sent || 0) + ' 已发送 · ' +
      fmtInt(stats.failed || 0) + ' 失败';

    var rules = data.rules || {};
    var boxes = {
      guard: el.alertRuleGuard,
      visitor: el.alertRuleVisitor,
      cluster: el.alertRuleCluster,
      hosts: el.alertRuleHosts,
      system: el.alertRuleSystem
    };
    for (var key in boxes) {
      if (!Object.prototype.hasOwnProperty.call(boxes, key)) continue;
      if (!boxes[key]) continue;
      boxes[key].checked = rules[key] !== false;
    }

    renderAlertChannels(data.channels || []);
    renderAlertHistory(data.history || []);
  }

  function renderAlertChannels(channels) {
    // 服务端只回传打码后的 target，webhook 的完整地址读不回来。
    // 这里把描述合并进本地工作副本：本次会话里我们自己填过的地址要保留，
    // 没见过的 webhook 标记为"地址未知"，保存前必须重新填写。
    var merged = [];
    for (var i = 0; i < channels.length; i++) {
      var desc = channels[i] || {};
      var known = null;
      for (var j = 0; j < state.alertChannels.length; j++) {
        var item = state.alertChannels[j];
        if (item.name === desc.name && item.type === desc.type) { known = item; break; }
      }
      if (known) {
        known.target = desc.target || known.target || '';
        merged.push(known);
        continue;
      }
      var spec = { type: desc.type || 'console', name: desc.name || '' };
      if (spec.type === 'file') {
        spec.path = desc.target || '';
      } else if (spec.type === 'webhook') {
        spec.url = '';
        spec.timeout = 8;
        spec.urlUnknown = true;
      }
      merged.push(spec);
    }
    state.alertChannels = merged;

    clearNode(el.alertChannels);
    if (!merged.length) {
      el.alertChannels.appendChild(
        make('p', 'auto-placeholder', '还没有配置渠道，告警只记录在本地历史里。')
      );
      return;
    }
    for (var k = 0; k < merged.length; k++) {
      var channel = merged[k];
      var row = make('div', 'alert-channel-row');
      row.dataset.index = String(k);

      var main = make('div', 'alert-channel-main');
      main.appendChild(make('b', '', channel.name || ALERT_TYPE_LABELS[channel.type] || '未命名渠道'));
      main.appendChild(make('span', 'mini-tag', ALERT_TYPE_LABELS[channel.type] || channel.type || '未知'));
      if (channel.type === 'webhook' && !channel.url) {
        main.appendChild(make('span', 'tag warn', '地址待重填'));
      }
      main.appendChild(make('span', 'alert-channel-target mono', channel.target || ''));
      row.appendChild(main);

      var actions = make('div', 'alert-channel-actions');
      var editBtn = make('button', 'btn ghost small', '修改');
      editBtn.type = 'button';
      editBtn.dataset.action = 'edit';
      var delBtn = make('button', 'btn ghost small', '删除');
      delBtn.type = 'button';
      delBtn.dataset.action = 'delete';
      actions.appendChild(editBtn);
      actions.appendChild(delBtn);
      row.appendChild(actions);

      el.alertChannels.appendChild(row);
    }
  }

  function renderAlertHistory(history) {
    clearNode(el.alertHistory);
    el.alertHistoryEmpty.hidden = history.length > 0;
    for (var i = 0; i < history.length; i++) {
      var item = history[i] || {};
      var tr = document.createElement('tr');
      tr.className = 'alert-history-row';
      tr.dataset.level = item.level || 'info';

      var timeCell = make('td', 'mono', fmtHostTime(item.ts));
      timeCell.title = item.ts ? String(item.ts) : '';
      tr.appendChild(timeCell);

      var levelCell = make('td');
      levelCell.appendChild(make('span', 'tag ' + alertLevelTone(item.level),
        ALERT_LEVEL_LABELS[item.level] || item.level || '提示'));
      tr.appendChild(levelCell);

      var titleCell = make('td', 'alert-history-title');
      titleCell.appendChild(make('span', '', item.title || '—'));
      if (item.detail) {
        titleCell.appendChild(make('small', '', item.detail));
      }
      tr.appendChild(titleCell);

      tr.appendChild(make('td', 'alert-history-source', item.source || '—'));

      var statusCell = make('td');
      var status = item.status || 'pending';
      statusCell.appendChild(make('span', 'tag ' + alertStatusTone(status),
        ALERT_STATUS_LABELS[status] || status));
      if (Number(item.count || 0) > 1) {
        statusCell.appendChild(make('small', 'alert-history-count', '合并 ' + fmtInt(item.count) + ' 次'));
      }
      tr.appendChild(statusCell);

      var errorCell = make('td', 'alert-history-error');
      var errors = item.errors || [];
      for (var e = 0; e < errors.length; e++) {
        var detail = errors[e] || {};
        errorCell.appendChild(make('span', 'alert-error-line',
          (detail.channel || '渠道') + '：' + (detail.error || '未知原因')));
      }
      if (!errors.length) {
        errorCell.appendChild(make('span', 'flow-http-none', '—'));
      }
      tr.appendChild(errorCell);

      el.alertHistory.appendChild(tr);
    }
  }

  function alertLevelTone(level) {
    if (level === 'critical') return 'danger';
    if (level === 'warning') return 'warn';
    return 'info';
  }

  function alertStatusTone(status) {
    if (status === 'sent') return 'ok';
    if (status === 'failed') return 'danger';
    if (status === 'partial') return 'warn';
    if (status === 'dropped') return 'warn';
    if (status === 'no_channel') return 'warn';
    return '';
  }

  function syncAlertChannelForm() {
    var type = el.alertChannelType.value;
    el.alertChannelForm.dataset.type = type;
    el.alertChannelUrl.closest('.field').hidden = type !== 'webhook';
    el.alertChannelTimeout.closest('.field').hidden = type !== 'webhook';
    el.alertChannelPath.closest('.field').hidden = type !== 'file';
  }

  function fillAlertChannelForm(channel) {
    if (!channel) {
      el.alertChannelType.value = 'webhook';
      el.alertChannelName.value = '';
      el.alertChannelUrl.value = '';
      el.alertChannelTimeout.value = '8';
      el.alertChannelPath.value = '';
      el.alertChannelSubmit.textContent = '添加渠道';
      el.alertChannelCancel.hidden = true;
      state.alertEditIndex = -1;
      syncAlertChannelForm();
      return;
    }
    el.alertChannelType.value = channel.type || 'webhook';
    el.alertChannelName.value = channel.name || '';
    el.alertChannelUrl.value = channel.url || '';
    el.alertChannelTimeout.value = String(channel.timeout || 8);
    el.alertChannelPath.value = channel.path || '';
    if (channel.type === 'webhook' && !channel.url && channel.target) {
      // 服务端只回传打码地址，原地址读不回来，提示用户重新填写。
      el.alertChannelUrl.placeholder = '原地址已打码（' + channel.target + '），请重新填写完整地址';
    } else {
      el.alertChannelUrl.placeholder = 'https://oapi.dingtalk.com/robot/send?access_token=…';
    }
    el.alertChannelSubmit.textContent = '保存修改';
    el.alertChannelCancel.hidden = false;
    state.alertEditIndex = state.alertChannels.indexOf(channel);
    syncAlertChannelForm();
  }

  // 服务端只回传打码后的 target，webhook 的完整地址读不回来。
  // 后端保存时是"整份替换"渠道列表，所以任何一个地址未知的 webhook 都不能
  // 被悄悄丢掉——要么用户重新填一次地址，要么明确告知它不会写进配置。
  function alertChannelsNeedUrl() {
    var list = [];
    for (var i = 0; i < state.alertChannels.length; i++) {
      var channel = state.alertChannels[i] || {};
      if (channel.type === 'webhook' && !channel.url) {
        list.push(channel.name || '未命名 webhook');
      }
    }
    return list;
  }

  function collectAlertChannelSpecs() {
    var list = [];
    for (var i = 0; i < state.alertChannels.length; i++) {
      var channel = state.alertChannels[i] || {};
      var spec = { type: channel.type || 'console', name: channel.name || '' };
      if (spec.type === 'webhook') {
        if (!channel.url) continue;
        spec.url = channel.url;
        spec.timeout = Number(channel.timeout || 8);
      } else if (spec.type === 'file') {
        if (!channel.path) continue;
        spec.path = channel.path;
      }
      list.push(spec);
    }
    return list;
  }

  // 只改开关 / 规则时不要带上 channels：后端整体替换渠道列表，
  // 而 GET 回来的 webhook 地址是打码的，带上去会把渠道弄丢。
  function saveAlertsRules() {
    var missing = alertChannelsNeedUrl();
    if (missing.length) {
      showAlert('「' + missing.join('」「') + '」的 webhook 地址未回填，本次只保存开关与规则；'
        + '重新填写完整地址后保存，才会写进配置文件。', 'warn', 'alerts-config');
    }
    saveAlertsConfig(null);
  }

  function saveAlertsConfig(channels) {
    var payload = {
      enabled: el.alertEnabled.checked,
      dedup_seconds: Number(el.alertDedup.value || 60),
      rules: {
        guard: el.alertRuleGuard.checked,
        visitor: el.alertRuleVisitor.checked,
        cluster: el.alertRuleCluster.checked,
        hosts: el.alertRuleHosts.checked,
        system: el.alertRuleSystem.checked
      }
    };
    if (channels) payload.channels = channels;
    api('/api/alerts/config', { body: payload })
      .then(function (data) {
        if (data && data.ok === false) {
          showAlert(data.detail || '部分渠道配置无效，其它渠道已生效。', 'warn', 'alerts-config');
        } else {
          showAlert((data && data.detail) || '告警配置已保存。', 'ok', 'alerts-config');
        }
        return refreshAlerts();
      })
      .catch(function (err) {
        showAlert(err.message, 'error', 'alerts-config');
      });
  }

  function submitAlertChannel() {
    var type = el.alertChannelType.value;
    var name = (el.alertChannelName.value || '').trim();
    var spec = { type: type, name: name };
    if (type === 'webhook') {
      var url = (el.alertChannelUrl.value || '').trim();
      if (!url) {
        showAlert('请填写 webhook 地址。', 'warn', 'alerts-channel');
        return;
      }
      spec.url = url;
      spec.timeout = Number(el.alertChannelTimeout.value || 8);
    } else if (type === 'file') {
      var path = (el.alertChannelPath.value || '').trim();
      if (!path) {
        showAlert('请填写告警日志的文件路径。', 'warn', 'alerts-channel');
        return;
      }
      spec.path = path;
    }

    // 先把本次改动写进本地副本，再整体提交渠道列表。
    var list = state.alertChannels.slice();
    if (state.alertEditIndex >= 0 && state.alertEditIndex < list.length) {
      var target = list[state.alertEditIndex];
      spec.target = target.target;
      list[state.alertEditIndex] = spec;
    } else {
      list.push(spec);
    }
    state.alertChannels = list;

    // 还有地址未知的 webhook 时先拦下来，避免整份替换把它们悄悄丢掉。
    var missing = alertChannelsNeedUrl();
    if (missing.length) {
      showAlert('「' + missing.join('」「') + '」的 webhook 地址未回填，'
        + '请先在「修改」里重新填写完整地址，否则保存会丢掉这些渠道。', 'warn', 'alerts-channel');
      return;
    }
    var specs = collectAlertChannelSpecs();
    fillAlertChannelForm(null);
    saveAlertsConfig(specs);
  }

  function deleteAlertChannel(index) {
    if (index < 0 || index >= state.alertChannels.length) return;
    var list = state.alertChannels.slice();
    list.splice(index, 1);
    if (state.alertEditIndex === index) fillAlertChannelForm(null);
    state.alertChannels = list;
    saveAlertsConfig(collectAlertChannelSpecs());
  }

  function sendTestAlert() {
    el.alertTest.disabled = true;
    el.alertTest.textContent = '发送中…';
    api('/api/alerts/test', { body: {} })
      .then(function (data) {
        var reason = (data && data.reason) || '';
        if (data && data.deduped) {
          showAlert('测试告警被去重窗口合并了：' + reason, 'warn', 'alerts-test');
        } else if (data && data.sent) {
          showAlert('测试告警已发送，可在下方投递历史里查看结果。', 'ok', 'alerts-test');
        } else {
          showAlert('测试告警没有投递出去：' + (reason || '未知原因'), 'warn', 'alerts-test');
        }
        return refreshAlerts();
      })
      .catch(function (err) {
        showAlert(err.message, 'error', 'alerts-test');
      })
      .then(function () {
        el.alertTest.disabled = false;
        el.alertTest.textContent = '发送测试告警';
      });
  }

  // ---------------------------------------------------------------- 主题
  var THEME_KEY = 'lta.theme';

  function applyTheme(theme) {
    var value = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', value);
    try {
      window.localStorage.setItem(THEME_KEY, value);
    } catch (e) { /* 隐私模式下忽略 */ }
    if (el.themeToggle) {
      el.themeToggle.setAttribute('title', value === 'light' ? '切换到深色主题' : '切换到浅色主题');
    }
  }

  function loadTheme() {
    var stored = '';
    try {
      stored = window.localStorage.getItem(THEME_KEY) || '';
    } catch (e) { /* 忽略 */ }
    if (stored) return stored;
    try {
      if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
        return 'light';
      }
    } catch (e) { /* 忽略 */ }
    return 'dark';
  }

  function toggleTheme() {
    var current = document.documentElement.getAttribute('data-theme') || 'dark';
    applyTheme(current === 'light' ? 'dark' : 'light');
    scheduleTrendResize();
  }

  // ---------------------------------------------------------------- 事件
  function bindEvents() {
    for (var n = 0; n < el.navItems.length; n++) {
      el.navItems[n].addEventListener('click', function () {
        setView(this.getAttribute('data-view'));
      });
    }
    var gotoButtons = document.querySelectorAll('[data-goto]');
    for (var g = 0; g < gotoButtons.length; g++) {
      gotoButtons[g].addEventListener('click', function () {
        setView(this.getAttribute('data-goto'));
      });
    }
    el.sideStatus.addEventListener('click', function () { setView('capture'); });
    el.sideStatus.addEventListener('keydown', function (event) {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        setView('capture');
      }
    });

    el.modeAuto.addEventListener('click', function () { setCaptureMode('auto'); });
    el.modeManual.addEventListener('click', function () { setCaptureMode('manual'); });
    el.autoRefresh.addEventListener('click', function () { loadActiveInterface(true); });

    el.iface.addEventListener('change', renderInterfaceGuide);
    el.iface.addEventListener('change', function () {
      renderMultiInterfaces();
      updateMultiInterfaceCount();
    });
    for (var qi = 0; qi < el.ifaceQuick.length; qi++) {
      el.ifaceQuick[qi].addEventListener('click', function () {
        pickInterface(this.getAttribute('data-pick'));
      });
    }

    el.analysisRefresh.addEventListener('click', function () { refreshAnalysis(true); });
    el.flowSearch.addEventListener('input', function () {
      state.analysisSearch = el.flowSearch.value.trim();
      renderFlows();
    });
    el.flowSort.addEventListener('change', function () {
      state.analysisSort = flowSortValid(el.flowSort.value) ? el.flowSort.value : 'recent';
      saveFlowSort(state.analysisSort);
      renderFlows();
    });
    el.flowCategory.addEventListener('change', function () {
      state.analysisCategory = el.flowCategory.value;
      renderFlows();
    });
    for (var ai = 0; ai < el.analysisExportButtons.length; ai++) {
      el.analysisExportButtons[ai].addEventListener('click', function () {
        runAnalysisExport(this.getAttribute('data-analysis-export'), this);
      });
    }
    el.analysisExport.addEventListener('toggle', function () {
      var hero = this.closest('.analysis-hero');
      if (hero) hero.classList.toggle('export-open', this.open);
    });

    el.start.addEventListener('click', startCapture);
    el.stop.addEventListener('click', stopCapture);
    el.overviewStart.addEventListener('click', startCapture);
    el.overviewStop.addEventListener('click', stopCapture);
    el.topToggle.addEventListener('click', toggleCapture);
    el.refreshIfaces.addEventListener('click', function () { loadInterfaces(); });

    el.filterApply.addEventListener('click', applyFilter);
    el.filterReset.addEventListener('click', resetFilter);
    el.filter.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') { event.preventDefault(); applyFilter(); }
    });
    el.pause.addEventListener('click', togglePause);
    el.latestBtn.addEventListener('click', function () {
      resumeLatest().catch(function (err) { showAlert(err.message, 'error', 'latest'); });
    });
    el.bufferSize.addEventListener('change', changeBufferSize);
    el.clear.addEventListener('click', clearBuffers);
    el.csv.addEventListener('click', function () { exportData('csv'); });
    el.json.addEventListener('click', function () { exportData('json'); });
    el.pcap.addEventListener('click', function () { exportData('pcap'); });

    // 离线导入与快照
    el.importBtn.addEventListener('click', pickImportFile);
    el.emptyImport.addEventListener('click', pickImportFile);
    el.importFile.addEventListener('change', function () {
      handleImportFile().catch(function (err) {
        showAlert(err.message, 'error', 'import');
      });
    });
    el.importReplace.addEventListener('click', function () { performImport('replace'); });
    el.importAppend.addEventListener('click', function () { performImport('append'); });
    el.importCancel.addEventListener('click', hideImportConfirm);
    el.snapshotBtn.addEventListener('click', function () {
      exportSession().catch(function (err) {
        showAlert(err.message, 'error', 'snapshot');
      });
    });
    var quickImport = document.querySelector('.quick-card[data-action="import"]');
    if (quickImport) {
      quickImport.addEventListener('click', function () {
        setView('packets', { skipReload: true });
        defer(pickImportFile);
      });
    }

    // 快捷过滤与历史
    for (var ci = 0; ci < el.filterChips.length; ci++) {
      el.filterChips[ci].addEventListener('click', function () {
        el.filter.value = this.getAttribute('data-filter') || '';
        applyFilter();
      });
    }

    // 表格密度
    el.densityCompact.addEventListener('click', function () { setDensity('compact'); });
    el.densityComfort.addEventListener('click', function () { setDensity('comfort'); });

    // 详情复制与同流跳转
    for (var di = 0; di < el.detailCopyButtons.length; di++) {
      el.detailCopyButtons[di].addEventListener('click', function () {
        copyPacketField(this.getAttribute('data-copy'));
      });
    }
    el.detailFlow.addEventListener('click', viewDetailFlow);
    el.detailPrev.addEventListener('click', function () { stepDetail(-1); });
    el.detailNext.addEventListener('click', function () { stepDetail(1); });

    // 抓包/过滤设置变化即保存
    el.bpf.addEventListener('change', saveSettings);
    el.snaplen.addEventListener('change', saveSettings);
    el.bufferSize.addEventListener('change', saveSettings);
    el.promisc.addEventListener('change', saveSettings);
    el.iface.addEventListener('change', saveSettings);
    el.modeAuto.addEventListener('click', saveSettings);
    el.modeManual.addEventListener('click', saveSettings);

    // 趋势图自适应宽度
    window.addEventListener('resize', scheduleTrendResize);

    el.alertClose.addEventListener('click', hideAlert);
    el.quit.addEventListener('click', quitApplication);
    el.btnElevate.addEventListener('click', requestElevation);
    el.quitCloseWindow.addEventListener('click', function () { window.close(); });
    el.drawerClose.addEventListener('click', closeDetail);
    el.mask.addEventListener('click', closeDetail);
    el.themeToggle.addEventListener('click', toggleTheme);

    // 防护
    el.guardSave.addEventListener('click', saveGuardPolicy);
    el.guardBlock.addEventListener('click', guardBlockTarget);
    el.guardRollback.addEventListener('click', guardRollbackAll);
    el.guardBlockIp.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') { event.preventDefault(); guardBlockTarget(); }
    });
    el.guardRules.addEventListener('click', handleGuardRuleAction);
    el.guardRules.addEventListener('change', handleGuardRuleAction);
    el.guardEgressList.addEventListener('click', handleGuardRuleAction);
    el.guardEgressAdd.addEventListener('click', addGuardEgress);
    el.guardImportProxy.addEventListener('click', importSystemProxy);
    el.guardEgressInput.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') { event.preventDefault(); addGuardEgress(); }
    });

    // 访客溯源
    el.visitorsSource.addEventListener('change', refreshVisitors);
    el.visitorsRisk.addEventListener('change', refreshVisitors);
    el.visitorsSort.addEventListener('change', refreshVisitors);
    el.visitorsLookup.addEventListener('click', function () {
      var ips = [];
      for (var i = 0; i < visitorRows.length; i++) {
        if (!visitorRows[i].attribution) ips.push(visitorRows[i].ip);
      }
      runVisitorLookup(ips.slice(0, 64));
    });
    el.visitorsLookupAll.addEventListener('click', function () {
      var ips = [];
      for (var i = 0; i < visitorRows.length; i++) {
        if (!visitorRows[i].attribution) ips.push(visitorRows[i].ip);
      }
      runVisitorLookup(ips.slice(0, 64));
    });
    el.visitorsBody.addEventListener('click', function (event) {
      var row = event.target.closest('.visitor-row');
      if (!row || !row.dataset.ip) return;
      openVisitorDetail(row.dataset.ip);
    });
    el.attributionSave.addEventListener('click', saveAttributionKey);
    el.weblogImportBtn.addEventListener('click', importWebLog);
    el.weblogPath.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') { event.preventDefault(); importWebLog(); }
    });
    el.visitorDrawerClose.addEventListener('click', closeVisitorDetail);
    el.visitorMask.addEventListener('click', closeVisitorDetail);

    // 跨访客关联：点成员 IP 跳到该访客画像
    el.clusterBody.addEventListener('click', function (event) {
      var button = event.target.closest('.cluster-ip');
      if (!button || !button.dataset.ip) return;
      openVisitorDetail(button.dataset.ip);
    });

    // 解析历史：点 IP 同样跳到该访客画像（域名没有访客跳转入口）
    el.dnsBody.addEventListener('click', function (event) {
      var button = event.target.closest('button[data-ip]');
      if (!button || !button.dataset.ip) return;
      openVisitorDetail(button.dataset.ip);
    });

    // 访客详情里的共享 IP：点一下换到那个 IP 的画像
    el.visitorDrawerBody.addEventListener('click', function (event) {
      var button = event.target.closest('button[data-ip]');
      if (!button || !button.dataset.ip) return;
      openVisitorDetail(button.dataset.ip);
    });

    // 阻断与告警
    el.hostsBlock.addEventListener('click', hostsBlockDomains);
    el.hostsUnblock.addEventListener('click', hostsUnblockDomains);
    el.hostsClear.addEventListener('click', hostsClearAll);
    el.hostsDryRun.addEventListener('change', function () {
      if (el.hostsDryRun.checked) {
        showAlert('演练模式已开启：操作只做演示，不会写入 hosts 文件。', 'info', 'hosts-dry');
      }
    });
    el.hostsBody.addEventListener('click', function (event) {
      var button = event.target.closest('button[data-domain]');
      if (!button || !button.dataset.domain) return;
      hostsRequest('/api/hosts/unblock', {
        domains: [button.dataset.domain],
        dry_run: el.hostsDryRun.checked
      }, '已提交解除。');
    });

    el.alertSave.addEventListener('click', saveAlertsRules);
    el.alertTest.addEventListener('click', sendTestAlert);
    el.alertChannelType.addEventListener('change', syncAlertChannelForm);
    el.alertChannelSubmit.addEventListener('click', submitAlertChannel);
    el.alertChannelCancel.addEventListener('click', function () {
      fillAlertChannelForm(null);
    });
    el.alertChannels.addEventListener('click', function (event) {
      var button = event.target.closest('button[data-action]');
      if (!button) return;
      var row = button.closest('.alert-channel-row');
      var index = row ? Number(row.dataset.index) : -1;
      if (index < 0) return;
      if (button.dataset.action === 'edit') {
        fillAlertChannelForm(state.alertChannels[index]);
      } else if (button.dataset.action === 'delete') {
        if (!window.confirm('确定删除这个告警渠道吗？')) return;
        deleteAlertChannel(index);
      }
    });

    document.addEventListener('click', function (event) {
      if (el.analysisExport && el.analysisExport.open &&
          !el.analysisExport.contains(event.target)) {
        closeAnalysisExport();
      }
    });

    document.addEventListener('keydown', function (event) {
      if ((event.ctrlKey || event.metaKey) && !event.altKey) {
        var map = { '1': 'overview', '2': 'capture', '3': 'packets', '4': 'analysis', '5': 'guard' };
        if (map[event.key]) {
          event.preventDefault();
          setView(map[event.key]);
          return;
        }
        if (String(event.key).toLowerCase() === 'e' && !event.shiftKey) {
          if (state.view === 'packets') {
            event.preventDefault();
            exportData('csv');
            return;
          }
          if (state.view === 'analysis') {
            event.preventDefault();
            runAnalysisExport('json');
            return;
          }
        }
      }
      var target = event.target;
      var editing = target && (
        target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' ||
        target.tagName === 'SELECT' || target.isContentEditable
      );
      if (event.key === '/' && !editing && !event.ctrlKey && !event.metaKey && !event.altKey) {
        event.preventDefault();
        if (state.view === 'analysis') {
          el.flowSearch.focus();
        } else if (state.view === 'packets') {
          el.filter.focus();
        } else {
          setView('packets');
          defer(function () { el.filter.focus(); });
        }
        return;
      }
      if (event.key === 'Escape') {
        if (el.analysisExport && el.analysisExport.open) {
          closeAnalysisExport();
          return;
        }
        if (el.drawer.classList.contains('open')) {
          closeDetail();
          return;
        }
      }
      if (el.drawer.classList.contains('open') && !editing &&
          (event.key === 'ArrowLeft' || event.key === 'ArrowRight')) {
        event.preventDefault();
        stepDetail(event.key === 'ArrowLeft' ? -1 : 1);
      }
    });

    window.addEventListener('hashchange', function () {
      var view = viewFromHash();
      if (view !== state.view) setView(view);
    });
  }

  async function init() {
    applyTheme(loadTheme());
    syncCaptureMode('auto');
    bindEvents();
    applySettings(loadSettings());
    state.analysisSort = loadFlowSort();
    el.flowSort.value = state.analysisSort;
    renderFilterChips();
    renderFilterHistory();
    syncPauseUI();
    updateEmpty();
    updateMeta();
    try {
      await loadInterfaces();
    } catch (err) {
      showAlert(err.message, 'error', 'iface');
    }
    if (state.savedIface) {
      for (var i = 0; i < el.iface.options.length; i++) {
        if (el.iface.options[i].value === state.savedIface) {
          el.iface.value = state.savedIface;
          renderInterfaceGuide();
          break;
        }
      }
    }
    renderMultiInterfaces();
    fillAlertChannelForm(null);
    try {
      await reloadLatest();
    } catch (err) {
      /* 首次加载失败时由轮询继续尝试 */
    }
    setView(viewFromHash());
    refreshTrend();
    loop();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
