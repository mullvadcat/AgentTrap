import { renderGlobalTopology, renderHostMap, renderPostureDonut, renderTrendChart } from './map.js';

const TEXT = {
  en: {
    title: 'AGENTTRAP',
    subtitle: 'SITUATION DECK · LOW-INTERACTION DECEPTION TELEMETRY',
    tabOverview: 'Overview',
    tabSources: 'Source IPs',
    tabSessions: 'Sessions',
    refreshOff: 'Auto: Off',
    refresh10: 'Auto: 10s',
    refresh30: 'Auto: 30s',
    newRun: 'New Run',
    runLabel: 'RUN',
    refresh: 'Refresh',
    logout: 'Sign Out',
    langBtn: '中文',
    postureHeading: 'Threat Posture',
    trendHeading: 'Activity Trend',
    feedHeading: 'High-Risk Feed',
    mapHeading: 'Global Source Topology',
    mapSessionHeading: 'Session Host Graph',
    mapGlobal: 'Topology',
    mapSession: 'Session Graph',
    topSourceLabel: 'Top Source IP',
    topPathLabel: 'Top Probed Path',
    legLow: 'Low (<40)',
    legMed: 'Medium (40-69)',
    legHigh: 'High (≥70)',
    legBlocked: 'Blocked / 403',
    estimatedHeading: 'Model-Assumed Theoretical Estimates',
    estimateDisclaimer:
      'Estimates assume a context-window growth model and cannot confirm actual client LLM usage or billing.',
    topSourcesHeading: 'Top Source IPs',
    funnelHeading: 'Interaction Funnel',
    learnedHeading: 'Top Probed Paths',
    showPathTable: 'Show full path table',
    hostLoadHeading: 'Runtime & Host Load',
    sourcesViewHeading: 'Aggregated Source IPs',
    sessionsHeading: 'Observed Sessions',
    searchIpPlaceholder: 'Filter IP or path...',
    searchSidPlaceholder: 'Filter session or IP...',
    riskAll: 'All Risks',
    riskMedPlus: 'Risk ≥ 40',
    riskHighPlus: 'Risk ≥ 70',
    colIp: 'Source IP',
    colSid: 'Session',
    colIps: 'IPs',
    colReqs: 'Requests',
    colSessionsCount: 'Sessions',
    colMcp: 'MCP',
    colBlocked: 'Blocked',
    colMaxRisk: 'Max Risk',
    colLastPath: 'Last Path',
    colInferred: 'Inferred Type',
    colRisk: 'Risk',
    colAction: 'Detail',
    colPath: 'Path',
    colHits: 'Hits',
    colOk: '2xx/3xx',
    colSignals: 'Signals',
    viewBtn: 'Inspect',
    close: 'Close',
    kReqs: 'Total Requests',
    kReqsSub: 'Observed events',
    kIps: 'Unique Source IPs',
    kIpsSub: 'Aggregated clients',
    kHigh: 'High-Risk Hits',
    kHighSub: 'Score ≥ 70',
    kBlocked: 'Soft Blocks / 403',
    kBlockedSub: 'Rate / firewall hits',
    kMcp: 'AI & MCP Hits',
    kMcpSub: 'Surface & tool calls',
    pRatioLabel: 'HIGH RISK',
    pEvents: 'Events',
    pSessions: 'Sessions',
    pHosts: 'Hosts',
    pLinked: 'Cross-IP',
    pDropLog: 'Log Drops',
    pDropAlert: 'Alert Drops',
    fRecon: 'Recon Hits',
    fAi: 'AI Surface',
    fBait: 'Bait / Canary',
    fMcpTool: 'MCP Tools',
    fHigh: 'High Risk',
    fBlocked: 'Blocked',
    rCpu: 'CPU Load',
    rMem: 'Host RAM',
    rRss: 'Trap RSS',
    rDisk: 'Disk Used',
    eTurns: 'Assumed Turns',
    eTokens: 'Theoretical Tokens',
    eCost: 'Theoretical USD',
    noData: 'No data yet',
    footerNote: 'Observed telemetry vs. model-assumed estimates · Zero external CDN',
  },
  'zh-CN': {
    title: 'AGENTTRAP',
    subtitle: '态势感知面板 · 低交互欺骗防御遥测控制台',
    tabOverview: '态势总览',
    tabSources: '来源 IP 追踪',
    tabSessions: '观测会话',
    refreshOff: '自动刷新: 关',
    refresh10: '自动刷新: 10s',
    refresh30: '自动刷新: 30s',
    newRun: '新建轮次',
    runLabel: '轮次',
    refresh: '刷新',
    logout: '退出登录',
    langBtn: 'EN',
    postureHeading: '诱捕态势',
    trendHeading: '请求趋势',
    feedHeading: '高危事件流',
    mapHeading: '来源 IP 与虚拟主机拓扑',
    mapSessionHeading: '单会话探索拓扑',
    mapGlobal: '全局拓扑',
    mapSession: '会话拓扑',
    topSourceLabel: '最高频来源 IP',
    topPathLabel: '最高频探测路径',
    legLow: '低危 (<40)',
    legMed: '中危 (40-69)',
    legHigh: '高危 (≥70)',
    legBlocked: '拦截 / 403',
    estimatedHeading: '模型假设下的理论估算',
    estimateDisclaimer:
      '估算基于假设的上下文增长模型，无法直接观测客户端是否真实调用模型或实际计费。',
    topSourcesHeading: '来源 IP 排行',
    funnelHeading: '交互链路漏斗',
    learnedHeading: '高频探测路径',
    showPathTable: '展开完整路径明细表',
    hostLoadHeading: '运行负载与协议分布',
    sourcesViewHeading: '来源 IP 聚合统计',
    sessionsHeading: '观测会话明细',
    searchIpPlaceholder: '搜索 IP 或路径...',
    searchSidPlaceholder: '搜索会话 ID 或 IP...',
    riskAll: '全部风险',
    riskMedPlus: '风险 ≥ 40',
    riskHighPlus: '风险 ≥ 70',
    colIp: '来源 IP',
    colSid: '会话',
    colIps: 'IP',
    colReqs: '请求数',
    colSessionsCount: '会话数',
    colMcp: 'MCP',
    colBlocked: '拦截',
    colMaxRisk: '最高风险',
    colLastPath: '最近路径',
    colInferred: '推断类型',
    colRisk: '风险',
    colAction: '详情',
    colPath: '路径',
    colHits: '命中',
    colOk: '2xx/3xx',
    colSignals: '信号命中',
    viewBtn: '查看',
    close: '关闭',
    kReqs: '请求总次数',
    kReqsSub: '直接观测事件',
    kIps: '独立来源 IP',
    kIpsSub: '实时聚合客户端',
    kHigh: '高危命中',
    kHighSub: '风险分 ≥ 70',
    kBlocked: '拦截处置',
    kBlockedSub: '403 / 限流 / 软拦截',
    kMcp: 'AI / MCP 触达',
    kMcpSub: '引导面与工具调用',
    pRatioLabel: '高危占比',
    pEvents: '总事件',
    pSessions: '会话数',
    pHosts: '主机节点',
    pLinked: '跨 IP 关联',
    pDropLog: '日志丢弃',
    pDropAlert: '告警丢弃',
    fRecon: '扫描探测',
    fAi: 'AI 引导面',
    fBait: '凭证/金丝雀',
    fMcpTool: 'MCP 工具调用',
    fHigh: '高危行为',
    fBlocked: '拦截阻断',
    rCpu: 'CPU 负载',
    rMem: '宿主机内存',
    rRss: '容器 RSS',
    rDisk: '磁盘占用',
    eTurns: '假设轮次',
    eTokens: '理论 Token',
    eCost: '理论费用 (USD)',
    noData: '暂无数据',
    footerNote: '严格区分直接观测与模型估算 · 零外部 CDN 资源',
  },
};

let currentLang = (document.documentElement.lang || 'en').startsWith('zh') ? 'zh-CN' : 'en';
let csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
let lastOverview = null;
let lastLearned = [];
let mapMode = 'global';
let activeMapSession = null;
let refreshTimer = null;

function tDict() {
  return TEXT[currentLang] || TEXT.en;
}

function fmtNum(n) {
  const locale = currentLang === 'zh-CN' ? 'zh-CN' : 'en-US';
  return new Intl.NumberFormat(locale).format(Number(n) || 0);
}

function fmtTime(ts) {
  const d = new Date(Number(ts) || 0);
  if (Number.isNaN(d.getTime())) return '—';
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}:${String(d.getSeconds()).padStart(2, '0')}`;
}

function riskClass(score, blocked = false) {
  if (blocked) return 'risk-crit';
  if (score >= 70) return 'risk-high';
  if (score >= 40) return 'risk-med';
  return 'risk-low';
}

function makeRiskBadge(score, blocked = false) {
  const span = document.createElement('span');
  span.className = `risk-badge ${riskClass(score, blocked)}`;
  span.textContent = String(score ?? 0);
  return span;
}

function applyLang() {
  const dict = tDict();
  document.documentElement.lang = currentLang;
  document.getElementById('langBtn').textContent = dict.langBtn;
  for (const el of document.querySelectorAll('[data-i18n]')) {
    const key = el.getAttribute('data-i18n');
    if (key && Object.hasOwn(dict, key)) {
      el.textContent = dict[key];
    }
  }
  for (const el of document.querySelectorAll('[data-i18n-placeholder]')) {
    const key = el.getAttribute('data-i18n-placeholder');
    if (key && Object.hasOwn(dict, key)) {
      el.setAttribute('placeholder', dict[key]);
    }
  }
  const stageTitle = document.getElementById('mapStageTitle');
  if (stageTitle) {
    stageTitle.textContent = mapMode === 'session' ? dict.mapSessionHeading : dict.mapHeading;
  }
}

function renderLedMeters(container, items) {
  container.replaceChildren();
  const dict = tDict();
  if (!items || items.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = dict.noData;
    container.appendChild(empty);
    return;
  }
  for (const item of items) {
    const row = document.createElement('div');
    row.className = 'meter-row';

    const label = document.createElement('div');
    label.className = 'meter-label';
    label.textContent = item.label;
    label.title = item.label;

    const track = document.createElement('div');
    track.className = 'led-track';
    const ratio = Math.max(0, Math.min(1, Number(item.ratio) || 0));
    const lit = item.value > 0 && ratio < 0.05 ? 1 : Math.round(ratio * 20);
    const tone = item.tone || 'cyan';
    for (let i = 0; i < 20; i += 1) {
      const seg = document.createElement('span');
      seg.className = i < lit ? `led-seg on-${tone}` : 'led-seg';
      track.appendChild(seg);
    }

    const val = document.createElement('div');
    val.className = 'meter-val';
    val.textContent = item.display !== undefined ? String(item.display) : fmtNum(item.value);

    row.appendChild(label);
    row.appendChild(track);
    row.appendChild(val);
    container.appendChild(row);
  }
}

function showDetailDialog(title, summaryPairs, payload) {
  const dlg = document.getElementById('detailDialog');
  document.getElementById('dialogTitle').textContent = title;
  const sumBox = document.getElementById('dialogSummary');
  sumBox.replaceChildren();
  for (const [k, v] of summaryPairs) {
    const box = document.createElement('div');
    box.className = 'dsum-box';
    const l = document.createElement('div');
    l.className = 'dsum-l';
    l.textContent = k;
    const val = document.createElement('div');
    val.className = 'dsum-v';
    val.textContent = String(v);
    box.appendChild(l);
    box.appendChild(val);
    sumBox.appendChild(box);
  }
  document.getElementById('dialogBody').textContent = JSON.stringify(payload, null, 2);
  if (typeof dlg.showModal === 'function') dlg.showModal();
}

async function openSource(ip) {
  const res = await fetch(`/api/sources/${encodeURIComponent(ip)}`);
  if (res.status === 401) {
    window.location.href = '/login';
    return;
  }
  if (!res.ok) return;
  const det = await res.json();
  const dict = tDict();
  showDetailDialog(
    `IP ${det.ip}`,
    [
      [dict.colReqs, fmtNum(det.requests)],
      [dict.colSessionsCount, fmtNum(det.sessions?.length || 0)],
      [dict.colMcp, fmtNum(det.mcp_calls)],
      [dict.colMaxRisk, String(det.max_risk ?? 0)],
      [dict.colBlocked, fmtNum(det.blocked_hits)],
      ['Bytes', fmtNum(det.bytes)],
    ],
    det,
  );
}

async function openSession(sid) {
  const [detRes, mapRes] = await Promise.all([
    fetch(`/api/sessions/${encodeURIComponent(sid)}`),
    fetch(`/api/map/${encodeURIComponent(sid)}`),
  ]);
  if (detRes.status === 401) {
    window.location.href = '/login';
    return;
  }
  if (detRes.ok) {
    const det = await detRes.json();
    const dict = tDict();
    showDetailDialog(
      `Session ${det.sid}`,
      [
        [dict.colIps, (det.ips || []).join(', ') || '—'],
        [dict.colReqs, fmtNum(det.observed?.requests || 0)],
        [dict.colMcp, fmtNum(det.observed?.mcp_calls || 0)],
        [dict.colRisk, String(det.max_risk ?? 0)],
        ['Hosts', fmtNum(det.observed?.unique_hosts || 0)],
        ['Duration', `${Math.round((det.duration_ms || 0) / 1000)}s`],
      ],
      det,
    );
  }
  if (mapRes.ok) {
    activeMapSession = await mapRes.json();
    if (mapMode === 'session') {
      renderHostMap(document.getElementById('mapSvg'), activeMapSession.nodes);
    }
  }
}

function renderSourcesTable() {
  const tbody = document.getElementById('sourcesBody');
  if (!tbody) return;
  tbody.replaceChildren();
  const dict = tDict();
  const query = (document.getElementById('sourceSearch')?.value || '').trim().toLowerCase();
  const minRisk = Number(document.getElementById('sourceRiskFilter')?.value || 0);
  const rows = (lastOverview?.sources_top || []).filter((s) => {
    if ((s.max_risk || 0) < minRisk) return false;
    if (!query) return true;
    return s.ip.toLowerCase().includes(query) || String(s.last_path || '').toLowerCase().includes(query);
  });
  for (const s of rows) {
    const tr = document.createElement('tr');
    const ipTd = document.createElement('td');
    ipTd.className = 'mono';
    ipTd.textContent = s.ip;
    tr.appendChild(ipTd);

    for (const val of [fmtNum(s.requests), fmtNum(s.sessions), fmtNum(s.mcp_calls), fmtNum(s.blocked_hits)]) {
      const td = document.createElement('td');
      td.className = 'mono';
      td.textContent = val;
      tr.appendChild(td);
    }

    const rTd = document.createElement('td');
    rTd.appendChild(makeRiskBadge(s.max_risk ?? 0, s.blocked_hits > 0 && s.max_risk >= 70));
    tr.appendChild(rTd);

    const pTd = document.createElement('td');
    pTd.className = 'cell-path';
    pTd.textContent = s.last_path || '—';
    pTd.title = s.last_path || '';
    tr.appendChild(pTd);

    const infTd = document.createElement('td');
    infTd.textContent = s.inferred ? `${s.inferred.client_type} (${s.inferred.identity_confidence})` : '—';
    tr.appendChild(infTd);

    const actTd = document.createElement('td');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'ctrl-btn';
    btn.textContent = dict.viewBtn;
    btn.addEventListener('click', () => void openSource(s.ip));
    actTd.appendChild(btn);
    tr.appendChild(actTd);

    tbody.appendChild(tr);
  }
}

function renderSessionsTable() {
  const tbody = document.getElementById('sessionsBody');
  if (!tbody) return;
  tbody.replaceChildren();
  const dict = tDict();
  const query = (document.getElementById('sessionSearch')?.value || '').trim().toLowerCase();
  const minRisk = Number(document.getElementById('sessionRiskFilter')?.value || 0);
  const rows = (lastOverview?.sessions_summary || []).filter((s) => {
    if ((s.max_risk || 0) < minRisk) return false;
    if (!query) return true;
    const ipStr = Array.isArray(s.ips) ? s.ips.join(' ').toLowerCase() : '';
    return s.sid.toLowerCase().includes(query) || ipStr.includes(query);
  });
  for (const s of rows) {
    const tr = document.createElement('tr');
    const sidTd = document.createElement('td');
    sidTd.className = 'mono';
    sidTd.textContent = s.sid;
    tr.appendChild(sidTd);

    const ipTd = document.createElement('td');
    ipTd.className = 'mono';
    ipTd.textContent = Array.isArray(s.ips) ? s.ips.join(', ') : '';
    tr.appendChild(ipTd);

    for (const val of [fmtNum(s.requests), fmtNum(s.mcp_calls)]) {
      const td = document.createElement('td');
      td.className = 'mono';
      td.textContent = val;
      tr.appendChild(td);
    }

    const infTd = document.createElement('td');
    infTd.textContent = s.inferred ? `${s.inferred.client_type} (${s.inferred.identity_confidence})` : '—';
    tr.appendChild(infTd);

    const rTd = document.createElement('td');
    rTd.appendChild(makeRiskBadge(s.max_risk ?? 0));
    tr.appendChild(rTd);

    const actTd = document.createElement('td');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'ctrl-btn';
    btn.textContent = dict.viewBtn;
    btn.addEventListener('click', () => void openSession(s.sid));
    actTd.appendChild(btn);
    tr.appendChild(actTd);
    tbody.appendChild(tr);
  }
}

function renderMap() {
  const dict = tDict();
  const svgEl = document.getElementById('mapSvg');
  const titleEl = document.getElementById('mapStageTitle');
  document.getElementById('mapGlobalBtn')?.classList.toggle('active', mapMode === 'global');
  document.getElementById('mapSessionBtn')?.classList.toggle('active', mapMode === 'session');
  if (titleEl) {
    titleEl.textContent = mapMode === 'session' ? dict.mapSessionHeading : dict.mapHeading;
  }
  if (mapMode === 'session') {
    renderHostMap(svgEl, activeMapSession?.nodes || []);
  } else {
    renderGlobalTopology(svgEl, lastOverview?.global_topology || {}, {
      onSelectIp: (ip) => void openSource(ip),
    });
  }
}

function renderOverview(data) {
  const dict = tDict();
  const obs = data.observed || {};
  const est = data.estimated || {};
  const run = data.runtime || {};
  const sources = Array.isArray(data.sources_top) ? data.sources_top : [];
  const feed = Array.isArray(data.risk_feed) ? data.risk_feed : [];
  const funnel = data.funnel || {};

  const runBadge = document.getElementById('runBadge');
  if (runBadge && data.run_id) {
    runBadge.textContent = `${dict.runLabel} #${data.run_id}`;
  }

  // Hero KPIs
  const hero = document.getElementById('heroKpis');
  hero.replaceChildren();
  const kpis = [
    { label: dict.kReqs, value: fmtNum(obs.total_requests), sub: dict.kReqsSub, tone: 'cyan' },
    { label: dict.kIps, value: fmtNum(obs.unique_ips), sub: dict.kIpsSub, tone: 'amber' },
    { label: dict.kHigh, value: fmtNum(obs.high_risk_hits), sub: dict.kHighSub, tone: 'crimson' },
    { label: dict.kBlocked, value: fmtNum(obs.blocked_hits), sub: dict.kBlockedSub, tone: 'violet' },
    { label: dict.kMcp, value: fmtNum((obs.ai_surface_hits || 0) + (obs.mcp_calls || 0)), sub: dict.kMcpSub, tone: 'emerald' },
  ];
  for (const k of kpis) {
    const card = document.createElement('div');
    card.className = `kpi-card tone-${k.tone}`;
    const l = document.createElement('div');
    l.className = 'kpi-label';
    l.textContent = k.label;
    const v = document.createElement('div');
    v.className = 'kpi-value';
    v.textContent = k.value;
    const s = document.createElement('div');
    s.className = 'kpi-sub';
    s.textContent = k.sub;
    card.appendChild(l);
    card.appendChild(v);
    card.appendChild(s);
    hero.appendChild(card);
  }

  // Threat Posture Donut + compact stats
  renderPostureDonut(document.getElementById('postureSvg'), obs.high_risk_ratio || 0, dict.pRatioLabel);
  const pStats = document.getElementById('postureStats');
  pStats.replaceChildren();
  const statItems = [
    [dict.pEvents, fmtNum(obs.total_requests), 'v-cyan'],
    [dict.pSessions, fmtNum(obs.observed_sessions), ''],
    [dict.pHosts, fmtNum(obs.unique_hosts), 'v-amber'],
    [dict.pLinked, fmtNum(obs.linked_sessions), ''],
    [dict.pDropLog, fmtNum(obs.dropped_logs), obs.dropped_logs > 0 ? 'v-crimson' : ''],
    [dict.pDropAlert, fmtNum(obs.dropped_alerts), obs.dropped_alerts > 0 ? 'v-crimson' : ''],
  ];
  for (const [label, val, cls] of statItems) {
    const box = document.createElement('div');
    box.className = 'pstat';
    const l = document.createElement('div');
    l.className = 'pstat-l';
    l.textContent = label;
    const v = document.createElement('div');
    v.className = `pstat-v ${cls}`.trim();
    v.textContent = val;
    box.appendChild(l);
    box.appendChild(v);
    pStats.appendChild(box);
  }

  // Trend chart
  renderTrendChart(document.getElementById('trendSvg'), data.timeline || []);

  // High-Risk Feed
  const feedEl = document.getElementById('riskFeedList');
  feedEl.replaceChildren();
  if (feed.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = dict.noData;
    feedEl.appendChild(empty);
  } else {
    for (const item of feed.slice(0, 12)) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'feed-item';
      const top = document.createElement('div');
      top.className = 'feed-top';
      const ipSpan = document.createElement('span');
      ipSpan.className = 'mono-ip';
      ipSpan.textContent = item.ip || item.sid;
      top.appendChild(ipSpan);
      top.appendChild(makeRiskBadge(item.risk ?? 0, item.status === 403 || item.decision === 'soft_block'));

      const meta = document.createElement('div');
      meta.className = 'feed-meta';
      const pathSpan = document.createElement('span');
      pathSpan.className = 'path-trunc';
      pathSpan.textContent = `${item.method || 'GET'} ${item.path || '/'}`;
      const timeSpan = document.createElement('span');
      timeSpan.textContent = fmtTime(item.ts);
      meta.appendChild(pathSpan);
      meta.appendChild(timeSpan);

      btn.appendChild(top);
      btn.appendChild(meta);
      btn.addEventListener('click', () => void openSession(item.sid));
      feedEl.appendChild(btn);
    }
  }

  // Top Sources Ranked List
  const rankEl = document.getElementById('topSourcesList');
  rankEl.replaceChildren();
  if (sources.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = dict.noData;
    rankEl.appendChild(empty);
  } else {
    sources.slice(0, 10).forEach((s, idx) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'rank-item';
      const top = document.createElement('div');
      top.className = 'rank-top';
      const left = document.createElement('div');
      left.className = 'rank-left';
      const badge = document.createElement('span');
      badge.className = 'rank-idx';
      badge.textContent = String(idx + 1).padStart(2, '0');
      const ipSpan = document.createElement('span');
      ipSpan.className = 'mono-ip';
      ipSpan.textContent = s.ip;
      left.appendChild(badge);
      left.appendChild(ipSpan);
      const cnt = document.createElement('span');
      cnt.className = 'count-val';
      cnt.textContent = fmtNum(s.requests);
      top.appendChild(left);
      top.appendChild(cnt);

      const meta = document.createElement('div');
      meta.className = 'rank-meta';
      const pSpan = document.createElement('span');
      pSpan.className = 'path-trunc';
      pSpan.textContent = `${s.last_path || '/'} · ${s.sessions} sess`;
      meta.appendChild(pSpan);
      meta.appendChild(makeRiskBadge(s.max_risk ?? 0, s.blocked_hits > 0 && s.max_risk >= 70));

      btn.appendChild(top);
      btn.appendChild(meta);
      btn.addEventListener('click', () => void openSource(s.ip));
      rankEl.appendChild(btn);
    });
  }

  // Callouts on Center Stage
  document.getElementById('calloutTopIp').textContent = sources[0]
    ? `${sources[0].ip} (${fmtNum(sources[0].requests)})`
    : '—';
  document.getElementById('calloutTopPath').textContent = lastLearned[0]
    ? `${lastLearned[0].path} (${fmtNum(lastLearned[0].hits)})`
    : '—';

  // Interaction Funnel
  const fBase = Math.max(1, Number(funnel.recon_requests) || 1);
  renderLedMeters(document.getElementById('funnelList'), [
    { label: dict.fRecon, value: funnel.recon_requests || 0, ratio: (funnel.recon_requests || 0) / fBase, tone: 'cyan' },
    { label: dict.fAi, value: funnel.ai_surface_hits || 0, ratio: (funnel.ai_surface_hits || 0) / fBase, tone: 'emerald' },
    { label: dict.fBait, value: funnel.bait_or_canary_hits || 0, ratio: (funnel.bait_or_canary_hits || 0) / fBase, tone: 'amber' },
    { label: dict.fMcpTool, value: funnel.mcp_tool_hits || 0, ratio: (funnel.mcp_tool_hits || 0) / fBase, tone: 'emerald' },
    { label: dict.fHigh, value: funnel.high_risk_hits || 0, ratio: (funnel.high_risk_hits || 0) / fBase, tone: 'crimson' },
    { label: dict.fBlocked, value: funnel.blocked_hits || 0, ratio: (funnel.blocked_hits || 0) / fBase, tone: 'violet' },
  ]);

  // Model-Assumed Estimates
  const estBox = document.getElementById('estimatedMetrics');
  estBox.replaceChildren();
  for (const [label, value] of [
    [dict.eTurns, fmtNum(est.turns)],
    [dict.eTokens, fmtNum(est.tokens)],
    [dict.eCost, `$${Number(est.low_usd || 0).toFixed(4)} - $${Number(est.high_usd || 0).toFixed(4)}`],
  ]) {
    const box = document.createElement('div');
    box.className = 'est-box';
    const l = document.createElement('div');
    l.className = 'label';
    l.textContent = label;
    const v = document.createElement('div');
    v.className = 'value';
    v.textContent = value;
    box.appendChild(l);
    box.appendChild(v);
    estBox.appendChild(box);
  }

  // Runtime & Host Load
  const cpuPct = Math.min(100, Math.round(((run.cpu_load_1m || 0) / Math.max(1, run.cpu_cores || 1)) * 100));
  const memPct = Number(run.mem_used_pct) || 0;
  const rssPct = Math.min(100, Math.round(((run.rss_mb || 0) / Math.max(1, run.rss_budget_mb || 384)) * 100));
  const diskPct = Number(run.disk_used_pct) || 0;
  renderLedMeters(document.getElementById('hostLoadBars'), [
    { label: dict.rCpu, value: cpuPct, ratio: cpuPct / 100, display: `${run.cpu_load_1m ?? 0} (${cpuPct}%)`, tone: cpuPct > 80 ? 'crimson' : 'cyan' },
    { label: dict.rMem, value: memPct, ratio: memPct / 100, display: `${memPct.toFixed(1)}%`, tone: memPct > 85 ? 'crimson' : 'amber' },
    { label: dict.rRss, value: run.rss_mb || 0, ratio: rssPct / 100, display: `${run.rss_mb ?? 0} MiB`, tone: 'emerald' },
    { label: dict.rDisk, value: diskPct, ratio: diskPct / 100, display: run.disk_used_pct !== null ? `${diskPct.toFixed(1)}%` : '—', tone: diskPct > 85 ? 'crimson' : 'cyan' },
  ]);

  const protoStrip = document.getElementById('protoStrip');
  protoStrip.replaceChildren();
  const pc = obs.protocol_counts || {};
  for (const [label, val] of [
    ['HTTP/S', fmtNum(pc.http || 0)],
    ['SSH :2222', fmtNum(pc.ssh || 0)],
    ['Redis :63790', fmtNum(pc.redis || 0)],
    ['Uptime', `${Math.floor((run.uptime_sec || 0) / 60)}m`],
  ]) {
    const chip = document.createElement('span');
    chip.className = 'proto-chip';
    chip.textContent = `${label}: ${val}`;
    protoStrip.appendChild(chip);
  }

  // Top Paths LED Bars + Table
  const maxHit = Math.max(1, Number(lastLearned[0]?.hits) || 1);
  renderLedMeters(
    document.getElementById('topPathsBars'),
    lastLearned.slice(0, 6).map((item) => ({
      label: item.path,
      value: item.hits,
      ratio: item.hits / maxHit,
      tone: item.signalHits > 0 ? 'amber' : 'cyan',
    })),
  );

  const learnedBody = document.getElementById('learnedBody');
  learnedBody.replaceChildren();
  for (const item of lastLearned.slice(0, 30)) {
    const tr = document.createElement('tr');
    const pTd = document.createElement('td');
    pTd.className = 'cell-path';
    pTd.textContent = String(item.path);
    pTd.title = String(item.path);
    tr.appendChild(pTd);
    for (const val of [fmtNum(item.hits), fmtNum(item.ok), fmtNum(item.signalHits)]) {
      const td = document.createElement('td');
      td.className = 'mono';
      td.textContent = val;
      tr.appendChild(td);
    }
    learnedBody.appendChild(tr);
  }

  renderSourcesTable();
  renderSessionsTable();
  renderMap();
}

async function loadOverview() {
  const [ovRes, learnedRes] = await Promise.all([
    fetch('/api/overview'),
    fetch('/api/learned'),
  ]);
  if (ovRes.status === 401) {
    window.location.href = '/login';
    return;
  }
  if (!ovRes.ok) return;
  const data = await ovRes.json();
  if (data.csrf) csrfToken = data.csrf;
  if (data.lang === 'zh-CN' || data.lang === 'en') {
    currentLang = data.lang;
    applyLang();
  }
  if (learnedRes.ok) {
    const learnedData = await learnedRes.json();
    lastLearned = Array.isArray(learnedData.items) ? learnedData.items : [];
  }
  lastOverview = data;

  const rows = Array.isArray(data.sessions_summary) ? data.sessions_summary : [];
  if (!activeMapSession && rows.length > 0) {
    const mapRes = await fetch(`/api/map/${encodeURIComponent(rows[0].sid)}`);
    if (mapRes.ok) activeMapSession = await mapRes.json();
  }
  renderOverview(data);
}

// Tabs (accessible role="tablist" with keyboard arrows)
const tabs = [...document.querySelectorAll('[role="tab"]')];
const panels = {
  overview: document.getElementById('panelOverview'),
  sources: document.getElementById('panelSources'),
  sessions: document.getElementById('panelSessions'),
};

function selectTab(targetTab) {
  const name = targetTab.getAttribute('data-tab');
  for (const tab of tabs) {
    const active = tab === targetTab;
    tab.setAttribute('aria-selected', String(active));
  }
  for (const [key, panel] of Object.entries(panels)) {
    if (panel) panel.hidden = key !== name;
  }
}

tabs.forEach((tab, idx) => {
  tab.addEventListener('click', () => selectTab(tab));
  tab.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowRight') {
      const next = tabs[(idx + 1) % tabs.length];
      selectTab(next);
      next.focus();
    } else if (ev.key === 'ArrowLeft') {
      const prev = tabs[(idx - 1 + tabs.length) % tabs.length];
      selectTab(prev);
      prev.focus();
    }
  });
});

// Map mode toggle
document.getElementById('mapGlobalBtn')?.addEventListener('click', () => {
  mapMode = 'global';
  renderMap();
});
document.getElementById('mapSessionBtn')?.addEventListener('click', () => {
  mapMode = 'session';
  renderMap();
});

// Filters
document.getElementById('sourceSearch')?.addEventListener('input', renderSourcesTable);
document.getElementById('sourceRiskFilter')?.addEventListener('change', renderSourcesTable);
document.getElementById('sessionSearch')?.addEventListener('input', renderSessionsTable);
document.getElementById('sessionRiskFilter')?.addEventListener('change', renderSessionsTable);

// Auto-refresh
function configureAutoRefresh() {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
  const sec = Number(document.getElementById('autoRefreshSelect')?.value || 0);
  if (sec > 0) {
    refreshTimer = setInterval(() => void loadOverview(), sec * 1000);
  }
}
document.getElementById('autoRefreshSelect')?.addEventListener('change', configureAutoRefresh);

// Live clock
function tickClock() {
  const el = document.getElementById('liveClock');
  if (el) el.textContent = fmtTime(Date.now());
}
tickClock();
setInterval(tickClock, 1000);

// Actions
document.getElementById('newRunBtn')?.addEventListener('click', async () => {
  const res = await fetch('/api/runs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
    body: '{}',
  });
  if (res.ok) await loadOverview();
});

document.getElementById('langBtn').addEventListener('click', async () => {
  const next = currentLang === 'zh-CN' ? 'en' : 'zh-CN';
  const res = await fetch('/api/lang', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
    body: JSON.stringify({ lang: next }),
  });
  if (res.ok) {
    currentLang = next;
    applyLang();
    if (lastOverview) renderOverview(lastOverview);
  }
});

document.getElementById('refreshBtn').addEventListener('click', () => void loadOverview());

document.getElementById('logoutBtn').addEventListener('click', async () => {
  await fetch('/logout', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
    body: '{}',
  });
  window.location.href = '/login';
});

// Dialog close & Safari light-dismiss fallback (Modern Web Guidance)
const detailDialog = document.getElementById('detailDialog');
document.getElementById('closeDialogBtn').addEventListener('click', () => {
  if (detailDialog.open) detailDialog.close();
});
if (!('closedBy' in HTMLDialogElement.prototype)) {
  detailDialog.addEventListener('click', (event) => {
    if (event.target !== detailDialog) return;
    const rect = detailDialog.getBoundingClientRect();
    const inside =
      rect.top <= event.clientY &&
      event.clientY <= rect.top + rect.height &&
      rect.left <= event.clientX &&
      event.clientX <= rect.left + rect.width;
    if (!inside) detailDialog.close();
  });
}

applyLang();
configureAutoRefresh();
void loadOverview();
