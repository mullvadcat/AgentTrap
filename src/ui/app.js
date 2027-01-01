import { renderHostMap } from './map.js';

const TEXT = {
  en: {
    title: 'AgentTrap',
    subtitle: 'Low-Interaction Deception & Telemetry Console',
    newRun: 'New Run',
    runLabel: 'Run',
    refresh: 'Refresh',
    logout: 'Sign Out',
    langBtn: '中文',
    observedHeading: 'Directly Observed Metrics',
    estimatedHeading: 'Model-Assumed Theoretical Estimates',
    estimateDisclaimer:
      'Estimates assume a context-window growth model and cannot confirm actual client LLM usage or billing.',
    sessionsHeading: 'Observed Sessions',
    mapHeading: 'Exploration Map',
    learnedHeading: 'Learned Paths',
    colSid: 'Session',
    colIps: 'IPs',
    colReqs: 'Requests',
    colMcp: 'MCP',
    colInferred: 'Inferred Type',
    colRisk: 'Risk',
    colAction: 'Detail',
    colPath: 'Path',
    colHits: 'Hits',
    colOk: '2xx/3xx',
    colSignals: 'Signals',
    viewBtn: 'Inspect',
    close: 'Close',
    mReqs: 'Total Requests',
    mBytes: 'Response Bytes',
    mSessions: 'Observed Sessions',
    mLinked: 'Cross-IP Linked',
    mMcp: 'MCP Tool Calls',
    mHosts: 'Hosts Tracked',
    mDropLog: 'Dropped Logs',
    mDropAlert: 'Dropped Alerts',
    eTurns: 'Assumed Turns',
    eTokens: 'Theoretical Tokens',
    eCost: 'Theoretical USD',
  },
  'zh-CN': {
    title: 'AgentTrap',
    subtitle: '低交互欺骗防御与自动化行为观测控制台',
    newRun: '新建轮次',
    runLabel: '轮次',
    refresh: '刷新',
    logout: '退出登录',
    langBtn: 'EN',
    observedHeading: '直接观测指标',
    estimatedHeading: '模型假设下的理论估算',
    estimateDisclaimer:
      '估算基于假设的上下文增长模型，无法直接观测客户端是否真实调用模型或实际计费。',
    sessionsHeading: '观测会话',
    mapHeading: '探索拓扑',
    learnedHeading: '学习路径',
    colSid: '会话',
    colIps: 'IP',
    colReqs: '请求数',
    colMcp: 'MCP',
    colInferred: '推断类型',
    colRisk: '风险',
    colAction: '详情',
    colPath: '路径',
    colHits: '命中',
    colOk: '2xx/3xx',
    colSignals: '信号命中',
    viewBtn: '查看',
    close: '关闭',
    mReqs: '请求总次数',
    mBytes: '响应总字节',
    mSessions: '观测会话数',
    mLinked: '跨 IP 关联',
    mMcp: 'MCP 调用',
    mHosts: '记录主机数',
    mDropLog: '日志丢弃数',
    mDropAlert: '告警丢弃数',
    eTurns: '假设轮次',
    eTokens: '理论 Token',
    eCost: '理论费用 (USD)',
  },
};

let currentLang = (document.documentElement.lang || 'en').startsWith('zh') ? 'zh-CN' : 'en';
let csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';

function applyLang() {
  const dict = TEXT[currentLang] || TEXT.en;
  document.documentElement.lang = currentLang;
  document.getElementById('langBtn').textContent = dict.langBtn;
  for (const el of document.querySelectorAll('[data-i18n]')) {
    const key = el.getAttribute('data-i18n');
    if (key && Object.hasOwn(dict, key)) {
      el.textContent = dict[key];
    }
  }
}

function renderMetrics(container, pairs) {
  container.replaceChildren();
  for (const [label, value] of pairs) {
    const box = document.createElement('div');
    box.className = 'metric';
    const l = document.createElement('div');
    l.className = 'label';
    l.textContent = label;
    const v = document.createElement('div');
    v.className = 'value';
    v.textContent = String(value);
    box.appendChild(l);
    box.appendChild(v);
    container.appendChild(box);
  }
}

function fmtNum(n) {
  const locale = currentLang === 'zh-CN' ? 'zh-CN' : 'en-US';
  return new Intl.NumberFormat(locale).format(Number(n) || 0);
}

async function openSession(sid) {
  const [detRes, mapRes] = await Promise.all([
    fetch(`/api/sessions/${encodeURIComponent(sid)}`),
    fetch(`/api/map/${encodeURIComponent(sid)}`),
  ]);
  if (detRes.ok) {
    const det = await detRes.json();
    const dlg = document.getElementById('detailDialog');
    document.getElementById('dialogTitle').textContent = `Session ${det.sid}`;
    document.getElementById('dialogBody').textContent = JSON.stringify(det, null, 2);
    if (typeof dlg.showModal === 'function') dlg.showModal();
  }
  if (mapRes.ok) {
    const mapData = await mapRes.json();
    renderHostMap(document.getElementById('mapSvg'), mapData.nodes);
  }
}

async function loadOverview() {
  const res = await fetch('/api/overview');
  if (res.status === 401) {
    window.location.href = '/login';
    return;
  }
  if (!res.ok) return;
  const data = await res.json();
  if (data.csrf) csrfToken = data.csrf;
  if (data.lang === 'zh-CN' || data.lang === 'en') {
    currentLang = data.lang;
    applyLang();
  }

  const dict = TEXT[currentLang] || TEXT.en;
  const runBadge = document.getElementById('runBadge');
  if (runBadge && data.run_id) {
    runBadge.textContent = `${dict.runLabel} #${data.run_id}`;
  }
  const obs = data.observed || {};
  renderMetrics(document.getElementById('observedMetrics'), [
    [dict.mReqs, fmtNum(obs.total_requests)],
    [dict.mBytes, fmtNum(obs.total_response_bytes)],
    [dict.mSessions, fmtNum(obs.observed_sessions)],
    [dict.mLinked, fmtNum(obs.linked_sessions)],
    [dict.mMcp, fmtNum(obs.mcp_calls)],
    [dict.mHosts, fmtNum(obs.unique_hosts)],
    [dict.mDropLog, fmtNum(obs.dropped_logs)],
    [dict.mDropAlert, fmtNum(obs.dropped_alerts)],
  ]);

  const est = data.estimated || {};
  renderMetrics(document.getElementById('estimatedMetrics'), [
    [dict.eTurns, fmtNum(est.turns)],
    [dict.eTokens, fmtNum(est.tokens)],
    [dict.eCost, `$${Number(est.low_usd || 0).toFixed(4)} - $${Number(est.high_usd || 0).toFixed(4)}`],
  ]);

  const tbody = document.getElementById('sessionsBody');
  tbody.replaceChildren();
  const rows = Array.isArray(data.sessions_summary) ? data.sessions_summary : [];
  for (const s of rows) {
    const tr = document.createElement('tr');
    const cells = [
      s.sid,
      Array.isArray(s.ips) ? s.ips.join(', ') : '',
      fmtNum(s.requests),
      fmtNum(s.mcp_calls),
      s.inferred ? `${s.inferred.client_type} (${s.inferred.identity_confidence})` : '—',
      String(s.max_risk ?? 0),
    ];
    for (const c of cells) {
      const td = document.createElement('td');
      td.textContent = String(c);
      tr.appendChild(td);
    }
    const actionTd = document.createElement('td');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = dict.viewBtn;
    btn.addEventListener('click', () => void openSession(s.sid));
    actionTd.appendChild(btn);
    tr.appendChild(actionTd);
    tbody.appendChild(tr);
  }

  if (rows.length > 0) {
    const mapRes = await fetch(`/api/map/${encodeURIComponent(rows[0].sid)}`);
    if (mapRes.ok) {
      const mapData = await mapRes.json();
      renderHostMap(document.getElementById('mapSvg'), mapData.nodes);
    }
  } else {
    renderHostMap(document.getElementById('mapSvg'), []);
  }

  const learnedBody = document.getElementById('learnedBody');
  if (learnedBody) {
    const learnedRes = await fetch('/api/learned');
    if (learnedRes.ok) {
      const learnedData = await learnedRes.json();
      learnedBody.replaceChildren();
      const items = Array.isArray(learnedData.items) ? learnedData.items.slice(0, 30) : [];
      for (const item of items) {
        const tr = document.createElement('tr');
        for (const val of [item.path, fmtNum(item.hits), fmtNum(item.ok), fmtNum(item.signalHits)]) {
          const td = document.createElement('td');
          td.textContent = String(val);
          tr.appendChild(td);
        }
        learnedBody.appendChild(tr);
      }
    }
  }
}

document.getElementById('newRunBtn')?.addEventListener('click', async () => {
  const res = await fetch('/api/runs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
    body: '{}',
  });
  if (res.ok) {
    await loadOverview();
  }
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
    await loadOverview();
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

document.getElementById('closeDialogBtn').addEventListener('click', () => {
  const dlg = document.getElementById('detailDialog');
  if (dlg.open) dlg.close();
});

applyLang();
void loadOverview();
