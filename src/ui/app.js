import { renderGlobalTopology, renderHostMap, renderPostureDonut, renderTrendChart } from './map.js';

const SCANNER_UA_MATCHES = [
  [/sqlmap/i, 'sqlmap'],
  [/nuclei/i, 'Nuclei'],
  [/ffuf/i, 'ffuf'],
  [/nikto/i, 'Nikto'],
  [/gobuster/i, 'Gobuster'],
  [/dirsearch/i, 'dirsearch'],
  [/hydra/i, 'Hydra'],
  [/masscan/i, 'Masscan'],
  [/zgrab/i, 'ZGrab'],
  [/nmap/i, 'Nmap'],
  [/censys/i, 'Censys'],
  [/shodan/i, 'Shodan'],
  [/httpx/i, 'httpx'],
  [/python-requests|urllib|aiohttp/i, 'Python'],
  [/go-http-client/i, 'Go-HTTP'],
  [/curl\//i, 'curl'],
  [/wget\//i, 'wget'],
];

const BROWSER_UA_RE = /mozilla\/5\.0.*(chrome|firefox|safari|edg\/)/i;

const PRODUCT_LABELS = {
  claude_code: 'Claude Code',
  codex: 'ChatGPT Codex',
  opencode: 'OpenCode',
  kimi_code: 'Kimi Code',
  pi: 'Pi',
  zcode: 'ZCode',
  gemini_cli: 'Gemini CLI',
  copilot: 'GitHub Copilot',
  cursor: 'Cursor',
  aider: 'Aider',
  cline: 'Cline',
  windsurf: 'Windsurf',
  codebuddy: 'CodeBuddy',
  junie: 'Junie',
  qwen_code: 'Qwen Code',
  roo_code: 'Roo Code',
  devin: 'Devin',
  openhands: 'OpenHands',
  trae: 'Trae',
  hexstrike_ai: 'HexStrike AI',
  strix: 'Strix',
  pentagi: 'PentAGI',
  pentestagent: 'PentestAgent',
  slingshoot: 'SlingShoot',
  artex: 'ARTEX',
  cyberstrikeai: 'CyberStrikeAI',
  sapper: 'sapper',
  pentestgpt: 'PentestGPT',
  cairn: 'Cairn',
  cai: 'CAI',
  shannon: 'Shannon',
  xbow: 'XBOW',
  vulnclaw: 'VulnClaw',
  agent_zero: 'Agent Zero',
  chatgpt_user: 'ChatGPT',
  claude_user: 'Claude',
  perplexity_user: 'Perplexity',
  browser_use: 'browser-use',
  playwright: 'Playwright',
  puppeteer_headless: 'Puppeteer / HeadlessChrome',
  langchain: 'LangChain',
  crewai: 'CrewAI',
  autogpt: 'AutoGPT',
  openai_sdk: 'OpenAI SDK',
  anthropic_sdk: 'Anthropic SDK',
  behavioral_heuristic: 'Behavioral Heuristic',
};

const MODEL_FAMILY_LABELS = {
  deepseek_uncensored_like: 'DeepSeek Uncensored-like',
  qwen_abliterated_like: 'Qwen Abliterated-like',
  glm_uncensored_like: 'GLM Uncensored-like',
  mimo_multimodal_like: 'MiMo Multimodal-like',
  hermes_dolphin_wrn_like: 'Hermes / Dolphin / WRN-like',
};

const TEXT = {
  en: {
    title: 'AGENTTRAP',
    subtitle: 'SITUATION DECK · LOW-INTERACTION DECEPTION TELEMETRY',
    liveStatus: 'LIVE · ACTIVE',
    geoDbReady: 'GEOIP OFFLINE',
    geoDbFallback: 'GEOIP: LAN ONLY',
    geoDbFallbackTip: 'Drop GeoLite2-City.mmdb / dbip-city-lite.mmdb or geoip.tsv into data/geoip/ to enable full country/city/ASN attribution.',
    tabOverview: 'Overview',
    tabSources: 'Source Tracking',
    viewModeIps: 'By IP',
    viewModeSessions: 'Sessions',
    locateBigMapBtn: 'Open in Main Stage',
    secTopology: 'Attack Exploration Topology',
    secLinkedSessions: 'Observed Sessions',
    drawerNoTopo: 'No host traversal recorded yet',
    refreshOff: 'Auto: Off',
    refresh10: 'Auto: 10s',
    refresh30: 'Auto: 30s',
    refresh: 'Refresh',
    logout: 'Sign Out',
    langBtn: '中文',
    postureHeading: 'Threat Posture',
    trendHeading: 'Activity Trend',
    feedHeading: 'High-Risk Feed',
    mapHeading: 'Global Source Topology',
    mapExploreHeading: 'Explore Topology',
    mapGlobal: 'Global',
    mapExplore: 'Explore',
    mapGlobalScope: 'TOP + DEEP IPs · EDGE · HOSTS',
    mapGroupIps: 'By Source IP (History)',
    mapGroupSessions: 'By Session (Recent)',
    viewIpTopoBtn: 'View IP Topology',
    colLastSeen: 'Last Seen',
    topSourceLabel: 'Top Source IP',
    topPathLabel: 'Top Probed Path',
    legLow: 'Low (<40)',
    legMed: 'Medium (40-69)',
    legHigh: 'High (≥70)',
    legBlocked: 'Blocked / 403',
    legMazeVisited: 'Host entered',
    legMazeRevealed: 'Revealed (unvisited)',
    legMazeDeepest: 'Deepest path',
    legMazeCluster: 'More siblings',
    estimatedHeading: 'Model-Assumed Theoretical Estimates',
    estimateDisclaimer:
      'Per-IP estimates summed across active source IPs under a context-window growth model; cannot confirm actual client LLM usage or billing.',
    topSourcesHeading: 'Top Source IPs',
    funnelHeading: 'Interaction Funnel',
    enforcementDivider: 'ENFORCEMENT',
    aiProfileDivider: 'AI PROFILE',
    aiNoneYet: 'No AI fingerprints matched yet',
    learnedHeading: 'Top Probed Paths',
    pathsAll: 'All',
    pathsSignal: 'AI & Biz',
    showPathTable: 'Show full path table',
    hostsBadgeUnit: 'hosts',
    hostLoadHeading: 'Runtime & Host Load',
    sourcesViewHeading: 'Source Tracking',
    sessionsHeading: 'Observed Sessions',
    chipAll: 'All',
    chipAi: 'AI / Agent',
    chipMultiHost: 'Multi-Host >1',
    chipHigh: 'High Risk ≥70',
    chipBlocked: 'Blocked',
    chipMcp: 'MCP',
    noMatchingRows: 'No matching records',
    copyBtn: 'Copy',
    copiedBtn: 'Copied',
    backToIp: '← Back to',
    drawerLoading: 'Loading telemetry...',
    firstSeenLbl: 'First',
    lastSeenLbl: 'Last',
    spanLbl: 'Span',
    searchIpPlaceholder: 'Filter IP, location, or path...',
    searchSidPlaceholder: 'Filter session, IP, or location...',
    riskAll: 'All Risks',
    riskMedPlus: 'Risk ≥ 40',
    riskHighPlus: 'Risk ≥ 70',
    colIp: 'Source IP',
    colGeo: 'Location / GeoIP',
    colSid: 'Session',
    colIps: 'IPs',
    colReqs: 'Requests',
    colHosts: 'Hosts',
    colSessionsCount: 'Sessions',
    colMcp: 'MCP',
    colBlocked: 'Blocked',
    colMaxRisk: 'Max Risk',
    colLastPath: 'Last Path',
    colInferred: 'Client Class',
    colRisk: 'Risk',
    colAction: 'Detail',
    colPath: 'Path',
    colHits: 'Hits',
    colOk: '2xx/3xx',
    colSignals: 'Signals',
    viewBtn: 'Inspect',
    close: 'Close',
    rawJsonLabel: 'Raw Telemetry JSON',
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
    pAiIps: 'AI / Auto IPs',
    pSessions: 'Sessions',
    pHosts: 'Distinct Hosts',
    pLinked: 'Cross-IP',
    pDropLog: 'Log Drops',
    pDropAlert: 'Alert Drops',
    fRecon: 'Recon Hits',
    fAi: 'AI Surface',
    fBait: 'Bait / Canary',
    fMcpTool: 'MCP Tools',
    fHigh: 'High Risk',
    fBlocked: 'Blocked / 429',
    rCpu: 'CPU Load',
    rMem: 'Host RAM',
    rRss: 'Trap RSS',
    rDisk: 'Disk Used',
    eTurns: 'Assumed Turns',
    eTokens: 'Theoretical Tokens',
    eCost: 'Theoretical USD',
    noData: 'No data yet',
    footerNote: 'Observed telemetry vs. model-assumed estimates · Zero external CDN',
    catCoding: 'Coding Agent',
    catSecurity: 'Security Agent',
    catAssistant: 'AI Assistant',
    catBrowserAuto: 'Browser Auto',
    catLlmSdk: 'LLM SDK',
    catAutoAgent: 'Automation / Agent',
    clsScanner: 'Scanner',
    clsExploit: 'Exploit Probe',
    clsScript: 'Auto Script',
    clsBrowser: 'Browser',
    clsUnknown: 'Unclassified',
    secSignals: 'Observed Signals & MITRE Techniques',
    secCognitive: 'Cognitive Profile & Model-Family Hint',
    secUa: 'Last User-Agent',
    secTopPaths: 'Top Probed Paths',
    secRecent: 'Recent Activity Timeline',
    cogUncensored: 'Uncensored / Weak-Align',
    cogAligned: 'Aligned Agent',
    cogProfileLabel: 'Alignment Posture',
    modelHintLabel: 'Model-Family Hint (Heuristic)',
  },
  'zh-CN': {
    title: 'AGENTTRAP',
    subtitle: '态势感知面板 · 低交互欺骗防御遥测控制台',
    liveStatus: 'LIVE · 监听中',
    geoDbReady: '离线 GeoIP 就绪',
    geoDbFallback: 'GeoIP: 仅内网识别',
    geoDbFallbackTip: '将免费的 GeoLite2-City.mmdb / dbip-city-lite.mmdb 或 geoip.tsv 放入 data/geoip/ 目录，重启后即可离线显示完整国家/城市/ASN 归属。',
    tabOverview: '态势总览',
    tabSources: '来源追踪',
    viewModeIps: '按 IP 聚合',
    viewModeSessions: '会话明细',
    locateBigMapBtn: '定位到大图',
    secTopology: '攻击探索拓扑',
    secLinkedSessions: '关联会话',
    drawerNoTopo: '暂无主机渗透路径',
    refreshOff: '自动刷新: 关',
    refresh10: '自动刷新: 10s',
    refresh30: '自动刷新: 30s',
    refresh: '刷新',
    logout: '退出登录',
    langBtn: 'EN',
    postureHeading: '诱捕态势',
    trendHeading: '请求趋势',
    feedHeading: '高危事件流',
    mapHeading: '来源 IP 与虚拟主机拓扑',
    mapExploreHeading: '探索拓扑',
    mapGlobal: '全局拓扑',
    mapExplore: '探索拓扑',
    mapGlobalScope: '高频+深度 IP · 网关 · 主机',
    mapGroupIps: '按来源 IP（历史合并）',
    mapGroupSessions: '按单次会话（最近）',
    viewIpTopoBtn: '查看历史拓扑',
    colLastSeen: '最近时间',
    topSourceLabel: '最高频来源 IP',
    topPathLabel: '最高频探测路径',
    legLow: '低危 (<40)',
    legMed: '中危 (40-69)',
    legHigh: '高危 (≥70)',
    legBlocked: '拦截 / 403',
    legMazeVisited: '已进入主机',
    legMazeRevealed: '已揭露未访',
    legMazeDeepest: '最深穿透路径',
    legMazeCluster: '同类折叠',
    estimatedHeading: '模型假设下的理论估算',
    estimateDisclaimer:
      '按每个来源 IP 独立套用上下文增长模型后汇总；无法直接观测客户端是否真实调用模型或实际计费。',
    topSourcesHeading: '来源 IP 排行',
    funnelHeading: '交互链路漏斗',
    enforcementDivider: '策略处置 / ENFORCEMENT',
    aiProfileDivider: 'AI 画像分布 / PROFILE',
    aiNoneYet: '暂未匹配到 AI 指纹',
    learnedHeading: '高频探测路径',
    pathsAll: '全部',
    pathsSignal: 'AI 与业务',
    showPathTable: '展开完整路径明细表',
    hostsBadgeUnit: '主机',
    hostLoadHeading: '运行负载与协议分布',
    sourcesViewHeading: '来源追踪',
    sessionsHeading: '观测会话明细',
    chipAll: '全部',
    chipAi: 'AI / 自动化',
    chipMultiHost: '多主机 >1',
    chipHigh: '高危 ≥70',
    chipBlocked: '已拦截',
    chipMcp: 'MCP 调用',
    noMatchingRows: '暂无匹配记录',
    copyBtn: '复制',
    copiedBtn: '已复制',
    backToIp: '← 返回',
    drawerLoading: '正在加载取证数据...',
    firstSeenLbl: '首次',
    lastSeenLbl: '最近',
    spanLbl: '跨度',
    searchIpPlaceholder: '搜索 IP、归属地或路径...',
    searchSidPlaceholder: '搜索会话 ID、IP 或归属地...',
    riskAll: '全部风险',
    riskMedPlus: '风险 ≥ 40',
    riskHighPlus: '风险 ≥ 70',
    colIp: '来源 IP',
    colGeo: '来源地 / GeoIP',
    colSid: '会话',
    colIps: 'IP',
    colReqs: '请求数',
    colHosts: '主机',
    colSessionsCount: '会话数',
    colMcp: 'MCP',
    colBlocked: '拦截',
    colMaxRisk: '最高风险',
    colLastPath: '最近路径',
    colInferred: '客户端分类',
    colRisk: '风险',
    colAction: '详情',
    colPath: '路径',
    colHits: '命中',
    colOk: '2xx/3xx',
    colSignals: '信号命中',
    viewBtn: '查看',
    close: '关闭',
    rawJsonLabel: '原始遥测 JSON',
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
    pAiIps: 'AI / 自动化 IP',
    pSessions: '会话数',
    pHosts: '去重主机',
    pLinked: '跨 IP 关联',
    pDropLog: '日志丢弃',
    pDropAlert: '告警丢弃',
    fRecon: '扫描探测',
    fAi: 'AI 引导面',
    fBait: '凭证/金丝雀',
    fMcpTool: 'MCP 工具调用',
    fHigh: '高危行为',
    fBlocked: '拦截/限流阻断',
    rCpu: 'CPU 负载',
    rMem: '宿主机内存',
    rRss: '容器 RSS',
    rDisk: '磁盘占用',
    eTurns: '假设轮次',
    eTokens: '理论 Token',
    eCost: '理论费用 (USD)',
    noData: '暂无数据',
    footerNote: '严格区分直接观测与模型估算 · 零外部 CDN 资源',
    catCoding: 'AI 编程代理',
    catSecurity: 'AI 安全代理',
    catAssistant: 'AI 助手',
    catBrowserAuto: '浏览器自动化',
    catLlmSdk: 'LLM SDK',
    catAutoAgent: '自动化 / 代理',
    clsScanner: '扫描器',
    clsExploit: '漏洞探测',
    clsScript: '自动化脚本',
    clsBrowser: '常规浏览器',
    clsUnknown: '常规 / 未知',
    secSignals: '观测信号与 MITRE 技术',
    secCognitive: '认知画像与模型家族推断',
    secUa: '最近 User-Agent',
    secTopPaths: '高频探测路径',
    secRecent: '最近活动时间线',
    cogUncensored: '去防护 / 弱对齐',
    cogAligned: '强对齐 Agent',
    cogProfileLabel: '对齐层级',
    modelHintLabel: '模型家族启发式推断',
  },
};

let currentLang = (document.documentElement.lang || 'en').startsWith('zh') ? 'zh-CN' : 'en';
let csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
let lastOverview = null;
let lastLearned = [];
let pathsFilterMode = 'all';
let trackingView = 'ips';
let mapMode = 'global';
let exploreTarget = { kind: 'ip', value: '' };
let activeMapSession = null;
let activeMapIpData = null;
let refreshTimer = null;
let drawerReqSeq = 0;
let drawerBackIp = null;
let drawerCopyValue = '';
let copyResetTimer = null;

const tableState = {
  sources: { chip: 'all', sortKey: 'requests', sortDir: 'desc' },
  sessions: { chip: 'all', sortKey: 'last_seen', sortDir: 'desc' },
};

function tDict() {
  return TEXT[currentLang] || TEXT.en;
}

function fmtNum(n) {
  const locale = currentLang === 'zh-CN' ? 'zh-CN' : 'en-US';
  return new Intl.NumberFormat(locale).format(Number(n) || 0);
}

const SIGNAL_BIZ_PATH_RE =
  /^\/(AGENTS\.md|CLAUDE\.md|CODEX\.md|\.cursorrules|llms(-full)?\.txt|mcp|graphql|v1\/|api\/|internal\/|handover\/|oauth\/|actuator\/|\.well-known\/|\.env|\.git\/|\.aws\/|\.cursor\/|secrets\.json|firebase\.json|application-production\.yml|rest\/workflows|assets\/.*\.map|_diag\/|healthz|status)/i;

function formatDisplayPath(raw) {
  const str = String(raw || '/');
  let decoded = str;
  try {
    decoded = decodeURIComponent(str);
  } catch {
    decoded = str;
  }
  return decoded.replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/\s{2,}/g, ' ').trim() || '/';
}

function isSignalOrBizPath(item) {
  return Boolean((item?.signalHits || 0) > 0 || SIGNAL_BIZ_PATH_RE.test(String(item?.path || '')));
}

function fmtTime(ts) {
  const d = new Date(Number(ts) || 0);
  if (Number.isNaN(d.getTime())) return '—';
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}:${String(d.getSeconds()).padStart(2, '0')}`;
}

function fmtDateTime(ts, { full = false } = {}) {
  const n = Number(ts);
  if (!Number.isFinite(n) || n <= 0) return '—';
  const d = new Date(n);
  if (Number.isNaN(d.getTime())) return '—';
  const mo = String(d.getMonth() + 1).padStart(2, '0');
  const da = String(d.getDate()).padStart(2, '0');
  const time = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}:${String(d.getSeconds()).padStart(2, '0')}`;
  return full ? `${d.getFullYear()}-${mo}-${da} ${time}` : `${mo}-${da} ${time}`;
}

function formatSpan(firstMs, lastMs) {
  const diff = Math.max(0, (Number(lastMs) || 0) - (Number(firstMs) || 0));
  if (diff < 1000) return '<1s';
  const sec = Math.floor(diff / 1000);
  const days = Math.floor(sec / 86400);
  const hrs = Math.floor((sec % 86400) / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  const remSec = sec % 60;
  if (days > 0) return `${days}d ${hrs}h`;
  if (hrs > 0) return `${hrs}h ${mins}m`;
  if (mins > 0) return `${mins}m ${remSec}s`;
  return `${remSec}s`;
}

function updateChipCounts(containerId, countsMap) {
  const container = document.getElementById(containerId);
  if (!container) return;
  for (const btn of container.querySelectorAll('.chip-btn')) {
    const key = btn.getAttribute('data-chip');
    const count = countsMap[key];
    let badge = btn.querySelector('.chip-count');
    if (count === undefined) {
      if (badge) badge.remove();
      continue;
    }
    if (!badge) {
      badge = document.createElement('span');
      badge.className = 'chip-count';
      btn.appendChild(badge);
    }
    badge.textContent = fmtNum(count);
  }
}

function makeTimeCell(ts) {
  const td = document.createElement('td');
  td.className = 'cell-time';
  td.textContent = fmtDateTime(ts);
  if (Number.isFinite(Number(ts)) && Number(ts) > 0) {
    td.title = fmtDateTime(ts, { full: true });
  }
  return td;
}

function geoLabelFor(geo) {
  if (!geo) return currentLang === 'zh-CN' ? '公网 IP' : 'Public IP';
  return currentLang === 'zh-CN' ? (geo.label || geo.label_en || '公网 IP') : (geo.label_en || geo.label || 'Public IP');
}

function makeGeoNode(geo, { compact = false } = {}) {
  const wrap = document.createElement('span');
  wrap.className = 'geo-cell';
  const flag = document.createElement('span');
  flag.className = 'geo-flag';
  flag.textContent = geo?.flag || '🌐';
  const label = document.createElement('span');
  label.className = 'geo-label';
  const text = geoLabelFor(geo);
  label.textContent = compact ? text.split(' · ').slice(0, 2).join(' · ') : text;
  wrap.title = [text, geo?.asn ? `AS${geo.asn}` : '', geo?.org || ''].filter(Boolean).join(' · ');
  wrap.appendChild(flag);
  wrap.appendChild(label);
  if (!compact && geo?.asn) {
    const asn = document.createElement('span');
    asn.className = 'geo-asn';
    asn.textContent = `AS${geo.asn}`;
    wrap.appendChild(asn);
  }
  return wrap;
}

function resolveClientClassification(item) {
  const dict = tDict();
  const inf = item?.inferred;
  if (inf && typeof inf === 'object') {
    const cat = inf.client_type || '';
    const product = inf.label || PRODUCT_LABELS[inf.client_key] || '';
    const catMap = {
      coding_agent: dict.catCoding,
      security_agent: dict.catSecurity,
      assistant: dict.catAssistant,
      browser_automation: dict.catBrowserAuto,
      llm_sdk: dict.catLlmSdk,
      automation_or_agent: dict.catAutoAgent,
    };
    const catText = catMap[cat] || cat || dict.catAutoAgent;
    const text = product && product.toLowerCase() !== catText.toLowerCase() ? `${product}` : catText;
    const conf = Number.isFinite(inf.identity_confidence) ? `${Math.round(inf.identity_confidence * 100)}%` : '';
    const tone = cat === 'security_agent' ? 'class-security' : 'class-ai';
    return { text, conf, tone, isAi: true, title: `${catText}${product ? ` (${product})` : ''}` };
  }

  if (item?.mcp_client?.name) {
    return {
      text: `MCP · ${item.mcp_client.name}`,
      conf: '',
      tone: 'class-mcp',
      isAi: true,
      title: `MCP Client: ${item.mcp_client.name} ${item.mcp_client.version || ''}`.trim(),
    };
  }

  const signals = Array.isArray(item?.signals) ? item.signals : [];
  const ua = String(item?.last_ua || '');
  for (const [re, tool] of SCANNER_UA_MATCHES) {
    if (re.test(ua)) {
      return { text: `${dict.clsScanner} · ${tool}`, conf: '', tone: 'class-scanner', isAi: false, title: ua };
    }
  }
  if (signals.includes('scanner_ua')) {
    return { text: dict.clsScanner, conf: '', tone: 'class-scanner', isAi: false, title: ua || 'scanner_ua' };
  }
  if (
    signals.includes('ssrf_metadata_hit') ||
    signals.includes('canary_echo') ||
    signals.some((s) => String(s).startsWith('payload_'))
  ) {
    return { text: dict.clsExploit, conf: '', tone: 'class-security', isAi: false, title: signals.join(', ') };
  }
  if (signals.includes('missing_browser_headers') || signals.includes('missing_ua')) {
    return { text: dict.clsScript, conf: '', tone: 'class-script', isAi: true, title: signals.join(', ') };
  }
  const hasAiCognitive = Boolean(item?.model_family_hint?.family || (item?.cognitive_profile && item.cognitive_profile !== 'unknown'));
  if (BROWSER_UA_RE.test(ua)) {
    return { text: dict.clsBrowser, conf: '', tone: 'class-browser', isAi: hasAiCognitive, title: ua };
  }
  return { text: dict.clsUnknown, conf: '', tone: 'class-unknown', isAi: hasAiCognitive, title: ua || dict.clsUnknown };
}

function makeCognitivePill(item) {
  const dict = tDict();
  const profile = item?.cognitive_profile;
  if (profile !== 'uncensored_or_weak_alignment' && profile !== 'aligned_agent') return null;
  const span = document.createElement('span');
  const isUncensored = profile === 'uncensored_or_weak_alignment';
  span.className = `cog-pill ${isUncensored ? 'cog-uncensored' : 'cog-aligned'}`;
  span.textContent = isUncensored ? dict.cogUncensored : dict.cogAligned;
  span.title = `${dict.cogProfileLabel}: ${profile}`;
  return span;
}

function makeModelHintPill(item) {
  const dict = tDict();
  const hint = item?.model_family_hint;
  if (!hint || typeof hint !== 'object' || !hint.family) return null;
  const span = document.createElement('span');
  span.className = 'model-pill';
  const label = MODEL_FAMILY_LABELS[hint.family] || hint.family;
  const pct = Number.isFinite(hint.confidence) ? `${Math.round(hint.confidence * 100)}%` : '';
  span.textContent = label;
  if (pct) {
    const c = document.createElement('span');
    c.className = 'class-conf';
    c.textContent = pct;
    span.appendChild(c);
  }
  const evText = Array.isArray(hint.evidence) && hint.evidence.length > 0 ? ` (${hint.evidence.join(', ')})` : '';
  span.title = `${dict.modelHintLabel}: ${label}${pct ? ` ${pct}` : ''}${evText}`;
  return span;
}

function makeClassPill(item) {
  const cls = resolveClientClassification(item);
  const span = document.createElement('span');
  span.className = `class-pill ${cls.tone}`;
  span.textContent = cls.text;
  span.title = cls.title;
  if (cls.conf) {
    const c = document.createElement('span');
    c.className = 'class-conf';
    c.textContent = cls.conf;
    span.appendChild(c);
  }
  return span;
}

function makeClassPillGroup(item) {
  const wrap = document.createElement('div');
  wrap.className = 'pill-group';
  wrap.appendChild(makeClassPill(item));
  const cog = makeCognitivePill(item);
  if (cog) wrap.appendChild(cog);
  const hint = makeModelHintPill(item);
  if (hint) wrap.appendChild(hint);
  return wrap;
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
    stageTitle.textContent = mapMode === 'explore' ? dict.mapExploreHeading : dict.mapHeading;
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

function buildDrawerBlock(title, contentEl) {
  const block = document.createElement('div');
  block.className = 'drawer-block';
  const heading = document.createElement('div');
  heading.className = 'drawer-block-title';
  heading.textContent = title;
  block.appendChild(heading);
  block.appendChild(contentEl);
  return block;
}

function configureDrawerHeaderActions({ copyValue = '', backIp = null } = {}) {
  const dict = tDict();
  drawerCopyValue = copyValue || '';
  drawerBackIp = backIp || null;
  const copyBtn = document.getElementById('drawerCopyBtn');
  if (copyBtn) {
    copyBtn.hidden = !drawerCopyValue;
    copyBtn.textContent = dict.copyBtn;
  }
  const backBtn = document.getElementById('drawerBackBtn');
  if (backBtn) {
    backBtn.hidden = !drawerBackIp;
    if (drawerBackIp) {
      backBtn.textContent = `${dict.backToIp} ${drawerBackIp}`;
    }
  }
}

function openDrawerLoading(title, opts = {}) {
  const dict = tDict();
  const dlg = document.getElementById('detailDialog');
  document.getElementById('dialogTitle').textContent = title;
  configureDrawerHeaderActions(opts);
  document.getElementById('dialogBadges').replaceChildren();
  document.getElementById('dialogSummary').replaceChildren();
  const sections = document.getElementById('dialogSections');
  sections.replaceChildren();
  const loading = document.createElement('div');
  loading.className = 'drawer-loading';
  loading.textContent = dict.drawerLoading;
  sections.appendChild(loading);
  document.getElementById('dialogBody').textContent = '';
  if (typeof dlg.showModal === 'function' && !dlg.open) dlg.showModal();
}

function showForensicDrawer(title, item, summaryPairs, payload, mapData = null, opts = {}) {
  const dict = tDict();
  const dlg = document.getElementById('detailDialog');
  document.getElementById('dialogTitle').textContent = title;
  configureDrawerHeaderActions(opts);

  // Badges header (GeoIP + Client Classification + Cognitive + Model Hint + Risk)
  const badges = document.getElementById('dialogBadges');
  badges.replaceChildren();
  if (item?.geo) {
    badges.appendChild(makeGeoNode(item.geo));
  }
  badges.appendChild(makeClassPill(item));
  const cogPill = makeCognitivePill(item);
  if (cogPill) badges.appendChild(cogPill);
  const hintPill = makeModelHintPill(item);
  if (hintPill) badges.appendChild(hintPill);
  badges.appendChild(makeRiskBadge(item?.max_risk ?? 0, (item?.blocked_hits || 0) > 0 && (item?.max_risk || 0) >= 70));
  const topoTargetIp = item?.ip || (Array.isArray(item?.ips) && item.ips[0]) || '';
  if (topoTargetIp) {
    const topoBtn = document.createElement('button');
    topoBtn.type = 'button';
    topoBtn.className = 'drawer-topo-btn';
    topoBtn.textContent = dict.locateBigMapBtn;
    topoBtn.addEventListener('click', () => {
      if (dlg.open) dlg.close();
      const ovTab = document.getElementById('tabOverview');
      if (ovTab) selectTab(ovTab);
      void openIpTopology(topoTargetIp);
    });
    badges.appendChild(topoBtn);
  }

  // Summary KPI grid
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

  // Structured forensic sections
  const sections = document.getElementById('dialogSections');
  sections.replaceChildren();

  // Compact First/Last/Span & Protocol distribution strip
  if (item?.first_seen || item?.last_seen || item?.protocols) {
    const strip = document.createElement('div');
    strip.className = 'drawer-meta-strip';
    const addMetaItem = (lbl, val, tip = '') => {
      const sp = document.createElement('span');
      const strong = document.createElement('strong');
      strong.textContent = `${lbl} `;
      sp.appendChild(strong);
      sp.appendChild(document.createTextNode(val));
      if (tip) sp.title = tip;
      strip.appendChild(sp);
    };
    if (item.first_seen) addMetaItem(dict.firstSeenLbl, fmtDateTime(item.first_seen), fmtDateTime(item.first_seen, { full: true }));
    if (item.last_seen) addMetaItem(dict.lastSeenLbl, fmtDateTime(item.last_seen), fmtDateTime(item.last_seen, { full: true }));
    if (item.first_seen && item.last_seen) addMetaItem(dict.spanLbl, formatSpan(item.first_seen, item.last_seen));
    if (item.protocols) {
      addMetaItem(
        'PROTO',
        `HTTP ${fmtNum(item.protocols.http || 0)} · SSH ${fmtNum(item.protocols.ssh || 0)} · Redis ${fmtNum(item.protocols.redis || 0)}`,
      );
    }
    if (Number.isFinite(item.bytes) && item.bytes > 0) {
      addMetaItem('BYTES', fmtNum(item.bytes));
    }
    sections.appendChild(strip);
  }

  // Embedded Attack Exploration Topology SVG
  const topoWrap = document.createElement('div');
  topoWrap.className = 'drawer-topo-wrap';
  const hasNodes = Array.isArray(mapData?.nodes) && mapData.nodes.length > 0;
  if (hasNodes) {
    const isZh = currentLang === 'zh-CN';
    const metaBar = document.createElement('div');
    metaBar.className = 'drawer-topo-meta';
    const vHosts = mapData.visited_hosts ?? mapData.nodes.filter((n) => n.visited).length;
    const mDepth = mapData.max_depth ?? 0;
    const chips = [
      isZh ? `${vHosts} 台主机` : `${vHosts} hosts`,
      isZh ? `${mDepth} 跳深度` : `${mDepth} hops`,
    ];
    if (Number.isFinite(mapData.session_count)) {
      chips.push(isZh ? `${mapData.session_count} 会话` : `${mapData.session_count} sess`);
    }
    const chipRow = document.createElement('div');
    chipRow.className = 'drawer-topo-chips';
    for (const cText of chips) {
      const chip = document.createElement('span');
      chip.className = 'meta-chip';
      chip.textContent = cText;
      chipRow.appendChild(chip);
    }
    metaBar.appendChild(chipRow);
    const legRow = document.createElement('div');
    legRow.className = 'drawer-topo-legend';
    for (const [cls, lbl, txt] of [
      ['dot dot-blue', dict.legMazeVisited, ''],
      ['dot dot-hollow', dict.legMazeRevealed, ''],
      ['dot dot-orange-line', dict.legMazeDeepest, ''],
      ['dot dot-cluster', dict.legMazeCluster, '+N'],
    ]) {
      const itemEl = document.createElement('span');
      itemEl.className = 'leg-item';
      const icon = document.createElement('i');
      icon.className = cls;
      if (txt) icon.textContent = txt;
      const span = document.createElement('span');
      span.textContent = lbl;
      itemEl.appendChild(icon);
      itemEl.appendChild(span);
      legRow.appendChild(itemEl);
    }
    metaBar.appendChild(legRow);
    topoWrap.appendChild(metaBar);

    const svgEl = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svgEl.id = 'drawerMapSvg';
    const isCompact = mapData.nodes.length <= 1;
    svgEl.setAttribute('class', isCompact ? 'drawer-map-svg is-compact' : 'drawer-map-svg');
    svgEl.setAttribute('viewBox', '0 0 800 420');
    svgEl.setAttribute('role', 'img');
    svgEl.setAttribute('aria-label', dict.secTopology);
    renderHostMap(svgEl, mapData, { lang: currentLang });
    topoWrap.appendChild(svgEl);
  } else {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = dict.drawerNoTopo;
    topoWrap.appendChild(empty);
  }
  sections.appendChild(buildDrawerBlock(dict.secTopology, topoWrap));

  const signals = Array.isArray(item?.signals) ? item.signals : [];
  const techniques = Array.isArray(item?.techniques)
    ? item.techniques
    : Array.isArray(item?.observed?.techniques)
      ? item.observed.techniques
      : [];
  if (signals.length > 0 || techniques.length > 0) {
    const cloud = document.createElement('div');
    cloud.className = 'tag-cloud';
    for (const s of signals) {
      const chip = document.createElement('span');
      chip.className = 'sig-tag';
      chip.textContent = String(s);
      cloud.appendChild(chip);
    }
    for (const tech of techniques) {
      const chip = document.createElement('span');
      chip.className = 'tech-tag';
      chip.textContent = String(tech);
      cloud.appendChild(chip);
    }
    sections.appendChild(buildDrawerBlock(dict.secSignals, cloud));
  }

  if ((item?.cognitive_profile && item.cognitive_profile !== 'unknown') || item?.model_family_hint?.family) {
    const cogWrap = document.createElement('div');
    cogWrap.className = 'tag-cloud';
    const cp = makeCognitivePill(item);
    if (cp) cogWrap.appendChild(cp);
    const mp = makeModelHintPill(item);
    if (mp) cogWrap.appendChild(mp);
    const evList = Array.isArray(item?.model_family_hint?.evidence) ? item.model_family_hint.evidence : [];
    for (const ev of evList) {
      const chip = document.createElement('span');
      chip.className = 'tech-tag';
      chip.textContent = String(ev);
      cogWrap.appendChild(chip);
    }
    sections.appendChild(buildDrawerBlock(dict.secCognitive, cogWrap));
  }

  if (item?.last_ua) {
    const uaBox = document.createElement('div');
    uaBox.className = 'ua-box';
    uaBox.textContent = item.last_ua;
    sections.appendChild(buildDrawerBlock(dict.secUa, uaBox));
  }

  if (Array.isArray(item?.top_paths) && item.top_paths.length > 0) {
    const maxP = Math.max(1, Number(item.top_paths[0]?.hits) || 1);
    const meters = document.createElement('div');
    meters.className = 'meter-list';
    renderLedMeters(
      meters,
      item.top_paths.slice(0, 6).map((p) => ({
        label: formatDisplayPath(p.path),
        value: p.hits,
        ratio: p.hits / maxP,
        tone: 'cyan',
      })),
    );
    sections.appendChild(buildDrawerBlock(dict.secTopPaths, meters));
  }

  if (Array.isArray(item?.sessions) && item.sessions.length > 0) {
    const sList = document.createElement('div');
    sList.className = 'drawer-sessions-list';
    const shown = Math.min(15, item.sessions.length);
    const totalSess = item.session_count ?? item.sessions.length;
    for (const sess of item.sessions.slice(0, 15)) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'drawer-session-row';
      const sidEl = document.createElement('span');
      sidEl.className = 'ev-method';
      sidEl.textContent = String(sess.sid);
      const reqEl = document.createElement('span');
      reqEl.className = 'ev-stat-inline';
      reqEl.textContent = `${fmtNum(sess.requests || 0)} req${(sess.mcp_calls || 0) > 0 ? ` · ${sess.mcp_calls} MCP` : ''}`;
      const rEl = makeRiskBadge(sess.max_risk ?? 0);
      const tmEl = document.createElement('span');
      tmEl.className = 'ev-time';
      tmEl.textContent = fmtDateTime(sess.last_seen);
      btn.appendChild(sidEl);
      btn.appendChild(reqEl);
      btn.appendChild(rEl);
      btn.appendChild(tmEl);
      btn.addEventListener('click', () => void openSession(sess.sid, { fromIp: item.ip || null }));
      sList.appendChild(btn);
    }
    const sessHeading = totalSess > shown
      ? `${dict.secLinkedSessions} (${fmtNum(shown)} / ${fmtNum(totalSess)})`
      : `${dict.secLinkedSessions} (${fmtNum(totalSess)})`;
    sections.appendChild(buildDrawerBlock(sessHeading, sList));
  }

  const recent = Array.isArray(item?.recent)
    ? item.recent
    : Array.isArray(item?.observed?.recent)
      ? [...item.observed.recent].reverse()
      : [];
  if (recent.length > 0) {
    const list = document.createElement('div');
    list.className = 'mini-timeline';
    for (const ev of recent.slice(0, 18)) {
      const row = document.createElement('div');
      row.className = 'mini-event';
      const m = document.createElement('span');
      m.className = 'ev-method';
      m.textContent = ev.method || String(ev.proto || 'HTTP').toUpperCase();
      const st = document.createElement('span');
      const code = Number(ev.status) || 0;
      st.className = `ev-status ${code >= 400 ? 'st-err' : code >= 300 ? 'st-warn' : 'st-ok'}`;
      st.textContent = code > 0 ? String(code) : '—';
      const pWrap = document.createElement('span');
      pWrap.className = 'ev-path-wrap';
      if (ev.host) {
        const hChip = document.createElement('span');
        hChip.className = 'ev-host-chip';
        hChip.textContent = ev.host;
        hChip.title = ev.host;
        pWrap.appendChild(hChip);
      }
      const p = document.createElement('span');
      p.className = 'ev-path';
      p.textContent = formatDisplayPath(ev.path || '/');
      p.title = `${ev.host ? `${ev.host}` : ''}${ev.path || '/'}`;
      pWrap.appendChild(p);
      const rSlot = document.createElement('span');
      rSlot.className = 'ev-risk-slot';
      if ((ev.risk || 0) >= 40) {
        rSlot.appendChild(makeRiskBadge(ev.risk, code === 403));
      }
      const tm = document.createElement('span');
      tm.className = 'ev-time';
      tm.textContent = fmtDateTime(ev.ts);
      tm.title = fmtDateTime(ev.ts, { full: true });
      row.appendChild(m);
      row.appendChild(st);
      row.appendChild(pWrap);
      row.appendChild(rSlot);
      row.appendChild(tm);
      list.appendChild(row);
    }
    sections.appendChild(buildDrawerBlock(dict.secRecent, list));
  }

  document.getElementById('dialogBody').textContent = JSON.stringify(payload, null, 2);
  if (typeof dlg.showModal === 'function' && !dlg.open) dlg.showModal();
}

async function openSource(ip) {
  const reqId = ++drawerReqSeq;
  openDrawerLoading(`IP ${ip}`, { copyValue: ip, backIp: null });
  const [res, mapRes] = await Promise.all([
    fetch(`/api/sources/${encodeURIComponent(ip)}`),
    fetch(`/api/map/ip/${encodeURIComponent(ip)}`),
  ]);
  if (reqId !== drawerReqSeq) return;
  if (res.status === 401) {
    window.location.href = '/login';
    return;
  }
  if (!res.ok) return;
  const det = await res.json();
  const mapData = mapRes.ok ? await mapRes.json() : null;
  if (reqId !== drawerReqSeq) return;
  const dict = tDict();
  const summaryPairs = [
    [dict.colReqs, fmtNum(det.requests)],
    [dict.colHosts, fmtNum(mapData?.visited_hosts ?? det.hosts?.length ?? 0)],
    [dict.colSessionsCount, fmtNum(det.session_count ?? det.sessions?.length ?? 0)],
    [dict.colMcp, fmtNum(det.mcp_calls)],
    [dict.colMaxRisk, String(det.max_risk ?? 0)],
    [dict.colBlocked, fmtNum(det.blocked_hits)],
  ];
  if (det.estimated?.turns > 0) {
    summaryPairs.push(
      [dict.eTurns, fmtNum(det.estimated.turns)],
      [dict.eTokens, fmtNum(det.estimated.tokens)],
      [dict.eCost, `$${Number(det.estimated.low_usd || 0).toFixed(4)} - $${Number(det.estimated.high_usd || 0).toFixed(4)}`],
    );
  }
  showForensicDrawer(`IP ${det.ip}`, det, summaryPairs, det, mapData, { copyValue: det.ip, backIp: null });
}

async function openSession(sid, { fromIp = null } = {}) {
  const reqId = ++drawerReqSeq;
  openDrawerLoading(`Session ${sid}`, { copyValue: sid, backIp: fromIp });
  const [detRes, mapRes] = await Promise.all([
    fetch(`/api/sessions/${encodeURIComponent(sid)}`),
    fetch(`/api/map/${encodeURIComponent(sid)}`),
  ]);
  if (reqId !== drawerReqSeq) return;
  if (detRes.status === 401) {
    window.location.href = '/login';
    return;
  }
  const mapData = mapRes.ok ? await mapRes.json() : null;
  if (mapData) {
    activeMapSession = mapData;
    if (mapMode === 'explore' && exploreTarget.kind === 'session' && exploreTarget.value === sid) {
      renderMap();
    }
  }
  if (detRes.ok) {
    const det = await detRes.json();
    if (reqId !== drawerReqSeq) return;
    const dict = tDict();
    const resolvedBackIp = fromIp || (Array.isArray(det.ips) && det.ips[0]) || null;
    showForensicDrawer(
      `Session ${det.sid}`,
      det,
      [
        [dict.colIps, (det.ips || []).join(', ') || '—'],
        [dict.colReqs, fmtNum(det.observed?.requests || 0)],
        [dict.colHosts, fmtNum(det.observed?.unique_hosts || 0)],
        [dict.colMcp, fmtNum(det.observed?.mcp_calls || 0)],
        [dict.colRisk, String(det.max_risk ?? 0)],
        ['Duration', formatSpan(det.first_seen, det.last_seen)],
      ],
      det,
      mapData,
      { copyValue: det.sid, backIp: resolvedBackIp },
    );
  }
}

function getRankedTopoIps() {
  const list = Array.isArray(lastOverview?.sources_top) ? [...lastOverview.sources_top] : [];
  return list.sort(
    (a, b) =>
      (b.visited_hosts ?? b.hosts_count ?? 0) - (a.visited_hosts ?? a.hosts_count ?? 0) ||
      (b.requests || 0) - (a.requests || 0) ||
      (b.max_risk || 0) - (a.max_risk || 0),
  );
}

function syncMapTargetSelect() {
  const sel = document.getElementById('mapIpSelect');
  if (!sel) return;
  const dict = tDict();
  const isZh = currentLang === 'zh-CN';
  const ranked = getRankedTopoIps().slice(0, 30);
  const recentSessions = Array.isArray(lastOverview?.sessions_summary)
    ? lastOverview.sessions_summary.slice(0, 20)
    : [];

  sel.replaceChildren();

  const ipGroup = document.createElement('optgroup');
  ipGroup.label = dict.mapGroupIps;
  for (const s of ranked) {
    const opt = document.createElement('option');
    opt.value = `ip:${s.ip}`;
    const hCount = s.visited_hosts ?? s.hosts_count ?? 1;
    const flag = s.geo?.flag ? `${s.geo.flag} ` : '';
    opt.textContent = isZh
      ? `${flag}${s.ip} · ${hCount}主 · ${s.requests}次`
      : `${flag}${s.ip} · ${hCount}h · ${s.requests}r`;
    ipGroup.appendChild(opt);
  }
  if (exploreTarget.kind === 'ip' && exploreTarget.value && !ranked.some((s) => s.ip === exploreTarget.value)) {
    const custom = document.createElement('option');
    custom.value = `ip:${exploreTarget.value}`;
    custom.textContent = `IP ${exploreTarget.value}`;
    ipGroup.prepend(custom);
  }
  sel.appendChild(ipGroup);

  if (recentSessions.length > 0 || (exploreTarget.kind === 'session' && exploreTarget.value)) {
    const sessGroup = document.createElement('optgroup');
    sessGroup.label = dict.mapGroupSessions;
    for (const sess of recentSessions) {
      const opt = document.createElement('option');
      opt.value = `sid:${sess.sid}`;
      const ip = Array.isArray(sess.ips) && sess.ips[0] ? sess.ips[0] : '';
      opt.textContent = isZh
        ? `${sess.sid} · ${ip} · ${sess.requests}次`
        : `${sess.sid} · ${ip} · ${sess.requests}r`;
      sessGroup.appendChild(opt);
    }
    if (
      exploreTarget.kind === 'session' &&
      exploreTarget.value &&
      !recentSessions.some((s) => s.sid === exploreTarget.value)
    ) {
      const custom = document.createElement('option');
      custom.value = `sid:${exploreTarget.value}`;
      custom.textContent = `SID ${exploreTarget.value}`;
      sessGroup.prepend(custom);
    }
    sel.appendChild(sessGroup);
  }

  const desired = exploreTarget.value ? `${exploreTarget.kind}:${exploreTarget.value}` : '';
  if (desired) sel.value = desired;
}

async function openIpTopology(ip) {
  if (!ip) return;
  exploreTarget = { kind: 'ip', value: ip };
  mapMode = 'explore';
  syncMapTargetSelect();
  const res = await fetch(`/api/map/ip/${encodeURIComponent(ip)}`);
  if (res.status === 401) {
    window.location.href = '/login';
    return;
  }
  activeMapIpData = res.ok ? await res.json() : null;
  renderMap();
}

async function openSessionTopology(sid) {
  if (!sid) return;
  exploreTarget = { kind: 'session', value: sid };
  mapMode = 'explore';
  syncMapTargetSelect();
  const res = await fetch(`/api/map/${encodeURIComponent(sid)}`);
  if (res.status === 401) {
    window.location.href = '/login';
    return;
  }
  activeMapSession = res.ok ? await res.json() : null;
  renderMap();
}

function updateSortHeaders(tableName) {
  const st = tableState[tableName];
  for (const th of document.querySelectorAll(`th.sortable[data-table="${tableName}"]`)) {
    const key = th.getAttribute('data-sort');
    th.classList.remove('sort-asc', 'sort-desc');
    if (key === st.sortKey) {
      th.classList.add(st.sortDir === 'asc' ? 'sort-asc' : 'sort-desc');
    }
  }
}

function renderSourcesTable() {
  const tbody = document.getElementById('sourcesBody');
  if (!tbody) return;
  tbody.replaceChildren();
  const dict = tDict();
  const st = tableState.sources;
  updateSortHeaders('sources');

  const query = (document.getElementById('sourceSearch')?.value || '').trim().toLowerCase();
  const minRisk = Number(document.getElementById('sourceRiskFilter')?.value || 0);

  const allSources = lastOverview?.sources_top || [];
  updateChipCounts('sourceQuickChips', {
    all: allSources.length,
    ai: allSources.filter((s) => resolveClientClassification(s).isAi).length,
    multi_host: allSources.filter((s) => Number(s.visited_hosts ?? s.hosts_count ?? 0) > 1).length,
    high: allSources.filter((s) => (s.max_risk || 0) >= 70).length,
    blocked: allSources.filter((s) => (s.blocked_hits || 0) > 0).length,
  });

  const rows = allSources
    .filter((s) => {
      if ((s.max_risk || 0) < minRisk) return false;
      if (st.chip === 'high' && (s.max_risk || 0) < 70) return false;
      if (st.chip === 'multi_host' && Number(s.visited_hosts ?? s.hosts_count ?? 0) <= 1) return false;
      if (st.chip === 'blocked' && (s.blocked_hits || 0) <= 0) return false;
      if (st.chip === 'ai' && !resolveClientClassification(s).isAi) return false;
      if (!query) return true;
      const geoStr = `${s.geo?.label || ''} ${s.geo?.label_en || ''} ${s.geo?.org || ''}`.toLowerCase();
      const clsStr = resolveClientClassification(s).text.toLowerCase();
      const sigStr = Array.isArray(s.signals) ? s.signals.join(' ').toLowerCase() : '';
      const uaStr = String(s.last_ua || '').toLowerCase();
      return (
        s.ip.toLowerCase().includes(query) ||
        String(s.last_path || '').toLowerCase().includes(query) ||
        geoStr.includes(query) ||
        clsStr.includes(query) ||
        sigStr.includes(query) ||
        uaStr.includes(query)
      );
    })
    .sort((a, b) => {
      const av = Number(a[st.sortKey]) || 0;
      const bv = Number(b[st.sortKey]) || 0;
      return st.sortDir === 'asc' ? av - bv : bv - av;
    });

  const countMeta = document.getElementById('sourcesCountMeta');
  if (countMeta) {
    const totalIps = lastOverview?.observed?.unique_ips ?? allSources.length;
    countMeta.textContent = currentLang === 'zh-CN'
      ? `显示 ${fmtNum(rows.length)} / ${fmtNum(allSources.length)}（共 ${fmtNum(totalIps)} IP）`
      : `${fmtNum(rows.length)} / ${fmtNum(allSources.length)} (${fmtNum(totalIps)} total)`;
  }

  if (rows.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 12;
    td.className = 'empty-state';
    td.textContent = dict.noMatchingRows;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const s of rows) {
    const tr = document.createElement('tr');
    tr.className = 'row-clickable';
    tr.addEventListener('click', () => void openSource(s.ip));
    const ipTd = document.createElement('td');
    ipTd.className = 'mono';
    ipTd.textContent = s.ip;
    tr.appendChild(ipTd);

    const geoTd = document.createElement('td');
    geoTd.appendChild(makeGeoNode(s.geo));
    tr.appendChild(geoTd);

    const reqTd = document.createElement('td');
    reqTd.className = 'mono';
    reqTd.textContent = fmtNum(s.requests);
    tr.appendChild(reqTd);

    const hTd = document.createElement('td');
    const vHosts = Number(s.visited_hosts ?? s.hosts_count ?? 0);
    if (vHosts > 1) {
      const hb = document.createElement('span');
      hb.className = 'host-badge';
      hb.textContent = `${fmtNum(vHosts)} ${dict.hostsBadgeUnit}`;
      hTd.appendChild(hb);
    } else {
      hTd.className = 'mono';
      hTd.textContent = fmtNum(vHosts);
    }
    tr.appendChild(hTd);

    for (const val of [fmtNum(s.sessions), fmtNum(s.mcp_calls), fmtNum(s.blocked_hits)]) {
      const td = document.createElement('td');
      td.className = 'mono';
      td.textContent = val;
      tr.appendChild(td);
    }

    const rTd = document.createElement('td');
    rTd.appendChild(makeRiskBadge(s.max_risk ?? 0, s.blocked_hits > 0 && s.max_risk >= 70));
    tr.appendChild(rTd);

    tr.appendChild(makeTimeCell(s.last_seen));

    const pTd = document.createElement('td');
    pTd.className = 'cell-path';
    pTd.textContent = formatDisplayPath(s.last_path || '—');
    pTd.title = s.last_path || '';
    tr.appendChild(pTd);

    const infTd = document.createElement('td');
    infTd.appendChild(makeClassPillGroup(s));
    tr.appendChild(infTd);

    const actTd = document.createElement('td');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'ctrl-btn';
    btn.textContent = dict.viewBtn;
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      void openSource(s.ip);
    });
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
  const st = tableState.sessions;
  updateSortHeaders('sessions');

  const query = (document.getElementById('sessionSearch')?.value || '').trim().toLowerCase();
  const minRisk = Number(document.getElementById('sessionRiskFilter')?.value || 0);

  const allSessions = lastOverview?.sessions_summary || [];
  updateChipCounts('sessionQuickChips', {
    all: allSessions.length,
    ai: allSessions.filter((s) => resolveClientClassification(s).isAi).length,
    high: allSessions.filter((s) => (s.max_risk || 0) >= 70).length,
    mcp: allSessions.filter((s) => (s.mcp_calls || 0) > 0).length,
  });

  const rows = allSessions
    .filter((s) => {
      if ((s.max_risk || 0) < minRisk) return false;
      if (st.chip === 'high' && (s.max_risk || 0) < 70) return false;
      if (st.chip === 'mcp' && (s.mcp_calls || 0) <= 0) return false;
      if (st.chip === 'ai' && !resolveClientClassification(s).isAi) return false;
      if (!query) return true;
      const ipStr = Array.isArray(s.ips) ? s.ips.join(' ').toLowerCase() : '';
      const geoStr = `${s.geo?.label || ''} ${s.geo?.label_en || ''} ${s.geo?.org || ''}`.toLowerCase();
      const clsStr = resolveClientClassification(s).text.toLowerCase();
      const sigStr = Array.isArray(s.signals) ? s.signals.join(' ').toLowerCase() : '';
      const uaStr = String(s.last_ua || '').toLowerCase();
      const pathStr = String(s.last_path || '').toLowerCase();
      return (
        s.sid.toLowerCase().includes(query) ||
        ipStr.includes(query) ||
        geoStr.includes(query) ||
        clsStr.includes(query) ||
        sigStr.includes(query) ||
        uaStr.includes(query) ||
        pathStr.includes(query)
      );
    })
    .sort((a, b) => {
      const av = Number(a[st.sortKey]) || 0;
      const bv = Number(b[st.sortKey]) || 0;
      return st.sortDir === 'asc' ? av - bv : bv - av;
    });

  const countMeta = document.getElementById('sessionsCountMeta');
  if (countMeta) {
    const totalSess = lastOverview?.observed?.observed_sessions ?? allSessions.length;
    countMeta.textContent = currentLang === 'zh-CN'
      ? `显示 ${fmtNum(rows.length)} / ${fmtNum(allSessions.length)}（共 ${fmtNum(totalSess)} 会话）`
      : `${fmtNum(rows.length)} / ${fmtNum(allSessions.length)} (${fmtNum(totalSess)} total)`;
  }

  if (rows.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 9;
    td.className = 'empty-state';
    td.textContent = dict.noMatchingRows;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const s of rows) {
    const tr = document.createElement('tr');
    tr.className = 'row-clickable';
    tr.addEventListener('click', () => void openSession(s.sid));
    const sidTd = document.createElement('td');
    sidTd.className = 'mono';
    sidTd.textContent = s.sid;
    tr.appendChild(sidTd);

    const ipTd = document.createElement('td');
    ipTd.className = 'mono';
    ipTd.textContent = Array.isArray(s.ips) ? s.ips.join(', ') : '';
    tr.appendChild(ipTd);

    const geoTd = document.createElement('td');
    geoTd.appendChild(makeGeoNode(s.geo));
    tr.appendChild(geoTd);

    for (const val of [fmtNum(s.requests), fmtNum(s.mcp_calls)]) {
      const td = document.createElement('td');
      td.className = 'mono';
      td.textContent = val;
      tr.appendChild(td);
    }

    const infTd = document.createElement('td');
    infTd.appendChild(makeClassPillGroup(s));
    tr.appendChild(infTd);

    const rTd = document.createElement('td');
    rTd.appendChild(makeRiskBadge(s.max_risk ?? 0));
    tr.appendChild(rTd);

    tr.appendChild(makeTimeCell(s.last_seen));

    const actTd = document.createElement('td');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'ctrl-btn';
    btn.textContent = dict.viewBtn;
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      void openSession(s.sid);
    });
    actTd.appendChild(btn);
    tr.appendChild(actTd);
    tbody.appendChild(tr);
  }
}

function appendMetaChip(container, text, cls = '', titleText = '') {
  const chip = document.createElement('span');
  chip.className = cls ? `meta-chip ${cls}` : 'meta-chip';
  chip.textContent = text;
  if (titleText) chip.title = titleText;
  container.appendChild(chip);
}

function renderMapMeta() {
  const metaEl = document.getElementById('mapStageMeta');
  if (!metaEl) return;
  metaEl.replaceChildren();
  const isZh = currentLang === 'zh-CN';

  if (mapMode === 'explore' && exploreTarget.kind === 'session') {
    const m = activeMapSession;
    if (!m) return;
    const primaryIp = Array.isArray(m.ips) && m.ips[0] ? m.ips[0] : '—';
    const geoText = m.geo ? `${m.geo.flag || '🌐'} ${geoLabelFor(m.geo)}` : '';
    appendMetaChip(metaEl, primaryIp, 'meta-chip-cyan');
    if (geoText) appendMetaChip(metaEl, geoText, 'meta-chip-geo', geoText);
    if (m.sid) appendMetaChip(metaEl, `SID ${m.sid}`);
    appendMetaChip(metaEl, isZh ? `${m.max_depth ?? 0} 跳` : `${m.max_depth ?? 0} hop`);
    return;
  }

  if (mapMode === 'explore' && exploreTarget.kind === 'ip') {
    const m = activeMapIpData;
    if (!m) return;
    const geoText = m.geo ? `${m.geo.flag || '🌐'} ${geoLabelFor(m.geo)}` : '';
    appendMetaChip(metaEl, m.ip, 'meta-chip-cyan');
    if (geoText) appendMetaChip(metaEl, geoText, 'meta-chip-geo', geoText);
    appendMetaChip(metaEl, isZh ? `${m.session_count || 0} 会话` : `${m.session_count || 0} sess`);
    appendMetaChip(metaEl, isZh ? `${m.visited_hosts || 0} 主机` : `${m.visited_hosts || 0} hosts`);
    appendMetaChip(metaEl, isZh ? `${m.max_depth ?? 0} 跳` : `${m.max_depth ?? 0} hop`);
    return;
  }

  const obs = lastOverview?.observed || {};
  appendMetaChip(
    metaEl,
    isZh
      ? `活跃 ${fmtNum(obs.unique_ips || 0)} IP · 去重 ${fmtNum(obs.distinct_hosts || 0)} 主机`
      : `${fmtNum(obs.unique_ips || 0)} IPs · ${fmtNum(obs.distinct_hosts || 0)} hosts`,
  );
}

function renderMapLegend() {
  const row = document.getElementById('mapLegendRow');
  if (!row) return;
  const dict = tDict();
  row.replaceChildren();
  const items = mapMode === 'explore'
    ? [
        { cls: 'dot dot-blue', label: dict.legMazeVisited },
        { cls: 'dot dot-hollow', label: dict.legMazeRevealed },
        { cls: 'dot dot-orange-line', label: dict.legMazeDeepest },
        { cls: 'dot dot-cluster', label: dict.legMazeCluster, text: '+N' },
      ]
    : [
        { cls: 'dot dot-cyan', label: dict.legLow },
        { cls: 'dot dot-amber', label: dict.legMed },
        { cls: 'dot dot-crimson', label: dict.legHigh },
        { cls: 'dot dot-violet', label: dict.legBlocked },
      ];
  for (const item of items) {
    const wrap = document.createElement('span');
    wrap.className = 'leg-item';
    const icon = document.createElement('i');
    icon.className = item.cls;
    if (item.text) icon.textContent = item.text;
    const text = document.createElement('span');
    text.textContent = item.label;
    wrap.appendChild(icon);
    wrap.appendChild(text);
    row.appendChild(wrap);
  }
}

function renderMap() {
  const dict = tDict();
  const svgEl = document.getElementById('mapSvg');
  const titleEl = document.getElementById('mapStageTitle');
  const ipSel = document.getElementById('mapIpSelect');
  const globalScope = document.getElementById('mapGlobalScope');
  document.getElementById('mapGlobalBtn')?.classList.toggle('active', mapMode === 'global');
  document.getElementById('mapExploreBtn')?.classList.toggle('active', mapMode === 'explore');
  if (ipSel) {
    ipSel.hidden = mapMode !== 'explore';
    if (mapMode === 'explore') syncMapTargetSelect();
  }
  if (globalScope) {
    globalScope.hidden = mapMode !== 'global';
  }
  if (titleEl) {
    titleEl.textContent = mapMode === 'explore' ? dict.mapExploreHeading : dict.mapHeading;
  }
  renderMapMeta();
  renderMapLegend();
  if (mapMode === 'explore') {
    const data = exploreTarget.kind === 'session' ? activeMapSession : activeMapIpData;
    renderHostMap(svgEl, data || { nodes: [], edges: [] }, { lang: currentLang });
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

  // Offline GeoIP status badge in topbar
  const geoPill = document.getElementById('geoStatusPill');
  if (geoPill && data.geoip_meta) {
    geoPill.hidden = false;
    if (data.geoip_meta.has_database) {
      geoPill.classList.remove('is-fallback');
      geoPill.textContent = dict.geoDbReady;
      geoPill.title = data.geoip_meta.source || '';
    } else {
      geoPill.classList.add('is-fallback');
      geoPill.textContent = dict.geoDbFallback;
      geoPill.title = dict.geoDbFallbackTip;
    }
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

  // Threat Posture Donut + compact stats (using deduplicated distinct_hosts)
  renderPostureDonut(document.getElementById('postureSvg'), obs.high_risk_ratio || 0, dict.pRatioLabel);
  const pStats = document.getElementById('postureStats');
  pStats.replaceChildren();
  const hostDisplay = obs.distinct_hosts !== undefined ? obs.distinct_hosts : obs.unique_hosts;
  const aiIpsCount = data.ai_summary?.ai_ips || 0;
  const statItems = [
    [dict.pAiIps, fmtNum(aiIpsCount), aiIpsCount > 0 ? 'v-emerald' : 'v-cyan'],
    [dict.pSessions, fmtNum(obs.observed_sessions), ''],
    [dict.pHosts, fmtNum(hostDisplay), 'v-amber'],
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

  // Smart 5m / 30m Trend Chart
  const t30 = Array.isArray(data.timeline) ? data.timeline : [];
  const t5 = Array.isArray(data.timeline_5m) ? data.timeline_5m : [];
  const use5m = t30.length < 6 && t5.length > 0;
  const trendTag = document.getElementById('trendBucketTag');
  if (trendTag) trendTag.textContent = use5m ? '5M BUCKETS' : '30M BUCKETS';
  renderTrendChart(document.getElementById('trendSvg'), use5m ? t5 : t30);

  // High-Risk Feed with GeoIP flag & label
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
      ipSpan.textContent = `${item.geo?.flag ? `${item.geo.flag} ` : ''}${item.ip || item.sid}`;
      top.appendChild(ipSpan);

      const badges = document.createElement('span');
      badges.className = 'feed-badges';
      if ((item.count || 1) > 1) {
        const rep = document.createElement('span');
        rep.className = 'repeat-badge';
        rep.textContent = `×${item.count}`;
        badges.appendChild(rep);
      }
      badges.appendChild(makeRiskBadge(item.risk ?? 0, item.status === 403 || item.decision === 'soft_block'));
      top.appendChild(badges);

      const meta = document.createElement('div');
      meta.className = 'feed-meta';
      const pathSpan = document.createElement('span');
      pathSpan.className = 'path-trunc';
      const displayPath = formatDisplayPath(item.path || '/');
      pathSpan.textContent = `${item.method || 'GET'} ${displayPath}`;
      pathSpan.title = `${item.method || 'GET'} ${item.path || '/'}`;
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

  // Top Sources Ranked List with GeoIP Attribution
  const rankEl = document.getElementById('topSourcesList');
  rankEl.replaceChildren();
  if (sources.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = dict.noData;
    rankEl.appendChild(empty);
  } else {
    sources.slice(0, 12).forEach((s, idx) => {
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
      ipSpan.textContent = `${s.geo?.flag ? `${s.geo.flag} ` : ''}${s.ip}`;
      left.appendChild(badge);
      left.appendChild(ipSpan);
      const cnt = document.createElement('span');
      cnt.className = 'count-val';
      cnt.textContent = fmtNum(s.requests);
      top.appendChild(left);
      top.appendChild(cnt);

      const geoSub = document.createElement('div');
      geoSub.className = 'geo-sub';
      geoSub.textContent = geoLabelFor(s.geo);

      const meta = document.createElement('div');
      meta.className = 'rank-meta';
      const pSpan = document.createElement('span');
      pSpan.className = 'path-trunc';
      pSpan.textContent = `${formatDisplayPath(s.last_path || '/')} · ${s.sessions} sess`;
      pSpan.title = s.last_path || '/';
      const rBadges = document.createElement('span');
      rBadges.className = 'rank-badges';
      const vHosts = s.visited_hosts ?? s.hosts_count ?? 0;
      if (vHosts > 1) {
        const hb = document.createElement('span');
        hb.className = 'host-badge';
        hb.textContent = `${vHosts} ${dict.hostsBadgeUnit}`;
        rBadges.appendChild(hb);
      }
      const clsPill = makeClassPill(s);
      clsPill.classList.add('class-mini');
      rBadges.appendChild(clsPill);
      rBadges.appendChild(makeRiskBadge(s.max_risk ?? 0, s.blocked_hits > 0 && s.max_risk >= 70));
      meta.appendChild(pSpan);
      meta.appendChild(rBadges);

      btn.appendChild(top);
      btn.appendChild(geoSub);
      btn.appendChild(meta);
      btn.addEventListener('click', () => void openSource(s.ip));
      rankEl.appendChild(btn);
    });
  }

  // Callouts on Center Stage
  document.getElementById('calloutTopIp').textContent = sources[0]
    ? `${sources[0].geo?.flag ? `${sources[0].geo.flag} ` : ''}${sources[0].ip} (${fmtNum(sources[0].requests)})`
    : '—';
  const topPathEl = document.getElementById('calloutTopPath');
  if (lastLearned[0]) {
    topPathEl.textContent = `${formatDisplayPath(lastLearned[0].path)} (${fmtNum(lastLearned[0].hits)})`;
    topPathEl.title = lastLearned[0].path;
  } else {
    topPathEl.textContent = '—';
    topPathEl.title = '';
  }

  // Interaction Funnel (Kill-Chain + separated Enforcement + AI Profile summary)
  const fBase = Math.max(1, Number(funnel.recon_requests) || 1);
  renderLedMeters(document.getElementById('funnelList'), [
    { label: dict.fRecon, value: funnel.recon_requests || 0, ratio: (funnel.recon_requests || 0) / fBase, tone: 'cyan' },
    { label: dict.fAi, value: funnel.ai_surface_hits || 0, ratio: (funnel.ai_surface_hits || 0) / fBase, tone: 'emerald' },
    { label: dict.fBait, value: funnel.bait_or_canary_hits || 0, ratio: (funnel.bait_or_canary_hits || 0) / fBase, tone: 'amber' },
    { label: dict.fMcpTool, value: funnel.mcp_tool_hits || 0, ratio: (funnel.mcp_tool_hits || 0) / fBase, tone: 'emerald' },
    { label: dict.fHigh, value: funnel.high_risk_hits || 0, ratio: (funnel.high_risk_hits || 0) / fBase, tone: 'crimson' },
  ]);
  renderLedMeters(document.getElementById('funnelEnforcement'), [
    { label: dict.fBlocked, value: funnel.blocked_hits || 0, ratio: (funnel.blocked_hits || 0) / fBase, tone: 'violet' },
  ]);

  const aiStrip = document.getElementById('aiSummaryStrip');
  if (aiStrip) {
    aiStrip.replaceChildren();
    const aiSum = data.ai_summary || {};
    const topProds = Array.isArray(aiSum.top_products) ? aiSum.top_products : [];
    for (const [key, count] of topProds) {
      const chip = document.createElement('span');
      chip.className = 'class-pill class-ai class-mini';
      chip.textContent = PRODUCT_LABELS[key] || key;
      const c = document.createElement('span');
      c.className = 'class-conf';
      c.textContent = String(count);
      chip.appendChild(c);
      aiStrip.appendChild(chip);
    }
    if ((aiSum.uncensored_ips || 0) > 0) {
      const u = document.createElement('span');
      u.className = 'cog-pill cog-uncensored';
      u.textContent = `${dict.cogUncensored} · ${aiSum.uncensored_ips}`;
      aiStrip.appendChild(u);
    }
    if ((aiSum.aligned_ips || 0) > 0) {
      const a = document.createElement('span');
      a.className = 'cog-pill cog-aligned';
      a.textContent = `${dict.cogAligned} · ${aiSum.aligned_ips}`;
      aiStrip.appendChild(a);
    }
    if (aiStrip.childElementCount === 0) {
      const empty = document.createElement('span');
      empty.className = 'ai-summary-empty';
      empty.textContent = dict.aiNoneYet;
      aiStrip.appendChild(empty);
    }
  }

  // Model-Assumed Estimates (per-IP summed across active source IPs)
  const estBox = document.getElementById('estimatedMetrics');
  estBox.replaceChildren();
  const activeIps = Number(est.active_ips) || 0;
  const turnsLabel = activeIps > 0 ? `${fmtNum(est.turns)} (${fmtNum(activeIps)} IP)` : fmtNum(est.turns);
  for (const [label, value] of [
    [dict.eTurns, turnsLabel],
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
    { label: dict.rRss, value: run.rss_mb || 0, ratio: rssPct / 100, display: `${run.rss_mb ?? 0} / ${run.rss_budget_mb ?? 384} MiB`, tone: 'emerald' },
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

  renderTopPaths();
  renderSourcesTable();
  renderSessionsTable();
  renderMap();
}

function renderTopPaths() {
  document.getElementById('pathsAllBtn')?.classList.toggle('active', pathsFilterMode === 'all');
  document.getElementById('pathsSignalBtn')?.classList.toggle('active', pathsFilterMode === 'signal');
  const filtered =
    pathsFilterMode === 'signal' ? lastLearned.filter((item) => isSignalOrBizPath(item)) : lastLearned;
  const maxHit = Math.max(1, Number(filtered[0]?.hits) || 1);
  renderLedMeters(
    document.getElementById('topPathsBars'),
    filtered.slice(0, 6).map((item) => ({
      label: formatDisplayPath(item.path),
      value: item.hits,
      ratio: item.hits / maxHit,
      tone: item.signalHits > 0 ? 'amber' : 'cyan',
    })),
  );

  const learnedBody = document.getElementById('learnedBody');
  learnedBody.replaceChildren();
  for (const item of filtered.slice(0, 30)) {
    const tr = document.createElement('tr');
    const pTd = document.createElement('td');
    pTd.className = 'cell-path';
    pTd.textContent = formatDisplayPath(item.path);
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

  if (mapMode === 'explore' && exploreTarget.kind === 'ip' && exploreTarget.value) {
    const ipMapRes = await fetch(`/api/map/ip/${encodeURIComponent(exploreTarget.value)}`);
    if (ipMapRes.ok) activeMapIpData = await ipMapRes.json();
  } else if (mapMode === 'explore' && exploreTarget.kind === 'session' && exploreTarget.value) {
    const sessMapRes = await fetch(`/api/map/${encodeURIComponent(exploreTarget.value)}`);
    if (sessMapRes.ok) activeMapSession = await sessMapRes.json();
  }
  renderOverview(data);
}

// Tabs (accessible role="tablist" with keyboard arrows)
const tabs = [...document.querySelectorAll('[role="tab"]')];
const panels = {
  overview: document.getElementById('panelOverview'),
  sources: document.getElementById('panelSources'),
};

function setTrackingView(mode) {
  trackingView = mode === 'sessions' ? 'sessions' : 'ips';
  const ipView = document.getElementById('subViewIps');
  const sessView = document.getElementById('subViewSessions');
  if (ipView) ipView.hidden = trackingView !== 'ips';
  if (sessView) sessView.hidden = trackingView !== 'sessions';
  document.getElementById('viewModeIpsBtn')?.classList.toggle('active', trackingView === 'ips');
  document.getElementById('viewModeSessionsBtn')?.classList.toggle('active', trackingView === 'sessions');
}

document.getElementById('viewModeIpsBtn')?.addEventListener('click', () => setTrackingView('ips'));
document.getElementById('viewModeSessionsBtn')?.addEventListener('click', () => setTrackingView('sessions'));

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

document.getElementById('pathsAllBtn')?.addEventListener('click', () => {
  pathsFilterMode = 'all';
  renderTopPaths();
});
document.getElementById('pathsSignalBtn')?.addEventListener('click', () => {
  pathsFilterMode = 'signal';
  renderTopPaths();
});

// Map mode toggle (Global vs unified Explore Topology)
document.getElementById('mapGlobalBtn')?.addEventListener('click', () => {
  mapMode = 'global';
  renderMap();
});
document.getElementById('mapExploreBtn')?.addEventListener('click', () => {
  mapMode = 'explore';
  if (exploreTarget.value) {
    if (exploreTarget.kind === 'session') void openSessionTopology(exploreTarget.value);
    else void openIpTopology(exploreTarget.value);
    return;
  }
  const ranked = getRankedTopoIps();
  if (ranked[0]?.ip) {
    void openIpTopology(ranked[0].ip);
  } else {
    renderMap();
  }
});
document.getElementById('mapIpSelect')?.addEventListener('change', (ev) => {
  const raw = String(ev.target?.value || '');
  if (raw.startsWith('ip:')) {
    void openIpTopology(raw.slice(3));
  } else if (raw.startsWith('sid:')) {
    void openSessionTopology(raw.slice(4));
  }
});

// Quick filter chips
function wireQuickChips(containerId, tableName, renderFn) {
  const container = document.getElementById(containerId);
  if (!container) return;
  container.addEventListener('click', (ev) => {
    const btn = ev.target.closest('.chip-btn');
    if (!btn) return;
    tableState[tableName].chip = btn.getAttribute('data-chip') || 'all';
    for (const el of container.querySelectorAll('.chip-btn')) {
      el.classList.toggle('active', el === btn);
    }
    renderFn();
  });
}
wireQuickChips('sourceQuickChips', 'sources', renderSourcesTable);
wireQuickChips('sessionQuickChips', 'sessions', renderSessionsTable);

// Sortable table headers
for (const th of document.querySelectorAll('th.sortable')) {
  th.addEventListener('click', () => {
    const tableName = th.getAttribute('data-table');
    const sortKey = th.getAttribute('data-sort');
    if (!tableName || !sortKey || !tableState[tableName]) return;
    const st = tableState[tableName];
    if (st.sortKey === sortKey) {
      st.sortDir = st.sortDir === 'desc' ? 'asc' : 'desc';
    } else {
      st.sortKey = sortKey;
      st.sortDir = 'desc';
    }
    if (tableName === 'sources') renderSourcesTable();
    else renderSessionsTable();
  });
}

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

// Dialog header actions (back to parent IP, copy IP/SID)
document.getElementById('drawerBackBtn')?.addEventListener('click', () => {
  if (drawerBackIp) void openSource(drawerBackIp);
});
document.getElementById('drawerCopyBtn')?.addEventListener('click', async () => {
  if (!drawerCopyValue) return;
  const copyBtn = document.getElementById('drawerCopyBtn');
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(drawerCopyValue);
    }
  } catch {
    // clipboard may be blocked in non-secure contexts
  }
  if (copyBtn) {
    const dict = tDict();
    copyBtn.textContent = dict.copiedBtn;
    if (copyResetTimer) clearTimeout(copyResetTimer);
    copyResetTimer = setTimeout(() => {
      copyBtn.textContent = tDict().copyBtn;
    }, 1500);
  }
});

// Dialog close & Safari light-dismiss fallback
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
