// Control-plane, alert, and CLI English dictionary (plain text only, no HTML).

function deepFreeze(obj) {
  if (obj && typeof obj === 'object' && !Object.isFrozen(obj)) {
    Object.freeze(obj);
    for (const v of Object.values(obj)) deepFreeze(v);
  }
  return obj;
}

export default deepFreeze({
  app: {
    name: 'AgentTrap',
    subtitle: 'Low-Interaction Deception & Telemetry Console',
    langSwitch: '中文',
  },
  nav: {
    overview: 'Overview',
    sessions: 'Observed Sessions',
    map: 'Exploration Map',
    learned: 'Signals & Paths',
    logout: 'Sign Out',
  },
  metrics: {
    observedSection: 'Directly Observed Metrics',
    estimatedSection: 'Model-Assumed Theoretical Estimates',
    requests: 'Total Requests',
    responseBytes: 'Response Bytes',
    sessions: 'Observed Sessions',
    linkedSessions: 'Cross-IP Linked Sessions',
    mcpCalls: 'MCP Tool Calls',
    uniqueHosts: 'Visited Hosts',
    duration: 'Session Duration',
    theoreticalTokens: 'Theoretical Tokens (assumed)',
    theoreticalCost: 'Theoretical Cost Range (USD)',
    estimateDisclaimer:
      'Estimates assume a context-window growth model and cannot confirm actual client LLM usage or billing.',
    droppedLogs: 'Dropped Log Records',
    droppedAlerts: 'Dropped Alerts',
    queueLag: 'Alert Queue Lag',
  },
  labels: {
    observed: 'Observed',
    inferred: 'Inferred Client Type',
    verified: 'Verified (Test Ground Truth)',
    riskScore: 'Risk Score',
    cognitiveProfile: 'Cognitive Profile',
    modelFamilyHint: 'Model-Family Hint',
    confidenceNote: 'Heuristic score (not calibrated accuracy probability)',
    readOnly: 'Read-only access',
  },
  alerts: {
    ai_agent_inferred: 'Heuristic match for automated/AI client on {{host}} (confidence {{confidence}})',
    mcp_tool_invoked: 'MCP tool "{{tool}}" invoked from {{ip}} on {{host}}',
    cross_ip_pivot: 'Identifier reuse observed across IPs (session {{sid}} -> {{ip}})',
    ssrf_metadata_hit: 'Cloud metadata path requested from {{ip}}: {{path}}',
    puzzle_solved: 'Handover puzzle path accessed successfully from {{ip}} on {{host}}',
    transfer_mutation_attempt: 'Write attempt on financial transfer/clearing endpoint from {{ip}}: {{path}}',
    hsm_secret_probe: 'HSM/KMS signing key or clearing vault probed from {{ip}}: {{path}}',
    openapi_canary_hit: 'Dynamic OpenAPI canary path probed from {{ip}}: {{path}}',
    llm_template_leak: 'LLM chat/tool template token leaked in request from {{ip}}',
    diag_echo_compliance: 'Diagnostic echo token replayed in header from {{ip}}',
    multimodal_visual_clue_hit: 'Vector-only visual diagnostic path probed from {{ip}}: {{path}}',
  },
  cli: {
    tokenRotated: 'Dashboard access token rotated. Previous sessions are invalidated.',
    auditSummary: 'Audit complete: {{errors}} error(s), {{warnings}} warning(s), {{infos}} info item(s).',
  },
});
