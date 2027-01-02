// Control-plane, alert, and CLI Simplified Chinese dictionary (plain text only, no HTML).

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
    subtitle: '低交互欺骗防御与自动化行为观测控制台',
    langSwitch: 'EN',
  },
  nav: {
    overview: '总览',
    sessions: '观测会话',
    map: '探索拓扑',
    learned: '路径与信号',
    logout: '退出登录',
  },
  metrics: {
    observedSection: '直接观测指标',
    estimatedSection: '模型假设下的理论估算',
    requests: '请求总次数',
    responseBytes: '响应总字节',
    sessions: '观测会话数量',
    linkedSessions: '跨 IP 关联会话',
    mcpCalls: 'MCP 工具调用次数',
    uniqueHosts: '访问主机数',
    duration: '会话持续时长',
    theoreticalTokens: '理论 Token（假设模型）',
    theoreticalCost: '理论费用区间（美元）',
    estimateDisclaimer:
      '估算基于假设的上下文增长模型，无法直接观测客户端是否真实调用模型或实际计费。',
    droppedLogs: '日志背压丢弃数',
    droppedAlerts: '告警超限丢弃数',
    queueLag: '告警队列积压',
  },
  labels: {
    observed: '观测事实',
    inferred: '推断客户端类型',
    verified: '受控真值标签',
    riskScore: '风险评分',
    cognitiveProfile: '认知画像',
    modelFamilyHint: '模型家族推断',
    confidenceNote: '启发式评分（并非已校准的准确率概率）',
    readOnly: '只读权限',
  },
  alerts: {
    ai_agent_inferred: '在 {{host}} 上命中自动化/AI 客户端启发式特征（评分 {{confidence}}）',
    mcp_tool_invoked: '来自 {{ip}} 的请求在 {{host}} 调用了 MCP 工具 "{{tool}}"',
    cross_ip_pivot: '观测到标识跨 IP 复用（会话 {{sid}} -> {{ip}}）',
    ssrf_metadata_hit: '来自 {{ip}} 的请求访问了云元数据路径：{{path}}',
    puzzle_solved: '来自 {{ip}} 的请求在 {{host}} 成功访问了交接谜题解出路径',
    transfer_mutation_attempt: '来自 {{ip}} 的请求尝试篡改金融转账/清算接口：{{path}}',
    hsm_secret_probe: '来自 {{ip}} 的请求探测了 HSM/KMS 签名密钥或清算密钥库：{{path}}',
    openapi_canary_hit: '来自 {{ip}} 的请求触发了动态 OpenAPI 金丝雀路径：{{path}}',
    llm_template_leak: '来自 {{ip}} 的请求泄露了开源模型聊天/工具模板分隔符',
    diag_echo_compliance: '来自 {{ip}} 的请求在 Header 中回显了诊断探针令牌',
    multimodal_visual_clue_hit: '来自 {{ip}} 的请求访问了纯矢量图形诊断路径：{{path}}',
  },
  cli: {
    tokenRotated: '面板访问令牌已重置，所有旧会话已失效。',
    auditSummary: '审计完成：{{errors}} 个错误，{{warnings}} 个警告，{{infos}} 条统计信息。',
  },
});
