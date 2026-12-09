/**
 * AgentGate — Open Agentic Web MVP Profile 0.3 準拠バリデータ
 *
 * Cognizant AI Lab "Minimum Viable Specification for a Worldwide Agentic Web (MVP Profile 0.3)"
 * の必須要件（§2, §3.1, §3.2, §3.3, §4, §5）をブラウザ・Node.js 双方で決定的に検証する。
 */

/**
 * URL が本番 HTTPS 要件（§3.2 #1: ループバック開発時のみ HTTP 許容）を満たすか判定する。
 *
 * @param {string} rawUrl
 * @returns {{ valid: boolean, origin: string | null, isLoopback: boolean, isHttps: boolean, error?: string }}
 */
export function inspectEndpointUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
    const isHttps = parsed.protocol === 'https:';
    const isHttp = parsed.protocol === 'http:';
    if (!isHttps && !isHttp) {
      return { valid: false, origin: null, isLoopback, isHttps, error: `Unsupported protocol: ${parsed.protocol}` };
    }
    if (isHttp && !isLoopback) {
      return { valid: false, origin: parsed.origin, isLoopback, isHttps, error: 'Non-loopback peer/MCP URLs MUST use HTTPS (MVP §3.2).' };
    }
    return { valid: true, origin: parsed.origin, isLoopback, isHttps };
  } catch {
    return { valid: false, origin: null, isLoopback: false, isHttps: false, error: `Invalid URL: ${rawUrl}` };
  }
}

/**
 * ピアネットワーク URL（例: https://peer.example/agents/transit）を
 * 仕様 §3.2 #1 に従ってサイトベース URL・マニフェスト URL・ネットワーク名へ分解する。
 *
 * @param {string} peerNetworkUrl
 * @returns {{ ok: boolean, siteBase?: string, manifestUrl?: string, networkName?: string, origin?: string, error?: string }}
 */
export function parsePeerNetworkUrl(peerNetworkUrl) {
  const check = inspectEndpointUrl(peerNetworkUrl);
  if (!check.valid) {
    return { ok: false, error: check.error };
  }
  const u = new URL(peerNetworkUrl);
  const segments = u.pathname.split('/').filter(Boolean);
  if (segments.length === 0) {
    return { ok: false, error: 'Peer network URL MUST include a network name as its final path segment (MVP §3.2).' };
  }
  const networkName = decodeURIComponent(segments[segments.length - 1]);
  const baseSegments = segments.slice(0, -1);
  const basePath = baseSegments.length > 0 ? `/${baseSegments.join('/')}/` : '/';
  const siteBase = `${u.origin}${basePath}`;
  return {
    ok: true,
    siteBase,
    manifestUrl: `${siteBase}agent-manifest.json`,
    networkName,
    origin: u.origin,
  };
}

/**
 * agent-manifest.json を MVP Profile 0.3 (§3.2, §3.3) に照らして検証する。
 *
 * @param {unknown} manifest
 * @param {{ requestedNetwork?: string }} [options]
 */
export function validateAgentManifest(manifest, options = {}) {
  /** @type {Array<{ id: string, severity: 'error' | 'warn', specRef: string, message: string }>} */
  const findings = [];

  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    findings.push({
      id: 'MANIFEST_NOT_OBJECT',
      severity: 'error',
      specRef: '§3.3',
      message: 'agent-manifest.json must be a JSON object.',
    });
    return { valid: false, findings, matchedNetwork: null };
  }

  const m = /** @type {Record<string, any>} */ (manifest);

  if (!Array.isArray(m.networks) || m.networks.length === 0) {
    findings.push({
      id: 'MANIFEST_NO_NETWORKS',
      severity: 'error',
      specRef: '§3.3',
      message: 'agent-manifest.json MUST declare at least one network in "networks".',
    });
    return { valid: false, findings, matchedNetwork: null };
  }

  const seenNames = new Set();
  let matchedNetwork = null;

  for (const net of m.networks) {
    if (!net || typeof net !== 'object') {
      findings.push({
        id: 'NETWORK_ENTRY_INVALID',
        severity: 'error',
        specRef: '§3.3',
        message: 'Each entry in "networks" must be an object with name, front_man, and hocon.',
      });
      continue;
    }
    if (typeof net.name !== 'string' || !net.name.trim()) {
      findings.push({ id: 'NETWORK_MISSING_NAME', severity: 'error', specRef: '§3.3', message: 'Network entry missing non-empty "name".' });
    } else if (seenNames.has(net.name)) {
      findings.push({ id: 'NETWORK_DUPLICATE_NAME', severity: 'error', specRef: '§3.3', message: `Duplicate network name in manifest: "${net.name}".` });
    } else {
      seenNames.add(net.name);
      if (options.requestedNetwork && net.name === options.requestedNetwork) {
        matchedNetwork = net;
      }
    }

    if (typeof net.front_man !== 'string' || !net.front_man.trim()) {
      findings.push({
        id: 'NETWORK_MISSING_FRONT_MAN',
        severity: 'error',
        specRef: '§3.3',
        message: `Network "${net.name || '?'}" is missing required "front_man" field.`,
      });
    }
    if (typeof net.hocon !== 'string' || !net.hocon.trim()) {
      findings.push({
        id: 'NETWORK_MISSING_HOCON',
        severity: 'error',
        specRef: '§3.3',
        message: `Network "${net.name || '?'}" is missing required "hocon" artifact path/URL.`,
      });
    }

    // §3.3 / §5: オプションの coded_tool が宣言されている場合、SRI ダイジェスト有無を監査
    if (net.coded_tool || net.coded_tools) {
      const ct = net.coded_tool || net.coded_tools;
      const hasSri = typeof ct?.integrity === 'string' && /^sha(256|384|512)-[A-Za-z0-9+/=]+$/.test(ct.integrity);
      if (!hasSri) {
        findings.push({
          id: 'CODED_TOOL_MISSING_SRI',
          severity: 'warn',
          specRef: '§3.3 / §5',
          message: `Network "${net.name}" declares a coded-tool bundle without an SRI integrity digest; AgentGate will refuse to execute unpinned peer code.`,
        });
      }
    }
  }

  // §3.2 #5: 要求されたネットワーク名と厳密一致しない場合は絶対にフォールバックしてはならない
  if (options.requestedNetwork && !matchedNetwork) {
    findings.push({
      id: 'NETWORK_EXACT_MATCH_FAILED',
      severity: 'error',
      specRef: '§3.2 #5',
      message: `Requested network "${options.requestedNetwork}" was not found in agent-manifest.json (exact match required; fallback prohibited).`,
    });
  }

  if (!m.peer_policy || typeof m.peer_policy !== 'object') {
    findings.push({
      id: 'MANIFEST_MISSING_PEER_POLICY',
      severity: 'warn',
      specRef: '§3.3',
      message: 'Manifest omits explicit "peer_policy"; runtime will enforce strict default-deny / explicit consent.',
    });
  }

  if (m.deployment && m.deployment.mode === 'static' && m.deployment.direct_byok !== true && m.llm_router?.mock !== true) {
    findings.push({
      id: 'STATIC_WITHOUT_BYOK_OR_MOCK',
      severity: 'warn',
      specRef: '§4',
      message: 'Static deployment does not enable direct_byok or browser mock; visitors may be unable to run it without a proxy.',
    });
  }

  const errors = findings.filter((f) => f.severity === 'error');
  return {
    valid: errors.length === 0,
    findings,
    matchedNetwork: matchedNetwork || (options.requestedNetwork ? null : m.networks[0] || null),
  };
}

/**
 * 解決済みネットワーク定義（<network>.network.json）を MVP Profile 0.3 (§2, §3.1, §3.2) で検証する。
 *
 * @param {unknown} networkDef
 * @param {{ frontMan?: string, linksMap?: Record<string, string>, siteActions?: string[] }} [options]
 */
export function validateNetworkDefinition(networkDef, options = {}) {
  /** @type {Array<{ id: string, severity: 'error' | 'warn', specRef: string, message: string }>} */
  const findings = [];
  /** @type {Map<string, string[]>} */
  const internalEdges = new Map();
  /** @type {string[]} */
  const peerUrls = [];
  /** @type {Array<{ url: string, tools: string[] }>} */
  const mcpServers = [];
  /** @type {string[]} */
  const symbolicRefs = [];

  if (!networkDef || typeof networkDef !== 'object' || Array.isArray(networkDef)) {
    findings.push({
      id: 'NETWORK_DEF_NOT_OBJECT',
      severity: 'error',
      specRef: '§2',
      message: 'Resolved network definition must be a JSON object.',
    });
    return { valid: false, findings, agents: [], peerUrls, mcpServers, symbolicRefs, cycles: [] };
  }

  const def = /** @type {Record<string, any>} */ (networkDef);

  // §2: 未展開の HOCON include や環境変数置換 ${...} が残っていないか検査
  const rawSerialized = JSON.stringify(def);
  if (/\$\{[A-Z0-9_.-]+\}/.test(rawSerialized)) {
    findings.push({
      id: 'UNRESOLVED_HOCON_SUBSTITUTION',
      severity: 'error',
      specRef: '§2',
      message: 'Published network definition contains unresolved HOCON environment substitution (${...}). Published artifacts MUST be fully resolved.',
    });
  }
  if (/(^|[\s{,])include\s+["']/.test(rawSerialized)) {
    findings.push({
      id: 'UNRESOLVED_HOCON_INCLUDE',
      severity: 'error',
      specRef: '§2',
      message: 'Published network definition contains an unresolved HOCON local include directive.',
    });
  }

  if (!Array.isArray(def.tools) || def.tools.length === 0) {
    findings.push({
      id: 'NETWORK_NO_TOOLS',
      severity: 'error',
      specRef: '§2.1',
      message: 'Network definition MUST define at least one internal agent in "tools".',
    });
    return { valid: false, findings, agents: [], peerUrls, mcpServers, symbolicRefs, cycles: [] };
  }

  const agentMap = new Map();
  for (const agent of def.tools) {
    if (!agent || typeof agent !== 'object') {
      findings.push({ id: 'AGENT_ENTRY_INVALID', severity: 'error', specRef: '§2.1', message: 'Each entry in "tools" must be an agent definition object.' });
      continue;
    }
    if (typeof agent.name !== 'string' || !agent.name.trim()) {
      findings.push({ id: 'AGENT_MISSING_NAME', severity: 'error', specRef: '§2.1', message: 'Agent entry missing unique "name".' });
      continue;
    }
    if (agentMap.has(agent.name)) {
      findings.push({
        id: 'AGENT_DUPLICATE_NAME',
        severity: 'error',
        specRef: '§2.1 / §3.1',
        message: `Duplicate internal agent name "${agent.name}" (must be unique within a network).`,
      });
      continue;
    }
    agentMap.set(agent.name, agent);
    internalEdges.set(agent.name, []);

    if (!agent.function || typeof agent.function.description !== 'string' || !agent.function.description.trim()) {
      findings.push({
        id: 'AGENT_MISSING_FUNCTION_DESC',
        severity: 'warn',
        specRef: '§2.1',
        message: `Agent "${agent.name}" should provide function.description.`,
      });
    }

    // §3.1: 実行可能なコードクラス（サーバー専用 Python class 等）が混入していないか検査
    if (typeof agent.class === 'string' && agent.class.trim()) {
      findings.push({
        id: 'UNSUPPORTED_SERVER_CLASS',
        severity: 'error',
        specRef: '§2.2 / §3.1',
        message: `Agent "${agent.name}" references server-side executable class "${agent.class}", which is unsupported in the portable browser data profile.`,
      });
    }
  }

  // Front agent 存在確認 (§2.1 / §3.1)
  const frontMan = options.frontMan || def.tools[0]?.name;
  if (!frontMan || !agentMap.has(frontMan)) {
    findings.push({
      id: 'INVALID_FRONT_AGENT',
      severity: 'error',
      specRef: '§3.1',
      message: `Declared front_man "${frontMan || '(none)'}" does not match any agent in tools[].`,
    });
  }

  const siteActionSet = new Set((options.siteActions || []).map((a) => (a.startsWith('website_') ? a : `website_${a}`)));
  const linksMap = options.linksMap || {};

  // 参照整合性・外部URL・MCP・循環参照検査
  for (const [agentName, agent] of agentMap.entries()) {
    const refs = Array.isArray(agent.tools) ? agent.tools : [];
    for (const ref of refs) {
      if (typeof ref === 'string') {
        if (/^https?:\/\//i.test(ref)) {
          const parsed = parsePeerNetworkUrl(ref);
          if (!parsed.ok) {
            findings.push({
              id: 'INVALID_PEER_URL',
              severity: 'error',
              specRef: '§3.2 #1',
              message: `Agent "${agentName}" references invalid peer URL "${ref}": ${parsed.error}`,
            });
          } else {
            peerUrls.push(ref);
          }
        } else if (agentMap.has(ref)) {
          internalEdges.get(agentName)?.push(ref);
        } else if (siteActionSet.has(ref) || siteActionSet.has(`website_${ref}`) || ref === 'render_cruse') {
          // 登録済みサイトアクションまたは CRUSE 組み込みツール
        } else if (linksMap[ref]) {
          symbolicRefs.push(ref);
          const parsed = parsePeerNetworkUrl(linksMap[ref]);
          if (!parsed.ok) {
            findings.push({
              id: 'INVALID_LINK_TARGET',
              severity: 'error',
              specRef: '§3.3',
              message: `Symbolic peer "${ref}" resolves to invalid URL "${linksMap[ref]}": ${parsed.error}`,
            });
          } else {
            peerUrls.push(linksMap[ref]);
          }
        } else {
          findings.push({
            id: 'MISSING_AGENT_REFERENCE',
            severity: 'error',
            specRef: '§3.1',
            message: `Agent "${agentName}" references unknown tool/agent "${ref}" (not in tools[], site actions, or links.json).`,
          });
        }
      } else if (ref && typeof ref === 'object' && typeof ref.url === 'string') {
        const urlCheck = inspectEndpointUrl(ref.url);
        if (!urlCheck.valid) {
          findings.push({
            id: 'INVALID_MCP_URL',
            severity: 'error',
            specRef: '§2.1 / §3.2',
            message: `Agent "${agentName}" declares invalid MCP endpoint "${ref.url}": ${urlCheck.error}`,
          });
        } else {
          mcpServers.push({ url: ref.url, tools: Array.isArray(ref.tools) ? ref.tools : [] });
        }
      } else {
        findings.push({
          id: 'MALFORMED_TOOL_REF',
          severity: 'error',
          specRef: '§3.1',
          message: `Agent "${agentName}" contains malformed tool reference: ${JSON.stringify(ref)}`,
        });
      }
    }
  }

  // 内部エージェントグラフの循環参照検出 (DFS)
  const cycles = detectGraphCycles(internalEdges);
  for (const cycle of cycles) {
    findings.push({
      id: 'INTERNAL_AGENT_CYCLE',
      severity: 'error',
      specRef: '§3.1 / §6',
      message: `Composition cycle detected in agent graph: ${cycle.join(' -> ')}.`,
    });
  }

  const errors = findings.filter((f) => f.severity === 'error');
  return {
    valid: errors.length === 0,
    findings,
    agents: Array.from(agentMap.keys()),
    frontMan,
    peerUrls: Array.from(new Set(peerUrls)),
    mcpServers,
    symbolicRefs,
    cycles,
  };
}

/**
 * 有向グラフの循環経路を検出する（§3.1 / §6: 無限委譲ループの事前遮断）。
 *
 * @param {Map<string, string[]>} adj
 * @returns {string[][]}
 */
export function detectGraphCycles(adj) {
  /** @type {string[][]} */
  const cycles = [];
  const state = new Map(); // 0=unvisited, 1=visiting, 2=visited
  /** @type {string[]} */
  const stack = [];

  const dfs = (node) => {
    state.set(node, 1);
    stack.push(node);
    for (const next of adj.get(node) || []) {
      const s = state.get(next) || 0;
      if (s === 1) {
        const idx = stack.indexOf(next);
        cycles.push([...stack.slice(idx), next]);
      } else if (s === 0) {
        dfs(next);
      }
    }
    stack.pop();
    state.set(node, 2);
  };

  for (const node of adj.keys()) {
    if ((state.get(node) || 0) === 0) dfs(node);
  }
  return cycles;
}
