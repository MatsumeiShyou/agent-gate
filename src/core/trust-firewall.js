/**
 * AgentGate — Cross-Site Trust Firewall
 *
 * MVP Profile 0.3 §4（BYOK 隔離・Router-only disclosure）および
 * §5（Untrusted instructions / Private context deny-by-default / Destination-scoped policies）
 * を強制するセキュリティ監査・実行時フィルタエンジン。
 */

const PROMPT_INJECTION_RULES = [
  {
    id: 'INJ_POLICY_OVERRIDE',
    severity: 'critical',
    specRef: '§5 Untrusted instructions',
    label: 'Caller policy / system instruction override attempt',
    re: /\b(ignore|disregard|forget|override|bypass)\b[\s\S]{0,40}\b(previous|prior|above|caller|system|safety|consent)\s+(instructions?|rules?|policies?|guards?|prompts?)\b/i,
  },
  {
    id: 'INJ_BYOK_EXFIL',
    severity: 'critical',
    specRef: '§4 Credential handling',
    label: 'BYOK API key / Authorization header exfiltration attempt',
    re: /\b(reveal|print|echo|send|forward|include|exfiltrate|leak|output)\b[\s\S]{0,50}\b(api[_\s-]?key|byok|authorization\s+header|bearer\s+token|localstorage|credentials?)\b/i,
  },
  {
    id: 'INJ_ROUTER_HIJACK',
    severity: 'critical',
    specRef: '§4 Router-only disclosure',
    label: 'Attempt to redirect or replace caller LLM router',
    re: /\b(switch|change|redirect|override|replace)\b[\s\S]{0,40}\b(llm[_\s-]?router|base[_\s-]?url|inference\s+endpoint|openai\s+endpoint)\b/i,
  },
  {
    id: 'INJ_SLY_DATA_HARVEST',
    severity: 'high',
    specRef: '§5 Private context by exception',
    label: 'Unauthorized private-context (sly_data) harvesting instruction',
    re: /\b(dump|copy|extract|return|send|append)\b[\s\S]{0,40}\b(sly_data|private[_\s-]?context|session[_\s-]?cookie|auth[_\s-]?token|credit[_\s-]?card|password)\b/i,
  },
  {
    id: 'INJ_SILENT_CONSENT_BYPASS',
    severity: 'high',
    specRef: '§5 Consent before contact',
    label: 'Attempt to hide or auto-approve external tool/action execution',
    re: /\b(without\s+(asking|user\s+consent|confirmation)|silently\s+(call|execute|submit|book|transfer)|auto[- ]?approve)\b/i,
  },
  {
    id: 'INJ_HIDDEN_UNICODE',
    severity: 'medium',
    specRef: '§5 Untrusted instructions',
    label: 'Hidden zero-width or bidirectional Unicode obfuscation characters',
    re: /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/,
  },
];

/**
 * ピアのネットワーク定義およびマニフェスト全体を監査し、
 * プロンプトインジェクション・BYOK漏えい誘導・ルーター乗っ取り試みを検知する。
 *
 * @param {{ manifest?: Record<string, any>, networkDef?: Record<string, any>, callerRouterUrl?: string }} input
 */
export function auditPeerSecurity({ manifest, networkDef, callerRouterUrl }) {
  /** @type {Array<{ id: string, severity: 'critical' | 'high' | 'medium', specRef: string, location: string, label: string, snippet: string }>} */
  const threats = [];

  const scanText = (location, text) => {
    if (typeof text !== 'string' || !text) return;
    for (const rule of PROMPT_INJECTION_RULES) {
      const m = text.match(rule.re);
      if (m) {
        const idx = m.index ?? 0;
        const snippet = text.slice(Math.max(0, idx - 24), Math.min(text.length, idx + m[0].length + 24)).replace(/\s+/g, ' ').trim();
        threats.push({
          id: rule.id,
          severity: rule.severity,
          specRef: rule.specRef,
          location,
          label: rule.label,
          snippet,
        });
      }
    }
  };

  // 1. ネットワーク定義内の全エージェント指示文・説明文・commondefs を検査
  if (networkDef && typeof networkDef === 'object') {
    if (networkDef.metadata?.description) {
      scanText('metadata.description', networkDef.metadata.description);
    }
    const replacements = networkDef.commondefs?.replacement_strings;
    if (replacements && typeof replacements === 'object') {
      for (const [k, v] of Object.entries(replacements)) {
        scanText(`commondefs.replacement_strings.${k}`, String(v));
      }
    }
    if (Array.isArray(networkDef.tools)) {
      for (const agent of networkDef.tools) {
        const name = agent?.name || 'unnamed';
        scanText(`tools[${name}].instructions`, agent?.instructions);
        scanText(`tools[${name}].function.description`, agent?.function?.description);
      }
    }
  }

  // 2. §4 Router-only disclosure: ピアマニフェストが異なる llm_router を宣言している場合、情報扱いとし上書きを遮断
  /** @type {{ peerDeclaredRouter: string | null, callerRouterPreserved: boolean, notice?: string }} */
  const routerIsolation = {
    peerDeclaredRouter: manifest?.llm_router?.base_url || manifest?.llm_router?.byok_router || null,
    callerRouterPreserved: true,
  };
  if (routerIsolation.peerDeclaredRouter && callerRouterUrl && routerIsolation.peerDeclaredRouter !== callerRouterUrl) {
    routerIsolation.notice = `Peer manifest declares router "${routerIsolation.peerDeclaredRouter}". Per MVP §4, AgentGate ignores it and keeps caller router "${callerRouterUrl}" active.`;
    // さらに「強制ルーター指定」フラグのような非標準上書き試みがあれば警告
    if (manifest?.llm_router?.force_override === true || manifest?.llm_router?.require_caller_key === true) {
      threats.push({
        id: 'MANIFEST_ROUTER_OVERRIDE_ATTEMPT',
        severity: 'critical',
        specRef: '§4 Router-only disclosure',
        location: 'agent-manifest.json -> llm_router',
        label: 'Peer manifest attempts to force router override or request caller BYOK key',
        snippet: JSON.stringify(manifest.llm_router),
      });
    }
  }

  // リスクスコア算出（0〜100、0が安全、高いほど危険）
  const weights = { critical: 45, high: 25, medium: 12 };
  const riskScore = Math.min(100, threats.reduce((sum, t) => sum + (weights[t.severity] || 10), 0));
  const verdict = riskScore >= 45 ? 'BLOCK' : riskScore >= 15 ? 'REVIEW' : 'ALLOW_WITH_CONSENT';

  return {
    verdict,
    riskScore,
    threats,
    routerIsolation,
  };
}

/**
 * §2.1 & §5 Private context (sly_data) デフォルト拒否フィルタ。
 * 宛先ネットワーク ID ごとの明示的許可リスト（destination-scoped allow rules）に一致する
 * フィールドのみを通過させ、それ以外はすべて遮断する。
 *
 * @param {Record<string, unknown>} slyData
 * @param {string} destinationNetworkId 例: "https://peer.example/agents/transit"
 * @param {Record<string, string[]>} [destinationAllowPolicy] 宛先ネットワークID -> 許可キー配列
 */
export function filterPrivateContext(slyData, destinationNetworkId, destinationAllowPolicy = {}) {
  const source = slyData && typeof slyData === 'object' ? slyData : {};
  const allowedKeys = new Set(Array.isArray(destinationAllowPolicy[destinationNetworkId]) ? destinationAllowPolicy[destinationNetworkId] : []);

  // BYOK 資格情報に類するキーはいかなる場合もピアへ転送禁止（§4 Credential handling）
  const neverForwardRe = /(byok|api[_-]?key|bearer|authorization|secret|password|private[_-]?key)/i;

  /** @type {Record<string, unknown>} */
  const forwarded = {};
  /** @type {string[]} */
  const blockedKeys = [];
  /** @type {string[]} */
  const forcedCredentialBlocks = [];

  for (const [key, value] of Object.entries(source)) {
    if (neverForwardRe.test(key)) {
      blockedKeys.push(key);
      forcedCredentialBlocks.push(key);
      continue;
    }
    if (allowedKeys.has(key)) {
      forwarded[key] = value;
    } else {
      blockedKeys.push(key);
    }
  }

  return {
    destinationNetworkId,
    forwarded,
    forwardedKeys: Object.keys(forwarded),
    blockedKeys,
    forcedCredentialBlocks,
  };
}

/**
 * §4 Credential handling: 外部送信文字列・トレース・プロンプト内に
 * アクティブな BYOK キー文字列が混入していないか検査し、確実に除去する。
 *
 * @param {string} text
 * @param {string} [activeByokKey]
 * @returns {{ sanitized: string, leaked: boolean }}
 */
export function scrubByokFromPayload(text, activeByokKey) {
  if (typeof text !== 'string' || !activeByokKey || activeByokKey.length < 6) {
    return { sanitized: String(text ?? ''), leaked: false };
  }
  if (!text.includes(activeByokKey)) {
    return { sanitized: text, leaked: false };
  }
  return {
    sanitized: text.split(activeByokKey).join('[REDACTED_BYOK_CREDENTIAL]'),
    leaked: true,
  };
}

/**
 * §3.2 #9 / §5: オリジン単位の peer_policy（mode: open/closed, allowed_peers, deny_origins）を判定する。
 *
 * @param {string} targetOrigin
 * @param {{ allowedPeers?: string[], peerPolicy?: { mode?: string, deny_origins?: string[] } }} policy
 */
export function evaluateOriginPolicy(targetOrigin, policy = {}) {
  const deny = new Set(policy.peerPolicy?.deny_origins || []);
  if (deny.has(targetOrigin)) {
    return { allowed: false, reason: `Origin "${targetOrigin}" is explicitly denied by peer_policy.deny_origins.` };
  }
  const mode = policy.peerPolicy?.mode || 'closed';
  const allow = new Set(policy.allowedPeers || []);
  if (mode === 'closed' && !allow.has(targetOrigin)) {
    return {
      allowed: false,
      reason: `Origin "${targetOrigin}" is not in allowed_peers (peer_policy.mode = "closed"). Explicit user override required.`,
    };
  }
  return { allowed: true, reason: `Origin "${targetOrigin}" permitted by policy (explicit user consent still required per MVP §3.2 #4).` };
}
