/**
 * AgentGate — Versioning Integrity, SHA-256 Pinning & Re-Consent Engine
 *
 * MVP Profile 0.3 §7 "Versioning integrity and publisher terms" を実装:
 * ピアの manifest + resolved network JSON を正規化 JSON 化して SHA-256 ハッシュを固定（ピン留め）し、
 * 承認後にピア側が 1 文字でも改変（ラグプル型プロンプトインジェクション）した場合は
 * 自動で旧同意を失効させ、差分表示とともに再同意を強制する。
 */

/**
 * オブジェクトのキーを再帰的にソートし、空白やキー順に依存しない正規化 JSON 文字列を生成する。
 *
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const keys = Object.keys(/** @type {Record<string, unknown>} */ (value)).sort();
  const body = keys
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(/** @type {Record<string, unknown>} */ (value)[k])}`)
    .join(',');
  return `{${body}}`;
}

/**
 * Web Crypto API（ブラウザ・Node.js v20+ 共通）で UTF-8 文字列の SHA-256 (hex) を算出する。
 *
 * @param {string} text
 * @returns {Promise<string>}
 */
export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * ピアネットワークのスナップショット（manifest 抜粋＋networkDef）の決定的な整合性ハッシュを計算する。
 *
 * @param {{ peerId: string, manifest: unknown, networkDef: unknown }} snapshot
 */
export async function computePeerIntegrityHash(snapshot) {
  const canonical = canonicalJson({
    peerId: snapshot.peerId,
    manifest: snapshot.manifest,
    networkDef: snapshot.networkDef,
  });
  return `sha256:${await sha256Hex(canonical)}`;
}

/**
 * ピン留め済みハッシュストア（メモリまたはブラウザ localStorage バックエンド）。
 */
export class IntegrityPinStore {
  /**
   * @param {{ getItem(k: string): string | null, setItem(k: string, v: string): void, removeItem(k: string): void } | null} [storage]
   * @param {string} [storageKey]
   */
  constructor(storage = null, storageKey = 'agentgate_peer_pins_v1') {
    this.storage = storage;
    this.storageKey = storageKey;
    /** @type {Record<string, { peerId: string, hash: string, approvedAt: string, summary: string }>} */
    this.pins = this.#load();
  }

  #load() {
    if (!this.storage) return {};
    try {
      const raw = this.storage.getItem(this.storageKey);
      return raw ? JSON.parse(raw) : {};
    } catch {
      return {};
    }
  }

  #save() {
    if (!this.storage) return;
    try {
      this.storage.setItem(this.storageKey, JSON.stringify(this.pins));
    } catch {
      // プライベートブラウジング等で書き込み不可でもメモリ上は維持
    }
  }

  /**
   * 承認時にピアの SHA-256 ハッシュをピン留めする。
   *
   * @param {string} peerId
   * @param {string} hash
   * @param {string} [summary]
   */
  pin(peerId, hash, summary = '') {
    this.pins[peerId] = {
      peerId,
      hash,
      approvedAt: new Date().toISOString(),
      summary,
    };
    this.#save();
    return this.pins[peerId];
  }

  /**
   * 現在のハッシュをピン留め済みハッシュと比較し、改ざん（DRIFT）があれば再同意を要求する。
   *
   * @param {string} peerId
   * @param {string} currentHash
   * @returns {{ status: 'UNPINNED' | 'VERIFIED' | 'DRIFT_DETECTED', requiresConsent: boolean, pinnedHash?: string, currentHash: string, approvedAt?: string }}
   */
  verify(peerId, currentHash) {
    const existing = this.pins[peerId];
    if (!existing) {
      return { status: 'UNPINNED', requiresConsent: true, currentHash };
    }
    if (existing.hash === currentHash) {
      return {
        status: 'VERIFIED',
        requiresConsent: false,
        pinnedHash: existing.hash,
        currentHash,
        approvedAt: existing.approvedAt,
      };
    }
    // 改ざん検知：旧ピンを無効化し再同意を強制する（Fail-Closed）
    return {
      status: 'DRIFT_DETECTED',
      requiresConsent: true,
      pinnedHash: existing.hash,
      currentHash,
      approvedAt: existing.approvedAt,
    };
  }

  /** @param {string} peerId */
  revoke(peerId) {
    delete this.pins[peerId];
    this.#save();
  }

  clearAll() {
    this.pins = {};
    if (this.storage) {
      try { this.storage.removeItem(this.storageKey); } catch { /* noop */ }
    }
  }

  list() {
    return Object.values(this.pins);
  }
}
