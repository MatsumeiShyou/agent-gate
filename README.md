# AgentGate — Open Agentic Web Trust Firewall & Conformance Studio

**MVP Profile 0.3 Conforming • Zero External Dependencies • Zero Tracking • MIT License**

> Built for the **Open Agentic Web Challenge** (Cognizant AI Lab / MIT Media Lab NANDA / Mozilla Otari).
>
> - **Live Browser Demo (Zero API Key Needed)**: https://matsumeishyou.github.io/agent-gate/
> - **Public Agent Manifest**: https://matsumeishyou.github.io/agent-gate/agent-manifest.json
> - **Resolved Network Definition**: https://matsumeishyou.github.io/agent-gate/agentgate_trust_studio.network.json

## The Problem
The [Minimum Viable Specification for a Worldwide Agentic Web (MVP Profile 0.3)](https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/worldwide_agentic_web_mvp_spec.md) enables any website to publish portable multi-agent networks (`agent-manifest.json` + resolved Neuro SAN JSON) that run directly inside a visitor's browser and compose across origins.

Section 5 (*Cross-Cutting Security and Privacy Requirements*) explicitly warns:
- Peer definitions are **untrusted input** that can attempt indirect prompt injection, policy overrides, or BYOK credential exfiltration.
- Private context (`sly_data`) must be **deny-by-default** across agent-site boundaries.
- Section 7 calls for **conformance testing**, **consent policies**, and **versioning integrity (SHA-256 pinning & re-consent when published artifacts change)**.

## What AgentGate Does
AgentGate is both a **conforming two-agent Open Agentic Web site** (`agent-manifest.json`, `agentgate_trust_studio.network.json`, `links.json`) and a **reusable browser trust firewall & conformance studio** with zero runtime dependencies:

1. **MVP Profile 0.3 Conformance Validator** (`src/core/conformance-validator.js`)
   - Enforces exact network matching (§3.2 #5, no silent fallback), HTTPS on non-loopback peer/MCP URLs (§3.2 #1), unique agent names, valid `front_man`, rejection of unresolved HOCON `${ENV}` / `include` directives (§2), SRI digest checks on optional `coded_tool` bundles (§3.3 / §5), and DFS cycle detection (§3.1).
2. **Cross-Site Trust Firewall** (`src/core/trust-firewall.js`)
   - Scans untrusted peer instructions and `commondefs` for policy overrides, BYOK key theft, forced router hijacks, `sly_data` harvesting, silent consent bypasses, and hidden Unicode obfuscation.
   - Enforces **deny-by-default, destination-scoped `sly_data` filtering** (credentials are blocked even if misconfigured in an allow-list).
   - Enforces **BYOK router-only disclosure** (§4): peer manifests can never override the caller's router or receive the visitor's API key.
3. **SHA-256 Pinning & Post-Approval Rug-Pull Detection** (`src/core/integrity-pin.js`)
   - Canonicalizes and hashes approved peer manifests + network graphs using native Web Crypto `SHA-256`.
   - If a peer mutates even one character after user approval, AgentGate flags `DRIFT_DETECTED`, invalidates cached trust, and forces explicit re-consent.
4. **Safe Browser Runtime & Live Section 6 Interop Suite** (`src/core/browser-runtime.js`)
   - Runs **zero-key out of the box** via a deterministic local engine, OR switches seamlessly to any **OpenAI-compatible BYOK router** (Mozilla Otari, OpenAI, local Ollama) with origin-scoped storage and 1-click profile deletion.
   - Enforces finite execution budgets (`maxDepth`, `maxRemoteCalls`, `timeoutMs`), user-owned write confirmations, and `unknown` outcome reporting on write timeouts (no blind retries).
   - Includes a **1-click in-browser runner for all 7 checks in MVP Profile 0.3 Section 6**.

## Quick Test (Zero Dependencies)
```bash
# Run automated unit & interoperability test suite (Node.js 20+)
node --test tests/agent-gate.test.mjs
```

## Honest Scope & Disclosure
- Static prompt-injection heuristics catch known override/exfiltration patterns deterministically in the browser, but cannot guarantee 100% detection of novel semantic social engineering. AgentGate pairs static scanning with structural isolation (BYOK never sent to peer origins, `sly_data` deny-by-default, SHA-256 pinning, and human-owned write confirmations).
- Developed with AI engineering assistance and verified through automated tests (`8/8 PASS`) and live browser execution (`0` console errors).

## License
MIT License — see [LICENSE](./LICENSE).
