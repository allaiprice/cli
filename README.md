# AllAIPrice CLI

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](package.json)

**Zero-dependency CLI & 100%-local zero-trust AI API relay verifier** from [AllAIPrice](https://allaiprice.com) — the neutral, independent global AI price radar (zero account sales, zero paid pins).

> **零依赖命令行工具 & 100% 本地零密钥上传 API 中转站验真器**。所有验真探针均从你的本机直连目标中转站，**API Key 永不离开你的电脑、绝不经过 AllAIPrice 服务器**。

---

## Quick Start / 快速开始

### Option 1: `npx` (recommended)

```bash
# Auto-detect ~/.claude/settings.json and verify your Claude relay 100% locally
npx allaiprice verify --from-claude

# Auto-detect ~/.codex/config.toml (OpenAI / Codex)
npx allaiprice verify --from-codex

# Auto-detect ~/.gemini/.env (Gemini)
npx allaiprice verify --from-gemini
```

### Option 2: Single-file download (no npm install)

```bash
curl -sO https://allaiprice.com/tools/allaiprice.mjs
node allaiprice.mjs verify --from-claude
```

---

## 4 Local Forensic Probes (`allaiprice verify`)

| Probe | What It Catches | Local-Only? |
| --- | --- | --- |
| **1. Bare `"hi"` Token Injection + TTFT** | Relays silently injecting hidden system prompts (`+50` to `+800` extra input tokens) | 100% Local |
| **2. 2-Turn Prompt Cache Hit** | Relays advertising low multipliers while stripping Prompt Caching (inflating Agentic coding bills 3x–5x) | 100% Local |
| **3. Anthropic Thinking Signature + Mutated Replay** | Downgraded/spoofed Claude endpoints — authentic Anthropic rejects a 1-byte tampered thinking signature with HTTP `400` | 100% Local |
| **4. Pelican-on-Bicycle SVG Fidelity** | Model intelligence/truncation check (pass `--skip-pelican` for faster runs) | 100% Local |

---

## Market & Cost Commands (Keyless / Read-Only)

```bash
# Compare 70+ global & CN AI coding plans at 300M tokens/mo with 95% Agentic cache
npx allaiprice coding --tokens=300 --cache=95

# List 30+ equity-free AI & cloud startup credit grants (Google Cloud, AWS, Cloudflare, Aliyun...)
npx allaiprice startup --region=all

# 4-path optimal cost comparison (Official Regional vs Card-Shop Spot vs API Relay vs Coding Plan)
npx allaiprice compare claude

# Live de-noised card-shop spot prices & IQR fair band (filter by payment rail or hide self-op shells)
npx allaiprice cards chatgpt-plus --rail=alipay_wechat --warranty30 --hide-shells
npx allaiprice cards claude-pro --rail=sbp_mir

# Live active API relays & public forensic verification reports
npx allaiprice relays claude
npx allaiprice reports

# Official cross-region subscription prices (Apple App Store / Google Play / Web separated)
npx allaiprice official chatgpt plus

# Fraud blacklist & Ecosystem Radar (125+ global/CN AI price sites)
npx allaiprice blacklist example.com
npx allaiprice ecosystem --neutral

# Validate your merchant bigejia.v1 open catalog feed before submitting to AllAIPrice
npx allaiprice bigejia-validate https://shop.example.com/bigejia.json
```

Add `--json` to any command for clean machine-readable output.

---

## Related Open-Source Repositories

- [`allaiprice/skill`](https://github.com/allaiprice/skill) — Official Agent `SKILL.md`, 20-tool keyless MCP bridge & `bigejia.v1` schema
- [`allaiprice/open-data`](https://github.com/allaiprice/open-data) — Daily CC-BY-4.0 AI official pricing, coding plans & startup credits snapshots
- [`allaiprice/extension`](https://github.com/allaiprice/extension) — Browser extension & GreasyFork userscript for live price overlays

## License

[MIT](LICENSE) © 2026 AllAIPrice Contributors
