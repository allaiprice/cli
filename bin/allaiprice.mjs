#!/usr/bin/env node
/**
 * AllAIPrice Zero-Dependency Public CLI & 100%-Local Privacy Relay Verifier (Node 18+)
 *
 * Security guarantee for `verify`:
 *   All forensic probes run DIRECTLY from your machine to your configured relay URL.
 *   Your API key is NEVER transmitted to AllAIPrice or any third-party server.
 *
 * Commands:
 *   node allaiprice.mjs verify [--from-claude|--from-codex|--from-gemini|--from-env]
 *                              [--base-url=https://...] [--api-key=sk-...]
 *                              [--model=claude-opus-4-6] [--protocol=anthropic|openai] [--skip-pelican] [--json]
 *   node allaiprice.mjs compare [chatgpt|claude|gemini|grok|coding] [--json]
 *   node allaiprice.mjs coding [--scope=all|overseas|domestic] [--tokens=300] [--cache=95] [--json]
 *   node allaiprice.mjs startup [--region=all|overseas|domestic] [--json]
 *   node allaiprice.mjs reports [host] [--verdict=consistent|suspect] [--limit=15] [--json]
 *   node allaiprice.mjs cards [category] [--rail=all|alipay_wechat|usdt_crypto|sbp_mir] [--hide-shells] [--warranty30] [--json]
 *   node allaiprice.mjs relays [keyword] [--limit=12] [--json]
 *   node allaiprice.mjs official [product] [plan] [--limit=12] [--json]
 *   node allaiprice.mjs blacklist <query> [--json]
 *   node allaiprice.mjs optimal [claude|chatgpt|gemini|grok|coding]
 *   node allaiprice.mjs changes [limit] [--json]
 *   node allaiprice.mjs ecosystem [query] [--category=...] [--neutral] [--mcp] [--json]
 *   node allaiprice.mjs bigejia-validate <https://shop.example/bigejia.json>
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const API_BASE = (process.env.ALLAIPRICE_API_BASE || "https://api.allaiprice.com").replace(/\/+$/, "");

async function getJSON(urlOrPath) {
  const url = urlOrPath.startsWith("http") ? urlOrPath : `${API_BASE}${urlOrPath}`;
  const res = await fetch(url, {
    headers: { Accept: "application/json", "User-Agent": "allaiprice-cli/2.1" },
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} for ${url}`);
  }
  return res.json();
}

function fmtFen(fen) {
  return fen > 0 ? `¥${(fen / 100).toFixed(2)}` : "—";
}

function maskKey(key) {
  if (!key) return "(missing)";
  if (key.length <= 10) return `${key.slice(0, 3)}***`;
  return `${key.slice(0, 6)}...${key.slice(-4)}`;
}

function parseFlags(args) {
  const pos = [];
  const flags = {};
  for (const a of args) {
    if (a.startsWith("--")) {
      const idx = a.indexOf("=");
      if (idx === -1) {
        flags[a.slice(2)] = true;
      } else {
        flags[a.slice(2, idx)] = a.slice(idx + 1);
      }
    } else {
      pos.push(a);
    }
  }
  return { pos, flags };
}

function readTextIfExists(filePath) {
  try {
    if (fs.existsSync(filePath)) return fs.readFileSync(filePath, "utf8");
  } catch {
    // ignore unreadable local config
  }
  return "";
}

function parseDotEnv(text) {
  const out = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim();
    let v = line.slice(eq + 1).trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
      v = v.slice(1, -1);
    }
    out[k] = v;
  }
  return out;
}

function loadLocalClientConfig(flags) {
  const home = os.homedir();
  let baseUrl = String(flags["base-url"] || "").trim();
  let apiKey = String(flags["api-key"] || "").trim();
  let model = String(flags.model || "").trim();
  let protocol = String(flags.protocol || "").trim().toLowerCase();
  let source = "cli-flags";

  if (flags["from-claude"]) {
    source = "~/.claude/settings.json";
    const raw = readTextIfExists(path.join(home, ".claude", "settings.json"));
    if (raw) {
      try {
        const cfg = JSON.parse(raw);
        const env = cfg.env || {};
        baseUrl = baseUrl || env.ANTHROPIC_BASE_URL || "";
        apiKey = apiKey || env.ANTHROPIC_AUTH_TOKEN || env.ANTHROPIC_API_KEY || "";
        model = model || env.ANTHROPIC_MODEL || cfg.model || "claude-sonnet-4-6";
        protocol = protocol || "anthropic";
      } catch {
        throw new Error("Failed to parse ~/.claude/settings.json");
      }
    }
    baseUrl = baseUrl || process.env.ANTHROPIC_BASE_URL || "";
    apiKey = apiKey || process.env.ANTHROPIC_AUTH_TOKEN || process.env.ANTHROPIC_API_KEY || "";
    protocol = protocol || "anthropic";
  } else if (flags["from-codex"]) {
    source = "~/.codex/config.toml";
    const toml = readTextIfExists(path.join(home, ".codex", "config.toml"));
    const authRaw = readTextIfExists(path.join(home, ".codex", "auth.json"));
    if (toml) {
      const mBase = toml.match(/base_url\s*=\s*["']([^"']+)["']/i);
      const mModel = toml.match(/^\s*model\s*=\s*["']([^"']+)["']/m);
      if (mBase) baseUrl = baseUrl || mBase[1];
      if (mModel) model = model || mModel[1];
    }
    if (authRaw) {
      try {
        const auth = JSON.parse(authRaw);
        apiKey = apiKey || auth.OPENAI_API_KEY || auth.api_key || "";
      } catch {
        // ignore invalid auth.json
      }
    }
    baseUrl = baseUrl || process.env.OPENAI_BASE_URL || "https://api.openai.com";
    apiKey = apiKey || process.env.OPENAI_API_KEY || "";
    model = model || "gpt-5.4";
    protocol = protocol || "openai";
  } else if (flags["from-gemini"]) {
    source = "~/.gemini/.env";
    const envMap = parseDotEnv(readTextIfExists(path.join(home, ".gemini", ".env")));
    baseUrl = baseUrl || envMap.GOOGLE_GEMINI_BASE_URL || envMap.OPENAI_BASE_URL || process.env.GOOGLE_GEMINI_BASE_URL || "";
    apiKey = apiKey || envMap.GEMINI_API_KEY || envMap.OPENAI_API_KEY || process.env.GEMINI_API_KEY || "";
    model = model || envMap.GEMINI_MODEL || "gemini-2.5-pro";
    protocol = protocol || "openai";
  } else if (flags["from-env"] || (!baseUrl && !apiKey)) {
    source = "process.env";
    if (process.env.ANTHROPIC_BASE_URL && (process.env.ANTHROPIC_AUTH_TOKEN || process.env.ANTHROPIC_API_KEY)) {
      baseUrl = baseUrl || process.env.ANTHROPIC_BASE_URL;
      apiKey = apiKey || process.env.ANTHROPIC_AUTH_TOKEN || process.env.ANTHROPIC_API_KEY;
      protocol = protocol || "anthropic";
    } else if (process.env.OPENAI_BASE_URL && process.env.OPENAI_API_KEY) {
      baseUrl = baseUrl || process.env.OPENAI_BASE_URL;
      apiKey = apiKey || process.env.OPENAI_API_KEY;
      protocol = protocol || "openai";
    }
  }

  if (!protocol) {
    protocol = model.toLowerCase().includes("claude") ? "anthropic" : "openai";
  }
  if (!model) {
    model = protocol === "anthropic" ? "claude-sonnet-4-6" : "gpt-5.4";
  }
  return { baseUrl: baseUrl.replace(/\/+$/, ""), apiKey, model, protocol, source };
}

function buildProbeEndpoint(baseUrl, protocol) {
  if (protocol === "anthropic") {
    if (baseUrl.endsWith("/v1/messages")) return baseUrl;
    if (baseUrl.endsWith("/v1")) return `${baseUrl}/messages`;
    return `${baseUrl}/v1/messages`;
  }
  if (baseUrl.endsWith("/chat/completions")) return baseUrl;
  if (baseUrl.endsWith("/v1")) return `${baseUrl}/chat/completions`;
  return `${baseUrl}/v1/chat/completions`;
}

async function postRelay(endpoint, protocol, apiKey, bodyObj, timeoutMs = 45000) {
  const headers = { "content-type": "application/json" };
  if (protocol === "anthropic") {
    headers["x-api-key"] = apiKey;
    headers["anthropic-version"] = "2023-06-01";
  } else {
    headers["authorization"] = `Bearer ${apiKey}`;
  }
  const t0 = Date.now();
  const res = await fetch(endpoint, {
    method: "POST",
    headers,
    body: JSON.stringify(bodyObj),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const elapsedMs = Date.now() - t0;
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: res.status, ok: res.ok, elapsedMs, json, text };
}

async function cmdVerify(pos, flags) {
  const cfg = loadLocalClientConfig(flags);
  if (!cfg.baseUrl || !/^https?:\/\//i.test(cfg.baseUrl)) {
    throw new Error(
      "Missing --base-url (or pass --from-claude / --from-codex / --from-gemini / --from-env).\n" +
      "Example: node allaiprice.mjs verify --from-claude"
    );
  }
  if (!cfg.apiKey) {
    throw new Error(`Missing API key (loaded from ${cfg.source}). Pass --api-key=sk-... or configure your local CLI file.`);
  }

  const endpoint = buildProbeEndpoint(cfg.baseUrl, cfg.protocol);
  const host = new URL(cfg.baseUrl).host;

  if (!flags.json) {
    console.log(`\nAllAIPrice 100%-Local Forensic Verifier (Zero-Trust: API key NEVER leaves your machine)`);
    console.log(`Source:   ${cfg.source}`);
    console.log(`Endpoint: ${endpoint} (${cfg.protocol})`);
    console.log(`Model:    ${cfg.model}`);
    console.log(`Key:      ${maskKey(cfg.apiKey)}`);
    console.log("-".repeat(86));
  }

  const result = {
    relay_host: host,
    endpoint,
    protocol: cfg.protocol,
    model: cfg.model,
    local_only: true,
    probes: {},
    score: 100,
    verdict: "consistent",
    warnings: [],
  };

  // Probe 1: Bare "hi" hidden prompt injection + TTFT
  const hiBody =
    cfg.protocol === "anthropic"
      ? { model: cfg.model, max_tokens: 24, messages: [{ role: "user", content: "hi" }] }
      : { model: cfg.model, max_tokens: 24, messages: [{ role: "user", content: "hi" }] };
  const p1 = await postRelay(endpoint, cfg.protocol, cfg.apiKey, hiBody);
  if (!p1.ok || !p1.json) {
    result.score = 0;
    result.verdict = "error";
    result.probes.bare_hi = { ok: false, status: p1.status, latency_ms: p1.elapsedMs, error: p1.text.slice(0, 220) };
    if (flags.json) return console.log(JSON.stringify(result, null, 2));
    console.error(`[FAIL] Probe 1 (Bare "hi"): HTTP ${p1.status} (${p1.elapsedMs}ms) — ${p1.text.slice(0, 180)}`);
    process.exit(1);
  }
  const usage1 = p1.json.usage || {};
  const inputTokens =
    cfg.protocol === "anthropic"
      ? Number(usage1.input_tokens || 0) + Number(usage1.cache_creation_input_tokens || 0) + Number(usage1.cache_read_input_tokens || 0)
      : Number(usage1.prompt_tokens || usage1.input_tokens || 0);
  const officialBaseline = cfg.protocol === "anthropic" ? 8 : 9;
  const injected = Math.max(0, inputTokens - officialBaseline);
  result.probes.bare_hi = {
    ok: true,
    latency_ms: p1.elapsedMs,
    input_tokens: inputTokens,
    official_baseline: officialBaseline,
    injected_tokens: injected,
  };
  if (injected > 50) {
    result.score -= 35;
    result.warnings.push(`Hidden prompt injection detected (+${injected} input tokens on bare "hi")`);
  } else if (injected > 20) {
    result.score -= 10;
    result.warnings.push(`Elevated input tokens (+${injected}) on bare "hi"`);
  }
  if (!flags.json) {
    console.log(
      `${injected > 50 ? "[WARN]" : "[PASS]"} 1. Bare "hi" Injection: ${inputTokens} tok (baseline ~${officialBaseline}, +${injected} tok) · ${p1.elapsedMs}ms`
    );
  }

  // Probe 2: 2-Turn Prompt Cache Hit Verification (~1,600 tokens deterministic padding)
  const cacheBlock = Array.from(
    { length: 120 },
    (_, i) => `Section ${i + 1}: Deterministic distributed systems verification specification token block alpha-${i * 7 + 3}.`
  ).join(" ");
  let cacheHitTokens = 0;
  let cacheSupported = false;
  try {
    if (cfg.protocol === "anthropic") {
      const makeAnthropicCacheReq = (turnQ) => ({
        model: cfg.model,
        max_tokens: 16,
        system: [{ type: "text", text: cacheBlock, cache_control: { type: "ephemeral" } }],
        messages: [{ role: "user", content: turnQ }],
      });
      await postRelay(endpoint, "anthropic", cfg.apiKey, makeAnthropicCacheReq("Reply with OK."));
      const p2b = await postRelay(endpoint, "anthropic", cfg.apiKey, makeAnthropicCacheReq("Reply with YES."));
      cacheHitTokens = Number(p2b.json?.usage?.cache_read_input_tokens || 0);
      cacheSupported = cacheHitTokens > 0;
    } else {
      const makeOpenAICacheReq = (turnQ) => ({
        model: cfg.model,
        max_tokens: 16,
        messages: [
          { role: "system", content: cacheBlock },
          { role: "user", content: turnQ },
        ],
      });
      await postRelay(endpoint, "openai", cfg.apiKey, makeOpenAICacheReq("Reply with OK."));
      const p2b = await postRelay(endpoint, "openai", cfg.apiKey, makeOpenAICacheReq("Reply with YES."));
      cacheHitTokens = Number(
        p2b.json?.usage?.prompt_tokens_details?.cached_tokens ||
        p2b.json?.usage?.prompt_cache_hit_tokens ||
        0
      );
      cacheSupported = cacheHitTokens > 0;
    }
    result.probes.prompt_cache = { tested: true, cache_hit_tokens: cacheHitTokens, active: cacheSupported };
    if (!cacheSupported) {
      result.score -= 20;
      result.warnings.push("Prompt Cache returned 0 cached tokens on Turn 2 (effective coding cost may inflate 3x-5x)");
    }
    if (!flags.json) {
      console.log(
        `${cacheSupported ? "[PASS]" : "[WARN]"} 2. Prompt Cache Hit: ${cacheHitTokens} cached tokens on Turn 2${cacheSupported ? "" : " (cache stripped or disabled)"}`
      );
    }
  } catch (e) {
    result.probes.prompt_cache = { tested: false, error: String(e?.message || e) };
  }

  // Probe 3: Anthropic Thinking Signature + Mutated Turn-2 Replay Tamper Check
  if (cfg.protocol === "anthropic") {
    try {
      const t1 = await postRelay(endpoint, "anthropic", cfg.apiKey, {
        model: cfg.model,
        max_tokens: 1600,
        thinking: { type: "enabled", budget_tokens: 1024 },
        messages: [{ role: "user", content: "What is 17 * 23? Answer with just the number." }],
      });
      const contentArr = Array.isArray(t1.json?.content) ? t1.json.content : [];
      const thinkingBlock = contentArr.find((b) => b && b.type === "thinking");
      const sig = String(thinkingBlock?.signature || "");
      let replayRejectedTamper = false;
      let replayStatus = 0;

      if (sig.length >= 32) {
        const flippedChar = sig[0] === "A" ? "B" : "A";
        const tamperedSig = flippedChar + sig.slice(1);
        const t2 = await postRelay(endpoint, "anthropic", cfg.apiKey, {
          model: cfg.model,
          max_tokens: 32,
          thinking: { type: "enabled", budget_tokens: 1024 },
          messages: [
            { role: "user", content: "What is 17 * 23? Answer with just the number." },
            {
              role: "assistant",
              content: [
                { type: "thinking", thinking: thinkingBlock.thinking || "computing", signature: tamperedSig },
                { type: "text", text: "391" },
              ],
            },
            { role: "user", content: "Now add 9." },
          ],
        });
        replayStatus = t2.status;
        replayRejectedTamper = t2.status === 400 || t2.status === 422;
        if (!replayRejectedTamper) {
          result.score -= 35;
          result.warnings.push(`Mutated thinking signature was NOT rejected (HTTP ${t2.status}) — strong spoof/downgrade indicator`);
        }
      } else {
        result.score -= 25;
        result.warnings.push("Anthropic thinking block missing cryptographic signature");
      }

      result.probes.thinking_signature = {
        present: sig.length >= 32,
        signature_bytes: sig.length,
        tamper_replay_rejected: replayRejectedTamper,
        tamper_replay_status: replayStatus,
      };
      if (!flags.json) {
        console.log(
          `${sig.length >= 32 && replayRejectedTamper ? "[PASS]" : "[WARN]"} 3. Thinking Signature & Replay: ${sig.length}B sig · mutated replay HTTP ${replayStatus || "skip"} (${replayRejectedTamper ? "rejected tamper = authentic" : "did not reject"})`
        );
      }
    } catch (e) {
      result.probes.thinking_signature = { tested: false, error: String(e?.message || e) };
    }
  } else if (!flags.json) {
    console.log(`[SKIP] 3. Thinking Signature Replay: Anthropic protocol only`);
  }

  // Probe 4: Pelican-on-Bicycle SVG Fidelity Probe
  if (!flags["skip-pelican"]) {
    try {
      const prompt = "Draw an inline SVG (<svg viewBox='0 0 400 300'>...</svg>) of a pelican riding a bicycle. Output only the raw SVG.";
      const p4Body =
        cfg.protocol === "anthropic"
          ? { model: cfg.model, max_tokens: 1800, messages: [{ role: "user", content: prompt }] }
          : { model: cfg.model, max_tokens: 1800, messages: [{ role: "user", content: prompt }] };
      const p4 = await postRelay(endpoint, cfg.protocol, cfg.apiKey, p4Body, 60000);
      let outText = "";
      if (cfg.protocol === "anthropic" && Array.isArray(p4.json?.content)) {
        outText = p4.json.content.filter((b) => b.type === "text").map((b) => b.text).join("\n");
      } else {
        outText = String(p4.json?.choices?.[0]?.message?.content || "");
      }
      const mSvg = outText.match(/<svg[\s\S]*?<\/svg>/i);
      const svgBytes = mSvg ? Buffer.byteLength(mSvg[0], "utf8") : 0;
      const svgValid = svgBytes >= 450 && /<(path|circle|ellipse|polygon|rect|line)/i.test(mSvg?.[0] || "");
      if (!svgValid) {
        result.score -= 15;
        result.warnings.push(`Pelican SVG probe weak/invalid (${svgBytes} bytes)`);
      }
      result.probes.pelican_svg = { valid: svgValid, svg_bytes: svgBytes, latency_ms: p4.elapsedMs };
      if (!flags.json) {
        console.log(
          `${svgValid ? "[PASS]" : "[WARN]"} 4. Pelican-on-Bicycle SVG: ${svgValid ? "valid" : "weak/invalid"} (${svgBytes}B · ${p4.elapsedMs}ms)`
        );
      }
    } catch (e) {
      result.probes.pelican_svg = { valid: false, error: String(e?.message || e) };
    }
  }

  result.score = Math.max(0, Math.min(100, result.score));
  result.verdict = result.score >= 75 ? "consistent" : "suspect";

  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }
  console.log("-".repeat(86));
  console.log(`VERDICT: ${result.verdict.toUpperCase()} · Score ${result.score}/100`);
  if (result.warnings.length > 0) {
    for (const w of result.warnings) console.log(`  ! ${w}`);
  }
  console.log(`Compare live relay & card prices: https://allaiprice.com/zh/relays/${encodeURIComponent(host)}`);
}

async function cmdCompare(pos, flags) {
  const eco = (pos[0] || "claude").toLowerCase();
  const d = await getJSON(`/api/v1/optimal-path?ecosystem=${encodeURIComponent(eco)}`);
  if (flags.json) return console.log(JSON.stringify(d, null, 2));
  console.log(`\nAllAIPrice 4-Path Cost Comparison · ${eco.toUpperCase()}`);
  console.log("-".repeat(84));
  const paths = d.paths || d.options || [];
  if (Array.isArray(paths) && paths.length > 0) {
    for (const p of paths) {
      const price = p.monthly_cny ? `¥${Number(p.monthly_cny).toFixed(2)}/mo` : p.monthly_usd ? `$${Number(p.monthly_usd).toFixed(2)}/mo` : "—";
      console.log(`${String(p.kind || p.label || "").padEnd(24)} | ${price.padStart(12)} | ${p.summary || p.note || ""}`);
    }
  } else {
    console.log(JSON.stringify(d, null, 2));
  }
}

async function cmdCoding(pos, flags) {
  const d = await getJSON(`/api/v1/coding-plans?limit=150`);
  const plans = d.plans || [];
  const scope = String(flags.scope || "all").toLowerCase();
  const tokensM = Math.max(10, Number(flags.tokens || 300));
  const cachePct = Math.min(99, Math.max(0, Number(flags.cache || 95)));
  const isDom = (v) => /智谱|zhipu|阿里|alibaba|月之暗面|kimi|minimax|海螺|字节|trae|deepseek|火山|腾讯|百度|千帆|华为|京东|硅基|无问/i.test(v || "");
  const filtered = plans.filter((p) => (scope === "domestic" ? isDom(p.vendor) : scope === "overseas" ? !isDom(p.vendor) : true));
  const cacheFactor = 1 - (cachePct / 100) * 0.65;
  const rows = filtered
    .map((p) => {
      const base = isDom(p.vendor) ? 0.5 : 6.0;
      const effRate = base * cacheFactor;
      const overage = Math.max(0, tokensM - (p.included_tokens_m || 0));
      const totalUSD = p.monthly_usd + overage * effRate;
      const directUSD = tokensM * effRate;
      const roi = totalUSD > 0 ? directUSD / totalUSD : 0;
      const cacheTrap = /缓存不折算|按次计费|按积分/i.test(p.peak_rule || "");
      return { ...p, totalUSD, roi, cacheTrap };
    })
    .sort((a, b) => b.roi - a.roi);
  if (flags.json) return console.log(JSON.stringify(rows, null, 2));
  console.log(`\nAllAIPrice Coding Plans (${rows.length} plans · ${tokensM}M tok/mo · ${cachePct}% Agentic cache)`);
  console.log("-".repeat(94));
  for (const r of rows.slice(0, Number(flags.limit || 20))) {
    const tag = r.cacheTrap ? " [CACHE-TRAP]" : "";
    console.log(
      `$${r.monthly_usd.toFixed(0).padStart(4)}/mo | ${String(r.included_tokens_m).padStart(4)}M | ${r.roi.toFixed(1).padStart(5)}x ROI | ${String(r.vendor).slice(0, 16).padEnd(16)} | ${r.plan_name}${tag}`
    );
  }
}

async function cmdStartup(pos, flags) {
  const qs = new URLSearchParams({ cycle: "startup", limit: String(flags.limit || 50) });
  if (flags.region && flags.region !== "all") qs.set("region", String(flags.region));
  const d = await getJSON(`/api/v1/welfare?${qs.toString()}`);
  const items = d.free_quotas || [];
  if (flags.json) return console.log(JSON.stringify(items, null, 2));
  console.log(`\nAllAIPrice Equity-Free Startup Cloud & AI Credits (${items.length} grants)`);
  console.log("-".repeat(94));
  for (const q of items) {
    const val = q.value_cny > 0 ? `¥${Math.round(q.value_cny).toLocaleString()}` : "—";
    console.log(`${val.padStart(12)} | ${String(q.region).padEnd(8)} | ${String(q.vendor).slice(0, 28).padEnd(28)} | ${q.url}`);
  }
}

async function cmdReports(pos, flags) {
  const qs = new URLSearchParams({ limit: String(flags.limit || 15) });
  if (pos[0]) qs.set("host", pos[0]);
  if (flags.verdict) qs.set("verdict", String(flags.verdict));
  const d = await getJSON(`/api/v1/reports?${qs.toString()}`);
  const items = d.reports || [];
  if (flags.json) return console.log(JSON.stringify(d, null, 2));
  console.log(`\nAllAIPrice Public Forensic Verification Reports (${items.length})`);
  console.log("-".repeat(94));
  if (items.length === 0) {
    console.log("No public reports matched. Run `node allaiprice.mjs verify --from-claude` locally!");
    return;
  }
  for (const r of items) {
    console.log(
      `${String(r.verdict).toUpperCase().padEnd(10)} ${String(r.score).padStart(3)}/100 | +${String(r.injected_tokens).padStart(3)}tok | ${String(r.ttft_ms).padStart(4)}ms | ${String(r.relay_host).padEnd(26)} | ${r.model_name}`
    );
  }
}

async function cmdCards(pos, flags) {
  const cat = pos[0] || "chatgpt-plus";
  const qs = new URLSearchParams({ view: "standard", page: "1", page_size: String(flags.limit || 12) });
  if (flags.rail && flags.rail !== "all") qs.set("payment_rail", String(flags.rail));
  if (flags["hide-shells"]) qs.set("hide_shells", "1");
  if (flags.warranty30) qs.set("warranty30", "1");

  const d = await getJSON(`/api/v1/cards/${encodeURIComponent(cat)}?${qs.toString()}`);
  if (flags.json) {
    console.log(JSON.stringify(d, null, 2));
    return;
  }
  console.log(`\nAllAIPrice · ${cat}  (${d.matched_offers ?? d.valid_offers}/${d.total_offers} offers)`);
  console.log(`Floor: ${fmtFen(d.min_fen)} | Warranty Direct: ${fmtFen(d.warranty_direct_min_fen)} | P25: ${fmtFen(d.p25_fen)} | Median: ${fmtFen(d.median_fen)}`);
  if (d.price_band?.lower_fence_fen > 0) {
    console.log(`IQR Fair Band: ${fmtFen(d.price_band.lower_fence_fen)} – ${fmtFen(d.price_band.upper_fence_fen)}`);
  }
  console.log("-".repeat(88));
  for (const g of (d.collapsed_groups || []).slice(0, Number(flags.limit || 12))) {
    const r = g.representative || {};
    const title = (r.display_title || r.title || g.normalized_name || "").slice(0, 46);
    const warr = r.warranty_days > 0 ? `${r.warranty_days}d` : r.warranty_text || "none";
    console.log(`${fmtFen(r.landed_price_fen).padStart(9)} | ${String(r.platform || "").padEnd(12)} | ${warr.padEnd(7)} | ${title} (${r.shop_name})`);
    console.log(`          ↳ ${r.product_url}`);
  }
}

async function cmdRelays(pos, flags) {
  const qs = new URLSearchParams({ status: "active", sort: "recommended", page: "1", page_size: String(flags.limit || 12) });
  if (pos[0]) qs.set("q", pos[0]);
  const d = await getJSON(`/api/v1/relays?${qs.toString()}`);
  if (flags.json) return console.log(JSON.stringify(d, null, 2));
  console.log(`\nAllAIPrice Active Relays (${d.summary?.active_relays ?? 0} online / ${d.summary?.total_relays ?? 0} indexed)`);
  console.log("-".repeat(88));
  for (const rl of d.relays || []) {
    const ratio = rl.min_group_micro > 0 ? `${(rl.min_group_micro / 1e6).toFixed(3)}x` : "—";
    const rch = rl.recharge_micro > 0 ? `¥${(rl.recharge_micro / 1e6).toFixed(2)}/$1` : "—";
    console.log(`${String(rl.host).padEnd(28)} | ${ratio.padStart(7)} | ${rch.padStart(9)} | ${String(rl.model_count || 0).padStart(4)} models | ${(rl.ewma_uptime || 0).toFixed(1)}%`);
  }
}

async function cmdOfficial(pos, flags) {
  const prod = pos[0] || "chatgpt";
  const plan = pos[1] || "plus";
  const d = await getJSON(`/api/v1/official-prices?product=${encodeURIComponent(prod)}&plan=${encodeURIComponent(plan)}&limit=40`);
  if (flags.json) return console.log(JSON.stringify(d, null, 2));
  const rows = (d.prices || [])
    .filter((p) => p.price_cny > 0 && p.fx_warning !== "parallel_fx_spread")
    .sort((a, b) => a.price_cny - b.price_cny)
    .slice(0, Number(flags.limit || 12));
  console.log(`\nAllAIPrice Official Regions · ${prod}/${plan} (1 USD = ¥${(d.fx_usd_cny || 6.69).toFixed(4)})`);
  console.log("-".repeat(80));
  for (const p of rows) {
    console.log(`${p.region_code.padEnd(4)} | ${p.channel.padEnd(15)} | ${String(p.local_price).padStart(8)} ${p.currency.padEnd(4)} | $${p.price_usd.toFixed(2).padStart(6)} | ¥${p.price_cny.toFixed(2).padStart(7)} | US=${p.us_index}%`);
  }
}

async function cmdBlacklist(pos, flags) {
  const q = pos[0] || "";
  if (!q) throw new Error("Usage: allaiprice blacklist <domain|telegram|wallet>");
  const d = await getJSON(`/api/v1/risk/blacklist?q=${encodeURIComponent(q)}`);
  if (flags.json) return console.log(JSON.stringify(d, null, 2));
  const hits = d.hits || [];
  console.log(`\nBlacklist check for "${q}": ${hits.length} hit(s)`);
  for (const h of hits) {
    console.log(`- [${h.entity_type}] ${h.entity_val}: ${h.reason}`);
  }
}

async function cmdOptimal(pos, flags) {
  const eco = pos[0] || "claude";
  const d = await getJSON(`/api/v1/optimal-path?ecosystem=${encodeURIComponent(eco)}`);
  console.log(JSON.stringify(d, null, 2));
}

async function cmdChanges(pos, flags) {
  const lim = Number(pos[0] || flags.limit || 15);
  const d = await getJSON(`/api/v1/changes/audit?limit=${lim}`);
  if (flags.json) return console.log(JSON.stringify(d, null, 2));
  for (const it of d.items || []) {
    console.log(`[${it.event_kind}] ${it.changed_at?.slice(0, 16)} | ${it.summary}`);
  }
}

async function cmdEcosystem(pos, flags) {
  const qs = new URLSearchParams();
  if (flags.category) qs.set("category", String(flags.category));
  if (flags.neutral) qs.set("no_paid_pins", "1");
  if (flags.mcp) qs.set("has_mcp", "1");
  if (pos[0]) qs.set("q", pos[0]);
  const d = await getJSON(`/api/v1/ecosystem${qs.toString() ? `?${qs.toString()}` : ""}`);
  if (flags.json) return console.log(JSON.stringify(d, null, 2));
  const sum = d.summary || {};
  console.log(`\nAllAIPrice Ecosystem Radar (${d.total}/${sum.total || d.total} sites · online=${sum.online || 0} · cf=${sum.cf_protected || 0})`);
  console.log("-".repeat(92));
  for (const s of (d.sites || []).slice(0, Number(flags.limit || 20))) {
    const ms = s.latency_ms > 0 ? `${s.latency_ms}ms` : "-";
    console.log(`${String(s.probe_status).padEnd(12)} | ${ms.padStart(6)} | ${String(s.category).padEnd(17)} | ${s.name} (${s.domain})`);
  }
}

async function cmdBigejiaValidate(pos) {
  const feedUrl = pos[0];
  if (!feedUrl || !/^https?:\/\//i.test(feedUrl)) {
    throw new Error("Usage: allaiprice bigejia-validate <https://shop.example/bigejia.json>");
  }
  const d = await getJSON(feedUrl);
  const fmt = d.format || d.schema || "";
  const items = Array.isArray(d.items) ? d.items : [];
  const validItems = items.filter((it) => (it.title || it.name) && Number(it.price) > 0);
  console.log(`Feed: ${feedUrl}`);
  console.log(`Format: ${fmt || "(missing)"} | Shop: ${d.shopName || d.name || "(missing)"} | Currency: ${d.currency || "CNY"}`);
  console.log(`Items: ${validItems.length}/${items.length} valid`);
  if (fmt.toLowerCase() !== "bigejia.v1" || validItems.length === 0) {
    console.error("FAIL: Feed must declare format='bigejia.v1' and include valid priced items[].");
    process.exit(1);
  }
  console.log("PASS: Compatible with AllAIPrice bigejia.v1 merchant ingestion! Submit at https://allaiprice.com/zh/submit");
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { pos, flags } = parseFlags(rest);
  if (!cmd || cmd === "-h" || cmd === "--help") {
    console.log(`AllAIPrice CLI v2.1 (https://allaiprice.com) — Zero-Dependency, Keyless & 100%-Local Privacy Verifier
Commands:
  verify [--from-claude|--from-codex|--from-gemini|--from-env|--base-url=URL --api-key=KEY] [--model=M] [--skip-pelican] [--json]
  compare [claude|chatgpt|gemini|grok|coding] [--json]
  coding [--scope=all|overseas|domestic] [--tokens=300] [--cache=95] [--json]
  startup [--region=all|overseas|domestic] [--json]
  reports [host] [--verdict=consistent|suspect] [--limit=15] [--json]
  cards [category] [--rail=sbp_mir|alipay_wechat|usdt_crypto] [--hide-shells] [--warranty30] [--json]
  relays [keyword] [--limit=12] [--json]
  official [product] [plan] [--limit=12] [--json]
  blacklist <query> [--json]
  optimal [claude|chatgpt|gemini|grok|coding]
  changes [limit] [--json]
  ecosystem [query] [--category=independent_radar|commercial_radar|self_op_shell|api_pricing_tool] [--neutral] [--mcp] [--json]
  bigejia-validate <https://shop.example/bigejia.json>`);
    return;
  }
  switch (cmd) {
    case "verify": return cmdVerify(pos, flags);
    case "compare": return cmdCompare(pos, flags);
    case "coding": return cmdCoding(pos, flags);
    case "startup": return cmdStartup(pos, flags);
    case "reports": return cmdReports(pos, flags);
    case "cards": return cmdCards(pos, flags);
    case "relays": return cmdRelays(pos, flags);
    case "official": return cmdOfficial(pos, flags);
    case "blacklist": return cmdBlacklist(pos, flags);
    case "optimal": return cmdOptimal(pos, flags);
    case "changes": return cmdChanges(pos, flags);
    case "ecosystem": return cmdEcosystem(pos, flags);
    case "bigejia-validate": return cmdBigejiaValidate(pos);
    default:
      throw new Error(`Unknown command: ${cmd}`);
  }
}

main().catch((err) => {
  console.error("Error:", err?.message || err);
  process.exit(1);
});
