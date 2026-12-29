import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "..", "bin", "allaiprice.mjs");

function runCLI(args, env = {}) {
  return new Promise((resolve) => {
    execFile(process.execPath, [CLI_PATH, ...args], { env: { ...process.env, ...env }, timeout: 15000 }, (err, stdout, stderr) => {
      resolve({ code: err ? err.code || 1 : 0, stdout, stderr });
    });
  });
}

test("--help lists core commands and zero-trust notice", async () => {
  const res = await runCLI(["--help"]);
  assert.equal(res.code, 0);
  assert.match(res.stdout, /AllAIPrice CLI v2\.1/);
  assert.match(res.stdout, /verify/);
  assert.match(res.stdout, /coding/);
  assert.match(res.stdout, /startup/);
  assert.match(res.stdout, /bigejia-validate/);
});

test("local verify runs 100% against target mock server without touching external hosts", async () => {
  let turnCount = 0;
  let sawKeyHeader = false;
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      if (req.headers["x-api-key"] === "sk-local-test-key-9999") sawKeyHeader = true;
      const payload = JSON.parse(body || "{}");
      turnCount += 1;

      // Turn 1: bare "hi"
      if (payload.messages?.length === 1 && payload.messages[0]?.content === "hi") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({
          content: [{ type: "text", text: "hello" }],
          usage: { input_tokens: 9, output_tokens: 2 },
        }));
        return;
      }

      // Prompt cache turns
      if (Array.isArray(payload.system)) {
        const isSecond = payload.messages?.[0]?.content?.includes("YES");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({
          content: [{ type: "text", text: isSecond ? "YES" : "OK" }],
          usage: { input_tokens: 20, cache_read_input_tokens: isSecond ? 1500 : 0 },
        }));
        return;
      }

      // Thinking signature turn 1 vs mutated replay turn 2
      if (payload.thinking) {
        if (payload.messages?.length > 1) {
          // Authentic Anthropic behavior: reject tampered signature with HTTP 400
          res.writeHead(400, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: { type: "invalid_request_error", message: "Invalid thinking signature" } }));
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({
          content: [
            { type: "thinking", thinking: "17*23=391", signature: "A".repeat(128) },
            { type: "text", text: "391" },
          ],
          usage: { input_tokens: 25, output_tokens: 40 },
        }));
        return;
      }

      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ content: [{ type: "text", text: "ok" }], usage: { input_tokens: 10 } }));
    });
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  try {
    const res = await runCLI([
      "verify",
      `--base-url=http://127.0.0.1:${port}`,
      "--api-key=sk-local-test-key-9999",
      "--protocol=anthropic",
      "--model=claude-sonnet-4-6",
      "--skip-pelican",
      "--json",
    ]);
    assert.equal(res.code, 0, res.stderr);
    const out = JSON.parse(res.stdout);
    assert.equal(out.local_only, true);
    assert.equal(out.verdict, "consistent");
    assert.equal(out.score, 100);
    assert.equal(out.probes.bare_hi.injected_tokens, 1);
    assert.equal(out.probes.prompt_cache.cache_hit_tokens, 1500);
    assert.equal(out.probes.thinking_signature.tamper_replay_rejected, true);
    assert.equal(sawKeyHeader, true);
    assert.ok(turnCount >= 5);
  } finally {
    server.close();
  }
});

test("unknown command exits non-zero cleanly", async () => {
  const res = await runCLI(["nonexistent-subcmd"]);
  assert.notEqual(res.code, 0);
  assert.match(res.stderr, /Unknown command/);
});
