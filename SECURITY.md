# Security Policy

## Zero-Trust Local Verification Guarantee

When you run `allaiprice verify`, **100% of probe requests are sent directly from your local machine to your configured API endpoint**:

- Your API key is read locally (from CLI flags, environment variables, `~/.claude/settings.json`, `~/.codex/config.toml` + `auth.json`, or `~/.gemini/.env`), masked in terminal output, and **never transmitted to `allaiprice.com` or any third-party host**.
- The script has **zero npm dependencies** — you can audit the entire single file `bin/allaiprice.mjs` in minutes.
- Read-only market lookup commands (`cards`, `relays`, `official`, `coding`, `startup`, `compare`, `reports`, `blacklist`, `ecosystem`) require **no API keys** and send **no local files or credentials**.

## Reporting a Vulnerability

Please report security issues privately to **security@allaiprice.com** instead of opening a public issue. We aim to acknowledge reports within 48 hours.
