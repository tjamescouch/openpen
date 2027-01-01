# openpen

Open source CLI for API fuzzing and penetration testing.

## Features

- **API fuzzing** — Input mutation against a `FUZZ` placeholder in the URL or body
- **Authentication testing** — Token handling, session management, auth bypass checks
- **WebSocket testing** — Protocol-level security checks for WS endpoints
- **OpenAPI/Swagger input** — Load endpoints from OpenAPI 3.x or Swagger 2.x specs
- **OWASP coverage** — Tests aligned with OWASP API Security Top 10
- **LLM checks** — Prompt injection and information-leak probes for LLM-facing APIs

## Quick Start

```bash
npm install
npm run build

# Scan an API by base URL. Provide --spec and/or --paths.
node dist/cli.js scan https://api.example.com --spec ./openapi.yaml
node dist/cli.js scan https://api.example.com --paths /health,/users/{id}

# After linking or installing the package binary:
openpen scan https://api.example.com --spec ./openapi.yaml
```

`scan` expects a base URL, not a YAML config file. Use `--spec` for OpenAPI/Swagger documents and `--paths` for manual endpoints.

Useful flags:

- `--checks` / `--exclude-checks` — select HTTP or WebSocket check IDs
- `--auth-header` / `--auth-token` — send credentials
- `--depth shallow|normal|deep` — payload volume
- `--format json` — machine-readable report on stdout
- `--timeout`, `--concurrency`, `--rate-limit` — positive integers

The process exits `1` when a scan finds critical or high issues, when fuzzing reports anomalies, when a WebSocket check fails, or when input is invalid.

## Responsible Use

This software is intended for authorized security testing, research, and development only. Do not use it against systems you do not own or have explicit written permission to test. Users are solely responsible for ensuring their use complies with all applicable laws and regulations. Unauthorized access to computer systems is illegal.

## License

MIT
