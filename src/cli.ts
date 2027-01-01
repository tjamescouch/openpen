#!/usr/bin/env node
/**
 * openpen - Open source API fuzzing and penetration testing CLI
 */

import { Command } from 'commander';
import { setVerbose, setLogToStderr, info, error } from './utils/logger.js';
import { loadTarget } from './spec/parser.js';
import { FuzzEngine } from './fuzzer/engine.js';
import { getAllChecks, getChecksByIds, listChecks } from './checks/index.js';
import { getAllWsChecks, getWsChecksByIds, listWsChecks } from './ws/checks.js';
import { reportTerminal, reportJson } from './reporter/index.js';
import { parseDepth, parseFormat, parsePositiveInt, splitCsv } from './utils/validate.js';
import { USER_AGENT } from './utils/http.js';
import type { ScanConfig, ScanReport, Finding, AuthConfig, WsTestReport } from './types.js';

const VERSION = '0.2.0';
const program = new Command();

program
  .name('openpen')
  .description('Open source CLI for API fuzzing and penetration testing')
  .version(VERSION);

function fail(err: unknown): never {
  const message = err instanceof Error ? err.message : String(err);
  error(message);
  process.exit(1);
}

function hasSevereFindings(findings: Finding[]): boolean {
  return findings.some(f => f.severity === 'critical' || f.severity === 'high');
}

// scan command
program
  .command('scan')
  .description('Run OWASP security checks against an API')
  .argument('<target>', 'Base URL of the API')
  .option('--spec <path>', 'Path or URL to OpenAPI/Swagger spec')
  .option('--checks <list>', 'Comma-separated check IDs to run')
  .option('--exclude-checks <list>', 'Checks to skip')
  .option('--auth-header <header>', 'Auth header (e.g. "Authorization: Bearer tok")', collect, [])
  .option('--auth-token <token>', 'Bearer token shorthand')
  .option('--method <methods>', 'HTTP methods to test (comma-separated)')
  .option('--paths <paths>', 'Comma-separated paths to test (manual mode)')
  .option('--depth <level>', 'Payload volume: shallow, normal, deep', 'normal')
  .option('--output <file>', 'Write report to file')
  .option('--format <fmt>', 'Output format: terminal, json', 'terminal')
  .option('--timeout <ms>', 'Per-request timeout in ms', '10000')
  .option('--concurrency <n>', 'Max concurrent requests', '10')
  .option('--rate-limit <n>', 'Max requests per second', '50')
  .option('--verbose', 'Show individual request details')
  .option('--no-color', 'Disable colored output')
  .action(async (targetUrl, opts) => {
    try {
      setVerbose(opts.verbose || false);
      const format = parseFormat(opts.format);
      setLogToStderr(format === 'json' && !opts.output);

      const auth = parseAuth(opts.authHeader, opts.authToken);
      const target = await loadTarget(targetUrl, {
        specPath: opts.spec,
        methods: opts.method ? splitCsv(opts.method) : undefined,
        paths: opts.paths ? splitCsv(opts.paths) : undefined,
        auth,
      });

      if (target.endpoints.length === 0) {
        error('No endpoints found. Provide --spec or --paths.');
        process.exit(1);
      }

      const depth = parseDepth(opts.depth);
      const config: ScanConfig = {
        depth,
        checks: splitCsv(opts.checks),
        excludeChecks: splitCsv(opts.excludeChecks),
        timeout: parsePositiveInt(opts.timeout, 'timeout'),
        concurrency: parsePositiveInt(opts.concurrency, 'concurrency'),
        rateLimit: parsePositiveInt(opts.rateLimit, 'rate-limit'),
        verbose: opts.verbose || false,
        noColor: !opts.color,
      };

      info(`\n OPENPEN v${VERSION} -- API Security Scanner\n`);
      info(` Target:     ${targetUrl}`);
      info(` Endpoints:  ${target.endpoints.length}`);
      info(` Depth:      ${config.depth}`);

      let checks = config.checks.length > 0
        ? getChecksByIds(config.checks)
        : getAllChecks();
      if (config.excludeChecks.length > 0) {
        checks = checks.filter(c => !config.excludeChecks.includes(c.id));
      }

      info(` Checks:     ${checks.length} modules\n`);

      const startedAt = new Date();
      let totalRequests = 0;
      const findings: Finding[] = [];

      for (const check of checks) {
        info(` Running: ${check.name}...`);
        const result = await check.run(target, config);
        findings.push(...result.findings);
        totalRequests += result.requestCount;
      }

      const completedAt = new Date();
      const report: ScanReport = {
        target: targetUrl,
        startedAt: startedAt.toISOString(),
        completedAt: completedAt.toISOString(),
        duration: completedAt.getTime() - startedAt.getTime(),
        totalRequests,
        findings,
        summary: {
          critical: findings.filter(f => f.severity === 'critical').length,
          high: findings.filter(f => f.severity === 'high').length,
          medium: findings.filter(f => f.severity === 'medium').length,
          low: findings.filter(f => f.severity === 'low').length,
          info: findings.filter(f => f.severity === 'info').length,
        },
        checksRun: checks.map(c => c.id),
      };

      if (format === 'json') {
        reportJson(report, opts.output);
      } else {
        reportTerminal(report, !opts.color);
      }

      if (hasSevereFindings(findings)) process.exit(1);
    } catch (err) {
      fail(err);
    }
  });

// fuzz command
program
  .command('fuzz')
  .description('Fuzz API endpoints with mutated payloads')
  .argument('<target>', 'URL to fuzz')
  .option('--method <method>', 'HTTP method', 'GET')
  .option('--body <json>', 'Request body (use FUZZ as placeholder)')
  .option('--headers <json>', 'Additional headers as JSON')
  .option('--fuzz-params <list>', 'Unused; include a FUZZ placeholder in the URL or body')
  .option('--wordlist <name>', 'Wordlist: sqli, xss, path-traversal, ssrf, nosql, command-injection, prompt-injection, llm-leak, all', 'all')
  .option('--detect <methods>', 'Anomaly detection: status,length,time,content', 'status,length,time,content')
  .option('--baseline', 'Send clean request first for comparison')
  .option('--auth-header <header>', 'Auth header', collect, [])
  .option('--auth-token <token>', 'Bearer token shorthand')
  .option('--timeout <ms>', 'Per-request timeout', '10000')
  .option('--concurrency <n>', 'Max concurrent requests', '10')
  .option('--rate-limit <n>', 'Max requests per second', '50')
  .option('--output <file>', 'Write results to file')
  .option('--verbose', 'Show each request/response')
  .action(async (targetUrl, opts) => {
    try {
      setVerbose(opts.verbose || false);
      const auth = parseAuth(opts.authHeader, opts.authToken);

      let extraHeaders: Record<string, string> = {};
      if (opts.headers) {
        try {
          extraHeaders = JSON.parse(opts.headers);
        } catch {
          throw new Error('Invalid JSON for --headers');
        }
      }

      const engine = new FuzzEngine({
        timeout: parsePositiveInt(opts.timeout, 'timeout'),
        concurrency: parsePositiveInt(opts.concurrency, 'concurrency'),
        rateLimit: parsePositiveInt(opts.rateLimit, 'rate-limit'),
        verbose: opts.verbose || false,
      });

      info(`\n OPENPEN v${VERSION} -- Fuzzer\n`);
      info(` Target: ${targetUrl}`);
      info(` Method: ${opts.method}`);
      info(` Wordlist: ${opts.wordlist}\n`);

      const results = await engine.fuzz({
        url: targetUrl,
        method: opts.method,
        body: opts.body,
        headers: {
          ...extraHeaders,
          ...(auth?.headers || {}),
        },
        fuzzParams: splitCsv(opts.fuzzParams),
        wordlist: opts.wordlist,
        detect: splitCsv(opts.detect),
        baseline: opts.baseline || false,
      });

      const anomalies = results.filter(r => r.anomalies.length > 0);
      info(`\n Results: ${anomalies.length} anomalies from ${results.length} requests\n`);

      for (const r of anomalies) {
        info(`  [${r.anomalies.join(',')}] ${r.payload} -> ${r.response.statusCode} (${r.response.responseTime}ms)`);
      }

      if (opts.output) {
        const { writeFileSync } = await import('fs');
        writeFileSync(opts.output, JSON.stringify(results, null, 2));
        info(`\n Report written to ${opts.output}`);
      }

      if (anomalies.length > 0) process.exit(1);
    } catch (err) {
      fail(err);
    }
  });

// info command
program
  .command('info')
  .description('Reconnaissance - fingerprint an API')
  .argument('<target>', 'Base URL of the API')
  .option('--spec <path>', 'Path or URL to OpenAPI/Swagger spec')
  .option('--auth-header <header>', 'Auth header', collect, [])
  .option('--auth-token <token>', 'Bearer token shorthand')
  .action(async (targetUrl, opts) => {
    try {
      const auth = parseAuth(opts.authHeader, opts.authToken);
      const target = await loadTarget(targetUrl, {
        specPath: opts.spec,
        auth,
      });

      info(`\n OPENPEN v${VERSION} -- API Recon\n`);
      info(` Target: ${targetUrl}`);
      info(` Endpoints: ${target.endpoints.length}\n`);

      for (const ep of target.endpoints) {
        const params = ep.parameters.map(p => `${p.name}(${p.in})`).join(', ');
        info(`  ${ep.method.padEnd(7)} ${ep.path}${params ? '  [' + params + ']' : ''}`);
      }

      // Fingerprint
      try {
        const res = await fetch(targetUrl, {
          signal: AbortSignal.timeout(5000),
          headers: {
            'User-Agent': USER_AGENT,
            ...(auth?.headers || {}),
          },
        });
        info(`\n Server Headers:`);
        for (const [k, v] of res.headers) {
          if (['server', 'x-powered-by', 'x-frame-options', 'x-content-type-options',
               'strict-transport-security', 'content-security-policy',
               'access-control-allow-origin'].includes(k.toLowerCase())) {
            info(`  ${k}: ${v}`);
          }
        }
      } catch {
        info(`\n Could not reach ${targetUrl} for fingerprinting`);
      }
    } catch (err) {
      fail(err);
    }
  });

// ws-test command
program
  .command('ws-test')
  .description('Run security checks against a WebSocket endpoint')
  .argument('<target>', 'WebSocket URL (ws:// or wss://)')
  .option('--checks <list>', 'Comma-separated check IDs to run')
  .option('--exclude-checks <list>', 'Checks to skip')
  .option('--auth-header <header>', 'Auth header', collect, [])
  .option('--auth-token <token>', 'Bearer token shorthand')
  .option('--timeout <ms>', 'Connection timeout in ms', '5000')
  .option('--output <file>', 'Write report to file')
  .option('--format <fmt>', 'Output format: terminal, json', 'terminal')
  .option('--verbose', 'Show detailed test output')
  .action(async (targetUrl, opts) => {
    try {
      setVerbose(opts.verbose || false);
      const format = parseFormat(opts.format);
      setLogToStderr(format === 'json' && !opts.output);

      // Validate URL scheme
      if (!targetUrl.startsWith('ws://') && !targetUrl.startsWith('wss://')) {
        // Auto-upgrade http(s) to ws(s)
        targetUrl = targetUrl.replace(/^https:/, 'wss:').replace(/^http:/, 'ws:');
        if (!targetUrl.startsWith('ws://') && !targetUrl.startsWith('wss://')) {
          targetUrl = `wss://${targetUrl}`;
        }
      }

      const timeout = parsePositiveInt(opts.timeout, 'timeout');
      const auth = parseAuth(opts.authHeader, opts.authToken);
      const selected = splitCsv(opts.checks);
      const excluded = splitCsv(opts.excludeChecks);

      let allChecks = selected.length > 0
        ? getWsChecksByIds(selected)
        : getAllWsChecks();
      if (excluded.length > 0) {
        allChecks = allChecks.filter(c => !excluded.includes(c.info.id));
      }

      info(`\n OPENPEN v${VERSION} -- WebSocket Security Tester\n`);
      info(` Target:  ${targetUrl}`);
      info(` Checks:  ${allChecks.length} modules\n`);

      const startedAt = new Date();
      const results = [];

      for (const check of allChecks) {
        info(` Running: ${check.info.name}...`);
        const result = await check.run(targetUrl, timeout, auth?.headers);
        results.push(result);

        const icon = result.status === 'pass' ? 'OK' :
                     result.status === 'fail' ? 'FAIL' :
                     result.status === 'warn' ? 'WARN' : 'ERR';
        const sev = result.status === 'pass' ? '' : ` [${result.severity.toUpperCase()}]`;
        info(`   ${icon}${sev} ${result.description}`);
      }

      const completedAt = new Date();
      const report: WsTestReport = {
        target: targetUrl,
        startedAt: startedAt.toISOString(),
        completedAt: completedAt.toISOString(),
        duration: completedAt.getTime() - startedAt.getTime(),
        results,
        summary: {
          pass: results.filter(r => r.status === 'pass').length,
          fail: results.filter(r => r.status === 'fail').length,
          warn: results.filter(r => r.status === 'warn').length,
          error: results.filter(r => r.status === 'error').length,
        },
      };

      info(`\n Summary: ${report.summary.pass} pass, ${report.summary.fail} fail, ${report.summary.warn} warn, ${report.summary.error} error`);
      info(` Duration: ${report.duration}ms\n`);

      if (format === 'json' || opts.output) {
        const json = JSON.stringify(report, null, 2);
        if (opts.output) {
          const { writeFileSync } = await import('fs');
          writeFileSync(opts.output, json);
          info(` Report written to ${opts.output}\n`);
        } else {
          console.log(json);
        }
      }

      if (report.summary.fail > 0) process.exit(1);
    } catch (err) {
      fail(err);
    }
  });

// list-checks command
program
  .command('list-checks')
  .description('List available security check modules')
  .action(() => {
    info(`\n OPENPEN v${VERSION} -- Available Checks\n`);
    info(` HTTP API Checks:`);
    const checks = listChecks();
    for (const c of checks) {
      info(`  ${c.id.padEnd(20)} ${c.owaspCategory.padEnd(25)} ${c.name}`);
    }
    info(`\n WebSocket Checks:`);
    const wsChecks = listWsChecks();
    for (const c of wsChecks) {
      info(`  ${c.id.padEnd(20)} ${''.padEnd(25)} ${c.name}`);
    }
    info('');
  });

// Helpers

function collect(val: string, prev: string[]): string[] {
  prev.push(val);
  return prev;
}

function parseAuth(headers: string[], token?: string): AuthConfig | undefined {
  const result: Record<string, string> = {};
  for (const h of headers) {
    const idx = h.indexOf(':');
    if (idx > 0) {
      result[h.slice(0, idx).trim()] = h.slice(idx + 1).trim();
    }
  }
  if (token) {
    result['Authorization'] = `Bearer ${token}`;
  }
  if (Object.keys(result).length === 0) return undefined;
  return { headers: result };
}

program.parse();
