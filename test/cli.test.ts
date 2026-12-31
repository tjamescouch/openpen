import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { withHttpServer, readBody } from './helpers.ts';

function cli(args: string[], timeout = 15000): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn('node', ['dist/cli.js', ...args], { cwd: process.cwd() });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGTERM');
      reject(new Error(`CLI timed out: ${args.join(' ')}`));
    }, timeout);
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.on('error', err => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', status => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
  });
}

describe('cli', () => {
  it('prints version 0.2.0', async () => {
    const result = await cli(['--version']);
    assert.equal(result.status, 0);
    assert.equal(result.stdout.trim(), '0.2.0');
  });

  it('rejects invalid timeout and concurrency instead of reporting a clean scan', async () => {
    await withHttpServer((_req, res) => {
      res.writeHead(200);
      res.end('ok');
    }, async (base) => {
      const timeout = await cli(['scan', base, '--paths', '/echo', '--checks', 'security-headers', '--timeout', 'foo', '--no-color']);
      assert.notEqual(timeout.status, 0);
      assert.match(timeout.stderr, /timeout must be a positive integer/);

      const concurrency = await cli(['scan', base, '--paths', '/echo', '--checks', 'xss', '--concurrency', '0', '--no-color']);
      assert.notEqual(concurrency.status, 0);
      assert.match(concurrency.stderr, /concurrency must be a positive integer/);
    });
  });

  it('emits valid JSON on stdout and redacts bearer tokens in reports', async () => {
    await withHttpServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<html>${url.searchParams.get('q') || ''}</html>`);
    }, async (base) => {
      const json = await cli(['scan', base, '--paths', '/html-echo', '--checks', 'xss', '--depth', 'shallow', '--format', 'json', '--no-color']);
      const report = JSON.parse(json.stdout);
      assert.ok(Array.isArray(report.findings));
      assert.ok(report.findings.length > 0);

      const dir = mkdtempSync(join(tmpdir(), 'openpen-report-'));
      const out = join(dir, 'report.json');
      await cli(['scan', base, '--paths', '/html-echo', '--checks', 'xss', '--depth', 'shallow', '--auth-token', 'super-secret-token', '--format', 'json', '--output', out, '--no-color']);
      const dumped = readFileSync(out, 'utf8');
      assert.equal(dumped.includes('super-secret-token'), false);
      assert.match(dumped, /\[REDACTED\]/);
    });
  });

  it('returns a clear error for missing specs, duplicate checks, and bad fuzz input', async () => {
    await withHttpServer(async (req, res) => {
      await readBody(req);
      res.writeHead(200);
      res.end('ok');
    }, async (base) => {
      const missing = await cli(['scan', base, '--spec', '/tmp/does-not-exist-openpen.json']);
      assert.notEqual(missing.status, 0);
      assert.match(missing.stderr, /ENOENT|no such file/i);
      assert.equal(missing.stderr.includes('    at '), false);

      const dup = await cli(['scan', base, '--paths', '/echo', '--checks', 'sqli,sqli', '--depth', 'shallow', '--no-color']);
      assert.equal(dup.stderr.includes('Unknown check'), false);
      assert.notEqual(dup.status, null);

      const wordlist = await cli(['fuzz', `${base}/echo?q=FUZZ`, '--wordlist', 'nope']);
      assert.notEqual(wordlist.status, 0);
      assert.match(wordlist.stderr, /Unknown wordlist/);

      const headers = await cli(['fuzz', `${base}/echo?q=FUZZ`, '--headers', '{bad json']);
      assert.notEqual(headers.status, 0);
      assert.match(headers.stderr, /Invalid JSON for --headers/);
    });
  });

  it('rejects invalid depth values', async () => {
    await withHttpServer((_req, res) => {
      res.writeHead(200);
      res.end('ok');
    }, async (base) => {
      const result = await cli(['scan', base, '--paths', '/echo', '--checks', 'security-headers', '--depth', 'banana', '--no-color']);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /depth must be shallow, normal, or deep/);
    });
  });
});
