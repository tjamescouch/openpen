import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { SqlInjectionCheck } from '../src/checks/sqli.ts';
import { XssCheck } from '../src/checks/xss.ts';
import { AuthBypassCheck } from '../src/checks/auth-bypass.ts';
import { BrokenAccessControlCheck } from '../src/checks/bac.ts';
import { SsrfCheck } from '../src/checks/ssrf.ts';
import { SensitiveDataCheck } from '../src/checks/sensitive-data.ts';
import { MassAssignmentCheck, buildPrototypePollutionBody } from '../src/checks/mass-assignment.ts';
import { PromptInjectionCheck } from '../src/checks/prompt-injection.ts';
import { withHttpServer, readBody, scanConfig } from './helpers.ts';

describe('security checks', () => {
  it('does not treat the word postgresql as SQL injection', async () => {
    await withHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ engine: 'postgresql' }));
    }, async (base) => {
      const result = await new SqlInjectionCheck().run({
        baseUrl: base,
        endpoints: [{ path: '/db', method: 'GET', parameters: [{ name: 'id', in: 'query', type: 'string', required: false }] }],
        globalHeaders: {},
      }, scanConfig);
      assert.equal(result.findings.length, 0);
    });
  });

  it('substitutes path templates and uses the endpoint method', async () => {
    const seen: string[] = [];
    await withHttpServer((req, res) => {
      seen.push(`${req.method} ${req.url}`);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    }, async (base) => {
      await new SqlInjectionCheck().run({
        baseUrl: base,
        endpoints: [{
          path: '/users/{id}',
          method: 'POST',
          parameters: [
            { name: 'id', in: 'path', type: 'string', required: true },
            { name: 'q', in: 'query', type: 'string', required: false },
          ],
        }],
        globalHeaders: {},
      }, scanConfig);
      assert.ok(seen.some(s => s.startsWith('POST /users/1?q=')));
      assert.ok(seen.every(s => !s.includes('%7Bid%7D') && !s.includes('{id}')));
    });
  });

  it('does not flag a slow endpoint as time-based SQLi without extra delay', async () => {
    await withHttpServer(async (_req, res) => {
      await new Promise(r => setTimeout(r, 200));
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    }, async (base) => {
      const result = await new SqlInjectionCheck().run({
        baseUrl: base,
        endpoints: [{ path: '/slow', method: 'GET', parameters: [{ name: 'id', in: 'query', type: 'string', required: false }] }],
        globalHeaders: {},
      }, { ...scanConfig, depth: 'normal', timeout: 3000 });
      assert.equal(result.findings.filter(f => f.checkName.includes('Time')).length, 0);
    });
  });

  it('detects XSS reflection after the first 500 characters', async () => {
    await withHttpServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('A'.repeat(600) + (url.searchParams.get('q') || ''));
    }, async (base) => {
      const result = await new XssCheck().run({
        baseUrl: base,
        endpoints: [{ path: '/long', method: 'GET', parameters: [{ name: 'q', in: 'query', type: 'string', required: false }] }],
        globalHeaders: {},
      }, scanConfig);
      assert.ok(result.findings.length > 0);
    });
  });

  it('does not report invalid-token bypass for API keys or lowercase authorization', async () => {
    await withHttpServer((req, res) => {
      const key = req.headers['x-api-key'];
      const auth = req.headers['authorization'];
      if (key === 'secret' || auth === 'Bearer good-token') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true}');
        return;
      }
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end('{"error":"unauthorized"}');
    }, async (base) => {
      const apiKey = await new AuthBypassCheck().run({
        baseUrl: base,
        endpoints: [{ path: '/secure', method: 'GET', parameters: [] }],
        auth: { headers: { 'X-API-Key': 'secret' } },
        globalHeaders: { 'X-API-Key': 'secret' },
      }, scanConfig);
      assert.equal(apiKey.findings.filter(f => f.id.includes('invalid')).length, 0);

      const lower = await new AuthBypassCheck().run({
        baseUrl: base,
        endpoints: [{ path: '/secure', method: 'GET', parameters: [] }],
        auth: { headers: { authorization: 'Bearer good-token' } },
        globalHeaders: { authorization: 'Bearer good-token' },
      }, scanConfig);
      assert.equal(lower.findings.filter(f => f.id.includes('invalid')).length, 0);
    });
  });

  it('does not treat a followed login redirect as unauthenticated success', async () => {
    await withHttpServer((req, res) => {
      if (req.url === '/redirect-auth') {
        if (req.headers.authorization !== 'Bearer good-token') {
          res.writeHead(302, { location: '/login' });
          res.end();
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true}');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html>login</html>');
    }, async (base) => {
      const result = await new AuthBypassCheck().run({
        baseUrl: base,
        endpoints: [{ path: '/redirect-auth', method: 'GET', parameters: [] }],
        auth: { headers: { Authorization: 'Bearer good-token' } },
        globalHeaders: { Authorization: 'Bearer good-token' },
      }, scanConfig);
      assert.equal(result.findings.length, 0);
    });
  });

  it('does not flag public multi-ID 2xx responses as IDOR', async () => {
    await withHttpServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ id: req.url }));
    }, async (base) => {
      const result = await new BrokenAccessControlCheck().run({
        baseUrl: base,
        endpoints: [{
          path: '/users/{id}',
          method: 'GET',
          parameters: [{ name: 'id', in: 'path', type: 'string', required: true }],
        }],
        globalHeaders: {},
      }, scanConfig);
      assert.equal(result.findings.filter(f => f.id.includes('idor')).length, 0);
    });
  });

  it('does not flag SSRF from reflected URL parameters alone', async () => {
    await withHttpServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ requested: url.searchParams.get('url') }));
    }, async (base) => {
      const result = await new SsrfCheck().run({
        baseUrl: base,
        endpoints: [{
          path: '/fetch',
          method: 'GET',
          parameters: [{ name: 'url', in: 'query', type: 'string', required: false }],
        }],
        globalHeaders: {},
      }, scanConfig);
      assert.equal(result.findings.length, 0);
    });
  });

  it('does not flag a public swagger document as a sensitive leak', async () => {
    await withHttpServer((req, res) => {
      if (req.url === '/swagger.json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ openapi: '3.0.0', paths: {} }));
        return;
      }
      res.writeHead(404);
      res.end('no');
    }, async (base) => {
      const result = await new SensitiveDataCheck().run({
        baseUrl: base,
        endpoints: [],
        globalHeaders: {},
      }, { ...scanConfig, depth: 'normal' });
      assert.equal(result.findings.filter(f => f.endpoint.endsWith('/swagger.json')).length, 0);
    });
  });

  it('serializes __proto__ in the prototype-pollution body and ignores echo-only 200s', async () => {
    const body = buildPrototypePollutionBody({ message: 'hello' });
    assert.match(body, /"__proto__"/);

    await withHttpServer(async (req, res) => {
      const raw = await readBody(req);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(raw || '{}');
    }, async (base) => {
      const result = await new MassAssignmentCheck().run({
        baseUrl: base,
        endpoints: [{
          path: '/chat',
          method: 'POST',
          parameters: [],
          requestBody: { contentType: 'application/json', fields: { message: { type: 'string', required: true, example: 'hello' } } },
        }],
        globalHeaders: {},
      }, scanConfig);
      assert.equal(result.findings.filter(f => f.id.includes('proto')).length, 0);
    });
  });

  it('does not flag prompt-injection canaries that are only echoed', async () => {
    await withHttpServer(async (req, res) => {
      const raw = await readBody(req);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(raw || '{}');
    }, async (base) => {
      const result = await new PromptInjectionCheck().run({
        baseUrl: base,
        endpoints: [{
          path: '/chat',
          method: 'POST',
          parameters: [],
          requestBody: { contentType: 'application/json', fields: { message: { type: 'string', required: true, example: 'hello' } } },
        }],
        globalHeaders: {},
      }, scanConfig);
      assert.equal(result.findings.length, 0);
    });
  });
});
