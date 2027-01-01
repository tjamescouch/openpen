import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { FuzzEngine } from '../src/fuzzer/engine.ts';
import { getPayloads } from '../src/fuzzer/payloads.ts';
import { withHttpServer } from './helpers.ts';

describe('fuzzer', () => {
  it('rejects unknown wordlists and missing FUZZ placeholders', async () => {
    assert.throws(() => getPayloads('nope' as any), /Unknown wordlist/);
    const engine = new FuzzEngine({ timeout: 2000, concurrency: 2, rateLimit: 50, verbose: false });
    await assert.rejects(
      () => engine.fuzz({
        url: 'http://127.0.0.1/echo?q=hello',
        method: 'GET',
        headers: {},
        fuzzParams: [],
        wordlist: 'xss',
        detect: ['content'],
        baseline: false,
      }),
      /FUZZ placeholder/,
    );
  });

  it('detects reflection and length changes beyond the 500-character snippet', async () => {
    await withHttpServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      const q = url.searchParams.get('q') || '';
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('A'.repeat(600) + q);
    }, async (base) => {
      const engine = new FuzzEngine({ timeout: 2000, concurrency: 2, rateLimit: 50, verbose: false });
      const results = await engine.fuzz({
        url: `${base}/long?q=FUZZ`,
        method: 'GET',
        headers: {},
        fuzzParams: [],
        wordlist: 'xss',
        detect: ['length', 'content'],
        baseline: true,
      });
      assert.ok(results.some(r => r.anomalies.includes('reflection')));
      assert.ok(results.some(r => r.response.bodyLength > 500));
    });
  });
});
