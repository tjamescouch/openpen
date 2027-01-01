import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { RateLimiter, Semaphore, sendRequest } from '../src/utils/http.ts';
import { redactHeaders, invalidateAuthHeaders, getHeader } from '../src/utils/headers.ts';
import { withHttpServer } from './helpers.ts';

describe('HTTP helpers', () => {
  it('rejects invalid semaphore and rate-limit sizes', () => {
    assert.throws(() => new Semaphore(0), /positive integer/);
    assert.throws(() => new Semaphore(Number.NaN), /positive integer/);
    assert.throws(() => new RateLimiter(0), /positive number/);
  });

  it('serializes concurrent rate-limiter waiters', async () => {
    const rl = new RateLimiter(10);
    const starts: number[] = [];
    const t0 = Date.now();
    await Promise.all(Array.from({ length: 5 }, async () => {
      await rl.wait();
      starts.push(Date.now() - t0);
    }));
    starts.sort((a, b) => a - b);
    assert.ok(starts[4] - starts[0] >= 300, `span was ${starts[4] - starts[0]}ms`);
  });

  it('redacts credentials and invalidates auth headers case-insensitively', () => {
    const redacted = redactHeaders({ Authorization: 'Bearer secret', Accept: 'application/json' });
    assert.equal(redacted.Authorization, '[REDACTED]');
    assert.equal(redacted.Accept, 'application/json');

    const invalid = invalidateAuthHeaders({ authorization: 'Bearer real', 'X-API-Key': 'secret' });
    assert.equal(invalid.authorization, 'Bearer invalid_token_12345');
    assert.equal(invalid['X-API-Key'], 'invalid_token_12345');
    assert.equal(getHeader({ 'content-type': 'text/plain' }, 'Content-Type'), 'text/plain');
  });

  it('does not follow redirects and stores a redacted request plus analysis body', async () => {
    await withHttpServer((req, res) => {
      if (req.url === '/redirect-auth') {
        res.writeHead(302, { location: '/login' });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('A'.repeat(600) + 'TAIL');
    }, async (base) => {
      const redirected = await sendRequest({ url: `${base}/redirect-auth`, method: 'GET', timeout: 2000 });
      assert.equal(redirected.response.statusCode, 302);

      const long = await sendRequest({
        url: `${base}/long`,
        method: 'GET',
        headers: { Authorization: 'Bearer secret-token' },
        timeout: 2000,
      });
      assert.equal(long.response.bodySnippet.length, 500);
      assert.ok(long.body.endsWith('TAIL'));
      assert.equal(long.response.bodyLength, 604);
      assert.equal(long.request.headers.Authorization, '[REDACTED]');
    });
  });
});
