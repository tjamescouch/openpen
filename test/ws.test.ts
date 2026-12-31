import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { connect, sendAndWait, close, drainGreeting } from '../src/ws/engine.ts';
import { getAllWsChecks } from '../src/ws/checks.ts';
import { withWsServer } from './helpers.ts';

describe('websocket engine and checks', () => {
  it('does not treat a greeting as the probe response after draining', async () => {
    await withWsServer((socket) => {
      socket.send(JSON.stringify({ type: 'HELLO', message: 'welcome' }));
      socket.on('message', (data) => {
        const msg = JSON.parse(data.toString());
        if (msg.type === 'PING') socket.send(JSON.stringify({ type: 'PONG' }));
        else socket.send(JSON.stringify({ type: 'ERROR', error: 'unknown' }));
      });
    }, async (url) => {
      const conn = await connect(url, { timeout: 2000 });
      await drainGreeting(conn);
      const resp = await sendAndWait(conn, JSON.stringify({ type: 'PING' }), { timeout: 1000 });
      assert.equal(resp, JSON.stringify({ type: 'PONG' }));
      await close(conn);
    });
  });

  it('does not fail ws-unauth solely because the server greets on connect', async () => {
    await withWsServer((socket) => {
      socket.send(JSON.stringify({ type: 'HELLO', message: 'welcome' }));
      socket.on('message', () => {
        socket.send(JSON.stringify({ type: 'ERROR', error: 'auth required' }));
      });
    }, async (url) => {
      const check = getAllWsChecks().find(c => c.info.id === 'ws-unauth');
      const result = await check!.run(url, 2000);
      assert.equal(result.status, 'pass');
    });
  });
});
