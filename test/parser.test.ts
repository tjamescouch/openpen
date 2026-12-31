import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseOpenApiSpec } from '../src/spec/openapi.ts';
import { loadTarget } from '../src/spec/parser.ts';
import { resolvePath, joinUrl } from '../src/utils/endpoint.ts';
import { withHttpServer } from './helpers.ts';

describe('spec parser', () => {
  it('merges path-level parameters and resolves $ref/allOf bodies', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'openpen-spec-'));
    const specPath = join(dir, 'openapi.json');
    writeFileSync(specPath, JSON.stringify({
      openapi: '3.0.3',
      paths: {
        '/echo': {
          parameters: [{ name: 'q', in: 'query', schema: { type: 'string' } }],
          get: { responses: { 200: { description: 'ok' } } },
          post: {
            requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/EchoBody' } } } },
            responses: { 200: { description: 'ok' } },
          },
        },
        '/combo': {
          post: {
            requestBody: {
              content: {
                'application/json': {
                  schema: { allOf: [{ type: 'object', properties: { a: { type: 'string' } } }] },
                },
              },
            },
            responses: { 200: { description: 'ok' } },
          },
        },
      },
      components: { schemas: { EchoBody: { type: 'object', properties: { message: { type: 'string' } } } } },
    }));

    const endpoints = await parseOpenApiSpec(specPath);
    const getEcho = endpoints.find(e => e.path === '/echo' && e.method === 'GET');
    const postEcho = endpoints.find(e => e.path === '/echo' && e.method === 'POST');
    const combo = endpoints.find(e => e.path === '/combo');
    assert.deepEqual(getEcho?.parameters.map(p => p.name), ['q']);
    assert.equal(postEcho?.requestBody?.fields.message.type, 'string');
    assert.equal(combo?.requestBody?.fields.a.type, 'string');
  });

  it('parses YAML specs that start with --- even without a .yaml suffix', async () => {
    await withHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/yaml' });
      res.end('---\nopenapi: 3.0.0\npaths:\n  /from-yaml:\n    get:\n      responses:\n        "200":\n          description: ok\n');
    }, async (base) => {
      const endpoints = await parseOpenApiSpec(`${base}/spec`);
      assert.equal(endpoints[0]?.path, '/from-yaml');
    });
  });

  it('normalizes base URLs and manual paths', async () => {
    const target = await loadTarget('http://127.0.0.1:9///', { paths: ['echo'] });
    assert.equal(target.baseUrl, 'http://127.0.0.1:9');
    assert.equal(target.endpoints[0].path, '/echo');
    assert.equal(joinUrl(target.baseUrl, target.endpoints[0].path), 'http://127.0.0.1:9/echo');
    assert.equal(resolvePath('/users/{user-id}', [], { 'user-id': 'abc' }), '/users/abc');
  });
});
