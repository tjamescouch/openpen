import http from 'node:http';
import { AddressInfo } from 'node:net';
import { WebSocketServer } from 'ws';

export async function withHttpServer(
  handler: http.RequestListener,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const server = http.createServer(handler);
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()));
  }
}

export async function readBody(req: http.IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks).toString('utf8');
}

export async function withWsServer(
  onConnection: (socket: import('ws').WebSocket) => void,
  fn: (url: string) => Promise<void>,
): Promise<void> {
  const wss = new WebSocketServer({ host: '127.0.0.1', port: 0 });
  await new Promise<void>(resolve => wss.on('listening', resolve));
  wss.on('connection', onConnection);
  const { port } = wss.address() as AddressInfo;
  try {
    await fn(`ws://127.0.0.1:${port}`);
  } finally {
    await new Promise<void>((resolve, reject) => wss.close(err => err ? reject(err) : resolve()));
  }
}

export const scanConfig = {
  depth: 'shallow' as const,
  checks: [] as string[],
  excludeChecks: [] as string[],
  timeout: 3000,
  concurrency: 4,
  rateLimit: 50,
  verbose: false,
  noColor: true,
};
