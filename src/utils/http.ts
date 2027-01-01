/**
 * Low-level HTTP helpers wrapping native fetch
 */

import type { RequestSummary, ResponseSummary } from '../types.js';
import { verbose } from './logger.js';
import { getHeader, redactHeaders } from './headers.js';

export const USER_AGENT = 'openpen/0.2.0';
export const BODY_SNIPPET_LIMIT = 500;
export const BODY_ANALYSIS_LIMIT = 1_000_000;

export interface HttpRequestOptions {
  url: string;
  method: string;
  headers?: Record<string, string>;
  body?: string;
  timeout?: number;
  redirect?: RequestRedirect;
}

export interface HttpResponse {
  request: RequestSummary;
  response: ResponseSummary;
  rawHeaders: Headers;
  body: string;
}

export async function sendRequest(opts: HttpRequestOptions): Promise<HttpResponse> {
  const {
    url,
    method,
    headers = {},
    body,
    timeout = 10000,
    redirect = 'manual',
  } = opts;

  if (!Number.isInteger(timeout) || timeout < 1) {
    throw new Error(`timeout must be a positive integer, got ${timeout}`);
  }

  const reqHeaders: Record<string, string> = {
    'User-Agent': USER_AGENT,
    ...headers,
  };

  if (body && !getHeader(reqHeaders, 'content-type')) {
    reqHeaders['Content-Type'] = 'application/json';
  }

  verbose(`  -> ${method} ${url}`);

  const start = Date.now();
  const res = await fetch(url, {
    method,
    headers: reqHeaders,
    body: body || undefined,
    signal: AbortSignal.timeout(timeout),
    redirect,
  });

  const responseTime = Date.now() - start;
  const responseBody = await readBodyCapped(res, BODY_ANALYSIS_LIMIT);

  const responseHeaders: Record<string, string> = {};
  for (const [k, v] of res.headers) {
    responseHeaders[k] = v;
  }

  verbose(`  <- ${res.status} (${responseTime}ms, ${responseBody.length} bytes)`);

  return {
    request: {
      url,
      method,
      headers: redactHeaders(reqHeaders),
      body,
    },
    response: {
      statusCode: res.status,
      headers: responseHeaders,
      bodySnippet: responseBody.slice(0, BODY_SNIPPET_LIMIT),
      bodyLength: responseBody.length,
      responseTime,
    },
    rawHeaders: res.headers,
    body: responseBody,
  };
}

async function readBodyCapped(res: Response, maxBytes: number): Promise<string> {
  if (!res.body) return '';

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      const remaining = maxBytes - total;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        total = maxBytes;
        await reader.cancel();
        break;
      }

      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

/**
 * Simple concurrency limiter
 */
export class Semaphore {
  private queue: (() => void)[] = [];
  private active = 0;
  private max: number;

  constructor(max: number) {
    if (!Number.isInteger(max) || max < 1) {
      throw new Error(`concurrency must be a positive integer, got ${max}`);
    }
    this.max = max;
  }

  async acquire(): Promise<void> {
    if (this.active < this.max) {
      this.active++;
      return;
    }
    return new Promise(resolve => {
      this.queue.push(() => {
        this.active++;
        resolve();
      });
    });
  }

  release(): void {
    this.active--;
    const next = this.queue.shift();
    if (next) next();
  }
}

/**
 * Serialize request spacing so concurrent callers honor the rate limit.
 */
export class RateLimiter {
  private lastTime = 0;
  private minInterval: number;
  private chain: Promise<void> = Promise.resolve();

  constructor(maxPerSecond: number) {
    if (!Number.isFinite(maxPerSecond) || maxPerSecond < 1) {
      throw new Error(`rate limit must be a positive number, got ${maxPerSecond}`);
    }
    this.minInterval = 1000 / maxPerSecond;
  }

  async wait(): Promise<void> {
    let release!: () => void;
    const next = new Promise<void>(resolve => {
      release = resolve;
    });
    const previous = this.chain;
    this.chain = previous.then(() => next);

    await previous;
    try {
      const now = Date.now();
      const elapsed = now - this.lastTime;
      if (this.lastTime !== 0 && elapsed < this.minInterval) {
        await new Promise(r => setTimeout(r, this.minInterval - elapsed));
      }
      this.lastTime = Date.now();
    } finally {
      release();
    }
  }
}
