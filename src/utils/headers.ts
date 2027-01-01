/**
 * Case-insensitive header helpers and credential redaction
 */

const SENSITIVE_HEADER = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token)$/i;

export function getHeader(headers: Record<string, string>, name: string): string | undefined {
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === target) return value;
  }
  return undefined;
}

export function setHeader(headers: Record<string, string>, name: string, value: string): void {
  const target = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === target) {
      headers[key] = value;
      return;
    }
  }
  headers[name] = value;
}

export function deleteHeader(headers: Record<string, string>, name: string): void {
  const target = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === target) delete headers[key];
  }
}

export function hasHeader(headers: Record<string, string>, name: string): boolean {
  return getHeader(headers, name) !== undefined;
}

export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  const redacted: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    redacted[key] = SENSITIVE_HEADER.test(key) ? '[REDACTED]' : value;
  }
  return redacted;
}

export function invalidateAuthHeaders(headers: Record<string, string>): Record<string, string> {
  const next = { ...headers };
  for (const key of Object.keys(next)) {
    if (SENSITIVE_HEADER.test(key) || /auth|token|api[-_]?key/i.test(key)) {
      next[key] = key.toLowerCase() === 'authorization' || key.toLowerCase() === 'proxy-authorization'
        ? 'Bearer invalid_token_12345'
        : 'invalid_token_12345';
    }
  }
  return next;
}
