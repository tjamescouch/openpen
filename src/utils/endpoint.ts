/**
 * Endpoint URL helpers: path templates, defaults, and joining
 */

import type { Endpoint, Parameter, ScanTarget } from '../types.js';

const PATH_PARAM = /\{([^}]+)\}/g;

export function extractPathParamNames(path: string): string[] {
  return [...path.matchAll(PATH_PARAM)].map(m => m[1]);
}

export function defaultParamValue(param: Pick<Parameter, 'name' | 'type' | 'example'>): string {
  if (param.example !== undefined && param.example !== '') return String(param.example);
  if (/id$/i.test(param.name) || /^(id|user|account|profile)$/i.test(param.name)) return '1';
  switch (param.type) {
    case 'integer':
    case 'number':
      return '1';
    case 'boolean':
      return 'true';
    default:
      return '1';
  }
}

export function resolvePath(path: string, parameters: Parameter[] = [], overrides: Record<string, string> = {}): string {
  return path.replace(PATH_PARAM, (_, name: string) => {
    if (overrides[name] !== undefined) return encodeURIComponent(overrides[name]);
    const param = parameters.find(p => p.name === name);
    const value = param ? defaultParamValue(param) : '1';
    return encodeURIComponent(value);
  });
}

export function joinUrl(baseUrl: string, path: string): string {
  const base = baseUrl.replace(/\/+$/, '');
  const suffix = path.startsWith('/') ? path : `/${path}`;
  return `${base}${suffix}`;
}

export function endpointUrl(
  target: ScanTarget,
  endpoint: Endpoint,
  overrides: Record<string, string> = {},
): string {
  return joinUrl(target.baseUrl, resolvePath(endpoint.path, endpoint.parameters, overrides));
}

export function pathParameters(endpoint: Endpoint): Parameter[] {
  const fromSpec = endpoint.parameters.filter(p => p.in === 'path');
  const names = new Set(fromSpec.map(p => p.name));
  for (const name of extractPathParamNames(endpoint.path)) {
    if (!names.has(name)) {
      fromSpec.push({
        name,
        in: 'path',
        type: 'string',
        required: true,
      });
    }
  }
  return fromSpec;
}
