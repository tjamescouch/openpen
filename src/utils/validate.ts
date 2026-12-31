/**
 * CLI numeric and enum validation
 */

import type { Depth } from '../types.js';

export function parsePositiveInt(value: string, name: string): number {
  if (!/^[0-9]+$/.test(value.trim())) {
    throw new Error(`${name} must be a positive integer, got "${value}"`);
  }
  const parsed = Number.parseInt(value, 10);
  if (!Number.isInteger(parsed) || parsed < 1) {
    throw new Error(`${name} must be a positive integer, got "${value}"`);
  }
  return parsed;
}

export function parseDepth(value: string): Depth {
  if (value === 'shallow' || value === 'normal' || value === 'deep') return value;
  throw new Error(`depth must be shallow, normal, or deep, got "${value}"`);
}

export function parseFormat(value: string): 'terminal' | 'json' {
  if (value === 'terminal' || value === 'json') return value;
  throw new Error(`format must be terminal or json, got "${value}"`);
}

export function splitCsv(value?: string): string[] {
  if (!value) return [];
  return value.split(',').map(s => s.trim()).filter(Boolean);
}
