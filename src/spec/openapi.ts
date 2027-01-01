/**
 * OpenAPI 3.x / Swagger 2.x parser
 */

import { readFileSync } from 'fs';
import type { Endpoint, HttpMethod, Parameter, RequestBodySchema, FieldSchema } from '../types.js';

export async function parseOpenApiSpec(specPath: string): Promise<Endpoint[]> {
  let raw: string;

  if (specPath.startsWith('http://') || specPath.startsWith('https://')) {
    const res = await fetch(specPath, { signal: AbortSignal.timeout(10000) });
    if (!res.ok) throw new Error(`Failed to fetch spec: ${res.status}`);
    raw = await res.text();
  } else {
    raw = readFileSync(specPath, 'utf-8');
  }

  const doc = await parseSpecDocument(raw, specPath);

  if (doc.openapi && String(doc.openapi).startsWith('3')) {
    return parseOpenApi3(doc);
  } else if (doc.swagger && String(doc.swagger).startsWith('2')) {
    return parseSwagger2(doc);
  }

  throw new Error('Unrecognized spec format. Expected OpenAPI 3.x or Swagger 2.x.');
}

async function parseSpecDocument(raw: string, specPath: string): Promise<any> {
  const trimmed = raw.trimStart();
  const looksJson = trimmed.startsWith('{') || trimmed.startsWith('[');
  const looksYamlPath = specPath.endsWith('.yaml') || specPath.endsWith('.yml');

  if (looksJson && !looksYamlPath) {
    return JSON.parse(raw);
  }

  const yaml = await import('yaml');
  try {
    return yaml.parse(raw);
  } catch (yamlError) {
    if (looksJson) return JSON.parse(raw);
    throw yamlError;
  }
}

function parseOpenApi3(doc: any): Endpoint[] {
  const endpoints: Endpoint[] = [];
  const paths = doc.paths || {};

  for (const [path, pathItem] of Object.entries(paths) as [string, any][]) {
    const pathParams = resolveParameterList(pathItem?.parameters || [], doc);

    for (const [method, op] of Object.entries(pathItem || {}) as [string, any][]) {
      if (!isHttpMethod(method) || !op || typeof op !== 'object') continue;

      const parameters = mergeParameters(
        pathParams,
        resolveParameterList(op.parameters || [], doc),
      );
      const requestBody = extractRequestBody3(op.requestBody, doc);

      endpoints.push({
        path,
        method: method.toUpperCase() as HttpMethod,
        parameters,
        requestBody,
        description: op.summary || op.description,
      });
    }
  }

  return endpoints;
}

function parseSwagger2(doc: any): Endpoint[] {
  const endpoints: Endpoint[] = [];
  const paths = doc.paths || {};

  for (const [path, pathItem] of Object.entries(paths) as [string, any][]) {
    const pathParams = resolveParameterList(pathItem?.parameters || [], doc);

    for (const [method, op] of Object.entries(pathItem || {}) as [string, any][]) {
      if (!isHttpMethod(method) || !op || typeof op !== 'object') continue;

      const allParams = mergeParameters(
        pathParams,
        resolveParameterList(op.parameters || [], doc),
      );
      const bodyParam = allParams.find((p: any) => p.in === 'body');
      const otherParams = allParams.filter((p: any) => p.in !== 'body');

      const parameters = extractParameters(otherParams);
      const requestBody = bodyParam ? extractSwagger2Body(bodyParam, doc) : undefined;

      endpoints.push({
        path,
        method: method.toUpperCase() as HttpMethod,
        parameters,
        requestBody,
        description: op.summary || op.description,
      });
    }
  }

  return endpoints;
}

function resolveParameterList(params: any[], doc: any): any[] {
  return params.map(p => resolveRef(p, doc)).filter(Boolean);
}

function mergeParameters(pathParams: any[], opParams: any[]): any[] {
  const merged = [...pathParams];
  for (const param of opParams) {
    const idx = merged.findIndex(p => p.name === param.name && p.in === param.in);
    if (idx >= 0) merged[idx] = param;
    else merged.push(param);
  }
  return merged;
}

function extractParameters(params: any[]): Parameter[] {
  return params
    .filter(p => p && p.in && p.in !== 'body')
    .map(p => ({
      name: p.name,
      in: p.in as Parameter['in'],
      type: p.schema?.type || p.type || 'string',
      required: p.required || p.in === 'path' || false,
      example: p.example || p.schema?.example,
    }));
}

function extractRequestBody3(body: any, doc: any): RequestBodySchema | undefined {
  const resolved = resolveRef(body, doc);
  if (!resolved?.content) return undefined;

  const jsonContent = resolved.content['application/json'];
  if (!jsonContent?.schema) return undefined;

  return {
    contentType: 'application/json',
    fields: extractSchemaFields(jsonContent.schema, doc),
  };
}

function extractSwagger2Body(param: any, doc: any): RequestBodySchema | undefined {
  if (!param.schema) return undefined;
  return {
    contentType: 'application/json',
    fields: extractSchemaFields(param.schema, doc),
  };
}

function extractSchemaFields(schema: any, doc: any, seen: Set<string> = new Set()): Record<string, FieldSchema> {
  const resolved = resolveSchema(schema, doc, seen);
  const fields: Record<string, FieldSchema> = {};
  const props = resolved.properties || {};
  const required = new Set(resolved.required || []);

  for (const [name, prop] of Object.entries(props) as [string, any][]) {
    const resolvedProp = resolveSchema(prop, doc, seen);
    fields[name] = {
      type: resolvedProp.type || 'string',
      required: required.has(name),
      example: resolvedProp.example,
    };
  }

  return fields;
}

function resolveSchema(schema: any, doc: any, seen: Set<string>): any {
  if (!schema || typeof schema !== 'object') return {};

  if (schema.$ref) {
    if (seen.has(schema.$ref)) return {};
    seen.add(schema.$ref);
    const resolved = resolveRef(schema, doc);
    return resolveSchema(resolved, doc, seen);
  }

  if (Array.isArray(schema.allOf)) {
    const merged: any = { type: 'object', properties: {}, required: [] };
    for (const part of schema.allOf) {
      const resolved = resolveSchema(part, doc, seen);
      Object.assign(merged.properties, resolved.properties || {});
      if (Array.isArray(resolved.required)) merged.required.push(...resolved.required);
      if (resolved.example !== undefined) merged.example = resolved.example;
    }
    return merged;
  }

  if (Array.isArray(schema.oneOf) && schema.oneOf.length > 0) {
    return resolveSchema(schema.oneOf[0], doc, seen);
  }

  if (Array.isArray(schema.anyOf) && schema.anyOf.length > 0) {
    return resolveSchema(schema.anyOf[0], doc, seen);
  }

  return schema;
}

function resolveRef(node: any, doc: any): any {
  if (!node || typeof node !== 'object' || !node.$ref || typeof node.$ref !== 'string') {
    return node;
  }
  if (!node.$ref.startsWith('#/')) return node;

  const parts = node.$ref.slice(2).split('/').map(decodeRefToken);
  let current: any = doc;
  for (const part of parts) {
    if (current == null) return node;
    current = current[part];
  }
  return current ?? node;
}

function decodeRefToken(token: string): string {
  return token.replace(/~1/g, '/').replace(/~0/g, '~');
}

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'options', 'head']);
function isHttpMethod(m: string): boolean {
  return HTTP_METHODS.has(m.toLowerCase());
}
