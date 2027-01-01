/**
 * Broken Access Control / IDOR Check (A01:2021)
 */

import { BaseCheck, type CheckResult } from './base.js';
import type { ScanTarget, ScanConfig, Finding } from '../types.js';
import { sendRequest } from '../utils/http.js';
import { endpointUrl, joinUrl, pathParameters, resolvePath } from '../utils/endpoint.js';

const IDOR_TEST_IDS = ['1', '2', '0', '999999', '-1', 'admin', 'test'];

export class BrokenAccessControlCheck extends BaseCheck {
  id = 'bac';
  name = 'Broken Access Control';
  description = 'Test for IDOR and horizontal privilege escalation';
  owaspCategory = 'A01:2021 Access Control';

  async run(target: ScanTarget, config: ScanConfig): Promise<CheckResult> {
    const findings: Finding[] = [];
    let requestCount = 0;

    // Find endpoints with path parameters that look like IDs
    const idEndpoints = target.endpoints.filter(ep =>
      ep.path.includes('{') ||
      ep.parameters.some(p => p.in === 'path' && /id|user|account|profile/i.test(p.name))
    );

    const testIds = config.depth === 'shallow' ? IDOR_TEST_IDS.slice(0, 3) : IDOR_TEST_IDS;
    const hasAuth = Boolean(target.auth && Object.keys(target.auth.headers).length > 0);

    for (const ep of idEndpoints) {
      const pathParams = pathParameters(ep);

      for (const param of pathParams) {
        const unauthSuccessfulIds: string[] = [];

        for (const testId of testIds) {
          const path = resolvePath(ep.path, ep.parameters, { [param.name]: testId });
          const url = joinUrl(target.baseUrl, path);

          try {
            await sendRequest({
              url,
              method: ep.method,
              headers: target.globalHeaders,
              timeout: config.timeout,
            });
            requestCount++;

            if (hasAuth) {
              const unauth = await sendRequest({
                url,
                method: ep.method,
                headers: {},
                timeout: config.timeout,
              });
              requestCount++;
              if (unauth.response.statusCode >= 200 && unauth.response.statusCode < 300) {
                unauthSuccessfulIds.push(testId);
              }
            }
          } catch {
            // skip
          }
        }

        // Multiple IDs succeeding is only meaningful as broken access control
        // when unauthenticated callers can read more than one object.
        const evidenceIds = hasAuth ? unauthSuccessfulIds : [];
        if (evidenceIds.length > 1) {
          findings.push({
            id: `bac-idor-${ep.method}-${ep.path}-${param.name}`,
            checkId: this.id,
            checkName: this.name,
            severity: 'high',
            endpoint: joinUrl(target.baseUrl, ep.path),
            method: ep.method,
            parameter: param.name,
            evidence: `Multiple IDs returned 2xx without authentication: ${evidenceIds.join(', ')}`,
            description: `Endpoint ${ep.method} ${ep.path} returns successful unauthenticated responses for multiple ID values in "${param.name}". This may indicate missing authorization checks (IDOR).`,
            remediation: 'Implement proper authorization checks. Verify the authenticated user has access to the requested resource.',
            owaspCategory: this.owaspCategory,
          });
        }
      }
    }

    // Test unexpected HTTP methods on GET endpoints
    for (const ep of target.endpoints.filter(e => e.method === 'GET').slice(0, 5)) {
      const url = endpointUrl(target, ep);
      try {
        const res = await sendRequest({
          url,
          method: 'DELETE',
          headers: target.globalHeaders,
          timeout: config.timeout,
        });
        requestCount++;

        if (res.response.statusCode < 400) {
          findings.push({
            id: `bac-method-${ep.path}`,
            checkId: this.id,
            checkName: this.name,
            severity: 'medium',
            endpoint: url,
            method: 'DELETE',
            evidence: `DELETE method returned ${res.response.statusCode} on GET-only endpoint`,
            description: `Endpoint ${ep.path} accepts DELETE requests that should only allow GET.`,
            remediation: 'Restrict HTTP methods to only those that are intended. Return 405 Method Not Allowed for others.',
            owaspCategory: this.owaspCategory,
            request: res.request,
            response: res.response,
          });
        }
      } catch {
        // skip
      }
    }

    return { findings, requestCount };
  }
}
