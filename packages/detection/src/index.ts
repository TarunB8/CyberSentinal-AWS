import type { DetectionFinding, NormalizedSecurityEvent, Severity } from '@frostwatch/schema';

export interface DetectionRule {
  ruleId: string;
  version: string;
  name: string;
  description: string;
  category: string;
  defaultSeverity: Severity;
  enabled: boolean;
  windowMinutes: number;
  threshold: number | null;
}

export const detectionRules: DetectionRule[] = [
  { ruleId: 'FW-AUTH-001', version: '1.0.0', name: 'Authentication failure burst', description: 'Repeated failures against the same account and asset within a short window.', category: 'Authentication', defaultSeverity: 'Medium', enabled: true, windowMinutes: 5, threshold: 5 },
  { ruleId: 'FW-AUTH-002', version: '1.0.0', name: 'Password spray pattern', description: 'A source targets multiple accounts with authentication failures.', category: 'Authentication', defaultSeverity: 'High', enabled: true, windowMinutes: 10, threshold: 3 },
  { ruleId: 'FW-AUTH-003', version: '1.0.0', name: 'Failure followed by success', description: 'A success follows a repeated failure burst for the same account and asset.', category: 'Authentication', defaultSeverity: 'High', enabled: true, windowMinutes: 10, threshold: 5 },
  { ruleId: 'FW-WEB-001', version: '1.0.0', name: 'Administrative endpoint access', description: 'Access to an administrative path requires review when paired with other signals.', category: 'Web', defaultSeverity: 'Low', enabled: true, windowMinutes: 15, threshold: 1 },
  { ruleId: 'FW-WEB-002', version: '1.0.0', name: 'Web error burst', description: 'Repeated 401/403/404 responses from the same source or asset.', category: 'Web', defaultSeverity: 'Medium', enabled: true, windowMinutes: 5, threshold: 8 },
  { ruleId: 'FW-WEB-003', version: '1.0.0', name: 'Injection or traversal indicator', description: 'A request contains a bounded, recognizable attack test pattern.', category: 'Web', defaultSeverity: 'High', enabled: true, windowMinutes: 1, threshold: 1 },
  { ruleId: 'FW-WEB-004', version: '1.0.0', name: 'Suspicious automated user-agent', description: 'A request advertises a known scanner or scripting client.', category: 'Web', defaultSeverity: 'Low', enabled: true, windowMinutes: 15, threshold: 1 },
  { ruleId: 'FW-PRIV-001', version: '1.0.0', name: 'Privileged activity after authentication burst', description: 'An administrative action follows repeated failures or a suspicious login.', category: 'Privileged', defaultSeverity: 'High', enabled: true, windowMinutes: 15, threshold: 1 },
];

const severityWeight: Record<Severity, number> = { Informational: 5, Low: 20, Medium: 45, High: 70, Critical: 90 };

function timeOf(event: NormalizedSecurityEvent): number | null {
  return event.eventTimestamp ? Date.parse(event.eventTimestamp) : null;
}

function withinWindow(events: NormalizedSecurityEvent[], minutes: number): NormalizedSecurityEvent[][] {
  const sorted = events.filter((event) => timeOf(event) !== null).sort((a, b) => (timeOf(a)! - timeOf(b)!));
  const groups: NormalizedSecurityEvent[][] = [];
  for (let index = 0; index < sorted.length; index += 1) {
    const start = timeOf(sorted[index])!;
    const group = sorted.filter((event) => {
      const time = timeOf(event)!;
      return time >= start && time <= start + minutes * 60_000;
    });
    groups.push(group);
  }
  return groups;
}

function finding(rule: DetectionRule, events: NormalizedSecurityEvent[], explanation: string, benignExplanation: string, steps: string[], overrides: Partial<DetectionFinding> = {}): DetectionFinding {
  const sorted = [...events].sort((a, b) => {
    if (!a.eventTimestamp && !b.eventTimestamp) return a.lineNumber - b.lineNumber;
    if (!a.eventTimestamp) return 1;
    if (!b.eventTimestamp) return -1;
    return Date.parse(a.eventTimestamp) - Date.parse(b.eventTimestamp);
  });
  const timestamped = sorted.filter((event) => event.eventTimestamp);
  const values = sorted.flatMap((event) => [event.sourceIp, event.username, event.monitoredAsset]).filter(Boolean) as string[];
  const severity = overrides.severity ?? rule.defaultSeverity;
  const eventIds = sorted.map((event) => event.eventId);
  return {
    findingId: `${rule.ruleId}-${eventIds.slice(0, 3).join('-')}`,
    analysisId: sorted[0]?.analysisId ?? 'local-analysis', ruleId: rule.ruleId, ruleVersion: rule.version, title: rule.name,
    severity, riskContribution: overrides.riskContribution ?? Math.min(100, severityWeight[severity] + Math.min(25, events.length)),
    confidence: overrides.confidence ?? Math.min(0.98, 0.6 + Math.min(0.3, events.length / 50)), explanation, benignExplanation, recommendedSteps: steps,
    matchedEventIds: eventIds, evidence: sorted.map((event) => event.sanitizedEvidence).slice(0, 6),
    firstObserved: timestamped[0]?.eventTimestamp ?? null, lastObserved: timestamped.at(-1)?.eventTimestamp ?? null, windowMinutes: rule.windowMinutes,
    observedValue: overrides.observedValue ?? events.length, threshold: overrides.threshold ?? rule.threshold,
    affectedAsset: overrides.affectedAsset ?? sorted.find((event) => event.monitoredAsset)?.monitoredAsset ?? null,
    affectedAccount: overrides.affectedAccount ?? sorted.find((event) => event.username)?.username ?? null,
    mitreAttackRefs: overrides.mitreAttackRefs ?? [],
  };
}

function uniqueFindings(findings: DetectionFinding[]): DetectionFinding[] {
  const keys = new Set<string>();
  return findings.filter((item) => {
    const key = `${item.ruleId}:${item.affectedAccount ?? ''}:${item.affectedAsset ?? ''}:${item.firstObserved ?? ''}`;
    if (keys.has(key)) return false;
    keys.add(key); return true;
  });
}

function failedAuth(event: NormalizedSecurityEvent): boolean { return event.authenticationOutcome === 'failure'; }
function successfulAuth(event: NormalizedSecurityEvent): boolean { return event.authenticationOutcome === 'success'; }

export function runDetections(events: NormalizedSecurityEvent[], rules = detectionRules): DetectionFinding[] {
  const active = new Map(rules.filter((rule) => rule.enabled).map((rule) => [rule.ruleId, rule]));
  const findings: DetectionFinding[] = [];
  const auth = events.filter((event) => event.eventCategory === 'authentication');
  const authGroups = new Map<string, NormalizedSecurityEvent[]>();
  for (const event of auth) {
    const key = `${event.sourceIp ?? 'unknown'}|${event.username ?? 'unknown'}|${event.monitoredAsset ?? 'unknown'}`;
    authGroups.set(key, [...(authGroups.get(key) ?? []), event]);
  }
  for (const group of authGroups.values()) {
    const failures = group.filter(failedAuth);
    const failureBurstRule = active.get('FW-AUTH-001');
    if (failureBurstRule) {
      for (const burst of withinWindow(failures, failureBurstRule.windowMinutes)) {
        if (burst.length >= (failureBurstRule.threshold ?? 5)) {
          findings.push(finding(failureBurstRule, burst, `${burst.length} failed authentication attempts were observed for ${burst[0].username ?? 'an unknown account'} from ${burst[0].sourceIp ?? 'an unknown source'} within five minutes.`, 'A user could have mistyped credentials or a health check may be misconfigured; validate account ownership and expected automation.', ['Review the targeted account and source context.', 'Check whether the source belongs to a trusted proxy or corporate NAT.', 'Compare the burst with the winter traffic baseline.'], { mitreAttackRefs: ['T1110'] }));
          break;
        }
      }
    }
    const accounts = new Set(failures.map((event) => event.username).filter(Boolean));
    const sprayRule = active.get('FW-AUTH-002');
    if (sprayRule && accounts.size >= (sprayRule.threshold ?? 3)) {
      findings.push(finding(sprayRule, failures, `The same source targeted ${accounts.size} distinct accounts with failed authentication attempts.`, 'Shared NAT, a test harness or an identity provider retry loop can look similar; verify the source owner before escalation.', ['Review the account set and source network.', 'Check whether failures cluster around one application or host.', 'Inspect any subsequent successful authentication.'], { mitreAttackRefs: ['T1110.003'], observedValue: accounts.size }));
    }
    const successes = group.filter(successfulAuth);
    const successRule = active.get('FW-AUTH-003');
    for (const success of successes) {
      if (!successRule) break;
      const successTime = timeOf(success); if (successTime === null) continue;
      const related = failures.filter((event) => {
        const eventTime = timeOf(event); return eventTime !== null && eventTime <= successTime && eventTime >= successTime - 10 * 60_000;
      });
      if (related.length >= (successRule.threshold ?? 5)) {
        findings.push(finding(successRule, [...related, success], `A successful authentication followed ${related.length} failures for the same account and asset within ten minutes.`, 'A legitimate user may have recovered from a password-entry error; confirm MFA, source ownership and session context.', ['Validate the successful session and MFA evidence.', 'Review the successful session and MFA evidence.', 'Rotate credentials only after human confirmation of compromise.'], { severity: 'High', riskContribution: 78, confidence: 0.9, mitreAttackRefs: ['T1110', 'T1078'] }));
      }
    }
  }

  const web = events.filter((event) => event.eventCategory === 'web');
  for (const event of web) {
    const path = event.requestPath ?? '';
    const adminRule = active.get('FW-WEB-001');
    if (adminRule && /(?:^|\/)(?:admin|wp-admin|login|manage)(?:\/|$)/i.test(path)) {
      findings.push(finding(adminRule, [event], `Administrative endpoint ${path} was accessed and should be reviewed alongside authentication and ownership context.`, 'Administrators and monitoring tools routinely access management paths; path access alone is not evidence of an attack.', ['Link the request to an authenticated account if available.', 'Review response code, user agent and nearby requests.', 'Confirm the endpoint is expected for the monitored asset.'], { confidence: 0.72, mitreAttackRefs: ['T1190'] }));
    }
    const injectionRule = active.get('FW-WEB-003');
    if (injectionRule && /(?:\.\.|union\s+select|<script|%2e%2e|etc\/passwd|select%20)/i.test(`${path} ${event.sanitizedEvidence}`)) {
      findings.push(finding(injectionRule, [event], `The request contains a bounded injection or traversal indicator in the path or evidence.`, 'Security scanners and blocked test probes can produce the same pattern; confirm the response and whether the request reached an application handler.', ['Inspect the sanitized request and response code.', 'Confirm whether the application blocked or normalized the input.', 'Review adjacent requests from the same source.'], { severity: 'High', riskContribution: 82, confidence: 0.86, mitreAttackRefs: ['T1190'] }));
    }
    const userAgentRule = active.get('FW-WEB-004');
    if (userAgentRule && /(?:sqlmap|nikto|nmap|masscan|curl\/|python-requests|go-http-client)/i.test(event.userAgent ?? '')) {
      findings.push(finding(userAgentRule, [event], `The user agent resembles an automated scanner or scripting client.`, 'Legitimate uptime checks and API clients can use scripting user agents; validate ownership and request purpose.', ['Compare request volume and response codes.', 'Check whether the source is an approved scanner.', 'Correlate with authentication and admin-path activity.'], { confidence: 0.79, mitreAttackRefs: ['T1595'] }));
    }
  }
  const sourceGroups = new Map<string, NormalizedSecurityEvent[]>();
  for (const event of web.filter((item) => item.sourceIp)) sourceGroups.set(event.sourceIp!, [...(sourceGroups.get(event.sourceIp!) ?? []), event]);
  for (const group of sourceGroups.values()) {
    const errorEvents = group.filter((event) => [401, 403, 404].includes(event.httpStatusCode ?? 0));
    const webErrorRule = active.get('FW-WEB-002');
    if (webErrorRule) {
      for (const burst of withinWindow(errorEvents, webErrorRule.windowMinutes)) {
        if (burst.length >= (webErrorRule.threshold ?? 8)) {
          findings.push(finding(webErrorRule, burst, `${burst.length} HTTP 401/403/404 responses came from the same source inside a five-minute window.`, 'Broken links, a client-side route mismatch or a legitimate crawler can create error bursts; inspect paths and user agent.', ['Review the response-code distribution and paths.', 'Compare the source with known crawlers or monitoring.', 'Look for a change in volume beyond the winter baseline.'], { mitreAttackRefs: ['T1595'] }));
          break;
        }
      }
    }
  }
  const privilegedRule = active.get('FW-PRIV-001');
  if (privilegedRule) {
    for (const event of events.filter((item) => item.eventCategory === 'privileged')) {
      const eventTime = timeOf(event);
      const relatedFailures = eventTime === null ? [] : events.filter((candidate) => candidate.authenticationOutcome === 'failure' && ((event.sourceIp && candidate.sourceIp === event.sourceIp) || (!event.sourceIp && event.username && candidate.username === event.username)) && timeOf(candidate) !== null && timeOf(candidate)! <= eventTime && timeOf(candidate)! >= eventTime - privilegedRule.windowMinutes * 60_000);
      if (relatedFailures.length >= 3) {
        findings.push(finding(privilegedRule, [...relatedFailures, event], `Privileged activity followed ${relatedFailures.length} failed authentication attempts from the same source within ${privilegedRule.windowMinutes} minutes.`, 'Administrative automation or a shared operator workstation can create this sequence; validate the account and change context.', ['Confirm the privileged command and account owner.', 'Review the successful session, MFA and source network.', 'Escalate only after correlating the command with an approved change.'], { severity: 'High', riskContribution: 76, confidence: 0.84, mitreAttackRefs: ['T1078', 'T1548'] }));
      }
    }
  }
  return uniqueFindings(findings);
}

export function calculateRisk(findings: DetectionFinding[]): number {
  if (!findings.length) return 0;
  const weighted = findings.reduce((total, item) => total + item.riskContribution * item.confidence, 0);
  return Math.round(Math.min(100, weighted / Math.max(1, Math.sqrt(findings.length))));
}

export function analyzeBaseline(events: NormalizedSecurityEvent[]): { available: boolean; sampleSize: number; message: string; anomalyEventIds: string[] } {
  const buckets = new Map<string, number>();
  for (const event of events.filter((item) => item.eventTimestamp)) {
    const time = new Date(event.eventTimestamp!);
    time.setUTCSeconds(0, 0); time.setUTCMinutes(Math.floor(time.getUTCMinutes() / 5) * 5);
    const key = time.toISOString(); buckets.set(key, (buckets.get(key) ?? 0) + 1);
  }
  const values = [...buckets.values()].sort((a, b) => a - b);
  if (values.length < 6) return { available: false, sampleSize: values.length, message: 'Baseline unavailable: fewer than six five-minute observations.', anomalyEventIds: [] };
  const median = values[Math.floor(values.length / 2)];
  const deviations = values.map((value) => Math.abs(value - median)).sort((a, b) => a - b);
  const mad = deviations[Math.floor(deviations.length / 2)] || 1;
  const anomalyBuckets = new Set([...buckets.entries()].filter(([, value]) => value > median + Math.max(3, mad * 4)).map(([key]) => key));
  const anomalyEventIds = events.filter((event) => event.eventTimestamp && anomalyBuckets.has(new Date(new Date(event.eventTimestamp).setUTCMinutes(Math.floor(new Date(event.eventTimestamp).getUTCMinutes() / 5) * 5, 0, 0)).toISOString())).map((event) => event.eventId);
  return { available: true, sampleSize: values.length, message: `Robust five-minute baseline available from ${values.length} observations (median ${median}, MAD ${mad}).`, anomalyEventIds };
}
