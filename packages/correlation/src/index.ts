import type { AnalysisSummary, DashboardData, DetectionFinding, Incident, IpProfile, NormalizedSecurityEvent, ParseReport, Severity } from '@frostwatch/schema';
import { highestSeverity, severityOrder } from '@frostwatch/schema';

const riskPriority = (severity: Severity): 'P1' | 'P2' | 'P3' | 'P4' => severity === 'Critical' ? 'P1' : severity === 'High' ? 'P2' : severity === 'Medium' ? 'P3' : 'P4';

function withinMinutes(a: NormalizedSecurityEvent, b: NormalizedSecurityEvent, minutes: number): boolean {
  if (!a.eventTimestamp || !b.eventTimestamp) return false;
  return Math.abs(Date.parse(a.eventTimestamp) - Date.parse(b.eventTimestamp)) <= minutes * 60_000;
}

export function correlateIncidents(events: NormalizedSecurityEvent[], findings: DetectionFinding[]): Incident[] {
  const groups: { findingIds: string[]; eventIds: Set<string>; anchor: DetectionFinding }[] = [];
  for (const current of findings) {
    const currentEvents = new Set(current.matchedEventIds);
    const currentAnchor = events.find((event) => current.matchedEventIds.includes(event.eventId));
    const existing = groups.find((group) => {
      const groupEvents = [...group.eventIds].map((id) => events.find((event) => event.eventId === id)).filter(Boolean) as NormalizedSecurityEvent[];
      return groupEvents.some((event) => currentAnchor && withinMinutes(event, currentAnchor, 15) && (
        (event.sourceIp && currentAnchor.sourceIp && event.sourceIp === currentAnchor.sourceIp) ||
        (event.username && currentAnchor.username && event.username === currentAnchor.username) ||
        (event.monitoredAsset && currentAnchor.monitoredAsset && event.monitoredAsset === currentAnchor.monitoredAsset)
      ));
    });
    if (existing) { existing.findingIds.push(current.findingId); current.matchedEventIds.forEach((id) => existing.eventIds.add(id)); }
    else groups.push({ findingIds: [current.findingId], eventIds: currentEvents, anchor: current });
  }
  return groups.map((group, index) => {
    const groupEvents = [...group.eventIds].map((id) => events.find((event) => event.eventId === id)).filter(Boolean) as NormalizedSecurityEvent[];
    const groupFindings = group.findingIds.map((id) => findings.find((finding) => finding.findingId === id)).filter(Boolean) as DetectionFinding[];
    const severity = highestSeverity(groupFindings.map((finding) => finding.severity));
    const first = groupEvents.filter((event) => event.eventTimestamp).sort((a, b) => Date.parse(a.eventTimestamp!) - Date.parse(b.eventTimestamp!))[0]?.eventTimestamp ?? null;
    const last = groupEvents.filter((event) => event.eventTimestamp).sort((a, b) => Date.parse(a.eventTimestamp!) - Date.parse(b.eventTimestamp!)).at(-1)?.eventTimestamp ?? null;
    const accounts = [...new Set(groupEvents.map((event) => event.username).filter(Boolean))] as string[];
    const hosts = [...new Set(groupEvents.map((event) => event.hostname).filter(Boolean))] as string[];
    const assets = [...new Set(groupEvents.map((event) => event.monitoredAsset).filter(Boolean))] as string[];
    const ips = [...new Set(groupEvents.map((event) => event.sourceIp).filter(Boolean))] as string[];
    const timeline = groupEvents.sort((a, b) => (a.eventTimestamp && b.eventTimestamp ? Date.parse(a.eventTimestamp) - Date.parse(b.eventTimestamp) : 0)).slice(0, 40).map((event) => ({ timestamp: event.eventTimestamp, label: event.eventAction, eventId: event.eventId }));
    const names = groupFindings.map((finding) => finding.title.toLowerCase()).join(', ');
    return {
      incidentId: `INC-${(groupFindings[0]?.analysisId ?? 'local-analysis').slice(-12)}-${String(index + 1).padStart(4, '0')}`, analysisId: groupFindings[0]?.analysisId ?? 'local-analysis',
      title: groupFindings.length > 1 ? `Correlated ${groupFindings.length} findings: ${groupFindings[0].title}` : groupFindings[0]?.title ?? 'Unclassified investigation',
      severity, priority: riskPriority(severity), status: 'New', confidence: Math.min(0.99, Math.max(...groupFindings.map((finding) => finding.confidence), 0.5)),
      riskScore: Math.min(100, Math.round(groupFindings.reduce((sum, finding) => sum + finding.riskContribution, 0) / Math.max(1, groupFindings.length) + groupFindings.length * 4)),
      firstObserved: first, lastObserved: last, affectedAccounts: accounts, affectedHosts: hosts, affectedAssets: assets, sourceIps: ips,
      findingIds: group.findingIds, eventIds: [...group.eventIds], explanation: `The evidence is connected by ${ips.length ? 'source IP' : accounts.length ? 'account' : 'asset'} and a 15-minute observation window. Findings include ${names}.`,
      timeline, analystNotes: [], activity: [{ timestamp: new Date().toISOString(), action: 'Incident grouped by deterministic correlation engine', actor: 'FrostWatch engine' }],
    } satisfies Incident;
  });
}

function classifyIp(ip: string): IpProfile['classification'] {
  if (!ip) return 'unknown';
  if (ip === '127.0.0.1' || ip === '::1') return 'loopback';
  if (/^10\.|^192\.168\.|^172\.(?:1[6-9]|2\d|3[01])\.|^fd[0-9a-f]{2}:/i.test(ip)) return 'private';
  if (/^(?:0\.|100\.64\.|169\.254\.|192\.0\.0\.|192\.0\.2\.|192\.88\.99\.|198\.18\.|198\.19\.|198\.51\.100\.|203\.0\.113\.|224\.|239\.)/.test(ip) || /^2001:db8:/i.test(ip)) return 'reserved';
  if (/^(?:\d{1,3}\.){3}\d{1,3}$|:/.test(ip)) return 'public';
  return 'invalid';
}

export function buildIpProfiles(events: NormalizedSecurityEvent[], findings: DetectionFinding[], incidents: Incident[]): IpProfile[] {
  const byIp = new Map<string, NormalizedSecurityEvent[]>();
  for (const event of events.filter((item) => item.sourceIp)) byIp.set(event.sourceIp!, [...(byIp.get(event.sourceIp!) ?? []), event]);
  return [...byIp.entries()].map(([ip, ipEvents]) => {
    const eventIds = new Set(ipEvents.map((event) => event.eventId));
    const relatedFindings = findings.filter((finding) => finding.matchedEventIds.some((id) => eventIds.has(id)));
    const relatedIncidents = incidents.filter((incident) => incident.sourceIps.includes(ip));
    const times = ipEvents.filter((event) => event.eventTimestamp).map((event) => event.eventTimestamp!).sort();
    const responseCodes: Record<string, number> = {};
    ipEvents.forEach((event) => { if (event.httpStatusCode) responseCodes[String(event.httpStatusCode)] = (responseCodes[String(event.httpStatusCode)] ?? 0) + 1; });
    return {
      ip, classification: classifyIp(ip), location: 'Location unavailable', enrichmentProvider: null, enrichedAt: null,
      riskScore: relatedFindings.length ? Math.min(100, Math.max(...relatedFindings.map((finding) => finding.riskContribution))) : 0,
      severity: highestSeverity(relatedFindings.map((finding) => finding.severity)), totalEvents: ipEvents.length, flaggedEvents: new Set(relatedFindings.flatMap((finding) => finding.matchedEventIds)).size,
      requests: ipEvents.filter((event) => event.eventCategory === 'web').length, failedAuth: ipEvents.filter((event) => event.authenticationOutcome === 'failure').length,
      successfulAuth: ipEvents.filter((event) => event.authenticationOutcome === 'success').length, targetedAccounts: [...new Set(ipEvents.map((event) => event.username).filter(Boolean))] as string[],
      affectedHosts: [...new Set(ipEvents.map((event) => event.hostname).filter(Boolean))] as string[], firstSeen: times[0] ?? null, lastSeen: times.at(-1) ?? null,
      requestPaths: [...new Set(ipEvents.map((event) => event.requestPath).filter(Boolean))] as string[], responseCodes, relatedIncidentIds: relatedIncidents.map((incident) => incident.incidentId),
      matchedRuleIds: [...new Set(relatedFindings.map((finding) => finding.ruleId))],
    } satisfies IpProfile;
  }).sort((a, b) => b.riskScore - a.riskScore || b.totalEvents - a.totalEvents);
}

export function summarize(events: NormalizedSecurityEvent[], findings: DetectionFinding[], incidents: Incident[], unsupportedRecords: number, baseline: { available: boolean; sampleSize: number; message: string }, metrics: { parseReports?: Pick<ParseReport, 'totalRecords' | 'malformedRecords' | 'unsupportedRecords'>[]; aggregate?: Partial<Pick<AnalysisSummary, 'totalIngestedRecords' | 'totalMalformedRecords' | 'eligibleRecords' | 'successfullyNormalizedRecords' | 'unsupportedRecords'>> } = {}): import('@frostwatch/schema').AnalysisSummary {
  const uniqueIps = new Set(events.map((event) => event.sourceIp).filter(Boolean));
  const flaggedEventIds = new Set(findings.flatMap((finding) => finding.matchedEventIds));
  const flaggedIps = new Set(events.filter((event) => flaggedEventIds.has(event.eventId)).map((event) => event.sourceIp).filter(Boolean));
  const totalIngestedRecords = metrics.aggregate?.totalIngestedRecords ?? metrics.parseReports?.reduce((total, report) => total + report.totalRecords, 0) ?? events.length + unsupportedRecords;
  const totalMalformedRecords = metrics.aggregate?.totalMalformedRecords ?? metrics.parseReports?.reduce((total, report) => total + report.malformedRecords, 0) ?? 0;
  const totalUnsupportedRecords = metrics.aggregate?.unsupportedRecords ?? metrics.parseReports?.reduce((total, report) => total + report.unsupportedRecords, 0) ?? unsupportedRecords;
  const eligibleRecords = metrics.aggregate?.eligibleRecords ?? Math.max(0, totalIngestedRecords - totalUnsupportedRecords);
  const successfullyNormalizedRecords = metrics.aggregate?.successfullyNormalizedRecords ?? Math.max(0, events.length - totalMalformedRecords);
  const incidentRisk = incidents.length ? incidents.reduce((sum, incident) => sum + incident.riskScore, 0) / incidents.length : 0;
  const timestamped = events.filter((event) => event.eventTimestamp).map((event) => event.eventTimestamp!).sort();
  const bucketCounts = (items: NormalizedSecurityEvent[]): Map<string, number> => {
    const buckets = new Map<string, number>();
    for (const event of items) {
      if (!event.eventTimestamp) continue;
      const date = new Date(event.eventTimestamp); date.setUTCMinutes(Math.floor(date.getUTCMinutes() / 5) * 5, 0, 0);
      const bucket = date.toISOString(); buckets.set(bucket, (buckets.get(bucket) ?? 0) + 1);
    }
    return buckets;
  };
  const requestBuckets = bucketCounts(events.filter((event) => event.eventCategory === 'web'));
  const authFailureBuckets = bucketCounts(events.filter((event) => event.authenticationOutcome === 'failure'));
  const peak = (buckets: Map<string, number>): { bucket: string; count: number } | null => [...buckets.entries()].sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]))[0] ? { bucket: [...buckets.entries()].sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]))[0][0], count: [...buckets.entries()].sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]))[0][1] } : null;
  const categoryDistribution: Record<string, number> = {};
  const severityDistribution: Record<Severity, number> = { Informational: 0, Low: 0, Medium: 0, High: 0, Critical: 0 };
  events.forEach((event) => { categoryDistribution[event.eventCategory] = (categoryDistribution[event.eventCategory] ?? 0) + 1; });
  findings.forEach((finding) => { severityDistribution[finding.severity] += 1; });
  return {
    totalIngestedRecords, normalizedRecords: events.length, unsupportedRecords: totalUnsupportedRecords, flaggedUniqueEvents: flaggedEventIds.size,
    totalUniqueSourceIps: uniqueIps.size, flaggedUniqueIps: flaggedIps.size, successfulAuthenticationAttempts: events.filter((event) => event.authenticationOutcome === 'success').length,
    failedAuthenticationAttempts: events.filter((event) => event.authenticationOutcome === 'failure').length, totalFindings: findings.length, correlatedIncidents: incidents.length,
    highAndCriticalIncidents: incidents.filter((incident) => severityOrder[incident.severity] >= severityOrder.High).length,
    parsingCoveragePercent: eligibleRecords ? Math.round((successfullyNormalizedRecords / eligibleRecords) * 1000) / 10 : null,
    suspiciousEventPercent: events.length ? Math.round((flaggedEventIds.size / events.length) * 1000) / 10 : null,
    suspiciousIpPercent: uniqueIps.size ? Math.round((flaggedIps.size / uniqueIps.size) * 1000) / 10 : null,
    overallRiskScore: Math.round(incidentRisk), baseline, totalMalformedRecords, eligibleRecords, successfullyNormalizedRecords,
    missingTimestampRecords: events.filter((event) => event.timestampQuality === 'missing').length,
    malformedTimestampRecords: events.filter((event) => event.timestampQuality === 'malformed').length,
    firstRecordedEvent: timestamped[0] ?? null, lastRecordedEvent: timestamped.at(-1) ?? null,
    observationDurationSeconds: timestamped.length > 1 ? Math.max(0, Math.round((Date.parse(timestamped.at(-1)!) - Date.parse(timestamped[0])) / 1_000)) : timestamped.length ? 0 : null,
    peakRequestInterval: peak(requestBuckets), peakAuthenticationFailureInterval: peak(authFailureBuckets), categoryDistribution, severityDistribution,
  };
}

export function buildDashboardData(input: {
  analyses: Array<{ analysisId: string; sourceFileName?: string | null; status: string; createdAt: string; updatedAt?: string | null; summary?: AnalysisSummary | null }>;
  events: NormalizedSecurityEvent[];
  findings: DetectionFinding[];
  incidents: Incident[];
  unsupportedRecords?: number;
  generatedAt?: string;
  truncated?: boolean;
}): DashboardData {
  const aggregate = input.analyses.reduce<Partial<Pick<AnalysisSummary, 'totalIngestedRecords' | 'totalMalformedRecords' | 'eligibleRecords' | 'successfullyNormalizedRecords' | 'unsupportedRecords'>>>((total, analysis) => ({
    totalIngestedRecords: (total.totalIngestedRecords ?? 0) + (analysis.summary?.totalIngestedRecords ?? 0),
    totalMalformedRecords: (total.totalMalformedRecords ?? 0) + (analysis.summary?.totalMalformedRecords ?? 0),
    eligibleRecords: (total.eligibleRecords ?? 0) + (analysis.summary?.eligibleRecords ?? 0),
    successfullyNormalizedRecords: (total.successfullyNormalizedRecords ?? 0) + (analysis.summary?.successfullyNormalizedRecords ?? analysis.summary?.normalizedRecords ?? 0),
    unsupportedRecords: (total.unsupportedRecords ?? 0) + (analysis.summary?.unsupportedRecords ?? 0),
  }), {});
  const hasAggregate = input.analyses.some((analysis) => analysis.summary);
  const summary = summarize(input.events, input.findings, input.incidents, input.unsupportedRecords ?? 0, analyzeDashboardBaseline(input.events), { aggregate: hasAggregate ? aggregate : undefined });
  const timeline = new Map<string, number>();
  for (const event of input.events) {
    if (!event.eventTimestamp) continue;
    const date = new Date(event.eventTimestamp);
    date.setUTCMinutes(Math.floor(date.getUTCMinutes() / 5) * 5, 0, 0);
    const bucket = date.toISOString();
    timeline.set(bucket, (timeline.get(bucket) ?? 0) + 1);
  }
  const severityDistribution: Record<Severity, number> = { Informational: 0, Low: 0, Medium: 0, High: 0, Critical: 0 };
  input.findings.forEach((finding) => { severityDistribution[finding.severity] += 1; });
  const categoryDistribution: Record<string, number> = {};
  input.events.forEach((event) => { categoryDistribution[event.eventCategory] = (categoryDistribution[event.eventCategory] ?? 0) + 1; });
  return {
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    analysesCount: input.analyses.length,
    summary,
    timeline: [...timeline.entries()].sort(([left], [right]) => left.localeCompare(right)).map(([bucket, count]) => ({ bucket, count })),
    severityDistribution,
    categoryDistribution,
    suspiciousIps: buildIpProfiles(input.events, input.findings, input.incidents).slice(0, 100),
    recentAnalyses: [...input.analyses].sort((left, right) => right.createdAt.localeCompare(left.createdAt)).slice(0, 20).map((item) => ({
      analysisId: item.analysisId, sourceFileName: item.sourceFileName ?? null, status: item.status, createdAt: item.createdAt, updatedAt: item.updatedAt ?? null, summary: item.summary ?? null,
    })),
    truncated: input.truncated ?? false,
  };
}

function analyzeDashboardBaseline(events: NormalizedSecurityEvent[]): { available: boolean; sampleSize: number; message: string } {
  const buckets = new Set<string>();
  for (const event of events) {
    if (!event.eventTimestamp) continue;
    const date = new Date(event.eventTimestamp);
    date.setUTCMinutes(Math.floor(date.getUTCMinutes() / 5) * 5, 0, 0);
    buckets.add(date.toISOString());
  }
  if (buckets.size < 6) return { available: false, sampleSize: buckets.size, message: 'Baseline unavailable: fewer than six five-minute observations.' };
  return { available: true, sampleSize: buckets.size, message: `Robust five-minute baseline available from ${buckets.size} observations.` };
}
