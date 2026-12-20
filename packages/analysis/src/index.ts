import { correlateIncidents, buildIpProfiles, summarize } from '@frostwatch/correlation';
import { analyzeBaseline, runDetections, type DetectionRule } from '@frostwatch/detection';
import { detectLogFormat, parseLog, type DetectedFormat } from '@frostwatch/parsers';
import type { AnalysisResult, NormalizedSecurityEvent, ParseReport } from '@frostwatch/schema';

export interface AnalysisInputFile {
  fileName: string;
  content: string;
  sourceFileId?: string;
  formatOverride?: DetectedFormat;
  monitoredAsset?: string;
  hostname?: string;
}

function idFrom(value: string): string {
  let hash = 0;
  for (let index = 0; index < value.length; index += 1) hash = (Math.imul(31, hash) + value.charCodeAt(index)) | 0;
  return `analysis-${Math.abs(hash).toString(16)}`;
}

export function analyzeFiles(files: AnalysisInputFile[], options: { isSyntheticDemo?: boolean; workspaceId?: string; ownerId?: string; analysisId?: string; rules?: DetectionRule[] } = {}): AnalysisResult {
  const analysisId = options.analysisId ?? idFrom(`${Date.now()}:${files.map((file) => `${file.fileName}:${file.content.length}`).join('|')}`);
  const workspaceId = options.workspaceId ?? 'unscoped-workspace';
  const ownerId = options.ownerId ?? 'local-user';
  const outputs = files.map((file, index) => parseLog({
    ...file,
    sourceFileId: file.sourceFileId ?? idFrom(`${file.fileName}:${file.content}`), analysisId, workspaceId, ownerId,
    monitoredAsset: file.monitoredAsset, hostname: file.hostname,
  }));
  let events = outputs.flatMap((output) => output.events);
  const findings = runDetections(events, options.rules);
  const findingByEvent = new Map<string, string[]>();
  const riskByEvent = new Map<string, number>();
  for (const current of findings) {
    for (const eventId of current.matchedEventIds) {
      findingByEvent.set(eventId, [...(findingByEvent.get(eventId) ?? []), current.ruleId]);
      riskByEvent.set(eventId, Math.max(riskByEvent.get(eventId) ?? 0, current.riskContribution));
    }
  }
  events = events.map((event) => ({ ...event, matchedRuleIds: findingByEvent.get(event.eventId) ?? [], riskScore: riskByEvent.get(event.eventId) ?? event.riskScore }));
  const incidents = correlateIncidents(events, findings);
  const baseline = analyzeBaseline(events);
  const unsupportedRecords = outputs.reduce((total, output) => total + output.report.unsupportedRecords, 0);
  const ipProfiles = buildIpProfiles(events, findings, incidents);
  const allTimestamps = events.map((event) => event.eventTimestamp).filter(Boolean).sort() as string[];
  const summary = summarize(events, findings, incidents, unsupportedRecords, baseline);
  return {
    analysisId, workspaceId, ownerId, createdAt: new Date().toISOString(), periodStart: allTimestamps[0] ?? null, periodEnd: allTimestamps.at(-1) ?? null,
    parseReports: outputs.map((output) => output.report), events, findings, incidents, ipProfiles, summary, isSyntheticDemo: options.isSyntheticDemo ?? false,
  };
}

export const winterDemoFiles: AnalysisInputFile[] = [
  {
    fileName: 'wintercart-auth.log',
    hostname: 'checkout-web-01',
    monitoredAsset: 'wintercart.example',
    content: `Dec 18 10:00:12 checkout-web-01 sshd[1001]: Failed password for admin from 198.51.100.42 port 22 ssh2
Dec 18 10:00:38 checkout-web-01 sshd[1002]: Failed password for admin from 198.51.100.42 port 22 ssh2
Dec 18 10:01:04 checkout-web-01 sshd[1003]: Failed password for admin from 198.51.100.42 port 22 ssh2
Dec 18 10:01:29 checkout-web-01 sshd[1004]: Failed password for deploy from 198.51.100.42 port 22 ssh2
Dec 18 10:02:11 checkout-web-01 sshd[1005]: Failed password for root from 198.51.100.42 port 22 ssh2
Dec 18 10:02:44 checkout-web-01 sshd[1006]: Accepted password for admin from 198.51.100.42 port 22 ssh2
Dec 18 10:03:09 checkout-web-01 sudo: admin : TTY=pts/1 ; PWD=/srv/wintercart ; USER=root ; COMMAND=/usr/bin/systemctl restart checkout
Dec 18 10:05:02 checkout-web-01 sshd[1007]: Accepted publickey for deploy from 203.0.113.9 port 22 ssh2
Dec 18 10:06:10 checkout-web-01 sshd[1008]: session opened for user deploy by (uid=0)
Dec 18 10:07:44 checkout-web-01 sshd[1009]: Failed password for checkout from 2001:db8:abcd:12::42 port 22 ssh2
Dec 18 10:08:11 checkout-web-01 sshd[1010]: Failed password for checkout from 2001:db8:abcd:12::42 port 22 ssh2`,
  },
  {
    fileName: 'wintercart-access.log',
    hostname: 'checkout-web-01',
    monitoredAsset: 'wintercart.example',
    content: `198.51.100.42 - - [18/Dec/2026:10:02:21 +0000] "GET /admin HTTP/1.1" 403 401 "-" "python-requests/2.32"
198.51.100.42 - - [18/Dec/2026:10:02:24 +0000] "GET /wp-admin HTTP/1.1" 404 221 "-" "python-requests/2.32"
198.51.100.42 - - [18/Dec/2026:10:02:26 +0000] "GET /etc/passwd HTTP/1.1" 403 221 "-" "sqlmap/1.8"
198.51.100.42 - - [18/Dec/2026:10:02:28 +0000] "GET /search?q=%27%20union%20select%20password%20from%20users HTTP/1.1" 403 221 "-" "sqlmap/1.8"
198.51.100.42 - - [18/Dec/2026:10:02:31 +0000] "GET /assets/holiday-banner.webp HTTP/1.1" 200 12891 "-" "WinterCart/1.0"
203.0.113.9 - - [18/Dec/2026:10:05:16 +0000] "GET /checkout HTTP/1.1" 200 9821 "-" "Mozilla/5.0"
203.0.113.9 - - [18/Dec/2026:10:05:19 +0000] "POST /checkout/payment HTTP/1.1" 200 512 "-" "Mozilla/5.0"
192.0.2.18 - - [18/Dec/2026:10:06:01 +0000] "GET /assets/holiday-banner.webp HTTP/1.1" 200 12891 "-" "Mozilla/5.0"
192.0.2.18 - - [18/Dec/2026:10:06:02 +0000] "GET /assets/gift-guide.webp HTTP/1.1" 200 9321 "-" "Mozilla/5.0"
192.0.2.18 - - [18/Dec/2026:10:06:05 +0000] "GET /api/catalog HTTP/1.1" 200 4512 "-" "Mozilla/5.0"
198.51.100.42 - - [18/Dec/2026:10:09:10 +0000] "GET /login HTTP/1.1" 401 90 "-" "python-requests/2.32"
198.51.100.42 - - [18/Dec/2026:10:09:14 +0000] "GET /login HTTP/1.1" 401 90 "-" "python-requests/2.32"`,
  },
  {
    fileName: 'wintercart-structured.jsonl',
    hostname: 'checkout-web-01',
    monitoredAsset: 'wintercart.example',
    content: `{"timestamp":"2026-12-18T10:10:00Z","sourceIp":"203.0.113.77","user":"checkout","action":"token validation","outcome":"success","path":"/api/cart","method":"GET","status":200}
{"timestamp":"2026-12-18T10:10:04Z","sourceIp":"203.0.113.77","user":"checkout","action":"payment authorization","outcome":"success","path":"/api/payment","method":"POST","status":200}
{"timestamp":"2026-12-18T10:11:00Z","sourceIp":"2001:db8:abcd:12::42","user":"admin","action":"permission denied","outcome":"failure","path":"/admin/users","method":"GET","status":403}
{"timestamp":"2026-12-18T10:11:04Z","sourceIp":"2001:db8:abcd:12::42","user":"admin","action":"permission denied","outcome":"failure","path":"/admin/users","method":"GET","status":403}
{"timestamp":"not-a-time","sourceIp":"198.51.100.42","action":"malformed timestamp fixture","path":"/health","status":200}`,
  },
];

export function createWinterDemo(): AnalysisResult {
  return analyzeFiles(winterDemoFiles, { isSyntheticDemo: true });
}

export function parsePreview(content: string, fileName: string): { format: string; confidence: number; reason: string } {
  return detectLogFormat(content, fileName);
}
