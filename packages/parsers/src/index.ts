import type { EventCategory, NormalizedSecurityEvent, ParseReport, TimestampQuality } from '@frostwatch/schema';

export type DetectedFormat = 'linux-auth' | 'apache-access' | 'nginx-access' | 'json' | 'jsonl' | 'csv' | 'plain-text' | 'unsupported';

export interface FormatDetection {
  format: DetectedFormat;
  confidence: number;
  reason: string;
}

export interface ParseInput {
  fileName: string;
  content: string;
  sourceFileId?: string;
  analysisId?: string;
  workspaceId?: string;
  ownerId?: string;
  monitoredAsset?: string;
  hostname?: string;
  timeZone?: string;
  formatOverride?: DetectedFormat;
}

export interface ParseOutput {
  events: NormalizedSecurityEvent[];
  report: ParseReport;
  detection: FormatDetection;
}

const PARSER_VERSION = 'frostwatch-parser/0.2.0';
const ipPattern = /(?<![\w.])(?:(?:\d{1,3}\.){3}\d{1,3}|(?:[a-f0-9]{0,4}:){2,7}[a-f0-9]{0,4})(?![\w.])/i;

function stableHash(value: string): string {
  let hash = 2166136261;
  for (let i = 0; i < value.length; i += 1) {
    hash ^= value.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return `fnv1a-${(hash >>> 0).toString(16).padStart(8, '0')}`;
}

export function decodeLogBuffer(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let text: string;
  try {
    if (bytes[0] === 0xff && bytes[1] === 0xfe) text = new TextDecoder('utf-16le', { fatal: true }).decode(bytes.slice(2));
    else if (bytes[0] === 0xfe && bytes[1] === 0xff) text = new TextDecoder('utf-16be', { fatal: true }).decode(bytes.slice(2));
    else text = new TextDecoder('utf-8', { fatal: true }).decode(bytes).replace(/^\uFEFF/, '');
  } catch { throw new Error('This file is not valid UTF-8 or UTF-16 text. Export the logs as text, JSON or CSV and try again.'); }
  if (/\x00/.test(text) || /^(?:%PDF-|PK\x03\x04)/.test(text) || (text.match(/[\x01-\x08\x0e-\x1f]/g)?.length ?? 0) > Math.max(2, text.length / 100)) throw new Error('This is a binary document or archive, not a text log. Export its log records as text, JSON or CSV.');
  if (!text.trim()) throw new Error('This file contains no log records. Choose a non-empty log export.');
  return text;
}

function delimiterFor(header: string): string | null {
  return [',', '\t', ';', '|'].find((delimiter) => {
    const cells = header.split(delimiter).map((cell) => cell.trim().replace(/^"|"$/g, ''));
    return cells.length > 1 && cells.every((cell) => /^[\w .@-]+$/.test(cell)) && cells.some((cell) => /^(?:timestamp|event.?time|time|date|source.?ip|src.?ip|ip|status|user(?:name)?|action|message)$/i.test(cell));
  }) ?? null;
}

export function detectLogFormat(content: string, fileName = ''): FormatDetection {
  content = content.replace(/^\uFEFF/, '');
  const sample = content.split(/\r?\n/).find((line) => line.trim())?.trim() ?? '';
  const extension = fileName.toLowerCase().split('.').pop();
  if (sample.startsWith('{') || sample.startsWith('[')) {
    try {
      const parsed = JSON.parse(content.trim()) as unknown;
      if (!Array.isArray(parsed) && extension === 'jsonl') return { format: 'jsonl', confidence: 0.97, reason: 'A JSON record was detected from content and the line-oriented JSONL extension disambiguated the single-record file.' };
      return { format: 'json', confidence: 0.98, reason: Array.isArray(parsed) ? 'JSON array detected from content.' : 'JSON object detected from content.' };
    } catch {
      const lines = content.split(/\r?\n/).filter(Boolean);
      const structured = lines.slice(0, 50).filter((line) => { try { const value = JSON.parse(line); return value && typeof value === 'object'; } catch { return false; } });
      if (structured.length) return { format: 'jsonl', confidence: structured.length / Math.min(lines.length, 50), reason: 'Line-oriented JSON detected; malformed records will be reported individually.' };
    }
  }
  if (/sshd\[\d+\]:|Failed password|Accepted password|authentication failure|session opened for user/i.test(content)) {
    return { format: 'linux-auth', confidence: 0.94, reason: 'SSH/Linux authentication markers detected.' };
  }
  if (/^\S+ \S+ \S+ \[[^\]]+\] "(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) /.test(sample)) {
    return { format: /nginx/i.test(fileName) ? 'nginx-access' : 'apache-access', confidence: 0.93, reason: 'Combined access-log structure detected from content.' };
  }
  if (delimiterFor(sample)) {
    return { format: 'csv', confidence: 0.82, reason: 'Delimited field header detected from content.' };
  }
  if (sample) return { format: 'plain-text', confidence: 0.46, reason: 'No structured adapter matched; generic evidence parser selected.' };
  return { format: 'unsupported', confidence: 0, reason: 'The file contains no parseable records.' };
}

function parseTimestamp(value: unknown): { timestamp: string | null; quality: TimestampQuality } {
  if (typeof value === 'number' || (typeof value === 'string' && /^\d{10}(?:\d{3})?$/.test(value))) {
    const numeric = Number(value); const date = new Date(numeric < 1e12 ? numeric * 1000 : numeric);
    return Number.isNaN(date.getTime()) ? { timestamp: null, quality: 'malformed' } : { timestamp: date.toISOString(), quality: 'exact' };
  }
  if (typeof value !== 'string' || !value.trim()) return { timestamp: null, quality: 'missing' };
  value = value.replace(/^(\d{1,2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{4})$/, '$1 $2 $3 $4 $5');
  const parsed = Date.parse(String(value));
  if (Number.isNaN(parsed)) return { timestamp: null, quality: 'malformed' };
  return { timestamp: new Date(parsed).toISOString(), quality: 'exact' };
}

function validIp(value: string): boolean {
  if (value.includes('.')) {
    const octets = value.split('.');
    return octets.length === 4 && octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) <= 255);
  }
  if (!value.includes(':') || !/^[0-9a-f:]+$/i.test(value)) return false;
  const parts = value.split(':');
  return (value.includes('::') ? value.indexOf('::') === value.lastIndexOf('::') && parts.filter(Boolean).length < 8 : parts.length === 8) && parts.every((part) => part.length <= 4);
}

function safeIp(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  for (const match of value.matchAll(new RegExp(ipPattern.source, 'gi'))) if (validIp(match[0])) return match[0];
  return null;
}

// Normalize case, separators and nested field paths across vendor exports.
function recordFields(row: Record<string, unknown>): (names: string[]) => unknown {
  const values = new Map<string, unknown>();
  const keyOf = (key: string) => key.toLowerCase().replace(/[^a-z0-9]/g, '');
  const visit = (value: Record<string, unknown>, prefix = '', depth = 0) => {
    if (depth > 6) return;
    for (const [key, item] of Object.entries(value)) {
      if (item && typeof item === 'object' && !Array.isArray(item)) visit(item as Record<string, unknown>, `${prefix}${key}.`, depth + 1);
      else { values.set(keyOf(`${prefix}${key}`), item); if (!values.has(keyOf(key))) values.set(keyOf(key), item); }
    }
  };
  visit(row);
  return (names) => names.map((name) => values.get(keyOf(name))).find((value) => value !== undefined && value !== null && value !== '');
}

function categoryFor(action: string, path: string | null, auth: string | null): EventCategory {
  if (auth) return 'authentication';
  if (path || /http|request|access|response/i.test(action)) return 'web';
  if (/sudo|root|admin|privilege/i.test(action)) return 'privileged';
  if (/firewall|flow|network|connection/i.test(action)) return 'network';
  if (/cloudtrail|waf|api/i.test(action)) return 'cloud';
  return 'system';
}

function buildEvent(input: ParseInput, line: string, lineNumber: number, fields: Partial<NormalizedSecurityEvent>, timestampValue: unknown): NormalizedSecurityEvent {
  const parsed = parseTimestamp(timestampValue);
  const sourceFileId = input.sourceFileId ?? stableHash(`${input.fileName}:${input.content.length}`);
  const analysisId = input.analysisId ?? 'local-analysis';
  const sourceIp = fields.sourceIp ?? safeIp(line);
  const action = fields.eventAction ?? 'unclassified log record';
  const evidence = line.replace(/(authorization|cookie|token|password)(\s*[:=]\s*)\S+/gi, '$1$2[REDACTED]').slice(0, 1200);
  return {
    eventId: stableHash(`${sourceFileId}:${lineNumber}:${line}`),
    workspaceId: input.workspaceId ?? 'unscoped-workspace',
    ownerId: input.ownerId ?? 'local-user',
    analysisId,
    sourceFileId,
    lineNumber,
    originalTimestamp: typeof timestampValue === 'string' ? timestampValue : null,
    eventTimestamp: parsed.timestamp,
    ingestionTimestamp: new Date().toISOString(),
    timestampQuality: fields.timestampQuality ?? parsed.quality,
    logSourceType: fields.logSourceType ?? 'generic-text',
    parserVersion: PARSER_VERSION,
    hostname: fields.hostname ?? input.hostname ?? null,
    monitoredAsset: fields.monitoredAsset ?? input.monitoredAsset ?? null,
    sourceIp,
    destinationIp: fields.destinationIp ?? null,
    sourcePort: fields.sourcePort ?? null,
    destinationPort: fields.destinationPort ?? null,
    username: fields.username ?? null,
    authenticationOutcome: fields.authenticationOutcome ?? null,
    eventCategory: fields.eventCategory ?? categoryFor(action, fields.requestPath ?? null, fields.authenticationOutcome ?? null),
    eventAction: action,
    httpMethod: fields.httpMethod ?? null,
    requestPath: fields.requestPath ?? null,
    httpStatusCode: fields.httpStatusCode ?? null,
    userAgent: fields.userAgent ?? null,
    eventDuration: fields.eventDuration ?? null,
    severity: fields.severity ?? 'Informational',
    riskScore: fields.riskScore ?? 0,
    matchedRuleIds: [],
    mitreAttackRefs: [],
    sanitizedEvidence: evidence,
    rawEvidenceReference: `${sourceFileId}#line-${lineNumber}`,
  };
}

function parseAuthLine(input: ParseInput, line: string, lineNumber: number): NormalizedSecurityEvent {
  const timestamp = line.match(/^((?:\d{4}-\d{2}-\d{2}T[^\s]+)|(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))/)?.[1] ?? null;
  const hostname = line.match(/^\S+\s+\S+\s+(\S+)/)?.[1] ?? null;
  const failed = /failed password|authentication failure|invalid user/i.test(line);
  const success = /accepted password|accepted publickey|session opened/i.test(line);
  const privileged = /\bsudo\b|command=|user=root|uid=0/i.test(line);
  const username = line.match(/(?:for (?:invalid user )?|user )([^\s]+)(?:\s|$)/i)?.[1] ?? line.match(/sudo:\s*([^\s:]+)\s*:/i)?.[1] ?? null;
  return buildEvent(input, line, lineNumber, {
    logSourceType: 'linux-auth', hostname, username,
    authenticationOutcome: failed ? 'failure' : success ? 'success' : 'unknown',
    eventAction: privileged ? 'privileged activity' : failed ? 'authentication failure' : success ? 'successful authentication' : 'authentication activity',
    eventCategory: privileged ? 'privileged' : 'authentication',
    destinationPort: Number(line.match(/port (\d+)/i)?.[1] ?? 22),
    severity: failed ? 'Medium' : success ? 'Low' : 'Informational',
    mitreAttackRefs: failed ? ['T1110'] : [],
  }, timestamp);
}

function parseAccessLine(input: ParseInput, line: string, lineNumber: number, format: DetectedFormat): NormalizedSecurityEvent {
  const match = line.match(/^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^\s"]+)(?: [^"]+)?" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?/);
  if (!match) return buildEvent(input, line, lineNumber, { logSourceType: format, eventAction: 'unparsed access record' }, null);
  const [, ip, timestamp, method, requestPath, status, userAgent] = match;
  const statusCode = Number(status);
  const suspiciousPath = /(?:\.\.|union\s+select|<script|%2e%2e|etc\/passwd)/i.test(requestPath);
  return buildEvent(input, line, lineNumber, {
    logSourceType: format, sourceIp: ip, httpMethod: method, requestPath, httpStatusCode: statusCode, userAgent: userAgent || null,
    eventAction: `${method} ${requestPath}`, eventCategory: 'web',
    severity: suspiciousPath ? 'High' : statusCode >= 500 ? 'Medium' : statusCode >= 400 ? 'Low' : 'Informational',
    riskScore: suspiciousPath ? 65 : 0,
    mitreAttackRefs: suspiciousPath ? ['T1190'] : [],
  }, timestamp);
}

function parseJsonLine(input: ParseInput, line: string, lineNumber: number, format: DetectedFormat): NormalizedSecurityEvent {
  try {
    const row = JSON.parse(line) as Record<string, unknown>;
    if (!row || typeof row !== 'object' || Array.isArray(row)) throw new Error('Structured record must be an object.');
    const field = recordFields(row);
    const timestampValue = field(['timestamp', 'eventTime', 'time', 'date', '@timestamp']);
    const status = Number.parseInt(String(field(['http.response.status_code', 'statusCode', 'httpStatus', 'status']) ?? ''), 10) || null;
    const auth = String(field(['authenticationOutcome', 'event.outcome', 'outcome', 'result']) ?? '').toLowerCase();
    const authOutcome = auth.includes('fail') || auth === 'denied' ? 'failure' : auth.includes('success') || auth === 'allowed' ? 'success' : null;
    const requestPath = String(field(['requestPath', 'httpRequest.uri', 'url.path', 'path', 'url']) ?? '').trim() || null;
    const sourcePort = Number(field(['source.port', 'sourcePort', 'src_port']) ?? 0) || null;
    const destinationPort = Number(field(['destination.port', 'destinationPort', 'dst_port', 'port']) ?? 0) || null;
    return buildEvent(input, line, lineNumber, {
      logSourceType: format, sourceIp: safeIp(field(['sourceIp', 'source.ip', 'sourceIPAddress', 'src_ip', 'client.ip', 'clientIp', 'ip'])), destinationIp: safeIp(field(['destinationIp', 'destination.ip', 'dst_ip'])), sourcePort, destinationPort,
      username: String(field(['username', 'user.name', 'userIdentity.userName', 'userId', 'user', 'account']) ?? '').trim() || null,
      authenticationOutcome: authOutcome, eventAction: String(field(['action', 'eventName', 'event.action', 'message', 'msg']) ?? 'structured event'),
      hostname: String(field(['host.name', 'hostname', 'host']) ?? '').trim() || null,
      requestPath, httpMethod: String(field(['httpMethod', 'http.request.method', 'method']) ?? '').trim().toUpperCase() || null,
      httpStatusCode: status, userAgent: String(field(['userAgent', 'user_agent.original']) ?? '').trim() || null,
      severity: ['critical', 'high', 'medium', 'low'].includes(String(field(['severity', 'level'])).toLowerCase()) ? (String(field(['severity', 'level'])).toLowerCase().replace(/^./, (c) => c.toUpperCase()) as NormalizedSecurityEvent['severity']) : 'Informational',
      eventCategory: authOutcome ? 'authentication' : requestPath ? 'web' : undefined,
    }, timestampValue);
  } catch {
    return buildEvent(input, line, lineNumber, { logSourceType: format, eventAction: 'malformed structured record', severity: 'Low' }, null);
  }
}

function parseCsv(content: string, delimiter = ','): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let quoted = false;
  for (let i = 0; i < content.length; i += 1) {
    const char = content[i];
    if (char === '"' && content[i + 1] === '"') { cell += '"'; i += 1; continue; }
    if (char === '"') { quoted = !quoted; continue; }
    if (char === delimiter && !quoted) { row.push(cell); cell = ''; continue; }
    if ((char === '\n' || char === '\r') && !quoted) {
      if (char === '\r' && content[i + 1] === '\n') i += 1;
      row.push(cell); cell = '';
      if (row.some((value) => value.trim())) rows.push(row);
      row = [];
      continue;
    }
    cell += char;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

function parseCsvEvents(input: ParseInput): { events: NormalizedSecurityEvent[]; malformed: number; totalRecords: number } {
  const rows = parseCsv(input.content, delimiterFor(input.content.split(/\r?\n/).find((line) => line.trim()) ?? '') ?? ',');
  const headers = (rows.shift() ?? []).map((header) => header.trim().toLowerCase().replace(/\s+/g, '_'));
  const totalRecords = rows.length;
  let malformed = 0;
  const events = rows.map((values, index) => {
    const record = Object.fromEntries(headers.map((header, headerIndex) => [header, values[headerIndex] ?? '']));
    if (values.length < Math.max(1, headers.length / 2)) malformed += 1;
    return parseJsonLine({ ...input, content: JSON.stringify(record) }, JSON.stringify(record), index + 2, 'csv');
  });
  return { events, malformed, totalRecords };
}

function parseTextLine(input: ParseInput, line: string, lineNumber: number): NormalizedSecurityEvent {
  const clean = line.replace(/\x1b\[[0-9;]*m/g, '').replace(/^\d+\|[^|]+\|\s*/, '');
  const fields: Record<string, string> = {};
  for (const match of clean.matchAll(/(?:^|[\s|,;])([\w.@-]+)\s*[:=]\s*(?:"([^"]*)"|'([^']*)'|([^\s|,;]+))/g)) fields[match[1]] = match[2] ?? match[3] ?? match[4];
  const field = recordFields(fields);
  const timestamp = clean.match(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})\b/)?.[0] ?? field(['timestamp', 'time', 'eventTime']);
  const request = clean.match(/\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/[^\s|"']*)/);
  const status = Number.parseInt(String(field(['status', 'statusCode', 'httpStatus']) ?? ''), 10) || null;
  const action = String(field(['message', 'msg', 'action', 'event']) ?? clean).slice(0, 160);
  const authEvent = /\blogin\b|signed in|sign.?in|authentication|password|\/check-session\b/i.test(clean);
  const outcome = String(field(['result', 'outcome']) ?? '');
  const auth = authEvent ? (/fail|denied|unauthorized/i.test(clean) || status === 401 || status === 403 ? 'failure' : /accepted|success|signed in/i.test(clean) || /^allowed$/i.test(outcome) || (status !== null && status >= 200 && status < 400) ? 'success' : 'unknown') : null;
  const username = String(field(['username', 'userId', 'user', 'account']) ?? '').trim();
  return buildEvent(input, line, lineNumber, {
    logSourceType: Object.keys(fields).length ? 'key-value' : 'plain-text',
    sourceIp: safeIp(field(['sourceIp', 'src_ip', 'clientIp', 'ip'])) ?? safeIp(clean),
    destinationIp: safeIp(field(['destinationIp', 'dst_ip'])),
    username: username && username !== '-' ? username : null,
    hostname: String(field(['hostname', 'host']) ?? input.hostname ?? '') || null,
    httpMethod: request?.[1] ?? null, requestPath: request?.[2] ?? null,
    httpStatusCode: status, eventDuration: Number.parseFloat(String(field(['duration', 'latency', 'elapsed']) ?? clean.match(/\b(\d+(?:\.\d+)?)ms\b/)?.[1] ?? '')) || null,
    eventAction: action, authenticationOutcome: auth,
    eventCategory: auth ? 'authentication' : request ? 'web' : undefined,
    severity: status && status >= 500 ? 'Medium' : auth === 'failure' ? 'Low' : 'Informational',
  }, timestamp);
}

function jsonRecords(parsed: unknown): unknown[] {
  if (Array.isArray(parsed)) return parsed;
  if (parsed && typeof parsed === 'object') {
    const row = parsed as Record<string, unknown>;
    for (const key of ['Records', 'records', 'events', 'logs', 'items', 'data']) {
      if (Array.isArray(row[key])) return row[key] as unknown[];
    }
  }
  return [parsed];
}

export function parseLog(input: ParseInput): ParseOutput {
  input = { ...input, content: input.content.replace(/^\uFEFF/, '') };
  const detection = input.formatOverride ? { format: input.formatOverride, confidence: 1, reason: 'Manual format override selected.' } : detectLogFormat(input.content, input.fileName);
  const lines = input.content.split(/\r?\n/).filter((line) => line.trim());
  let malformedRecords = 0;
  let totalRecords = lines.length;
  let events: NormalizedSecurityEvent[] = [];
  if (detection.format === 'csv') {
    const parsed = parseCsvEvents(input);
    events = parsed.events; malformedRecords = parsed.malformed; totalRecords = parsed.totalRecords;
  } else if (detection.format === 'unsupported') {
    events = [];
  } else if (detection.format === 'json') {
    try {
      const parsed = JSON.parse(input.content.trim()) as unknown;
      const rows = jsonRecords(parsed);
      totalRecords = rows.length;
      events = rows.map((row, index) => parseJsonLine(input, JSON.stringify(row), index + 1, 'json'));
    } catch {
      events = lines.map((line, index) => parseJsonLine(input, line, index + 1, 'json'));
      malformedRecords = events.filter((event) => event.eventAction === 'malformed structured record').length;
    }
  } else {
    events = lines.map((line, index) => {
      if (/sshd(?:\[\d+\])?:|Failed password|Accepted password|authentication failure|session opened for user|\bsudo\b/i.test(line)) return parseAuthLine(input, line, index + 1);
      if (/^\S+ \S+ \S+ \[[^\]]+\] "(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) /.test(line)) return parseAccessLine(input, line, index + 1, detection.format === 'nginx-access' ? 'nginx-access' : 'apache-access');
      if (detection.format === 'jsonl') return parseJsonLine(input, line, index + 1, 'jsonl');
      if (line.trim().startsWith('{')) return parseJsonLine(input, line, index + 1, 'jsonl');
      return parseTextLine(input, line, index + 1);
    }).flat();
  }
  if (detection.format === 'jsonl' || detection.format === 'json') malformedRecords = Math.max(malformedRecords, events.filter((event) => event.eventAction === 'malformed structured record').length);
  const warnings: string[] = [];
  if (events.some((event) => event.timestampQuality !== 'exact')) warnings.push('Some records have missing or malformed timestamps; event time was not fabricated.');
  if (detection.format === 'plain-text') warnings.push('Generic text parsing was used. Review the preview before treating findings as complete.');
  const report: ParseReport = {
    sourceFileId: input.sourceFileId ?? stableHash(`${input.fileName}:${input.content.length}`), fileName: input.fileName, format: detection.format,
    confidence: detection.confidence, totalRecords, normalizedRecords: events.length, malformedRecords,
    unsupportedRecords: detection.format === 'unsupported' ? lines.length : 0, warnings, sha256: stableHash(input.content),
  };
  return { events, report, detection };
}
