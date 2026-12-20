import { describe, expect, it } from 'vitest';
import { decodeLogBuffer, detectLogFormat, parseLog } from '@frostwatch/parsers';

describe('FrostWatch parser adapters', () => {
  it('extracts fields from prefixed application audit logs without depending on filenames', () => {
    const result = parseLog({ fileName: 'arbitrary-export.data', content: '7|my-service | [AUDIT #42] 2026-12-20T07:03:18.990Z | role=analyst | user=alice | POST /login | status=401 (DENIED) | 12ms | ip=2001:db8:abcd::42' });
    expect(result.events[0]).toMatchObject({ eventTimestamp: '2026-12-20T07:03:18.990Z', username: 'alice', sourceIp: '2001:db8:abcd::42', httpMethod: 'POST', requestPath: '/login', httpStatusCode: 401, eventDuration: 12, authenticationOutcome: 'failure' });
  });

  it('does not count an allowed ordinary request as a successful login', () => {
    const result = parseLog({ fileName: 'export', content: 'worker | 2026-12-20T07:03:18Z | GET /catalog | result=Allowed | status=200 | ip=192.0.2.2' });
    expect(result.events[0].authenticationOutcome).toBeNull();
    expect(result.events[0].eventCategory).toBe('web');
  });

  it('maps mixed-case TSV fields and wrapped nested JSON records', () => {
    const tsv = parseLog({ fileName: 'export.bin', content: 'Timestamp\tSource_IP\tUserName\tAction\n2026-12-20T07:03:18Z\t192.0.2.3\talice\tlogin' });
    expect(tsv.events[0]).toMatchObject({ sourceIp: '192.0.2.3', username: 'alice' });
    const json = parseLog({ fileName: 'export.txt', content: JSON.stringify({ Records: [{ eventTime: '2026-12-20T07:03:18Z', sourceIPAddress: '192.0.2.4', userIdentity: { userName: 'bob' }, eventName: 'ConsoleLogin' }, { timestamp: 1797750198, source: { ip: '2001:db8::4' }, http: { request: { method: 'GET' }, response: { status_code: 403 } }, url: { path: '/admin' } }] }) });
    expect(json.events).toHaveLength(2);
    expect(json.events[0]).toMatchObject({ sourceIp: '192.0.2.4', username: 'bob' });
    expect(json.events[1]).toMatchObject({ sourceIp: '2001:db8::4', requestPath: '/admin', httpStatusCode: 403, httpMethod: 'GET', timestampQuality: 'exact' });
  });

  it('keeps valid JSONL records when one line is damaged', () => {
    const result = parseLog({ fileName: 'export.txt', content: '{"message":"first"}\n{"broken":\n{"message":"last"}' });
    expect(result.detection.format).toBe('jsonl');
    expect(result.events).toHaveLength(3);
    expect(result.report.malformedRecords).toBe(1);
  });

  it('decodes UTF-16 exports and rejects empty or binary input', () => {
    const utf16 = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('event with text', 'utf16le')]);
    expect(decodeLogBuffer(utf16)).toBe('event with text');
    expect(() => decodeLogBuffer(new Uint8Array([0, 1, 2, 3]))).toThrow(/binary/);
    expect(() => decodeLogBuffer(new TextEncoder().encode('   '))).toThrow(/no log records/);
  });

  it('does not interpret clock times as IPv6 addresses', () => {
    const result = parseLog({ fileName: 'mixed', content: '12:33:38 worker event ip=2001:db8::42\n12:34:00 another event' });
    expect(result.events[0].sourceIp).toBe('2001:db8::42');
    expect(result.events[1].sourceIp).toBeNull();
  });
  it('detects and parses Apache combined access logs', () => {
    const result = parseLog({ fileName: 'access.log', content: '203.0.113.10 - - [18/Dec/2026:10:00:00 +0000] "GET /checkout HTTP/1.1" 200 42 "-" "Mozilla/5.0"' });
    expect(result.detection.format).toBe('apache-access');
    expect(result.events[0].requestPath).toBe('/checkout');
    expect(result.events[0].httpStatusCode).toBe(200);
    expect(result.events[0].sourceIp).toBe('203.0.113.10');
  });

  it('parses JSONL and keeps IPv6 addresses', () => {
    const result = parseLog({ fileName: 'events.jsonl', content: '{"timestamp":"2026-12-18T10:00:00Z","sourceIp":"2001:db8::42","outcome":"failure","user":"admin","path":"/login","status":401}' });
    expect(result.detection.format).toBe('jsonl');
    expect(result.events[0].sourceIp).toBe('2001:db8::42');
    expect(result.events[0].authenticationOutcome).toBe('failure');
    expect(result.events[0].requestPath).toBe('/login');
  });

  it('maps CSV columns and accounts for malformed rows', () => {
    const result = parseLog({ fileName: 'export.csv', content: 'timestamp,sourceIp,username,action,status\n2026-12-18T10:00:00Z,192.0.2.8,alice,login,200\n2026-12-18T10:01:00Z,198.51.100.8' });
    expect(result.detection.format).toBe('csv');
    expect(result.events).toHaveLength(2);
    expect(result.events[0].username).toBe('alice');
    expect(result.report.malformedRecords).toBe(1);
  });

  it('uses generic text without treating an unknown format as safe', () => {
    const unknown = parseLog({ fileName: 'empty.log', content: '' });
    expect(unknown.detection.format).toBe('unsupported');
    expect(unknown.report.unsupportedRecords).toBe(0);
    const generic = parseLog({ fileName: 'notes.txt', content: '2026-12-18T10:00:00Z suspicious note from 192.0.2.5 password=secret' });
    expect(generic.detection.format).toBe('plain-text');
    expect(generic.events[0].sanitizedEvidence).not.toContain('secret');
  });

  it('honors manual format override', () => {
    const detection = detectLogFormat('not a normal log', 'custom.data');
    expect(detection.format).toBe('plain-text');
    const result = parseLog({ fileName: 'custom.data', content: '2026-12-18T10:00:00Z host event', formatOverride: 'jsonl' });
    expect(result.detection.format).toBe('jsonl');
  });

  it('detects JSON content without requiring a JSON filename', () => {
    const result = parseLog({ fileName: 'export.data', content: '[{"timestamp":"2026-12-18T10:00:00Z","sourceIp":"10.0.0.4","action":"health check"}]' });
    expect(result.detection.format).toBe('json');
    expect(result.events).toHaveLength(1);
  });

  it('does not treat invalid or documentation IPs as public internet addresses', () => {
    const result = parseLog({ fileName: 'events.jsonl', content: '{"timestamp":"2026-12-18T10:00:00Z","sourceIp":"999.999.999.999","action":"probe"}\n{"timestamp":"2026-12-18T10:00:01Z","sourceIp":"2001:db8::42","action":"documentation"}' });
    expect(result.events[0].sourceIp).toBeNull();
    expect(result.events[1].sourceIp).toBe('2001:db8::42');
  });
});
