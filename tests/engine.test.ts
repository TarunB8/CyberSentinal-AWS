import { describe, expect, it } from 'vitest';
import { analyzeFiles, createWinterDemo } from '@frostwatch/analysis';
import { parseLog } from '@frostwatch/parsers';
import { runDetections } from '@frostwatch/detection';
import { detectionRules } from '@frostwatch/detection';
import { buildDashboardData } from '@frostwatch/correlation';

describe('FrostWatch local analysis engine', () => {
  it('parses Linux authentication records without fabricating timestamps', () => {
    const result = parseLog({
      fileName: 'auth.log',
      content: 'Dec 18 10:00:12 host sshd[1]: Failed password for admin from 198.51.100.2 port 22 ssh2\nmissing timestamp record',
    });
    expect(result.detection.format).toBe('linux-auth');
    expect(result.events).toHaveLength(2);
    expect(result.events[0].authenticationOutcome).toBe('failure');
    expect(result.events[1].eventTimestamp).toBeNull();
    expect(result.events[1].timestampQuality).toBe('missing');
  });

  it('detects a bounded authentication burst and a follow-on success', () => {
    const content = [
      '2026-12-18T10:00:00Z host sshd: Failed password for admin from 198.51.100.2 port 22',
      '2026-12-18T10:00:30Z host sshd: Failed password for admin from 198.51.100.2 port 22',
      '2026-12-18T10:01:00Z host sshd: Failed password for admin from 198.51.100.2 port 22',
      '2026-12-18T10:01:30Z host sshd: Failed password for admin from 198.51.100.2 port 22',
      '2026-12-18T10:02:00Z host sshd: Failed password for admin from 198.51.100.2 port 22',
      '2026-12-18T10:02:30Z host sshd: Accepted password for admin from 198.51.100.2 port 22',
    ].join('\n');
    const parsed = parseLog({ fileName: 'auth.log', content });
    const findings = runDetections(parsed.events);
    expect(findings.some((finding) => finding.ruleId === 'FW-AUTH-001')).toBe(true);
    expect(findings.some((finding) => finding.ruleId === 'FW-AUTH-003')).toBe(true);
    expect(findings.every((finding) => finding.matchedEventIds.length > 0)).toBe(true);
  });

  it('builds complete aggregates from the synthetic winter fixture', () => {
    const result = createWinterDemo();
    expect(result.isSyntheticDemo).toBe(true);
    expect(result.summary.totalIngestedRecords).toBeGreaterThan(20);
    expect(result.summary.normalizedRecords).toBe(result.events.length);
    expect(result.summary.totalFindings).toBe(result.findings.length);
    expect(result.summary.correlatedIncidents).toBe(result.incidents.length);
    expect(result.ipProfiles.some((profile) => profile.ip === '2001:db8:abcd:12::42')).toBe(true);
    expect(result.parseReports.some((report) => report.warnings.length > 0)).toBe(true);
  });

  it('isolates analysis ownership metadata', () => {
    const result = analyzeFiles([{ fileName: 'events.jsonl', content: '{"timestamp":"2026-12-18T10:00:00Z","sourceIp":"192.0.2.10","action":"view"}' }], { workspaceId: 'workspace-a', ownerId: 'owner-a' });
    expect(result.events[0].workspaceId).toBe('workspace-a');
    expect(result.events[0].ownerId).toBe('owner-a');
  });

  it('honors disabled detection rules without throwing and detects privileged follow-up activity', () => {
    const content = [
      '2026-12-18T10:00:00Z host sshd: Failed password for admin from 198.51.100.2 port 22',
      '2026-12-18T10:00:30Z host sshd: Failed password for admin from 198.51.100.2 port 22',
      '2026-12-18T10:01:00Z host sshd: Failed password for admin from 198.51.100.2 port 22',
      '2026-12-18T10:02:00Z host sudo: admin : COMMAND=/usr/bin/systemctl restart checkout',
    ].join('\n');
    const parsed = parseLog({ fileName: 'auth.log', content });
    const disabled = detectionRules.map((rule) => rule.ruleId === 'FW-AUTH-001' ? { ...rule, enabled: false } : rule);
    const findings = runDetections(parsed.events, disabled);
    expect(findings.some((finding) => finding.ruleId === 'FW-AUTH-001')).toBe(false);
    expect(findings.some((finding) => finding.ruleId === 'FW-PRIV-001')).toBe(true);
  });

  it('builds dashboard aggregates from the complete analysis data set', () => {
    const result = createWinterDemo();
    const dashboard = buildDashboardData({ analyses: [{ analysisId: result.analysisId, sourceFileName: 'wintercart-auth.log', status: 'completed', createdAt: result.createdAt, summary: result.summary }], events: result.events, findings: result.findings, incidents: result.incidents, unsupportedRecords: result.summary.unsupportedRecords });
    expect(dashboard.analysesCount).toBe(1);
    expect(dashboard.summary.normalizedRecords).toBe(result.summary.normalizedRecords);
    expect(dashboard.timeline.length).toBeGreaterThan(0);
    expect(dashboard.suspiciousIps.some((profile) => profile.riskScore > 0)).toBe(true);
  });

  it('keeps clean traffic unflagged and calculates denominators from all records', () => {
    const result = analyzeFiles([{ fileName: 'clean.log', content: '2026-12-18T10:00:00Z 10.0.0.4 GET /health 200\n2026-12-18T10:01:00Z 10.0.0.4 GET /assets/app.js 200' }]);
    expect(result.findings).toHaveLength(0);
    expect(result.summary.flaggedUniqueEvents).toBe(0);
    expect(result.summary.suspiciousEventPercent).toBe(0);
    expect(result.summary.totalIngestedRecords).toBe(2);
    expect(result.summary.parsingCoveragePercent).toBe(100);
  });
});
