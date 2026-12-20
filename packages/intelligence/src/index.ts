import type { IpProfile } from '@frostwatch/schema';

export function classifyIpForDisplay(ip: string): IpProfile['classification'] {
  if (ip === '127.0.0.1' || ip === '::1') return 'loopback';
  if (/^10\.|^192\.168\.|^172\.(?:1[6-9]|2\d|3[01])\.|^fd[0-9a-f]{2}:/i.test(ip)) return 'private';
  if (/^(?:169\.254\.|224\.|239\.)/.test(ip)) return 'reserved';
  if (/^(?:\d{1,3}\.){3}\d{1,3}$|:/.test(ip)) return 'public';
  return 'invalid';
}

export function summarizeForCopilot(question: string, context: { findings: number; incidents: number; suspiciousIps: number; highIncidents: number; riskScore: number }): string {
  const normalizedQuestion = question.toLowerCase();
  const facts = `The selected analysis contains ${context.findings} findings, ${context.incidents} correlated incidents, ${context.suspiciousIps} flagged source IPs and ${context.highIncidents} high-or-critical incidents. The explainable risk score is ${context.riskScore}/100.`;
  if (normalizedQuestion.includes('immediate') || normalizedQuestion.includes('priority')) return `${facts} Prioritize high-confidence incidents that combine authentication bursts with a successful login, privileged activity, or suspicious web evidence. Validate ownership and session context before containment.`;
  if (normalizedQuestion.includes('ip')) return `${facts} Start with the flagged IP profiles and compare their request paths, response-code distribution, targeted accounts and first/last observed times. Public or cloud-hosted classification is context, not proof of malicious intent.`;
  return `${facts} FrostWatch separates observed evidence from interpretation. Review the matched events, detection window, threshold and benign explanation attached to each finding before taking action.`;
}
