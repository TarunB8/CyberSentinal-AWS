import { z } from 'zod';

export const severitySchema = z.enum(['Informational', 'Low', 'Medium', 'High', 'Critical']);
export type Severity = z.infer<typeof severitySchema>;

export const timestampQualitySchema = z.enum(['exact', 'normalized', 'missing', 'malformed']);
export type TimestampQuality = z.infer<typeof timestampQualitySchema>;

export const eventCategorySchema = z.enum([
  'authentication',
  'web',
  'privileged',
  'network',
  'cloud',
  'system',
  'unknown',
]);
export type EventCategory = z.infer<typeof eventCategorySchema>;

export const normalizedEventSchema = z.object({
  eventId: z.string(),
  workspaceId: z.string(),
  ownerId: z.string(),
  analysisId: z.string(),
  sourceFileId: z.string(),
  lineNumber: z.number().int().nonnegative(),
  originalTimestamp: z.string().nullable(),
  eventTimestamp: z.string().nullable(),
  ingestionTimestamp: z.string(),
  timestampQuality: timestampQualitySchema,
  logSourceType: z.string(),
  parserVersion: z.string(),
  hostname: z.string().nullable(),
  monitoredAsset: z.string().nullable(),
  sourceIp: z.string().nullable(),
  destinationIp: z.string().nullable(),
  sourcePort: z.number().int().nullable(),
  destinationPort: z.number().int().nullable(),
  username: z.string().nullable(),
  authenticationOutcome: z.enum(['success', 'failure', 'unknown']).nullable(),
  eventCategory: eventCategorySchema,
  eventAction: z.string(),
  httpMethod: z.string().nullable(),
  requestPath: z.string().nullable(),
  httpStatusCode: z.number().int().nullable(),
  userAgent: z.string().nullable(),
  eventDuration: z.number().nullable(),
  severity: severitySchema,
  riskScore: z.number().min(0).max(100),
  matchedRuleIds: z.array(z.string()),
  mitreAttackRefs: z.array(z.string()),
  sanitizedEvidence: z.string(),
  rawEvidenceReference: z.string(),
});
export type NormalizedSecurityEvent = z.infer<typeof normalizedEventSchema>;

export const detectionFindingSchema = z.object({
  findingId: z.string(),
  analysisId: z.string(),
  ruleId: z.string(),
  ruleVersion: z.string(),
  title: z.string(),
  severity: severitySchema,
  riskContribution: z.number().min(0).max(100),
  confidence: z.number().min(0).max(1),
  explanation: z.string(),
  benignExplanation: z.string(),
  recommendedSteps: z.array(z.string()),
  matchedEventIds: z.array(z.string()),
  evidence: z.array(z.string()),
  firstObserved: z.string().nullable(),
  lastObserved: z.string().nullable(),
  windowMinutes: z.number().nonnegative(),
  observedValue: z.number().nullable(),
  threshold: z.number().nullable(),
  affectedAsset: z.string().nullable(),
  affectedAccount: z.string().nullable(),
  mitreAttackRefs: z.array(z.string()),
});
export type DetectionFinding = z.infer<typeof detectionFindingSchema>;

export const incidentStatusSchema = z.enum([
  'New',
  'Under Investigation',
  'Escalated',
  'Containment Recommended',
  'Resolved',
  'False Positive',
]);
export type IncidentStatus = z.infer<typeof incidentStatusSchema>;

export const incidentSchema = z.object({
  incidentId: z.string(),
  analysisId: z.string(),
  title: z.string(),
  severity: severitySchema,
  priority: z.enum(['P1', 'P2', 'P3', 'P4']),
  status: incidentStatusSchema,
  confidence: z.number().min(0).max(1),
  riskScore: z.number().min(0).max(100),
  firstObserved: z.string().nullable(),
  lastObserved: z.string().nullable(),
  affectedAccounts: z.array(z.string()),
  affectedHosts: z.array(z.string()),
  affectedAssets: z.array(z.string()),
  sourceIps: z.array(z.string()),
  findingIds: z.array(z.string()),
  eventIds: z.array(z.string()),
  explanation: z.string(),
  timeline: z.array(z.object({ timestamp: z.string().nullable(), label: z.string(), eventId: z.string().nullable() })),
  analystNotes: z.array(z.object({ id: z.string(), body: z.string(), author: z.string(), createdAt: z.string() })),
  activity: z.array(z.object({ timestamp: z.string(), action: z.string(), actor: z.string() })),
});
export type Incident = z.infer<typeof incidentSchema>;

export interface IpProfile {
  ip: string;
  classification: 'public' | 'private' | 'loopback' | 'reserved' | 'invalid' | 'unknown';
  location?: string;
  enrichmentProvider?: string | null;
  enrichedAt?: string | null;
  riskScore: number;
  severity: Severity;
  totalEvents: number;
  flaggedEvents: number;
  requests: number;
  failedAuth: number;
  successfulAuth: number;
  targetedAccounts: string[];
  affectedHosts: string[];
  firstSeen: string | null;
  lastSeen: string | null;
  requestPaths: string[];
  responseCodes: Record<string, number>;
  relatedIncidentIds: string[];
  matchedRuleIds: string[];
}

export interface AnalysisSummary {
  totalIngestedRecords: number;
  normalizedRecords: number;
  unsupportedRecords: number;
  flaggedUniqueEvents: number;
  totalUniqueSourceIps: number;
  flaggedUniqueIps: number;
  successfulAuthenticationAttempts: number;
  failedAuthenticationAttempts: number;
  totalFindings: number;
  correlatedIncidents: number;
  highAndCriticalIncidents: number;
  parsingCoveragePercent: number | null;
  suspiciousEventPercent: number | null;
  suspiciousIpPercent: number | null;
  overallRiskScore: number;
  baseline: { available: boolean; sampleSize: number; message: string };
  totalMalformedRecords?: number;
  eligibleRecords?: number;
  successfullyNormalizedRecords?: number;
  missingTimestampRecords?: number;
  malformedTimestampRecords?: number;
  firstRecordedEvent?: string | null;
  lastRecordedEvent?: string | null;
  observationDurationSeconds?: number | null;
  peakRequestInterval?: { bucket: string; count: number } | null;
  peakAuthenticationFailureInterval?: { bucket: string; count: number } | null;
  categoryDistribution?: Record<string, number>;
  severityDistribution?: Record<Severity, number>;
}

export interface ParseReport {
  sourceFileId: string;
  fileName: string;
  format: string;
  confidence: number;
  totalRecords: number;
  normalizedRecords: number;
  malformedRecords: number;
  unsupportedRecords: number;
  warnings: string[];
  sha256: string;
}

export interface AiAssessment {
  status: 'completed' | 'unavailable' | 'disabled';
  modelId: string;
  region: string;
  generatedAt: string;
  sampleBased: true;
  formats?: Array<{ name: string; confidence: number; evidence: string }>;
  summary?: string;
  observations?: string[];
  recommendations?: string[];
  limitations?: string[];
  reason?: string;
  code?: string;
  sampledLines?: number;
  totalLines?: number;
  requestId?: string;
  inputTokens?: number;
  outputTokens?: number;
}

export interface AnalysisResult {
  aiAssessment?: AiAssessment;
  analysisId: string;
  workspaceId: string;
  ownerId: string;
  createdAt: string;
  periodStart: string | null;
  periodEnd: string | null;
  parseReports: ParseReport[];
  events: NormalizedSecurityEvent[];
  findings: DetectionFinding[];
  incidents: Incident[];
  ipProfiles: IpProfile[];
  summary: AnalysisSummary;
  isSyntheticDemo: boolean;
}

export interface DashboardData {
  generatedAt: string;
  analysesCount: number;
  summary: AnalysisSummary;
  timeline: Array<{ bucket: string; count: number }>;
  severityDistribution: Record<Severity, number>;
  categoryDistribution: Record<string, number>;
  suspiciousIps: IpProfile[];
  recentAnalyses: Array<{
    analysisId: string;
    sourceFileName: string | null;
    status: string;
    createdAt: string;
    updatedAt: string | null;
    summary: AnalysisSummary | null;
  }>;
  truncated: boolean;
}

export const severityOrder: Record<Severity, number> = {
  Informational: 0,
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

export function highestSeverity(values: Severity[]): Severity {
  return values.reduce<Severity>((best, value) => (severityOrder[value] > severityOrder[best] ? value : best), 'Informational');
}
