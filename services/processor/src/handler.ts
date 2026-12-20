import { createHash, randomUUID } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { assessLog } from '../../shared/bedrock';
import { GetObjectCommand, S3Client } from '@aws-sdk/client-s3';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, PutCommand, QueryCommand, UpdateCommand } from '@aws-sdk/lib-dynamodb';
import { analyzeFiles } from '@frostwatch/analysis';
import { decodeLogBuffer } from '@frostwatch/parsers';
import { detectionRules, type DetectionRule } from '@frostwatch/detection';
import { buildDashboardData } from '@frostwatch/correlation';
import type { DetectionFinding, Incident, IpProfile, NormalizedSecurityEvent } from '@frostwatch/schema';

type S3Event = { Records?: Array<{ s3?: { bucket?: { name?: string }; object?: { key?: string } } }> };
type Item = Record<string, any> & { ownerId: string; sortKey: string; entityType?: string };

const region = process.env.AWS_REGION ?? 'ap-south-1';
const tableName = process.env.ANALYSES_TABLE_NAME ?? 'frostwatch-analyses';
const s3 = new S3Client({ region });
const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({ region }), { marshallOptions: { removeUndefinedValues: true } });
const MAX_BYTES = 10 * 1024 * 1024;
const MAX_NORMALIZED_EVENTS = 25_000;

function decodeKey(value: string): string { return decodeURIComponent(value.replace(/\+/g, ' ')); }
function chunks<T>(items: T[], size: number): T[][] { const output: T[][] = []; for (let index = 0; index < items.length; index += size) output.push(items.slice(index, index + size)); return output; }
function ownerFromKey(key: string): string { return key.split('/')[1] ?? 'unknown-owner'; }
function analysisFromKey(key: string): string { return key.split('/')[2] ?? `analysis-${Date.now()}`; }

async function setStatus(ownerId: string, analysisId: string, status: string, progressPercent: number, errorMessage?: string) {
  await ddb.send(new UpdateCommand({ TableName: tableName, Key: { ownerId, sortKey: `ANALYSIS#${analysisId}` }, UpdateExpression: 'SET #status = :status, progressPercent = :progress, updatedAt = :updatedAt' + (errorMessage ? ', errorMessage = :errorMessage' : ''), ExpressionAttributeNames: { '#status': 'status' }, ExpressionAttributeValues: { ':status': status, ':progress': progressPercent, ':updatedAt': new Date().toISOString(), ...(errorMessage ? { ':errorMessage': errorMessage.slice(0, 500) } : {}) } }));
}

async function loadRules(ownerId: string): Promise<DetectionRule[]> {
  const result = await ddb.send(new QueryCommand({ TableName: tableName, KeyConditionExpression: 'ownerId = :ownerId AND begins_with(sortKey, :prefix)', ExpressionAttributeValues: { ':ownerId': ownerId, ':prefix': 'DETECTION#' }, Limit: 100 }));
  const overrides = new Map((result.Items ?? []).map((item) => [String(item.ruleId), item]));
  return detectionRules.map((rule) => ({ ...rule, ...(overrides.get(rule.ruleId) ?? {}) }));
}

async function queryOwnerItems(ownerId: string): Promise<Item[]> {
  const items: Item[] = []; let lastKey: Record<string, unknown> | undefined;
  do { const result = await ddb.send(new QueryCommand({ TableName: tableName, KeyConditionExpression: 'ownerId = :ownerId', ExpressionAttributeValues: { ':ownerId': ownerId }, ExclusiveStartKey: lastKey as never, Limit: 1_000 })); items.push(...(result.Items ?? []) as Item[]); lastKey = result.LastEvaluatedKey as Record<string, unknown> | undefined; } while (lastKey && items.length < 100_000);
  return items;
}

async function persistDashboard(ownerId: string) {
  const items = await queryOwnerItems(ownerId);
  const analyses = items.filter((item) => item.entityType === 'analysis');
  const events = items.filter((item) => item.entityType === 'event') as unknown as NormalizedSecurityEvent[];
  const findings = items.filter((item) => item.entityType === 'finding') as unknown as DetectionFinding[];
  const incidents = items.filter((item) => item.entityType === 'incident') as unknown as Incident[];
  const data = buildDashboardData({ analyses: analyses as unknown as Array<{ analysisId: string; sourceFileName?: string | null; status: string; createdAt: string; updatedAt?: string | null; summary?: any }>, events, findings, incidents, unsupportedRecords: analyses.reduce((total, item) => total + Number(item.summary?.unsupportedRecords ?? 0), 0) });
  await ddb.send(new PutCommand({ TableName: tableName, Item: { ownerId, sortKey: 'DASHBOARD', entityType: 'dashboard', data, generatedAt: data.generatedAt } }));
}

async function processRecord(record: { s3?: { bucket?: { name?: string }; object?: { key?: string } } }) {
  const bucket = record.s3?.bucket?.name;
  const key = record.s3?.object?.key ? decodeKey(record.s3.object.key) : '';
  if (!bucket || !key || !/^private\/[^/]+\/[^/]+\/input\//.test(key)) return { skipped: true };
  const ownerId = ownerFromKey(key); const analysisId = analysisFromKey(key);
  const current = await ddb.send(new GetCommand({ TableName: tableName, Key: { ownerId, sortKey: `ANALYSIS#${analysisId}` } }));
  if (!current.Item) return { skipped: true, reason: 'analysis-not-found' };
  if (['processing', 'parsing', 'detecting', 'correlating', 'persisting', 'completed', 'partially_completed'].includes(String(current.Item.status))) return { skipped: true, reason: `already-${current.Item.status}` };
  const processingStartedAt = new Date().toISOString();
  try {
    await ddb.send(new UpdateCommand({ TableName: tableName, Key: { ownerId, sortKey: `ANALYSIS#${analysisId}` }, UpdateExpression: 'SET #status = :status, progressPercent = :progress, processingStartedAt = :processingStartedAt, updatedAt = :updatedAt', ExpressionAttributeNames: { '#status': 'status' }, ExpressionAttributeValues: { ':status': 'processing', ':progress': 10, ':processingStartedAt': processingStartedAt, ':updatedAt': processingStartedAt, ':created': 'created', ':queued': 'queued', ':uploading': 'uploading', ':failed': 'failed' }, ConditionExpression: '#status IN (:created, :queued, :uploading, :failed)', ReturnValues: 'NONE' }));
  } catch (error) { if ((error as { name?: string }).name === 'ConditionalCheckFailedException') return { skipped: true, reason: 'claimed-by-another-worker' }; throw error; }
  const object = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
  const contentLength = Number(object.ContentLength ?? 0);
  if (contentLength > MAX_BYTES) { await setStatus(ownerId, analysisId, 'failed', 100, 'The uploaded object exceeded the 10 MB processing limit.'); return { failed: true, analysisId }; }
  const bytes = await object.Body?.transformToByteArray();
  if (!bytes?.length) throw new Error('The uploaded file is empty. Choose a non-empty log export.');
  if (bytes.length > MAX_BYTES) throw new Error('The uploaded file exceeds the 10 MB limit.');
  const contentHash = createHash('sha256').update(bytes).digest('hex');
  if (current.Item.contentHash && current.Item.contentHash !== contentHash) throw new Error('The uploaded bytes do not match the selected file. Upload the file again.');
  let decodedBytes = bytes;
  if (bytes[0] === 0x1f && bytes[1] === 0x8b) {
    try { decodedBytes = gunzipSync(bytes, { maxOutputLength: MAX_BYTES }); }
    catch { throw new Error('The gzip file is damaged or expands beyond the 10 MB limit. Export a smaller log file.'); }
  }
  const body = decodeLogBuffer(decodedBytes);
  await setStatus(ownerId, analysisId, 'parsing', 25);
  const rules = await loadRules(ownerId);
  const fileName = String(current.Item.sourceFileName ?? key.split('/').at(-1) ?? 'upload.log');
  const result = analyzeFiles([{ fileName, content: body, sourceFileId: String(current.Item.sourceFileId), monitoredAsset: object.Metadata?.['monitored-asset'], hostname: object.Metadata?.hostname }], { workspaceId: ownerId, ownerId, analysisId, rules });
  if (!result.events.length) throw new Error('No log records could be extracted. Export the source as text, JSON or delimited records.');
  if (result.events.length > MAX_NORMALIZED_EVENTS) { await setStatus(ownerId, analysisId, 'failed', 100, `The file produced more than the ${MAX_NORMALIZED_EVENTS} normalized-event safety limit.`); return { failed: true, analysisId }; }
  await setStatus(ownerId, analysisId, 'detecting', 45);
  await setStatus(ownerId, analysisId, 'correlating', 65);
  let aiAssessment;
  try {
    aiAssessment = await assessLog({ content: body, facts: { parseReports: result.parseReports, normalizedRecords: result.events.length, findings: result.findings.slice(0, 15).map(item => ({ title: item.title, severity: item.severity, explanation: item.explanation })), incidents: result.incidents.length, missingTimestamps: result.summary.missingTimestampRecords } });
    await ddb.send(new UpdateCommand({ TableName: tableName, Key: { ownerId, sortKey: `ANALYSIS#${analysisId}` }, UpdateExpression: 'SET aiAssessment = :ai', ExpressionAttributeValues: { ':ai': aiAssessment } }));
  } catch (error) {
    aiAssessment = { status: 'unavailable' as const, modelId: process.env.BEDROCK_MODEL_ID ?? '', region, generatedAt: new Date().toISOString(), sampleBased: true as const, code: 'PERSISTENCE_ERROR', reason: 'The AI assessment could not be saved. The deterministic log analysis completed and remains available.' };
    console.error(JSON.stringify({ message: 'bedrock_assessment_persistence_failed', analysisId, error: error instanceof Error ? error.message : 'unknown' }));
  }
  await setStatus(ownerId, analysisId, 'persisting', 80);
  const now = new Date().toISOString();
  const finalStatus = result.parseReports.some((parseReport) => parseReport.malformedRecords > 0 || parseReport.unsupportedRecords > 0) ? 'partially_completed' : 'completed';
  const processingDurationMs = Math.max(0, Date.parse(now) - Date.parse(processingStartedAt));
  const items: Item[] = [
    ...result.events.map((item) => ({ ...item, ownerId, sortKey: `ANALYSIS#${analysisId}#EVENT#${item.eventId}`, entityType: 'event', gsi1pk: `OWNER#${ownerId}#EVENT`, gsi1sk: item.eventTimestamp ?? item.ingestionTimestamp })),
    ...result.findings.map((item) => ({ ...item, ownerId, sortKey: `ANALYSIS#${analysisId}#FINDING#${item.findingId}`, entityType: 'finding', gsi1pk: `OWNER#${ownerId}#FINDING`, gsi1sk: item.firstObserved ?? now })),
    ...result.ipProfiles.map((item) => ({ ...item, ownerId, analysisId, sortKey: `ANALYSIS#${analysisId}#IP#${encodeURIComponent(item.ip)}`, entityType: 'ip-profile', gsi1pk: `OWNER#${ownerId}#IP`, gsi1sk: item.lastSeen ?? now })),
    ...result.incidents.map((item) => ({ ...item, ownerId, sortKey: `INCIDENT#${item.incidentId}`, entityType: 'incident', gsi1pk: `OWNER#${ownerId}#INCIDENT`, gsi1sk: item.lastObserved ?? now })),
  ];
  for (const itemChunk of chunks(items, 25)) await Promise.all(itemChunk.map((item) => ddb.send(new PutCommand({ TableName: tableName, Item: item }))));
  const report = result.parseReports[0];
  await Promise.all([
    ddb.send(new UpdateCommand({ TableName: tableName, Key: { ownerId, sortKey: `ANALYSIS#${analysisId}` }, UpdateExpression: 'SET #status = :status, progressPercent = :progress, updatedAt = :updatedAt, processingCompletedAt = :processingCompletedAt, processingDurationMs = :processingDurationMs, summary = :summary, parseReports = :parseReports, periodStart = :periodStart, periodEnd = :periodEnd, parserVersion = :parserVersion, totalIngestedRecords = :totalIngestedRecords, contentHash = :contentHash', ExpressionAttributeNames: { '#status': 'status' }, ExpressionAttributeValues: { ':status': finalStatus, ':progress': 100, ':updatedAt': now, ':processingCompletedAt': now, ':processingDurationMs': processingDurationMs, ':summary': result.summary, ':parseReports': result.parseReports, ':periodStart': result.periodStart, ':periodEnd': result.periodEnd, ':parserVersion': report?.format ?? 'unknown', ':totalIngestedRecords': result.summary.totalIngestedRecords, ':contentHash': contentHash } })),
    ddb.send(new UpdateCommand({ TableName: tableName, Key: { ownerId, sortKey: `ANALYSIS#${analysisId}#FILE#${String(current.Item.sourceFileId)}` }, UpdateExpression: 'SET #status = :status, updatedAt = :updatedAt, parseReport = :parseReport, contentHash = :contentHash', ExpressionAttributeNames: { '#status': 'status' }, ExpressionAttributeValues: { ':status': finalStatus, ':updatedAt': now, ':parseReport': report ?? null, ':contentHash': contentHash } })),
  ]);
  await persistDashboard(ownerId);
  await ddb.send(new PutCommand({ TableName: tableName, Item: { ownerId, sortKey: `AUDIT#${now}#${randomUUID()}`, entityType: 'audit', action: 'analysis_completed', actor: 'FrostWatch processor', createdAt: now, analysisId, normalizedRecords: result.events.length, findings: result.findings.length, incidents: result.incidents.length } }));
  return { completed: true, analysisId, normalizedRecords: result.events.length };
}

export async function handler(event: S3Event) {
  const processed: unknown[] = []; const records = event.Records ?? [];
  for (const record of records) {
    try { processed.push(await processRecord(record)); } catch (error) {
      const key = record.s3?.object?.key ? decodeKey(record.s3.object.key) : ''; const ownerId = ownerFromKey(key); const analysisId = analysisFromKey(key);
      try { await setStatus(ownerId, analysisId, 'failed', 100, error instanceof Error ? error.message : 'Processing failed.'); } catch { /* retain the original failure for the Lambda retry path */ }
      console.error(JSON.stringify({ message: 'processor_record_failed', analysisId, error: error instanceof Error ? error.message : 'unknown' }));
      processed.push({ failed: true, analysisId });
    }
  }
  return { processed, recordCount: records.length };
}
