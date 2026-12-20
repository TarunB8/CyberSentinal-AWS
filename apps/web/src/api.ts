import { Amplify } from 'aws-amplify';
import { autoSignIn, confirmResetPassword, confirmSignIn, confirmSignUp, fetchAuthSession, getCurrentUser, resendSignUpCode, resetPassword, signIn, signOut, signUp } from 'aws-amplify/auth';
import type { SignInOutput } from 'aws-amplify/auth';
import { decodeLogBuffer } from '@frostwatch/parsers';
import type { AnalysisResult, DashboardData, DetectionFinding, Incident, IpProfile, NormalizedSecurityEvent, ParseReport } from '@frostwatch/schema';

const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, '') ?? '';
const userPoolId = import.meta.env.VITE_COGNITO_USER_POOL_ID as string | undefined;
const userPoolClientId = import.meta.env.VITE_COGNITO_CLIENT_ID as string | undefined;

export const awsMode = Boolean(apiBaseUrl || userPoolId || userPoolClientId);
export const awsConfigured = Boolean(apiBaseUrl && userPoolId && userPoolClientId);
export const awsConfigurationError = awsMode && !awsConfigured ? 'AWS mode requires VITE_API_BASE_URL, VITE_COGNITO_USER_POOL_ID and VITE_COGNITO_CLIENT_ID.' : null;

if (awsConfigured) {
  Amplify.configure({ Auth: { Cognito: { userPoolId: userPoolId!, userPoolClientId: userPoolClientId!, loginWith: { email: true }, signUpVerificationMethod: 'code' } } });
}

export interface AuthUser { username: string; userId?: string; }
export interface AnalysisListItem { aiAssessment?: AnalysisResult['aiAssessment']; ownerId: string; sortKey: string; entityType: 'analysis'; analysisId: string; status: string; progressPercent?: number; createdAt: string; updatedAt?: string; sourceFileName?: string; sourceKey?: string; summary?: AnalysisResult['summary']; errorMessage?: string; periodStart?: string | null; periodEnd?: string | null; parseReports?: ParseReport[]; }
export interface AnalysisResponse { item: AnalysisListItem; events: NormalizedSecurityEvent[]; findings: DetectionFinding[]; ipProfiles: IpProfile[]; incidents: Incident[]; truncated: boolean; }
export interface AnalysisPage { items: AnalysisListItem[]; nextToken: string | null; }
export interface Paged<T> { items: T[]; nextToken: string | null; }
export interface DetectionSetting { ruleId: string; version: string; name: string; description: string; category: string; defaultSeverity: string; enabled: boolean; windowMinutes: number; threshold: number | null; }

export type CognitoUserAttributes = Record<string, string>;

export const cognitoPasswordPolicy = {
  minimumLength: 12,
  requireLowercase: true,
  requireUppercase: true,
  requireNumber: true,
  requireSymbol: true,
};

export function validateCognitoPassword(password: string): string[] {
  const errors: string[] = [];
  if (password.length < cognitoPasswordPolicy.minimumLength) errors.push(`Use at least ${cognitoPasswordPolicy.minimumLength} characters.`);
  if (cognitoPasswordPolicy.requireUppercase && !/[A-Z]/.test(password)) errors.push('Include at least one uppercase letter.');
  if (cognitoPasswordPolicy.requireLowercase && !/[a-z]/.test(password)) errors.push('Include at least one lowercase letter.');
  if (cognitoPasswordPolicy.requireNumber && !/[0-9]/.test(password)) errors.push('Include at least one number.');
  if (cognitoPasswordPolicy.requireSymbol && !/[^A-Za-z0-9]/.test(password)) errors.push('Include at least one symbol.');
  return errors;
}

export function authErrorMessage(cause: unknown): string {
  const error = cause as { name?: string; message?: string } | null;
  const name = error?.name ?? '';
  const message = error?.message ?? '';
  if (name === 'NotAuthorizedException') return 'The email or password is incorrect, or this sign-in challenge has expired. Start again and retry.';
  if (name === 'UserNotConfirmedException') return 'This account is not confirmed. Use the email confirmation code to finish setup.';
  if (name === 'PasswordResetRequiredException') return 'Cognito requires a password reset before this account can sign in.';
  if (name === 'CodeMismatchException') return 'That verification code is incorrect. Check the latest code and try again.';
  if (name === 'ExpiredCodeException') return 'That verification code has expired. Request a new code and try again.';
  if (name === 'InvalidPasswordException') return 'The password does not meet the Cognito password policy.';
  if (name === 'UsernameExistsException') return 'An account with this email already exists. Sign in or recover its password.';
  if (name === 'TooManyRequestsException' || name === 'LimitExceededException') return 'Too many authentication attempts were made. Wait briefly and try again.';
  if (name === 'MFAMethodNotFoundException') return 'The requested MFA method is not configured for this account.';
  if (name === 'CodeDeliveryFailureException') return 'Cognito could not deliver the verification code. Check the account contact details.';
  if (message.includes('session') && message.includes('expired')) return 'This Cognito sign-in session expired. Start sign-in again.';
  return message || 'Cognito authentication failed. Try again.';
}

async function authHeaders(): Promise<Record<string, string>> {
  const session = await fetchAuthSession();
  const token = session.tokens?.idToken?.toString();
  if (!token) throw new Error('Your Cognito session has expired. Sign in again.');
  return { Authorization: `Bearer ${token}` };
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  if (!awsConfigured) throw new Error('AWS mode is not configured.');
  const headers = { ...(init.body ? { 'content-type': 'application/json' } : {}), ...(await authHeaders()), ...(init.headers ?? {}) } as Record<string, string>;
  let result: Response;
  try { result = await fetch(`${apiBaseUrl}${path}`, { ...init, headers, signal: init.signal ?? AbortSignal.timeout(35_000) }); }
  catch (error) {
    if (init.signal?.aborted) throw error;
    if ((error as Error).name === 'TimeoutError') throw new Error('The service took too long to respond. Check analysis history before retrying an upload.');
    throw new Error('Could not connect to the analysis service. Check your connection and reload this page. If it continues, the frontend origin may need to be allowed by the API.');
  }
  const text = await result.text();
  let body: unknown = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = text; }
  if (result.status === 401) { await signOut().catch(() => undefined); throw new Error('Your Cognito session has expired. Sign in again.'); }
  if (!result.ok) throw new Error(typeof body === 'object' && body && 'message' in body ? String((body as { message: unknown }).message) : `AWS API request failed (${result.status}).`);
  return body as T;
}

export async function currentUser(): Promise<AuthUser | null> {
  if (!awsConfigured) return null;
  try { const user = await getCurrentUser(); return { username: user.username, userId: user.userId }; } catch { return null; }
}

export async function signInUser(email: string, password: string): Promise<SignInOutput> { return signIn({ username: email, password }); }
export async function autoSignInUser(): Promise<SignInOutput> { return autoSignIn(); }
export async function confirmSignInStep(challengeResponse: string, userAttributes?: CognitoUserAttributes): Promise<SignInOutput> {
  return confirmSignIn({ challengeResponse, options: userAttributes && Object.keys(userAttributes).length ? { userAttributes } : undefined });
}
export async function signUpUser(email: string, password: string, displayName: string) { return signUp({ username: email, password, options: { userAttributes: { email, name: displayName }, autoSignIn: true } }); }
export async function confirmUser(email: string, code: string) { return confirmSignUp({ username: email, confirmationCode: code }); }
export async function resendConfirmation(email: string) { return resendSignUpCode({ username: email }); }
export async function requestPasswordReset(email: string) { return resetPassword({ username: email }); }
export async function confirmPasswordReset(email: string, confirmationCode: string, newPassword: string) { return confirmResetPassword({ username: email, confirmationCode, newPassword }); }
export async function signOutUser() { await signOut(); }
export async function verifyAuthenticatedApiAccess(): Promise<void> { await getDashboard(); }

export async function getDashboard(): Promise<DashboardData> { const result = await apiFetch<{ data: DashboardData }>('/dashboard'); return result.data; }
export async function getAnalyses(cursor?: string): Promise<AnalysisPage> { return apiFetch<AnalysisPage>(`/analyses?limit=50${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`); }
export async function getAnalysis(analysisId: string): Promise<AnalysisResult> { const result = await apiFetch<AnalysisResponse>(`/analyses/${encodeURIComponent(analysisId)}`); return toAnalysisResult(result); }
export async function getStatus(analysisId: string): Promise<AnalysisListItem> { const result = await apiFetch<{ item: AnalysisListItem }>(`/analyses/${encodeURIComponent(analysisId)}/status`); return result.item; }
export async function getEvents(analysisId: string, params: { q?: string; severity?: string; category?: string; cursor?: string } = {}): Promise<Paged<NormalizedSecurityEvent>> { return apiFetch<Paged<NormalizedSecurityEvent>>(`/analyses/${encodeURIComponent(analysisId)}/events?limit=50${queryParams(params)}`); }
export async function getFindings(analysisId: string, params: { q?: string; severity?: string; cursor?: string } = {}): Promise<Paged<DetectionFinding>> { return apiFetch<Paged<DetectionFinding>>(`/analyses/${encodeURIComponent(analysisId)}/findings?limit=50${queryParams(params)}`); }
export async function getIps(analysisId: string, params: { q?: string; cursor?: string } = {}): Promise<Paged<IpProfile>> { return apiFetch<Paged<IpProfile>>(`/analyses/${encodeURIComponent(analysisId)}/ips?limit=50${queryParams(params)}`); }
export async function getIncidents(params: { status?: string; cursor?: string } = {}): Promise<Paged<Incident>> { return apiFetch<Paged<Incident>>(`/incidents?limit=100${queryParams(params)}`); }
export async function getIncident(incidentId: string): Promise<Incident> { const result = await apiFetch<{ item: Incident }>(`/incidents/${encodeURIComponent(incidentId)}`); return result.item; }
export async function updateIncident(incidentId: string, input: { status?: Incident['status']; title?: string }) { const result = await apiFetch<{ item: Incident }>(`/incidents/${encodeURIComponent(incidentId)}`, { method: 'PATCH', body: JSON.stringify(input) }); return result.item; }
export async function addIncidentNote(incidentId: string, body: string) { return apiFetch<{ note: Incident['analystNotes'][number] }>(`/incidents/${encodeURIComponent(incidentId)}/notes`, { method: 'POST', body: JSON.stringify({ body }) }); }
export async function reviewWithBedrock(analysisId: string) { return apiFetch<{ aiAssessment: NonNullable<AnalysisResult['aiAssessment']> }>(`/analyses/${encodeURIComponent(analysisId)}/ai-review`, { method: 'POST', body: '{}' }); }
export async function askCopilot(analysisId: string, question: string) { return apiFetch<{ status: string; answer?: string; reason?: string; observedFacts?: unknown }>(`/copilot/${encodeURIComponent(analysisId)}`, { method: 'POST', body: JSON.stringify({ analysisId, question }) }); }
export async function getDetectionSettings(): Promise<DetectionSetting[]> { const result = await apiFetch<{ items: DetectionSetting[] }>('/settings/detection'); return result.items; }
export async function updateDetectionSetting(ruleId: string, input: Partial<Pick<DetectionSetting, 'enabled' | 'threshold' | 'windowMinutes'>>) { const result = await apiFetch<{ item: DetectionSetting }>(`/settings/detection/${encodeURIComponent(ruleId)}`, { method: 'PATCH', body: JSON.stringify(input) }); return result.item; }
export async function getProfile() { const result = await apiFetch<{ item: { displayName: string; timeZone: string; email?: string } }>('/me'); return result.item; }
export async function updateProfile(input: { displayName: string; timeZone: string }) { const result = await apiFetch<{ item: { displayName: string; timeZone: string } }>('/me', { method: 'PATCH', body: JSON.stringify(input) }); return result.item; }
export async function deleteAnalysis(analysisId: string) { await apiFetch(`/analyses/${encodeURIComponent(analysisId)}`, { method: 'DELETE' }); }
export async function createReport(analysisId: string, format: 'csv' | 'json') { return apiFetch<{ downloadPath: string }>(`/analyses/${encodeURIComponent(analysisId)}/report`, { method: 'POST', body: JSON.stringify({ format, title: 'FrostWatch analysis report' }) }); }

export async function uploadFile(file: File, options: { monitoredAsset?: string; hostname?: string; onProgress: (progress: number) => void; onCreated?: (analysisId: string) => void }): Promise<AnalysisListItem> {
  if (!file.size) throw new Error(`${file.name} is empty. Choose a non-empty log file.`);
  if (file.size > 10 * 1024 * 1024) throw new Error(`${file.name} exceeds the 10 MB limit. Split the export into smaller files.`);
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!(bytes[0] === 0x1f && bytes[1] === 0x8b)) decodeLogBuffer(bytes);
  const contentHash = await sha256(file);
  const created = await apiFetch<{ analysisId: string; duplicate?: boolean; uploadUrl: string; uploadHeaders: Record<string, string> }>('/analyses/uploads', { method: 'POST', body: JSON.stringify({ fileName: file.name, contentType: file.type || 'text/plain', sizeBytes: file.size, contentHash, monitoredAsset: options.monitoredAsset, hostname: options.hostname }) });
  options.onCreated?.(created.analysisId);
  if (created.duplicate) { options.onProgress(100); return getStatus(created.analysisId); }
  await apiFetch(`/analyses/${encodeURIComponent(created.analysisId)}/upload-start`, { method: 'POST', body: '{}' });
  await putToS3(created.uploadUrl, created.uploadHeaders, file, (progress) => options.onProgress(Math.round(progress * 0.3)));
  // S3 triggers processing independently; a failed acknowledgement must not
  // turn an already-accepted object into a failed upload in the interface.
  await apiFetch(`/analyses/${encodeURIComponent(created.analysisId)}/upload-complete`, { method: 'POST', body: '{}' }).catch(() => undefined);
  let consecutiveErrors = 0;
  for (let attempt = 0; attempt < 90; attempt += 1) {
    let status: AnalysisListItem;
    try { status = await getStatus(created.analysisId); consecutiveErrors = 0; }
    catch (error) { if (++consecutiveErrors >= 3) throw error; await new Promise((resolve) => window.setTimeout(resolve, 2_000)); continue; }
    options.onProgress(30 + Math.round((status.progressPercent ?? 0) * 0.7));
    if (status.status === 'completed' || status.status === 'partially_completed') return status;
    if (status.status === 'failed') throw new Error(status.errorMessage ?? 'AWS processing failed.');
    await new Promise((resolve) => window.setTimeout(resolve, 2_000));
  }
  throw new Error('Analysis is still processing. Refresh the analysis history to continue monitoring it.');
}

async function putToS3(url: string, headers: Record<string, string>, file: File, onProgress: (progress: number) => void): Promise<void> {
  await new Promise<void>((resolve, reject) => { const request = new XMLHttpRequest(); request.open('PUT', url); request.timeout = 120_000; Object.entries(headers).forEach(([key, value]) => request.setRequestHeader(key, value)); request.upload.onprogress = (event) => { if (event.lengthComputable) onProgress(Math.round((event.loaded / event.total) * 100)); }; request.onload = () => request.status >= 200 && request.status < 300 ? resolve() : reject(new Error(request.status === 403 ? 'The secure upload link expired or was rejected. Select the file again to get a fresh link.' : `The storage service rejected the upload (${request.status}). Try again.`)); request.onerror = () => reject(new Error('Could not reach upload storage. Check your connection; if this persists, the frontend origin must be allowed by S3.')); request.ontimeout = () => reject(new Error('The file upload timed out. Check your connection and retry.')); request.onabort = () => reject(new Error('The file upload was cancelled.')); request.send(file); });
}

export async function downloadReport(analysisId: string, format: 'csv' | 'json'): Promise<Blob> {
  const headers = await authHeaders(); const result = await fetch(`${apiBaseUrl}/analyses/${encodeURIComponent(analysisId)}/report?format=${format}`, { headers }); if (!result.ok) throw new Error(`Report download failed (${result.status}).`); return result.blob();
}

function queryParams(params: Record<string, string | undefined>): string { const entries = Object.entries(params).filter(([, value]) => value).map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value!)}`); return entries.length ? `&${entries.join('&')}` : ''; }
async function sha256(file: File): Promise<string> { const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer()); return [...new Uint8Array(digest)].map((value) => value.toString(16).padStart(2, '0')).join(''); }

function toAnalysisResult(result: AnalysisResponse): AnalysisResult {
  const item = result.item;
  return { aiAssessment: item.aiAssessment, analysisId: item.analysisId, workspaceId: item.ownerId, ownerId: item.ownerId, createdAt: item.createdAt, periodStart: item.periodStart ?? null, periodEnd: item.periodEnd ?? null, parseReports: (item.parseReports ?? []) as ParseReport[], events: result.events, findings: result.findings, incidents: result.incidents, ipProfiles: result.ipProfiles, summary: item.summary ?? { totalIngestedRecords: 0, normalizedRecords: 0, unsupportedRecords: 0, flaggedUniqueEvents: 0, totalUniqueSourceIps: 0, flaggedUniqueIps: 0, successfulAuthenticationAttempts: 0, failedAuthenticationAttempts: 0, totalFindings: 0, correlatedIncidents: 0, highAndCriticalIncidents: 0, parsingCoveragePercent: null, suspiciousEventPercent: null, suspiciousIpPercent: null, overallRiskScore: 0, baseline: { available: false, sampleSize: 0, message: 'No analysis data yet.' } }, isSyntheticDemo: false };
}
