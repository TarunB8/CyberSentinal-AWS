import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
const { send } = vi.hoisted(() => ({ send: vi.fn() }));
vi.mock('@aws-sdk/client-bedrock-runtime', () => ({ BedrockRuntimeClient: class { send = send; }, ConverseCommand: class { constructor(public input: any) {} } }));
import { assessLog, sampleLog, sanitizeForAi } from '../services/shared/bedrock';

const output = { formats: [{ name: 'Mixed syslog and HTTP', confidence: 0.85, evidence: 'Timestamp and HTTP status fields' }], summary: 'Review failed sign-ins.', observations: ['Authentication failures observed.'], recommendations: ['Review source events.'], limitations: ['Sample-based interpretation.'] };
describe('Bounded Bedrock log assessment', () => {
  beforeEach(() => { send.mockReset(); vi.stubEnv('BEDROCK_ENABLED', 'true'); vi.stubEnv('BEDROCK_MODEL_ID', 'verified-regional-model'); });
  afterEach(() => vi.unstubAllEnvs());
  it('redacts JSON, authorization headers, emails and credentials before sampling', () => {
    const clean = sanitizeForAi('Authorization: Bearer supersecret\n{"password":"secret pass","api_key":"sensitive"}\nuser=a@example.org\nCookie: session=mysecret; token=private');
    for (const secret of ['supersecret', 'secret pass', 'sensitive', 'a@example.org', 'mysecret', 'private']) expect(clean).not.toContain(secret);
  });
  it('samples across the file with bounded lines and record lengths', () => {
    const sample = sampleLog(Array.from({ length: 200 }, (_, i) => `${i}: ${'x'.repeat(500)}`).join('\n'));
    expect(sample.sampledLines).toBe(24); expect(sample.samples[0].line).toBe(1); expect(sample.samples.at(-1)?.line).toBe(200);
    expect(sample.samples.every(line => line.text.length <= 400)).toBe(true);
  });
  it('validates successful model output and records actual usage', async () => {
    send.mockResolvedValue({ stopReason: 'end_turn', output: { message: { content: [{ text: JSON.stringify(output) }] } }, usage: { inputTokens: 100, outputTokens: 70 }, $metadata: { requestId: 'request-1' } });
    const result = await assessLog({ content: 'Failed sign-in', facts: { normalizedRecords: 1 } });
    expect(result.status).toBe('completed'); expect(result.formats?.[0].name).toBe('Mixed syslog and HTTP'); expect(result.inputTokens).toBe(100);
    const [command, options] = send.mock.calls[0]; expect(command.input.inferenceConfig.maxTokens).toBe(1400); expect(options.abortSignal).toBeDefined();
  });
  it('does not claim AI success when the project is restricted', async () => {
    send.mockRejectedValue(Object.assign(new Error('Operation not allowed'), { name: 'ValidationException' }));
    const result = await assessLog({ content: 'log', facts: {} });
    expect(result.status).toBe('unavailable'); expect(result.code).toBe('PROJECT_NOT_AUTHORIZED'); expect(result.formats).toBeUndefined();
  });
  it.each(['invalid json', JSON.stringify({ ...output, formats: [{ name: 'bad', confidence: 4, evidence: '' }] })])('rejects malformed or untrusted model output', async (text) => {
    send.mockResolvedValue({ stopReason: 'end_turn', output: { message: { content: [{ text }] } } });
    expect((await assessLog({ content: 'log', facts: {} })).code).toBe('INVALID_RESPONSE');
  });
  it('rejects truncated output and preserves upload fallback', async () => {
    send.mockResolvedValue({ stopReason: 'max_tokens' });
    expect((await assessLog({ content: 'log', facts: {} })).status).toBe('unavailable');
  });
  it('handles timeout without throwing into the processing job', async () => {
    send.mockRejectedValue(Object.assign(new Error('aborted'), { name: 'AbortError' }));
    expect((await assessLog({ content: 'log', facts: {} })).code).toBe('TIMEOUT');
  });
  it('does not invoke when disabled', async () => {
    vi.stubEnv('BEDROCK_ENABLED', 'false');
    expect((await assessLog({ content: 'log', facts: {} })).status).toBe('disabled'); expect(send).not.toHaveBeenCalled();
  });
});
