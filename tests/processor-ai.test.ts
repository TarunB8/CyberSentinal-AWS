import { expect, it, vi } from 'vitest';
const { send, ai } = vi.hoisted(() => ({ send: vi.fn(), ai: vi.fn() }));
vi.mock('@aws-sdk/lib-dynamodb', async (original) => ({ ...await original<typeof import('@aws-sdk/lib-dynamodb')>(), DynamoDBDocumentClient: { from: () => ({ send }) } }));
vi.mock('@aws-sdk/client-s3', async (original) => ({ ...await original<typeof import('@aws-sdk/client-s3')>(), S3Client: class { async send() { return { ContentLength: 60, Body: { transformToByteArray: async () => new TextEncoder().encode('2026-12-20T00:00:00Z action=login outcome=failed sourceIp=192.0.2.1') } }; } } }));
vi.mock('../services/shared/bedrock', () => ({ assessLog: ai }));
import { handler } from '../services/processor/src/handler';

it('completes real parsing and persistence when Bedrock is unavailable', async () => {
  send.mockImplementation(async command => command.constructor.name === 'GetCommand' ? { Item: { status: 'queued', sourceFileName: 'variable-vendor.txt', sourceFileId: 'file-1' } } : { Items: [] });
  ai.mockResolvedValue({ status: 'unavailable', code: 'PROJECT_NOT_AUTHORIZED' });
  const result = await handler({ Records: [{ s3: { bucket: { name: 'test-only' }, object: { key: 'private/owner/job/input/variable-vendor.txt' } } }] });
  expect(result.processed).toEqual([{ completed: true, analysisId: 'job', normalizedRecords: 1 }]);
  const writes = send.mock.calls.map(([command]) => command.input);
  expect(writes.some(input => input.ExpressionAttributeValues?.[':ai']?.status === 'unavailable')).toBe(true);
  expect(writes.some(input => input.ExpressionAttributeValues?.[':status'] === 'completed')).toBe(true);
});
