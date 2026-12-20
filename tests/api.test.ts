import { describe, expect, it, vi, beforeEach } from 'vitest';
const { send } = vi.hoisted(() => ({ send: vi.fn() }));
vi.mock('@aws-sdk/lib-dynamodb', async (original) => {
  const actual = await original<typeof import('@aws-sdk/lib-dynamodb')>();
  return { ...actual, DynamoDBDocumentClient: { from: () => ({ send }) } };
});
import { handler } from '../services/api/src/handler';
const event = (path: string, body = '{}') => ({ rawPath: path, requestContext: { http: { method: 'POST' }, authorizer: { jwt: { claims: { sub: 'test-owner' } } } }, body });

describe('Upload lifecycle', () => {
  beforeEach(() => send.mockReset());
  it('handles OPTIONS without an identity and protects data routes', async () => {
    expect((await handler({ requestContext: { http: { method: 'OPTIONS' } } })).statusCode).toBe(204);
    expect((await handler({ rawPath: '/dashboard' })).statusCode).toBe(401);
    expect(send).not.toHaveBeenCalled();
  });
  it('supplies every DynamoDB condition value on upload completion', async () => {
    send.mockResolvedValueOnce({ Item: { status: 'uploading' } }).mockResolvedValueOnce({});
    expect((await handler(event('/analyses/job/upload-complete'))).statusCode).toBe(202);
    const input = send.mock.calls[1][0].input;
    for (const name of input.ConditionExpression.match(/:\w+/g)) expect(input.ExpressionAttributeValues).toHaveProperty(name);
  });
  it('does not regress a completed or already-processing job', async () => {
    for (const status of ['detecting', 'correlating', 'partially_completed', 'completed', 'failed']) {
      send.mockReset().mockResolvedValueOnce({ Item: { status } });
      expect((await handler(event('/analyses/job/upload-complete'))).statusCode).toBe(202);
      expect(send).toHaveBeenCalledTimes(1);
    }
  });
  it('handles a processor winning the upload acknowledgement race', async () => {
    send.mockResolvedValueOnce({ Item: { status: 'uploading' } }).mockRejectedValueOnce({ name: 'ConditionalCheckFailedException' }).mockResolvedValueOnce({ Item: { status: 'parsing' } });
    const response = await handler(event('/analyses/job/upload-complete'));
    expect(response.statusCode).toBe(200);
    expect(JSON.parse(response.body).item.status).toBe('parsing');
  });
  it('returns validation errors from asynchronous routes as HTTP 400', async () => {
    expect((await handler(event('/analyses/uploads', '{"sizeBytes":0}'))).statusCode).toBe(400);
  });
  it('scopes AI review to the authenticated owner and rejects missing analyses', async () => {
    send.mockResolvedValueOnce({});
    expect((await handler(event('/analyses/other-owner-job/ai-review'))).statusCode).toBe(404);
    expect(send.mock.calls[0][0].input.Key).toEqual({ ownerId: 'test-owner', sortKey: 'ANALYSIS#other-owner-job' });
    expect(send).toHaveBeenCalledTimes(1);
  });
  it('does not request AI while a file is still processing', async () => {
    send.mockResolvedValueOnce({ Item: { status: 'processing' } });
    expect((await handler(event('/analyses/job/ai-review'))).statusCode).toBe(409);
    expect(send).toHaveBeenCalledTimes(1);
  });
});
