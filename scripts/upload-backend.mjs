import { readFile } from 'node:fs/promises';
import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';

// Local artifact transport; infrastructure updates are performed separately
// through CloudFormation so the deployed stack stays reproducible.
const bucket = process.argv[2];
const prefix = process.argv[3];
if (!bucket || !prefix) throw new Error('Usage: node scripts/upload-backend.mjs <artifact-bucket> <prefix>');
const client = new S3Client({ region: 'ap-south-1', profile: 'winterhacks' });
for (const service of ['api', 'processor']) {
  const key = `${prefix}/${service}.zip`;
  await client.send(new PutObjectCommand({ Bucket: bucket, Key: key, Body: await readFile(`deploy/${service}.zip`), ContentType: 'application/zip' }));
  console.log(JSON.stringify({ service, bucket, key }));
}
