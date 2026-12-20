# FrostWatch SOC architecture

FrostWatch is a lightweight, owner-isolated investigation workspace for small retailers and website administrators during winter traffic surges.

```text
Browser (Amplify Hosting)
        │ Cognito JWT
        ▼
API Gateway HTTP API ──► API Lambda ──► DynamoDB (owner-scoped items)
        │                    │
        │                    ├──► short-lived S3 PUT URL
        │                    └──► optional, bounded Bedrock Converse request
        ▼
Private S3: private/{owner}/{analysis}/input/
        │ S3 ObjectCreated (input prefix only)
        ▼
Processor Lambda ──► parser registry ──► normalized events
                  ├─► deterministic detection rules
                  ├─► explainable correlation / incidents
                  └─► aggregate metrics + bounded evidence items
```

## Design decisions

- Use Lambda Event Functions on demand: upload processing is bursty and should scale to zero. A Node.js HTTP server is not needed; API Gateway invokes handlers directly.
- Use S3 for original logs and larger evidence, not DynamoDB. The API issues short-lived, owner-scoped presigned uploads.
- Use DynamoDB with `ownerId` + `sortKey` to make owner isolation part of every access pattern. The API never trusts a client-supplied owner ID.
- Use a single selected Region for application resources: `ap-south-1`. The MCP service endpoint is separate and remains `us-east-1`.
- Keep Bedrock optional. The copilot must receive only bounded, redacted evidence and returns an unavailable state when no verified model is configured.
- Use separate input and output prefixes so the S3 trigger cannot recurse on processor output.

## Current implementation boundary

The deployed application has one data mode: authenticated AWS. When the API URL and Cognito identifiers are configured, the browser signs in through Cognito, uploads directly to S3 with a short-lived presigned URL, polls the analysis job, and reads dashboard, event, finding, IP, incident, rule and report data through the authenticated API. Missing or partial AWS configuration shows a configuration error and loads no synthetic records.

The processor persists owner-scoped analysis, source-file, event, finding, IP profile, incident, dashboard aggregate and audit items. The API performs server-side filtering and cursor pagination for large child collections. The `frostwatch-soc` backend stack is deployed and its resource health, API authorizer, private S3 bucket and empty DynamoDB table have been verified. Amplify Hosting remains a separate pending step.
