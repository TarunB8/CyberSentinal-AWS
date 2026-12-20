# FrostWatch SOC infrastructure

`template.yaml` defines the deployed `frostwatch-soc` backend stack. It keeps regional resources in the selected Region (`ap-south-1`) and uses Lambda Event Functions on demand for bursty upload processing.

The template creates:

- A private, encrypted, versioned S3 bucket with a `private/` input prefix and 30-day lifecycle.
- A PAY_PER_REQUEST DynamoDB table keyed by owner and sort key.
- An owner/entity GSI used for analysis-oriented access patterns without weakening owner scoping.
- A Cognito user pool and public SPA client with email verification.
- An authenticated API Gateway HTTP API backed by the scoped API Lambda.
- An S3-triggered processor Lambda for bounded normalization, detection and correlation.
- Seven-day CloudWatch log retention.

The template does not create a VPC, NAT gateway, EC2 instance, OpenSearch cluster, cross-Region replication or automated containment mechanism. Bedrock is disabled by default. For future updates, verify a model is invocable in `ap-south-1`, set the exact Amplify origin, review IAM, and approve the resource inventory and cost estimate.

## Proposed low-cost inventory

| Resource | Cost guardrail |
| --- | --- |
| S3 | 30-day lifecycle; private; bounded 10 MB input limit |
| DynamoDB | On-demand; bounded event items; no unbounded arrays |
| Lambda | On-demand; processor 120-second timeout and 1 GB memory ceiling |
| API Gateway | Authenticated HTTP API; bounded payloads |
| Cognito | Email-based user pool; no client secret |
| CloudWatch | Seven-day log retention |
| Bedrock | Disabled until explicitly enabled; max 700 output tokens in API code |

## Pre-provisioning cost estimate

The deployed stack currently has an empty DynamoDB table and no uploaded application data. For the hackathon footprint—up to roughly 100 bounded 10 MB uploads, short-lived Lambda processing, on-demand DynamoDB, one small private S3 bucket with 30-day input lifecycle, seven-day logs, and Bedrock disabled—the target is **$0 within the current Free Plan allowances**. This is a planning estimate, not a billing guarantee: Free Plan limits, request volume and existing project usage still govern the result.

Bedrock inference is intentionally excluded from the estimate and disabled by default. It is variable usage, must be verified for model access in `ap-south-1`, and requires explicit approval before invocation. If the project exceeds Free Plan allowances or Bedrock is enabled, re-estimate from actual request counts and model token usage before continuing.

SAM packaging and deployment are complete. The current web, API and processor code is configured for the full AWS flow, but cloud end-to-end verification still requires a Cognito analyst account and a hosted frontend origin.
