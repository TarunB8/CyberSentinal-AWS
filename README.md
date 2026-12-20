# FrostWatch SOC

FrostWatch SOC is an authenticated AWS security operations workspace for uploading, normalizing and investigating application and infrastructure logs. It turns varied text log exports into searchable events, explainable findings, correlated incidents and analyst reports while keeping evidence owner-scoped to the signed-in Cognito identity.

The application is designed for small businesses, website administrators and online retailers that need a clear investigation workflow during high-traffic periods. It preserves the difference between observed evidence, deterministic detection results and optional AI interpretation.

## What the project provides

- Cognito authentication with confirmation, password recovery, MFA and new-password challenge support.
- A responsive dark SOC interface with Overview, Log Ingestion, Event Explorer, Threat Detection, IP Intelligence, Incident Investigation, Reports, Detection Rules and Settings modules.
- Secure, direct-to-S3 uploads using short-lived presigned URLs and SHA-256 checksum validation.
- Content-based format detection so a file does not need a specific filename or extension.
- Parsers for Linux authentication logs, Apache/Nginx access logs, JSON, JSONL, CSV, TSV, key-value logs and mixed vendor text logs.
- UTF-8 and UTF-16 decoding, BOM handling and bounded gzip support.
- Deterministic findings for authentication bursts, password spraying, post-failure success, administrative activity, web error bursts, injection and traversal indicators, suspicious user agents and related patterns.
- Incident correlation, source IP profiles, server-side filtering, cursor pagination and CSV/JSON report export.
- An evidence-grounded Amazon Bedrock integration that sends only bounded, sanitized samples and never exposes AWS credentials in the browser.

## Architecture

```mermaid
flowchart LR
    Analyst[Analyst browser]
    UI[React + Vite FrostWatch SOC]
    Cognito[Amazon Cognito<br/>user pool + SPA client]
    API[Amazon API Gateway<br/>authenticated HTTP API]
    ApiLambda[AWS Lambda<br/>API handler]
    S3[(Private Amazon S3<br/>original log objects)]
    Processor[AWS Lambda<br/>processor handler]
    DDB[(Amazon DynamoDB<br/>owner-scoped analysis data)]
    Bedrock[Amazon Bedrock<br/>optional AI assessment]
    CW[Amazon CloudWatch<br/>logs and alarms]

    Analyst --> UI
    UI -->|Sign in| Cognito
    UI -->|JWT authorization| API
    API --> ApiLambda
    ApiLambda -->|Create short-lived upload URL| S3
    UI -->|Direct presigned PUT| S3
    S3 -->|ObjectCreated event| Processor
    ApiLambda -->|Authenticated reads and writes| DDB
    Processor -->|Normalized events, findings and incidents| DDB
    ApiLambda -.->|Bounded sanitized evidence| Bedrock
    Processor -.->|Bounded sanitized samples| Bedrock
    ApiLambda --> CW
    Processor --> CW
```

All regional application resources are deployed in the selected Region, `ap-south-1`. The design does not use a public S3 bucket, long-lived AWS credentials, a VPC, NAT gateway, EC2 instance, cross-Region replication or automated containment.

## Upload and analysis workflow

```mermaid
sequenceDiagram
    actor Analyst
    participant Browser as FrostWatch browser
    participant Cognito as Amazon Cognito
    participant API as API Gateway + API Lambda
    participant S3 as Private S3 bucket
    participant Worker as Processor Lambda
    participant DB as DynamoDB
    participant AI as Amazon Bedrock

    Analyst->>Browser: Select a log file
    Browser->>API: Request an owner-scoped upload job
    API->>DB: Create analysis and source-file records
    API-->>Browser: Return short-lived presigned PUT URL
    Browser->>S3: Upload file with checksum and signed metadata
    S3-->>Worker: Send ObjectCreated event
    Worker->>S3: Read the private object
    Worker->>Worker: Validate, decode, decompress and detect format
    Worker->>Worker: Normalize events and run deterministic rules
    Worker->>Worker: Correlate findings into incidents and IP profiles
    Worker-->>AI: Send bounded redacted sample when enabled
    AI-->>Worker: Return assessment, or safe unavailable state
    Worker->>DB: Persist events, findings, incidents and dashboard aggregates
    Browser->>API: Poll authenticated analysis status
    API->>DB: Read owner-scoped results
    API-->>Browser: Show dashboard and investigation evidence
```

## Authentication and authorization

```mermaid
flowchart TD
    Start[Open FrostWatch] --> Config{AWS variables complete?}
    Config -->|No| ConfigError[Show configuration-required screen]
    Config -->|Yes| SignIn[Amazon Cognito sign-in]
    SignIn --> Challenge{Cognito next step?}
    Challenge -->|New password| Password[Change password screen]
    Challenge -->|Confirmation or code| Verify[Verification workflow]
    Challenge -->|MFA| MFA[MFA challenge]
    Challenge -->|Complete| Session[Authenticated Cognito session]
    Password --> Session
    Verify --> Session
    MFA --> Session
    Session --> JWT[JWT attached to API requests]
    JWT --> Owner[API derives owner from Cognito subject]
    Owner --> Data[Only owner-scoped DynamoDB and S3 data is returned]
```

The API never trusts a client-supplied owner ID. The Cognito subject is used to scope analysis jobs, source files, events, findings, incidents, IP profiles, reports, profiles and detection settings.

## Supported log handling

FrostWatch detects formats from content rather than relying on the filename. It recognizes common field aliases, nested JSON paths, HTTP methods and statuses, authentication outcomes, usernames, hostnames, IPv4 and IPv6 addresses, timestamps and generic key-value records.

The processor accepts text logs up to 10 MB after bounded decompression and limits normalized output to 25,000 events. Empty files, binary documents, archives that are not gzip logs and invalid text encodings are rejected with a user-facing explanation. PDF, image and office documents should first be exported as text or structured log data.

## Detection and investigation modules

| Module | Purpose |
| --- | --- |
| Overview | Risk score, findings, incidents, parsing coverage, authentication outcomes and source IP totals |
| Log Ingestion | Secure upload, processing progress, analysis history and parser status |
| Event Explorer | Searchable, paginated normalized event store with server-side filters |
| Threat Detection | Explainable findings with evidence, severity and recommended analyst steps |
| IP Intelligence | Source activity, classifications, event counts and linked findings |
| Incident Investigation | Correlated incidents, priority, timeline, affected assets and analyst notes |
| AI SOC Copilot | Evidence-grounded questions and bounded Bedrock assessments |
| Reports | Printable summaries and CSV/JSON exports |
| Detection Rules | Owner-scoped rule enablement and configuration |
| Settings | Cognito identity, profile settings, region and data-handling guardrails |

## Amazon Bedrock integration

Bedrock is configured as an optional analysis layer. The application sends only sanitized, bounded evidence and keeps deterministic event counts as the source of truth. Model output is validated before it is stored or shown, and timeouts, throttling, invalid responses and authorization failures are converted into safe unavailable states.

The deployed configuration is:

```text
Region:       ap-south-1
Model:        mistral.ministral-3-8b-instruct
Enabled:      true
Input:        bounded, sanitized sample
Credentials:  Lambda execution role; no browser API key
```

The current AWS project reports `NOT_AUTHORIZED` and `ValidationException: Operation not allowed` for Bedrock Runtime inference. This is an AWS project-level authorization restriction. The IAM policies and Lambda configuration are present, and deterministic upload, parsing and investigation remain functional while Bedrock authorization is pending.

After AWS authorizes the model, refresh the application and use the Bedrock assessment controls. No frontend key or secret needs to be added.

## Repository structure

```text
apps/web             React + Vite frontend
services/api         Authenticated API Lambda handlers
services/processor   S3-triggered processing Lambda
services/shared      Shared Bedrock sanitization and assessment helpers
packages/schema      Shared event, finding and analysis contracts
packages/parsers     Content-based format detection and parser adapters
packages/analysis    Multi-file analysis orchestration
packages/detection   Versioned deterministic detection rules and baselines
packages/correlation Incident grouping, IP profiles and aggregates
packages/intelligence Display-safe IP and copilot helpers
infrastructure       AWS SAM/CloudFormation template
sample-logs          Synthetic fixtures for local tests
tests                Unit, integration and browser smoke tests
scripts               Backend build, upload, log-check and Bedrock test utilities
docs                  Architecture, deployment and verification notes
```

## Run locally

Prerequisites:

- Node.js 22 or newer
- npm
- An existing AWS project and Cognito configuration for AWS mode

Install and verify the project:

```powershell
npm install
npm test
npm run typecheck:all
npm run build
```

Start the frontend:

```powershell
npm run dev
```

Open `http://localhost:5173/`.

For AWS mode, copy `.env.example` to `apps/web/.env.local` and set the public application values:

```dotenv
VITE_API_BASE_URL=https://your-api-id.execute-api.ap-south-1.amazonaws.com
VITE_COGNITO_USER_POOL_ID=ap-south-1_example
VITE_COGNITO_CLIENT_ID=example-client-id
VITE_AWS_REGION=ap-south-1
```

The application rejects partial AWS configuration. It does not silently mix local demo data with authenticated AWS data.

## Backend packaging and deployment

Build both Lambda bundles and run their isolated Node startup checks:

```powershell
npm run build:backend
```

The infrastructure definition is in [`infrastructure/template.yaml`](infrastructure/template.yaml). Review the template, IAM statements, selected Region, frontend origin, Bedrock model authorization and cost limits before changing the deployed stack.

The deployed stack is named `frostwatch-soc` and uses:

- A private encrypted and versioned S3 bucket with a 30-day input lifecycle.
- A PAY_PER_REQUEST DynamoDB table with an owner/entity index.
- A Cognito user pool and public SPA client.
- An authenticated API Gateway HTTP API.
- An API Lambda and an S3-triggered processor Lambda.
- Seven-day CloudWatch log retention and Lambda error alarms.

## Verification

The current implementation has passed:

- 37 automated tests covering parsers, detection, API lifecycle, Bedrock validation and processor fallback behavior.
- Full frontend, API and processor TypeScript checks.
- Production frontend build.
- Isolated startup checks for both Lambda bundles.
- Authenticated upload and investigation testing with `sentinal.txt`.

The real `sentinal.txt` test produced:

```text
File size:             674,685 bytes
Normalized records:   5,215
Parsing coverage:     100%
Findings:             65
Correlated incidents: 19
Observed source IPs:  79
Processing status:    completed
```

## Security boundaries

- Cognito JWT authentication is required for data APIs.
- S3 upload URLs are short-lived, owner-scoped and checksum-protected.
- S3 blocks public access and stores input objects under private owner/analysis prefixes.
- DynamoDB access is scoped by the authenticated Cognito subject.
- Passwords, cookies, authorization headers, tokens, secrets, AWS keys and JWTs are redacted before AI requests and evidence display.
- Bedrock receives bounded samples and computed facts, not unrestricted raw files.
- Model responses are treated as untrusted output and validated before persistence.
- The application never performs automated containment or infrastructure mutation from an AI response.
- No AWS access keys or API keys belong in frontend environment variables.

## Known limitations

- Bedrock runtime inference is awaiting AWS project authorization even though the application integration and IAM policies are configured.
- AI assessments are sample-based and advisory; deterministic findings and source events remain the evidence of record.
- No external IP reputation or geolocation provider is enabled.
- The anomaly baseline requires enough observations to establish a five-minute comparison window.
- Amplify Hosting requires a user-owned repository connection, exact HTTPS frontend origin and the four public `VITE_*` build variables.
- Production code splitting remains a future frontend performance improvement because the current JavaScript bundle is larger than 500 kB after minification.

## Documentation

- [Architecture notes](docs/architecture.md)
- [Deployment runbook](docs/deployment.md)
- [Upload repair verification](docs/upload-repair-verification.md)
- [Infrastructure notes](infrastructure/README.md)
- [Sample log fixtures](sample-logs/README.md)

## License and acknowledgements

This project uses React, Vite, TypeScript, Tailwind CSS, Lucide, TanStack Query/Table, Apache ECharts, Zod, AWS SDK for JavaScript v3, Vitest and Playwright. FrostWatch was implemented collaboratively with OpenAI Codex and the AWS Agent Toolkit.
