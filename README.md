# FrostWatch SOC

FrostWatch SOC is a new, cloud-native security log intelligence workspace for small businesses, website administrators and online retailers handling winter holiday traffic surges.

It is designed to turn uploaded evidence into an honest investigation workflow:

- Detects Linux authentication, Apache/Nginx access, JSON/JSONL, CSV and bounded generic text formats.
- Preserves event time separately from ingestion time and reports missing or malformed timestamps.
- Normalizes events into an OCSF-inspired common schema without claiming formal OCSF compliance.
- Runs explainable, versioned rules for authentication bursts, password spraying, post-failure success, administrative paths, web error bursts, injection/traversal indicators and suspicious user agents.
- Correlates findings into incidents and keeps all evidence linked to source records.
- Separates observed IPs from suspicious IPs and never invents geolocation or reputation data.
- Provides a functional React investigation workspace with dashboard, server-side event explorer, incident triage, reports and a bounded copilot.
- Includes a deployed SAM architecture for private S3 uploads, Lambda processing, DynamoDB persistence, API Gateway, Cognito, CloudWatch and optional Bedrock.

## Run locally

```powershell
npm install
npm test
npm run typecheck
npm run build
npm run dev
```

Open `http://localhost:5173/`. Without the required AWS variables, the app shows a configuration-required screen and loads no records. With all required AWS variables, it authenticates with Cognito and uses the deployed API, private S3 presigned uploads, Lambda processing and DynamoDB-backed queries.

For AWS mode, set `VITE_API_BASE_URL`, `VITE_COGNITO_USER_POOL_ID`, `VITE_COGNITO_CLIENT_ID` and `VITE_AWS_REGION`. This workspace has an ignored `apps/web/.env.local` populated from the deployed backend. Partial configuration is rejected rather than silently falling back to a mixed data mode.

## Repository structure

```text
apps/web             React + Vite dashboard
services/api         Authenticated API Lambda handlers
services/processor   S3-triggered analysis Lambda
packages/schema      Zod-backed contracts and event types
packages/parsers     Format detection and parser adapters
packages/detection   Versioned deterministic rules and baseline analysis
packages/correlation Incident grouping, IP profiles and aggregates
packages/intelligence IP classification helpers
infrastructure       AWS SAM template and deployment notes
sample-logs          Synthetic fixtures (reserved documentation IPs)
tests                Vitest engine regression tests
docs                 Architecture and deployment notes
```

## AWS and cost boundary

The backend stack `frostwatch-soc` is deployed in `ap-south-1` with Bedrock disabled. It includes private S3, on-demand DynamoDB, Cognito, an authenticated HTTP API, two Lambda functions, CloudWatch logs and alarms. The MCP service remains in `us-east-1` because the Agent Toolkit requires it. The temporary packaging bucket was removed after deployment.

## Honest limitations

- Backend resource health and API authorization have been verified. The fully authenticated upload-to-investigation flow still needs a Cognito analyst account and a hosted frontend origin for end-to-end testing.
- Amplify Hosting and GitHub publication are not configured; no Amplify app exists yet and this workspace has no Git remote. The backend currently allows both `http://localhost:5173` and `http://127.0.0.1:5173`; add the exact Amplify origin before hosting.
- Test fixtures remain in `sample-logs/` and `tests/`; they are not loaded by the deployed application.
- No external IP reputation or geolocation provider is enabled.
- The anomaly baseline requires at least six five-minute observations; otherwise FrostWatch reports that the baseline is insufficient.
- No detection accuracy percentage is invented; independent labelled fixtures are the basis for future precision/recall evaluation.
- Containment is always a recommendation and requires human approval.

## Acknowledgements and disclosure

The project uses React, Vite, TypeScript, Tailwind CSS, Lucide, TanStack Query/Table, Apache ECharts, Zod, AWS SDK for JavaScript v3, Vitest and Playwright. Implementation was completed collaboratively with OpenAI Codex and the AWS Agent Toolkit. The earlier CyberLog-Sentinel project was reviewed only for limitations; no code, assets or repository history were reused.
