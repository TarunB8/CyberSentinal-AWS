# FrostWatch functionality audit

This audit records the implementation and cloud verification boundary. The FrostWatch backend stack exists in `ap-south-1`; Amplify Hosting, a Cognito analyst account and a full authenticated upload workflow remain pending.

## Audit result

| Area | Classification | Evidence / current boundary |
| --- | --- | --- |
| Frontend application | Implemented, AWS-only runtime | Cognito session gate, authenticated API calls, TanStack Query refresh, empty-workspace state, real upload progress, server-side pagination and no demo dataset in the normal app path. |
| Authentication | Implemented; infrastructure verified | Cognito sign-up, email confirmation, login, logout, password recovery, session-expiry handling and API JWT authorization are wired; no analyst account was created during deployment. |
| S3 ingestion | Implemented; infrastructure verified | Private presigned PUT, signed metadata headers, size validation, content hash, S3 ObjectCreated trigger and owner-scoped prefixes are deployed. |
| Processing lifecycle | Implemented; infrastructure verified | Created, uploading, queued, processing, parsing, detecting, correlating, persisting, completed, partially completed and failed states are persisted by the deployed processor. |
| Parsing | Implemented and unit-tested | Content-first JSON/JSONL/CSV/auth/access detection, IPv4/IPv6 validation, sanitized evidence, malformed/unsupported counts and timestamp-quality tracking. |
| Detection | Implemented and unit-tested | Versioned deterministic rules, configurable owner settings, explainable evidence, benign explanations, MITRE references and deduplicated findings. |
| Correlation and metrics | Implemented and unit-tested | Incident timelines, owner-scoped IP profiles, complete-dataset percentages, observation windows, peak intervals and aggregate dashboard persistence. |
| DynamoDB persistence | Implemented; empty table verified | Owner/sort-key access patterns, dashboard aggregate, analysis children, incident notes/activity, audit records, AI records and duplicate-content checks. |
| Incident investigation | Implemented; auth path verified | Detail retrieval, status changes, note persistence, activity history and owner authorization. No automated containment. |
| IP intelligence | Implemented with honest limits | Public/private/loopback/reserved/invalid classification and `Location unavailable` when no approved enrichment provider exists. |
| Bedrock Copilot | Implemented but intentionally disabled | Converse API call, bounded/redacted facts, adaptive retries, request metadata persistence and deterministic-results preservation on unavailable/error states. The deployed parameter is `EnableBedrock=false`. |
| Reports | Implemented; authenticated data path pending | Server-generated CSV/JSON and print/PDF-friendly report view from persisted analysis data. |
| Monitoring | Implemented and deployed | CloudWatch log groups, seven-day retention, Lambda error alarms, API Gateway 5xx alarm and HTTP API throttling. |
| Amplify Hosting | Build configuration ready; deployment pending | `amplify.yml` builds `apps/web/dist`; public variables are supplied only through Amplify configuration. |
| Static/mock behavior | Removed from normal user-facing path | Missing or partial AWS configuration shows a setup/error screen. No synthetic records, demo buttons or local processing path are loaded by the application. Test fixtures remain under `tests/` and `sample-logs/`. |

## Blocked verification

The following remain pending after backend deployment:

- A real authenticated S3 object upload and Lambda invocation with a user-owned analysis.
- DynamoDB writes, dashboard refresh and persistence after sign-out/sign-in.
- Cross-user authorization test with two Cognito identities.
- Bedrock `Converse` invocation and persisted sanitized request metadata.
- End-to-end test against a public Amplify URL.

The SAM template was validated and deployed as `frostwatch-soc`; the temporary packaging bucket was removed afterward.
