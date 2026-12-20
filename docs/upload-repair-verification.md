# Upload repair verification — 20 December 2026

The existing `frostwatch-soc` stack in `ap-south-1` was updated. Cognito authentication and owner scoping remain enabled.

## Repairs

- Styled the authentication screens and applied the application theme.
- Added an unauthenticated OPTIONS route for browser preflight; data routes still require JWT authentication.
- Allowed both local frontend origins in API/S3 CORS.
- Corrected ESM Lambda packaging with Node createRequire and isolated bundle startup checks.
- Signed the actual file checksum and stopped duplicating URL metadata as unsigned request headers.
- Corrected upload-completion conditions and asynchronous error handling.
- Removed filename-extension restrictions. Content-based parsers support text, mixed application logs, JSON/JSONL, wrapped records, delimited exports, UTF-8/UTF-16 and bounded gzip decompression.
- Added field aliases, nested JSON mapping and generic key/value, HTTP and IPv6 extraction. Missing timestamps remain missing.
- Added size/empty/binary-file validation, upload timeouts, repeat selection, monotonic progress and bounded status retries.
- Corrected optional DynamoDB query aliases and queried analysis history through the existing entity index.
- Consolidated local Vite servers and enabled React deduplication.

## Evidence

- Supplied sentinal.txt: 674,685 bytes, 5,215 normalized records; 3,814 timestamps, 1,908 IP-bearing records and 1,907 HTTP requests extracted locally.
- Real browser upload reached S3 and the existing Lambda processor completed the analysis in DynamoDB.
- Final CloudFormation update reached UPDATE_COMPLETE. In the authenticated browser, Event Explorer loaded 50 events on its first page and Overview displayed 5,215 records, 65 findings and 19 correlated incidents.
- Both supported local origins return HTTP 204 for preflight. Unauthenticated dashboard requests return HTTP 401.
- 37 automated tests passed, plus frontend browser smoke, TypeScript checks, production build and isolated Lambda bundle startup checks.
- The production build reports a large JavaScript bundle warning; build output is valid, but code splitting remains a loading-performance improvement.

## Boundaries

Text formats are inferred from contents, not a fixed filename. Binary documents such as PDF, ZIP or images require a log export and are rejected with a clear explanation. Maximum compressed and expanded size is 10 MB; maximum normalized event count is 25,000. Amazon Bedrock is enabled in the stack with a bounded, redacted 24-line sample path and a retryable fallback. The live project currently returns `NOT_AUTHORIZED` / `Operation not allowed` for Bedrock inference; AWS identifies that response as a project security restriction requiring Support. Deterministic parsing and findings remain the source of persisted counts and continue when AI is unavailable. AI interpretations are sample-based and are not proof of compromise.

## Bedrock verification

- Stack parameters: `EnableBedrock=true`, model `mistral.ministral-3-8b-instruct`, selected Region `ap-south-1`.
- Real `sentinal.txt`: 674,685 bytes and 5,215 lines; 24 sanitized samples were sent through the integration test path. No raw credentials or authorization values are sent.
- Deployed Lambda reprocessed the existing analysis and persisted `aiAssessment.status=unavailable`, code `PROJECT_NOT_AUTHORIZED`, while the analysis returned `completed`, 100% progress and 5,215 normalized records.
- When AWS authorizes inference, the same upload path will store format candidates, confidence, observations, recommendations and limitations. Invalid model output, timeouts and throttling are rejected or labeled without changing deterministic results.

Run locally with `npm run dev`; run `npm run build:backend` before packaging Lambda code. Retain the deployment artifacts required by the stack for reproducible updates. No passwords or tokens are stored in this report.
