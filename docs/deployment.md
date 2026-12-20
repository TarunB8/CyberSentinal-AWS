# FrostWatch SOC deployment runbook

This runbook is approval-gated for further changes. The backend has been deployed as `frostwatch-soc` in `ap-south-1`; the frontend hosting step remains separate.

## Before approval

1. Confirm the project selected Region is `ap-south-1` in AWS Settings.
2. Verify the account plan remains Free and that Lambda, S3, DynamoDB, API Gateway, Amplify, CloudWatch, Cognito and Bedrock are supported in that Region.
3. Verify a Bedrock model is available for invocation in `ap-south-1`; do not enable cross-Region inference on the Free Plan.
4. Replace `FrontendOrigin` with the real Amplify HTTPS origin after hosting is created.
5. Review `infrastructure/template.yaml`, its IAM statements and the cost guardrails in `infrastructure/README.md`.
6. Obtain explicit approval to provision the stack and create project execution roles.

## Local verification

```powershell
npm install
npm test
npm run typecheck
npm run build
npm run dev
```

Without public AWS configuration variables the development server intentionally shows the configuration-required screen. It does not load a demo dataset or provide a local substitute for the AWS backend.

## Completed backend deployment

1. Built and packaged the SAM template in `ap-south-1`.
2. Deployed the minimum backend stack with Bedrock disabled.
3. Verified CloudFormation `CREATE_COMPLETE`, Lambda `Active`, private S3 encryption, DynamoDB `ACTIVE`, API JWT authorization, Cognito, CloudWatch alarms and the Free Plan state.
4. Populated the ignored `apps/web/.env.local` with the public API and Cognito identifiers.

## Remaining hosting and authenticated verification

1. Create or connect Amplify Hosting to a user-approved repository using `amplify.yml`. No GitHub remote or Amplify app currently exists.
2. Set the four `VITE_*` variables in the Amplify build environment. Do not provide a partial configuration.
3. Update the stack's `FrontendOrigin` parameter to the exact Amplify HTTPS origin.
4. Run the authenticated upload-to-investigation workflow and verify processing, dashboard refresh, incidents, notes, status changes and report export.
5. Only then decide whether to enable Bedrock with a verified model and bounded invocation limits.

## Cleanup

Delete only resources created for FrostWatch after confirming retention requirements. Preserve exported reports and synthetic fixtures separately. Do not delete unrelated resources or modify existing IAM policies.
