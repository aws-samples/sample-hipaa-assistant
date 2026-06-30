# HIPAA Assistant

**Find the handful of things in your AWS setup that would fail a HIPAA Security Rule review, before a
customer, an auditor, or a BAA review catches them.** Point it at your CloudFormation, Terraform, or
application code and it lists the gaps in plain terms, each tied to the **verbatim** Code of Federal
Regulations text it comes from.

- runs in your terminal or inside your AI assistant (Kiro, or another MCP client such as Claude)
- needs no AWS account to start, and ships no model
- never invents requirements or paraphrases the law: every finding cites a control and links to the exact eCFR paragraph

> [!IMPORTANT]
> Cited guidance, not legal advice. It:
> - does not guarantee HIPAA compliance
> - never reports a resource as "compliant"
> - cannot know which resources hold ePHI
>
> Confirm compliance with qualified counsel and your security and privacy officers.

## Quick start

Install it with Go 1.26+. The binary lands in `$(go env GOPATH)/bin` (usually `~/go/bin`), so make sure that
directory is on your `PATH`:

```sh
go install github.com/aws-samples/sample-hipaa-assistant/cmd/hipaa-assistant@latest
```

Or build it from a clone:

```sh
git clone https://github.com/aws-samples/sample-hipaa-assistant.git
cd sample-hipaa-assistant
go install ./cmd/hipaa-assistant   # re-run after pulling to update
```

Run a review against your infrastructure-as-code. Provide a path to a CloudFormation or Terraform file or
directory (the current directory is used by default). The review runs fully offline and requires no AWS
account:

```sh
hipaa-assistant review-infra path/to/your/infra
```

Example output:

```text
Guidance only. This is not legal advice and does not guarantee HIPAA compliance.

Reviewed 1 file; 4 potential issues to review.
Advisory and cited to the eCFR; this is not a compliance determination.

infra/storage.yaml
  [1] PatientData (AWS::S3::Bucket): S3 bucket sets no BucketEncryption; encrypt ePHI at rest (for example SSE-KMS).
      Recommendation: Add a BucketEncryption property using SSE-KMS (or SSE-S3). ...
      HIPAA Security Rule 164.312(a)(2)(iv) (Encryption and decryption). Verify: https://www.ecfr.gov/current/title-45/section-164.312#p-164.312(a)(2)(iv)
  ────────────────────────────────────────────────────────────
  [2] Records (AWS::RDS::DBInstance): RDS instance does not set StorageEncrypted=true; encrypt ePHI at rest.
      Recommendation: Set StorageEncrypted: true with a KMS key. ...
      HIPAA Security Rule 164.312(a)(2)(iv) (Encryption and decryption). Verify: https://www.ecfr.gov/current/title-45/section-164.312#p-164.312(a)(2)(iv)
  ────────────────────────────────────────────────────────────
  [3] Records (AWS::RDS::DBInstance): RDS instance sets BackupRetentionPeriod=0, disabling automated backups.
      Recommendation: Set BackupRetentionPeriod to a non-zero number of days (and consider AWS Backup). ...
      HIPAA Security Rule 164.308(a)(7)(ii)(A) (Data backup plan). Verify: https://www.ecfr.gov/current/title-45/section-164.308#p-164.308(a)(7)(ii)(A)

Account-level
  [4] No CloudTrail trail is defined; audit controls require recording and examining activity on systems that contain ePHI.
      Recommendation: Configure an AWS CloudTrail trail (multi-region, with log-file validation). ...
      HIPAA Security Rule 164.312(b) (Audit controls). Verify: https://www.ecfr.gov/current/title-45/section-164.312#p-164.312(b)
```

> Using AWS CDK? `cdk synth` writes your stacks out as CloudFormation into `cdk.out/`, so review that
> synthesized output: `cdk synth && hipaa-assistant review-infra cdk.out/`.

## Use it in Kiro

Prefer to work in chat? Wire the tools into Kiro (or another MCP client such as Claude) with one command,
then reload your assistant:

```sh
hipaa-assistant install-mcp --kiro      # or --claude
```

Now ask in plain language, for example:

- *"What does HIPAA require for encrypting patient data at rest on AWS?"*
- *"Review this CloudFormation for HIPAA gaps."*
- *"Check this code before it handles patient data."*

The assistant reasons; the tools supply the grounding, so every answer carries the control citation, a link
to the verbatim eCFR paragraph, and the regulation's version date.

This is also how you review **application code**: the assistant reads your code in context, and the tool
supplies the cited concerns to look for (disabled TLS verification, weak cryptography, hardcoded secrets,
ePHI written to logs) and verifies each finding's quote against your file, so a finding cannot rest on a
fabricated quote.

## How it works

Two surfaces, one cited core:

- the **CLI** runs in your terminal or CI
- your **AI assistant** calls the same logic through the MCP tools

The core (Go) does the same thing for both:

- maps each control in the HIPAA Security Rule (45 CFR Part 164, Subpart C) to the AWS configuration that implements it
- flags the gaps it can see in your templates or code
- grounds every finding in the verbatim eCFR text (fetched live on first use, then cached)

It does not interpret the regulation or determine compliance. Pair it with the
[AWS Config HIPAA conformance pack](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-hipaa_security.html)
and [AWS Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/what-is-securityhub.html) for continuous coverage of deployed resources.

## Advanced usage

### Gate a CI build

`review-infra` exits `1` when potential issues are present, `0` when clean, and `2` on a usage or operational
error, so it gates a pipeline with no extra wiring:

```sh
hipaa-assistant review-infra path/to/your/infra --fail-on-findings
```

Install it in CI the way you install any Go tool (for example a `go install ...@latest` step), then run the
command above. Add `--json` for machine-readable findings to pipe into other tooling, or `--out
results.sarif` to emit SARIF 2.1.0 for code-scanning dashboards and AWS Security Hub.

### Write a shareable report

```sh
hipaa-assistant review-infra path/to/your/infra --out report.html   # .html, .md, .csv, or .sarif
```

### Review application code from the CLI (Amazon Bedrock)

The easiest way to review code is through your assistant (see [Use it in Kiro](#use-it-in-kiro)). For an
automatable, no-assistant path, `review-code` does the same review from the command line, but because the
analysis needs an LLM it calls **Amazon Bedrock** and therefore requires AWS credentials and access to the
Claude Sonnet model (`us.anthropic.claude-sonnet-4-6`). The tool still ships no model, and only findings
whose quote is verbatim in the file are reported.

```sh
hipaa-assistant review-code path/to/your/src                          # --region (default us-east-2)
hipaa-assistant review-code path/to/your/src --out code-report.html
```

`review-code` needs only Bedrock model-invocation permissions. A minimal IAM policy (adjust the Region and
model ARNs to your setup):

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["bedrock:InvokeModel", "bedrock:GetInferenceProfile"],
    "Resource": [
      "arn:aws:bedrock:*::foundation-model/anthropic.claude-sonnet-4-6*",
      "arn:aws:bedrock:*:*:inference-profile/us.anthropic.claude-sonnet-4-6*"
    ]
  }]
}
```

`review-code` sends the source files you point it at to Amazon Bedrock, in your own account and Region, for
analysis — and transmits nothing else. `review-infra` is fully offline; `find_controls` and `get_regulation`
make no code calls, only fetching the public regulation text from ecfr.gov. The tool sends no PHI or customer
data to any third party.

### Combine infrastructure and code into one report

Run both with `--json` and pipe them to `report`, which merges the findings (no intermediate files):

```sh
{ hipaa-assistant review-infra path/to/your/infra --json; hipaa-assistant review-code path/to/your/src --json; } | hipaa-assistant report --out report.html
```

### MCP tools

`install-mcp` writes the client config for you. To wire it manually, point your client at the binary's
absolute path running `hipaa-assistant mcp` over stdio (`.kiro/settings/mcp.json` for Kiro, `.mcp.json` for
Claude Code). The server exposes:

| Tool | What it does |
|---|---|
| `find_controls` | Find the Security Rule controls relevant to a question or AWS topic. |
| `get_regulation` | Return verbatim CFR text with citation, version date, and source URL. |
| `review_infra` | Review CloudFormation (JSON/YAML) or Terraform for potential issues. |
| `review_code` | Supply the cited concerns to check, then verify the assistant's findings: confirm each citation is a real control and each quote appears verbatim in the file. |
| `generate_report` | Produce a shareable findings report (cited to eCFR) for a compliance officer. |

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications). Please do not open a public issue for
security reports.

## Contributing

See [CONTRIBUTING](CONTRIBUTING.md).

## License

Licensed under the MIT-0 License. See [LICENSE](LICENSE).

Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: MIT-0
