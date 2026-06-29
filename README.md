# HIPAA Assistant

**Find the handful of things in your AWS setup that would fail a HIPAA Security Rule review, before a
customer, auditor, or BAA asks.** Point it at your CloudFormation/Terraform or your application code, and it
lists the gaps in plain terms, each tied to the **verbatim** Code of Federal Regulations text it comes from:

- runs in your terminal or inside your AI assistant (Kiro, or another MCP client such as Claude)
- needs no AWS account to start, and ships no model
- never invents requirements or paraphrases the law: every finding cites a control and links to the exact eCFR paragraph, which you read verbatim

## Quick start

Install it (needs Go 1.26+; for prebuilt binaries instead, see [Install](#install)):

```sh
go install github.com/aws-samples/sample-hipaa-assistant/cmd/hipaa-assistant@latest
```

See it work on a throwaway template (nothing is deployed; delete it afterward):

```sh
cat > /tmp/demo.yaml <<'EOF'
Resources:
  PatientData:
    Type: AWS::S3::Bucket
  Records:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      StorageEncrypted: false
      BackupRetentionPeriod: 0
EOF
hipaa-assistant review-infra /tmp/demo.yaml
```

```text
Guidance only. This is not legal advice and does not guarantee HIPAA compliance.

Reviewed 1 file; 4 potential issue(s) to review.
Advisory and cited to the eCFR; this is not a compliance determination.

/tmp/demo.yaml
  PatientData (AWS::S3::Bucket): S3 bucket sets no BucketEncryption; encrypt ePHI at rest (for example SSE-KMS).
    Recommendation: Add a BucketEncryption property using SSE-KMS (or SSE-S3). ...
    HIPAA Security Rule 164.312(a)(2)(iv) (Encryption and decryption). Verify: https://www.ecfr.gov/current/title-45/section-164.312#p-164.312(a)(2)(iv)
  Records (AWS::RDS::DBInstance): RDS instance does not set StorageEncrypted=true; encrypt ePHI at rest. ...
    HIPAA Security Rule 164.312(a)(2)(iv) (Encryption and decryption). Verify: https://www.ecfr.gov/current/title-45/section-164.312#p-164.312(a)(2)(iv)
  Records (AWS::RDS::DBInstance): RDS instance sets BackupRetentionPeriod=0, disabling automated backups. ...
    HIPAA Security Rule 164.308(a)(7)(ii)(A) (Data backup plan). Verify: https://www.ecfr.gov/current/title-45/section-164.308#p-164.308(a)(7)(ii)(A)

Account-level
  No CloudTrail trail is defined; audit controls require recording and examining activity on systems that contain ePHI. ...
    HIPAA Security Rule 164.312(b) (Audit controls). Verify: https://www.ecfr.gov/current/title-45/section-164.312#p-164.312(b)
```

Then point it at your own CloudFormation or Terraform:

```sh
hipaa-assistant review-infra path/to/your/infra
```

*Prefer chat to the terminal? Wire these tools into your AI assistant instead; see [Use it](#use-it).*

> [!IMPORTANT]
> Cited guidance, not legal advice. It:
> - does not guarantee HIPAA compliance
> - never reports a resource as "compliant"
> - cannot know which resources hold ePHI
>
> Confirm compliance with qualified counsel and your security and privacy officers.

## Requirements

- `review-infra` and `report`: nothing (offline, no AWS account)
- installing from source: Go 1.26+ (or download a prebuilt binary)
- `review-code`: AWS credentials and Amazon Bedrock access to Claude Sonnet
- assistant integration: an MCP client (Kiro or Claude)

## Install

**With Go 1.26+** (the surest path; works the moment the repo is public):

```sh
go install github.com/aws-samples/sample-hipaa-assistant/cmd/hipaa-assistant@latest
# installs into $(go env GOPATH)/bin; add that to your PATH if it is not already there
```

**From a clone** (same toolchain; useful for offline or pinned builds):

```sh
git clone https://github.com/aws-samples/sample-hipaa-assistant.git
cd sample-hipaa-assistant
go install ./cmd/hipaa-assistant   # re-run after pulling to update
```

If this repository publishes release binaries, prebuilt downloads for macOS, Linux, and Windows are on the
[Releases](https://github.com/aws-samples/sample-hipaa-assistant/releases) page; unpack one and put
`hipaa-assistant` on your `PATH`.

## Use it

There are two ways in. Most people start with the assistant; reach for the terminal when you want to repeat
or automate the check.

### Ask your AI assistant (easiest)

Wire the tools into Kiro or Claude with one command, then reload your assistant:

```sh
hipaa-assistant install-mcp --kiro      # or --claude
```

Now ask in plain language, for example:

- *"What does HIPAA require for encrypting patient data at rest on AWS?"*
- *"Review this CloudFormation for HIPAA gaps."*
- *"What should I check in this code before it handles patient data?"*

The assistant reasons; the tools supply the grounding. Every answer carries:

- the control citation and a link to the verbatim eCFR paragraph
- the regulation's version date

It is also the no-setup way to review application code (no AWS credentials or Amazon Bedrock needed).

### Run it in your terminal or CI

For a deterministic, offline, cited scan you can repeat and gate a build on, point it at your CloudFormation
or Terraform (the current directory by default):

```sh
hipaa-assistant review-infra                            # the current directory
hipaa-assistant review-infra <path>                     # a file or directory
hipaa-assistant review-infra <path> --out report.html   # a shareable report (.html, .md, or .csv)
```

> AWS CDK: run `cdk synth` first, then `hipaa-assistant review-infra cdk.out/`.

## Advanced usage

### Gate a CI build

`review-infra` exits `1` when potential issues are present, `0` when clean, and `2` on a usage or operational
error, so it gates a pipeline with no extra wiring:

```sh
hipaa-assistant review-infra <path> --fail-on-findings
```

Install it in CI the way you install any Go tool (for example a `go install …@latest` step), then run the
command above. Add `--json` for machine-readable findings to pipe into other tooling.

### Review application code (Amazon Bedrock)

`review-infra` checks infrastructure; `review-code` checks application source for the cited code concerns
(disabled TLS verification, weak cryptography, hardcoded secrets, ePHI in logs).

Reviewing code needs an LLM, so this command calls **Amazon Bedrock**. It requires:

- AWS credentials
- access to the Claude Sonnet model (`us.anthropic.claude-sonnet-4-6`) enabled in your account

The tool still ships no model, and only findings whose quote is verbatim in the file are reported.

```sh
hipaa-assistant review-code <path>                          # --region (default us-east-2)
hipaa-assistant review-code <path> --out code-report.html   # a shareable report
```

If you would rather not set up Bedrock, ask your assistant to review the code instead (the `review_code` MCP
tool; no extra AWS setup).

### Combine infrastructure and code into one report

Run both with `--json` and pipe them to `report`, which merges the findings (no intermediate files):

```sh
{ hipaa-assistant review-infra <path> --json; hipaa-assistant review-code <path> --json; } | hipaa-assistant report --out report.html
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
| `review_code` | Return the cited HIPAA concerns to check when reviewing application code; the assistant does the analysis. |
| `generate_report` | Produce a shareable findings report (cited to eCFR) for a compliance officer. |

### Build from source

See [Install](#install) (the "From a clone" option).

## How it works

Two surfaces, one cited core:

- the **CLI** (`review-infra`, `review-code`, `report`) runs in your terminal or CI
- your **AI assistant** calls the same logic through the MCP tools

The core (Go) does the same thing for both:

- maps each control in the HIPAA Security Rule (45 CFR Part 164, Subpart C) to the AWS configuration that implements it
- flags the gaps it can see in your templates or code
- grounds every finding in the verbatim eCFR text (fetched live on first use, then cached)

It does not interpret the regulation or determine compliance. Pair it with the
[AWS Config HIPAA conformance pack](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-hipaa_security.html)
and AWS Security Hub for continuous coverage of deployed resources.

```text
  Terminal (CLI)                 AI assistant (Kiro, Claude, ...)
  review-infra                   MCP tools: review_infra,
  review-code                    review_code, get_regulation,
  report                         find_controls, ...
        \                                /
         \______________________________/
                       |
                       v
        +-------------------------------------+
        |   hipaa-assistant cited core (Go)   |
        |   HIPAA control catalog             |
        |   IaC + application-code analysis   |
        +-------------------------------------+
                       |
                       v
        verbatim eCFR text  (fetched live, then cached)
```

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications). Please do not open a public issue for
security reports.

## Contributing

See [CONTRIBUTING](CONTRIBUTING.md).

## License

Licensed under the MIT-0 License. See [LICENSE](LICENSE).

Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: MIT-0
