# HIPAA Assistant

CFR-grounded HIPAA Security Rule guidance for healthcare and life-sciences startups on AWS. Every answer is
tied to verbatim Code of Federal Regulations text from the [eCFR API](https://www.ecfr.gov/developers), with
the citation, published version date, and a source URL you can verify. It runs in your AI assistant — Kiro,
or another MCP client such as Claude — and ships no model, so it costs almost nothing to operate.

Use it to learn your posture and shift checks left; pair it with the [AWS Config HIPAA conformance pack](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-hipaa_security.html)
and AWS Security Hub for continuous, live coverage of deployed resources.

> [!IMPORTANT]
> This tool provides **cited guidance, not legal advice, and does not guarantee HIPAA compliance.** It never
> reports a resource as "compliant" and cannot know which resources hold ePHI. Confirm compliance with
> qualified counsel and your security and privacy officers.

![HIPAA Assistant architecture](docs/architecture.svg)

## Prerequisites

- [Go](https://go.dev/dl/) 1.26+ to build from source (or download a prebuilt release binary).
- An MCP-capable assistant — Kiro, or another MCP client such as Claude — for the conversational tools. The
  `scan` and `report` commands run standalone, no assistant required.
- Outbound access to `www.ecfr.gov` on first fetch (then cached). `scan` and `report` need no AWS account or
  credentials; `review-code` is the exception — it calls Amazon Bedrock (see below).

## Quick start

### Install

With Go 1.26+:

```sh
go install github.com/aws-samples/sample-hipaa-assistant/cmd/hipaa-assistant@latest
```

This installs to `$(go env GOPATH)/bin` (usually `~/go/bin`). Go does not add that to your `PATH`, so if
`hipaa-assistant` is "not found", add it once (macOS/Linux with zsh — use `~/.bashrc` for bash):

```sh
echo 'export PATH="$HOME/go/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
```

### Scan

Point it at a file or directory of CloudFormation or Terraform. `scan` runs offline, needs no AWS
credentials, reads `.tf`/`.json`/`.yaml`/`.yml`, and ignores the rest — so you can aim it at a whole repo.

```sh
hipaa-assistant scan path/to/template.yaml
```

```text
$ hipaa-assistant scan template.yaml
Guidance only. This is not legal advice and does not guarantee HIPAA compliance.

2 potential issue(s) across 1 file(s): 1 on resources, 1 account-level.
Re-run with --verbose for remediation and the citation link, or `report` for a full document.

template.yaml
  [164.312(a)(2)(iv)] PatientData (AWS::S3::Bucket) — S3 bucket sets no BucketEncryption; encrypt ePHI at rest (for example SSE-KMS).

Account-level
  [164.312(b)] No AWS::CloudTrail::Trail is defined; audit controls require recording and examining activity on systems that contain ePHI. CloudTrail is account-level, so it may already be configured outside this template (for example via a landing zone) — confirm one exists.

Reminder [164.308(b)(1)]: AWS may store, process, or transmit ePHI only under an accepted AWS Business Associate Addendum (BAA). Confirm your BAA is in place in AWS Artifact; hipaa-assistant cannot verify this for you.
```

### Scan AWS CDK

CDK source is not scanned directly — synthesize first, then scan the output directory (`cdk synth` reports
where it wrote the templates; the default is `cdk.out/`):

```sh
cdk synth
hipaa-assistant scan cdk.out/
```

### Review application code

`scan` checks infrastructure; `review-code` checks application source for the cited code concerns (disabled
TLS verification, weak cryptography, hardcoded secrets, ePHI in logs). Reviewing code needs an LLM, so this
command calls **Amazon Bedrock** — it needs AWS credentials and model access (it still embeds no model). Only
findings whose quote is verbatim in the file are reported.

```sh
hipaa-assistant review-code path/to/src/   # --region (default us-east-2), --format text|json|sarif, --fail-on-findings
```

Enable access to Claude Sonnet (`us.anthropic.claude-sonnet-4-6`) in the Amazon Bedrock console, and grant
the caller:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["bedrock:InvokeModel", "bedrock:GetInferenceProfile"],
    "Resource": [
      "arn:aws:bedrock:*:ACCOUNT_ID:inference-profile/us.anthropic.claude-sonnet-4-6",
      "arn:aws:bedrock:*::foundation-model/anthropic.claude-sonnet-4-6"
    ]
  }]
}
```

For interactive code review without Bedrock, ask your assistant (it uses the `review_code` MCP tool).

### Build from source

Instead of `go install`:

```sh
git clone https://github.com/aws-samples/sample-hipaa-assistant.git
cd sample-hipaa-assistant
go build -o hipaa-assistant ./cmd/hipaa-assistant
./hipaa-assistant scan path/to/template.yaml
```

## Use it in your assistant (MCP)

Point an MCP-capable assistant — Kiro, or another MCP client such as Claude — at the built binary, using its
**absolute path**, then reload the client after editing the config.

```json
{
  "mcpServers": {
    "hipaa-assistant": { "command": "/path/to/hipaa-assistant", "args": ["mcp"] }
  }
}
```

Where this `mcpServers` block goes (it is the same for each):

- **Kiro** — `.kiro/settings/mcp.json` in your workspace, or `~/.kiro/settings/mcp.json` for all workspaces.
- **Claude Desktop** — `claude_desktop_config.json` (Settings → Developer → Edit Config).
- **Claude Code** — `.mcp.json` in your project, or run `claude mcp add hipaa-assistant /path/to/hipaa-assistant mcp`.

`command` must be a local executable (the assistant runs it over stdio), not a URL. Use the binary from
`go install` (at `$(go env GOPATH)/bin/hipaa-assistant`) or a `go build` (see Quick start), and give its
**absolute path**.

Then ask in plain language — for example *"What does HIPAA require for encrypting patient data at rest on
AWS?"*, *"Scan this CloudFormation for HIPAA gaps: …"*, or *"What should I check in this client code before
it handles patient data?"* Every answer carries the citation, version date, and source URL.

| Tool | What it does |
|---|---|
| `find_controls` | Find the Security Rule controls relevant to a question or AWS topic. |
| `get_regulation` | Return verbatim CFR text with citation, version date, and source URL. |
| `scan_iac` | Scan CloudFormation (JSON/YAML) or Terraform for potential issues. |
| `review_code` | Return the cited HIPAA concerns to check when reviewing application code; the assistant does the analysis. |
| `review_architecture` | Map diagram components to the controls that apply and what to verify. |
| `review_posture` | Review already-deployed resources, gathered read-only — no credentials handled. |
| `generate_report` | Produce a shareable findings report (cited to eCFR) for a compliance officer. |

## What it checks

Findings are advisory and cited to a control, with concrete remediation — candidates for review, never a
"compliant" verdict. CloudFormation (JSON/YAML) and Terraform are supported; a rule exists only where the
state is observable in the template.

- **Encryption at rest** (§164.312(a)(2)(iv)) — S3, RDS, EBS, DynamoDB, Aurora, Neptune, MemoryDB,
  OpenSearch, SageMaker, Bedrock/AgentCore, Kendra, and the HCLS ePHI stores HealthLake (FHIR),
  HealthImaging (DICOM), and HealthOmics.
- **Encryption in transit** (§164.312(e)(2)(ii)) — OpenSearch HTTPS/node-to-node, MemoryDB TLS.
- **Access control / network exposure** (§164.312(a)(1)) — public RDS, open `0.0.0.0/0` security groups,
  SageMaker/AgentCore internet exposure.
- **Audit controls** (§164.312(b)) — CloudTrail.
- **Data backup** (§164.308(a)(7)(ii)(A)) — RDS/Aurora/Neptune automated backups, DynamoDB point-in-time
  recovery.
- **Business associate / service eligibility** (§164.308(b)(1)) — flags any service not on the AWS HIPAA
  Eligible Services list, with a standing reminder to confirm your AWS BAA.

For services encrypted by default, a missing customer-managed key is flagged as an Addressable item, not as
"unencrypted."

## Shift left (pre-commit and CI)

`--fail-on-findings` makes `scan` exit non-zero to gate a commit or pull request.

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/aws-samples/sample-hipaa-assistant
    rev: v0.1.0
    hooks:
      - id: hipaa-assistant
```

Exit codes: `0` clean or advisory, `1` issues with `--fail-on-findings`, `2` usage or operational error.

For CI, `scan --format sarif` emits SARIF 2.1.0 (upload it to GitHub code scanning); `scan --format json`
emits findings as JSON.

## Reports

```sh
hipaa-assistant report --format html --out report.html infra/   # also: md | csv
```

A shareable findings report — findings, remediation, and a link to each cited eCFR paragraph — ready to hand
to a compliance officer.

## Scope

The **HIPAA Security Rule (45 CFR Part 164 Subpart C)**, limited to what is verifiable from AWS configuration.

- **In scope:** Technical Safeguards (§164.312); the §164.308(a)(7) contingency plan (data backup scanned in IaC, the rest as cited guidance); business-associate / service-eligibility (§164.308(b)(1)).
- **Out of scope:** the Privacy Rule, Breach Notification, and process-based safeguards.

Pre-deploy and educational, not a compliance determination. Pair it with the AWS Config HIPAA conformance
pack and Security Hub for live coverage. Regulation text is fetched live from eCFR, so it stays current.

## Build and test

```sh
go build ./...
go test ./...                                # fast, offline
HIPAA_AGENT_LIVE=1 go test ./internal/cfr/   # also verify the live eCFR contract
```

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications). Please do not open a public issue for
security reports.

## Contributing

See [CONTRIBUTING](CONTRIBUTING.md).

## License

Licensed under the MIT-0 License. See [LICENSE](LICENSE).
