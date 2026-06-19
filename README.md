# HIPAA Assistant

CFR-grounded HIPAA Security Rule guidance for healthcare and life-sciences startups on AWS. Every answer is
tied to verbatim Code of Federal Regulations text from the [eCFR API](https://www.ecfr.gov/developers), with
the citation, published version date, and a source URL you can verify. It runs in your AI assistant — Kiro,
or another MCP client such as Claude — and ships no model, so it costs almost nothing to operate.

It is an assistant for your HIPAA compliance journey — use it to learn your posture and shift checks left,
and pair it with the [AWS Config HIPAA conformance pack](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-hipaa_security.html)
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
- Outbound access to `www.ecfr.gov` on first fetch (then cached). No AWS account or credentials are needed.

## Quick start

Install it with Go 1.26+ (it lands in `$(go env GOPATH)/bin`; make sure that is on your `PATH`), then point
it at your own CloudFormation or Terraform.

```sh
go install github.com/aws-samples/sample-hipaa-assistant/cmd/hipaa-assistant@latest

hipaa-assistant scan path/to/template.yaml   # a file or a directory
```

Prefer to build from source? Clone, build, and run the local binary instead:

```sh
git clone https://github.com/aws-samples/sample-hipaa-assistant.git
cd sample-hipaa-assistant
go build -o hipaa-assistant ./cmd/hipaa-assistant
./hipaa-assistant scan path/to/template.yaml
```

`scan` runs fully offline and needs no AWS credentials. (Verbatim CFR text is fetched from `www.ecfr.gov`
only for reports and the assistant tools, then cached.) Point it at a file or a directory; it reads `.tf`,
`.json`, `.yaml`, and `.yml` files (recursively for a directory) and ignores everything else, so you can aim
it at a whole repo. A repo with no infrastructure-as-code simply reports no findings.

**Using AWS CDK?** `scan` reads synthesized CloudFormation, not CDK source code. Run `cdk synth`, then scan
the output: `hipaa-assistant scan cdk.out/` — it scans each synthesized `*.template.json` and skips CDK's
other JSON (`manifest.json`, `tree.json`, asset manifests). You are then checking the resolved template that
actually deploys.

The rest of this README writes the command as `hipaa-assistant` (no `./`), as installed above. If you built
from source instead, run it as `./hipaa-assistant` from the build directory.

```text
$ hipaa-assistant scan template.yaml
Guidance only. Not legal advice; does not guarantee HIPAA compliance.

template.yaml [164.312(a)(2)(iv)] PatientData (AWS::S3::Bucket)
  Issue: S3 bucket sets no BucketEncryption; encrypt ePHI at rest (for example SSE-KMS).
  Remediation: Add a BucketEncryption property using SSE-KMS (or SSE-S3). Encryption at rest is addressable: implement it, or document an equivalent measure or rationale per 164.306(d).
  Verify: https://www.ecfr.gov/current/title-45/section-164.312

template.yaml [164.312(b)] (template)
  Issue: No AWS::CloudTrail::Trail defined; audit controls require recording and examining activity on systems that contain ePHI.
  Remediation: Configure an audit trail (AWS::CloudTrail::Trail, multi-region, with log-file validation) and centralize logs for retention and review.
  Verify: https://www.ecfr.gov/current/title-45/section-164.312

2 potential HIPAA Security Rule issue(s) across 1 file(s).

Reminder [164.308(b)(1)]: AWS may store, process, or transmit ePHI only under an accepted AWS Business Associate Addendum (BAA). Confirm your BAA is in place in AWS Artifact; hipaa-assistant cannot verify this for you.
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

`command` must be a local executable (the assistant runs it over stdio), not a URL. Either build it as
above, or `go install github.com/aws-samples/sample-hipaa-assistant/cmd/hipaa-assistant@latest` and point
`command` at the installed binary (e.g. `$(go env GOPATH)/bin/hipaa-assistant`).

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
| `generate_report` | Produce a self-grounding report for a compliance officer. |

## What it checks

Findings are advisory and cited to a control, with concrete remediation; the scanner flags candidates for
review and never reports "compliant." Both CloudFormation (JSON/YAML) and Terraform are supported, and a
rule is added only where the state is observable in the template.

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

## Reports

```sh
hipaa-assistant report --format html --out report.html infra/   # also: md | csv
```

A self-grounding report carrying findings, remediation, and the verbatim CFR inline — ready to hand to a
compliance officer.

## Scope

Covers the parts of the **HIPAA Security Rule (45 CFR Part 164 Subpart C)** verifiable from AWS
configuration: the Technical Safeguards (§164.312), the Contingency plan (§164.308(a)(7) — the Data backup
plan is scanned in IaC; disaster recovery, emergency mode, testing, and criticality analysis are surfaced as
cited guidance), and the business-associate / service-eligibility check (§164.308(b)(1)). It does not cover
the rest of HIPAA (the Privacy Rule, Breach Notification, or process-based safeguards). It is a pre-deploy,
educational companion, not a compliance determination — pair it with the AWS Config HIPAA conformance pack
and AWS Security Hub for continuous, live coverage. Regulation text is fetched live from eCFR, so guidance
stays current without a release.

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
