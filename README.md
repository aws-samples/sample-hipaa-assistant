# HIPAA Assistant

CFR-grounded HIPAA Security Rule guidance for healthcare and life-sciences startups building on AWS.

`hipaa-assistant` meets developers, AWS Solutions Architects, and compliance officers where they already
work and answers two questions with evidence: **"what does the HIPAA Security Rule actually require, and
how does that map to my AWS architecture?"** and **"would this change introduce a HIPAA compliance
risk?"** Every answer is tied to verbatim Code of Federal Regulations text pulled live from the
[eCFR API](https://www.ecfr.gov/developers), with the citation, the published version date, and a source
URL you can verify yourself.

> [!IMPORTANT]
> This tool provides **cited guidance, not legal advice, and it does not guarantee HIPAA compliance.**
> HIPAA compliance depends on your full environment, policies, and a formal risk analysis. Use it to
> understand the regulation and find potential issues faster; confirm compliance with qualified counsel
> and your security and privacy officers.

![HIPAA Assistant architecture](docs/architecture.svg)

## Quick start

Build the binary (Go 1.26+), then point it at your own CloudFormation or Terraform, or wire it into your
assistant.

```sh
git clone https://github.com/aws-samples/sample-hipaa-assistant.git
cd sample-hipaa-assistant
go build -o hipaa-assistant ./cmd/hipaa-assistant

# 1) Scan your own infrastructure-as-code (a file or a whole directory)
./hipaa-assistant scan path/to/template.yaml
./hipaa-assistant scan infra/

# 2) Or use it from any MCP-capable assistant (Kiro, Amazon Q, Claude, Cline) —
#    see "Use it in your assistant" below.
```

The `scan` command runs fully offline and needs no AWS credentials: it reads the template, never your
account. The verbatim regulation text is fetched from `www.ecfr.gov` only when you generate a report or use
the assistant tools, and is then cached locally so subsequent runs work offline.

### What a scan looks like

```text
$ hipaa-assistant scan template.yaml
Guidance only. Not legal advice; does not guarantee HIPAA compliance.

template.yaml [164.312(a)(2)(iv)] PatientData (AWS::S3::Bucket)
  Issue: S3 bucket sets no BucketEncryption; encrypt ePHI at rest (for example SSE-KMS).
  Remediation: Add a BucketEncryption property using SSE-KMS (or SSE-S3). Encryption at rest is
  addressable: implement it, or document an equivalent measure or rationale per 164.306(d).

template.yaml [164.312(e)(1)] Database (AWS::RDS::DBInstance)
  Issue: RDS instance is PubliclyAccessible; do not expose ePHI data stores to public networks.
  Remediation: Set PubliclyAccessible: false and place the instance in private subnets.

template.yaml [164.312(b)] (template)
  Issue: No AWS::CloudTrail::Trail defined; audit controls require recording and examining activity
  on systems that contain ePHI.
  Remediation: Configure an audit trail (multi-region, with log-file validation) and centralize logs.

4 potential HIPAA Security Rule issue(s) across 1 file(s).
```

In your assistant, the same findings come back with the verbatim CFR text and citations inline.

## Why

Healthcare startups move fast and rarely have a compliance specialist on staff, yet they still need to
get the HIPAA Security Rule right on AWS. The hard part is translating the regulation's language
("addressable" vs "required," "reasonable and appropriate," all terms from the rule itself) into a
specific AWS architecture and configuration.

`hipaa-assistant` connects the regulation to the architecture to a concrete action. It answers what the
Security Rule requires, grounded in verbatim CFR with a citation, version date, and source URL you can
verify; maps that requirement to the AWS services that implement it; and checks your infrastructure-as-code
early, flagging potential issues with concrete remediation. It runs in the AI assistant you already use,
costs almost nothing to operate, and **shifts compliance left** so risks are caught before they ship.

## How it works

```
eCFR (live) + interpretation corpus  ->  grounded core (Go)  ->  MCP server / report / CI  ->  your assistant
   verbatim CFR, cited                   deterministic,            in your workflow             does the reasoning
                                          citation-exact
```

- **Deterministic, citation-exact retrieval.** For legal text you want exact, traceable, reproducible
  retrieval, not fuzzy similarity. The core returns real regulation text or nothing.
- **Bring your own assistant.** Your existing AI assistant (Kiro, Amazon Q, Claude, Cline) is the
  reasoning layer; `hipaa-assistant` ships no model, so it costs nothing to run and keeps a small,
  auditable surface. The assistant calls the tools; the tools enforce the citations.
- **Self-grounding output.** Reports carry the verbatim CFR text and citations inline, so a compliance
  officer can read them directly or paste them into any LLM without the grounding being lost.

## Requirements

- Go 1.26+ (to build from source), or a prebuilt release binary.
- Network access to `www.ecfr.gov` on first run (results are then cached locally and work offline).
- An MCP-capable assistant (Kiro, Amazon Q, Claude, Cline) to use the conversational tools. The `scan`
  and `report` commands run standalone.

## Use it in your assistant (MCP)

Build the binary and point any MCP-capable assistant at it:

```sh
go build -o hipaa-assistant ./cmd/hipaa-assistant
```

Add it to your assistant's MCP configuration:

```json
{
  "mcpServers": {
    "hipaa-assistant": { "command": "/path/to/hipaa-assistant", "args": ["mcp"] }
  }
}
```

Use the **absolute path** to the binary you just built (run `pwd` in the repo to get it, so the path is
`<repo>/hipaa-assistant`), and reload or reconnect your assistant after editing the config.

Then ask in plain language, for example *"What does HIPAA require for encrypting patient data at rest on
AWS?"* The assistant calls the `find_controls`, `get_regulation`, `scan_iac`, `review_code`,
`review_architecture`, `review_posture`, and `generate_report` tools, and every answer carries the
citation, the published version date, and a source URL you can verify.

| Tool | What it does |
|---|---|
| `find_controls` | Find the Security Rule controls relevant to a question or AWS topic. |
| `get_regulation` | Return the verbatim text of a CFR section with citation, version date, and source URL. |
| `scan_iac` | Scan CloudFormation (JSON/YAML) or Terraform for potential issues. |
| `review_code` | Flag high-signal HIPAA-relevant patterns in application source. |
| `review_architecture` | Map the components in a diagram to the controls that apply and what to verify. |
| `review_posture` | Review already-deployed resources, gathered read-only, without handling credentials. |
| `generate_report` | Produce a self-grounding Markdown report ready for a compliance officer. |

## Scan infrastructure-as-code

Scan a CloudFormation or Terraform file or directory, either through the `scan_iac` tool or headless from
the CLI:

```sh
hipaa-assistant scan template.json        # a file
hipaa-assistant scan infra/               # or a directory
```

Each finding is advisory and cited to a control, with concrete remediation and the Required vs Addressable
nuance. The scanner flags candidates for review; it cannot know which resources hold ePHI, and it never
reports "compliant." An explicitly named file that does not parse fails loudly (exit 2) so a typo can never
look like a clean pass; files discovered while walking a directory are skipped if they are not IaC.

It currently checks storage and data services (S3, RDS, EBS, DynamoDB), network exposure (security groups,
publicly accessible RDS), audit logging (CloudTrail), data backup (RDS automated backups, DynamoDB
point-in-time recovery), and GenAI/analytics resources: Amazon OpenSearch Service (encryption at rest,
node-to-node encryption, enforced HTTPS); Amazon SageMaker (notebook and Studio-domain internet exposure,
Studio-domain and endpoint-config volume encryption); Amazon Bedrock (agent and guardrail encryption keys);
Amazon Bedrock AgentCore (runtime network mode); and Amazon Kendra (index encryption). It also covers the
HCLS data services that hold ePHI directly: AWS HealthLake (FHIR), AWS HealthImaging (DICOM), and AWS
HealthOmics (genomic sequence and reference stores) encryption at rest, and the databases commonly used as
RAG vector or graph stores — Amazon Aurora (`RDS::DBCluster`), Amazon Neptune (GraphRAG), and Amazon
MemoryDB — for encryption at rest, in-transit TLS, and automated backups. Mappings follow the regulation's
structure: network reachability is cited to Access control (§164.312(a)(1)), encryption in transit to
§164.312(e)(2)(ii), and encryption at rest to §164.312(a)(2)(iv). A rule is added only where the
state is observable in the template. Where a service is encrypted by default (Bedrock, SageMaker, Kendra),
the tool flags the absence of a customer-managed KMS key as an Addressable encryption-at-rest item, worded
to acknowledge the default rather than claiming the data is unencrypted. It also checks that each resource's AWS service is on the AWS HIPAA
Eligible Services Reference (cited to §164.308(b)(1)): a service it does not recognize as eligible is flagged
for you to confirm against the reference and your AWS BAA before it handles ePHI.

## Review application code, an architecture, or live posture

- **`review_code`** flags a few high-signal, HIPAA-relevant patterns (disabled TLS verification, weak
  cryptography, hardcoded credentials, raw ePHI in logs), each cited and conservative; the assistant
  decides whether the path actually handles ePHI.
- **`review_architecture`** takes the components your assistant identified from a diagram and returns the
  applicable controls and what to verify. The tool never sees the image; your assistant's vision extracts
  the components.
- **`review_posture`** reviews resources already deployed in an account. Gather their configuration
  read-only (for example with the AWS MCP Server) and ask your assistant to call it. `hipaa-assistant`
  **never handles your credentials**: the gathering stays in your assistant under your own IAM.

## Shift left: pre-commit and CI

Catch a risky change before it ships. `--fail-on-findings` makes the scan exit non-zero so it can gate a
commit or a pull request.

Pre-commit (using [pre-commit](https://pre-commit.com)), which passes only the changed files:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/aws-samples/sample-hipaa-assistant
    rev: v0.1.0
    hooks:
      - id: hipaa-assistant
```

CI gate (example step):

```sh
go install github.com/aws-samples/sample-hipaa-assistant/cmd/hipaa-assistant@latest
hipaa-assistant scan --fail-on-findings infra/
```

Exit codes: `0` no issues (or advisory mode, without the flag); `1` potential issues found with
`--fail-on-findings`; `2` usage or operational error. The gate is opt-in, and findings stay advisory and
cited.

## Generate a compliance report

Produce a portable, self-grounding report for a compliance officer. It carries the findings, remediation,
and the verbatim CFR text inline, so it can be read directly or pasted into any LLM without losing the
grounding.

```sh
hipaa-assistant report --format html --out report.html infra/   # also: --format md | csv
```

HTML is a minimal, reading-oriented page with a built-in Download CSV button; Markdown is convenient for
pull requests and documents; CSV is a findings table for spreadsheets. In an assistant, the
`generate_report` tool returns the Markdown version. The report is guidance, not a determination of
compliance.

## Scope and disclaimer

`hipaa-assistant` covers the parts of the **HIPAA Security Rule (45 CFR Part 164 Subpart C)** that are
verifiable from AWS architecture and configuration: the **Technical Safeguards in §164.312** in full, the
**Data backup plan, §164.308(a)(7)(ii)(A)** (a Required administrative safeguard) mapped to concrete backup
mechanisms (RDS automated backups, DynamoDB point-in-time recovery), and **Business associate contracts,
§164.308(b)(1)**, surfaced as a check that each resource's AWS service is on the AWS HIPAA Eligible Services
Reference (a service that is not eligible must not handle ePHI under the AWS BAA). It does not cover the rest
of HIPAA (for example the Privacy Rule, Breach Notification, or the administrative and physical safeguards
that are organizational process rather than a technical fact). The guiding rule: the tool reports only what
it can ground in an observable technical fact, so it scales to new controls as they become checkable rather
than guessing at process.

It provides **cited guidance, not legal advice, and it does not determine or guarantee HIPAA compliance.**
It never reports a resource as "compliant"; it surfaces potential issues to review, each tied to verbatim
regulation text you can verify. It cannot know which of your resources actually handle ePHI, so a human
must judge applicability. Confirm compliance with qualified counsel and your security and privacy officers.

Note on parsers: for CloudFormation, an S3 bucket with no `BucketEncryption` is flagged; for Terraform,
bucket encryption is configured by a separate `aws_s3_bucket_server_side_encryption_configuration` resource,
so the scanner does not infer an S3 encryption gap from an `aws_s3_bucket` block alone (this avoids false
positives). Encryption, public-access, and audit-trail rules otherwise apply to both dialects.

## Build and test

```sh
go build ./...                               # build
go test ./...                                # fast, offline unit tests
HIPAA_AGENT_LIVE=1 go test ./internal/cfr/   # also verify the live eCFR contract
hipaa-assistant version                       # print the version
```

## Project layout

```
cmd/hipaa-assistant/   CLI entrypoint: mcp | scan | report | version
internal/cfr/          live, verbatim CFR retrieval from eCFR (citation + version + source URL)
internal/catalog/      control catalog and AWS mappings: 45 CFR 164.312 + §164.308(a)(7) data backup + §164.308(b)(1) BAA eligibility (cited)
internal/retrieval/    deterministic lexical retriever behind a Retriever interface (semantic-layer seam)
internal/iac/          CloudFormation (JSON/YAML) and Terraform parsing and dialect-aware rules
internal/code/         application source review (high-signal, cited patterns)
internal/arch/         architecture-diagram component review
internal/scan/         file/directory walk and finding aggregation (the CLI shift-left engine)
internal/report/       self-grounding Markdown / HTML / CSV reports
internal/mcp/          MCP server (stdio, JSON-RPC 2.0) exposing the seven tools
docs/                  architecture diagram and reference material
```

## Staying current

- **The regulation updates itself.** CFR text is fetched live from eCFR by published issue date, so legal
  currency requires no new release. Fetched text is cached on disk keyed by the immutable issue date, and the
  latest-issue date is re-checked at most once a day, so repeated `report` and assistant runs need no network
  and work offline after the first successful fetch. The `scan` command never contacts the network at all.
- **Code updates** (control catalog, rules, parsers, scope) ship as tagged releases built by
  [GoReleaser](https://goreleaser.com) with build-provenance attestation. Update with
  `go install github.com/aws-samples/sample-hipaa-assistant/cmd/hipaa-assistant@latest` or download a
  release binary, and check your build with `hipaa-assistant version`.
- An automated test cross-checks the control catalog against the verbatim CFR, so guidance cannot silently
  drift from the regulation between releases.

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for how to report a potential security
issue. Please do not create a public GitHub issue for security reports.

## Contributing

See [CONTRIBUTING](CONTRIBUTING.md).

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
