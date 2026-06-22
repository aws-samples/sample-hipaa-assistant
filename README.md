# HIPAA Assistant

**Find the handful of things in your AWS setup that would fail a HIPAA Security Rule review, before a
customer, auditor, or BAA asks.** Point it at your CloudFormation/Terraform (or your application code) and it
lists the gaps in plain terms, each tied to the **verbatim** Code of Federal Regulations text it comes from.
It runs in your terminal or inside your AI assistant (Kiro, or another MCP client such as Claude), needs no
account to start, and ships no model.

```text
$ hipaa-assistant review-infra
Guidance only. This is not legal advice and does not guarantee HIPAA compliance.

2 potential issue(s) to review. Advisory and cited to the eCFR; this is not a compliance determination.

infra/db.yaml
  PatientData (AWS::S3::Bucket): S3 bucket sets no BucketEncryption; encrypt ePHI at rest (for example SSE-KMS).
    Recommendation: Add a BucketEncryption property using SSE-KMS (or SSE-S3). ...
    HIPAA Security Rule 164.312(a)(2)(iv) (Encryption and decryption). Verify: https://www.ecfr.gov/current/title-45/section-164.312#p-164.312(a)(2)(iv)

Account-level
  No AWS::CloudTrail::Trail is defined; audit controls require recording and examining activity on systems that contain ePHI. ... Confirm one exists.
    Recommendation: Configure an audit trail (AWS::CloudTrail::Trail, multi-region, with log-file validation) ...
    HIPAA Security Rule 164.312(b) (Audit controls). Verify: https://www.ecfr.gov/current/title-45/section-164.312#p-164.312(b)

Reminder [164.308(b)(1)]: AWS may store, process, or transmit ePHI only under an accepted AWS Business Associate Addendum (BAA). Confirm your BAA is in place in AWS Artifact; hipaa-assistant cannot verify this for you.
```

It never invents requirements or paraphrases the law: every finding cites a control and links to the exact
eCFR paragraph, which you read verbatim.

> [!IMPORTANT]
> Cited guidance, not legal advice. It does not guarantee HIPAA compliance, never reports a resource as
> "compliant," and cannot know which resources hold ePHI. Confirm compliance with qualified counsel and your
> security and privacy officers.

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

**With Docker** (no Go toolchain needed):

```sh
docker build -t hipaa-assistant "https://github.com/aws-samples/sample-hipaa-assistant.git"
docker run --rm -v "$PWD:/src" -w /src hipaa-assistant review-infra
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

Now ask in plain language, for example: *"What does HIPAA require for encrypting patient data at rest on
AWS?"*, *"Review this CloudFormation for HIPAA gaps,"* or *"What should I check in this code before it handles
patient data?"* The assistant does the reasoning; the tools supply the grounding, so every answer carries the
citation, version date, and a link to the verbatim eCFR. This is also the no-setup way to review application
code (no AWS credentials or Amazon Bedrock needed).

### Run it in your terminal or CI

For a deterministic, offline, cited scan you can repeat and gate a build on, point it at your CloudFormation
or Terraform (the current directory by default):

```sh
hipaa-assistant review-infra                            # the current directory
hipaa-assistant review-infra <path>                     # a file or directory
hipaa-assistant review-infra --out report.html <path>   # a shareable report (.html, .md, or .csv)
```

> AWS CDK: run `cdk synth` first, then `hipaa-assistant review-infra cdk.out/`.

## Advanced usage

### Gate a pull request or CI build

Install the tool in a CI step and gate the job with `--fail-on-findings` (exit `1` when issues are present,
`0` when clean, `2` on a usage or operational error). This works on any runner with Go:

```yaml
# .github/workflows/hipaa.yml
name: HIPAA review
on: [pull_request]
jobs:
  review-infra:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.26"
      - run: go install github.com/aws-samples/sample-hipaa-assistant/cmd/hipaa-assistant@latest
      - run: hipaa-assistant review-infra --fail-on-findings infra/
```

The same check gates any shell or other CI system:

```sh
hipaa-assistant review-infra --fail-on-findings <path>
```

If this repository publishes a GitHub Action (Actions enabled and a tagged release), you can reference it
directly instead of installing:

```yaml
      - uses: aws-samples/sample-hipaa-assistant@v1
        with:
          path: infra/
```

Add `--json` to either review command for machine-readable findings to pipe into other tooling.

### Review application code (Amazon Bedrock)

`review-infra` checks infrastructure; `review-code` checks application source for the cited code concerns
(disabled TLS verification, weak cryptography, hardcoded secrets, ePHI in logs). Reviewing code needs an LLM,
so this command calls **Amazon Bedrock**: it needs AWS credentials and access to the Claude Sonnet model
(`us.anthropic.claude-sonnet-4-6`) enabled in your account (it still ships no model). Only findings whose
quote is verbatim in the file are reported.

```sh
hipaa-assistant review-code <path>                          # --region (default us-east-2)
hipaa-assistant review-code --out code-report.html <path>   # a shareable report
```

If you would rather not set up Bedrock, ask your assistant to review the code instead (the `review_code` MCP
tool; no extra AWS setup).

### Combine infrastructure and code into one report

Run both with `--json` and pipe them to `report`, which merges the findings (no intermediate files):

```sh
{ hipaa-assistant review-infra --json <path>; hipaa-assistant review-code --json <path>; } | hipaa-assistant report --out report.html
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
| `review_architecture` | Map diagram components to the controls that apply and what to verify. |
| `review_posture` | Review already-deployed resources, gathered read-only (no credentials handled). |
| `generate_report` | Produce a shareable findings report (cited to eCFR) for a compliance officer. |

### Build from source

See [Install](#install) (the "From a clone" option).

## How it works

It maps each control in the HIPAA Security Rule (45 CFR Part 164, Subpart C) to the AWS configuration that
implements it, flags the gaps it can see in your templates or code, and grounds every finding in the verbatim
eCFR text (fetched live on first use, then cached). It does not interpret the regulation or determine
compliance. Pair it with the [AWS Config HIPAA conformance pack](https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-hipaa_security.html)
and AWS Security Hub for continuous coverage of deployed resources.

![HIPAA Assistant architecture](docs/architecture.svg)

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications). Please do not open a public issue for
security reports.

## Contributing

See [CONTRIBUTING](CONTRIBUTING.md).

## License

Licensed under the MIT-0 License. See [LICENSE](LICENSE).
