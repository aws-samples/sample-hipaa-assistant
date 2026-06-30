# Changelog

All notable changes to `hipaa-assistant` are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

The HIPAA regulation text itself is always fetched live from the eCFR API, so it stays current
**without a release**. Entries below cover code, control-catalog, rule, parser, and scope changes,
which are the things a new version delivers.

## [Unreleased]

First release. CFR-grounded HIPAA Security Rule guidance for AWS, in your terminal or your AI assistant.

### Added

- **Two surfaces, one cited core.** A CLI (`review-infra`, `review-code`, `report`, `mcp`, `install-mcp`,
  `version`) and an MCP server exposing five tools (`find_controls`, `get_regulation`, `review_infra`,
  `review_code`, `generate_report`). Every result carries the
  disclaimer plus the verbatim, cited regulation text.
- **Infrastructure review.** `review-infra` checks CloudFormation (JSON and YAML) and Terraform (HCL) for
  HIPAA Security Rule gaps, with advisory, cited findings, concrete recommendations, and the Required vs
  Addressable nuance. Findings are advisory and never assert compliance.
- **Readable, action-first output by default.** Each finding shows the resource, the gap, a recommendation,
  and the control citation with a link to the verbatim eCFR paragraph. `--json` is opt-in for machine-readable
  findings; `--out report.html` (`.md`/`.csv`) writes a shareable document, with the format taken from the
  extension. The regulation is never paraphrased: the citation and verify link are the authority.
- **Try it with no setup.** The README's Quick start reviews a throwaway template you create in one
  command, so you see real, cited findings on the first run without your own infrastructure handy.
- **Clear first-run feedback.** The summary states how many files were reviewed and distinguishes "no
  CloudFormation or Terraform found" from "reviewed and clean", so an empty directory never reads like a
  compliance pass. Output uses color on a terminal (dimmed legal text, bold counts and file headers) and
  stays plain in pipes, CI, and when `NO_COLOR` is set.
- **Zero-config and forgiving invocation.** The path is optional (defaults to the current directory), and
  flags may appear before or after the path (`review-infra <path> --out report.html`).
- **CI gating.** `--fail-on-findings` exits `1` when potential issues are present, `0` when clean, and `2` on
  a usage or operational error.
- **Live, verbatim eCFR retrieval** (`internal/cfr`) with citation, published version date, and source URL;
  cached by immutable issue date, so the tool is fast and works offline after the first fetch.
- **Control catalog** covering 45 CFR 164.312 (Technical Safeguards), the data backup plan in
  164.308(a)(7)(ii)(A), the full 164.308(a)(7) contingency standard (disaster recovery, emergency mode,
  testing and revision, criticality analysis) as cited guidance, and the 164.308(b)(1) service-eligibility
  check, with AWS service mappings and current sources (NIST SP 800-66 Rev. 2, AWS HIPAA Compliance, AWS HIPAA
  Eligible Services). Control designations are cross-checked against the verbatim CFR by an automated test, so
  the catalog cannot silently drift from the regulation.
- **Detection rules where the state is observable in the template**, across CloudFormation and Terraform:
  - HCLS data services that hold ePHI directly: AWS HealthLake, HealthImaging, and HealthOmics (encryption at
    rest, cited to 164.312(a)(2)(iv)).
  - GenAI and RAG stores: Amazon Bedrock and Bedrock AgentCore (customer-managed keys, runtime network mode),
    Amazon SageMaker (notebook/Studio internet exposure, volume keys), Amazon Kendra, Amazon OpenSearch
    Service (encryption at rest, node-to-node encryption, enforced HTTPS), Amazon Neptune, Amazon MemoryDB,
    and Amazon Aurora (encryption at rest and backups).
  - Backups and contingency cited to 164.308(a)(7)(ii)(A): RDS automated backups and DynamoDB
    point-in-time recovery.
  - Network reachability maps to Access control (164.312(a)(1)); in-transit encryption to
    164.312(e)(2)(ii). For services encrypted by default, the missing-CMK finding is Addressable and worded
    to acknowledge the default.
- **HIPAA service-eligibility check** cited to 164.308(b)(1): each resource's AWS service is checked against a
  curated AWS HIPAA Eligible Services list (reconciled against the reference, last updated 2026-05-22), and an
  advisory finding asks you to confirm any unrecognized service and your AWS BAA before it handles ePHI.
- **Application code review** (`review-code`, opt-in, Amazon Bedrock) for high-signal concerns: disabled TLS
  verification, weak cryptography, hardcoded credentials, and ePHI written to logs. It keeps only findings
  whose quote is verbatim in the file (anti-hallucination gate). It defaults to the current Claude Sonnet
  (`us.anthropic.claude-sonnet-4-6`) in `us-east-2` and needs AWS credentials plus Bedrock model access;
  `review-infra` and `report` stay creds-free, and the tool ships no model. The MCP `review_code` tool is
  assistant-driven (the assistant analyzes the code; the tool supplies the cited concerns) and applies the
  same anti-hallucination gate: it reads each cited file and confirms the finding's quote appears verbatim,
  marking any it cannot find as unverified, so an assistant-path finding cannot rest on a fabricated quote.
- **Reports** (`report` and `generate_report`) in HTML, Markdown, and CSV with the same columns (Citation,
  Control, Resource, Issue, Recommendation); each citation deep-links to the exact eCFR paragraph, and the
  report runs fully offline. HTML embeds a client-side "Download CSV" button. `report` renders findings JSON
  and merges one or more concatenated JSON arrays (`scan.ParseJSON`), so piping both reviews into it produces
  one combined document: `{ review-infra <path> --json; review-code <path> --json; } | report --out report.html`.
- **`install-mcp [--kiro|--claude]`** writes the MCP client config at the binary's resolved absolute path,
  merging into any existing `mcpServers` (it prints the snippet when given no flag).
- **CLI ergonomics.** `hipaa-assistant`, `help`, `-h`, and `--help` print a command overview and exit 0;
  each subcommand's `-h`/`--help` prints its usage and exits 0; an unknown command prints a short error to
  stderr and points at `--help`. Ships a pre-commit hook.
- **Release and CI.** Prebuilt cross-platform binaries via GoReleaser and the release workflow (built on
  version tags) with SLSA build-provenance attestation; a CI workflow (build, vet, gofmt, test) on every push
  and pull request; version reported via ldflags or the embedded Go build info.

### Security

- HTML report output is rendered with `html/template` for context-aware auto-escaping (body, attributes, the
  Source URL in `href`, and the embedded CSV download as a JavaScript string literal), so an untrusted field
  such as a crafted resource name cannot render as live markup.
- CSV report fields are guarded against spreadsheet formula injection (a leading `=`, `+`, `-`, `@`, or
  control character is neutralized).

### Notes

- The MCP server uses the official Model Context Protocol Go SDK
  (`github.com/modelcontextprotocol/go-sdk`), with tool input schemas generated from typed Go structs.
- The tool does not interpret the regulation or determine compliance. Pair it with the AWS Config HIPAA
  conformance pack and AWS Security Hub for continuous coverage of deployed resources.
