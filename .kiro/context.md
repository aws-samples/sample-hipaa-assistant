# hipaa-agent — working context

Internal working notes for the Kiro agent building this product. Not user-facing docs.

## What this is
An off-the-shelf, production-quality HIPAA compliance guidance system for AWS HCLS startup
customers. It shifts compliance left: it gives CFR-grounded guidance AND catches code/system
changes that would introduce a HIPAA gap before they ship. Every claim is cited to verbatim
CFR text plus expert interpretation. It never guarantees compliance (guidance, not legal advice).

## Locked decisions (2026-06-18)
1. Retrieval = deterministic, structured, citation-exact (NOT semantic/embedding for the CFR).
   Rationale: legal citation needs exact, traceable, reproducible retrieval; the regulation is
   finite and enumerable. A `Retriever` interface seam keeps a future semantic layer over the
   larger interpretation corpus (NIST/OCR/AWS) as a clean ADD, not a rewrite.
2. Agent placement = BYO-agent. The user's own assistant (Kiro/Q/Claude/Cline) is the LLM; we
   ship none. ~$0 to run, tiny deterministic surface. The assistant absorbs lexical-recall
   weakness by rephrasing NL into our exact tool calls.
3. Language = Go, single static binary (off-the-shelf, no runtime/deps; native HCL later).
4. Built FRESH and independent. Do NOT reuse hipaa-scanner.
5. Personas -> surfaces:
   - Developer  -> MCP server in their assistant (in-workflow, cited)
   - AWS SA     -> same MCP server in Kiro
   - Compliance officer -> a self-grounding, portable, cited REPORT they read; they can paste it
     into ChatGPT/Gemini to ask questions, so the report must carry verbatim CFR + citations
     INLINE (grounding lives inside the document). NOT a CLI; they don't operate tooling.
   - CLI exists only for CI/automation + headless report generation, not as the officer's UI.
6. MVP regulation scope = Security Rule, 45 CFR 164 Subpart C (164.302-318). Broaden later.

## Product principle (customer obsession: credibility is the product)
NEVER assert compliance. Output is cited guidance. Mirrors the advisory-not-pass/fail stance.
Report artifact is self-grounding so an external LLM can't drift off the cited text.

Trust rules (do not take shortcuts that sacrifice these):
- CFR text is ALWAYS fetched verbatim and live from eCFR. Never hardcode or paraphrase the
  regulation itself. Cache by immutable issue date only.
- Every answer surfaces: exact citation (45 CFR 164.xxx), the published version date, and a
  source URL the customer can click to verify independently.
- Required vs Addressable is read from the regulation text, not asserted by us.
- Interpretation (NIST 800-66r2 / OCR / AWS) is honestly attributed to its source with a
  pointer; we never fabricate quotes or present our paraphrase as the regulation.
- When we are unsure or lack grounding, we say so. No confident filler.

## Source-freshness policy (verifiable + current)
Every reference source must be reputable AND current, meaning either a continuously-updated living
page from the source of record, or the current edition of a foundational standard. Approved sources:
- eCFR (live) — the law itself, always current.
- AWS HIPAA Compliance + AWS HIPAA Eligible Services Reference — living AWS pages, verified resolving.
- NIST SP 800-66 Rev. 2 (Feb 2024) — the CURRENT revision (no r3 exists) and the implementation guide
  HHS/OCR points to; kept as the latest edition of a foundational standard.
REMOVED: "Architecting for HIPAA Security and Compliance on AWS" whitepaper — AWS has ARCHIVED it, so
it fails the freshness bar. Do not re-add archived docs.
WATCH: NIST 800-66 r3 and the Jan 2025 HIPAA Security Rule NPRM (may remove Required/Addressable). When
either finalizes, refresh sources and revisit designations.

## Credibility audit (2026-06-18, independent subagent)
Audited catalog AWS mappings + sources. Fixes applied: re-anchored off the archived AWS whitepaper onto
the living AWS HIPAA Compliance page; replaced "TLS 1.2+" (a protocol) in AWSServices with real
implementers (Elastic Load Balancing TLS policies, S3 aws:SecureTransport); softened an over-claiming
encryption guidance line; changed automatic-logoff entries from config settings to parent services.
Confirmed: all designations correct, every ePHI-bearing service is HIPAA-eligible, no compliance-
guaranteeing language. Re-run such an audit whenever the catalog grows.

## Iteration roadmap (each ships something whole)
1. Grounded core + guidance: live eCFR retrieval (verbatim, versioned, cached) + control catalog
   (std/spec -> required|addressable -> AWS mapping -> cited interpretation) + cited query API,
   exposed as an MCP server.
2. Shift-left change analysis: diff-aware eval of code/IaC changes, cited. Entry points: MCP tool
   (real-time IDE), pre-commit hook, CI/PR gate.
3. Existing-state posture + the self-grounding compliance-officer report artifact.
4. Polish + reach: optional web view, broaden reg scope where verifiable, hardened packaging.

## eCFR API (verified live 2026-06-18)
Base: https://www.ecfr.gov  (public, no auth; set a descriptive User-Agent)
- GET /api/versioner/v1/titles.json
  -> title 45 object has latest_issue_date / up_to_date_as_of (currentness date). Use it as the
     {date} for full requests so we always pull the latest published text.
- GET /api/versioner/v1/full/{date}/title-45.xml?part=164&subpart=C&section=164.312
  -> GovInfo CFR XML. <DIV8 N="164.312" TYPE="SECTION"> with <HEAD> + ordered <P> verbatim text.
     hierarchy_metadata JSON attr carries "citation":"45 CFR 164.312". Required/Addressable is
     literally in the paragraph text, e.g. "Automatic logoff (Addressable)".
  -> DIV6 = subpart, contains DIV8 sections; can fetch a whole subpart or a single section.

## Build status
- [in progress] Iteration 1: cfr package (eCFR client + XML parse), control catalog, retriever
  interface + lexical retriever, MCP server, tests, README.

## AWS Continuum (researched 2026-06-18) and its bearing on hipaa-agent
AWS Continuum (announced 2026-06-17, gated preview) = AI-native, frontier-model code-vulnerability
lifecycle service: Discovery -> Prioritization -> Validation (sandbox exploit proof) -> Remediation
(validated patch + blast radius/rollback). Graduated trust (learn -> enforce). Absorbed AWS Security
Agent (pen test + code scan); added STRIDE threat modeling. Enterprise, AWS-hosted, expensive.
Impact on us: DIFFERENT AXIS (vulnerability/exploit vs regulatory-compliance grounding) so STAY IN
LANE; do NOT become a vuln scanner. It validates shift-left + graduated trust (adopt learn->enforce
framing). Different segment/cost reinforces our ~$0 BYO-agent startup niche. Complementary: we are the
CFR-grounded HIPAA lens any agent (incl. Continuum-style) can consume. WATCH: if Continuum adds
CFR-cited compliance mapping, our edge = verbatim-CFR grounding + test-enforced credibility + open/BYO.
Positioning to bake into docs: hipaa-agent is the regulatory-compliance-grounding layer, NOT a
vulnerability scanner, complementary to security tools.

## Iteration 2 design (shift-left analysis) — CONFIRMED with user 2026-06-18
Interaction model: ONE product, two surfaces. The user's assistant is the perception+conversation
layer (multimodal: reads code/IaC in workspace, sees architecture images, talks to user); hipaa-agent
is the grounded analysis layer. Division of labor CONFIRMED by user:
- IaC review = DETERMINISTIC structural analysis by hipaa-agent (highest precision/credibility).
- Code review = assistant-led judgment + our light deterministic checks + grounding.
- Architecture image = assistant vision extracts components -> our cited gap-analysis tool. We never
  process pixels (no model).
- General Q&A = built (find_controls/get_regulation).
Findings are advisory, cited to a control + verbatim CFR, NEVER "non-compliant"; flag candidates for
human judgment (we cannot know which resources touch ePHI).
Sequence: 2a IaC scan (Terraform + CloudFormation) -> 2b diff-aware (pre-commit + CI gate) ->
2c code review -> 2d architecture-image. Then iteration 3: live posture + compliance report.
Scanner architecture: normalize IaC to []Resource{Name,Type,Properties} -> parser-agnostic cited
rules -> []Finding. Parsers are pluggable so adding CFN-YAML/Terraform doesn't touch rules.
First increment: CFN JSON (zero deps) + starter rules; then CFN YAML (yaml.v3) + Terraform (hcl/v2).

## AWS MCP Server GA (researched 2026-06-18) and its bearing on iteration 3
AWS MCP Server (GA 2026-05-06, Agent Toolkit for AWS) = managed remote MCP giving agents authenticated
AWS access: call_aws (15k+ APIs via IAM), search/read_documentation (no auth), run_script (sandboxed
Python over AWS APIs, IAM-scoped, no network/fs), Skills. IAM/SigV4 via mcp-proxy-for-aws; restrict
agent to READ-ONLY via IAM/SCP; CloudWatch (AWS-MCP namespace) + CloudTrail audit trail. No charge.
Complementary, NOT a competitor (no CFR/HIPAA grounding).
DECISION for iteration 3 (live posture): do NOT build our own AWS SDK access/creds. Compose: assistant
uses AWS MCP Server (read-only) to fetch live resource config -> hipaa-agent evaluates with cited rules.
Add a "live AWS config (describe-* JSON) -> normalized Resource" ADAPTER so the SAME iac rules run over
live config (new parser, not a new engine). Keep hipaa-agent CREDS-FREE. Recommend customers run the
AWS MCP Server read-only with CloudTrail/CloudWatch for the evidence trail. Iterations 1-2 stay fully
independent of it (zero AWS setup needed). Multi-MCP composition validates the BYO-agent thesis:
AWS MCP Server = eyes on live AWS + AWS docs; hipaa-agent = HIPAA/CFR grounding + cited remediation.

## Maintenance model (informed by AWS MCP Server's approach, 2026-06-18)
Their levers: generic call_aws over a dynamic API surface (new APIs in days, no tool change); live
doc retrieval (freshness without retraining); Skills maintained by service teams (distributed
ownership); managed-remote (central push, no client upgrade). What we adopt/differ:
- LAW stays live via eCFR-by-issue-date: legal currency needs NO release of our binary. Most important
  maintenance property for a compliance tool; we have it.
- Small fixed deterministic toolset = predictable, low hallucination.
- Curated catalog/rules (can't be generic like call_aws) are GUARDED by the designation cross-check
  test = automated drift detector (build fails if catalog disagrees with verbatim CFR). Our analog to
  their live-docs honesty mechanism.
- We are a LOCAL binary, not managed-remote: catalog/rule/scope updates ship via versioned releases;
  acceptable because law is live and single-binary is the off-the-shelf, ~$0, no-PHI-scope choice.
  Managed-remote hipaa-agent is a FUTURE option if zero-client-update matters (cost + PHI scope).
- Watch-items to trigger a catalog/rule refresh: 2025 HIPAA Security Rule NPRM (may drop
  Required/Addressable, add mandatory MFA/segmentation/scanning), NIST 800-66 r3, AWS HIPAA-eligible
  services list. Cross-check test holds the line between releases.

## IaC dialect note (architecture refinement)
CFN and Terraform use different resource type names and attribute shapes (e.g., TF often models S3
encryption as a SEPARATE resource), so detection RULES must be dialect-specific even though Finding,
citations, and remediation are shared. Architecture: per-dialect (parser -> normalized Resource +
rule set); shared (Finding model + catalog citations + remediation). CFN JSON+YAML share one rule set.
Terraform needs its own parser (HCL) + its own rule set (next increment).

## Remote hosting question (answered 2026-06-18)
Can GitHub host a remote MCP server? NO as a running endpoint. GitHub = code + release/binary
distribution only (Pages is static, Actions/Codespaces are not persistent auth endpoints; GitHub's own
MCP server is for GitHub's API). A remote MCP server needs streamable-HTTP/SSE transport (ours is
stdio), persistent compute, and OAuth2.1/IAM auth. Real targets: Cloudflare Workers, Lambda+API GW,
App Runner/ECS/Fargate, Cloud Run, Bedrock AgentCore Runtime.
DECISION: keep local stdio as default (off-the-shelf, private, $0). Privacy is the deciding factor:
get_regulation/find_controls carry no customer data (safe to host centrally) but scan_iac receives
customer IaC (identifiers/secrets) so it must stay LOCAL or CUSTOMER-SELF-HOSTED, never on an endpoint
we run (avoids PHI/BAA scope). Best remote option = ship an AWS deploy template so the CUSTOMER hosts
it in THEIR account (data stays with them, no cost/scope for us; per-account IAM like the AWS MCP
Server). Central-update benefit is modest since the law is already live via eCFR. Going remote =
2 work items: add streamable-HTTP transport + deploy template. Defer to a later iteration.

## Release mechanism (latest best practice — do NOT copy hipaa-scanner's hand-rolled matrix)
- GoReleaser v2 (.goreleaser.yaml) + goreleaser-action@v7, triggered on vX.Y.Z tags.
- Supply-chain: actions/attest-build-provenance@v3 (SLSA provenance over checksums.txt). Optional next:
  cosign keyless signing + SBOM via syft (see goreleaser/example-supply-chain). Harden by pinning
  actions to commit SHAs.
- Version: runtime/debug.ReadBuildInfo() so `go install ...@version` self-stamps; ldflags
  -X main.version overrides for release archives; `hipaa-agent version` reports it. CHANGELOG.md added.
- DEFERRED to publish time: server.json + official mcp-publisher CLI (GitHub OIDC) to the OFFICIAL MCP
  REGISTRY = the assistant discovery/update channel (answers "keep the MCP code up to date"). Deferred
  because the registry is in PREVIEW (schema may change) and Go package-type support is unsettled;
  validate server.json against the live $schema before publishing rather than shipping an unverified one.
