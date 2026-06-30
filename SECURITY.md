# Security Policy

## Reporting a Vulnerability

If you discover a potential security issue in this project, we ask that you notify AWS/Amazon Security via
our [vulnerability reporting page](https://aws.amazon.com/security/vulnerability-reporting/) or directly
via email to [aws-security@amazon.com](mailto:aws-security@amazon.com).

Please do **not** create a public GitHub issue for security reports.

We prefer all communications to be in English.

## Note on This Project

`hipaa-assistant` provides cited guidance, not legal advice, and does not guarantee HIPAA compliance. It
runs locally: infrastructure review (`review-infra`) is fully offline, and only `review-code` makes a
network call (to Amazon Bedrock, using your AWS credentials). It sends the source files you point it at to
Bedrock in your account and Region for analysis and transmits nothing else; it sends no PHI or customer data
to any third party. It ships no model and stores no credentials.
Reports about the tool's own behavior or dependencies are welcome through the channel above.
