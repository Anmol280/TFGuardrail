# TFGuardrail — Terraform Plan Security Gate

**A lightweight policy-as-code scanner that checks planned AWS infrastructure changes before they reach deployment.** TFGuardrail reads Terraform's machine-readable plan output, identifies selected high-risk configurations, prints actionable remediation, and returns a non-zero exit code when a policy threshold is breached. It uses only the Python standard library.

> Portfolio project: Python • Terraform plan JSON • AWS security • DevSecOps • Docker • GitHub Actions

## Why this project?

A Terraform configuration can be syntactically valid and still propose risky infrastructure. TFGuardrail adds a small, explainable security gate between `terraform plan` and deployment. It is deliberately read-only: it does not apply Terraform, connect to an AWS account, or need cloud credentials.

## Architecture

```text
Terraform configuration
        |
        v
terraform plan -out=plan.out
        |
        v
terraform show -json plan.out  ---> plan.json
                                      |
                                      v
                              TFGuardrail CLI
                              - parse resource_changes
                              - inspect planned after-values
                              - evaluate CG001–CG009
                                      |
                       +--------------+--------------+
                       |                             |
                       v                             v
                 Text / JSON report             Exit status
                 with remediation               0 = pass
                                                1 = policy breach
                                                2 = input error
                       |
                       v
               GitHub Actions CI gate
```

## Policies included

| Rule | Severity | Detects |
|---|---|---|
| CG001 | Critical | Public IPv4/IPv6 ingress to SSH (22) or RDP (3389) |
| CG002 | Critical | Public ingress for all protocols/ports |
| CG003 | High | EBS volume explicitly configured without encryption |
| CG004 | High | Publicly accessible RDS instance |
| CG005 | High | RDS storage explicitly configured without encryption |
| CG006 | Critical | S3 ACL values such as `public-read` / `public-read-write` |
| CG007 | Critical | S3 bucket policy with `Allow` and wildcard principal |
| CG008 | High | One or more S3 Block Public Access controls explicitly disabled |
| CG009 | High | IAM `Allow` statement with wildcard `Action` or `Resource` |

The checks are intentionally conservative and inspect the resource types and fields listed above. They are not a complete AWS security audit or a replacement for tools such as Checkov, tfsec, AWS Config, or a formal threat model.

## Repository layout

```text
.
├── .github/workflows/ci.yml     # test and policy-gate workflow
├── cloudguard/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py                    # command-line interface
│   └── scanner.py                # policy engine
├── examples/secure-baseline.tf  # illustrative secure Terraform patterns
├── fixtures/
│   ├── secure-plan.json
│   └── vulnerable-plan.json
├── tests/test_scanner.py
├── Dockerfile
├── Makefile
└── README.md
```

## Prerequisites

- Python 3.10 or newer.
- Terraform 1.x only if you want to scan a plan generated from your own infrastructure.
- Docker only if you prefer the container workflow.
- No AWS account, access key, or third-party Python package is required for the included tests and fixtures.

## Quick start

Clone the repository, then run:

```bash
python -m cloudguard scan fixtures/secure-plan.json
python -m cloudguard scan fixtures/vulnerable-plan.json
```

The vulnerable fixture intentionally returns exit code `1`; that is the expected policy-gate behavior, not a test failure.

### Run tests

```bash
python -m unittest discover -s tests -v
```

### JSON report

```bash
python -m cloudguard scan fixtures/vulnerable-plan.json --format json
```

### Change the CI threshold

The default threshold is `high`, meaning high and critical findings fail the command. Choose another threshold with `--fail-on low|medium|high|critical`.

## Scan a real Terraform plan

From a Terraform working directory:

```bash
terraform init
terraform validate
terraform plan -out=plan.out
terraform show -json plan.out > plan.json
python -m cloudguard scan plan.json --fail-on high
```

Review the plan before applying it. TFGuardrail does not run `terraform apply` and does not make infrastructure changes.

## Docker

Build the image from the repository root:

```bash
docker build -t tfguardrail:local .
```

Scan the included fixture:

```bash
docker run --rm -v "$PWD/fixtures:/workspace:ro" tfguardrail:local scan /workspace/secure-plan.json
```

Scan your generated plan by mounting its directory read-only:

```bash
docker run --rm -v "$PWD:/workspace:ro" tfguardrail:local scan /workspace/plan.json --format json
```

## GitHub Actions

The included workflow runs on pushes and pull requests. It:

1. Sets up Python 3.12.
2. Runs the unit test suite.
3. Confirms the secure fixture passes.
4. Confirms the vulnerable fixture is rejected by the policy gate.

It needs no cloud credentials or repository secrets. The workflow uses read-only repository permissions.

## Safety, limitations, and cost

- **No cloud deployment:** this project only reads a Terraform plan JSON file. It does not provision or modify resources.
- **No credentials:** never put AWS keys, passwords, tokens, Terraform state, or real plan files containing sensitive values in Git.
- **Plan files can contain secrets:** protect `plan.out` and `plan.json`; keep them out of commits and CI artifacts unless appropriately secured.
- **Unknown values:** a planned attribute that Terraform marks unknown may not be present as a concrete `after` value. Rules requiring a concrete value may therefore skip that check. Treat unknowns as a manual-review requirement; a clean scan is not proof that unknown attributes are safe.
- **Coverage:** this is a teaching/portfolio policy gate for selected AWS resource types, not exhaustive compliance certification. Add tests when extending resource coverage.
- **False positives/negatives:** review findings and exceptions with your security requirements. Do not use the tool as the sole approval control for production.
- **Cost:** local tests and scanning are free. GitHub-hosted Actions usage is subject to GitHub's current plan limits. No AWS charges are incurred by this scanner itself.

## Suggested extensions

- Add Azure NSG and storage-account policies.
- Add Kubernetes manifest checks for privileged containers and host networking.
- Add SARIF output for GitHub Code Scanning.
- Add policy configuration from YAML and rule suppression with expiry/reason.
- Add property-based and fuzz tests for malformed plan JSON.

## License

MIT. See [LICENSE](LICENSE).
