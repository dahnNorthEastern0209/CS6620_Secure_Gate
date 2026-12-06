# SecureGate — Automated SAST Security Gate with Health Monitoring

**Northeastern University | CS6620 Cloud Computing | Fall 2026**

## 1. Project Overview

SecureGate is a cloud-based automated security scanning platform that integrates Static Application Security Testing (SAST) into the GitHub pull request workflow.

The project addresses the risk of vulnerable source code entering software repositories without automated security checks. It combines GitHub Actions, a Dockerized JavaScript vulnerability scanner hosted on AWS, secure report storage, automated infrastructure provisioning, and operational health monitoring.

The primary objective is to investigate how cloud infrastructure, automated security enforcement, reliability, and cost efficiency can be integrated into a single software development workflow.

## 2. Team Members and Responsibilities

| Team Member | Responsibilities |
|---|---|
| David Ahn | CI/CD, Semgrep, security gate enforcement, HTTPS scanner integration, response validation, retry logic, scanner rule precision, report aggregation, S3 storage integration, regression testing, and final project integration |
| Yuzhe Li | Docker, Amazon EC2, Amazon ECR, VPC networking, HTTPS Application Load Balancer, Terraform infrastructure, scanner deployment, report API, and infrastructure cost analysis |
| Nishnath Kandarpa | AWS Lambda, EventBridge, CloudWatch, SNS notifications, health monitoring, S3 scan-history retrieval, and reliability investigations |

## 3. Core Features

### CI/CD and Security

- Automated security scanning of GitHub pull requests.
- Semgrep static application security testing.
- Custom JavaScript vulnerability detection.
- HIGH-severity security gate enforcement.
- Fail-closed handling of incomplete or invalid scans.
- Multi-file JavaScript scanning.
- Scanner rule precision improvements.
- Automated Python and JavaScript regression testing.
- Bounded HTTP retries and timeout handling.

### Cloud Infrastructure

- Dockerized SAST scanner deployed on Amazon EC2.
- Amazon ECR container image storage and versioning.
- HTTPS Application Load Balancer.
- VPC networking and restricted security groups.
- AWS Systems Manager administration.
- AWS Systems Manager Parameter Store configuration.
- Modular Terraform infrastructure.

### Report Storage and Monitoring

- Sanitized individual scan reports.
- Scan completion manifests.
- Automated report aggregation.
- HTTPS report submission through the `/reports` endpoint.
- Encrypted and versioned Amazon S3 report storage.
- GitHub Actions artifact preservation.
- AWS Lambda health checks.
- EventBridge scheduling.
- CloudWatch metrics and alarms.
- SNS health notifications.

## 4. System Architecture

```mermaid
flowchart TD
    DEV[Developer] --> PR[GitHub Pull Request]
    PR --> CI[GitHub Actions]

    CI --> SEM[Semgrep SAST]
    CI --> TEST[Local Docker and Regression Tests]
    CI --> SCAN[Changed JavaScript Files]

    SCAN -->|HTTPS and API Key| ALB[Application Load Balancer]
    ALB -->|Port 3000| EC2[EC2 Docker Scanner]

    ECR[Amazon ECR] -->|Versioned Docker Image| EC2

    EC2 -->|Scan Results| ALB
    ALB --> VALID[Python Response Validation]

    VALID --> GATE[Security Gate]
    VALID --> REPORT[Sanitized Scan Reports]

    REPORT --> MANIFEST[Completion Manifest]
    MANIFEST --> AGG[Report Aggregation]

    AGG --> ART[GitHub Actions Artifacts]
    AGG -->|HTTPS POST /reports| ALB
    EC2 -->|Instance Role| S3[Encrypted Versioned S3 Bucket]

    EB[EventBridge] --> LAMBDA[AWS Lambda Health Check]
    LAMBDA -->|HTTPS /health| ALB
    LAMBDA --> CW[CloudWatch]
    CW --> SNS[SNS Notifications]

    SSM[Parameter Store] --> EC2
    SSM --> LAMBDA
    ADMIN[Systems Manager] --> EC2

    TF[Terraform] -.-> ALB
    TF -.-> EC2
    TF -.-> S3
    TF -.-> LAMBDA
```

The Application Load Balancer provides a stable HTTPS endpoint independent of the scanner instance's IP address. GitHub Actions communicates with the scanner through this endpoint rather than accessing EC2 directly.

Terraform provisions and configures the infrastructure through five integrated modules: network, compute, load balancer, monitoring, and storage.

## 5. Technology Stack

| Category | Technologies |
|---|---|
| Programming languages | Python, JavaScript, Bash |
| Application framework | Node.js, Express |
| Security testing | Semgrep, custom SAST scanner |
| CI/CD | GitHub Actions |
| Containerization | Docker |
| Infrastructure as Code | Terraform |
| Compute | Amazon EC2 |
| Container registry | Amazon ECR |
| Networking | Amazon VPC, Application Load Balancer |
| Storage | Amazon S3 |
| Configuration | AWS Systems Manager Parameter Store |
| Administration | AWS Systems Manager |
| Serverless computing | AWS Lambda |
| Scheduling | Amazon EventBridge |
| Monitoring | Amazon CloudWatch |
| Notifications | Amazon SNS |
| Testing | Python unittest, Node.js test runner |

## 6. Repository Structure

```text
CS6620_Secure_Gate/
├── .github/
│   └── workflows/
│       ├── security-scan.yml
│       └── test-scan-result.yml
├── .semgrep/
│   └── shell-injection.yml
├── certs/
├── docs/
│   └── api-contract.md
├── infra/
│   ├── modules/
│   │   ├── compute/
│   │   ├── loadbalancer/
│   │   ├── monitoring/
│   │   ├── network/
│   │   └── storage/
│   ├── main.tf
│   ├── variables.tf
│   ├── outputs.tf
│   ├── providers.tf
│   └── backend.tf
├── scanner/
│   ├── middleware/
│   ├── routes/
│   ├── tests/
│   ├── scanner.js
│   ├── server.js
│   ├── Dockerfile
│   ├── package.json
│   └── Readme.md
├── scripts/
│   ├── aggregate_scan_reports.py
│   ├── bootstrap.sh
│   ├── check_scan_result.py
│   ├── get_latest_scan.py
│   ├── scan_changed_js.py
│   ├── scan_report.py
│   ├── submit_scan_report.py
│   └── upload_scan_reports.py
├── tests/
├── requirements.txt
└── README.md
```

## 7. Security Gate Workflow

When a pull request is created or updated:

1. GitHub Actions executes the configured security workflows.
2. Semgrep performs static security analysis.
3. Python and JavaScript regression tests validate scanner behavior.
4. Changed JavaScript files are identified from the pull request.
5. Each changed JavaScript file is submitted to the AWS scanner through HTTPS.
6. Scanner responses are validated and sanitized.
7. HIGH-severity findings cause the security check to fail.
8. A completion manifest is generated after all intended scans finish successfully.
9. Individual reports are combined into an aggregated report.
10. The aggregated report is submitted to the AWS scanner's `/reports` endpoint for S3 storage.
11. Sanitized reports and completion metadata are preserved as GitHub Actions artifacts.

### Security Enforcement Policy

| Condition | Result |
|---|---|
| Completed scan with zero HIGH findings | PASS |
| One or more HIGH findings | FAIL |
| MEDIUM or LOW findings only | Reported without blocking |
| Invalid or inconsistent scanner response | FAIL |
| Scanner unavailable after bounded retries | FAIL |
| Authentication or TLS verification failure | FAIL |
| Incomplete scan | FAIL |
| No changed JavaScript files | PASS for the JavaScript scan; report submission skipped |

SecureGate follows a fail-closed approach. An unsuccessful or incomplete scan must not be treated as a successful security evaluation.

Completed reports containing security findings can still be preserved even when the security gate fails.

Repository branch protection and required status checks must be configured to enforce these results at merge time.

## 8. Scanner API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Scanner health status |
| GET | `/vulnerabilities` | Supported vulnerability checks |
| POST | `/scan/code` | Scan JavaScript source code |
| POST | `/scan/file` | Scan an authorized server-accessible file |
| POST | `/scan/directory` | Scan an authorized server-accessible directory |
| POST | `/reports` | Submit an aggregated report for S3 storage |

The pull request workflow primarily uses `/scan/code` and `/reports`.

Additional documentation:

- [Scanner documentation](scanner/Readme.md)
- [Scanner API contract](docs/api-contract.md)

## 9. Local Installation and Testing

### Prerequisites

- Git
- Python 3.12 recommended for consistency with CI
- Node.js 20 for reproducing the tested environment
- npm
- Docker

### Clone the Repository

```bash
git clone https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate.git

cd CS6620_Secure_Gate
```

### Configure Python Dependencies

```bash
python3 -m venv .venv

source .venv/bin/activate

python3 -m pip install -r requirements.txt

python3 -m pip check
```

### Run Python Regression Tests

From the repository root:

```bash
python3 -m unittest discover \
  -s tests \
  -p 'test_*.py' \
  -v
```

Recorded final integration result:

```text
Ran 102 tests
OK
```

### Run JavaScript Regression Tests

```bash
cd scanner

npm ci

npm test

cd ..
```

Recorded final integration result:

```text
tests 24
pass 24
fail 0
```

### Build and Run the Docker Scanner

```bash
docker build \
  -t securegate-scanner:local \
  scanner/
```

```bash
docker run -d \
  --name securegate-local \
  -p 127.0.0.1:3005:3000 \
  -e SCANNER_API_KEY=securegate-local-test \
  securegate-scanner:local
```

The API key above is a disposable local testing value, not an AWS credential.

### Verify Scanner Health

```bash
curl --fail --silent --show-error \
  --write-out '\nHTTP %{http_code}\n' \
  http://127.0.0.1:3005/health
```

Expected result:

```text
HTTP 200
```

### Test Clean JavaScript

```bash
curl --fail --silent --show-error \
  -H 'Content-Type: application/json' \
  -H 'x-api-key: securegate-local-test' \
  --data '{"filename":"clean.js","code":"const answer = 42;"}' \
  http://127.0.0.1:3005/scan/code \
  | python3 scripts/check_scan_result.py

echo "Exit code: $?"
```

Expected result:

```text
Security check passed: 0 HIGH findings.
Exit code: 0
```

### Test a Synthetic Vulnerability

```bash
curl --fail --silent --show-error \
  -H 'Content-Type: application/json' \
  -H 'x-api-key: securegate-local-test' \
  --data '{"filename":"test.js","code":"const password = \"demo-only\";"}' \
  http://127.0.0.1:3005/scan/code \
  | python3 scripts/check_scan_result.py

echo "Exit code: $?"
```

Expected result:

```text
Security check failed: 1 HIGH finding(s).
Exit code: 1
```

### Stop the Local Container

```bash
docker stop securegate-local

docker rm securegate-local
```

## 10. AWS Deployment

The project uses Terraform and an existing AWS Learner Lab environment.

### Infrastructure Modules

| Module | Responsibility |
|---|---|
| Network | VPC, subnets, routing and security groups |
| Compute | EC2 scanner deployment and ECR integration |
| Load Balancer | HTTPS ALB, listener and target group |
| Monitoring | Lambda, EventBridge, CloudWatch and SNS |
| Storage | S3 encryption, versioning and public access protection |

### Deployment Overview

1. Configure authorized AWS CLI credentials.
2. Run `scripts/bootstrap.sh` to prepare the Terraform state bucket, reports bucket, Parameter Store API key, and backend configuration.
3. Build and publish the scanner image to the appropriate ECR repository using a commit-specific image tag.
4. Configure the Terraform variables, including the scanner image tag and monitoring email address.
5. Initialize and review the Terraform deployment plan.
6. Apply the approved infrastructure configuration.
7. Configure GitHub Actions with the deployed scanner endpoint, certificate and API key.
8. Verify the scanner health endpoint and ALB target health.

### Terraform Validation

```bash
cd infra

terraform init -backend=false

terraform validate
```

For a live deployment, initialize the configured remote backend and review the plan:

```bash
terraform init -backend-config=backend.hcl

terraform plan
```

AWS deployment requires suitable account permissions, an available scanner image, valid Terraform variables, and an active AWS environment. Review the plan before applying changes because AWS resources may incur charges.

## 11. GitHub Actions Configuration

The shared AWS scanner workflow requires the following configuration:

| Configuration | Type | Purpose |
|---|---|---|
| `SCANNER_URL` | Repository variable | AWS HTTPS scanner endpoint |
| `SCANNER_API_KEY` | Repository secret | Scanner API authentication |
| `SCANNER_CA_CERT` | Workflow environment variable | Trusted ALB certificate file |

The shared lab certificate is currently referenced through `certs/yuzhe-lab-alb-cert.pem`.

Actual API keys, AWS access credentials, private certificates, and sensitive Terraform state must not be committed to the repository.

External fork pull requests require a separate trusted scanning process.

## 12. Secure Report Storage

The report pipeline separates the security decision from report preservation.

Each completed scan produces a sanitized JSON report. Once all intended JavaScript files have been scanned, a completion manifest is generated and the individual reports are aggregated.

The final report is submitted through HTTPS to the scanner's `/reports` endpoint. The scanner uses its AWS instance role to access Amazon S3.

### Storage Features

- AES256 server-side encryption.
- S3 object versioning.
- Public access blocking.
- Sensitive scan evidence removal.
- Repository and commit identification.
- Workflow run ID and attempt tracking.
- GitHub Actions artifact preservation.

### S3 Object Organization

```text
repos/
└── owner/
    └── repository/
        └── commits/
            └── commit-sha/
                └── scans/
                    └── run-id-attempt.json
```

GitHub Actions artifacts are retained for seven days under the current workflow configuration.

## 13. Monitoring and Reliability

SecureGate includes an AWS monitoring module designed to detect scanner availability problems.

EventBridge schedules an AWS Lambda function that checks the scanner's HTTPS health endpoint. Lambda publishes health information to CloudWatch, where an alarm evaluates scanner availability.

Amazon SNS is configured to notify subscribers when the alarm enters an unhealthy state or returns to normal.

The CI/CD pipeline independently handles temporary scanner failures through bounded retries and timeouts. If the scanner remains unavailable, the security gate fails closed instead of approving an incomplete scan.

The monitoring implementation is included in the repository. Availability, alarm transitions, and notification delivery depend on the active AWS environment and subscription configuration.

## 14. Final Validation Results

The following results were recorded during final integration testing.

### Automated Regression Testing

| Test Category | Result |
|---|---:|
| Python regression tests | 102/102 passed |
| JavaScript regression tests | 24/24 passed |
| Combined regression tests | 126/126 passed |
| Local Docker deployment | Successful |
| Clean code security gate | Exit code 0 |
| Synthetic vulnerable code security gate | Exit code 1 |
| AWS scanner checksum comparison | Exact match |
| HTTPS scanner health | HTTP 200 |
| ALB target health | Healthy |

### End-to-End Report Verification — PR #13

| Metric | Result |
|---|---|
| JavaScript files scanned | 2/2 |
| HIGH findings | 0 |
| MEDIUM findings | 0 |
| LOW findings | 0 |
| Security gate | PASS |
| Report submission | HTTP 201 |
| GitHub Actions artifact files | 4 |
| S3 report size | 801 bytes |
| AES256 encryption | Independently verified |
| S3 object versioning | Independently verified |
| Stored report contents | Matched workflow results |

### Final Implementation Self-Scan — PR #14

| Metric | Result |
|---|---|
| JavaScript implementation files scanned | 4/4 |
| HIGH findings | 0 |
| MEDIUM findings | 7 |
| LOW findings | 0 |
| Security gate | PASS |
| Report submission | HTTP 201 |
| GitHub Actions artifact files | 6 |
| Artifact archive size | 2,851 bytes |
| AWS scanner job duration | 10 seconds |
| Final applicable PR checks | 4 passed, 1 conditionally skipped |

The final implementation passed the configured HIGH-severity enforcement policy. The seven MEDIUM findings remain documented findings and should not be interpreted as resolved vulnerabilities.

## 15. Development and Integration History

| Pull Request | Contribution |
|---|---|
| [PR #6](../../pull/6) | AWS HTTPS security gate integration |
| [PR #8](../../pull/8) | Bounded retries and automated reliability tests |
| [PR #11](../../pull/11) | Scanner rule precision and JavaScript regression testing |
| [PR #12](../../pull/12) | Final report pipeline integration |
| [PR #13](../../pull/13) | End-to-end report and S3 verification |
| [PR #14](../../pull/14) | Complete project integration into main |

PR #13 was intentionally closed without merging to keep temporary demonstration files separate from the final implementation.

### Verification Evidence

- [End-to-end verification workflow](../../actions/runs/47607987240)
- [Final implementation verification workflow](../../actions/runs/47610623938)
- [Final project integration PR](../../pull/14)

### Final Implementation Merge Commit

```text
9b335fe025b215b477b64f27def8263e338ec7a7
```

This commit represents the completed implementation merge before final documentation updates.

## 16. Investigations and Lessons Learned

### Scanner Version Synchronization

During integration testing, the AWS scanner produced HIGH-severity findings that the corrected local scanner did not reproduce.

A SHA-256 checksum comparison established that the deployed scanner source differed from the corrected local implementation.

The team rebuilt the Docker image, published it to Amazon ECR with a commit-specific image tag, and redeployed the scanner using AWS Systems Manager.

Matching checksums, successful health checks, passing pull request checks, and successful report submissions verified the correction.

This investigation demonstrated that passing local tests does not guarantee that the same application version is running in the cloud.

### Fail-Closed Security Enforcement

Temporary scanner failures and invalid responses must not allow vulnerable code to pass the security gate.

Bounded retries improve reliability while fail-closed enforcement prevents incomplete security evaluations from being treated as successful scans.

### Report Preservation

Security findings and operational failures require different handling.

Completed scans containing HIGH findings can preserve their reports while failing the security gate. Incomplete scans must not be submitted as completed reports.

### Cloud Infrastructure Trade-offs

Cloud security, availability, operational complexity, and cost must be balanced, especially within the limitations of an educational AWS environment.

## 17. Design Trade-offs and Limitations

### Public Subnet vs. Private Subnet

The scanner currently runs in a public subnet due to AWS Learner Lab budget constraints.

Its security group restricts inbound scanner traffic to the Application Load Balancer. Administrative access is provided through AWS Systems Manager rather than SSH.

A production deployment should move the scanner into private subnets and provide outbound connectivity through NAT gateways or appropriate VPC endpoints.

### Single Scanner Instance

The current deployment uses a single EC2 scanner instance.

Although the load balancer provides a stable endpoint and health monitoring, it does not eliminate the availability risk associated with a single backend instance.

### AWS Learner Lab Restrictions

Some infrastructure operations require existing Learner Lab IAM roles and account-specific workarounds.

The reports bucket is created through the bootstrap script because of restricted S3 permissions. Terraform manages its encryption, versioning, and public access settings.

### Scanner Coverage

The custom scanner primarily evaluates JavaScript source code using rule-based detection.

Passing the security gate does not guarantee the absence of all vulnerabilities. False positives, false negatives, and unsupported vulnerability patterns remain possible.

## 18. Future Improvements

- Private-subnet scanner deployment.
- Multi-AZ scanner redundancy and Auto Scaling.
- Automated commit-specific image deployment.
- Dynamic alignment of CI and deployed scanner versions.
- Expanded vulnerability detection.
- Review and remediation of MEDIUM findings.
- Concurrent-load and performance testing.
- Expanded outage and recovery investigations.
- Production-grade IAM and certificate management.
- Updated GitHub Actions dependencies.
- Improved deployment portability and automated infrastructure validation.

## 19. Conclusion

SecureGate demonstrates the integration of automated security enforcement, containerized cloud applications, Infrastructure as Code, secure report preservation, and operational monitoring.

The final implementation successfully passed 126 automated regression tests during integration testing and completed live AWS scanning, report aggregation, HTTPS report submission, and independent S3 storage verification.

The complete team implementation was merged into the main branch through PR #14.

This project highlights the importance of fail-closed security decisions, deployment version consistency, automated testing, cloud reliability, and cost-conscious infrastructure design.

---

Developed as a group project for CS6620 Cloud Computing at Northeastern University.