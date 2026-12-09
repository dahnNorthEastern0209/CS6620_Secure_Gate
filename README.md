# SecureGate — Automated SAST Security Gate with Health Monitoring


## 1. Project Overview

SecureGate is a cloud-based automated security scanning platform that integrates Static Application Security Testing (SAST) into the GitHub pull request workflow.

The project addresses the risk of vulnerable source code entering software repositories without automated security checks. It combines GitHub Actions, a Dockerized JavaScript vulnerability scanner hosted on AWS, secure report storage, automated infrastructure provisioning, and operational health monitoring.

The objective is to investigate how cloud infrastructure, automated security enforcement, reliability, and cost efficiency can be integrated into a single software development workflow.

## 2. Team Members and Responsibilities

| Team Member | Responsibilities |
|---|---|
| David Ahn | CI/CD, Semgrep, security gate enforcement, HTTPS scanner integration, response validation, retry logic, scanner rule precision, report aggregation, S3 storage integration, regression testing, and final project integration |
| Yuzhe Li | Docker, Amazon EC2, Amazon ECR, VPC networking, HTTPS Application Load Balancer, Terraform infrastructure, Terraform integration of all team modules into the root configuration and shared AWS deployment, scanner deployment, report API, and infrastructure cost analysis |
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

![SecureGate — Final System Architecture](docs/images/securegate-final-architecture.png)

The final SecureGate architecture integrates automated security enforcement, cloud-based vulnerability scanning, secure report storage, and operational health monitoring. The architecture is organized into three primary operational flows.

### Flow 1 — Automated Security Scanning and CI/CD Enforcement

- A developer creates or updates a GitHub pull request.
- GitHub Actions executes Semgrep rule validation, Python regression tests, Docker scanner tests, and AWS security checks.
- Changed JavaScript files are submitted through HTTPS to the Dockerized scanner hosted on Amazon EC2 behind an Application Load Balancer.
- Scanner responses are validated, and HIGH-severity findings cause the security gate to fail.
- Bounded retries and request timeouts handle temporary communication failures.
- Required GitHub status checks enforce the security policy on the protected main branch.

Actual merge-blocking enforcement was verified in PR #16.

### Flow 2 — Secure Scan Report Processing and Storage

- Individual JSON scan results are validated and sanitized to remove sensitive source-code evidence.
- A completion manifest confirms that all intended files have been processed.
- Individual scan reports are combined into an aggregated JSON report.
- Completed reports are submitted through the authenticated HTTPS `/reports` endpoint and stored in Amazon S3.
- S3 provides AES256 server-side encryption, object versioning, and public access protection.
- Available sanitized reports and completion metadata are also preserved as GitHub Actions artifacts.

Completed scans containing HIGH-severity findings can preserve their security reports without overriding the failed security decision.

### Flow 3 — Automated Health Monitoring and Alerts

- Amazon EventBridge schedules an AWS Lambda health-check function every five minutes by default.
- Lambda checks the scanner's HTTPS `/health` endpoint.
- CloudWatch collects execution logs and the `ScannerHealthy` custom metric, where 1 represents a healthy response and 0 represents an unsuccessful health check.
- The CloudWatch alarm evaluates consecutive failed health checks and treats missing metric data as breaching when required during evaluation.
- Amazon SNS is configured to provide failure and recovery notifications.

### Supporting AWS Infrastructure

The Application Load Balancer provides a stable HTTPS endpoint independent of the scanner instance's IP address. GitHub Actions communicates with the scanner through this endpoint rather than accessing EC2 directly.

Amazon ECR stores versioned Docker images, and AWS Systems Manager Parameter Store provides scanner configuration and credentials. Amazon S3 also supports remote Terraform state management.

Terraform provisions and configures the infrastructure through five integrated modules: network, compute, load balancer, monitoring, and storage. Existing Learner Lab IAM roles and bootstrap scripts support account-specific deployment requirements.

### Current Implementation and Planned Improvements

The current implementation uses a single Dockerized scanner running on EC2 in a public subnet with restricted security group access.

Planned improvements include:

- Moving the scanner into private subnets with appropriate outbound connectivity.
- Deploying multiple scanner instances across Availability Zones.
- Introducing an Auto Scaling group for automated instance replacement.
- Expanding infrastructure failure detection and recovery testing.

These improvements remain future work. The current system provides automated security enforcement, secure report preservation, and operational health monitoring but does not yet provide fully automated infrastructure recovery.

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
│   ├── images/
│   │   └── securegate-final-architecture.png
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
2. Semgrep validates the custom static security rule against an intentional Python vulnerability fixture.
3. Python and JavaScript regression tests validate scanner behavior.
4. Changed JavaScript files are identified from the pull request.
5. Each changed JavaScript file is submitted to the AWS scanner through HTTPS.
6. Scanner responses are validated and sanitized.
7. HIGH-severity findings cause the security check to fail.
8. A completion manifest is generated after all intended files have been successfully processed, regardless of whether the security gate passes or fails.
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

### Protected Main Branch Enforcement

The SecureGate main branch is protected by an active GitHub repository ruleset that requires pull requests and successful security status checks before merging.

The following four checks are required:

- `security-scan`
- `test-scan-result`
- `docker-scanner-test`
- `aws-scanner-pr-check`

Actual security enforcement was verified in [PR #16](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/pull/16), where a HIGH-severity vulnerability caused the Docker and AWS scanner checks to fail and prevented the pull request from merging into main.

The completed scan reports were aggregated, submitted through HTTPS, and preserved in encrypted and versioned Amazon S3 storage despite the failed security decision.

The temporary verification pull request was subsequently closed without merging.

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
3. Initialize Terraform with the remote backend (`terraform init -backend-config=backend.hcl`) and create the ECR repository first with `terraform apply -target=module.compute.aws_ecr_repository.scanner`. Terraform creates the repository, so the image cannot be pushed before this step.
4. Build and publish the scanner image for `linux/amd64` to ECR, tagged with the commit SHA and `latest`.
5. Configure the Terraform variables, including the scanner image tag and the monitoring email address (for example, `TF_VAR_alert_email`).
6. Review the Terraform deployment plan.
7. Apply the approved infrastructure configuration.
8. Confirm the SNS subscription email so that alerts are delivered.
9. Configure GitHub Actions with the deployed scanner endpoint, certificate and API key.
10. Verify the scanner health endpoint and ALB target health.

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

The CI/CD pipeline handles temporary scanner failures through bounded retries and timeouts. If the scanner remains unavailable, the security gate fails closed instead of approving an incomplete scan.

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

### Final Main Branch Security Enforcement — PR #16

| Metric | Result |
|---|---|
| JavaScript files scanned | 2/2 |
| HIGH findings | 1 |
| MEDIUM findings | 0 |
| LOW findings | 0 |
| Docker scanner security gate | FAIL — expected |
| AWS scanner security gate | FAIL — expected |
| Security gate exit code | 1 |
| Scan completion manifest | Generated |
| Report aggregation | Successful |
| HTTPS report submission | HTTP 201 |
| GitHub Actions artifact files | 4 |
| S3 report size | 961 bytes |
| AES256 encryption | Independently verified |
| S3 object versioning | Independently verified |
| Stored report contents | Matched workflow results |
| Merge into main | Blocked |
| Pull request disposition | Closed without merging |

PR #16 introduced a dummy password into a temporary JavaScript test file. Both the Docker and AWS scanners identified the HIGH-severity finding while continuing to scan the remaining JavaScript file.

The required security checks prevented the pull request from merging into main. Despite the failed security gate, the completed scan reports were aggregated, submitted through HTTPS, and preserved in Amazon S3 and GitHub Actions artifacts.

This experiment verified that SecureGate separates security enforcement from evidence preservation.

Verification evidence:

- [Final main branch security enforcement PR](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/pull/16)
- [Final security enforcement workflow](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/actions/runs/47987772536)

## 15. Development and Integration History

| Pull Request | Contribution |
|---|---|
| [PR #6](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/pull/6) | AWS HTTPS security gate integration |
| [PR #8](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/pull/8) | Bounded retries and automated reliability tests |
| [PR #11](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/pull/11) | Scanner rule precision and JavaScript regression testing |
| [PR #12](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/pull/12) | Final report pipeline integration |
| [PR #13](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/pull/13) | End-to-end report and S3 verification |
| [PR #14](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/pull/14) | Complete project integration into main |
| [PR #15](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/pull/15) | Final README and project documentation |
| [PR #16](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/pull/16) | Protected main branch security enforcement verification |

PR #13 and PR #16 were intentionally closed without merging to keep temporary demonstration files separate from the final implementation.

### Verification Evidence

- [End-to-end verification workflow](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/actions/runs/47607987240)
- [Final implementation verification workflow](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/actions/runs/47610623938)
- [Final project integration PR](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/pull/14)
- [Final security enforcement PR](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/pull/16)
- [Final security enforcement workflow](https://github.com/dahnNorthEastern0209/CS6620_Secure_Gate/actions/runs/47987772536)

### Final Implementation Merge Commit

`9b335fe025b215b477b64f27def8263e338ec7a7`

This commit represents the completed implementation merge before final documentation updates.

### Final Security Enforcement Test Commit

`943374d51d0450b605b6239f0547d67d7ac71705`

This commit contains the temporary security enforcement fixtures used in PR #16. It was intentionally excluded from main.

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

The scanner currently runs in a public subnet because of AWS Learner Lab budget constraints.

Its security group restricts inbound scanner traffic to the Application Load Balancer. Administrative access is provided through AWS Systems Manager rather than SSH.

A production deployment should move the scanner into private subnets and provide outbound connectivity through NAT gateways or appropriate VPC endpoints.

### Single Scanner Instance and Automated Recovery

The current deployment uses a single EC2 scanner instance.

Although the load balancer provides a stable endpoint and health monitoring, it does not eliminate the availability risk associated with a single backend instance.

Auto Scaling was identified as a stretch goal during project planning. The team prioritized completing and validating the core security objectives, including HTTPS integration, scanner reliability, vulnerability detection accuracy, report processing, secure storage, and protected-branch enforcement.

Additional infrastructure redundancy would introduce further resource costs, configuration complexity, and testing requirements within the AWS Learner Lab environment.

The current architecture provides operational failure detection and fail-closed security enforcement, but it does not automatically replace a terminated scanner instance.

Future improvements would include EC2 state-change notifications, supported system status-check recovery actions, launch templates, Auto Scaling groups, and multi-AZ scanner redundancy.

The existing use of Docker, Amazon ECR, Parameter Store, Terraform, and automated startup scripts provides a foundation for implementing reproducible instance replacement in the future.

### AWS Learner Lab Restrictions

Some infrastructure operations require existing Learner Lab IAM roles and account-specific workarounds.

The reports bucket is created through the bootstrap script because of restricted S3 permissions. Terraform manages its encryption, versioning, and public access settings.

### Scanner Coverage

The custom scanner evaluates JavaScript source code using rule-based detection.

Passing the security gate does not guarantee the absence of all vulnerabilities. False positives, false negatives, and unsupported vulnerability patterns remain possible.

## 18. Future Improvements

### Infrastructure Availability and Recovery

- Private-subnet scanner deployment with appropriate outbound connectivity.
- EC2 state-change notifications through EventBridge and SNS.
- Supported EC2 system status-check recovery actions.
- EC2 launch templates and Auto Scaling groups.
- Multi-AZ scanner redundancy.
- Automated instance replacement and service recovery testing.

### Deployment and Security

- Automated commit-specific image deployment.
- Dynamic alignment of CI and deployed scanner versions.
- Expanded Semgrep and JavaScript vulnerability detection coverage.
- Review and remediation of MEDIUM-severity findings.
- Production-grade IAM and certificate management.
- Stronger isolation of trusted CI/CD validation code from pull request changes.

### Performance and Operational Reliability

- Concurrent-load and performance testing.
- Scanner latency and throughput measurements.
- Expanded outage and recovery investigations.
- Recovery-time and infrastructure availability measurements.
- Improved scan-history retrieval and report retention management.
- Updated GitHub Actions dependencies.
- Improved deployment portability and automated infrastructure validation.

## 19. Conclusion

SecureGate shows the integration of automated security enforcement, containerized cloud applications, Infrastructure as Code, secure report preservation, and operational monitoring.

The final implementation passed 126 automated regression tests during integration testing and completed live AWS scanning, report aggregation, HTTPS report submission, and independent S3 storage verification.

The complete team implementation was merged into the main branch through PR #14. Final protected-branch security enforcement was verified through PR #16, where a HIGH-severity vulnerability caused the required scanner checks to fail and prevented the pull request from merging.

The completed security reports were preserved even with the failed security decision, showing the separation of vulnerability enforcement from evidence preservation.

This project highlights the importance of fail-closed security decisions, deployment version consistency, automated testing, cloud reliability, infrastructure reproducibility, and cost-conscious architecture design.

Although automated instance replacement and multi-AZ redundancy remain future improvements, SecureGate establishes a foundation for a more resilient and production-oriented cloud security platform.
