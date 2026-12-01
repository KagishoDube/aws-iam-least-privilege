# AWS IAM & Least-Privilege Access Management

Configuration and review of AWS IAM roles and policies using least-privilege principles to control user and workload permissions and strengthen cloud access governance.

## Deployed result
![ci-deployer role with permission boundary](ci-deployer-boundary.png)

> Note: the optional IAM Access Analyzer was blocked by an organization
> service control policy in my sandbox account, so it is disabled by default
> (`enable_access_analyzer = false`).
## What this project covers
| Area | Where |
|------|-------|
| Role and policy configuration (IaC) | `terraform/` |
| Before/after policy rewrites | `policies/` |
| Automated IAM review/audit | `scripts/audit_iam.py` |
| Policy validation (IAM Access Analyzer) | `scripts/validate_policies.sh` |
| Review process and checklist | `docs/review-checklist.md` |

## Roles created

| Role | Principal | Purpose | Key controls |
|------|-----------|---------|--------------|
| `app-reader` | EC2 | Workload reads one S3 prefix | Resource-scoped, prefix condition, no wildcards |
| `ci-deployer` | CI/CD principal | Deploys Lambda functions | Permission boundary, name-prefix scoping, constrained `iam:PassRole` |
| `developer` | Human users | Read-only troubleshooting | MFA required, 1-hour sessions |
| `auditor` | Security team | Read-only security review | AWS managed `SecurityAudit` + `ViewOnlyAccess` |

A **permission boundary** caps what `ci-deployer` can ever do, even if its policies are later widened. An **IAM Access Analyzer** is enabled to flag external access.

## Usage

```bash
# 1. Deploy (use a sandbox account)
cd terraform
terraform init
terraform apply -var="data_bucket_name=my-sandbox-bucket" \
                -var='ci_trusted_principal_arn=arn:aws:iam::123456789012:role/github-oidc'

# 2. Audit the account
pip install boto3
python scripts/audit_iam.py --format markdown > report.md

# 3. Validate policy JSON with Access Analyzer
bash scripts/validate_policies.sh
```

## Audit checks (`audit_iam.py`)

- Customer-managed policies with `Action: *`, `service:*`, or `Resource: *`
- `AdministratorAccess` attached to users, groups, or roles
- Console users without MFA
- Access keys older than 90 days or unused for 45+ days
- Role trust policies with `Principal: "*"` and no condition
- Inline policies (harder to govern than managed ones)

Exit code is non-zero when HIGH findings exist, so it can run in CI.

## Least-privilege approach

1. Start from zero permissions; add only the actions the workload needs.
2. Scope `Resource` to specific ARNs and use conditions (prefix, MFA, `iam:PassedToService`).
3. Prefer roles with short-lived credentials over long-lived access keys.
4. Use permission boundaries to cap delegated or CI roles.
5. Review with Access Analyzer and last-accessed data, then remove unused permissions.
6. Re-audit on a schedule.
