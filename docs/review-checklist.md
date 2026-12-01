# IAM Role & Policy Review Checklist

## Before granting access
- [ ] Is a role (temporary credentials) possible instead of a user or access key?
- [ ] What exact API actions does the workload call? (CloudTrail / Access Analyzer policy generation)
- [ ] Is every `Resource` a specific ARN (no `*` unless the API requires it)?
- [ ] Are conditions used (prefix, MFA, source VPC/IP, `iam:PassedToService`)?
- [ ] Is a permission boundary attached for CI or delegated-admin roles?
- [ ] Is the trust policy limited to named principals, with conditions?

## Periodic review (quarterly)
- [ ] Run `scripts/audit_iam.py`; triage all HIGH findings
- [ ] Check IAM "last accessed" data; remove unused services/actions
- [ ] Rotate or delete access keys older than 90 days
- [ ] Confirm MFA on all human identities
- [ ] Review Access Analyzer external-access findings
- [ ] Remove users/roles for departed staff or retired workloads

## Example review outcome

| Finding | Risk | Remediation |
|---------|------|-------------|
| `s3:*` on `*` in app policy | Workload can read/delete every bucket | Scope to one bucket/prefix, only `GetObject` + `ListBucket` |
| `iam:*` in CI role | Privilege escalation to admin | Remove; add boundary denying IAM writes |
| Console user without MFA | Credential theft = account access | Enforce MFA, deny actions without MFA |
