#!/usr/bin/env python3
"""Lightweight IAM least-privilege audit.

Usage: python audit_iam.py [--format markdown|json] [--key-age-days 90]
Requires read-only IAM permissions (e.g. the SecurityAudit managed policy).
Exit code 1 if any HIGH finding exists.
"""
import argparse
import json
import sys
from datetime import datetime, timezone

import boto3

ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def as_list(v):
    return v if isinstance(v, list) else [v]


def finding(severity, resource, issue, detail=""):
    return {"severity": severity, "resource": resource, "issue": issue, "detail": detail}


def check_policy_document(name, doc):
    out = []
    for stmt in as_list(doc.get("Statement", [])):
        if stmt.get("Effect") != "Allow":
            continue
        actions = as_list(stmt.get("Action", []))
        resources = as_list(stmt.get("Resource", []))
        has_star_action = any(a == "*" for a in actions)
        has_service_wildcard = any(a.endswith(":*") for a in actions)
        has_star_resource = "*" in resources
        sid = stmt.get("Sid", "-")
        if has_star_action and has_star_resource:
            out.append(finding("HIGH", name, "Full admin: Action * on Resource *", f"Sid={sid}"))
        elif has_service_wildcard and has_star_resource:
            out.append(finding("HIGH", name, "Service wildcard on Resource *",
                               f"Sid={sid} Actions={actions}"))
        elif has_service_wildcard or has_star_action:
            out.append(finding("MEDIUM", name, "Wildcard action", f"Sid={sid} Actions={actions}"))
        elif has_star_resource and not stmt.get("Condition"):
            out.append(finding("LOW", name, "Resource * without condition",
                               f"Sid={sid} Actions={actions}"))
    return out


def audit_managed_policies(iam):
    out = []
    for page in iam.get_paginator("list_policies").paginate(Scope="Local", OnlyAttached=False):
        for p in page["Policies"]:
            ver = iam.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])
            out += check_policy_document(p["PolicyName"], ver["PolicyVersion"]["Document"])
    return out


def audit_admin_attachments(iam):
    out = []
    for page in iam.get_paginator("list_entities_for_policy").paginate(PolicyArn=ADMIN_ARN):
        for u in page["PolicyUsers"]:
            out.append(finding("HIGH", f"user/{u['UserName']}", "AdministratorAccess attached"))
        for g in page["PolicyGroups"]:
            out.append(finding("HIGH", f"group/{g['GroupName']}", "AdministratorAccess attached"))
        for r in page["PolicyRoles"]:
            out.append(finding("MEDIUM", f"role/{r['RoleName']}", "AdministratorAccess attached"))
    return out


def audit_users(iam, key_age_days):
    out = []
    now = datetime.now(timezone.utc)
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            name = u["UserName"]
            try:
                iam.get_login_profile(UserName=name)
                has_console = True
            except iam.exceptions.NoSuchEntityException:
                has_console = False
            if has_console and not iam.list_mfa_devices(UserName=name)["MFADevices"]:
                out.append(finding("HIGH", f"user/{name}", "Console access without MFA"))

            if iam.list_user_policies(UserName=name)["PolicyNames"]:
                out.append(finding("LOW", f"user/{name}", "Inline policy attached"))

            for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                if k["Status"] != "Active":
                    continue
                age = (now - k["CreateDate"]).days
                if age > key_age_days:
                    out.append(finding("MEDIUM", f"user/{name}",
                                       f"Access key older than {key_age_days} days",
                                       f"{k['AccessKeyId']} age={age}d"))
                last = iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"])["AccessKeyLastUsed"]
                if "LastUsedDate" not in last:
                    out.append(finding("MEDIUM", f"user/{name}", "Active access key never used",
                                       k["AccessKeyId"]))
                elif (now - last["LastUsedDate"]).days > 45:
                    out.append(finding("LOW", f"user/{name}", "Access key unused for 45+ days",
                                       k["AccessKeyId"]))
    return out


def audit_roles(iam):
    out = []
    for page in iam.get_paginator("list_roles").paginate():
        for r in page["Roles"]:
            if r["Path"].startswith("/aws-service-role/"):
                continue
            name = r["RoleName"]
            for stmt in as_list(r["AssumeRolePolicyDocument"].get("Statement", [])):
                principal = stmt.get("Principal", {})
                aws_p = principal.get("AWS") if isinstance(principal, dict) else principal
                if stmt.get("Effect") == "Allow" and "*" in as_list(aws_p or []) \
                        and not stmt.get("Condition"):
                    out.append(finding("HIGH", f"role/{name}",
                                       "Trust policy allows any principal, no condition"))
            for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
                doc = iam.get_role_policy(RoleName=name, PolicyName=pol)["PolicyDocument"]
                out += check_policy_document(f"role/{name}:{pol} (inline)", doc)
    return out


def render_markdown(findings):
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings = sorted(findings, key=lambda f: (order[f["severity"]], f["resource"]))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in order}
    lines = ["# IAM Least-Privilege Audit", "",
             f"Generated: {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}", "",
             f"**HIGH:** {counts['HIGH']}  |  **MEDIUM:** {counts['MEDIUM']}  |  **LOW:** {counts['LOW']}", "",
             "| Severity | Resource | Issue | Detail |", "|---|---|---|---|"]
    for f in findings:
        lines.append(f"| {f['severity']} | {f['resource']} | {f['issue']} | {f['detail']} |")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--format", choices=["markdown", "json"], default="markdown")
    ap.add_argument("--key-age-days", type=int, default=90)
    args = ap.parse_args()

    iam = boto3.client("iam")
    findings = []
    findings += audit_managed_policies(iam)
    findings += audit_admin_attachments(iam)
    findings += audit_users(iam, args.key_age_days)
    findings += audit_roles(iam)

    print(json.dumps(findings, indent=2, default=str) if args.format == "json"
          else render_markdown(findings))
    sys.exit(1 if any(f["severity"] == "HIGH" for f in findings) else 0)


if __name__ == "__main__":
    main()
