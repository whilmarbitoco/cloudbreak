from __future__ import annotations
import json
from .aws_helpers import check, paginate
from ..core.analysis import policy_findings


def analyze_iam(ctx):
    client = ctx.session.client("iam", region_name=ctx.region)
    roles_resp, error = check(lambda: list(paginate(client, "list_roles", "Roles")), "iam_list_roles", "global")
    if error:
        return roles_resp
    roles, findings = [], []
    for role in roles_resp["result"]:
        name = role["RoleName"]
        role_data, role_error = check(lambda name=name: client.get_role(RoleName=name), "iam_get_role", "global")
        record = {"name": name, "arn": role.get("Arn"), "policies": [], "trust_findings": []}
        if role_error:
            record["error"] = role_error
        else:
            trust = role_data["result"]["Role"].get("AssumeRolePolicyDocument", {})
            if isinstance(trust, str):
                try: trust = json.loads(trust)
                except json.JSONDecodeError: trust = {}
            for statement in trust.get("Statement", []):
                principal = statement.get("Principal", {})
                if statement.get("Effect") == "Allow" and (
                    principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*")
                ):
                    record["trust_findings"].append("Wildcard principal in trust policy")
                    findings.append({
                        "type": "wildcard_role_trust", "severity": "high",
                        "resource": record["arn"], "reason": "Role trust policy contains a wildcard principal."
                    })
        inline_names, inline_error = check(
            lambda name=name: client.list_role_policies(RoleName=name).get("PolicyNames", []),
            "iam_inline_policy_names", "global"
        )
        if not inline_error:
            for policy_name in inline_names["result"]:
                doc, doc_error = check(
                    lambda name=name, pn=policy_name: client.get_role_policy(RoleName=name, PolicyName=pn).get("PolicyDocument", {}),
                    "iam_inline_policy", "global"
                )
                if not doc_error:
                    record["policies"].append({"name": policy_name, "type": "inline"})
                    findings.extend(policy_findings(doc["result"], f"role:{name}/inline:{policy_name}"))
        attached, attached_error = check(
            lambda name=name: client.list_attached_role_policies(RoleName=name).get("AttachedPolicies", []),
            "iam_attached_policies", "global"
        )
        if not attached_error:
            for attached_policy in attached["result"]:
                arn = attached_policy["PolicyArn"]
                version, version_error = check(
                    lambda arn=arn: client.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"],
                    "iam_policy_version", "global"
                )
                if version_error:
                    continue
                doc, doc_error = check(
                    lambda arn=arn, vid=version["result"]: client.get_policy_version(PolicyArn=arn, VersionId=vid)["PolicyVersion"]["Document"],
                    "iam_policy_document", "global"
                )
                record["policies"].append({"name": attached_policy.get("PolicyName"), "arn": arn, "type": "managed"})
                if not doc_error:
                    findings.extend(policy_findings(doc["result"], f"role:{name}/managed:{arn}"))
        roles.append(record)
    return {"check": "iam_analysis", "region": "global", "status": "ok",
            "result": {"roles": roles, "findings": findings}}


def escalation_candidates(analysis):
    candidates = []
    result = analysis.get("result", {})
    for finding in result.get("findings", []):
        if finding.get("type") in ("high_impact_iam_actions", "broad_iam_allow", "wildcard_role_trust"):
            candidates.append(finding)
    return candidates
