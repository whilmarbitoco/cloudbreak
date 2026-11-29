from __future__ import annotations

RISKY_ACTIONS = {
    "iam:PassRole", "iam:CreateAccessKey", "iam:CreateLoginProfile",
    "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:PutUserPolicy",
    "iam:PutRolePolicy", "sts:AssumeRole", "lambda:UpdateFunctionCode",
    "lambda:UpdateFunctionConfiguration", "lambda:AddPermission",
    "s3:PutBucketPolicy", "s3:PutObjectAcl", "s3:PutObject",
}


def policy_findings(policy: dict, source: str) -> list[dict]:
    findings = []
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for index, statement in enumerate(statements):
        if statement.get("Effect") != "Allow":
            continue
        actions = statement.get("Action", [])
        resources = statement.get("Resource", [])
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]
        if "*" in actions or "*" in resources:
            findings.append({
                "type": "broad_iam_allow",
                "severity": "high",
                "source": source,
                "statement": index,
                "actions": actions,
                "resources": resources,
                "reason": "Allow statement contains wildcard action or resource.",
            })
        risky = sorted(set(actions) & RISKY_ACTIONS)
        if risky:
            findings.append({
                "type": "high_impact_iam_actions",
                "severity": "high",
                "source": source,
                "statement": index,
                "actions": risky,
                "resources": resources,
                "reason": "Allow statement contains actions commonly relevant to privilege escalation or control-plane modification.",
            })
    return findings


def secret_like_environment_names(names: list[str]) -> list[str]:
    needles = ("SECRET", "TOKEN", "PASSWORD", "API_KEY", "ACCESS_KEY", "PRIVATE_KEY", "CREDENTIAL")
    return sorted(name for name in names if any(n in name.upper() for n in needles))
