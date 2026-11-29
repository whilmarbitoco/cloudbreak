from __future__ import annotations


def discover_paths(lambda_analysis: dict, iam_analysis: dict, s3_analysis: dict) -> list[dict]:
    """Correlate Lambda execution roles with IAM policy leads; heuristic, not exploit proof."""
    role_findings = iam_analysis.get("result", {}).get("findings", [])
    risky_roles = {}
    for finding in role_findings:
        source = finding.get("source", "")
        if source.startswith("role:"):
            role_name = source.split("/", 1)[0].split(":", 1)[1]
            risky_roles.setdefault(role_name, []).append(finding)

    s3_findings = s3_analysis.get("result", {}).get("findings", [])
    public_buckets = {f.get("resource") for f in s3_findings if f.get("type") == "s3_bucket_policy_public"}

    paths = []
    functions = lambda_analysis.get("result", {}).get("functions", [])
    for fn in functions:
        role_arn = fn.get("role", "")
        role_name = role_arn.rsplit("/", 1)[-1] if role_arn else ""
        if role_name in risky_roles:
            paths.append({
                "title": "Lambda execution role has high-impact IAM permissions",
                "severity": "high",
                "entry_point": fn.get("arn"),
                "identity": role_arn,
                "evidence": risky_roles[role_name],
                "next_step": "Manually validate effective permissions and challenge scope before any active test."
            })
        if public_buckets:
            paths.append({
                "title": "Public S3 bucket(s) detected in account",
                "severity": "high",
                "entry_point": fn.get("arn"),
                "identity": role_arn or None,
                "evidence": [{"public_bucket": bucket} for bucket in sorted(public_buckets)],
                "next_step": "Verify whether the bucket is in competition scope; do not retrieve objects without authorization."
            })
    return paths
