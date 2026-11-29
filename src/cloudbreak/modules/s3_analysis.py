from __future__ import annotations
from .aws_helpers import check


def analyze_s3(ctx):
    client = ctx.session.client("s3", region_name=ctx.region)
    buckets, error = check(lambda: client.list_buckets().get("Buckets", []), "s3_list_buckets", "global")
    if error:
        return buckets
    results, findings = [], []
    for bucket in buckets["result"]:
        name = bucket["Name"]
        record = {"name": name}
        checks = {
            "public_access_block": lambda name=name: client.get_public_access_block(Bucket=name).get("PublicAccessBlockConfiguration"),
            "policy_status": lambda name=name: client.get_bucket_policy_status(Bucket=name).get("PolicyStatus"),
            "encryption": lambda name=name: client.get_bucket_encryption(Bucket=name).get("ServerSideEncryptionConfiguration"),
            "versioning": lambda name=name: client.get_bucket_versioning(Bucket=name),
            "location": lambda name=name: client.get_bucket_location(Bucket=name).get("LocationConstraint"),
        }
        for key, fn in checks.items():
            data, err = check(fn, f"s3_{key}", "global")
            if err:
                record[key] = {"status": "unavailable", "error": err}
            else:
                record[key] = data["result"]
        pab = record.get("public_access_block")
        if isinstance(pab, dict) and not all(pab.get(k, False) for k in (
            "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"
        )):
            findings.append({
                "type": "s3_public_access_block_incomplete", "severity": "medium",
                "resource": name, "reason": "One or more S3 public access block controls are disabled."
            })
        status = record.get("policy_status", {})
        if isinstance(status, dict) and status.get("IsPublic") is True:
            findings.append({
                "type": "s3_bucket_policy_public", "severity": "high",
                "resource": name, "reason": "AWS reports that the bucket policy permits public access."
            })
        if record.get("encryption") is None:
            findings.append({
                "type": "s3_default_encryption_not_confirmed", "severity": "low",
                "resource": name, "reason": "Default bucket encryption was not confirmed (check may be unavailable)."
            })
        results.append(record)
    return {"check": "s3_analysis", "region": "global", "status": "ok",
            "result": {"buckets": results, "findings": findings}}
