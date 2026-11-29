from __future__ import annotations
from datetime import datetime, timezone
from .aws_helpers import check, paginate


def identity(ctx):
    sts = ctx.session.client("sts", region_name=ctx.region)
    data, error = check(sts.get_caller_identity)
    if error:
        raise RuntimeError(f"STS identity check failed: {error}")
    return {"account": data.get("Account"), "arn": data.get("Arn"), "user_id": data.get("UserId")}


def lambda_inventory(ctx, region):
    client = ctx.session.client("lambda", region_name=region)
    def collect():
        out = []
        for item in paginate(client, "list_functions", "Functions"):
            out.append({
                "name": item.get("FunctionName"), "arn": item.get("FunctionArn"),
                "runtime": item.get("Runtime"), "role": item.get("Role"),
                "handler": item.get("Handler"), "last_modified": item.get("LastModified"),
                "timeout": item.get("Timeout"), "memory_size": item.get("MemorySize"),
                "package_type": item.get("PackageType"),
            })
        return out
    return check(collect, "lambda_inventory", region)


def iam_inventory(ctx):
    client = ctx.session.client("iam", region_name=ctx.region)
    def collect():
        return [{
            "name": r.get("RoleName"), "arn": r.get("Arn"), "path": r.get("Path"),
            "max_session_duration": r.get("MaxSessionDuration")
        } for r in paginate(client, "list_roles", "Roles")]
    return check(collect, "iam_roles", "global")


def s3_inventory(ctx):
    client = ctx.session.client("s3", region_name=ctx.region)
    def collect():
        response = client.list_buckets()
        return [{"name": b.get("Name"), "creation_date": b["CreationDate"].isoformat()
                 if b.get("CreationDate") else None} for b in response.get("Buckets", [])]
    return check(collect, "s3_buckets", "global")


def run_recon(ctx, regions):
    ident = identity(ctx)
    checks = []
    checks.append({"check": "identity", "status": "ok", "result": ident})
    checks.append(iam_inventory(ctx))
    checks.append(s3_inventory(ctx))
    for region in regions:
        checks.append(lambda_inventory(ctx, region))
    return {
        "tool": "CloudBreak", "version": "0.2.0", "scan_type": "authorized-read-only-recon",
        "generated_at": datetime.now(timezone.utc).isoformat(), "identity": ident,
        "regions_scanned": regions, "checks": checks,
    }
