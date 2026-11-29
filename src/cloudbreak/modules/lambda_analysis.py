from __future__ import annotations
from .aws_helpers import check
from ..core.analysis import secret_like_environment_names


def analyze_lambda(ctx, region):
    client = ctx.session.client("lambda", region_name=region)
    listed, error = check(
        lambda: list(client.get_paginator("list_functions").paginate()),
        "lambda_pages", region
    )
    if error:
        return listed
    findings, functions = [], []
    for page in listed["result"]:
        for item in page.get("Functions", []):
            name, arn = item.get("FunctionName"), item.get("FunctionArn")
            config, config_error = check(
                lambda item=item: client.get_function_configuration(FunctionName=item["FunctionName"]),
                "lambda_configuration", region
            )
            record = {
                "name": name, "arn": arn, "runtime": item.get("Runtime"),
                "role": item.get("Role"), "handler": item.get("Handler"),
                "timeout": item.get("Timeout"), "memory_size": item.get("MemorySize"),
                "vpc_configured": bool(item.get("VpcConfig", {}).get("VpcId")),
                "layers": [layer.get("Arn") for layer in item.get("Layers", [])],
            }
            if config_error:
                record["configuration_error"] = config_error
            else:
                cfg = config["result"]
                env_names = list(cfg.get("Environment", {}).get("Variables", {}).keys())
                indicators = secret_like_environment_names(env_names)
                record["environment_variable_names"] = env_names
                record["secret_like_variable_names"] = indicators
                if indicators:
                    findings.append({
                        "type": "possible_secret_in_environment",
                        "severity": "medium", "resource": arn,
                        "variable_names": indicators,
                        "reason": "Variable names look sensitive; values were intentionally not collected.",
                    })
                if cfg.get("TracingConfig", {}).get("Mode") != "Active":
                    findings.append({
                        "type": "lambda_tracing_not_active", "severity": "low",
                        "resource": arn, "reason": "Active X-Ray tracing is not enabled."
                    })
                if cfg.get("DeadLetterConfig") is None:
                    findings.append({
                        "type": "lambda_no_dead_letter_config", "severity": "info",
                        "resource": arn, "reason": "No dead-letter configuration was reported."
                    })
            policy, policy_error = check(
                lambda name=name: client.get_policy(FunctionName=name),
                "lambda_resource_policy", region
            )
            if policy_error:
                record["resource_policy_status"] = "unavailable"
            else:
                record["resource_policy_status"] = "present"
                record["resource_policy"] = policy["result"].get("Policy")
            functions.append(record)
    return {
        "check": "lambda_analysis", "region": region, "status": "ok",
        "result": {"functions": functions, "findings": findings}
    }
