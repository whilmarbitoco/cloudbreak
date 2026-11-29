from cloudbreak.core.analysis import policy_findings, secret_like_environment_names
from cloudbreak.intelligence.attack_paths import discover_paths


def test_policy_wildcard_and_risky_action_detection():
    findings = policy_findings({
        "Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": "*"}]
    }, "role:test")
    assert any(f["type"] == "broad_iam_allow" for f in findings)


def test_secret_variable_names_only():
    names = secret_like_environment_names(["LOG_LEVEL", "API_TOKEN", "DB_PASSWORD"])
    assert names == ["API_TOKEN", "DB_PASSWORD"]


def test_lambda_role_correlated_with_iam_finding():
    lam = {"result": {"functions": [{"arn": "arn:aws:lambda:x:1:function:f",
                                     "role": "arn:aws:iam::1:role/AppRole"}]}}
    iam = {"result": {"findings": [{
        "type": "high_impact_iam_actions", "source": "role:AppRole/inline:p",
        "severity": "high"
    }]}}
    s3 = {"result": {"findings": []}}
    paths = discover_paths(lam, iam, s3)
    assert len(paths) == 1
    assert "execution role" in paths[0]["title"]
