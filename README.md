# CloudBreak 0.2.0

CloudBreak is a local-first, red-team-oriented AWS CTF toolkit. This release focuses on
read-only reconnaissance, Lambda/IAM/S3 attack-surface analysis, identity inspection,
and deterministic attack-path prioritization.

## Safety model

CloudBreak is designed for accounts and resources explicitly authorized by the competition.
This release makes read-only AWS API calls. It does not invoke Lambda functions, retrieve S3
objects, extract secret values, change policies, create users/keys, or establish persistence.
Secret-like Lambda environment variable names are reported, but their values are never read
into reports.

Set an explicit account and region scope before scanning. The account scope prevents accidental
enumeration of a personal or unrelated AWS account.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
```

## Configure AWS

Use AWS CLI or IAM Identity Center:

```bash
aws configure --profile ctf
# or
aws configure sso --profile ctf
aws sso login --profile ctf
```

Copy `config/scope.example.yaml` to `config/scope.yaml` and set the account ID and permitted
regions from the competition instructions. Do not put credentials in this file.

## Commands

```bash
cloudbreak --help
cloudbreak identity --profile ctf --region us-east-1

# All scans require the explicit scope file
cloudbreak recon --scope config/scope.yaml --profile ctf
cloudbreak lambda enumerate --scope config/scope.yaml --profile ctf
cloudbreak lambda analyze --scope config/scope.yaml --profile ctf
cloudbreak iam analyze --scope config/scope.yaml --profile ctf
cloudbreak iam escalation-paths --scope config/scope.yaml --profile ctf
cloudbreak s3 analyze --scope config/scope.yaml --profile ctf
cloudbreak paths discover --scope config/scope.yaml --profile ctf
```

Add `--output reports/findings.json` to supported commands to save JSON output.

## Scope file

```yaml
account_id: "123456789012"
regions:
  - us-east-1
  - us-west-2
```

The account ID and regions must come from the event's rules or provided AWS environment.
Do not guess them. If the event uses a different scope model, adapt the scope file only after
reviewing the rules.

## Checks implemented

- STS caller identity verification
- Enabled-region discovery (when allowed by scope)
- Lambda enumeration and configuration metadata analysis
- Lambda environment variable *name-only* secret indicators
- Lambda resource policy metadata inspection
- IAM role trust relationships and attached/inline policy analysis
- Heuristic detection of wildcard and high-impact IAM permissions
- S3 bucket public-access-block, policy-status, encryption and versioning checks
- Lambda execution-role to S3 permission relationship hints
- JSON evidence output

## Permissions

The exact permissions available depend on the challenge. CloudBreak reports `AccessDenied`
and other API failures per check, then continues when possible.

Typical read-only actions used include:
- `sts:GetCallerIdentity`
- `ec2:DescribeRegions`
- `lambda:ListFunctions`, `lambda:GetFunctionConfiguration`, `lambda:GetPolicy`
- `iam:ListRoles`, `iam:GetRole`, `iam:ListRolePolicies`, `iam:GetRolePolicy`,
  `iam:ListAttachedRolePolicies`, `iam:GetPolicy`, `iam:GetPolicyVersion`
- `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetPublicAccessBlock`,
  `s3:GetBucketPolicyStatus`, `s3:GetEncryptionConfiguration`, `s3:GetBucketVersioning`

Some checks may be unavailable in intentionally restricted challenge environments.

## Notes

Findings are leads, not proof of exploitability. Policy analysis is heuristic and does not
fully evaluate conditions, SCPs, permission boundaries, session policies, resource policies,
or every AWS service authorization nuance. Validate manually and stay within event scope.
