from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError


@dataclass
class AwsContext:
    session: boto3.Session
    profile: str | None
    region: str


def create_context(profile: str | None = None, region: str | None = None) -> AwsContext:
    try:
        session = boto3.Session(profile_name=profile, region_name=region)
        resolved_region = region or session.region_name or "us-east-1"
        return AwsContext(session=session, profile=profile, region=resolved_region)
    except (BotoCoreError, ClientError, NoCredentialsError) as exc:
        raise RuntimeError(f"Unable to initialize AWS session: {safe_error(exc)}") from exc


def safe_error(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        error = exc.response.get("Error", {})
        return f"{error.get('Code', 'Unknown')}: {error.get('Message', 'AWS request failed')}"
    return f"{type(exc).__name__}: {exc}"


def call_readonly(fn: Any) -> tuple[Any | None, str | None]:
    try:
        return fn(), None
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        return None, safe_error(exc)
