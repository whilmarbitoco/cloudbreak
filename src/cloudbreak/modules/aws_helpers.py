from __future__ import annotations
from botocore.exceptions import ClientError, BotoCoreError, NoCredentialsError
from ..aws import safe_error


def check(fn, name="check", region=None):
    try:
        return {"check": name, "region": region, "status": "ok", "result": fn()}, None
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        return {"check": name, "region": region, "status": "error", "error": safe_error(exc)}, safe_error(exc)


def paginate(client, operation, result_key):
    paginator = client.get_paginator(operation)
    for page in paginator.paginate():
        yield from page.get(result_key, [])
