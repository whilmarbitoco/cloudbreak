from __future__ import annotations

from pathlib import Path
import yaml


class ScopeError(RuntimeError):
    pass


def load_scope(path: Path) -> dict:
    if not path.exists():
        raise ScopeError(f"Scope file not found: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    account = str(data.get("account_id", "")).strip()
    regions = data.get("regions", [])
    if not account.isdigit() or len(account) != 12:
        raise ScopeError("Set account_id to the 12-digit AWS account ID explicitly authorized by the event.")
    if not isinstance(regions, list) or not regions or not all(isinstance(r, str) and r for r in regions):
        raise ScopeError("Scope must contain a non-empty regions list.")
    return {"account_id": account, "regions": sorted(set(regions))}


def enforce_identity(identity: dict, scope: dict) -> None:
    actual = str(identity.get("account", ""))
    if actual != scope["account_id"]:
        raise ScopeError(
            f"Out-of-scope AWS account. Expected {scope['account_id']}, authenticated as {actual or 'unknown'}."
        )


def enforce_region(region: str, scope: dict) -> None:
    if region not in scope["regions"]:
        raise ScopeError(f"Region {region} is outside configured scope: {', '.join(scope['regions'])}")
