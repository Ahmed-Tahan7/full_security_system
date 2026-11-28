from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Asset
from .schemas import AssetBody


def list_assets(db: Session, criticality_tier: str | None = None) -> list[Asset]:
    stmt = select(Asset).order_by(Asset.asset_id)
    if criticality_tier:
        stmt = stmt.where(Asset.criticality_tier == criticality_tier)
    return list(db.scalars(stmt))


def get_asset(db: Session, asset_id: str) -> Asset | None:
    return db.get(Asset, asset_id)


def asset_exists(db: Session, asset_id: str) -> bool:
    """Used later by the findings/incidents endpoints: unknown asset_id => quarantine."""
    return db.get(Asset, asset_id) is not None


def upsert_asset(db: Session, asset_id: str, body: AssetBody) -> Asset:
    data = body.model_dump()
    asset = db.get(Asset, asset_id)
    if asset is None:
        asset = Asset(asset_id=asset_id, version=1, **data)
        db.add(asset)
    else:
        for key, value in data.items():
            setattr(asset, key, value)
        asset.version += 1
    db.commit()
    db.refresh(asset)
    return asset
