from sqlalchemy import create_engine
from sqlalchemy import inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import database_url

_url = database_url()
_connect_args = {"check_same_thread": False} if _url.startswith("sqlite") else {}

engine = create_engine(_url, connect_args=_connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def add_missing_columns() -> None:
    """create_all never alters a table, so add newer columns to an existing database."""
    if "hostname" not in {c["name"] for c in inspect(engine).get_columns("assets")}:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE assets ADD COLUMN hostname VARCHAR(255)"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
