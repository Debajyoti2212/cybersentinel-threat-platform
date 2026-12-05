from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker


DATABASE_URL = "sqlite:///./threat_intelligence.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)

Base = declarative_base()


def migrate_threat_table():
    """Add new columns to the existing SQLite threats table if needed."""

    columns_to_add = {
        "provider_checked_at": "DATETIME",
        "provider_window_days": "INTEGER",
        "provider_evidence_json": "TEXT",
        "local_evidence_json": "TEXT",
        "analyst_notes": "TEXT NOT NULL DEFAULT ''",
        "tags_json": "TEXT NOT NULL DEFAULT '[]'",
        "latitude": "FLOAT",
        "longitude": "FLOAT",
    }

    with engine.begin() as connection:
        existing_columns = {
            row[1]
            for row in connection.exec_driver_sql(
                "PRAGMA table_info(threats)"
            ).fetchall()
        }

        for column_name, column_definition in columns_to_add.items():
            if column_name not in existing_columns:
                connection.exec_driver_sql(
                    f"ALTER TABLE threats "
                    f"ADD COLUMN {column_name} {column_definition}"
                )