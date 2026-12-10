from logging.config import fileConfig
from alembic import context
from sqlalchemy import create_engine, pool
from backend.app.config import Settings
from backend.app.database import Base

# Final-gaps models live in their own modules (gaps_recovery,
# gaps_notify, gaps_retry, gaps_search, gaps_exports) rather than in
# database.py, so bare-CLI alembic (check/autogenerate) must import
# them for the metadata to match the migrated DB. main.py imports
# them at app startup; this covers the CLI path.
from backend.app import (  # noqa: E402,F401
    gaps_exports,
    gaps_notify,
    gaps_recovery,
    gaps_retry,
    gaps_search,
)

# P6 threat-intel wiring (migration 0024): the ThreatIntelCache model
# lives in its own module, so bare-CLI alembic must import it for the
# metadata to match the migrated DB (same reason as the gaps modules
# above).
from backend.app.threat_intel import models as threat_intel_models  # noqa: E402,F401

config = context.config
if config.config_file_name:
    fileConfig(config.config_file_name, disable_existing_loggers=False)
url = config.attributes.get("database_url") or Settings.from_environment().database_url
target_metadata = Base.metadata

if context.is_offline_mode():
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True,
                      dialect_opts={"paramstyle": "named"}, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = create_engine(url, poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()
