"""Negative control: retain server isolation instead of READ COMMITTED."""


def pytest_configure(config):
    from backend.app import database

    original = database.create_engine

    def without_isolation_override(url, *args, **kwargs):
        if str(url).startswith("postgresql"):
            kwargs.pop("isolation_level", None)
        return original(url, *args, **kwargs)

    database.create_engine = without_isolation_override
