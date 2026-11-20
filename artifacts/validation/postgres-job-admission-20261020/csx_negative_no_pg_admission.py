"""Negative control: bypass only the production PostgreSQL admission lock."""


def pytest_configure(config):
    from sqlalchemy.engine import Connection

    original = Connection.exec_driver_sql

    def without_admission(self, statement, *args, **kwargs):
        if (self.dialect.name == "postgresql"
                and " ".join(statement.upper().split())
                == "LOCK TABLE JOBS IN SHARE ROW EXCLUSIVE MODE"):
            return None
        return original(self, statement, *args, **kwargs)

    Connection.exec_driver_sql = without_admission
