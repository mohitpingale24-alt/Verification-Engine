"""Serialize queue admission until the producer commits or rolls back."""


def reserve_job_admission(db):
    connection = db.connection()
    dialect = connection.dialect.name
    if dialect == "sqlite":
        if not connection.connection.driver_connection.in_transaction:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
    elif dialect == "postgresql":
        # Acquire before any monitor row lock. This also serializes against
        # worker writes, so all producers use the same lock ordering.
        connection.exec_driver_sql("LOCK TABLE jobs IN SHARE ROW EXCLUSIVE MODE")
