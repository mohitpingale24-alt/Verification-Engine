"""Read-only business oracle, independent of backup and restore operations."""
import sqlite3
from pathlib import Path


def validate_postgres_payments(conn) -> dict:
    """Same business contract as validate_payments, over a live psycopg
    connection. Structural integrity here means the expected tables and
    columns exist and both tables read without error; it is not a checksum.
    The connection is never written to and is left open for the caller.
    """
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT table_name, column_name FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name IN ('orders', 'payments')")
            columns = {(row[0], row[1]) for row in cur.fetchall()}
            integrity = columns == {
                ('orders', 'id'), ('orders', 'customer'), ('orders', 'amount_cents'),
                ('payments', 'order_id'), ('payments', 'amount_cents')}
            cur.execute('SELECT id, customer, amount_cents FROM orders ORDER BY id')
            orders = cur.fetchall()
            cur.execute('SELECT order_id, amount_cents FROM payments ORDER BY order_id')
            payments = cur.fetchall()
            cur.execute(
                'SELECT 1 FROM payments p LEFT JOIN orders o ON o.id = p.order_id '
                'WHERE o.id IS NULL')
            orphan = cur.fetchone() is not None
            checks = {
                'database_integrity': integrity,
                'expected_orders': orders == [(1, 'customer-a', 1250), (2, 'customer-b', 2750)],
                'settled_payments': payments == [(1, 1250), (2, 2750)],
                'revenue_cents': sum(row[1] for row in payments) == 4000,
                'no_orphan_payments': not orphan,
            }
        return {'passed': all(checks.values()), 'checks': checks,
                'records': {'orders': [list(row) for row in orders],
                            'payments': [list(row) for row in payments]}}
    except Exception as exc:
        return {'passed': False, 'checks': {}, 'error': type(exc).__name__}


def validate_payments(database: Path) -> dict:
    try:
        with sqlite3.connect(database.resolve().as_uri() + '?mode=ro', uri=True) as db:
            integrity = db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
            orders = db.execute('SELECT id, customer, amount_cents FROM orders ORDER BY id').fetchall()
            payments = db.execute('SELECT order_id, amount_cents FROM payments ORDER BY order_id').fetchall()
            # Explicit business contract, not a checksum copied from the backup.
            checks = {
                'database_integrity': integrity,
                'expected_orders': orders == [(1, 'customer-a', 1250), (2, 'customer-b', 2750)],
                'settled_payments': payments == [(1, 1250), (2, 2750)],
                'revenue_cents': sum(row[1] for row in payments) == 4000,
                'no_orphan_payments': not db.execute(
                    'SELECT 1 FROM payments p LEFT JOIN orders o ON o.id=p.order_id WHERE o.id IS NULL').fetchone(),
            }
        return {'passed': all(checks.values()), 'checks': checks,
                'records': {'orders': [list(row) for row in orders], 'payments': [list(row) for row in payments]}}
    except sqlite3.Error as exc:
        return {'passed': False, 'checks': {}, 'error': type(exc).__name__}
