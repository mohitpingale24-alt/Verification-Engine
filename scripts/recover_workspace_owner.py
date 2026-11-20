"""Recover the existing owner's password using local SQLite filesystem access.

Stop the application and make a workspace backup first. The password is read
interactively, never from command arguments. No account is created or promoted.
"""
import argparse
import getpass
from pathlib import Path
import sqlite3
import sys
import time
from uuid import uuid4
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.app.auth import password_hash
from backend.app.schemas import ResetMemberPassword


def recover(data_dir, password):
    password = ResetMemberPassword(new_password=password).new_password
    path = Path(data_dir).resolve() / 'cloudsentinel.db'
    if not path.is_file():
        raise ValueError('Select an existing SQLite workspace; no database was created')
    encoded = password_hash(password)
    # mode=rw refuses a missing database and an exclusive transaction prevents
    # another writer from changing ownership between the check and update.
    with sqlite3.connect(path.as_uri() + '?mode=rw', uri=True, timeout=5) as db:
        db.execute('BEGIN EXCLUSIVE')
        owner = db.execute("SELECT u.id FROM workspace w JOIN users u ON u.id=w.admin_id WHERE w.id='primary'").fetchone()
        if not owner:
            raise ValueError('This workspace has no existing owner to recover')
        db.execute('UPDATE users SET password_hash=? WHERE id=?', (encoded, owner[0]))
        ended = db.execute('DELETE FROM login_sessions WHERE user_id=?', (owner[0],)).rowcount
        db.execute('INSERT INTO audit_events (id,actor_id,action,target_id,details,created_at) VALUES (?,?,?,?,?,?)',
                   (str(uuid4()), owner[0], 'owner.password.recovered.local', owner[0], '{}', time.time()))
    return {'owner_id': owner[0], 'sessions_ended': ended, 'account_created': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, required=True)
    args = parser.parse_args()
    first = getpass.getpass('New owner password: ')
    if first != getpass.getpass('Confirm new owner password: '):
        raise SystemExit('Passwords did not match; no changes made')
    try:
        result = recover(args.data_dir, first)
    except Exception:
        raise SystemExit('Recovery failed. Check the workspace path, stop the server, and use a password of 12-128 characters.') from None
    print(f"Owner password recovered; {result['sessions_ended']} sessions ended. Restart the application and sign in.")
