# Team access

Workspace settings now lets the original workspace owner create collaborator
accounts with a name, email and password. Share credentials directly; the app
sends no email and uses no external identity subscription. Passwords use the
existing salted scrypt implementation and are never returned in team responses.

Collaborators have shared read/write access to inventories, contracts, jobs,
assessments, monitoring and audit history. This is a single trusted workspace, not tenant isolation. New accounts may
also be assigned the read-only reviewer role described below. Only the original owner can
list accounts, create collaborators and revoke access. Collaborators cannot
promote themselves or manage the owner. Team listing follows existing cursor
pagination; the dashboard loads every page.

Revocation invalidates the password and removes existing sessions. Authentication
also checks the revoked marker, rejecting a session created by an already-started
concurrent login. Revocation does not cancel work already running or undo a
request already authenticated. Saved evidence and user attribution are retained.
The owner cannot revoke their own account. Revoked email addresses remain
reserved. The owner can reset a collaborator password and restore the same
account. Owner transfer and recovery of a forgotten owner password are not implemented.
No schema migration is needed: retained user records carry an invalid password
marker and existing workspace ownership identifies the administrator.

## API

- `GET /api/team/access`: signed-in user's `can_manage_team` capability.
- `GET /api/team`: owner-only paginated account metadata; no credential hashes.
- `POST /api/team`: owner-only creation with `{name,email,password}`. Password
  minimum is 12 characters. Duplicate emails return 409; extra role fields fail.
- `POST /api/team/{id}/revoke`: owner-only revocation, returning 204. Revoking the
  owner returns 409 and a missing account returns 404.

Mutations require the existing session CSRF token. Creation and revocation retain
actor and target identifiers in audit events, without passwords.

## Validation — 20 October 2026

21 application/team tests pass, including owner restrictions, actual collaborator
login, shared inventory access, session revocation, denied subsequent login,
credential omission, audit preservation, pagination, CSRF and strict inputs.
The 30 existing frontend checks and TypeScript/production build pass. The local
application was refreshed and its built assets match HTTP responses. All ten
normal workspace collections remain empty. No browser visual check was performed.

This delivers basic team access. Hosted deployment, fine-grained permissions,
account lifecycle recovery and sustained-load qualification remain open; it does
not close the combined deployment/team/capacity workflow gate.

## Password lifecycle — 20 October 2026

Workspace settings includes a personal password-change form. It requires the
current password and a different new password of at least 12 characters. Success
ends all sessions and asks the person to sign in again. The owner can reset a
collaborator password, including restoring revoked access, without changing the
account identifier or its historical attribution. This ends collaborator sessions.
No email is sent; the owner shares the replacement password directly.

`POST /api/auth/password` accepts `{current_password,new_password}`;
`POST /api/team/{id}/password` accepts `{new_password}` and requires ownership.
The latter cannot reset the owner. Both require CSRF and use the existing request
rate limiter. Password writes compare the previous hash to reject conflicting
updates. Login atomically checks its observed hash before creating a session,
so an old password check cannot publish a session after a concurrent reset.
Changes retain audit events without secrets. Requests already authenticated
before a reset can finish; this is not cancellation of in-flight work.

23 focused application/team/password checks, 30 existing frontend checks and the
TypeScript/production build pass. The local service is refreshed, with all ten
normal data collections empty. No cloud or paid service is used. Browser visual
validation and full backend-suite rerun were not performed for this increment.

## Read-only reviewer role — 20 October 2026

The owner selects Collaborator or Reviewer when creating an account. Reviewers
can read shared records and download existing exports. Every shared mutation is
blocked by the common server authentication dependency, including job creation,
cancellation, inventory/contract changes, evidence reviews and monitoring.
Reviewers can change their own password and sign out. Team administration stays
owner-only. Reviewer account password reset/restoration preserves its role.

Migration 0004 adds a constrained role column. Existing accounts retain
collaborator permissions; ownership still comes from the workspace record.
No example user is created. Role changes for existing accounts and per-record
permissions are not provided. Reviewers can see all shared workspace evidence
and audit history; this is not a redacted external sharing portal.

The dashboard identifies read-only access. Existing action controls may still
be visible, but the server refuses shared writes. Backend permission checks,
rather than hidden controls, enforce the role. Browser visual QA remains pending.


Reviewer milestone validation: the backend regression run passes **3939 tests**
with **11 opt-in PostgreSQL cases skipped**; one additional role-constraint and
restoration case added after collection also passes (the focused role file has
three passing cases). All **30 existing frontend checks** and the production
build pass. Migration **0004** is active in the refreshed local application and
all ten normal data collections remain empty. PostgreSQL migration 0004 and
browser visual QA were not exercised in this increment.

## Offline owner recovery — 23 October 2026

For an existing local SQLite workspace, stop the application, take a backup, then
run `.venv/bin/python scripts/recover_workspace_owner.py --data-dir runtime`.
Enter and confirm the new password at the interactive prompt. No password is
accepted as a command argument or printed. Local filesystem write access is the
recovery authority. The tool changes only the existing owner's password, removes
that owner's sessions and writes an audit record; it refuses a missing workspace
or missing owner. It does not support PostgreSQL or ownership transfer. Restart
the application afterward. The utility is also included in the container image.
