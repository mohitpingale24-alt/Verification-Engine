import { useState } from 'react';
import { send } from './api';
import { ErrorBanner, Panel } from './components';
export default function PasswordSettings() {
  const [current, setCurrent] = useState(''), [next, setNext] = useState('');
  const [error, setError] = useState(''), [busy, setBusy] = useState(false);
  return <Panel title="Change your password"><form className="panel-padding" onSubmit={async e => {
    e.preventDefault(); setBusy(true); setError('');
    try {await send('/auth/password', 'POST', {current_password: current, new_password: next}); window.location.reload();}
    catch (e) {setError((e as Error).message); setBusy(false);}
  }}><ErrorBanner message={error} />
    <label>Current password<input type="password" autoComplete="current-password" required maxLength={128} value={current} onChange={e => setCurrent(e.target.value)} disabled={busy} /></label>
    <label>New password<input type="password" autoComplete="new-password" required minLength={12} maxLength={128} value={next} onChange={e => setNext(e.target.value)} disabled={busy} /></label>
    <p className="muted small">All your sessions will end. Sign in again with your new password.</p>
    <button className="button" disabled={busy}>Change password and sign out</button>
  </form></Panel>;
}
