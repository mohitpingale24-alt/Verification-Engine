import { useEffect, useState } from 'react';
import { api, collection, send } from './api';
import { ErrorBanner, Panel } from './components';
interface Member { id: string; name: string; email: string; role: string; access: string }
export default function TeamAccess() {
  const [allowed, setAllowed] = useState(false), [members, setMembers] = useState<Member[]>([]);
  const [error, setError] = useState(''), [busy, setBusy] = useState(false);
  const [name, setName] = useState(''), [email, setEmail] = useState(''), [password, setPassword] = useState('');
  const [resetId, setResetId] = useState(''), [resetPassword, setResetPassword] = useState('');
  const [role, setRole] = useState('collaborator');
  async function refresh() { setMembers((await collection<Member>('/team')).items); }
  useEffect(() => {
    const controller = new AbortController();
    void api<{can_manage_team: boolean}>('/team/access', {signal: controller.signal}).then(async access => {
      if (controller.signal.aborted) return;
      setAllowed(access.can_manage_team);
      if (access.can_manage_team) {
        const result = await collection<Member>('/team', {signal: controller.signal});
        if (!controller.signal.aborted) setMembers(result.items);
      }
    }).catch(e => { if (!controller.signal.aborted) setError(e.message); });
    return () => controller.abort();
  }, []);
  async function act(action: () => Promise<void>) {
    setBusy(true); setError('');
    try { await action(); await refresh(); } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }
  return <Panel title="Team access"><div className="panel-padding"><ErrorBanner message={error} />
    <p>Collaborators can view and change shared inventories, recovery contracts, assessments and monitoring. Reviewers can inspect and download saved evidence, but cannot change shared data. Only the workspace owner can manage accounts.</p>
    {allowed ? <><form onSubmit={e => {e.preventDefault(); void act(async () => {
      await send('/team', 'POST', {name, email, password, role}); setName(''); setEmail(''); setPassword('');
    });}}>
      <label>Access<select value={role} onChange={e => setRole(e.target.value)} disabled={busy}><option value="collaborator">Collaborator — shared read and write</option><option value="reviewer">Reviewer — read only</option></select></label>
      <label>Name<input required maxLength={120} value={name} onChange={e => setName(e.target.value)} disabled={busy} /></label>
      <label>Email<input type="email" required maxLength={254} value={email} onChange={e => setEmail(e.target.value)} disabled={busy} /></label>
      <label>Account password<input type="password" autoComplete="new-password" required minLength={12} maxLength={128} value={password} onChange={e => setPassword(e.target.value)} disabled={busy} /></label>
      <p className="muted small">Choose a unique password and share it directly with this person. No invitation email is sent.</p>
      <button className="button" disabled={busy}>Create team member</button>
    </form><div className="section-divider" />{members.map(member => <div key={member.id} className="settings-feature"><div>
      <h3>{member.name}</h3><p>{member.email} · {member.role} · {member.access}</p>
      {member.role !== 'owner' && member.access === 'active' && <button className="button" disabled={busy} onClick={() => {
        if (window.confirm(`Revoke access for ${member.email}? Their sessions will end. Saved work and history will remain.`)) void act(async () => {await send(`/team/${member.id}/revoke`, 'POST');});
      }}>Revoke access</button>}
      {member.role !== 'owner' && <button className="button" disabled={busy} onClick={() => {setResetId(member.id); setResetPassword('');}}>Reset password / restore access</button>}
      {resetId === member.id && <form onSubmit={e => {e.preventDefault(); void act(async () => {
        await send(`/team/${member.id}/password`, 'POST', {new_password: resetPassword}); setResetPassword(''); setResetId('');
      });}}><label>New collaborator password<input type="password" autoComplete="new-password" required minLength={12} maxLength={128} value={resetPassword} onChange={e => setResetPassword(e.target.value)} disabled={busy} /></label>
        <p>Ends this person's sessions and restores access if revoked. Share the new password directly.</p>
        <button className="button" disabled={busy}>Save new password</button>
        <button type="button" className="button" disabled={busy} onClick={() => {setResetId(''); setResetPassword('');}}>Cancel</button>
      </form>}
    </div></div>)}</> : <p className="muted">Account management is available to the workspace owner.</p>}
  </div></Panel>;
}
