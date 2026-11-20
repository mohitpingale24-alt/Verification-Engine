import { useState, type FormEvent } from 'react';
import { ArrowRight, Fingerprint, KeyRound, ShieldCheck } from 'lucide-react';
import { send, setSession } from './api';
import { ErrorBanner, Field, Spinner } from './components';
import type { Session } from './types';

export default function Auth({ session, onLogin }: { session: Session; onLogin: (s: Session) => void }) {
  const [email, setEmail] = useState(''), [name, setName] = useState(''), [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError('');
    try {
      const result = await send<Session>(session.setup_required ? '/auth/setup' : '/auth/login', 'POST', { email, password, ...(session.setup_required ? { name } : {}) });
      setSession(result); onLogin(result);
    } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  }
  return <div className="auth-layout"><aside className="auth-story"><div className="brand"><span className="brand-symbol"><ShieldCheck size={25} /></span><span>CloudSentinel<span className="brand-x">-X</span><small>RECOVERY WORKBENCH</small></span></div><div className="auth-story-copy"><p className="eyebrow">CONTAINMENT WITH CONTINUITY</p><h1>Protect the cloud.<br /><span>Preserve the way back.</span></h1><p>Understand attacker authority, verify executable recovery, and evaluate containment before an incident closes your options.</p><div className="auth-principles"><div><Fingerprint size={21} /><span>Model real authority</span></div><div><KeyRound size={21} /><span>Verify recovery access</span></div><div><ShieldCheck size={21} /><span>Review evidence before action</span></div></div></div><p className="auth-footer">CloudSentinel-X · Recovery-aware containment</p></aside><main className="auth-main"><div className="auth-card"><p className="eyebrow">{session.setup_required ? 'INITIAL WORKSPACE SETUP' : 'YOUR SECURITY WORKSPACE'}</p><h2>{session.setup_required ? 'Create your administrator' : 'Welcome back'}</h2><p>{session.setup_required ? 'Set up the first local account to collect inventories and define recovery contracts.' : 'Sign in to continue your recovery-aware cloud assessments.'}</p><ErrorBanner message={error} /><form onSubmit={submit}>{session.setup_required && <Field label="Full name"><input autoComplete="name" value={name} required maxLength={120} onChange={e => setName(e.target.value)} /></Field>}<Field label="Email address"><input type="email" autoComplete="username" value={email} required maxLength={254} onChange={e => setEmail(e.target.value)} /></Field><Field label="Password" hint={session.setup_required ? 'Use at least 12 characters.' : undefined}><input type="password" maxLength={128} autoComplete={session.setup_required ? 'new-password' : 'current-password'} minLength={session.setup_required ? 12 : undefined} required value={password} onChange={e => setPassword(e.target.value)} /></Field><button className="button primary auth-submit" disabled={busy}>{busy ? <Spinner text="Signing in" /> : <>{session.setup_required ? 'Create workspace' : 'Sign in'}<ArrowRight size={17} /></>}</button></form><div className="auth-security"><KeyRound size={16} /><p>Your session uses a secure, server-managed cookie. Cloud credentials stay on the server.</p></div></div></main></div>;
}
