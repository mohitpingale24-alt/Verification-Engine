import { useState, type FormEvent } from 'react';
import { ArrowRight, KeyRound, ShieldCheck } from 'lucide-react';
import { send, setSession } from './api';
import { ErrorBanner, Field, Spinner } from './components';
import type { Session } from './types';

export default function Auth({ session, onLogin, notice }: { session: Session; onLogin: (s: Session) => void; notice?: string }) {
  const [email, setEmail] = useState(''), [name, setName] = useState(''), [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  async function submit(e: FormEvent) {
    e.preventDefault(); setBusy(true); setError('');
    try {
      const result = await send<Session>(session.setup_required ? '/auth/setup' : '/auth/login', 'POST', { email, password, ...(session.setup_required ? { name } : {}) });
      setSession(result); onLogin(result);
    } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  }
  return <div className="auth-layout"><main className="auth-main"><div className="auth-card">
    <div className="brand"><span className="brand-symbol"><ShieldCheck size={20} /></span><span>CloudSentinel-X<small>LOCAL WORKSPACE</small></span></div>
    <h2>{session.setup_required ? 'Create your administrator' : 'Sign in'}</h2>
    {session.setup_required && <p>Set up the first local account.</p>}
    <ErrorBanner message={notice} />
    <ErrorBanner message={error} />
    <form onSubmit={submit}>{session.setup_required && <Field label="Full name"><input autoComplete="name" value={name} required maxLength={120} onChange={e => setName(e.target.value)} /></Field>}<Field label="Email address"><input type="email" autoComplete="username" value={email} required maxLength={254} onChange={e => setEmail(e.target.value)} /></Field><Field label="Password" hint={session.setup_required ? 'Use at least 12 characters.' : undefined}><input type="password" maxLength={128} autoComplete={session.setup_required ? 'new-password' : 'current-password'} minLength={session.setup_required ? 12 : undefined} required value={password} onChange={e => setPassword(e.target.value)} /></Field><button className="button primary auth-submit" disabled={busy}>{busy ? <Spinner text="Signing in" /> : <>{session.setup_required ? 'Create workspace' : 'Sign in'}<ArrowRight size={17} /></>}</button></form>
    <div className="auth-security"><KeyRound size={16} /><p>Your session uses a secure, server-managed cookie. Cloud credentials stay on the server.</p></div>
  </div></main></div>;
}
