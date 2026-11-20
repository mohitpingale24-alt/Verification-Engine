import { useEffect, useRef, type ReactNode } from 'react';
import { AlertCircle, ArrowRight, Check, ChevronDown, Database, LoaderCircle, X } from 'lucide-react';

export function label(value: string) { return value.replace(/[_.-]/g, ' ').replace(/\b\w/g, x => x.toUpperCase()); }
export function date(value?: string) {
  if (!value) return '—';
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(parsed);
}
export function short(value: string, length = 42) { return value.length > length ? `${value.slice(0, length - 1)}…` : value; }
export function Badge({ value }: { value: string }) {
  const tone = ['succeeded', 'holds_within_bounds', 'measured', 'feasible', 'complete', 'covered', 'confirmed', 'allowed', 'verified_candidate'].includes(value) ? 'good'
    : ['failed', 'violation', 'critical', 'high', 'infeasible', 'denied'].includes(value) ? 'bad'
    : ['unknown', 'declared', 'partial', 'medium', 'queued', 'incomplete'].includes(value) ? 'warn' : 'neutral';
  return <span className={`badge ${tone}`}><span className="badge-dot" />{value === 'holds_within_bounds' ? 'Holds within bounds' : label(value)}</span>;
}
export function Spinner({ text = 'Loading' }: { text?: string }) { return <span className="loading" role="status"><LoaderCircle size={17} className="spin" />{text}</span>; }
export function ErrorBanner({ message, onRetry }: { message?: string; onRetry?: () => void }) {
  return message ? <div className="error-banner" role="alert"><AlertCircle size={18} /><span>{message}</span>{onRetry && <button className="text-button" onClick={onRetry}>Try again</button>}</div> : null;
}
export function Empty({ title, description, action, icon }: { title: string; description: string; action?: ReactNode; icon?: ReactNode }) {
  return <div className="empty-state"><div className="empty-icon">{icon ?? <Database size={26} />}</div><h3>{title}</h3><p>{description}</p>{action}</div>;
}
export function PageHeading({ eyebrow, title, description, action }: { eyebrow?: string; title: string; description: string; action?: ReactNode }) {
  return <div className="page-heading"><div>{eyebrow && <p className="eyebrow">{eyebrow}</p>}<h1>{title}</h1><p>{description}</p></div>{action && <div className="heading-actions">{action}</div>}</div>;
}
export function Panel({ title, subtitle, action, children, className = '' }: { title?: string; subtitle?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={`panel ${className}`}>{title && <header className="panel-heading"><div><h2>{title}</h2>{subtitle && <p>{subtitle}</p>}</div>{action}</header>}{children}</section>;
}
export function JsonView({ value, title = 'View evidence', open = false }: { value: unknown; title?: string; open?: boolean }) {
  if (value == null || (typeof value === 'object' && Object.keys(value).length === 0)) return <p className="muted small">No evidence was supplied.</p>;
  return <details className="json-view" open={open || undefined}><summary>{title}<ChevronDown size={15} /></summary><pre>{JSON.stringify(value, null, 2)}</pre></details>;
}
export function Values({ value }: { value: unknown }) {
  if (value == null) return <span className="muted">Unknown</span>;
  if (typeof value === 'boolean') return <span>{value ? 'Yes' : 'No'}</span>;
  if (typeof value !== 'object') return <span>{String(value)}</span>;
  if (Array.isArray(value)) {
    if (!value.length) return <span className="muted">None recorded</span>;
    return <div className="value-list">{value.map((v, i) => <div className="value-item" key={i}><span className="step-number">{i + 1}</span><Values value={v} /></div>)}</div>;
  }
  return <dl className="definition-list">{Object.entries(value).map(([key, v]) => <div key={key}><dt>{label(key)}</dt><dd><Values value={v} /></dd></div>)}</dl>;
}
export function Modal({ title, subtitle, children, onClose, wide = false }: { title: string; subtitle?: string; children: ReactNode; onClose: () => void; wide?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    ref.current?.focus();
    const listener = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
      if (e.key === 'Tab') {
        const nodes = [...(ref.current?.querySelectorAll<HTMLElement>('button:not(:disabled),a[href],input:not(:disabled),select:not(:disabled),textarea:not(:disabled),[tabindex="0"]') ?? [])];
        if (!nodes.length) { e.preventDefault(); return; }
        const first = nodes[0], last = nodes[nodes.length - 1];
        if (e.shiftKey && (document.activeElement === first || document.activeElement === ref.current)) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    };
    document.addEventListener('keydown', listener);
    return () => { document.body.style.overflow = previousOverflow; document.removeEventListener('keydown', listener); previous?.focus(); };
  }, [onClose]);
  return <div className="modal-backdrop" onMouseDown={e => { if (e.target === e.currentTarget) onClose(); }}><div className={`modal ${wide ? 'wide' : ''}`} role="dialog" aria-modal="true" aria-label={title} ref={ref} tabIndex={-1}><header className="modal-heading"><div><h2>{title}</h2>{subtitle && <p>{subtitle}</p>}</div><button type="button" className="icon-button" aria-label="Close dialog" onClick={onClose}><X size={20} /></button></header>{children}</div></div>;
}
export function Field({ label: name, hint, children, className = '' }: { label: string; hint?: string; children: ReactNode; className?: string }) {
  return <label className={`field ${className}`}><span>{name}</span>{children}{hint && <small>{hint}</small>}</label>;
}
export function Success({ children }: { children: ReactNode }) { return <div className="success-banner" role="status"><Check size={18} /><span>{children}</span></div>; }
export function LinkButton({ children, onClick }: { children: ReactNode; onClick: () => void }) { return <button className="text-button" onClick={onClick}>{children}<ArrowRight size={15} /></button>; }
