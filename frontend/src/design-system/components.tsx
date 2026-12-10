import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react';
import { AlertTriangle, ChevronDown, Search, X, ZoomIn, ZoomOut } from 'lucide-react';

/* ---------- Status ---------- */

export type Tone = 'good' | 'bad' | 'warn' | 'neutral' | 'info';

/** Single tone map for every verdict in the app. `measured` is presence-only
 *  (never green); `unsupported` is an explicit engine limit (never neutral). */
export function toneFor(value: string): Tone {
  if (['succeeded', 'holds_within_bounds', 'feasible', 'complete', 'covered', 'confirmed', 'allowed', 'verified_candidate', 'verified'].includes(value)) return 'good';
  if (['failed', 'violation', 'violation_found', 'critical', 'high', 'infeasible', 'denied', 'invalid'].includes(value)) return 'bad';
  if (['unknown', 'unsupported', 'declared', 'partial', 'medium', 'queued', 'incomplete', 'reanalysis_required', 'baseline_unverified'].includes(value)) return 'warn';
  if (['measured', 'running'].includes(value)) return 'info';
  return 'neutral';
}

export function StatusBadge({ value, label }: { value: string; label?: string }) {
  const tone = toneFor(value);
  const text = label ?? (value === 'holds_within_bounds' ? 'Holds within bounds' : value.replace(/[_.-]/g, ' ').replace(/\b\w/g, x => x.toUpperCase()));
  return <span className={`ds-badge ds-badge-${tone}`}><span className="ds-badge-dot" />{text}</span>;
}

/* ---------- Primitives ---------- */

export function Stat({ name, value, detail }: { name: string; value: ReactNode; detail?: string }) {
  return <div className="ds-stat"><span className="ds-stat-name">{name}</span><strong className="ds-stat-value">{value}</strong>{detail && <span className="ds-stat-detail">{detail}</span>}</div>;
}

export function ProgressBar({ value, label }: { value: number; label?: string }) {
  const pct = Math.max(0, Math.min(100, value));
  return <div className="ds-progress" role="progressbar" aria-label={label ?? 'Progress'} aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}><span style={{ width: `${pct}%` }} /></div>;
}

export function EmptyState({ title, description, action, icon }: { title: string; description: string; action?: ReactNode; icon?: ReactNode }) {
  return <div className="ds-empty" role="status"><div className="ds-empty-icon">{icon}</div><h3>{title}</h3><p>{description}</p>{action}</div>;
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return <div className="ds-error" role="alert"><AlertTriangle size={18} /><span>{message}</span>{onRetry && <button className="button small-button" onClick={onRetry}>Try again</button>}</div>;
}

export function Breadcrumbs({ items }: { items: { label: string; onClick?: () => void }[] }) {
  return <nav aria-label="Breadcrumb" className="ds-crumbs">{items.map((item, i) => <span key={i}>{i > 0 && <span className="ds-crumb-sep">/</span>}{item.onClick ? <button className="ds-crumb-link" onClick={item.onClick}>{item.label}</button> : <strong>{item.label}</strong>}</span>)}</nav>;
}

/* ---------- Table / toolbar / filters ---------- */

export interface Column<T> { key: string; header: string; render: (row: T) => ReactNode; sortValue?: (row: T) => string | number; }

export function DataTable<T extends { id?: string | number }>({ columns, rows, loading, emptyTitle, emptyDescription, error, onRetry, onRowClick, rowKey }: {
  columns: Column<T>[]; rows: T[]; loading?: boolean; emptyTitle?: string; emptyDescription?: string;
  error?: string; onRetry?: () => void;
  onRowClick?: (row: T) => void; rowKey?: (row: T, i: number) => string;
}) {
  const [sort, setSort] = useState<{ key: string; dir: 1 | -1 } | null>(null);
  const sorted = useMemo(() => {
    if (!sort) return rows;
    const col = columns.find(c => c.key === sort.key);
    if (!col?.sortValue) return rows;
    return [...rows].sort((a, b) => {
      const av = col.sortValue!(a), bv = col.sortValue!(b);
      if (av < bv) return -sort.dir; if (av > bv) return sort.dir; return 0;
    });
  }, [rows, sort, columns]);
  if (loading) return <div className="ds-table-loading"><span className="loading" role="status">Loading</span></div>;
  // A failed load with no rows is an error state, not an empty one: the
  // no-data text must never claim there is nothing when the fetch failed.
  // Rows already loaded stay visible under the page-level error banner.
  if (error && !rows.length) return <ErrorState message={error} onRetry={onRetry} />;
  if (!rows.length) return <EmptyState title={emptyTitle ?? 'No records'} description={emptyDescription ?? 'No records match the current filters.'} />;
  return <div className="table-scroll"><table><thead><tr>{columns.map(col => <th key={col.key} aria-sort={sort?.key === col.key ? (sort.dir === 1 ? 'ascending' : 'descending') : undefined}>{col.sortValue ? <button className="ds-th-sort" onClick={() => setSort(s => s?.key === col.key ? { key: col.key, dir: s.dir === 1 ? -1 : 1 } : { key: col.key, dir: 1 })}>{col.header} {sort?.key === col.key ? (sort.dir === 1 ? '↑' : '↓') : ''}</button> : col.header}</th>)}</tr></thead>
    <tbody>{sorted.map((row, i) => <tr key={rowKey ? rowKey(row, i) : (row.id ?? i)} className={onRowClick ? 'ds-row-clickable' : undefined} onClick={onRowClick ? () => onRowClick(row) : undefined} tabIndex={onRowClick ? 0 : undefined} onKeyDown={onRowClick ? e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onRowClick(row); } } : undefined}>{columns.map(col => <td key={col.key}>{col.render(row)}</td>)}</tr>)}</tbody></table></div>;
}

export function Toolbar({ search, searchLabel, filters, actions, resultCount }: {
  search?: { value: string; onChange: (v: string) => void; placeholder?: string };
  searchLabel?: string; filters?: ReactNode; actions?: ReactNode; resultCount?: string;
}) {
  return <div className="ds-toolbar">
    {search && <label className="ds-search"><Search size={15} /><span className="sr-only">{searchLabel ?? 'Search'}</span><input aria-label={searchLabel ?? 'Search'} value={search.value} onChange={e => search.onChange(e.target.value)} placeholder={search.placeholder ?? 'Search'} maxLength={200} /></label>}
    {filters}
    {resultCount && <span className="muted small ds-result-count">{resultCount}</span>}
    {actions && <div className="ds-toolbar-actions">{actions}</div>}
  </div>;
}

export function SelectFilter({ label, value, onChange, options }: { label: string; value: string; onChange: (v: string) => void; options: { value: string; label: string }[] }) {
  return <label className="ds-select-filter"><span>{label}</span><select aria-label={label} value={value} onChange={e => onChange(e.target.value)}>{options.map(o => <option key={o.value} value={o.value}>{o.label}</option>)}</select></label>;
}

/** Shared arrow-key behaviour for tablists (APG pattern): arrows move focus
 *  AND activate the adjacent tab; Home/End jump to the first/last tab.
 *  Used by Tabs and by the inline tablists that keep custom count rendering. */
export function tabListKeyDown(e: React.KeyboardEvent<HTMLDivElement>, tabs: { key: string }[], onChange: (key: string) => void) {
  const keys = ['ArrowRight', 'ArrowLeft', 'ArrowDown', 'ArrowUp', 'Home', 'End'];
  if (!keys.includes(e.key)) return;
  const buttons = [...e.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
  const i = buttons.indexOf(document.activeElement as HTMLButtonElement);
  if (i < 0) return;
  e.preventDefault();
  let next = i;
  if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = (i + 1) % buttons.length;
  if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = (i - 1 + buttons.length) % buttons.length;
  if (e.key === 'Home') next = 0;
  if (e.key === 'End') next = buttons.length - 1;
  buttons[next].focus();
  onChange(tabs[next].key);
}

export function Tabs({ tabs, active, onChange, className = 'tabs' }: { tabs: { key: string; name: string; count?: number }[]; active: string; onChange: (key: string) => void; className?: string }) {
  return <div className={className} role="tablist" onKeyDown={e => tabListKeyDown(e, tabs, onChange)}>{tabs.map(t => <button key={t.key} role="tab" aria-selected={active === t.key} className={active === t.key ? 'active' : ''} onClick={() => onChange(t.key)}>{t.name}{t.count != null && <span>{t.count}</span>}</button>)}</div>;
}

/* ---------- Dialog ---------- */

export function Dialog({ title, subtitle, children, onClose, wide = false }: { title: string; subtitle?: string; children: ReactNode; onClose: () => void; wide?: boolean }) {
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

/* ---------- Interactive dependency graph (SVG, real data only) ---------- */

export interface GraphNode { id: string; label: string; kind: string; tone?: Tone; detail?: string; }
export interface GraphEdge { source: string; target: string; kind: string; }

function layoutGraph(nodes: GraphNode[], edges: GraphEdge[]) {
  const byId = new Map(nodes.map(n => [n.id, n]));
  const depth = new Map<string, number>();
  const indegree = new Map(nodes.map(n => [n.id, 0]));
  for (const e of edges) if (byId.has(e.source) && byId.has(e.target)) indegree.set(e.target, (indegree.get(e.target) ?? 0) + 1);
  const queue = nodes.filter(n => (indegree.get(n.id) ?? 0) === 0).map(n => n.id);
  for (const id of queue) depth.set(id, 0);
  let qi = 0;
  while (qi < queue.length) {
    const id = queue[qi++];
    for (const e of edges.filter(x => x.source === id)) {
      if (!byId.has(e.target)) continue;
      depth.set(e.target, Math.max(depth.get(e.target) ?? 0, (depth.get(id) ?? 0) + 1));
      indegree.set(e.target, (indegree.get(e.target) ?? 1) - 1);
      if (indegree.get(e.target) === 0) queue.push(e.target);
    }
  }
  for (const n of nodes) if (!depth.has(n.id)) depth.set(n.id, 0);
  const columns = new Map<number, GraphNode[]>();
  for (const n of nodes) {
    const d = depth.get(n.id) ?? 0;
    if (!columns.has(d)) columns.set(d, []);
    columns.get(d)!.push(n);
  }
  const positions = new Map<string, { x: number; y: number }>();
  const colWidth = 240, rowHeight = 64;
  for (const [d, col] of [...columns.entries()].sort((a, b) => a[0] - b[0])) {
    col.forEach((n, i) => positions.set(n.id, { x: 20 + d * colWidth, y: 24 + i * rowHeight }));
  }
  const width = 40 + (columns.size ? (Math.max(...columns.keys()) + 1) * colWidth : colWidth);
  const height = 48 + Math.max(...[...columns.values()].map(c => c.length), 1) * rowHeight;
  return { positions, width, height };
}

export function DependencyGraph({ nodes, edges, selectedId, onSelect, title }: {
  nodes: GraphNode[]; edges: GraphEdge[]; selectedId?: string | null;
  onSelect?: (node: GraphNode) => void; title?: string;
}) {
  const graphId = useId();
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const drag = useRef<{ x: number; y: number; px: number; py: number } | null>(null);
  const canvasRef = useRef<HTMLDivElement>(null);
  const { positions, width, height } = useMemo(() => layoutGraph(nodes, edges), [nodes, edges]);
  // Fit-to-width: on a narrow container (mobile) the fixed-column layout is
  // wider than the viewport, so the graph used to need horizontal scrolling
  // to be seen at all. Start zoomed to fit the canvas width (never above
  // 100%), and re-fit when a different graph loads or the container narrows,
  // unless the user has zoomed manually. Reset view restores the fit.
  const graphKey = `${nodes.map(n => n.id).join(',')}|${edges.map(e => `${e.source}>${e.target}`).join(',')}`;
  const lastKey = useRef(graphKey);
  const manualZoom = useRef(false);
  const [fit, setFit] = useState(1);
  useEffect(() => {
    if (lastKey.current !== graphKey) { lastKey.current = graphKey; manualZoom.current = false; }
    const el = canvasRef.current;
    if (!el || !width) return;
    const apply = () => {
      // Floor 0.25 (not 0.4): a 4-column graph is ~1000px wide, so 0.4 still
      // leaves it 400px wide in a 330px mobile canvas. 0.25 fits it; the
      // node list + inspector + zoom-in remain the inspection path.
      const f = Math.max(0.25, Math.min(1, el.clientWidth / width));
      setFit(f);
      if (!manualZoom.current) setZoom(z => (Math.abs(z - f) > 0.01 ? f : z));
    };
    apply();
    const ro = new ResizeObserver(apply);
    ro.observe(el);
    return () => ro.disconnect();
  }, [width, graphKey]);
  const selected = nodes.find(n => n.id === selectedId);
  if (!nodes.length) return <EmptyState title="No graph data" description="No nodes were recorded for this view." />;
  return <div className="ds-graph">
    <div className="ds-graph-toolbar" role="toolbar" aria-label="Graph controls">
      <span className="muted small">{title ?? `${nodes.length} nodes · ${edges.length} relationships`}</span>
      <span className="ds-graph-tools">
        <button className="icon-button" aria-label="Zoom out" onClick={() => { manualZoom.current = true; setZoom(z => Math.max(0.25, +(z - 0.2).toFixed(2))); }}><ZoomOut size={16} /></button>
        <span className="muted small" aria-live="polite">{Math.round(zoom * 100)}%</span>
        <button className="icon-button" aria-label="Zoom in" onClick={() => { manualZoom.current = true; setZoom(z => Math.min(2, +(z + 0.2).toFixed(2))); }}><ZoomIn size={16} /></button>
        <button className="button small-button" onClick={() => { manualZoom.current = false; setZoom(fit); setPan({ x: 0, y: 0 }); }}>Reset view</button>
      </span>
    </div>
    <div className="ds-graph-canvas" ref={canvasRef} onMouseDown={e => { drag.current = { x: e.clientX, y: e.clientY, px: pan.x, py: pan.y }; }} onMouseMove={e => { if (drag.current) setPan({ x: drag.current.px + (e.clientX - drag.current.x), y: drag.current.py + (e.clientY - drag.current.y) }); }} onMouseUp={() => { drag.current = null; }} onMouseLeave={() => { drag.current = null; }}>
      <svg width={width * zoom} height={height * zoom} viewBox={`0 0 ${width} ${height}`} role="group" aria-label={title ?? 'Dependency graph'} style={{ transform: `translate(${pan.x}px, ${pan.y}px)` }}>
        {edges.map((e, i) => {
          const a = positions.get(e.source), b = positions.get(e.target);
          if (!a || !b) return null;
          const mx = (a.x + 150 + b.x) / 2, my = (a.y + b.y) / 2 + 12;
          // Parallel edges between the same column pair share a midpoint, so their
          // labels would print on top of each other. Stagger labels whose midpoints
          // coincide so each stays readable.
          const coincident = edges.filter(o => {
            const oa = positions.get(o.source), ob = positions.get(o.target);
            if (!oa || !ob) return false;
            return Math.abs((oa.x + 150 + ob.x) / 2 - mx) < 24 && Math.abs((oa.y + ob.y) / 2 - my) < 24;
          });
          const slot = coincident.indexOf(e);
          const dy = (slot - (coincident.length - 1) / 2) * 14;
          return <g key={i}><line x1={a.x + 150} y1={a.y + 16} x2={b.x} y2={b.y + 16} className="ds-graph-edge" /><text x={mx} y={my + dy} className="ds-graph-edge-label">{e.kind}</text></g>;
        })}
        {nodes.map((n, index) => {
          const p = positions.get(n.id)!;
          const isSelected = selectedId === n.id;
          const labelId = `${graphId}-node-${index}-label`;
          const visible = n.label.length > 24 ? `${n.label.slice(0, 23)}…` : n.label;
          const description = [visible !== n.label ? n.label : '', n.detail].filter(Boolean).join('. ');
          return <g key={n.id} className={`ds-graph-node ${isSelected ? 'selected' : ''}`} transform={`translate(${p.x}, ${p.y})`}
            tabIndex={onSelect ? 0 : undefined} role={onSelect ? 'button' : 'group'}
            aria-labelledby={labelId} aria-description={description || undefined}
            onClick={onSelect ? () => onSelect(n) : undefined}
            onKeyDown={onSelect ? e => {
              if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(n); }
            } : undefined}>
            <rect width="150" height="32" rx="4" className={`ds-graph-node-rect tone-${n.tone ?? 'neutral'}`} />
            <text id={labelId}>
              <tspan x="8" y="13" className="ds-graph-node-label">{visible}</tspan>{' '}
              <tspan x="8" y="26" className="ds-graph-node-kind">{n.kind}</tspan>
            </text>
          </g>;
        })}
      </svg>
    </div>
    {selected && <div className="ds-graph-inspector"><strong>{selected.label}</strong><span className="muted small">{selected.kind}</span>{selected.detail && <p className="muted small">{selected.detail}</p>}<dl className="definition-list"><div><dt>Node ID</dt><dd className="mono break-word">{selected.id}</dd></div></dl></div>}
    <details className="ds-graph-list"><summary>Node list ({nodes.length})</summary><ul>{nodes.map(n => <li key={n.id}><button className="table-link" onClick={() => onSelect?.(n)}>{n.label}</button> <span className="muted small">{n.kind}</span></li>)}</ul></details>
  </div>;
}

/* ---------- AND/OR recovery tree ---------- */

export interface AndOrNode { id: string; label: string; kind: 'or' | 'and' | 'leaf'; status?: string; children?: AndOrNode[]; detail?: string; }

export function AndOrTree({ root, onSelect }: { root: AndOrNode; onSelect?: (node: AndOrNode) => void }) {
  const renderNode = (node: AndOrNode, depth: number): ReactNode => (
    <li key={node.id} className="ds-tree-node">
      <button className="ds-tree-label" onClick={() => onSelect?.(node)} aria-label={`${node.label}${node.status ? `, ${node.status}` : ''}`}>
        <span className={`ds-tree-op ${node.kind}`}>{node.kind === 'or' ? 'OR' : node.kind === 'and' ? 'AND' : '•'}</span>
        <span>{node.label}</span>
        {node.status && <StatusBadge value={node.status} />}
      </button>
      {node.detail && <span className="muted small ds-tree-detail">{node.detail}</span>}
      {node.children?.length ? <ul className="ds-tree-children">{node.children.map(c => renderNode(c, depth + 1))}</ul> : null}
    </li>
  );
  return <ul className="ds-tree">{renderNode(root, 0)}</ul>;
}

/* ---------- Timeline ---------- */

export interface TimelineEvent { id: string; time: string; title: string; detail?: string; tone?: Tone; }

export function Timeline({ events }: { events: TimelineEvent[] }) {
  if (!events.length) return <EmptyState title="No events recorded" description="No timeline events were recorded for this run." />;
  return <ol className="ds-timeline">{events.map(e => <li key={e.id} className={`ds-timeline-item tone-${e.tone ?? 'neutral'}`}><span className="ds-timeline-dot" /><div><div className="ds-timeline-head"><strong>{e.title}</strong><time className="muted small">{e.time}</time></div>{e.detail && <p className="muted small">{e.detail}</p>}</div></li>)}</ol>;
}

export function Chevron({ open }: { open: boolean }) { return <ChevronDown size={15} className={open ? 'ds-chevron-open' : ''} />; }
