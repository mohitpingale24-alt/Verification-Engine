import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from './api';
import { ErrorBanner, Spinner } from './components';

export type Page<T> = {items: T[]; next_cursor: string | null; has_more: boolean};
export function pagePath(path: string, query: string, cursor: string | null) {
  const [base, search] = path.split('?');
  const params = new URLSearchParams(search);
  params.set('limit', '50');
  if (query.trim()) params.set('q', query.trim()); else params.delete('q');
  if (cursor) params.set('cursor', cursor); else params.delete('cursor');
  return `${base}?${params}`;
}
export function checkedPage<T>(page: Page<T>): Page<T> {
  if (!page || !Array.isArray(page.items) || typeof page.has_more !== 'boolean' ||
      !(page.next_cursor === null || (typeof page.next_cursor === 'string' && page.next_cursor.length > 0)) ||
      page.has_more !== Boolean(page.next_cursor)) throw new Error('Incomplete pagination information. Refresh this list.');
  return page;
}
export function useCollectionPage<T>(path: string, query = '') {
  const [navigation, setNavigation] = useState<{scope: string; cursors: (string | null)[]}>({scope: '', cursors: [null]});
  const scope = `${path}\n${query.trim()}`;
  const cursors = navigation.scope === scope ? navigation.cursors : [null];
  const cursor = cursors[cursors.length - 1];
  const request = pagePath(path, query, cursor);
  const [result, setResult] = useState<{request: string; page: Page<T>}>();
  const [error, setError] = useState(''), [loading, setLoading] = useState(true), [refreshing, setRefreshing] = useState(false), [revision, setRevision] = useState(0);
  // Latest committed result, read inside the fetch effect without adding
  // `result` to its deps (that would re-run the fetch on every result).
  const resultRef = useRef(result);
  resultRef.current = result;
  // Ref the caller attaches to the element wrapping the list (table +
  // PageControls): the poll pauses while focus is inside it.
  const listRef = useRef<HTMLDivElement | null>(null);
  const refresh = useCallback(() => setRevision(x => x + 1), []);
  useEffect(() => {
    const controller = new AbortController();
    // Loading only when there is no usable data yet for this request (initial
    // load or scope/cursor change) — those are the cases where the spinner
    // swap is correct. Background refreshes (5s poll tick, manual refresh)
    // keep `loading` false and set `refreshing` instead, so the table stays
    // mounted and keyboard focus on a row control survives the tick.
    const hasUsableData = !!resultRef.current && resultRef.current.request === request;
    if (hasUsableData) setRefreshing(true); else setLoading(true);
    setError('');
    const timer = window.setTimeout(() => {
      void api<Page<T>>(request, {signal: controller.signal}).then(checkedPage).then(page => {
        if (!controller.signal.aborted) { setResult({request, page}); setError(''); }
      }).catch(e => {if (!controller.signal.aborted) setError(e.message);})
        .finally(() => {if (!controller.signal.aborted) { setLoading(false); setRefreshing(false); }});
    }, query ? 200 : 0);
    return () => {window.clearTimeout(timer); controller.abort();};
  }, [request, revision, query]);
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState !== 'visible') return;
      // Do not mutate the list under an active keyboard pass: while focus is
      // inside the list, skip the tick. A refresh replaces the rows, which
      // destroys the focused node and drops the user to the top of the page;
      // with 50 rows ahead of them, they never reach the controls at the
      // bottom (Next / Refresh list). The poll resumes when focus leaves
      // the list, and Refresh list is always available for a manual refresh.
      if (listRef.current && listRef.current.contains(document.activeElement)) return;
      refresh();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [refresh]);
  const page = result?.request === request ? result.page : undefined;
  return {items: page?.items ?? [], loading, refreshing, error, refresh, pageNumber: cursors.length,
    previous: () => setNavigation({scope, cursors: cursors.slice(0, -1)}),
    next: () => {if (page?.next_cursor && !cursors.includes(page.next_cursor)) setNavigation({scope, cursors: [...cursors, page.next_cursor]});},
    hasPrevious: cursors.length > 1, hasNext: !!page?.has_more, listRef};
}
export function PageControls({page}: {page: ReturnType<typeof useCollectionPage>}) {
  const statusRef = useRef<HTMLSpanElement | null>(null);
  const navigate = (action: () => void) => { statusRef.current?.focus(); action(); };
  return <div className="panel-padding"><ErrorBanner message={page.error} onRetry={page.refresh} />
    <div className="table-toolbar"><span ref={statusRef} tabIndex={-1} className="muted small" role="status">Page {page.pageNumber} · {page.items.length} records shown · {page.error ? 'Refresh required' : page.loading ? 'Loading' : page.refreshing ? 'Refreshing…' : page.hasNext ? 'More records available' : 'End of results'}</span>
      <button className="button" onClick={() => navigate(page.previous)} disabled={!page.hasPrevious || page.loading}>Previous</button>
      <button className="button" onClick={() => navigate(page.next)} disabled={!page.hasNext || page.loading || !!page.error}>Next</button>
      <button className="button" onClick={() => navigate(page.refresh)} disabled={page.loading || page.refreshing}>{page.loading || page.refreshing ? <Spinner text={page.refreshing && !page.loading ? 'Refreshing' : 'Loading'} /> : 'Refresh list'}</button>
    </div></div>;
}
