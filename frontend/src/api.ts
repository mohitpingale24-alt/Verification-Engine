import type { Session } from './types';

let csrfToken = '';
let unauthorized: (() => void) | undefined;
export function setSession(session: Session) { csrfToken = session.csrf_token ?? ''; }
export function onUnauthorized(callback: () => void) { unauthorized = callback; }
export class ApiError extends Error { constructor(message: string, public status: number) { super(message); } }
export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const method = options.method ?? 'GET';
  const headers = new Headers(options.headers);
  if (options.body) headers.set('Content-Type', 'application/json');
  if (!['GET', 'HEAD'].includes(method) && csrfToken) headers.set('X-CSRF-Token', csrfToken);
  let response: Response;
  try { response = await fetch(`/api${path}`, { ...options, headers, credentials: 'same-origin' }); }
  catch (error) { if ((error as Error).name === 'AbortError') throw error; throw new ApiError('The server could not be reached. Check that CloudSentinel is running, then try again.', 0); }
  if (!response.ok) {
    if (response.status === 401 && !path.startsWith('/auth/')) unauthorized?.();
    let message = `Request failed (${response.status}).`;
    try {
      const body = await response.json();
      if (typeof body.detail === 'string') message = body.detail;
      else if (Array.isArray(body.detail)) message = body.detail.map((x: { loc?: string[]; msg?: string }) => `${x.loc?.slice(1).join('.') ?? 'Input'}: ${x.msg ?? 'Invalid value'}`).join('; ');
      else if (body.message) message = String(body.message);
      else if (body.detail) message = JSON.stringify(body.detail);
    } catch { /* Keep the HTTP error when no JSON response exists. */ }
    throw new ApiError(message, response.status);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}
export const send = <T,>(path: string, method: string, body?: unknown, headers?: HeadersInit) => api<T>(path, { method, ...(headers ? { headers } : {}), ...(body === undefined ? {} : { body: JSON.stringify(body) }) });

// Follow server pagination without treating a page size as the dataset size.
// Fail the load if any page fails; never publish a partial list as complete.
export async function collection<T extends { id?: string }>(path: string, options: RequestInit = {}): Promise<{ items: T[] }> {
  const items = new Map<string, T>();
  const cursors = new Set<string>();
  let cursor: string | null = null;
  do {
    const params = new URLSearchParams(path.split('?')[1] ?? '');
    if (cursor) params.set('cursor', cursor);
    const page: { items: T[]; next_cursor: string | null; has_more: boolean } = await api(
      `${path.split('?')[0]}?${params}`, options);
    for (const item of page.items) {
      if (!item.id) throw new ApiError('A collection record is missing its identifier.', 0);
      items.set(item.id, item);
    }
    cursor = page.next_cursor;
    if (typeof page.has_more !== 'boolean' || page.has_more !== Boolean(cursor) || (cursor && cursors.has(cursor))) {
      throw new ApiError('The server returned incomplete pagination information. Refresh the workspace.', 0);
    }
    if (cursor) cursors.add(cursor);
  } while (cursor);
  return { items: [...items.values()] };
}
