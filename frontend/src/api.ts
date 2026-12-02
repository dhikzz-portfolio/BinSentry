import type { Report, Rule, RuleCatalog } from './types';

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = 'ApiError';
  }
}

const request = async <T>(url: string, init?: RequestInit): Promise<T> => {
  const response = await fetch(url, init);
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try { const body = await response.json(); message = body?.detail?.error?.message || body?.error?.message || body?.detail || message; } catch { /* non-json */ }
    throw new ApiError(String(message), response.status);
  }
  if (response.status === 204) return undefined as T;
  return response.json();
};
const legacyFallback = async <T>(primary: () => Promise<T>, legacy: () => Promise<T>) => {
  try { return await primary(); } catch (error) {
    if (error instanceof ApiError && error.status === 404) return legacy();
    if (error instanceof Error && /request failed \((404|5\d\d)\)/i.test(error.message)) return legacy();
    throw error;
  }
};
const normalize = (raw: any): Report => {
  const analysis = raw?.analysis && typeof raw.analysis === 'object' ? raw.analysis : {};
  const merged = { ...analysis, ...raw };
  const iocSource = merged.iocs ?? merged.indicators;
  const iocs = Array.isArray(iocSource) ? iocSource : iocSource && typeof iocSource === 'object'
    ? Object.entries(iocSource).flatMap(([type, values]) => (Array.isArray(values) ? values : [values]).map(value => typeof value === 'object' && value ? { type, ...(value as object) } : { type, value: String(value) } as any)) : undefined;
  const yara = merged.yara;
  const yaraMatches = Array.isArray(merged.yara_matches) ? merged.yara_matches : Array.isArray(yara) ? yara : yara?.matches;
  return { ...merged, id: String(merged.id ?? ''), filename: merged.filename ?? merged.file_name, file_size: merged.file_size ?? merged.size, iocs, yara_matches: yaraMatches };
};
export const api = {
  reports: async () => { const data = await legacyFallback(() => request<any>('/api/reports'), () => request<any>('/samples')); const items = Array.isArray(data) ? data : data?.items || data?.reports || []; return items.map(normalize); },
  report: async (id: string) => normalize(await legacyFallback(() => request<any>(`/api/reports/${encodeURIComponent(id)}`), () => request<any>(`/samples/${encodeURIComponent(id)}`))),
  rules: async (): Promise<RuleCatalog> => { const data = await request<any>('/api/rules'); return { rules: (Array.isArray(data) ? data : data?.rules || []).map((x: any) => ({ ...x, name: x.name ?? x.rule } as Rule)), yara: data?.yara }; },
  analyze: async (file: File) => { const form = new FormData(); form.append('file', file); return normalize(await legacyFallback(() => request<any>('/api/analyze', { method: 'POST', body: form }), () => request<any>('/samples', { method: 'POST', body: form })) ); },
  remove: (id: string) => request<unknown>(`/api/reports/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  health: () => request<{ status: string }>('/health'),
};
export type { Report, Rule };
