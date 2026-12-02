export type IOC = { type?: string; value?: string; description?: string; defanged?: string };
export type Rule = { name?: string; rule?: string; pattern?: string; description?: string; severity?: number; level?: string; status?: string };
export type ParserResult = { available?: boolean; parsed?: boolean; details?: Record<string, unknown>; reason?: string };
export type Report = {
  id: string; filename?: string; file_name?: string; sha256?: string; md5?: string; hash?: string;
  size?: number; file_size?: number; mime_type?: string; created_at?: string; status?: string;
  verdict?: string; risk_level?: string; score?: number; entropy?: number | number[];
  iocs?: IOC[] | Record<string, unknown>; indicators?: IOC[] | Record<string, unknown>;
  yara_matches?: Rule[]; yara?: Rule[] | { matches?: Rule[]; available?: boolean; reason?: string; rules?: string[] };
  metadata?: Record<string, unknown>; magic?: Record<string, unknown>; pe?: ParserResult; apk?: ParserResult;
  reasons?: Array<Record<string, unknown>>; profile?: string; spoofed?: boolean; analysis?: Record<string, unknown>;
  [key: string]: unknown;
};
export type RuleCatalog = { rules: Rule[]; yara?: { available?: boolean; status?: string } };
export const nameOf = (r: Report) => r.filename || r.file_name || 'Unnamed sample';
export const hashOf = (r: Report) => r.sha256 || r.hash || '—';
export const num = (v: unknown) => typeof v === 'number' && Number.isFinite(v) ? v : null;
