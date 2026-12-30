import type { SecurityEvent } from '../types/api';
import { getIntlLocale } from './i18n';

export function formatNumber(n: number | undefined | null): string {
  if (n === undefined || n === null || Number.isNaN(n)) return '0';
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 10_000) return `${(n / 1_000).toFixed(1)}K`;
  return n.toLocaleString(getIntlLocale());
}

export function formatLatencyUs(us: number | undefined | null): string {
  if (!us) return '0 μs';
  if (us >= 1000) return `${(us / 1000).toFixed(2)} ms`;
  return `${us} μs`;
}

export function formatBytes(bytes: number | undefined | null): string {
  if (!bytes) return '0 B';
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

export function formatTimeShort(ts: string): string {
  if (!ts) return '-';
  try {
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return ts;
    return d.toLocaleString(getIntlLocale(), {
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  } catch {
    return ts;
  }
}

export function formatDateTimeFull(ts: string | null | undefined): string {
  if (!ts) return '-';
  try {
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return ts;
    return d.toLocaleString(getIntlLocale(), {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  } catch {
    return ts;
  }
}

function shellEscape(s: string): string {
  return `'${s.replace(/'/g, "'\\''")}'`;
}

export function buildCurlFromEvent(ev: SecurityEvent): string {
  const host = ev.host || '127.0.0.1:8080';
  const proto = host.includes(':443') ? 'https' : 'http';
  const queryPart = ev.query ? `?${ev.query}` : '';
  const url = `${proto}://${host}${ev.path}${queryPart}`;
  const parts: string[] = [`curl -i -X ${ev.method || 'GET'} ${shellEscape(url)}`];

  const seenHeaders = new Set<string>();
  for (const [k, v] of ev.req_headers || []) {
    const kl = k.toLowerCase();
    if (kl === 'content-length' || kl === 'host') continue;
    seenHeaders.add(kl);
    parts.push(`  -H ${shellEscape(`${k}: ${v}`)}`);
  }
  if (!seenHeaders.has('user-agent') && ev.user_agent) {
    parts.push(`  -H ${shellEscape(`User-Agent: ${ev.user_agent}`)}`);
  }
  if (!seenHeaders.has('referer') && ev.referer) {
    parts.push(`  -H ${shellEscape(`Referer: ${ev.referer}`)}`);
  }
  if (ev.req_body_preview) {
    parts.push(`  --data-raw ${shellEscape(ev.req_body_preview)}`);
  }
  return parts.join(' \\\n');
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch {
      document.body.removeChild(ta);
      return false;
    }
  }
}

export function downloadJson(data: unknown, filename: string) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function makeId(prefix: string): string {
  const rand = Math.random().toString(36).slice(2, 8);
  return `${prefix}-${Date.now().toString(36)}-${rand}`;
}
