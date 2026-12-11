export function formatBytes(bytes: number | null | undefined, unit: 'GiB' | 'GB' = 'GiB'): string {
  const val = Number(bytes || 0);
  if (val <= 0) return '0 B';
  const base = unit === 'GB' ? 1000 : 1024;
  const units =
    unit === 'GB'
      ? ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
      : ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  const idx = Math.min(units.length - 1, Math.floor(Math.log(val) / Math.log(base)));
  const scaled = val / Math.pow(base, idx);
  return `${scaled >= 100 ? scaled.toFixed(0) : scaled >= 10 ? scaled.toFixed(1) : scaled.toFixed(2)} ${units[idx]}`;
}

export function formatBdt(amount: number | null | undefined): string {
  const n = Number(amount || 0);
  return `৳${n.toLocaleString('en-BD')}`;
}

export function formatDate(value: string | Date | null | undefined): string {
  if (!value) return '—';
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '—';
  if (seconds < 60) return `${Math.ceil(seconds)}s`;
  const mins = Math.floor(seconds / 60);
  const secs = Math.ceil(seconds % 60);
  if (mins < 60) return `${mins}m ${secs}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}
