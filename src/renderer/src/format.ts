import type { ServerRecord } from '@shared/types';

export function defaultCidr(host: string): string {
  return /^\d+\.\d+\.\d+\.\d+$/.test(host) ? `${host.replace(/\.\d+$/, '.0')}/24` : '';
}

export function fmtDate(value?: number) {
  return value ? new Date(value).toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' }) : '—';
}

/** Bytes per second → human-readable bit rate (network speeds are shown in bits). */
export function fmtBitrate(bytesPerSecond?: number): string {
  const units = ['бит/с', 'Кбит/с', 'Мбит/с', 'Гбит/с'];
  let value = Math.max(0, bytesPerSecond ?? 0) * 8;
  let index = 0;
  while (value >= 1000 && index < units.length - 1) {
    value /= 1000;
    index += 1;
  }
  return `${value.toLocaleString('ru-RU', { maximumFractionDigits: index === 0 ? 0 : 1 })} ${units[index]}`;
}

export function fmtLogTime(value?: string): string {
  if (!value) return '—';
  const numeric = Number(value);
  if (Number.isFinite(numeric) && numeric > 0) {
    // 3x-ui may report Unix seconds; fmtDate expects epoch milliseconds.
    return fmtDate(numeric < 1e12 ? numeric * 1000 : numeric);
  }
  const parsed = Date.parse(value);
  if (Number.isFinite(parsed)) return fmtDate(parsed);
  return value;
}

export function fmtBytes(value?: number) {
  if (!value || value <= 0) return '0 Б';
  const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  const index = Math.min(units.length - 1, Math.floor(Math.log(value) / Math.log(1024)));
  return `${(value / 1024 ** index).toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

export function statusLabel(status: ServerRecord['status']) {
  return {
    new: 'Не проверен',
    provisioning: 'Настройка',
    ready: 'SSH доступен',
    degraded: 'Есть проблемы',
    down: 'Недоступен',
    retired: 'Выведен',
  }[status];
}

export function roleLabel(role: ServerRecord['role']) {
  return {
    main: 'MAIN · Главный',
    'main-parallel': 'MAIN · Параллельный (общий AUX)',
    aux: 'AUX · Выходной',
    'aux-standby': 'Резервный AUX',
    retired: 'Выведен',
  }[role];
}

export function errorText(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}
