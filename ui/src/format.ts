/** Text for a number of bytes, in the units of the system. */
export function size(bytes: number): string {
  if (bytes < 1000) {
    return `${bytes} B`;
  }
  const units = ['kB', 'MB', 'GB', 'TB'];
  let left = bytes / 1000;
  let unit = 0;
  while (left >= 999.95 && unit < units.length - 1) {
    left /= 1000;
    unit += 1;
  }
  return `${left.toFixed(1)} ${units[unit]}`;
}

export function duration(milliseconds: number): string {
  if (milliseconds < 9.95) {
    return `${milliseconds.toFixed(1)} ms`;
  }
  if (milliseconds < 999.5) {
    return `${Math.round(milliseconds)} ms`;
  }
  if (milliseconds < 59_950) {
    return `${(milliseconds / 1000).toFixed(1)} s`;
  }
  const seconds = Math.round(milliseconds / 1000);
  return `${Math.floor(seconds / 60)} min ${seconds % 60} s`;
}

export function clock(moment: number): string {
  const date = new Date(moment);
  const digits = (value: number, length = 2) => String(value).padStart(length, '0');
  return `${digits(date.getHours())}:${digits(date.getMinutes())}:${digits(date.getSeconds())}.${digits(date.getMilliseconds(), 3)}`;
}

const grouped = new Intl.NumberFormat('en');

export function count(value: number): string {
  return grouped.format(value);
}

/** The short name of a type, such as `json` for `application/problem+json`. */
export function media(type: string): string {
  const [, name = type] = type.split('/');
  const short = name.split('+').at(-1) ?? name;
  return short.replace(/^(x-|vnd\.)/, '').replace('javascript', 'js');
}

export type Tone = 'plain' | 'info' | 'warning' | 'danger';

/** Which color a status has. The number says the same. */
export function tone(status: number, state: string): Tone {
  if (state === 'failed' || status >= 500) {
    return 'danger';
  }
  if (state === 'held' || status >= 400) {
    return 'warning';
  }
  return status >= 300 ? 'info' : 'plain';
}
