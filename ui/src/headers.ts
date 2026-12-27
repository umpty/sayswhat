import type { Pairs } from './calls.ts';

/** Headers as lines of text, for changing them by hand. */
export function writeHeaders(pairs: Pairs): string {
  return pairs.map(([name, value]) => `${name}: ${value}`).join('\n');
}

/** Reads such lines back, or gives the line that is not a header. */
export function readHeaders(text: string): Pairs | string {
  const pairs: [string, string][] = [];
  for (const line of text.split(/\r?\n/)) {
    if (line.trim() === '') {
      continue;
    }
    const colon = line.indexOf(':', line.startsWith(':') ? 1 : 0);
    if (colon < 1) {
      return line;
    }
    pairs.push([line.slice(0, colon).trim(), line.slice(colon + 1).trim()]);
  }
  return pairs;
}
