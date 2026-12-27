/** Browsers draw nothing below a height that differs per browser. All of them reach this. */
const TALLEST = 8_000_000;
const SPARE = 8;

export type Window = {
  /** The first line to draw. */
  readonly first: number;
  readonly count: number;
  /** Where that line goes, from the top of the content. */
  readonly top: number;
  /** The height of the content. */
  readonly height: number;
};

/** Which lines a scrolled box shows. A list that is too tall for a browser is scrolled in larger steps. */
export function visible(total: number, line: number, scrolled: number, box: number): Window {
  const full = total * line;
  const height = Math.min(full, TALLEST);
  const shown = Math.ceil(box / line) + 1;
  if (full <= TALLEST) {
    const first = Math.max(0, Math.min(total, Math.floor(scrolled / line)) - SPARE);
    return { first, count: Math.min(total - first, shown + 2 * SPARE), top: first * line, height };
  }
  const share = Math.min(1, scrolled / Math.max(1, height - box));
  const first = Math.max(0, Math.floor(share * (total - Math.floor(box / line))));
  return { first, count: Math.min(total - first, shown), top: scrolled, height };
}

/** How far to scroll so that a line is seen. Answers the present place when it is seen already. */
export function reveal(
  at: number,
  total: number,
  line: number,
  scrolled: number,
  box: number,
): number {
  if (total * line > TALLEST) {
    const window = visible(total, line, scrolled, box);
    if (at >= window.first && at < window.first + Math.floor(box / line)) {
      return scrolled;
    }
    return (at / Math.max(1, total - Math.floor(box / line))) * (TALLEST - box);
  }
  const top = at * line;
  if (top < scrolled) {
    return top;
  }
  return top + line > scrolled + box ? top + line - box : scrolled;
}

/** How many lines to ask for, also when it is not known yet how many there are. */
export function asked(line: number, box: number): number {
  return Math.ceil(box / line) + 1 + 2 * SPARE;
}
