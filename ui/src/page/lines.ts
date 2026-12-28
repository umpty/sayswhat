import { asked, reveal, visible } from '../scroll.ts';
import { el } from './dom.ts';

/** A box that scrolls over any number of lines and has only those in the page that are seen. */
export class Lines {
  readonly box: HTMLElement;
  readonly #space: HTMLElement;
  readonly #part: HTMLElement;
  readonly #draw: () => void;
  readonly #above: HTMLElement | undefined;
  #line = 20;
  #total = 0;
  #waiting = false;
  #end: number | undefined;

  /** `above` is what stays over the lines at the top of the box. */
  constructor(box: HTMLElement, part: HTMLElement, draw: () => void, above?: HTMLElement) {
    this.box = box;
    this.#above = above;
    this.#part = part;
    this.#draw = draw;
    this.#space = el('div', { class: 'space' }, part);
    box.append(this.#space);
    box.addEventListener(
      'scroll',
      () => {
        // Who went to the end draws what is there. Drawing for that again would never stop while
        // lines come in.
        if (box.scrollTop !== this.#end) {
          this.redraw();
        }
        this.#end = undefined;
      },
      { passive: true },
    );
    new ResizeObserver(() => this.redraw()).observe(box);
  }

  /** Draws in the next frame, once for all that asked. */
  redraw(): void {
    if (!this.#waiting) {
      this.#waiting = true;
      requestAnimationFrame(() => {
        this.#waiting = false;
        this.#draw();
      });
    }
  }

  get total(): number {
    return this.#total;
  }

  set total(total: number) {
    this.#total = total;
  }

  get #room(): number {
    return Math.max(0, this.box.clientHeight - (this.#above?.offsetHeight ?? 0));
  }

  range(): { readonly first: number; readonly count: number } {
    this.#line = Number.parseFloat(getComputedStyle(this.#part).lineHeight) || this.#line;
    const { first } = visible(this.#total, this.#line, this.box.scrollTop, this.#room);
    // The total can be that of what was shown before, so it does not limit what is asked for.
    return { first, count: asked(this.#line, this.#room) };
  }

  place(first: number, rows: readonly Node[]): void {
    const { top, height } = visible(this.#total, this.#line, this.box.scrollTop, this.#room);
    this.#space.style.height = `${height}px`;
    this.#part.style.transform = `translateY(${height < this.#total * this.#line ? top : first * this.#line}px)`;
    this.#part.replaceChildren(...rows);
  }

  /** Goes to the end without drawing. */
  toEnd(): void {
    this.#space.style.height = `${visible(this.#total, this.#line, 0, 0).height}px`;
    const before = this.box.scrollTop;
    this.box.scrollTop = this.box.scrollHeight;
    this.#end = this.box.scrollTop === before ? undefined : this.box.scrollTop;
  }

  show(at: number): void {
    this.#space.style.height = `${visible(this.#total, this.#line, 0, 0).height}px`;
    this.box.scrollTop = reveal(at, this.#total, this.#line, this.box.scrollTop, this.#room);
    this.redraw();
  }

  get atEnd(): boolean {
    return this.box.scrollTop + this.box.clientHeight >= this.box.scrollHeight - this.#line * 2;
  }
}
