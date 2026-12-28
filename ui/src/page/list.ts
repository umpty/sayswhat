import { type Column, calls, type Page, type Row } from '../calls.ts';
import { duration, media, size, tone } from '../format.ts';
import { latest } from '../latest.ts';
import { button, el } from './dom.ts';
import { Lines } from './lines.ts';
import { attempt } from './notice.ts';

const columns: readonly (readonly [Column, string])[] = [
  ['status', 'Status'],
  ['method', 'Method'],
  ['host', 'Host'],
  ['path', 'Path'],
  ['type', 'Type'],
  ['size', 'Size'],
  ['time', 'Time'],
];

type Listener = {
  readonly choose: (id: number | undefined) => void;
  readonly loaded: (page: Page) => void;
  readonly menu: (row: Row, x: number, y: number) => void;
  readonly enter: () => void;
};

function statusOf(row: Row): string {
  switch (row.state.is) {
    case 'held':
      return 'Held';
    case 'failed':
      return row.status > 0 ? `${row.status} cut` : 'Failed';
    case 'active':
      return row.status > 0 ? String(row.status) : 'Open';
    default:
      return row.status > 0 ? String(row.status) : 'Passed';
  }
}

/** The list of requests. Only the rows that are seen are in the page. */
export class List {
  readonly element: HTMLElement;
  readonly #lines: Lines;
  readonly #part: HTMLElement;
  readonly #heads: HTMLElement;
  readonly #empty: HTMLElement;
  readonly #listener: Listener;
  readonly #load = latest(() => this.#read());
  #filter = '';
  #column: Column = 'id';
  #down = false;
  #rows: readonly Row[] = [];
  #first = 0;
  #chosen: number | undefined;
  #at = -1;
  #follow = true;

  constructor(listener: Listener, empty: HTMLElement) {
    this.#listener = listener;
    this.#empty = empty;
    this.#heads = el('div', { class: 'row heads', role: 'row' });
    this.#part = el('div', { class: 'rows', role: 'rowgroup' });
    this.element = el('div', {
      class: 'table',
      role: 'grid',
      tab: 0,
      aria: { label: 'Requests', multiselectable: false },
    });
    this.element.append(el('div', { class: 'heads-group', role: 'rowgroup' }, this.#heads));
    this.#lines = new Lines(this.element, this.#part, () => void this.#load(), this.#heads);
    this.element.addEventListener('scroll', () => {
      this.#follow = this.#lines.atEnd;
    });
    // On the way down already: when rows come in, the one under the pointer is drawn anew before the
    // button is up, and a click then belongs to no row.
    this.element.addEventListener('mousedown', (event) => {
      if (event.button === 0) {
        this.#press(event);
      }
    });
    this.element.addEventListener('click', (event) => this.#press(event));
    this.element.addEventListener('dblclick', () => this.#listener.enter());
    this.element.addEventListener('contextmenu', (event) => {
      event.preventDefault();
      const row = this.#press(event);
      if (row !== undefined) {
        this.#listener.menu(row, event.clientX, event.clientY);
      }
    });
    this.element.addEventListener('keydown', (event) => this.#key(event));
    this.#drawHeads();
  }

  get filter(): string {
    return this.#filter;
  }

  search(filter: string): void {
    if (filter !== this.#filter) {
      this.#filter = filter;
      this.element.scrollTop = 0;
      this.#follow = this.#column === 'id';
      void this.refresh();
    }
  }

  refresh(): Promise<void> {
    return this.#load();
  }

  select(id: number | undefined): void {
    this.#chosen = id;
    this.#at = this.#rows.findIndex((row) => row.id === id);
    if (this.#at >= 0) {
      this.#at += this.#first;
    }
    this.#draw();
  }

  async #read(): Promise<void> {
    const filter = this.#filter;
    const ask = ({ first, count }: { readonly first: number; readonly count: number }) =>
      attempt(() => calls.list(filter, this.#column, this.#down, first, count));
    let range = this.#lines.range();
    let page = await ask(range);
    if (page === undefined) {
      return;
    }
    const grew = page.found > this.#lines.total;
    this.#lines.total = page.found;
    if (grew && this.#follow && this.#column === 'id' && !this.#down) {
      this.#lines.toEnd();
      const end = this.#lines.range();
      if (end.first !== range.first) {
        range = end;
        page = await ask(range);
        if (page === undefined) {
          return;
        }
      }
    }
    // What came in since the first answer is for the next time.
    const rows = page.rows.slice(0, Math.max(0, this.#lines.total - range.first));
    this.#rows = rows;
    this.#first = range.first;
    this.#draw();
    this.#listener.loaded(page);
    if (page.searching > 0 || (rows.length === 0 && page.found > 0)) {
      this.#lines.redraw();
    }
  }

  #drawHeads(): void {
    this.#heads.replaceChildren(
      ...columns.map(([column, label]) => {
        const sorted = column === this.#column;
        const sort = this.#down ? 'descending' : 'ascending';
        const press = () => this.#sort(column);
        return el(
          'div',
          {
            class: `cell cell-${column}`,
            role: 'columnheader',
            aria: { sort: sorted ? sort : 'none' },
          },
          button(sorted ? `${label} ${this.#down ? '\u2193' : '\u2191'}` : label, press, 'head'),
        );
      }),
    );
  }

  /** First up, then down, then back to the order in which they came. */
  #sort(column: Column): void {
    if (column !== this.#column) {
      this.#column = column;
      this.#down = false;
    } else if (this.#down) {
      this.#column = 'id';
      this.#down = false;
    } else {
      this.#down = true;
    }
    this.#drawHeads();
    this.element.scrollTop = 0;
    void this.refresh();
  }

  #draw(): void {
    const rows = this.#rows.map((row, at) => {
      const chosen = row.id === this.#chosen;
      const cell = (column: Column, text: string, title?: string) =>
        el('div', {
          class: `cell cell-${column}`,
          role: 'gridcell',
          text,
          ...(title !== undefined && { title }),
        });
      const status = cell('status', statusOf(row), row.state.why);
      status.dataset['tone'] = tone(row.status, row.state.is);
      const path = cell('path', row.path === '' ? 'Not looked into' : row.path);
      if (row.changed) {
        path.prepend(el('span', { class: 'mark', text: 'Changed' }), ' ');
      }
      return el(
        'div',
        {
          class: chosen ? 'row chosen' : 'row',
          role: 'row',
          id: `row-${row.id}`,
          aria: { selected: chosen, rowindex: this.#first + at + 2 },
          data: { at: String(this.#first + at) },
        },
        status,
        cell('method', row.kind === 'websocket' ? 'WS' : row.method),
        cell('host', row.host),
        path,
        cell('type', media(row.media)),
        cell('size', row.kind === 'http' ? size(row.size) : size(row.size + row.sent)),
        cell('time', duration(row.time)),
      );
    });
    this.#lines.place(this.#first, rows);
    this.element.setAttribute('aria-rowcount', String(this.#lines.total + 1));
    const seen = this.#rows.some((row) => row.id === this.#chosen);
    if (seen) {
      this.element.setAttribute('aria-activedescendant', `row-${this.#chosen}`);
    } else {
      this.element.removeAttribute('aria-activedescendant');
    }
    this.#empty.hidden = this.#lines.total > 0;
  }

  #press(event: MouseEvent): Row | undefined {
    const { target } = event;
    const line = target instanceof Element ? target.closest<HTMLElement>('[data-at]') : null;
    const at = Number(line?.dataset['at'] ?? -1);
    const row = this.#rows[at - this.#first];
    if (row !== undefined && row.id !== this.#chosen) {
      this.#at = at;
      this.#choose(row);
    }
    return row;
  }

  #choose(row: Row): void {
    this.#chosen = row.id;
    this.#draw();
    this.#listener.choose(row.id);
  }

  #key(event: KeyboardEvent): void {
    if (event.target !== this.element) {
      return;
    }
    const page = Math.max(1, this.#lines.range().count - 18);
    const last = this.#lines.total - 1;
    const steps: Readonly<Record<string, number>> = {
      ArrowDown: this.#at + 1,
      ArrowUp: this.#at - 1,
      PageDown: this.#at + page,
      PageUp: this.#at - page,
      Home: 0,
      End: last,
    };
    const next = steps[event.key];
    if (next !== undefined && !event.metaKey && !event.ctrlKey && !event.altKey) {
      event.preventDefault();
      if (last >= 0) {
        void this.#go(Math.max(0, Math.min(last, next)));
      }
    } else if (event.key === 'Enter') {
      this.#listener.enter();
    } else if (event.key === 'ContextMenu' || (event.key === 'F10' && event.shiftKey)) {
      const row = this.#rows.find(({ id }) => id === this.#chosen);
      const box = document.getElementById(`row-${this.#chosen}`)?.getBoundingClientRect();
      if (row !== undefined && box !== undefined) {
        event.preventDefault();
        this.#listener.menu(row, box.left + 24, box.bottom);
      }
    }
  }

  async #go(at: number): Promise<void> {
    this.#at = at;
    this.#lines.show(at);
    await this.refresh();
    const row = this.#rows[at - this.#first];
    if (row !== undefined && this.#at === at) {
      this.#choose(row);
    }
  }
}
