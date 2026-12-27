import {
  calls,
  type Exchange,
  type Frames,
  type Message,
  type Pairs,
  type Side,
} from '../calls.ts';
import { clock, count, duration, media, size, tone } from '../format.ts';
import { latest } from '../latest.ts';
import { BodyView } from './body.ts';
import { button, el, pairs } from './dom.ts';
import { attempt, copy } from './notice.ts';
import { type Tab, Tabs } from './tabs.ts';

type Listener = {
  readonly back: () => void;
  readonly edit: (row: Exchange) => void;
  readonly repeat: (row: Exchange) => void;
  readonly more: (row: Exchange, from: HTMLElement) => void;
};

function fieldsOf(all: Pairs, name: string): HTMLElement {
  return el(
    'table',
    { class: 'fields', aria: { label: name } },
    el(
      'tbody',
      {},
      ...all.map(([key, value]) => {
        const head = el('th', { text: key });
        head.scope = 'row';
        return el('tr', {}, head, el('td', { text: value }));
      }),
    ),
  );
}

function headers(message: Message): HTMLElement[] {
  const parts: HTMLElement[] = [
    el('p', { class: 'first-line', text: message.first, hidden: message.first === '' }),
  ];
  parts.push(fieldsOf(message.fields, 'Headers'));
  if (message.trailers.length > 0) {
    parts.push(el('h3', { text: 'After the body' }), fieldsOf(message.trailers, 'Trailers'));
  }
  if (message.original !== undefined) {
    parts.push(
      el('h3', { text: 'Before the change' }),
      el('p', {
        class: 'first-line',
        text: message.original.first,
        hidden: message.original.first === '',
      }),
      fieldsOf(message.original.fields, 'Headers before the change'),
    );
  }
  return parts;
}

function connection(row: Exchange): HTMLElement[] {
  const { times, tls } = row;
  const before = (times.resolve ?? 0) + (times.connect ?? 0) + (times.secure ?? 0);
  const steps: [string, number | undefined][] = [
    ['Find the address', times.resolve],
    ['Connect', times.connect],
    ['Encrypt', times.secure],
    ['Send', times.sent === undefined ? undefined : Math.max(0, times.sent - before)],
    [
      'Wait',
      times.answered === undefined ? undefined : Math.max(0, times.answered - (times.sent ?? 0)),
    ],
    [
      'Receive',
      times.done === undefined || times.answered === undefined
        ? undefined
        : Math.max(0, times.done - times.answered),
    ],
  ];
  const known = steps.filter((step): step is [string, number] => step[1] !== undefined);
  const whole = Math.max(
    0.001,
    known.reduce((sum, [, time]) => sum + time, 0),
  );
  const chart = el(
    'div',
    { class: 'times' },
    ...known.map(([name, time], at) => {
      const start = known.slice(0, at).reduce((sum, [, earlier]) => sum + earlier, 0);
      const bar = el('span', { class: 'time-bar' });
      bar.style.marginInlineStart = `${(start / whole) * 100}%`;
      bar.style.inlineSize = `${(time / whole) * 100}%`;
      return el(
        'div',
        { class: 'time' },
        el('span', { text: name }),
        el('span', { class: 'time-line', aria: { hidden: true } }, bar),
        el('span', { class: 'number', text: duration(time) }),
      );
    }),
  );
  const facts: [string, string | undefined][] = [
    ['Started', clock(row.started)],
    ['Version', row.version],
    ['Server', row.server],
    ['From', row.client],
    ['Encryption', tls === undefined ? undefined : `${tls.version}, ${tls.cipher}`],
    ['Certificate', tls?.subject],
    ['Made by', tls?.issuer],
    ['Valid until', tls?.until],
    ['Rules', row.rules.length === 0 ? undefined : row.rules.join(', ')],
  ];
  return [
    chart,
    pairs(
      facts.filter((fact): fact is [string, string] => fact[1] !== undefined && fact[1] !== ''),
    ),
  ];
}

/** One side of an exchange, with its tabs. */
class SideView {
  readonly element: HTMLElement;
  readonly #side: Side;
  readonly #title: HTMLElement;
  readonly #tabs: Tabs;
  readonly #body: BodyView;
  readonly #frame: BodyView;
  readonly #frames: HTMLElement;
  #row: Exchange | undefined;
  #wanted: string | undefined;
  #at: number | undefined;

  constructor(side: Side) {
    this.#side = side;
    const label = side === 'request' ? 'request' : 'answer';
    this.#title = el('h2', { class: 'side-title' });
    this.#tabs = new Tabs(side, side === 'request' ? 'Request' : 'Answer', (key) => {
      this.#wanted = key;
      this.#draw();
    });
    this.#body = new BodyView(label);
    this.#frame = new BodyView('message');
    this.#frames = el('div', { class: 'frames' });
    this.element = el(
      'section',
      { class: `side side-${side}`, aria: { label: side === 'request' ? 'Request' : 'Answer' } },
      el('header', { class: 'side-head' }, this.#title, this.#tabs.bar),
      this.#tabs.panel,
    );
  }

  show(row: Exchange): void {
    if (row.id !== this.#row?.id) {
      this.#at = undefined;
    }
    this.#row = row;
    this.#draw();
  }

  #tabList(row: Exchange): readonly Tab[] {
    const message = row[this.#side];
    const some = (key: string, label: string, number: number): Tab[] =>
      number > 0 ? [{ key, label: `${label} ${count(number)}` }] : [];
    const isAnswer = this.#side === 'answer';
    return [
      ...(isAnswer && row.kind === 'websocket'
        ? [{ key: 'frames', label: `Messages ${count(row.frames)}` }]
        : []),
      ...(row.kind === 'http' ? [{ key: 'body', label: 'Body' }] : []),
      ...some('headers', 'Headers', message.fields.length),
      ...(isAnswer ? [] : some('query', 'Query', row.query.length)),
      ...some('cookies', 'Cookies', message.cookies.length),
      ...(isAnswer ? [{ key: 'connection', label: 'Connection' }] : []),
    ];
  }

  #draw(): void {
    const row = this.#row;
    if (row === undefined) {
      return;
    }
    const message = row[this.#side];
    const tabs = this.#tabList(row);
    const first = message.size > 0 || this.#side === 'answer' ? tabs[0] : tabs[1];
    const chosen = tabs.find(({ key }) => key === this.#wanted) ?? first ?? tabs[0];
    this.#tabs.show(tabs, chosen?.key ?? '');
    this.#title.textContent =
      this.#side === 'request'
        ? row.method
        : row.status > 0
          ? String(row.status)
          : row.state.why === undefined
            ? 'Waiting'
            : 'No answer';
    if (this.#side === 'answer') {
      this.#title.dataset['tone'] = tone(row.status, row.state.is);
    }
    this.#fill(row, message, chosen?.key);
  }

  #fill(row: Exchange, message: Message, key: string | undefined): void {
    const { panel } = this.#tabs;
    const put = (...nodes: readonly Node[]) => {
      if (
        nodes.length !== panel.childNodes.length ||
        nodes.some((node, at) => node !== panel.childNodes[at])
      ) {
        panel.replaceChildren(...nodes);
      }
    };
    switch (key) {
      case 'body':
        this.#body.show(
          { id: row.id, side: this.#side },
          `${message.kept}/${row.state.is}/${message.coding}`,
        );
        put(this.#body.element);
        break;
      case 'headers':
        put(...headers(message));
        break;
      case 'query':
        put(fieldsOf(row.query, 'Query'));
        break;
      case 'cookies':
        put(fieldsOf(message.cookies, 'Cookies'));
        break;
      case 'frames':
        void this.#showFrames(row);
        put(this.#frames);
        break;
      case 'connection':
        put(...connection(row));
        break;
      default:
        put(el('p', { class: 'nothing', text: 'Not looked into' }));
    }
  }

  async #showFrames(row: Exchange): Promise<void> {
    const shown = 1000;
    const from = Math.max(0, row.frames - shown);
    const answer = await attempt(() => calls.frames(row.id, from, shown));
    if (answer === undefined || this.#row?.id !== row.id) {
      return;
    }
    const older = row.frames_dropped + from;
    const lines = answer.frames.map((frame) => this.#frameLine(row, frame));
    const list = el(
      'div',
      { class: 'frame-list', role: 'list', aria: { label: 'Messages' } },
      ...lines,
    );
    const atEnd = this.#frames.firstElementChild;
    const follow =
      atEnd === null || atEnd.scrollTop + atEnd.clientHeight >= atEnd.scrollHeight - 40;
    const scrolled = atEnd?.scrollTop ?? 0;
    this.#frames.replaceChildren(list, ...(this.#at === undefined ? [] : [this.#frame.element]));
    if (older > 0) {
      list.prepend(el('p', { class: 'note', text: `${count(older)} older` }));
    }
    list.scrollTop = follow ? list.scrollHeight : scrolled;
  }

  #frameLine(row: Exchange, frame: Frames['frames'][number]): HTMLElement {
    const words = { text: '', binary: 'Binary', close: 'Close', ping: 'Ping', pong: 'Pong' };
    const press = () => {
      if (this.#at !== frame.at) {
        this.#at = frame.at;
        this.#frame.show({ id: row.id, side: 'answer', frame: frame.at }, String(frame.size));
        void this.#showFrames(row);
      }
    };
    const line = button('', press, this.#at === frame.at ? 'frame chosen' : 'frame');
    // The list is drawn anew with every message, so a click could belong to no line.
    line.addEventListener('mousedown', press);
    line.append(
      el('span', { class: 'frame-way', text: frame.sent ? 'Sent' : 'Got' }),
      el('span', {
        class: 'frame-text',
        text: [words[frame.kind], frame.start].filter((text) => text !== '').join(' '),
      }),
      el('span', { class: 'number', text: size(frame.size) }),
      el('span', { class: 'number', text: duration(frame.time) }),
    );
    return el('div', { role: 'listitem' }, line);
  }
}

/** The request and the answer next to each other. */
export class Detail {
  readonly #place: HTMLElement;
  readonly #listener: Listener;
  readonly #address: HTMLElement;
  readonly #facts: HTMLElement;
  readonly #held: HTMLElement;
  readonly #sides: Readonly<Record<Side, SideView>>;
  readonly #load = latest(() => this.#read());
  #id: number | undefined;
  #row: Exchange | undefined;

  constructor(place: HTMLElement, listener: Listener) {
    this.#place = place;
    this.#listener = listener;
    this.#address = el('p', {
      class: 'address',
      tab: 0,
      role: 'textbox',
      aria: { readonly: true, label: 'Address' },
    });
    this.#facts = el('p', { class: 'facts' });
    this.#held = el('div', { class: 'held', hidden: true });
    this.#sides = { request: new SideView('request'), answer: new SideView('answer') };
    // Right after a choice, the row of before can still be here. The action is for the new one.
    const withRow = (act: (row: Exchange) => void) => async () => {
      if (this.#row?.id !== this.#id) {
        await this.#load();
      }
      if (this.#row !== undefined && this.#row.id === this.#id) {
        act(this.#row);
      }
    };
    const more: HTMLButtonElement = button(
      'More',
      withRow((row) => listener.more(row, more)),
    );
    more.setAttribute('aria-haspopup', 'menu');
    place.append(
      el(
        'header',
        { class: 'detail-head' },
        button('Back', () => listener.back(), 'button back'),
        this.#address,
        this.#facts,
        el(
          'div',
          { class: 'group' },
          button(
            'Copy address',
            withRow((row) => void copy(row.url, 'Address copied')),
          ),
          button(
            'Send again',
            withRow((row) => listener.repeat(row)),
          ),
          button(
            'Change and send',
            withRow((row) => listener.edit(row)),
          ),
          more,
        ),
      ),
      this.#held,
      el('div', { class: 'sides' }, this.#sides.request.element, this.#sides.answer.element),
    );
  }

  get id(): number | undefined {
    return this.#id;
  }

  show(id: number | undefined): Promise<void> {
    this.#id = id;
    this.#place.hidden = id === undefined;
    return this.#load();
  }

  focus(): void {
    this.#address.focus();
  }

  /** Reads it again, unless what is shown is known to be the end of it. */
  refresh(): void {
    const ended = this.#row?.state.is === 'done' || this.#row?.state.is === 'failed';
    if (this.#id !== undefined && !(this.#row?.id === this.#id && ended)) {
      void this.#load();
    }
  }

  async #read(): Promise<void> {
    const id = this.#id;
    if (id === undefined) {
      this.#row = undefined;
      return;
    }
    const row = await attempt(() => calls.exchange(id));
    if (id !== this.#id) {
      return;
    }
    if (row === undefined) {
      this.#listener.back();
      return;
    }
    this.#row = row;
    this.#address.textContent = row.url;
    const { why } = row.state;
    this.#facts.textContent =
      why ??
      [media(row.media), size(row.size), duration(row.time)]
        .filter((text) => text !== '')
        .join(', ');
    this.#facts.classList.toggle('problem', why !== undefined);
    this.#drawHeld(row);
    this.#sides.request.show(row);
    this.#sides.answer.show(row);
  }

  #drawHeld(row: Exchange): void {
    const held = row.state.is === 'held';
    if (held === !this.#held.hidden && this.#held.dataset['side'] === row.state.side) {
      return;
    }
    this.#held.hidden = !held;
    this.#held.dataset['side'] = row.state.side ?? '';
    const act = (task: () => Promise<undefined>) => () =>
      void attempt(task).then(() => this.#load());
    this.#held.replaceChildren(
      el('strong', {
        text: row.state.side === 'answer' ? 'The answer is held' : 'The request is held',
      }),
      button(
        'Let go',
        act(() => calls.go(row.id)),
        'button main',
      ),
      button('Change', () => this.#listener.edit(row)),
      button(
        'Drop',
        act(() => calls.drop(row.id)),
      ),
    );
  }
}
