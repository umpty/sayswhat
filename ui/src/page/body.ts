import { calls, type Form, imageAddress, type Part, type Place } from '../calls.ts';
import { size } from '../format.ts';
import { latest } from '../latest.ts';
import { paint } from '../paint.ts';
import { button, el, input } from './dom.ts';
import { Lines } from './lines.ts';
import { attempt } from './notice.ts';

const forms: readonly (readonly [Form, string])[] = [
  ['readable', 'Readable'],
  ['plain', 'Plain'],
  ['bytes', 'Bytes'],
];

/** Shows a body of any size: a part of its lines, colors, a search, and an image as an image. */
export class BodyView {
  readonly element: HTMLElement;
  readonly #lines: Lines;
  readonly #part: HTMLElement;
  readonly #note: HTMLElement;
  readonly #image: HTMLImageElement;
  readonly #search: HTMLInputElement;
  readonly #choices: readonly (readonly [Form, HTMLButtonElement])[];
  readonly #load = latest(() => this.#read());
  #place: Place | undefined;
  #version = '';
  #found: number | undefined;

  constructor(label: string) {
    this.#choices = forms.map(([form, name]) => [
      form,
      button(name, () => this.#choose(form), 'choice'),
    ]);
    this.#search = input('', 'input find');
    this.#search.type = 'search';
    this.#search.placeholder = 'Find';
    this.#search.setAttribute('aria-label', `Find in the ${label}`);
    this.#search.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        void this.#find();
      }
    });
    this.#note = el('p', { class: 'note' });
    this.#part = el('pre', { class: 'code' });
    this.#image = el('img', { class: 'image' });
    this.#image.alt = `Image in the ${label}`;
    const box = el('div', {
      class: 'body',
      tab: 0,
      role: 'group',
      aria: { label: `Body of the ${label}` },
    });
    this.#lines = new Lines(box, this.#part, () => void this.#load());
    const save = button('Save', () => {
      const place = this.#place;
      if (place !== undefined) {
        void attempt(() => calls.saveBody(place.id, place.side));
      }
    });
    this.element = el(
      'div',
      { class: 'body-view' },
      el(
        'div',
        { class: 'tools' },
        el(
          'div',
          { class: 'choices', role: 'group', aria: { label: 'Form' } },
          ...this.#choices.map(([, choice]) => choice),
        ),
        this.#search,
        this.#note,
        save,
      ),
      this.#image,
      box,
    );
  }

  /** `version` tells whether the body grew since it was shown. */
  show(place: Omit<Place, 'form'>, version: string): void {
    const same =
      this.#place?.id === place.id &&
      this.#place.side === place.side &&
      this.#place.frame === place.frame;
    if (same && version === this.#version) {
      return;
    }
    if (!same) {
      this.#lines.box.scrollTop = 0;
      this.#found = undefined;
    }
    this.#version = version;
    this.#place = { ...place, form: this.#place?.form ?? 'readable' };
    this.#mark();
    void this.#load();
  }

  #mark(): void {
    for (const [form, choice] of this.#choices) {
      choice.setAttribute('aria-pressed', String(form === this.#place?.form));
    }
  }

  #choose(form: Form): void {
    if (this.#place !== undefined) {
      this.#place = { ...this.#place, form };
      this.#lines.box.scrollTop = 0;
      this.#found = undefined;
      this.#mark();
      void this.#load();
    }
  }

  async #find(): Promise<void> {
    const place = this.#place;
    if (place === undefined || this.#search.value === '') {
      return;
    }
    const from = this.#found === undefined ? 0 : this.#found + 1;
    const found = await attempt(() => calls.find(place, this.#search.value, from));
    this.#found = found;
    this.#search.setAttribute('aria-invalid', String(found === undefined));
    if (found !== undefined) {
      this.#lines.show(found);
    }
  }

  async #read(): Promise<void> {
    const place = this.#place;
    if (place === undefined) {
      return;
    }
    const { first, count } = this.#lines.range();
    const part = await attempt(() => calls.body(place, first, count));
    if (part === undefined || place !== this.#place) {
      return;
    }
    const before = this.#lines.total;
    this.#lines.total = part.total;
    this.#draw(part, place);
    if (before !== part.total && first > 0 && part.lines.length === 0) {
      this.#lines.redraw();
    }
  }

  #draw(part: Part, place: Place): void {
    const image = part.kind === 'image' && place.form === 'readable' && place.frame === undefined;
    const address = image
      ? `${imageAddress(place.id, place.side)}?${encodeURIComponent(this.#version)}`
      : '';
    this.#image.hidden = !image;
    this.#lines.box.hidden = image || part.kind === 'empty';
    if (image && this.#image.getAttribute('src') !== address) {
      this.#image.src = address;
    }
    const digits = String(part.total).length;
    this.#lines.place(
      part.from,
      part.lines.map((line, at) => {
        const number = part.from + at;
        const strokes = place.form === 'readable' ? paint(part.kind, line) : paint('', line);
        const colored = strokes.map(({ ink, text }) =>
          ink === 'plain' ? text : el('span', { class: `ink-${ink}`, text }),
        );
        return el(
          'div',
          {
            class: number === this.#found ? 'code-line found' : 'code-line',
            data: { number: String(number + 1).padStart(digits) },
          },
          el('span', { class: 'code-text' }, ...colored),
        );
      }),
    );
    this.#note.textContent = [part.kind === 'empty' ? 'Empty' : size(part.bytes), part.problem]
      .filter((text) => text !== undefined)
      .join(', ');
  }
}
