import { el } from './dom.ts';

export type Tab = { readonly key: string; readonly label: string };

/** A row of tabs with one panel. Arrow keys go from one to the next. */
export class Tabs {
  readonly bar: HTMLElement;
  readonly panel: HTMLElement;
  #tabs: readonly Tab[] = [];
  #chosen = '';
  readonly #name: string;
  readonly #choose: (key: string) => void;

  constructor(name: string, label: string, choose: (key: string) => void) {
    this.#name = name;
    this.#choose = choose;
    this.bar = el('div', { class: 'tabs', role: 'tablist', aria: { label } });
    this.panel = el('div', { class: 'panel', role: 'tabpanel', id: `${name}-panel`, tab: 0 });
    this.bar.addEventListener('keydown', (event) => this.#step(event));
  }

  get chosen(): string {
    return this.#chosen;
  }

  show(tabs: readonly Tab[], chosen: string): void {
    const same =
      tabs.length === this.#tabs.length &&
      tabs.every(({ key, label }, at) => {
        const before = this.#tabs[at];
        return before?.key === key && before.label === label;
      });
    if (same && chosen === this.#chosen) {
      return;
    }
    const focused = this.bar.contains(document.activeElement);
    this.#tabs = tabs;
    this.#chosen = chosen;
    this.bar.replaceChildren(
      ...tabs.map(({ key, label }) => {
        const on = key === chosen;
        const tab = el('button', {
          class: 'tab',
          role: 'tab',
          id: `${this.#name}-${key}`,
          text: label,
          tab: on ? 0 : -1,
          aria: { selected: on, controls: this.panel.id },
        });
        tab.type = 'button';
        tab.addEventListener('click', () => this.#choose(key));
        return tab;
      }),
    );
    this.panel.setAttribute('aria-labelledby', `${this.#name}-${chosen}`);
    if (focused) {
      this.#focus();
    }
  }

  #focus(): void {
    this.bar.querySelector<HTMLElement>('[aria-selected="true"]')?.focus();
  }

  #step(event: KeyboardEvent): void {
    const at = this.#tabs.findIndex(({ key }) => key === this.#chosen);
    const last = this.#tabs.length - 1;
    const steps: Readonly<Record<string, number>> = {
      ArrowRight: at === last ? 0 : at + 1,
      ArrowLeft: at === 0 ? last : at - 1,
      Home: 0,
      End: last,
    };
    const next = this.#tabs[steps[event.key] ?? -1];
    if (next !== undefined) {
      event.preventDefault();
      this.#choose(next.key);
      this.#focus();
    }
  }
}
