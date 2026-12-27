type Child = Node | string | undefined | false;

type Settings = {
  readonly class?: string;
  readonly id?: string;
  readonly role?: string;
  readonly title?: string;
  readonly text?: string;
  readonly hidden?: boolean;
  readonly aria?: Readonly<Record<string, string | number | boolean>>;
  readonly data?: Readonly<Record<string, string>>;
  readonly tab?: number;
};

/** Makes an element. Everything in it is text, never markup. */
export function el<K extends keyof HTMLElementTagNameMap>(
  name: K,
  settings: Settings = {},
  ...children: readonly Child[]
): HTMLElementTagNameMap[K] {
  const element = document.createElement(name);
  if (settings.class !== undefined) {
    element.className = settings.class;
  }
  if (settings.id !== undefined) {
    element.id = settings.id;
  }
  if (settings.role !== undefined) {
    element.setAttribute('role', settings.role);
  }
  if (settings.title !== undefined) {
    element.title = settings.title;
  }
  if (settings.text !== undefined) {
    element.textContent = settings.text;
  }
  if (settings.tab !== undefined) {
    element.tabIndex = settings.tab;
  }
  element.hidden = settings.hidden ?? false;
  for (const [key, value] of Object.entries(settings.aria ?? {})) {
    element.setAttribute(`aria-${key}`, String(value));
  }
  for (const [key, value] of Object.entries(settings.data ?? {})) {
    element.dataset[key] = value;
  }
  element.append(...children.filter((child) => child !== undefined && child !== false));
  return element;
}

export function button(label: string, press: () => void, look = 'button'): HTMLButtonElement {
  const made = el('button', { class: look, text: label });
  made.type = 'button';
  made.addEventListener('click', press);
  return made;
}

/** A field with its label above it. */
export function field(
  label: string,
  control: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement,
): HTMLLabelElement {
  return el('label', { class: 'field' }, el('span', { text: label }), control);
}

export function input(value: string, look = 'input'): HTMLInputElement {
  const made = el('input', { class: look });
  made.type = 'text';
  made.value = value;
  made.spellcheck = false;
  made.autocomplete = 'off';
  made.setAttribute('autocapitalize', 'off');
  return made;
}

export function area(value: string, rows: number): HTMLTextAreaElement {
  const made = el('textarea', { class: 'input area' });
  made.value = value;
  made.rows = rows;
  made.spellcheck = false;
  return made;
}

export function select(
  options: readonly (readonly [string, string])[],
  value: string,
): HTMLSelectElement {
  const made = el('select', { class: 'input' });
  for (const [key, label] of options) {
    const option = el('option', { text: label });
    option.value = key;
    made.append(option);
  }
  made.value = value;
  return made;
}

export function check(label: string, on: boolean): readonly [HTMLLabelElement, HTMLInputElement] {
  const box = el('input', { class: 'check' });
  box.type = 'checkbox';
  box.checked = on;
  return [el('label', { class: 'checked' }, box, el('span', { text: label })), box];
}

export function find(id: string): HTMLElement {
  const element = document.getElementById(id);
  if (element === null) {
    throw new Error(`the page has no ${id}`);
  }
  return element;
}

/** Names with values under each other. */
export function pairs(all: readonly (readonly [string, string])[]): HTMLElement {
  return el(
    'dl',
    { class: 'pairs' },
    ...all.flatMap(([name, value]) => [el('dt', { text: name }), el('dd', { text: value })]),
  );
}

/** A dialog that is gone when it closes, and gives the focus back. */
export function dialog(title: string, ...children: readonly Child[]): HTMLDialogElement {
  const heading = el('h2', { text: title });
  const made = el('dialog', { class: 'dialog' });
  const close = button('Close', () => made.close());
  made.append(
    el('header', { class: 'dialog-head' }, heading, close),
    el('div', { class: 'dialog-body' }, ...children),
  );
  made.setAttribute('aria-label', title);
  made.addEventListener('close', () => made.remove());
  document.body.append(made);
  made.showModal();
  return made;
}
