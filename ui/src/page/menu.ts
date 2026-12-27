import { el, find } from './dom.ts';

export type Item = { readonly label: string; readonly press: () => void };

let open: { readonly menu: HTMLElement; readonly from: Element | null } | undefined;

function close(back: boolean): void {
  if (open === undefined) {
    return;
  }
  const { menu, from } = open;
  open = undefined;
  menu.remove();
  if (back && from instanceof HTMLElement) {
    from.focus();
  }
}

document.addEventListener('pointerdown', (event) => {
  if (event.target instanceof Node && !open?.menu.contains(event.target)) {
    close(false);
  }
});
window.addEventListener('blur', () => close(false));
window.addEventListener('resize', () => close(false));

/** Opens a menu at a place, or closes the one that is open. */
export function menu(items: readonly Item[], x: number, y: number): void {
  close(false);
  const made = el('div', { class: 'menu', role: 'menu' });
  const buttons = items.map(({ label, press }) => {
    const item = el('button', { class: 'menu-item', role: 'menuitem', text: label, tab: -1 });
    item.type = 'button';
    item.addEventListener('click', () => {
      close(true);
      press();
    });
    return item;
  });
  made.append(...buttons);
  made.addEventListener('keydown', (event) => {
    const at = buttons.findIndex((item) => item.matches(':focus'));
    const steps: Readonly<Record<string, number>> = {
      ArrowDown: (at + 1) % buttons.length,
      ArrowUp: (at - 1 + buttons.length) % buttons.length,
      Home: 0,
      End: buttons.length - 1,
    };
    const next = steps[event.key];
    if (next !== undefined) {
      event.preventDefault();
      buttons[next]?.focus();
    } else if (event.key === 'Escape' || event.key === 'Tab') {
      event.preventDefault();
      event.stopPropagation();
      close(true);
    }
  });
  open = { menu: made, from: document.activeElement };
  find('work').append(made);
  const box = made.getBoundingClientRect();
  made.style.left = `${Math.max(4, Math.min(x, innerWidth - box.width - 4))}px`;
  made.style.top = `${Math.max(4, Math.min(y, innerHeight - box.height - 4))}px`;
  buttons[0]?.focus();
}

/** Opens a menu under a button. */
export function menuUnder(from: HTMLElement, items: readonly Item[]): void {
  const box = from.getBoundingClientRect();
  menu(items, box.left, box.bottom + 4);
}
