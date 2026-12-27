import { Refused } from '../calls.ts';
import { button, el } from './dom.ts';

const stay = 6000;
const place = el('div', { class: 'notices', role: 'status' });

/** Says something for a moment, or until it is closed when it is a problem. */
export function notice(text: string, problem = false): void {
  if (!place.isConnected) {
    document.body.append(place);
  }
  const line = el('p', { class: problem ? 'notice problem' : 'notice' }, el('span', { text }));
  const close = button('Close', () => line.remove(), 'button quiet');
  close.setAttribute('aria-label', 'Close message');
  line.append(close);
  place.replaceChildren(line);
  // A dialog covers everything that is not in it.
  (document.querySelector('dialog[open]') ?? document.body).append(place);
  if (!problem) {
    setTimeout(() => line.remove(), stay);
  }
}

/** Does something, and says why when it does not work. */
export async function attempt<T>(task: () => Promise<T>): Promise<T | undefined> {
  try {
    return await task();
  } catch (error) {
    notice(error instanceof Refused ? error.message : 'The program does not answer', true);
    return undefined;
  }
}

export async function copy(text: string, done: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    notice(done);
  } catch {
    // Some web views allow this only to a selection.
    const holder = el('textarea', { class: 'unseen' });
    holder.value = text;
    (document.querySelector('dialog[open]') ?? document.body).append(holder);
    holder.select();
    const worked = document.execCommand('copy');
    holder.remove();
    notice(worked ? done : 'Could not copy', !worked);
  }
}
