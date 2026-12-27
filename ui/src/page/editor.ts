import { calls, type Draft, type Exchange } from '../calls.ts';
import { readHeaders, writeHeaders } from '../headers.ts';
import { area, button, dialog, el, field, input } from './dom.ts';
import { attempt, notice } from './notice.ts';

/** Changes a request and sends it, or changes a message that is held and lets it go. */
export async function edit(row: Exchange, sent: (id: number) => void): Promise<void> {
  const draft = await attempt(() => calls.draft(row.id));
  if (draft === undefined) {
    return;
  }
  const held = row.state.is === 'held';
  const ofAnswer = held && row.state.side === 'answer';
  const method = input(draft.method, 'input short');
  const url = input(draft.url);
  const status = input(String(draft.status), 'input short');
  status.inputMode = 'numeric';
  const headers = area(writeHeaders(draft.headers), 8);
  const body = area(draft.body ?? '', 12);
  body.disabled = draft.body === undefined;
  const problem = el('p', { class: 'problem', role: 'alert' });
  const send = button(held ? 'Let go' : 'Send', () => void go(), 'button main');

  const made = dialog(
    ofAnswer ? 'Change the answer' : 'Change the request',
    ofAnswer
      ? field('Status', status)
      : el('div', { class: 'line' }, field('Method', method), field('Address', url)),
    field('Headers', headers),
    field(draft.body === undefined ? 'Body, stays as it is' : 'Body', body),
    problem,
    el('div', { class: 'group end' }, send),
  );
  made.classList.add('large');
  (ofAnswer ? status : url).focus();

  async function go(): Promise<void> {
    const read = readHeaders(headers.value);
    headers.setAttribute('aria-invalid', String(typeof read === 'string'));
    if (typeof read === 'string') {
      problem.textContent = `Not a header: ${read}`;
      headers.focus();
      return;
    }
    const changed: Draft = {
      method: method.value.trim(),
      url: url.value.trim(),
      status: Number(status.value),
      headers: read,
      body: draft?.body === undefined ? undefined : body.value,
      http2: draft?.http2 ?? false,
    };
    send.disabled = true;
    try {
      if (held) {
        await calls.change(row.id, changed);
      } else {
        sent(await calls.repeat(changed, row.id));
      }
      made.close();
    } catch (error) {
      problem.textContent = error instanceof Error ? error.message : 'Not sent';
    } finally {
      send.disabled = false;
    }
  }
}

export async function repeat(row: Exchange, sent: (id: number) => void): Promise<void> {
  const id = await attempt(async () => {
    const draft = await calls.draft(row.id);
    return calls.repeat(draft, row.id);
  });
  if (id !== undefined) {
    notice('Sent again');
    sent(id);
  }
}
