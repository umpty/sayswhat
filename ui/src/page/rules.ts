import { type ActionName, actions, inWords, labels, nameOf } from '../actions.ts';
import { type Action, calls, type Rule } from '../calls.ts';
import { readHeaders, writeHeaders } from '../headers.ts';
import { area, button, check, dialog, el, field, input, select } from './dom.ts';
import { attempt } from './notice.ts';

const sides = [
  ['request', 'Request'],
  ['answer', 'Answer'],
] as const;

type Form = { readonly parts: readonly HTMLElement[]; readonly read: () => Action };

function numberOf(field: HTMLInputElement): number {
  return Math.max(0, Math.round(Number(field.value) || 0));
}

function headersOf(field: HTMLTextAreaElement): readonly (readonly [string, string])[] {
  const read = readHeaders(field.value);
  if (typeof read === 'string') {
    throw new Error(`Not a header: ${read}`);
  }
  return read;
}

function sideOf(value: string): 'request' | 'answer' {
  return value === 'answer' ? 'answer' : 'request';
}

/** The fields of an action, and how they are read back. */
function form(name: ActionName, action: Action): Form {
  const short = (value: string) => {
    const made = input(value, 'input short');
    made.inputMode = 'numeric';
    return made;
  };
  switch (name) {
    case 'answer': {
      const { status = 200, headers = [], file, text } = action.answer ?? {};
      const code = short(String(status));
      const lines = area(writeHeaders(headers), 3);
      const path = input(file ?? '');
      const body = area(text ?? '', 6);
      const choose = button('Choose', () => {
        void attempt(calls.chooseFile).then((chosen) => {
          path.value = chosen ?? path.value;
          body.disabled = path.value !== '';
        });
      });
      path.addEventListener('input', () => {
        body.disabled = path.value !== '';
      });
      body.disabled = path.value !== '';
      return {
        parts: [
          field('Status', code),
          field('Headers', lines),
          el('div', { class: 'line' }, field('File', path), choose),
          field('Body', body),
        ],
        read: () => ({
          answer: {
            status: numberOf(code),
            headers: headersOf(lines),
            file: path.value.trim() === '' ? undefined : path.value.trim(),
            text: path.value.trim() === '' ? body.value : undefined,
          },
        }),
      };
    }
    case 'change': {
      const { side = 'answer', set = [], remove = [], status } = action.change ?? {};
      const which = select(sides, side);
      const code = short(status === undefined ? '' : String(status));
      const lines = area(writeHeaders(set), 3);
      const gone = input(remove.join(', '));
      return {
        parts: [
          field('Where', which),
          field('Status', code),
          field('Set headers', lines),
          field('Remove headers', gone),
        ],
        read: () => ({
          change: {
            side: sideOf(which.value),
            set: headersOf(lines),
            remove: gone.value
              .split(',')
              .map((word) => word.trim())
              .filter((word) => word !== ''),
            status: code.value.trim() === '' ? undefined : numberOf(code),
          },
        }),
      };
    }
    case 'hold': {
      const which = select(sides, action.hold?.side ?? 'request');
      return {
        parts: [field('Where', which)],
        read: () => ({ hold: { side: sideOf(which.value) } }),
      };
    }
    case 'slow': {
      const wait = short(String(action.slow?.wait_ms ?? 1000));
      const speed = short(String((action.slow?.bytes_per_second ?? 0) / 1000));
      return {
        parts: [field('Wait, in ms', wait), field('Speed, in kB/s', speed)],
        read: () => ({
          slow: { wait_ms: numberOf(wait), bytes_per_second: numberOf(speed) * 1000 },
        }),
      };
    }
    case 'send': {
      const to = input(action.send?.to ?? 'http://localhost:3000');
      const [keep, kept] = check('Keep the Host header', action.send?.keep_host ?? false);
      return {
        parts: [field('Server', to), keep],
        read: () => ({ send: { to: to.value.trim(), keep_host: kept.checked } }),
      };
    }
    default:
      return { parts: [], read: () => ({ block: {} }) };
  }
}

const fresh: Rule = { name: '', on: true, method: '', url: '', do: { hold: { side: 'request' } } };

/** The rules, with one of them open. `start` is a new one to begin with. */
export async function showRules(changed: () => void, start?: Rule): Promise<void> {
  const known = await attempt(calls.rules);
  if (known === undefined) {
    return;
  }
  let rules: readonly Rule[] = known;
  let removed: { readonly rule: Rule; readonly at: number } | undefined;
  const list = el('div', { class: 'rule-list' });
  const editor = el('div', { class: 'rule-editor' });
  const problem = el('p', { class: 'problem', role: 'alert' });

  const keep = async (next: readonly Rule[]): Promise<boolean> => {
    problem.textContent = '';
    try {
      await calls.setRules(next);
    } catch (error) {
      problem.textContent = error instanceof Error ? error.message : 'Not kept';
      return false;
    }
    rules = next;
    changed();
    drawList();
    return true;
  };

  const drawList = () => {
    const undo = removed;
    list.replaceChildren(
      ...rules.map((rule, at) => {
        const [label, box] = check(rule.name, rule.on);
        box.addEventListener('change', () => {
          void keep(
            rules.map((other, place) => (place === at ? { ...other, on: box.checked } : other)),
          );
        });
        return el(
          'div',
          { class: 'rule' },
          label,
          el('span', { class: 'rule-what', text: inWords(rule.do) }),
          el('span', { class: 'rule-url', text: rule.url }),
          button('Edit', () => open(rule, at)),
        );
      }),
      el('p', { class: 'nothing', text: 'No rules', hidden: rules.length > 0 }),
      el(
        'div',
        { class: 'group' },
        button('New rule', () => open(fresh, rules.length)),
        undo !== undefined &&
          button(`Put back ${undo.rule.name}`, () => {
            removed = undefined;
            void keep([...rules.slice(0, undo.at), undo.rule, ...rules.slice(undo.at)]);
          }),
      ),
    );
  };

  const open = (rule: Rule, at: number) => {
    problem.textContent = '';
    const name = input(rule.name);
    const method = input(rule.method, 'input short');
    const url = input(rule.url);
    const what = select(
      actions.map((action) => [action, labels[action]] as const),
      nameOf(rule.do),
    );
    const place = el('div', { class: 'rule-fields' });
    let current = form(nameOf(rule.do), rule.do);
    const draw = () => place.replaceChildren(...current.parts);
    what.addEventListener('change', () => {
      const chosen = actions.find((action) => action === what.value) ?? 'block';
      current = form(chosen, rule.do);
      draw();
    });
    draw();
    const save = async () => {
      try {
        const made: Rule = {
          name: name.value.trim(),
          on: rule.on,
          method: method.value.trim().toUpperCase(),
          url: url.value.trim(),
          do: current.read(),
        };
        if (await keep([...rules.slice(0, at), made, ...rules.slice(at + 1)])) {
          editor.replaceChildren();
        }
      } catch (error) {
        problem.textContent = error instanceof Error ? error.message : 'Not kept';
      }
    };
    editor.replaceChildren(
      field('Name', name),
      el('div', { class: 'line' }, field('Method', method), field('Address', url)),
      field('Do', what),
      place,
      el(
        'div',
        { class: 'group end' },
        at < rules.length &&
          button('Remove', () => {
            removed = { rule, at };
            editor.replaceChildren();
            void keep([...rules.slice(0, at), ...rules.slice(at + 1)]);
          }),
        button('Keep', () => void save(), 'button main'),
      ),
    );
    name.focus();
  };

  dialog('Rules', list, editor, problem).classList.add('large');
  drawList();
  if (start !== undefined) {
    open(start, rules.length);
  }
}
