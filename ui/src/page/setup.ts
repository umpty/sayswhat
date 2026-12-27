import { calls, type Setup, type Status } from '../calls.ts';
import { area, button, check, dialog, el, field, input, pairs } from './dom.ts';
import { attempt, copy, notice } from './notice.ts';

const android = `<network-security-config>
  <debug-overrides>
    <trust-anchors>
      <certificates src="user" />
    </trust-anchors>
  </debug-overrides>
</network-security-config>`;

function wordsOf(text: string): readonly string[] {
  return text.split(/[\s,]+/).filter((word) => word !== '');
}

function section(title: string, ...children: readonly HTMLElement[]): HTMLElement {
  return el(
    'section',
    { class: 'setup', aria: { label: title } },
    el('h3', { text: title }),
    ...children,
  );
}

function value(text: string, done: string): HTMLElement {
  return el(
    'div',
    { class: 'line' },
    el('code', { class: 'value', text }),
    button('Copy', () => void copy(text, done)),
  );
}

/** How programs, browsers and devices reach the proxy, and what they trust. */
export async function showSetup(changed: () => void): Promise<void> {
  const first = await attempt(calls.state);
  if (first === undefined) {
    return;
  }
  const place = el('div', { class: 'setups' });
  const box = dialog('Setup', place);
  place.append(el('p', { class: 'note', text: 'Reading the certificates' }));

  const again = async () => {
    const [state, setup] = [await attempt(calls.state), await attempt(calls.setup)];
    if (state !== undefined && setup !== undefined && box.isConnected) {
      draw(state, setup);
    }
    changed();
  };

  /** Does something that can take a while, and draws what became of it. */
  const act = (task: () => Promise<unknown>, done?: string) => {
    void attempt(async () => {
      box.toggleAttribute('data-busy', true);
      await task();
      if (done !== undefined) {
        notice(done);
      }
    }).finally(() => {
      box.toggleAttribute('data-busy', false);
      void again();
    });
  };

  // These are made once, so that drawing the rest again takes nothing that a person types.
  const limits = input('');
  limits.placeholder = 'example.test, 127.0.0.1';
  const scope = hosts(first, changed);

  const draw = (state: Status, setup: Setup) => {
    const toggle = (label: string, on: boolean, change: (on: boolean) => Promise<unknown>) => {
      const [line, control] = check(label, on);
      control.addEventListener('change', () => act(() => change(control.checked)));
      return line;
    };
    place.replaceChildren(
      computer(state, setup, act, toggle),
      certificate(setup, act, limits),
      devices(state, setup, act, toggle),
      scope,
    );
  };
  await again();
}

type Act = (task: () => Promise<unknown>, done?: string) => void;
type Toggle = (
  label: string,
  on: boolean,
  change: (on: boolean) => Promise<unknown>,
) => HTMLElement;

function computer(state: Status, setup: Setup, act: Act, toggle: Toggle): HTMLElement {
  const proxy = `http://${state.address}`;
  const open = button('Open browser', () => act(calls.browser), 'button main');
  open.disabled = !setup.browser;
  return section(
    'This computer',
    el('div', { class: 'group' }, open),
    toggle('System proxy', setup.system, calls.system),
    value(state.address, 'Address copied'),
    value(`export http_proxy=${proxy} https_proxy=${proxy}`, 'Command copied'),
  );
}

function certificate(setup: Setup, act: Act, limits: HTMLInputElement): HTMLElement {
  const { card, trusted } = setup;
  return section(
    'Certificate',
    pairs([
      ['Trusted here', trusted ? 'Yes' : 'No'],
      ['Valid for', card.only.length === 0 ? 'Every host' : card.only.join(', ')],
      ['Valid until', card.expired ? `${card.until}, expired` : card.until],
      ['Name', card.name],
      ['SHA-256', card.fingerprint],
    ]),
    el(
      'div',
      { class: 'group' },
      trusted
        ? button('Stop trusting', () => act(calls.distrust, 'Not trusted any more'))
        : button('Trust', () => act(calls.trust, 'Trusted')),
      button('Save certificate', () => act(calls.saveCertificate)),
    ),
    el(
      'div',
      { class: 'line' },
      field('Only for these hosts', limits),
      button('New certificate', () =>
        act(() => calls.renew(wordsOf(limits.value)), 'New certificate'),
      ),
    ),
  );
}

function devices(state: Status, setup: Setup, act: Act, toggle: Toggle): HTMLElement {
  const { network } = setup;
  return section(
    'Phones and other devices',
    toggle('Listen on the network', network !== undefined, calls.network),
    ...(network === undefined
      ? []
      : [value(network, 'Address copied'), value(`http://${network}/`, 'Address copied')]),
    ...state.devices.map(({ address, allowed }) =>
      el(
        'div',
        { class: 'line' },
        el('code', { class: 'value', text: address }),
        button(allowed ? 'Turn away' : 'Let in', () => act(() => calls.allow(address, !allowed))),
      ),
    ),
    el(
      'div',
      { class: 'group' },
      button('Copy Android configuration', () => void copy(android, 'Configuration copied')),
    ),
  );
}

function hosts(state: Status, changed: () => void): HTMLElement {
  const only = area(state.scope.only.join('\n'), 2);
  const skip = area(state.scope.skip.join('\n'), 2);
  const keep = () =>
    void attempt(() => calls.setScope(wordsOf(only.value), wordsOf(skip.value))).then(changed);
  only.addEventListener('change', keep);
  skip.addEventListener('change', keep);
  return section('Hosts', field('Look only into', only), field('Never look into', skip));
}
