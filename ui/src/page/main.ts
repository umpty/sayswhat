import { ruleFor } from '../actions.ts';
import { calls, type Exchange, type Page, type Row, type Status } from '../calls.ts';
import { count } from '../format.ts';
import { calm } from '../latest.ts';
import { hasWord, toggleWord } from '../search.ts';
import { Detail } from './detail.ts';
import { button, el, find, input } from './dom.ts';
import { edit, repeat } from './editor.ts';
import { List } from './list.ts';
import { type Item, menu, menuUnder } from './menu.ts';
import { attempt, copy, notice } from './notice.ts';
import { showRules } from './rules.ts';
import { showSetup } from './setup.ts';

const pause = 150;
/** Between two looks while requests keep coming. The first one after a silence is shown at once. */
const steady = 400;
const silence = 1500;
const quick = [
  ['is:error', 'Errors'],
  ['type:json', 'JSON'],
  ['is:ws', 'WebSocket'],
  ['is:changed', 'Changed'],
  ['is:held', 'Held'],
] as const;

const work = find('work');
const foot = el('p', { class: 'foot-count', role: 'status' });
const trouble = el('p', { class: 'problem' });
const address = button('', () => void showSetup(refreshState), 'button quiet number');
const rulesButton = button('Rules', () => void showRules(refreshState));

const search = input('', 'input search');
search.type = 'search';
search.placeholder = 'Search';
search.setAttribute('aria-label', 'Search');
const wrong = el('p', { class: 'problem search-problem', role: 'alert' });

const chips = quick.map(([word, label]) => {
  const chip = button(label, () => setSearch(toggleWord(search.value, word)), 'choice');
  return { word, label, chip };
});

const empty = el(
  'div',
  { class: 'empty' },
  el('p', { class: 'empty-title', text: 'No requests' }),
  el(
    'div',
    { class: 'group' },
    button('Open browser', () => void attempt(calls.browser), 'button main'),
  ),
);

function choose(id: number | undefined): void {
  list.select(id);
  work.toggleAttribute('data-open', id !== undefined);
  void detail.show(id);
}

const list = new List(
  {
    choose,
    loaded: showCounts,
    menu: (row, x, y) => menu(itemsFor(row), x, y),
    enter: () => detail.focus(),
  },
  empty,
);

const detail = new Detail(find('detail'), {
  back: () => {
    choose(undefined);
    list.element.focus();
  },
  edit: (row) => void edit(row, choose),
  repeat: (row) => void repeat(row, choose),
  more: (row, from) => menuUnder(from, itemsFor(row)),
});

function setSearch(text: string): void {
  search.value = text;
  for (const { word, chip } of chips) {
    chip.setAttribute('aria-pressed', String(hasWord(text, word)));
  }
  void tryFilter(text);
}

/** A search that is not complete yet, such as `status:`, leaves the list as it is. */
async function tryFilter(text: string): Promise<void> {
  try {
    await calls.list(text, 'id', false, 0, 0);
    if (search.value === text) {
      wrong.textContent = '';
      search.setAttribute('aria-invalid', 'false');
      list.search(text);
    }
  } catch (error) {
    if (search.value === text) {
      wrong.textContent = error instanceof Error ? error.message : '';
      search.setAttribute('aria-invalid', 'true');
    }
  }
}

const showCount = calm((text: string) => {
  foot.textContent = text;
}, 1000);

function showCounts(page: Page): void {
  const { requests, dropped, problem } = page.counts;
  const all = `${count(requests)} ${requests === 1 ? 'request' : 'requests'}`;
  const parts = [page.found === requests ? all : `${count(page.found)} of ${all}`];
  if (page.searching > 0) {
    parts.push(`${count(page.searching)} to search`);
  }
  if (dropped > 0) {
    parts.push(`${count(dropped)} older forgotten`);
  }
  showCount(parts.join(', '));
  trouble.textContent = problem ?? '';
}

function showState(state: Status): void {
  const strangers = state.devices.filter(({ allowed }) => !allowed).length;
  const parts = [state.address];
  if (state.system_proxy) {
    parts.push('system proxy');
  }
  if (strangers > 0) {
    parts.push(`${strangers} waiting`);
  }
  address.textContent = parts.join(', ');
  address.setAttribute('aria-label', `Proxy ${state.address}, setup`);
  rulesButton.textContent = state.rules === 0 ? 'Rules' : `Rules ${state.rules}`;
  for (const { word, label, chip } of chips) {
    if (word === 'is:held') {
      chip.textContent = state.held.length === 0 ? label : `${label} ${state.held.length}`;
      chip.toggleAttribute('data-alert', state.held.length > 0);
    }
  }
}

function refreshState(): void {
  void attempt(calls.state).then((state) => state !== undefined && showState(state));
}

async function copyCurl(row: Row, secrets: boolean): Promise<void> {
  const made = await attempt(() => calls.curl(row.id, secrets));
  if (made === undefined) {
    return;
  }
  const lacks = made.lacks.length === 0 ? '' : `, without ${made.lacks.join(', ')}`;
  const hidden = made.hidden === 0 ? '' : `, ${made.hidden} hidden`;
  await copy(made.command, `Copied${hidden}${lacks}`);
}

function itemsFor(row: Row): readonly Item[] {
  const url = `${row.scheme}://${row.host}${row.path}`;
  const whole = (act: (row: Exchange) => void) => () =>
    void attempt(() => calls.exchange(row.id)).then((found) => found !== undefined && act(found));
  return [
    { label: 'Copy address', press: () => void copy(url, 'Address copied') },
    { label: 'Copy as curl, secrets hidden', press: () => void copyCurl(row, false) },
    { label: 'Copy as curl, with secrets', press: () => void copyCurl(row, true) },
    { label: 'Send again', press: whole((found) => void repeat(found, choose)) },
    { label: 'Change and send', press: whole((found) => void edit(found, choose)) },
    { label: 'New rule', press: () => void showRules(refreshState, ruleFor(row.method, url)) },
    { label: `Only ${row.host}`, press: () => setSearch(`host:${row.host.split(':')[0]}`) },
  ];
}

async function save(secrets: boolean): Promise<void> {
  const written = await attempt(() => calls.saveHar(list.filter, secrets));
  if (written !== undefined) {
    const parts = [`${count(written.requests)} saved`];
    parts.push(secrets ? 'with all secrets' : `${count(written.hidden)} secrets hidden`);
    if (written.left_out > 0) {
      parts.push(`${count(written.left_out)} bodies left out`);
    }
    if (written.cut > 0) {
      parts.push(`${count(written.cut)} bodies not whole`);
    }
    notice(parts.join(', '), secrets || written.left_out + written.cut > 0);
  }
}

async function openFile(): Promise<void> {
  const loaded = await attempt(calls.openHar);
  if (loaded !== undefined) {
    const lost = loaded.skipped === 0 ? '' : `, ${count(loaded.skipped)} could not be read`;
    notice(`${count(loaded.requests)} opened${lost}`, loaded.skipped > 0);
  }
}

async function clear(): Promise<void> {
  choose(undefined);
  await attempt(calls.clear);
  await list.refresh();
}

const file: HTMLButtonElement = button('File', () =>
  menuUnder(file, [
    { label: 'Open HAR', press: () => void openFile() },
    { label: 'Save HAR, secrets hidden', press: () => void save(false) },
    { label: 'Save HAR, with secrets', press: () => void save(true) },
  ]),
);
file.setAttribute('aria-haspopup', 'menu');

search.addEventListener('input', () => setSearch(search.value));
find('bar').append(
  el('div', { class: 'search-place' }, search, wrong),
  el(
    'div',
    { class: 'choices', role: 'group', aria: { label: 'Show only' } },
    ...chips.map(({ chip }) => chip),
  ),
  el(
    'div',
    { class: 'group' },
    button('Setup', () => void showSetup(refreshState)),
    rulesButton,
    file,
    button('Clear', () => void clear()),
  ),
);
find('list').append(list.element, empty);
find('foot').append(address, foot, trouble);

document.addEventListener('keydown', (event) => {
  const command = event.metaKey || event.ctrlKey;
  if (command && event.key === 'f') {
    event.preventDefault();
    search.select();
  } else if (command && event.key === 'k') {
    event.preventDefault();
    void clear();
  } else if (event.key === 'Escape' && document.querySelector('dialog[open], .menu') === null) {
    if (document.activeElement === search && search.value !== '') {
      setSearch('');
    } else if (detail.id !== undefined) {
      choose(undefined);
      list.element.focus();
    }
  }
});

function sleep(time: number): Promise<void> {
  return new Promise((done) => {
    setTimeout(done, time);
  });
}

/** Asks for news, and waits longer each time the program does not answer. */
async function follow(): Promise<void> {
  let revision = 0;
  let wait = pause;
  let last = Number.NEGATIVE_INFINITY;
  for (;;) {
    try {
      const counts = await calls.wait(revision);
      if (counts.revision !== revision) {
        revision = counts.revision;
        await list.refresh();
        detail.refresh();
        showState(await calls.state());
        const before = last;
        last = performance.now();
        if (last - before < silence) {
          await sleep(steady);
        }
      }
      wait = pause;
    } catch {
      trouble.textContent = 'The program does not answer';
      await sleep(wait);
      wait = Math.min(wait * 2, 5000);
    }
  }
}

setSearch('');
void list.refresh();
refreshState();
document.documentElement.dataset['ready'] = 'yes';
void follow();
