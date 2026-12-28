import { afterEach, expect, test, vi } from 'vitest';
import { calls, imageAddress, Refused } from '../../src/calls.ts';
import { calm, latest } from '../../src/latest.ts';
import * as shape from '../../src/shape.ts';

afterEach(() => vi.unstubAllGlobals());

function answer(body: unknown, status = 200) {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  const asked = vi.fn(async (..._: [string, RequestInit]) => new Response(text, { status }));
  vi.stubGlobal('fetch', asked);
  return asked;
}

test('asks by name and reads the answer', async () => {
  const asked = answer(7);
  const draft = { method: 'GET', url: 'x', status: 0, headers: [], body: undefined, http2: false };
  expect(await calls.repeat(draft, 3)).toBe(7);
  const [address, { method, body }] = asked.mock.calls[0] ?? ['', {}];
  expect([address, method, JSON.parse(String(body))]).toMatchObject([
    './call/repeat',
    'POST',
    { id: 3 },
  ]);
  expect(imageAddress(3, 'answer')).toBe('./image/3/answer');
});

test('every call gives its question', async () => {
  const asked = answer(null);
  const place = { id: 1, side: 'request', form: 'plain' } as const;
  const draft = { method: '', url: '', status: 0, headers: [], body: '', http2: false };
  const all = [
    calls.wait(1),
    calls.state(),
    calls.list('', 'id', false, 0, 1),
    calls.exchange(1),
    calls.body(place, 0, 1),
    calls.find(place, 'x', 0),
    calls.frames(1, 0, 1),
    calls.draft(1),
    calls.go(1),
    calls.drop(1),
    calls.change(1, draft),
    calls.curl(1, false),
    calls.clear(),
    calls.rules(),
    calls.setRules([]),
    calls.setScope([], []),
    calls.saveHar('', false),
    calls.openHar(),
    calls.saveBody(1, 'request'),
    calls.setup(),
    calls.trust(),
    calls.distrust(),
    calls.renew([]),
    calls.system(true),
    calls.network(true),
    calls.allow('', true),
    calls.browser(),
    calls.saveCertificate(),
    calls.chooseFile(),
  ];
  await Promise.allSettled(all);
  expect(asked).toHaveBeenCalledTimes(all.length);
});

test('says what the program refused, and does not trust its answers', async () => {
  answer('no such thing', 400);
  await expect(calls.state()).rejects.toEqual(new Refused('no such thing'));
  answer({ requests: 'many' });
  await expect(calls.wait(0)).rejects.toThrow('wait.revision is not a number');
});

test('a rule without a method is for all of them', async () => {
  answer([{ name: 'a', on: true, url: '*', do: { block: {} } }]);
  expect(await calls.rules()).toMatchObject([{ method: '', do: { block: {} } }]);
});

test('reads every form of value', () => {
  const all = shape.record({
    words: shape.list(shape.text),
    pair: shape.pair(shape.text, shape.number),
    one: shape.oneOf('a', 'b'),
    maybe: shape.optional(shape.flag),
  });
  const good = { words: ['x'], pair: ['a', 1, 'more'], one: 'b', maybe: null };
  expect(all(good, 'it')).toEqual({ words: ['x'], pair: ['a', 1], one: 'b', maybe: undefined });
  for (const [change, place] of [
    [{ words: 'x' }, 'it.words is not a list'],
    [{ words: [1] }, 'it.words[0] is not a text'],
    [{ pair: ['a'] }, 'it.pair is not a pair'],
    [{ one: 'c' }, 'it.one is not one of a, b'],
    [{ maybe: 1 }, 'it.maybe is not yes or no'],
  ] as const) {
    expect(() => all({ ...good, ...change }, 'it')).toThrow(place);
  }
  expect(() => all([], 'it')).toThrow('it is not an object');
});

test('runs the last of what was asked in between', async () => {
  let runs = 0;
  const task = latest(async () => {
    runs += 1;
    await Promise.resolve();
  });
  await Promise.all([task(), task(), task()]);
  expect(runs).toBe(2);
  await task();
  expect(runs).toBe(3);
});

test('loses nothing that is asked right at the end', async () => {
  let runs = 0;
  let last: Promise<void> | undefined;
  const task = latest(async () => {
    runs += 1;
    if (runs === 1) {
      // Runs after the task has ended and before anybody who waits for it goes on.
      queueMicrotask(() =>
        queueMicrotask(() =>
          queueMicrotask(() => {
            last = task();
          }),
        ),
      );
    }
  });
  await task();
  await Promise.resolve();
  await last;
  expect(runs).toBe(2);
});

test('shows at most one value in a while, and always the last', () => {
  vi.useFakeTimers();
  const shown: number[] = [];
  const show = calm((value: number) => shown.push(value), 1000);
  for (let at = 0; at < 25; at += 1) {
    show(at);
    vi.advanceTimersByTime(100);
  }
  expect(shown).toEqual([0, 9, 19]);
  vi.advanceTimersByTime(5000);
  expect(shown).toEqual([0, 9, 19, 24]);
  show(30);
  expect(shown).toEqual([0, 9, 19, 24, 30]);
  vi.useRealTimers();
});
