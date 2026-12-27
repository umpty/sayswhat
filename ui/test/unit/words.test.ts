import { expect, test } from 'vitest';
import { actions, inWords, nameOf, ruleFor } from '../../src/actions.ts';
import { clock, count, duration, media, size, tone } from '../../src/format.ts';
import { readHeaders, writeHeaders } from '../../src/headers.ts';
import { paint } from '../../src/paint.ts';
import { hasWord, toggleWord } from '../../src/search.ts';

test('writes sizes and times', () => {
  expect([0, 999, 1000, 999_949, 999_950, 5e9, 5e15].map(size)).toEqual([
    '0 B',
    '999 B',
    '1.0 kB',
    '999.9 kB',
    '1.0 MB',
    '5.0 GB',
    '5000.0 TB',
  ]);
  expect([0.04, 9.94, 10, 999.4, 1500, 61_000].map(duration)).toEqual([
    '0.0 ms',
    '9.9 ms',
    '10 ms',
    '999 ms',
    '1.5 s',
    '1 min 1 s',
  ]);
  expect(clock(new Date(2026, 0, 2, 3, 4, 5, 6).getTime())).toBe('03:04:05.006');
  expect(count(1234567)).toBe('1,234,567');
});

test('shortens types', () => {
  const types = [
    'application/problem+json',
    'text/html',
    'application/x-www-form',
    'text/javascript',
    '',
  ];
  expect(types.map(media)).toEqual(['json', 'html', 'www-form', 'js', '']);
});

test('gives a status its tone', () => {
  expect([tone(200, 'done'), tone(301, 'done'), tone(404, 'done'), tone(500, 'done')]).toEqual([
    'plain',
    'info',
    'warning',
    'danger',
  ]);
  expect([tone(200, 'failed'), tone(0, 'held'), tone(0, 'active')]).toEqual([
    'danger',
    'warning',
    'plain',
  ]);
});

test('puts words in the search and takes them out', () => {
  expect(toggleWord('api', 'is:error')).toBe('api is:error');
  expect(toggleWord('api  is:error x', 'is:error')).toBe('api x');
  expect(hasWord('api is:error', 'is:error')).toBe(true);
  expect(hasWord('api -is:error', 'is:error')).toBe(false);
});

test('reads the headers that it wrote', () => {
  const pairs = [
    [':path', '/a:b'],
    ['X-Empty', ''],
    ['A', 'b: c'],
  ] as const;
  expect(readHeaders(writeHeaders(pairs))).toEqual(pairs);
  expect(readHeaders('\r\nA:b\n\n')).toEqual([['A', 'b']]);
  expect(readHeaders('A: b\nnothing')).toBe('nothing');
  expect(readHeaders(': b')).toBe(': b');
});

test('colors a line without changing it', () => {
  const lines: [string, string][] = [
    ['json', '  "a\\"b": "c: 1", -1.50e+3 true null'],
    ['json', '"never closed'],
    ['form', 'name: a: b'],
    ['grpc', '  12: "text"'],
    ['protobuf', '3 {'],
    ['text', 'plain'],
    ['json', ''],
  ];
  for (const [kind, line] of lines) {
    expect(
      paint(kind, line)
        .map(({ text }) => text)
        .join(''),
    ).toBe(line);
  }
  expect(paint('json', '"a": 1').map(({ ink }) => ink)).toEqual(['name', 'plain', 'number']);
  expect(paint('grpc', '  12: "x"').map(({ ink }) => ink)).toEqual([
    'plain',
    'name',
    'plain',
    'text',
  ]);
});

test('says in a few words what a rule does', () => {
  const all = [
    { answer: { status: 201, headers: [], file: undefined, text: '' } },
    { change: { side: 'answer', set: [], remove: [], status: 500 } },
    { hold: { side: 'request' } },
    { slow: { wait_ms: 5, bytes_per_second: 2000 } },
    { send: { to: 'http://a.test', keep_host: false } },
    { block: {} },
  ] as const;
  expect(all.map(inWords)).toEqual([
    'Answer 201',
    'Change the answer',
    'Hold the request',
    'Slow, 5 ms, 2 kB/s',
    'To http://a.test',
    'Block',
  ]);
  expect(new Set(all.map(nameOf))).toEqual(new Set(actions));
  expect(nameOf({})).toBe('block');
});

test('makes a rule for an address', () => {
  expect(ruleFor('GET', 'https://a.test/x?y=1')).toMatchObject({
    name: 'a.test/x',
    url: 'https://a.test/x*',
  });
  expect(ruleFor('GET', 'https://a.test/x').url).toBe('https://a.test/x');
});
