import * as shape from './shape.ts';

const side = shape.oneOf('request', 'answer');
export type Side = 'request' | 'answer';

const state = shape.record({
  is: shape.oneOf('active', 'held', 'done', 'failed'),
  side: shape.optional(side),
  why: shape.optional(shape.text),
});

const summary = {
  id: shape.number,
  started: shape.number,
  kind: shape.oneOf('http', 'websocket', 'tunnel'),
  source: shape.oneOf('client', 'repeat', 'file'),
  method: shape.text,
  scheme: shape.text,
  host: shape.text,
  path: shape.text,
  version: shape.text,
  status: shape.number,
  state,
  media: shape.text,
  sent: shape.number,
  size: shape.number,
  time: shape.number,
  changed: shape.flag,
};
const row = shape.record(summary);
export type Row = ReturnType<typeof row>;

const counts = shape.record({
  revision: shape.number,
  requests: shape.number,
  dropped: shape.number,
  problem: shape.optional(shape.text),
});

const page = shape.record({
  rows: shape.list(row),
  found: shape.number,
  searching: shape.number,
  counts,
});
export type Page = ReturnType<typeof page>;

const pairs = shape.list(shape.pair(shape.text, shape.text));
export type Pairs = ReturnType<typeof pairs>;

const message = shape.record({
  first: shape.text,
  fields: pairs,
  original: shape.optional(shape.record({ first: shape.text, fields: pairs })),
  trailers: pairs,
  cookies: pairs,
  size: shape.number,
  kept: shape.number,
  coding: shape.text,
});
export type Message = ReturnType<typeof message>;

const time = shape.optional(shape.number);
const exchange = shape.record({
  ...summary,
  url: shape.text,
  times: shape.record({
    resolve: time,
    connect: time,
    secure: time,
    sent: time,
    answered: time,
    done: time,
  }),
  tls: shape.optional(
    shape.record({
      version: shape.text,
      cipher: shape.text,
      subject: shape.text,
      issuer: shape.text,
      until: shape.text,
    }),
  ),
  server: shape.optional(shape.text),
  client: shape.optional(shape.text),
  rules: shape.list(shape.text),
  frames: shape.number,
  frames_dropped: shape.number,
  query: pairs,
  request: message,
  answer: message,
});
export type Exchange = ReturnType<typeof exchange>;

const part = shape.record({
  kind: shape.text,
  total: shape.number,
  from: shape.number,
  lines: shape.list(shape.text),
  bytes: shape.number,
  problem: shape.optional(shape.text),
});
export type Part = ReturnType<typeof part>;

const frames = shape.record({
  total: shape.number,
  frames: shape.list(
    shape.record({
      at: shape.number,
      sent: shape.flag,
      kind: shape.oneOf('text', 'binary', 'close', 'ping', 'pong'),
      time: shape.number,
      size: shape.number,
      start: shape.text,
    }),
  ),
});
export type Frames = ReturnType<typeof frames>;

const draft = shape.record({
  method: shape.text,
  url: shape.text,
  status: shape.number,
  headers: pairs,
  body: shape.optional(shape.text),
  http2: shape.flag,
});
export type Draft = ReturnType<typeof draft>;

const curl = shape.record({
  command: shape.text,
  hidden: shape.number,
  lacks: shape.list(shape.text),
});

const action = shape.record({
  answer: shape.optional(
    shape.record({
      status: shape.number,
      headers: pairs,
      file: shape.optional(shape.text),
      text: shape.optional(shape.text),
    }),
  ),
  block: shape.optional(shape.record({})),
  send: shape.optional(shape.record({ to: shape.text, keep_host: shape.flag })),
  change: shape.optional(
    shape.record({
      side,
      set: shape.optional(pairs),
      remove: shape.optional(shape.list(shape.text)),
      status: shape.optional(shape.number),
    }),
  ),
  slow: shape.optional(shape.record({ wait_ms: shape.number, bytes_per_second: shape.number })),
  hold: shape.optional(shape.record({ side })),
});
export type Action = Partial<ReturnType<typeof action>>;

const rule = shape.record({
  name: shape.text,
  on: shape.flag,
  method: (value: unknown, place: string) => (value === undefined ? '' : shape.text(value, place)),
  url: shape.text,
  do: action,
});
export type Rule = Omit<ReturnType<typeof rule>, 'do'> & { readonly do: Action };

const status = shape.record({
  version: shape.text,
  system: shape.text,
  address: shape.text,
  network: shape.optional(shape.text),
  devices: shape.list(shape.record({ address: shape.text, allowed: shape.flag })),
  counts,
  held: shape.list(shape.number),
  system_proxy: shape.flag,
  scope: shape.record({ only: shape.list(shape.text), skip: shape.list(shape.text) }),
  rules: shape.number,
});
export type Status = ReturnType<typeof status>;

const setup = shape.record({
  trusted: shape.flag,
  card: shape.record({
    name: shape.text,
    fingerprint: shape.text,
    until: shape.text,
    expired: shape.flag,
    only: shape.list(shape.text),
  }),
  system: shape.flag,
  browser: shape.flag,
  network: shape.optional(shape.text),
});
export type Setup = ReturnType<typeof setup>;

const written = shape.optional(
  shape.record({
    requests: shape.number,
    hidden: shape.number,
    left_out: shape.number,
    cut: shape.number,
  }),
);
const loaded = shape.optional(shape.record({ requests: shape.number, skipped: shape.number }));

export type Column = 'id' | 'method' | 'host' | 'path' | 'status' | 'type' | 'size' | 'time';
export type Form = 'readable' | 'plain' | 'bytes';

export type Place = {
  readonly id: number;
  readonly side: Side;
  readonly frame?: number;
  readonly form: Form;
};

/** What the program answered when it could not do something, in words for the reader. */
export class Refused extends Error {}

async function call<T>(name: string, question: unknown, read: shape.Shape<T>): Promise<T> {
  const answer = await fetch(`./call/${name}`, { method: 'POST', body: JSON.stringify(question) });
  if (!answer.ok) {
    throw new Refused(await answer.text());
  }
  return read(await answer.json(), name);
}

const none = {};

export const calls = {
  wait: (revision: number) => call('wait', { revision }, counts),
  state: () => call('state', none, status),
  list: (filter: string, column: Column, down: boolean, from: number, count: number) =>
    call('list', { filter, column, down, from, count }, page),
  exchange: (id: number) => call('exchange', { id }, exchange),
  body: (place: Place, from: number, count: number) =>
    call('body', { ...place, from, count }, part),
  find: (place: Place, text: string, from: number) =>
    call('find', { ...place, text, from }, shape.optional(shape.number)),
  frames: (id: number, from: number, count: number) => call('frames', { id, from, count }, frames),
  draft: (id: number) => call('draft', { id }, draft),
  repeat: (made: Draft, id?: number) => call('repeat', { id, draft: made }, shape.number),
  go: (id: number) => call('release', { do: 'go', id }, shape.nothing),
  drop: (id: number) => call('release', { do: 'drop', id }, shape.nothing),
  change: (id: number, made: Draft) =>
    call('release', { do: 'change', id, draft: made }, shape.nothing),
  curl: (id: number, secrets: boolean) => call('curl', { id, secrets }, curl),
  clear: () => call('clear', none, shape.nothing),
  rules: () => call('rules', none, shape.list(rule)),
  setRules: (rules: readonly Rule[]) => call('set_rules', { rules }, shape.nothing),
  setScope: (only: readonly string[], skip: readonly string[]) =>
    call('set_scope', { only, skip }, shape.nothing),
  saveHar: (filter: string, secrets: boolean) => call('save_har', { filter, secrets }, written),
  openHar: () => call('open_har', none, loaded),
  saveBody: (id: number, of: Side) => call('save_body', { id, side: of }, shape.nothing),
  setup: () => call('setup', none, setup),
  trust: () => call('trust', none, setup),
  distrust: () => call('distrust', none, setup),
  renew: (only: readonly string[]) => call('renew', { only }, setup),
  system: (on: boolean) => call('system', { on }, shape.nothing),
  network: (on: boolean) => call('network', { on }, shape.nothing),
  allow: (address: string, allowed: boolean) => call('allow', { address, allowed }, shape.nothing),
  browser: () => call('browser', none, shape.nothing),
  saveCertificate: () => call('save_certificate', none, shape.nothing),
  chooseFile: () => call('choose_file', none, shape.optional(shape.text)),
};

export function imageAddress(id: number, of: Side): string {
  return `./image/${id}/${of}`;
}
