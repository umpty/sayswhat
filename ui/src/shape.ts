/** Reads a value of unknown form, or throws with the place where it is wrong. */
export type Shape<T> = (value: unknown, place: string) => T;

class ShapeError extends Error {}

function wrong(place: string, wanted: string): never {
  throw new ShapeError(`${place} is not ${wanted}`);
}

export const text: Shape<string> = (value, place) =>
  typeof value === 'string' ? value : wrong(place, 'a text');

export const number: Shape<number> = (value, place) =>
  typeof value === 'number' ? value : wrong(place, 'a number');

export const flag: Shape<boolean> = (value, place) =>
  typeof value === 'boolean' ? value : wrong(place, 'yes or no');

export const nothing: Shape<undefined> = () => undefined;

export function list<T>(shape: Shape<T>): Shape<readonly T[]> {
  return (value, place) =>
    Array.isArray(value)
      ? value.map((item: unknown, at) => shape(item, `${place}[${at}]`))
      : wrong(place, 'a list');
}

export function optional<T>(shape: Shape<T>): Shape<T | undefined> {
  return (value, place) =>
    value === null || value === undefined ? undefined : shape(value, place);
}

export function pair<A, B>(first: Shape<A>, second: Shape<B>): Shape<readonly [A, B]> {
  return (value, place) =>
    Array.isArray(value) && value.length >= 2
      ? [first(value[0], `${place}[0]`), second(value[1], `${place}[1]`)]
      : wrong(place, 'a pair');
}

export function oneOf<const T extends string>(...words: readonly T[]): Shape<T> {
  return (value, place) =>
    words.find((word) => word === value) ?? wrong(place, `one of ${words.join(', ')}`);
}

type Fields = Readonly<Record<string, Shape<unknown>>>;
type Read<F extends Fields> = {
  readonly [K in keyof F]: F[K] extends Shape<infer T> ? T : never;
};

function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function record<F extends Fields>(fields: F): Shape<Read<F>>;
export function record(fields: Fields): Shape<Readonly<Record<string, unknown>>> {
  return (value, place) => {
    if (!isRecord(value)) {
      return wrong(place, 'an object');
    }
    const read = Object.entries(fields).map(([name, shape]) => [
      name,
      shape(value[name], `${place}.${name}`),
    ]);
    return Object.fromEntries(read);
  };
}
