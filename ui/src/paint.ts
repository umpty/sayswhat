type Ink = 'plain' | 'name' | 'text' | 'number' | 'word';
export type Stroke = { readonly ink: Ink; readonly text: string };

const json =
  /(?<name>"(?:[^"\\]|\\.)*")(?=\s*:)|(?<text>"(?:[^"\\]|\\.)*"?)|(?<number>-?\d[\d.eE+-]*)|(?<word>\b(?:true|false|null)\b)/g;
const pair = /^(?<name>[^:]*)(?=:)/g;
const field = /^\s*(?<name>\d+)(?=:| \{)|(?<text>"(?:[^"\\]|\\.)*"$)/g;

const patterns: Readonly<Record<string, RegExp>> = {
  json,
  form: pair,
  parts: pair,
  protobuf: field,
  grpc: field,
};

function inkOf(groups: Readonly<Record<string, string | undefined>>): Ink {
  const inks: readonly Ink[] = ['name', 'text', 'number', 'word'];
  return inks.find((ink) => groups[ink] !== undefined) ?? 'plain';
}

/** Cuts a line in parts with their color. Together the parts are the line. */
export function paint(kind: string, line: string): readonly Stroke[] {
  const pattern = patterns[kind];
  if (pattern === undefined) {
    return [{ ink: 'plain', text: line }];
  }
  const strokes: Stroke[] = [];
  let done = 0;
  for (const found of line.matchAll(pattern)) {
    const ink = inkOf(found.groups ?? {});
    const text = found.groups?.[ink] ?? '';
    const at = found.index + found[0].indexOf(text);
    if (at > done) {
      strokes.push({ ink: 'plain', text: line.slice(done, at) });
    }
    strokes.push({ ink, text });
    done = at + text.length;
  }
  if (done < line.length || strokes.length === 0) {
    strokes.push({ ink: 'plain', text: line.slice(done) });
  }
  return strokes;
}
