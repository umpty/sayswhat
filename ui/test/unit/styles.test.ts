import { expect, test } from 'vitest';

const files = {
  ...import.meta.glob<string>('../../src/**/*.{ts,css}', {
    eager: true,
    query: '?raw',
    import: 'default',
  }),
  ...import.meta.glob<string>('../../index.html', {
    eager: true,
    query: '?raw',
    import: 'default',
  }),
};

test('every class in the styles is used by the page', () => {
  const all = Object.entries(files);
  const styles = all.filter(([name]) => name.endsWith('.css')).map(([, text]) => text);
  const page = all.filter(([name]) => !name.endsWith('.css')).map(([, text]) => text);
  const classes = new Set(styles.join('\n').match(/(?<=\.)[a-z][a-z-]+(?=[^{};]*\{)/g));
  const made = [...classes].filter((name) => !/^(cell|ink|side)-/.test(name));
  const words = new Set(page.join('\n').match(/[a-z][a-z-]+/g));
  expect(classes.size).toBeGreaterThan(50);
  expect(made.filter((name) => !words.has(name))).toEqual([]);
});
