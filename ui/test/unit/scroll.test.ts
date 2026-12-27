import { expect, test } from 'vitest';
import { asked, reveal, visible } from '../../src/scroll.ts';

test('draws what is seen and a little more', () => {
  expect(visible(0, 20, 0, 400)).toEqual({ first: 0, count: 0, top: 0, height: 0 });
  expect(visible(5, 20, 0, 400)).toEqual({ first: 0, count: 5, top: 0, height: 100 });
  const middle = visible(1000, 20, 2000, 400);
  expect(middle.first).toBeLessThan(100);
  expect(middle.first + middle.count).toBeGreaterThan(120);
  expect(middle.top).toBe(middle.first * 20);
});

test('reaches both ends of a list that is too tall for a browser', () => {
  const total = 10_000_000;
  const { height } = visible(total, 20, 0, 400);
  expect(height).toBe(8_000_000);
  expect(visible(total, 20, 0, 400).first).toBe(0);
  const end = visible(total, 20, height - 400, 400);
  expect(end.first + end.count).toBe(total);
  for (const at of [0, 1, 4_999_999, total - 1]) {
    const scrolled = reveal(at, total, 20, 0, 400);
    const { first, count } = visible(total, 20, scrolled, 400);
    expect(at).toBeGreaterThanOrEqual(first);
    expect(at).toBeLessThan(first + count);
    expect(reveal(at, total, 20, scrolled, 400)).toBeCloseTo(scrolled);
  }
});

test('scrolls only when a line is not seen', () => {
  expect(reveal(3, 100, 20, 0, 400)).toBe(0);
  expect(reveal(3, 100, 20, 100, 400)).toBe(60);
  expect(reveal(50, 100, 20, 0, 400)).toBe(620);
});

test('asks for more than fits', () => {
  expect(asked(20, 400)).toBeGreaterThan(20);
  expect(asked(20, 0)).toBeGreaterThan(0);
});
