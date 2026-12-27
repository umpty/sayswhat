/** Whether a word such as `is:error` stands in the search. */
export function hasWord(search: string, word: string): boolean {
  return search.split(/\s+/).includes(word);
}

/** Puts a word in the search, or takes it out. */
export function toggleWord(search: string, word: string): string {
  const words = search.split(/\s+/).filter((other) => other !== '');
  const without = words.filter((other) => other !== word);
  return (without.length === words.length ? [...words, word] : without).join(' ');
}
