/** Runs one task at a time, and forgets what was asked in between except the last. */
export function latest(task: () => Promise<void>): () => Promise<void> {
  let running: Promise<void> | undefined;
  let again = false;
  const run = async (): Promise<void> => {
    try {
      do {
        again = false;
        await task();
      } while (again);
    } finally {
      // In the same step as the last look at `again`, or a question in between would get lost.
      running = undefined;
    }
  };
  return () => {
    if (running === undefined) {
      running = run();
    } else {
      again = true;
    }
    return running;
  };
}
