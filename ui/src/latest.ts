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

/** Runs a task now, or as soon as `time` has passed since the last run. The last question counts. */
export function calm<T>(task: (value: T) => void, time: number): (value: T) => void {
  let next: { readonly value: T } | undefined;
  let resting = false;
  const run = (value: T): void => {
    resting = true;
    task(value);
    setTimeout(() => {
      resting = false;
      const waiting = next;
      next = undefined;
      if (waiting !== undefined) {
        run(waiting.value);
      }
    }, time);
  };
  return (value) => {
    if (resting) {
      next = { value };
    } else {
      run(value);
    }
  };
}
