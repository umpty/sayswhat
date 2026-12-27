import type { Action, Rule } from './calls.ts';

export const actions = ['answer', 'change', 'hold', 'slow', 'send', 'block'] as const;
export type ActionName = (typeof actions)[number];

export const labels: Readonly<Record<ActionName, string>> = {
  answer: 'Answer itself',
  change: 'Change',
  hold: 'Hold',
  slow: 'Slow down',
  send: 'Send elsewhere',
  block: 'Block',
};

export function nameOf(action: Action): ActionName {
  return actions.find((name) => action[name] !== undefined) ?? 'block';
}

/** What a rule does, in a few words for a list. */
export function inWords(action: Action): string {
  const { answer, change, hold, slow, send } = action;
  if (answer !== undefined) {
    return `Answer ${answer.status}`;
  }
  if (change !== undefined) {
    return `Change the ${change.side}`;
  }
  if (hold !== undefined) {
    return `Hold the ${hold.side}`;
  }
  if (slow !== undefined) {
    const parts = [
      ...(slow.wait_ms > 0 ? [`${slow.wait_ms} ms`] : []),
      ...(slow.bytes_per_second > 0 ? [`${Math.round(slow.bytes_per_second / 1000)} kB/s`] : []),
    ];
    return `Slow, ${parts.join(', ')}`;
  }
  return send === undefined ? 'Block' : `To ${send.to}`;
}

/** A rule for one address, without its query. */
export function ruleFor(method: string, url: string): Rule {
  const [address = url] = url.split('?');
  return {
    name: address.replace(/^[a-z]+:\/\//, ''),
    on: true,
    method,
    url: url === address ? address : `${address}*`,
    do: { answer: { status: 200, headers: [], file: undefined, text: '' } },
  };
}
