import { type ChildProcess, spawn } from 'node:child_process';
import { once } from 'node:events';
import { request } from 'node:http';
import { createConnection } from 'node:net';
import { createInterface } from 'node:readline';
import { AxeBuilder } from '@axe-core/playwright';
import { test as base, expect, type Page } from '@playwright/test';

const program = process.env['PAGE'] ?? '../target/debug/examples/page';

/** The real core with a server of its own, and a way to ask that server through the proxy. */
export class Core {
  readonly page: string;
  readonly #process: ChildProcess;
  readonly #proxy: URL;
  readonly origin: string;

  private constructor(process: ChildProcess, page: string, proxy: string, origin: string) {
    this.#process = process;
    this.page = `http://${page}/`;
    this.#proxy = new URL(`http://${proxy}`);
    this.origin = `http://${origin}`;
  }

  static async start(): Promise<Core> {
    const child = spawn(program, ['dist'], { stdio: ['ignore', 'pipe', 'inherit'] });
    for await (const line of createInterface({ input: child.stdout })) {
      const [page = '', proxy = '', origin = ''] = line.split(' ');
      return new Core(child, page, proxy, origin);
    }
    throw new Error('the core did not start');
  }

  async stop(): Promise<void> {
    this.#process.kill();
    await once(this.#process, 'exit');
  }

  /** Asks the server for a path, through the proxy. */
  ask(path: string, method = 'GET', headers = {}, body = ''): Promise<string> {
    return new Promise((done, fail) => {
      const { hostname, port } = this.#proxy;
      const sent = request(
        { hostname, port, method, path: `${this.origin}${path}`, headers, agent: false },
        (answer) => {
          let text = '';
          answer.setEncoding('utf8');
          answer.on('data', (part) => {
            text += part;
          });
          answer.on('end', () => done(text));
          answer.on('error', fail);
        },
      );
      sent.on('error', fail);
      sent.end(body);
    });
  }

  /** Opens a WebSocket through the proxy, and answers how to end it. */
  async socket(): Promise<() => void> {
    const socket = createConnection({ host: this.#proxy.hostname, port: Number(this.#proxy.port) });
    socket.write(
      `GET ${this.origin}/socket HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n`,
    );
    await once(socket, 'data');
    return () => socket.destroy();
  }
}

/** A test of the page with the real core. It fails when the page logs an error or asks another origin. */
export const test = base.extend<{ core: Core }>({
  core: async ({ browserName: _ }, use) => {
    const core = await Core.start();
    await use(core);
    await core.stop();
  },
  baseURL: async ({ core }, use) => use(core.page),
  page: async ({ page, core }, use) => {
    const problems: string[] = [];
    page.on('request', (asked) => {
      if (!asked.url().startsWith(core.page)) {
        problems.push(`request to ${asked.url()}`);
      }
    });
    page.on('console', (message) => {
      const refused = message.text().includes('status of 400');
      if ((message.type() === 'error' || message.type() === 'warning') && !refused) {
        problems.push(message.text());
      }
    });
    page.on('pageerror', (error) => problems.push(error.message));
    await page.goto('');
    await use(page);
    expect(problems).toEqual([]);
  },
});

/** Checks what is on the page now with axe, in light and in dark. */
export async function expectAccessible(page: Page): Promise<void> {
  for (const colorScheme of ['light', 'dark'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).setLegacyMode().analyze();
    const found = violations.map(({ id, nodes }) => `${id}: ${nodes.map((node) => node.html)}`);
    expect(found, colorScheme).toEqual([]);
  }
}

/** Checks that nothing sticks out at the narrowest width that is supported. */
export async function expectFits(page: Page): Promise<void> {
  const before = page.viewportSize() ?? { width: 1280, height: 720 };
  await page.setViewportSize({ width: 320, height: 640 });
  const width = await page.evaluate(() =>
    Math.max(
      ...[...document.querySelectorAll('body, .bar, .detail-head, dialog')].map(
        (box) => box.scrollWidth,
      ),
    ),
  );
  expect(width).toBeLessThanOrEqual(320);
  await page.setViewportSize(before);
}

export { expect };
