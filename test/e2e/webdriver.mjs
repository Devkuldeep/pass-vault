// Minimal WebDriver client (no dependencies) for running checks in Firefox through
// geckodriver. Each session is its own Firefox with a fresh throwaway profile.
import { spawn, spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';

const ELEMENT = 'element-6066-11e4-a52e-4f735466cecf';
export const KEYS = { Enter: '', Escape: '', Tab: '' };

/** Returns a reason string when Firefox cannot be driven on this machine, or null when it can. */
export function firefoxUnavailable() {
  const bin = process.env.GECKODRIVER_BIN ?? 'geckodriver';
  const probe = spawnSync(bin, ['--version'], { stdio: 'ignore' });
  if (probe.error || probe.status !== 0) return 'geckodriver was not found. Install it, or set GECKODRIVER_BIN to its path.';
  return null;
}

export async function launchFirefox({ width = 1280, height = 800 } = {}) {
  // --allow-system-access is only used to look up the id of an installed test extension.
  const driver = spawn(process.env.GECKODRIVER_BIN ?? 'geckodriver', ['--port', '0', '--allow-system-access'], { stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  const base = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('geckodriver did not start: ' + log)), 20000);
    const onData = (chunk) => {
      log += chunk;
      const match = /Listening on (127\.0\.0\.1:\d+)/.exec(log);
      if (match) {
        clearTimeout(timer);
        resolve(`http://${match[1]}`);
      }
    };
    driver.stdout.on('data', onData);
    driver.stderr.on('data', onData);
    driver.on('error', reject);
  });

  async function call(method, url, body) {
    const res = await fetch(base + url, { method, headers: body === undefined ? {} : { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
    const json = await res.json();
    if (!res.ok) throw new Error(`webdriver ${method} ${url}: ${json.value?.error} ${json.value?.message}`);
    return json.value;
  }

  const args = ['-headless', `--width=${width}`, `--height=${height}`];
  const { sessionId } = await call('POST', '/session', {
    capabilities: { alwaysMatch: { browserName: 'firefox', 'moz:firefoxOptions': { args, prefs: { 'dom.events.asyncClipboard.readText': true, 'dom.events.testing.asyncClipboard': true } } } },
  });
  const s = (method, path, body) => call(method, `/session/${sessionId}${path}`, body);
  await s('POST', '/timeouts', { script: 30000, pageLoad: 30000 });

  const find = async (selector) => {
    const element = await s('POST', '/element', { using: 'css selector', value: selector });
    return element[ELEMENT];
  };

  // Collects what the Chrome driver gets from the console: script errors and CSP violations.
  const WATCH = `if (!window.__problems) { window.__problems = [];
    addEventListener('error', (e) => window.__problems.push('error: ' + (e.message || e.target?.src || e.target?.href || 'resource failed')), true);
    addEventListener('unhandledrejection', (e) => window.__problems.push('rejection: ' + e.reason));
    document.addEventListener('securitypolicyviolation', (e) => window.__problems.push('csp: ' + e.violatedDirective + ' ' + e.blockedURI)); }`;

  const page = {
    problems: [],
    async evaluate(expression) {
      const out = await s('POST', '/execute/async', {
        script: `const done = arguments[arguments.length - 1]; (async () => (${expression}))().then((v) => done({ v }), (e) => done({ e: String((e && e.stack) || e) }));`,
        args: [],
      });
      if (out.e) throw new Error('evaluate failed: ' + out.e + '\n  in: ' + expression.slice(0, 200));
      return out.v;
    },
    async harvest() {
      const found = await page.evaluate('(window.__problems ?? []).splice(0)').catch(() => []);
      page.problems.push(...found);
    },
    async goto(url) {
      await page.harvest();
      await s('POST', '/url', { url });
      await page.evaluate(`(() => { ${WATCH} })()`);
    },
    async reload() {
      await page.harvest();
      await s('POST', '/refresh', {});
      await page.evaluate(`(() => { ${WATCH} })()`);
    },
    async viewport(w, h) {
      // Sets the outer window. Headless Firefox has no chrome, so the page gets the same size.
      await s('POST', '/window/rect', { width: w, height: h });
    },
    async waitFor(expression, timeout = 8000, label = expression) {
      const start = Date.now();
      for (;;) {
        if (await page.evaluate(`Boolean(${expression})`)) return;
        if (Date.now() - start > timeout) throw new Error('timeout waiting for: ' + label);
        await new Promise((r) => setTimeout(r, 50));
      }
    },
    /** A real, trusted click: Firefox scrolls the element into view and checks that it can be clicked. */
    async click(selector) {
      await s('POST', `/element/${await find(selector)}/click`, {});
    },
    async fill(selector, text) {
      const id = await find(selector);
      await s('POST', `/element/${id}/clear`, {});
      if (text) await s('POST', `/element/${id}/value`, { text });
    },
    async press(key) {
      const value = KEYS[key] ?? key;
      await s('POST', '/actions', { actions: [{ type: 'key', id: 'keyboard', actions: [{ type: 'keyDown', value }, { type: 'keyUp', value }] }] });
    },
    async screenshot(file) {
      writeFileSync(file, Buffer.from(await s('GET', '/screenshot'), 'base64'));
    },
    /** Install an unpacked extension for this session and return its moz-extension:// origin. */
    async installExtension(dir, id) {
      await s('POST', '/moz/addon/install', { path: dir, temporary: true });
      await s('POST', '/moz/context', { context: 'chrome' });
      try {
        const host = await s('POST', '/execute/sync', { script: `return WebExtensionPolicy.getByID(arguments[0]).mozExtensionHostname;`, args: [id] });
        return `moz-extension://${host}`;
      } finally {
        await s('POST', '/moz/context', { context: 'content' });
      }
    },
    async close() {
      await s('DELETE', '', undefined).catch(() => {});
      driver.kill();
    },
  };
  return page;
}
