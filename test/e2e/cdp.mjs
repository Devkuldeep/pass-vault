// Minimal Chrome DevTools Protocol driver (no dependencies) for end to end checks.
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import path from 'node:path';

const CANDIDATES = [
  'google-chrome',
  'google-chrome-stable',
  'chromium',
  'chromium-browser',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
];

/** Find a Chrome or Chromium binary. Set CHROME_BIN to choose one explicitly. */
export function findChrome() {
  const names = process.env.CHROME_BIN ? [process.env.CHROME_BIN] : CANDIDATES;
  for (const name of names) {
    const probe = spawnSync(name, ['--version'], { stdio: 'ignore' });
    if (!probe.error && probe.status === 0) return name;
  }
  throw new Error('Chrome was not found. Install Chrome or Chromium, or set CHROME_BIN to its path.');
}

/**
 * @param {{ scratch: string, width?: number, height?: number, extensions?: boolean }} options
 *   extensions: allow unpacked extensions to be loaded with browser.loadExtension().
 */
export async function launch({ scratch, width = 1280, height = 800, extensions = false }) {
  // A throwaway profile: the run never touches the user's real browser data.
  const profile = mkdtempSync(path.join(scratch, 'profile-'));
  const chrome = spawn(findChrome(), [
    '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run',
    '--no-default-browser-check', extensions ? '--enable-unsafe-extension-debugging' : '--disable-extensions', '--disable-gpu', '--hide-scrollbars',
    `--window-size=${width},${height}`, 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe'] });

  const wsUrl = await new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => reject(new Error('chrome did not start: ' + buf)), 20000);
    chrome.stderr.on('data', (d) => {
      buf += d;
      const m = /DevTools listening on (ws:\/\/\S+)/.exec(buf);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    });
  });

  const ws = new WebSocket(wsUrl);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  let nextId = 1;
  const pending = new Map();
  const listeners = [];
  ws.onmessage = (event) => {
    const msg = JSON.parse(event.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? reject(new Error(`${msg.error.message} ${msg.error.data ?? ''}`)) : resolve(msg.result);
    } else if (msg.method) {
      for (const fn of listeners) fn(msg);
    }
  };
  const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params, sessionId }));
  });

  /** Attach to an existing target, such as an extension's service worker. */
  async function attach(targetId) {
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    const cmd = (method, params) => send(method, params, sessionId);
    return {
      cmd,
      async evaluate(expression) {
        const { result, exceptionDetails } = await cmd('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
        if (exceptionDetails) throw new Error('evaluate failed: ' + (exceptionDetails.exception?.description ?? exceptionDetails.text));
        return result.value;
      },
    };
  }

  /**
   * @param {{ isolated?: boolean, preload?: string }} [options]
   *   isolated: open the page in its own browser context (separate storage, like another device).
   *   preload: script source to run in every new document before the page's own scripts.
   */
  async function newPage({ isolated = false, preload = '' } = {}) {
    const browserContextId = isolated ? (await send('Target.createBrowserContext')).browserContextId : undefined;
    const { targetId } = await send('Target.createTarget', { url: 'about:blank', browserContextId });
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    const problems = [];
    listeners.push((msg) => {
      if (msg.sessionId !== sessionId) return;
      if (msg.method === 'Runtime.exceptionThrown') problems.push('exception: ' + (msg.params.exceptionDetails.exception?.description ?? msg.params.exceptionDetails.text));
      if (msg.method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(msg.params.type)) {
        problems.push(`console.${msg.params.type}: ` + msg.params.args.map((a) => a.value ?? a.description ?? '').join(' '));
      }
      if (msg.method === 'Log.entryAdded' && ['error', 'warning'].includes(msg.params.entry.level)) problems.push(`log.${msg.params.entry.level}: ${msg.params.entry.text} ${msg.params.entry.url ?? ''}`);
    });
    const cmd = (method, params) => send(method, params, sessionId);
    await cmd('Page.enable'); await cmd('Runtime.enable'); await cmd('Log.enable'); await cmd('DOM.enable');
    if (preload) await cmd('Page.addScriptToEvaluateOnNewDocument', { source: preload });

    const page = {
      problems, cmd, targetId,
      async evaluate(expression) {
        const { result, exceptionDetails } = await cmd('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true });
        if (exceptionDetails) throw new Error('evaluate failed: ' + (exceptionDetails.exception?.description ?? exceptionDetails.text) + '\n  in: ' + expression.slice(0, 200));
        return result.value;
      },
      async goto(url) {
        const loaded = new Promise((resolve) => { const fn = (m) => { if (m.sessionId === sessionId && m.method === 'Page.loadEventFired') { listeners.splice(listeners.indexOf(fn), 1); resolve(); } }; listeners.push(fn); });
        await cmd('Page.navigate', { url });
        await loaded;
      },
      async reload() {
        const loaded = new Promise((resolve) => { const fn = (m) => { if (m.sessionId === sessionId && m.method === 'Page.loadEventFired') { listeners.splice(listeners.indexOf(fn), 1); resolve(); } }; listeners.push(fn); });
        await cmd('Page.reload', { ignoreCache: true });
        await loaded;
      },
      async viewport(w, h, mobile = false) {
        await cmd('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: mobile ? 2 : 1, mobile });
      },
      async waitFor(expression, timeout = 8000, label = expression) {
        const start = Date.now();
        for (;;) {
          if (await page.evaluate(`Boolean(${expression})`)) return;
          if (Date.now() - start > timeout) throw new Error('timeout waiting for: ' + label);
          await new Promise((r) => setTimeout(r, 50));
        }
      },
      /** Real mouse click at the centre of the first element matching the selector. */
      async click(selector) {
        const box = await page.evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return null; el.scrollIntoView({ block: 'center', inline: 'center' }); const r = el.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2, w: r.width, h: r.height }; })()`);
        if (!box) throw new Error('click: no element for ' + selector);
        if (!box.w || !box.h) throw new Error('click: element not visible ' + selector);
        await cmd('Input.dispatchMouseEvent', { type: 'mouseMoved', x: box.x, y: box.y });
        await cmd('Input.dispatchMouseEvent', { type: 'mousePressed', x: box.x, y: box.y, button: 'left', clickCount: 1 });
        await cmd('Input.dispatchMouseEvent', { type: 'mouseReleased', x: box.x, y: box.y, button: 'left', clickCount: 1 });
      },
      async clickAt(x, y) {
        await cmd('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 });
        await cmd('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 });
      },
      /** Focus a field, replace its contents, and type through the real input pipeline. */
      async fill(selector, text) {
        await page.evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.focus(); el.select?.(); })()`);
        await cmd('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Delete', code: 'Delete', windowsVirtualKeyCode: 46 });
        await cmd('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Delete', code: 'Delete', windowsVirtualKeyCode: 46 });
        if (text) await cmd('Input.insertText', { text });
      },
      async press(key, code = key, vk = 0) {
        await cmd('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode: vk, text: key === 'Enter' ? '\r' : key.length === 1 ? key : undefined });
        await cmd('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: vk });
      },
      async screenshot(file) {
        const { data } = await cmd('Page.captureScreenshot', { format: 'png' });
        writeFileSync(file, Buffer.from(data, 'base64'));
      },
      async setFiles(selector, files) {
        const { root } = await cmd('DOM.getDocument', {});
        const { nodeId } = await cmd('DOM.querySelector', { nodeId: root.nodeId, selector });
        await cmd('DOM.setFileInputFiles', { nodeId, files });
      },
      close: () => send('Target.closeTarget', { targetId }),
    };
    return page;
  }

  return {
    send, newPage, attach,
    /** Load an unpacked extension and return its id. Needs launch({ extensions: true }). */
    async loadExtension(dir) {
      return (await send('Extensions.loadUnpacked', { path: dir })).id;
    },
    async targets() {
      return (await send('Target.getTargets')).targetInfos;
    },
    async close() {
      try { await send('Browser.close'); } catch {}
      chrome.kill();
      await new Promise((r) => setTimeout(r, 300));
      try { rmSync(profile, { recursive: true, force: true }); } catch {}
    },
  };
}
