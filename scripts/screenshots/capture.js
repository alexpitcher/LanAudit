// Photographs the real LanAudit in a browser terminal (ttyd and xterm.js), at 120x35 and twice the pixel density.
// Usage: node capture.js <lanaudit binary> <output folder> <interface> <picture>...
const { chromium } = require('playwright');
const { spawn } = require('child_process');
const fs = require('fs'), os = require('os'), path = require('path');
const [binary, out, iface, ...wanted] = process.argv.slice(2);
const prefix = (process.env.RUN_WITH || '').split(' ').filter(Boolean); // for example: ip netns exec somewhere
const COLS = 120, ROWS = 35, PORT = 7681;

// Each picture: arguments for LanAudit, keys to press, and the text that must be on screen before it is taken.
const pictures = {
  'interface-picker': { args: [], keys: [], expect: 'Select Network Interface' },
  // The default 1.5 second limit is shorter than the four pings, so raise it to 10 seconds in Settings first.
  'diagnostics': { args: ['--iface', iface], keys: ['Escape', 's', 't', 't', 't', 't', 'Escape', 'g', 'r'], expect: 'Last run:' },
  'lldp-neighbour': { args: ['--iface', iface], keys: ['Escape', 'l', 's'], expect: 'example-switch' },
  'serial-console': { args: ['--iface', iface], keys: ['Escape', 'o', 'f', { press: 'ArrowDown', until: '> /dev/ttyUSB0' }, 'p'], expect: 'Fingerprint: Aruba' },
};

(async () => {
  fs.mkdirSync(out, { recursive: true });
  const browser = await chromium.launch();
  for (const name of wanted) {
    const { args, keys, expect } = pictures[name];
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'lanaudit-')); // LanAudit's settings and logs stay out of the way
    const ttyd = spawn('ttyd', ['-W', '-i', '127.0.0.1', '-p', PORT, '-t', 'fontSize=15', '-t', 'disableLeaveAlert=true',
      '-t', 'disableResizeOverlay=true', '-t', 'rendererType=dom', '-t', 'cursorBlink=false', ...prefix, path.resolve(binary), ...args],
      { cwd: home, env: { ...process.env, HOME: home, TERM: 'xterm-256color', LC_ALL: 'en_US.UTF-8' }, stdio: 'ignore' });
    try {
      const page = await browser.newPage({ viewport: { width: 1200, height: 700 }, deviceScaleFactor: 2 });
      for (let i = 0; ; i++) {
        try { await page.goto(`http://127.0.0.1:${PORT}`); break; } catch (e) { if (i > 20) throw e; await page.waitForTimeout(250); }
      }
      await page.waitForFunction(() => window.term && window.term.cols > 20);
      // Grow or shrink the window until the terminal is exactly the size we want.
      for (let i = 0; i < 12; i++) {
        const t = await page.evaluate(() => {
          const s = document.querySelector('.xterm-screen').getBoundingClientRect();
          return { cols: term.cols, rows: term.rows, w: s.width / term.cols, h: s.height / term.rows };
        });
        if (t.cols === COLS && t.rows === ROWS) break;
        const v = page.viewportSize();
        await page.setViewportSize({ width: Math.round(v.width + (COLS - t.cols) * t.w), height: Math.round(v.height + (ROWS - t.rows) * t.h) });
        await page.waitForTimeout(400);
      }
      const text = () => page.evaluate(() => {
        const b = term.buffer.active;
        return Array.from({ length: term.rows }, (_, y) => b.getLine(b.viewportY + y)?.translateToString(true) ?? '').join('\n');
      });
      const shown = async (what, seconds) => {
        for (let i = 0; i < seconds * 4; i++) { if ((await text()).includes(what)) return; await page.waitForTimeout(250); }
        throw new Error(`${name}: "${what}" never appeared. The screen was:\n${await text()}`);
      };
      await shown(args.length ? '\u2550' : 'Select Network Interface', 15);
      await page.click('.xterm-screen');
      for (const key of keys) {
        await page.waitForTimeout(1500);
        if (typeof key === 'string') { await page.keyboard.press(key); continue; }
        for (let i = 0; i < 10 && !(await text()).includes(key.until); i++) { await page.keyboard.press(key.press); await page.waitForTimeout(300); }
      }
      await shown(expect, 60);
      await page.waitForTimeout(500);
      console.log(`--- ${name}\n${await text()}`);
      await page.screenshot({ path: path.join(out, `${name}.png`) });
      await page.close();
    } finally {
      ttyd.kill();
      await new Promise(r => ttyd.once('exit', r));
      fs.rmSync(home, { recursive: true, force: true });
    }
  }
  await browser.close();
})().catch(e => { console.error(e.message); process.exit(1); });
