// SPDX-License-Identifier: FSL-1.1-ALv2
//
// Renders terminal output as a PNG in the style of docs/assets/cli-*.png:
// a dark window with a title, "$ command" lines in bold with a green
// prompt, and verdict words coloured.
//
//   node scripts/term-shot.mjs <transcript.txt> <out.png> "<window title>"
//
// The transcript is plain text; lines starting with "$ " are commands.
// Needs Playwright (as in server/ui/e2e).
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const req = createRequire(join(here, '../server/ui/e2e/package.json'));
const { chromium } = req('playwright');
const [input, out, title = ''] = process.argv.slice(2);
if (!input || !out) { console.error('usage: term-shot.mjs <transcript.txt> <out.png> [title]'); process.exit(2); }

const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const colour = { ok: '#5fd77f', broken: '#ff6b6b', high: '#ff6b6b', medium: '#f5b14c', critical: '#ff6b6b' };
const line = l => {
  if (l.startsWith('$ ')) return `<span class="p">$</span> <b>${esc(l.slice(2))}</b>`;
  const m = l.match(/^(ok|broken|high|medium|critical)(\s+)/);
  return m ? `<span style="color:${colour[m[1]]}">${m[1]}</span>${m[2]}${esc(l.slice(m[0].length))}` : esc(l);
};
const body = readFileSync(input, 'utf8').replace(/\s+$/, '').split('\n').map(line).join('\n');
const html = `<!doctype html><meta charset="utf-8"><style>
body{margin:0;background:transparent;font:16px/1.55 "DejaVu Sans Mono",Menlo,Consolas,monospace}
.w{display:inline-block;background:#0d1117;color:#e6edf3;border-radius:12px;overflow:hidden;min-width:860px}
.t{background:#161b22;color:#8b949e;padding:10px 16px;font:15px system-ui,sans-serif;display:flex;gap:8px;align-items:center}
.d{width:12px;height:12px;border-radius:50%;display:inline-block}
pre{margin:0;padding:20px 20px 24px;white-space:pre;font:inherit}.p{color:#5fd77f}b{color:#fff}
</style><div class="w"><div class="t"><span class="d" style="background:#ff5f57"></span><span class="d" style="background:#febc2e"></span><span class="d" style="background:#28c840"></span>&nbsp;&nbsp;${esc(title)}</div><pre>${body}</pre></div>`;
const browser = await chromium.launch();
const page = await browser.newPage({ deviceScaleFactor: 2, viewport: { width: 1600, height: 800 } });
await page.setContent(html);
await page.locator('.w').screenshot({ path: out, omitBackground: true });
await browser.close();
console.log('wrote ' + out);
