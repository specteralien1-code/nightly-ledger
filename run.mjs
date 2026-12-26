// Nightly reader. Opens a list of pages with a browser, keeps the newest entries of the last 26 h and their text, and writes one locked file.
// Everything about the source (address, session, lists) comes from the CONF / SESSION secrets; nothing of it is written to the log.
// Read only: nothing is posted or sent. Stops at the first block, challenge or signed-out page (nothing is tried to get around it).
import crypto from 'node:crypto';
import fs from 'node:fs';
const K = crypto.createHash('sha256').update(String(process.env.LOCK_KEY || '')).digest();
const lock = (o) => { const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', K, iv); const x = Buffer.concat([c.update(JSON.stringify(o), 'utf8'), c.final()]); return Buffer.concat([iv, c.getAuthTag(), x]).toString('base64'); };
let C = {}; try { C = JSON.parse(process.env.CONF || '{}'); } catch (e) { C = {}; }
const subs = (Array.isArray(C.lists) ? C.lists : []).map(s => String(s).trim()).filter(s => /^[A-Za-z0-9_]{2,30}$/.test(s)).slice(0, 60);
const WINDOW_H = 26, t0 = Date.now(), cut = t0 / 1000 - WINDOW_H * 3600;
const lists = {}, texts = {}; let fatal = null, stop = null, pauses = 0;
const sleep = (ms) => new Promise(r => setTimeout(r, ms));
const hide = s => String(s || '').replace(/https?:\/\/\S+/g, '<url>').replace(/[A-Za-z0-9_-]{25,}/g, '<hidden>');
const check = (text) => /blocked by network security/i.test(text) ? 'blocked' : /prove your humanity|verify you are human/i.test(text) ? 'challenge' : null;
const dec = s => String(s || '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&#x27;/g, "'").replace(/&#x2F;/g, '/');
const save = () => {
  const feed = {};
  for (const sub of subs) { const l = lists[sub]; if (!l || !l.ok) continue;
    feed[sub] = { complete: l.complete, posts: l.items.filter(x => x.created_utc >= cut).map(x => { const t = texts[x.id];
      return { id: x.id, author: x.author, subreddit: x.subreddit || sub, title: x.title, is_self: x.self, url: x.url || null, permalink: x.permalink || `/r/${sub}/comments/${x.id}/`,
        created_utc: x.created_utc, selftext: t ? t.text : '', selftext_html: t ? t.html : '', text_state: x.self ? (t ? 'read' : 'not_read') : 'link_post' }; }) }; }
  const counts = { subs: subs.length, lists_read: Object.values(lists).filter(l => l.ok).length, posts: Object.values(feed).reduce((a, f) => a + f.posts.length, 0),
    self_posts: Object.values(feed).reduce((a, f) => a + f.posts.filter(p => p.is_self).length, 0), texts_read: Object.keys(texts).length, pauses };
  const doc = { kind: 'ledger', version: 1, at: new Date().toISOString(), window_hours: WINDOW_H, secs: Math.round((Date.now() - t0) / 1000), fatal, stop, counts, data: lock({ subs, feed }) };
  fs.mkdirSync('out', { recursive: true });
  const day = doc.at.slice(0, 10);
  fs.writeFileSync('out/' + day + '.json', JSON.stringify(doc)); fs.writeFileSync('out/latest.json', JSON.stringify(doc));
  for (const f of fs.readdirSync('out')) { const m = f.match(/^(\d{4}-\d{2}-\d{2})\.json$/); if (m && Date.now() - Date.parse(m[1]) > 14 * 864e5) fs.unlinkSync('out/' + f); }
  return counts; };
try {
  if (!process.env.SESSION) throw new Error('no SESSION secret');
  if (!process.env.LOCK_KEY) throw new Error('no LOCK_KEY secret');
  if (!C.site || !C.cookie || !C.domain || !subs.length) throw new Error('CONF secret missing or incomplete');
  const { launch } = await import('cloakbrowser');
  const browser = await launch({ headless: true, licenseKey: process.env.BROWSER_KEY });
  const ctx = await browser.newContext({ locale: 'en-US', viewport: { width: 1400, height: 1000 } });
  await ctx.addCookies([{ name: C.cookie, value: process.env.SESSION, domain: C.domain, path: '/', httpOnly: true, secure: true, sameSite: 'None' }]);
  const page = await ctx.newPage(); let n = 0;
  const open = async (url, wait) => { const t = Date.now();
    const r = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 45000 }); const status = r ? r.status() : 0; await page.waitForTimeout(wait);
    const html = await page.content(), text = await page.evaluate(() => document.body ? document.body.innerText : '');
    const bad = check(text); let state = bad || (status === 200 ? 'read' : 'http_' + status);
    if (!bad && /\/login/i.test(page.url())) state = 'logged_out';
    if (['blocked', 'challenge', 'logged_out'].includes(state)) stop = state;
    return { state, status, html, ms: Date.now() - t }; };
  // 1) lists
  for (const [li, sub] of subs.entries()) {
    if (stop) break;
    const l = lists[sub] = { ok: false, complete: false, items: [], pages: 0 }; let after = '';
    for (let pg = 0; pg < 3 && !stop; pg++) {
      if (n++) await sleep(8000);
      let o; try { o = await open(`${C.site}/r/${sub}/new/?limit=100${after ? '&count=' + (pg * 100) + '&after=t3_' + after : ''}`, 1500); } catch (e) { l.why = 'error'; break; }
      if (o.state !== 'read') { l.why = o.state; break; }
      const items = [...o.html.matchAll(/<div[^>]*class="[^"]*\bthing\b[^"]*"[^>]*data-fullname="t3_([a-z0-9]+)"[^>]*>[\s\S]*?<a[^>]*class="title[^"]*"[^>]*>([^<]*)<\/a>/g)].map(m => { const tag = m[0].slice(0, m[0].indexOf('>') + 1); const g = k => { const v = (tag.match(new RegExp(' ' + k + '="([^"]*)"')) || [])[1]; return v == null ? null : dec(v); };
        return { id: m[1], author: g('data-author'), subreddit: g('data-subreddit'), created_utc: g('data-timestamp') ? +g('data-timestamp') / 1000 : null, title: dec(m[2]), self: /^self\./.test(g('data-domain') || ''), url: g('data-url'), permalink: g('data-permalink'), promoted: g('data-promoted') === 'true' }; })
        .filter(x => !x.promoted && x.created_utc);
      l.ok = true; l.pages++; for (const x of items) if (!l.items.some(y => y.id === x.id)) l.items.push(x);
      const oldest = Math.min(...items.map(x => x.created_utc));
      if (items.length < 90 || oldest < cut) { l.complete = true; break; }
      after = items[items.length - 1].id;
    }
    console.log(`list ${li + 1}/${subs.length}: ${l.ok ? 'read' : l.why} | pages ${l.pages} | in window ${l.items.filter(x => x.created_utc >= cut).length} | complete ${l.complete}`);
  }
  // 2) texts, lists taken in turn
  const queues = subs.map(s => (lists[s] && lists[s].items || []).filter(x => x.self && x.created_utc >= cut));
  const order = []; for (let i = 0; queues.some(q => q[i]); i++) for (const q of queues) if (q[i]) order.push(q[i]);
  let inRow = 0; const failed = [];
  const step = async (p, pass) => { await sleep(11000); let ok = false;
    try { const o = await open(`${C.site}/r/${p.subreddit || 'all'}/comments/${p.id}/`, 1200);
      if (o.state === 'read') { const m = o.html.match(/<div class="expando[\s\S]*?<div class="md">([\s\S]*?)<\/div>\s*<\/div>/); const html = m ? m[1].trim() : '';
        texts[p.id] = { html: html.slice(0, 40000), text: dec(html.replace(/<\/(p|li|h\d|blockquote|pre)>/g, '\n').replace(/<br\s*\/?>/g, '\n').replace(/<[^>]+>/g, '').replace(/\n{3,}/g, '\n\n').trim()).slice(0, 40000) }; ok = true; }
      else if (!/^http_(429|5)/.test(o.state)) ok = true;   // a 404/403 page is not retried
    } catch (e) { ok = false; }
    if (!ok && pass === 1) failed.push(p);
    if (!ok) { if (++inRow >= 3) { pauses++; console.log('3 failures in a row - pause 2 min'); await sleep(120000); inRow = 0; } } else inRow = 0; };
  for (const [i, p] of order.entries()) { if (stop) break; await step(p, 1); if ((i + 1) % 50 === 0) console.log(`pages ${i + 1}/${order.length} | texts ${Object.keys(texts).length} | failed ${failed.length} | ${Math.round((Date.now() - t0) / 1000)} s`); }
  if (failed.length && !stop) { console.log('second try for ' + failed.length + ' pages after 1 min'); await sleep(60000); for (const p of failed) { if (stop) break; await step(p, 2); } }
  await browser.close();
} catch (e) { fatal = hide(String(e && e.message || e).slice(0, 200)); console.log('fatal: ' + fatal); }
const c = save();
console.log('saved | lists ' + c.lists_read + '/' + c.subs + ' | entries ' + c.posts + ' | with text ' + c.self_posts + ' | texts ' + c.texts_read + ' | pauses ' + pauses + ' | stop ' + (stop || 'none') + ' | ' + Math.round((Date.now() - t0) / 1000) + ' s');
