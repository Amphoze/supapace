// SPDX-License-Identifier: Apache-2.0
//
// The browser harness's step interpreter. It reads one JSON scenario on
// standard input and writes one JSON result on standard output.
//
// Scenario: {"engine": "chromium"|"firefox"|"webkit", "hosts": {name: address},
// "ca": "/ca/ca.pem" (optional), "timeout_ms": n (optional), "script": false
// (optional: the engine runs no page script), "steps":
// [...]}.
// "hosts" is mapped by whoever starts the container (--add-host); this program
// gives every engine a proxy that does not exist (127.0.0.1:9) and bypasses it
// for exactly those names, so a name outside the map can be neither resolved
// nor reached. Before the browser starts, the CA
// named by "ca" is installed for the engine about to run: a fresh NSS database
// for Chromium ($HOME/.pki/nssdb) and Firefox (its profile), the system store
// for WebKit. Without "ca" the same stores are built without it. Certificate
// errors are never ignored.
//
// Steps ("tab" is an index, 0 when absent; newTab returns the next one):
//   goto     {tab, url}               → {url, status}   waits for the commit only
//   click    {tab, selector}
//   fill     {tab, selector, value}
//   wait     {tab, url | contains, text, until} → {url} until the tab is at url (or a URL holding contains),
//                                                      loaded, and with text, until its body shows text;
//                                                      with until, until that expression is true in the page
//   eval     {tab, expr}              → {value}         an expression in the page
//   eval     {tab, fetch: {url, init}} → {status, headers}
//   cookies  {}                       → {cookies: [{name, value, domain, path, expires, httpOnly, secure, sameSite}], expired}
//                                                      the cookies not expired at the read; expired: how many were left out
//   setCookie {tab, cookie, name}     → {kept, page}    document.cookie = cookie; kept: a cookie of that name is in the jar
//                                                      once a mark the page wrote after it is (the mark is removed),
//                                                      or, when the page holds no mark, after the page's own read;
//                                                      page: the names the page reads back after its writes
//   errors   {}                       → {errors: [{tab, message}]} the uncaught errors of the pages since the last call
//   requests {}                       → {requests: [{tab, method, url, resourceType, initiator, site, referer, cookies}]} since the last call;
//                                                      site and referer are the Sec-Fetch-Site and Referer headers sent,
//                                                      cookies the names in the Cookie header sent
//   reload   {tab}                    reloads the tab (waits for the commit only)
//   drive    {tab, url}               → {url}           until the tab is at url, loaded, pressing the button of
//                                                      every page on the way that has one (a run without script)
//   newTab   {}                       → {tab}
//   pause    {ms}                     waits ms (to see that nothing follows)
//   clearCookies {prefix}             removes every cookie whose name starts with prefix
//
// Result: {"engine", "playwright", "resolv": [the nameserver lines of
// /etc/resolv.conf], "steps": [{op, ...}], "secure": {origin: bool},
// "error", and on an error "tabs" (each tab's URL) and "trail" (the requests
// not yet read)}. "network_changed" counts the navigation and wait steps
// (goto, wait, reload, drive) that ended in net::ERR_NETWORK_CHANGED — an
// interface of the node appeared or went — and were done once more; absent
// when none was. A second such end, and every other error, fails the step.
// "secure" holds window.isSecureContext as every top-level document reported
// it at its start; a document that reports false fails the scenario.
// The first failing step carries "error" and ends the run; the result's
// "error" repeats it.

import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { chromium, firefox, webkit } from 'playwright';

const engines = { chromium, firefox, webkit };
const home = '/tmp/home'; // the image's HOME, where Chromium reads its NSS database

function certutil(db, ca) {
  mkdirSync(db, { recursive: true, mode: 0o700 });
  execFileSync('certutil', ['-N', '-d', `sql:${db}`, '--empty-password'], { stdio: 'pipe' });
  if (ca) execFileSync('certutil', ['-A', '-d', `sql:${db}`, '-n', 'harness-ca', '-t', 'C,,', '-i', ca], { stdio: 'pipe' });
}

// trust builds the engine's store and returns the profile directory.
function trust(engine, ca) {
  mkdirSync(home, { recursive: true, mode: 0o700 });
  const profile = '/tmp/profile';
  mkdirSync(profile, { recursive: true, mode: 0o700 });
  if (engine === 'chromium') certutil(`${home}/.pki/nssdb`, ca);
  if (engine === 'firefox') certutil(profile, ca);
  if (engine === 'webkit') {
    mkdirSync('/tmp/trust', { recursive: true });
    let bundle = readFileSync('/opt/harness/system-ca.crt', 'utf8');
    if (ca) bundle += '\n' + readFileSync(ca, 'utf8');
    writeFileSync('/tmp/trust/ca-certificates.crt', bundle);
  }
  return profile;
}

async function main() {
  const sc = JSON.parse(readFileSync(0, 'utf8'));
  const pkg = JSON.parse(readFileSync('/opt/harness/node_modules/playwright/package.json', 'utf8'));
  // The nameserver lines the engines resolve with; whoever runs the container
  // checks them (only names mapped into /etc/hosts may resolve).
  const resolv = readFileSync('/etc/resolv.conf', 'utf8').split('\n').filter((l) => /^\s*nameserver\b/.test(l)).map((l) => l.trim());
  const out = { engine: sc.engine, playwright: pkg.version, resolv, steps: [], secure: {}, error: '' };
  const type = engines[sc.engine];
  if (!type) throw new Error(`unknown engine ${JSON.stringify(sc.engine)}`);
  const profile = trust(sc.engine, sc.ca);

  const ctx = await type.launchPersistentContext(profile, {
    headless: true,
    javaScriptEnabled: sc.script !== false,
    // Chromium also bypasses loopback and link-local literals unless told
    // not to (<-loopback>); the other engines do not know that token.
    proxy: {
      server: 'http://127.0.0.1:9',
      bypass: [...Object.keys(sc.hosts || {}), ...(sc.engine === 'chromium' ? ['<-loopback>'] : [])].join(','),
    },
  });
  ctx.setDefaultTimeout(sc.timeout_ms || 15000);
  const tabs = [];
  const seen = [];
  const pageErrors = [];
  // Navigations that failed (a document request with no answer), with the
  // engine's error text: a wait that times out then says why the tab stands
  // where it does.
  const navFailed = [];
  const navs = []; // each top-level navigation's answers: status, Location
  const insecure = [];
  await ctx.exposeBinding('__harnessSecure', (_src, origin, secure) => {
    if (out.secure[origin] !== false) out.secure[origin] = secure;
    if (!secure) insecure.push(origin);
  });
  await ctx.addInitScript(() => {
    // Top-level documents of a server; not the initial about:blank.
    if (window.top === window && /^https?:$/.test(location.protocol)) window.__harnessSecure(location.origin, window.isSecureContext);
  });
  const watch = (page) => {
    const tab = tabs.length;
    tabs.push(page);
    page.on('response', (resp) => {
      const r = resp.request();
      if (r.isNavigationRequest() && r.frame() === page.mainFrame())
        navs.push({ tab, at: Date.now(), status: resp.status(), url: r.url(), location: resp.headers()['location'] || '' });
    });
    page.on('requestfailed', (r) => {
      if (r.isNavigationRequest()) navFailed.push({ tab, url: r.url(), error: (r.failure() || {}).errorText || '', at: Date.now() });
    });
    page.on('pageerror', (e) => pageErrors.push({ tab, message: String((e && e.message) || e).slice(0, 500) }));
    page.on('request', (r) => {
      let initiator = '';
      try {
        initiator = r.redirectedFrom()?.url() || r.frame().url();
      } catch {}
      const q = { tab, method: r.method(), url: r.url(), resourceType: r.resourceType(), initiator, site: '', referer: '', cookies: [] };
      seen.push(q);
      r.allHeaders().then((h) => {
        q.site = h['sec-fetch-site'] || '';
        q.referer = h['referer'] || '';
        q.cookies = (h['cookie'] || '').split(/;\s*/).filter(Boolean).map((c) => (c.includes('=') ? c.slice(0, c.indexOf('=')) : ''));
      }, () => {});
    });
    return tab;
  };
  watch(ctx.pages()[0] || (await ctx.newPage()));
  const tab = (s) => {
    const p = tabs[s.tab || 0];
    if (!p) throw new Error(`no tab ${s.tab}`);
    return p;
  };

  try {
    let failed = false;
    for (const s of sc.steps) {
      for (let attempt = 0; ; attempt++) {
      const r = { op: s.op };
      const navBefore = navFailed.length;
      out.steps.push(r);
      try {
        switch (s.op) {
          case 'goto': {
            const resp = await tab(s).goto(s.url, { waitUntil: 'commit' });
            r.url = tab(s).url();
            r.status = resp ? resp.status() : 0;
            break;
          }
          case 'click':
            await tab(s).click(s.selector);
            break;
          case 'fill':
            await tab(s).fill(s.selector, s.value);
            break;
          case 'wait':
            await tab(s).waitForURL(s.contains ? (u) => u.href.includes(s.contains) : s.url, { waitUntil: 'load' });
            if (s.text) await tab(s).waitForFunction((t) => document.body && document.body.innerText.includes(t), s.text);
            if (s.until) await tab(s).waitForFunction(s.until); // an expression the page makes true
            r.url = tab(s).url();
            break;
          case 'eval':
            if (s.fetch) {
              Object.assign(r, await tab(s).evaluate(async ({ url, init }) => {
                const res = await fetch(url, init || {});
                return { status: res.status, headers: Object.fromEntries(res.headers.entries()) };
              }, s.fetch));
            } else {
              r.value = await tab(s).evaluate(s.expr);
            }
            break;
          case 'cookies': {
            // The jar as a browser sends from it: Firefox can still list a
            // cookie a Max-Age=0 answer cleared, with an empty value and its
            // expiry at that instant, until it purges it. An expired cookie is
            // never sent; it is left out here and counted in r.expired.
            const now = Date.now() / 1000;
            const jar = await ctx.cookies();
            r.cookies = jar.filter((c) => c.expires === -1 || c.expires > now);
            r.expired = jar.length - r.cookies.length;
            break;
          }
          case 'setCookie': {
            // A page's write reaches the jar the context reads later than the
            // page sees it (WebKit stores it in its network process). A page
            // has its writes stored in order, so a host-only mark written
            // after the cookie is waited for in the jar, then removed: when it
            // is there, so is the cookie, if the engine kept it. The page
            // reads its cookies back after both writes (r.page): an engine
            // that keeps no cookie on the page's host at all (WebKit on a
            // host that is a listed suffix) refuses the mark too, so the
            // mark is waited for only when the page holds it, else the
            // cookie when the page holds that; with neither, the jar is read
            // once, after the page's own read, which follows its writes.
            const mark = `sp_mark_${out.steps.length}`;
            const page = await tab(s).evaluate(([c, m]) => {
              document.cookie = c;
              document.cookie = `${m}=1; Path=/; Secure`;
              return document.cookie.split('; ').map((p) => p.split('=')[0]);
            }, [s.cookie, mark]);
            r.page = page.filter((n) => n !== mark);
            const want = page.includes(mark) ? mark : page.includes(s.name) ? s.name : '';
            const end = Date.now() + (sc.timeout_ms || 15000);
            let jar;
            for (;;) {
              jar = await ctx.cookies();
              if (!want || jar.some((c) => c.name === want)) break;
              if (Date.now() > end) throw new Error(`setCookie: ${want}, which the page holds, never reached the jar`);
              await new Promise((ok) => setTimeout(ok, 20));
            }
            await ctx.clearCookies({ name: mark });
            r.kept = jar.some((c) => c.name === s.name);
            break;
          }
          case 'errors':
            r.errors = pageErrors.splice(0);
            break;
          case 'requests':
            r.requests = seen.splice(0);
            break;
          case 'pause':
            await new Promise((ok) => setTimeout(ok, s.ms));
            break;
          case 'clearCookies':
            await ctx.clearCookies({ name: new RegExp('^' + s.prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')) });
            break;
          case 'drive': {
            const p = tab(s);
            const end = Date.now() + (sc.timeout_ms || 15000);
            for (;;) {
              await p.waitForLoadState('load');
              if (p.url() === s.url) break;
              if (Date.now() > end) throw new Error(`drive: still at ${p.url()}`);
              // A page may navigate on its own meanwhile (a refresh): a
              // destroyed context only means look again.
              const before = p.url();
              const b = await p.$('button').catch(() => null);
              if (b) await Promise.all([p.waitForURL((u) => u.href !== before, { waitUntil: 'commit' }).catch(() => {}), b.click().catch(() => {})]);
              else await p.waitForTimeout(100);
            }
            r.url = p.url();
            break;
          }
          case 'reload':
            await tab(s).reload({ waitUntil: 'commit' });
            break;
          case 'newTab':
            r.tab = watch(await ctx.newPage());
            break;
          case 'shot':
            // the tab as shown, PNG in base64, in the colour scheme asked for (if any)
            if (s.scheme) await tab(s).emulateMedia({ colorScheme: s.scheme });
            r.value = (await tab(s).screenshot({ fullPage: !!s.full })).toString('base64');
            break;
          default:
            throw new Error(`unknown step ${JSON.stringify(s.op)}`);
        }
        if (insecure.length) throw new Error(`not a secure context: ${insecure.join(' ')}`);
        break;
      } catch (e) {
        const cause = String(e && e.message ? e.message : e).split('\n')[0];
        r.error = cause;
        // a navigation of this step that failed on its way (a redirect's next
        // hop) leaves the tab on an error page: its error is the step's cause
        const lost = navFailed.slice(navBefore).map((f) => `${f.error} at ${f.url}`);
        if (lost.length && !cause.includes('net::')) r.error += `; navigation failed: ${lost.join(', ')}`;
        // The engine shares the node's network namespace: an interface that
        // appears or goes there ends a navigation in flight with
        // ERR_NETWORK_CHANGED. A navigation or a wait that ends so is done
        // once more from this step, and counted; no other error is retried.
        if (attempt === 0 && ['goto', 'wait', 'reload', 'drive'].includes(s.op) && cause.includes('net::ERR_NETWORK_CHANGED')) {
          out.network_changed = (out.network_changed || 0) + 1;
          out.steps.pop();
          continue;
        }
        out.error = `step ${out.steps.length - 1} (${s.op}): ${r.error}`;
        // Where every tab stands, and the requests not yet read: the trail
        // that makes the failing step exact.
        out.tabs = tabs.map((p) => p.url());
        out.trail = seen.splice(0);
        out.navigation_failed = navFailed;
        out.navigations = navs.slice(-12);
        failed = true;
        break;
      }
      }
      if (failed) break;
    }
  } finally {
    await ctx.close().catch(() => {});
  }
  process.stdout.write(JSON.stringify(out) + '\n');
}

main().catch((e) => {
  process.stdout.write(JSON.stringify({ steps: [], secure: {}, error: String(e && e.message ? e.message : e) }) + '\n');
  process.exitCode = 1;
});
