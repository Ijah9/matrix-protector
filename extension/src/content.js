/**
 * Matrix Protector Shield — suspicious-site warning overlay.
 *
 * Runs in the isolated content-script world on http(s) pages except loopback.
 * Asks the background worker to classify the URL with the local bot's rules.
 * High-risk pages get a full-screen warning card rendered in a closed shadow
 * root so page CSS cannot easily hide or restyle it. Popup and clipboard
 * guards report blocked attempts through window.postMessage, which this script
 * forwards to the local bot for stats and activity.
 */
(() => {
  const loopback = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
  if (loopback.has(location.hostname)) return;
  if (location.protocol !== 'http:' && location.protocol !== 'https:') return;

  let warningHost = null;
  let bypassedHref = '';
  let checking = false;
  const lastReport = new Map();

  const sendMessage = (message) => new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(message, (response) => {
        if (chrome.runtime.lastError) resolve(null);
        else resolve(response);
      });
    } catch {
      resolve(null);
    }
  });

  const reportEvent = (kind, extra = {}) => {
    const now = Date.now();
    if (now - (lastReport.get(kind) || 0) < 500) return;
    lastReport.set(kind, now);
    sendMessage({
      type: 'mp:event',
      event: { kind, url: location.href, ...extra }
    }).catch(() => {});
  };

  window.addEventListener('message', (event) => {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || data.source !== 'matrix-protector') return;
    if (data.type === 'popup-blocked') reportEvent('popup-blocked');
    else if (data.type === 'clipboard-blocked') reportEvent('clipboard-blocked');
  });

  const OVERLAY_CSS = `
    :host { all: initial !important; position: fixed !important; inset: 0 !important; z-index: 2147483647 !important; display: block !important; }
    * { box-sizing: border-box; }
    .mp-backdrop {
      position: fixed; inset: 0; overflow-y: auto; display: flex; flex-direction: column; align-items: center; justify-content: center;
      padding: 32px 20px; color: #eef6f0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
      background:
        radial-gradient(900px 500px at 50% -10%, rgba(124, 242, 164, 0.14), transparent 62%),
        radial-gradient(700px 500px at 92% 105%, rgba(255, 107, 107, 0.10), transparent 60%),
        #040806;
      -webkit-font-smoothing: antialiased;
    }
    .mp-backdrop::before {
      content: ""; position: absolute; inset: 0; pointer-events: none; opacity: .45;
      background-image: linear-gradient(rgba(124, 242, 164, .045) 1px, transparent 1px), linear-gradient(90deg, rgba(124, 242, 164, .045) 1px, transparent 1px);
      background-size: 44px 44px; mask-image: radial-gradient(ellipse at center, black 20%, transparent 78%);
    }
    .mp-glyphs {
      position: absolute; inset: 0; overflow: hidden; pointer-events: none; user-select: none;
      font: 500 12px/1.9 ui-monospace, "SF Mono", "Cascadia Code", Consolas, monospace; color: #7cf2a4; opacity: .08;
      white-space: pre; padding: 20px; letter-spacing: .18em;
    }
    .mp-card {
      position: relative; width: min(100%, 660px); background: linear-gradient(165deg, rgba(13, 24, 18, .98), rgba(6, 12, 9, .99));
      border: 1px solid rgba(124, 242, 164, .22); border-radius: 26px; padding: 30px 32px 26px;
      box-shadow: 0 32px 90px rgba(0, 0, 0, .62), inset 0 1px 0 rgba(255, 255, 255, .05);
      animation: mp-rise .42s cubic-bezier(.2, .8, .2, 1) both;
    }
    .mp-top { display: flex; align-items: center; justify-content: space-between; gap: 14px; margin-bottom: 28px; }
    .mp-brand { display: flex; align-items: center; gap: 9px; font: 700 11px/1 ui-monospace, "SF Mono", Consolas, monospace; letter-spacing: .18em; color: #b9d8c4; }
    .mp-brand i { width: 9px; height: 9px; border-radius: 3px; background: #7cf2a4; box-shadow: 0 0 14px rgba(124, 242, 164, .7); transform: rotate(45deg); display: inline-block; }
    .mp-brand span { color: #5d7868; }
    .mp-chip { flex: none; font: 700 10px/1 ui-monospace, "SF Mono", Consolas, monospace; letter-spacing: .12em; text-transform: uppercase; color: #ffb3ae; background: rgba(255, 107, 107, .13); border: 1px solid rgba(255, 107, 107, .32); padding: 8px 11px; border-radius: 999px; }
    .mp-eyebrow { margin: 0 0 10px; font: 700 11px/1.2 ui-monospace, "SF Mono", Consolas, monospace; letter-spacing: .18em; text-transform: uppercase; color: #7cf2a4; }
    h1 { margin: 0 0 18px; font-size: clamp(26px, 4.6vw, 38px); line-height: 1.08; letter-spacing: -.035em; font-weight: 700; color: #f4fbf6; }
    .mp-host { display: flex; align-items: center; gap: 10px; background: rgba(0, 0, 0, .34); border: 1px solid rgba(255, 255, 255, .08); border-radius: 12px; padding: 11px 13px; margin-bottom: 18px; overflow: hidden; }
    .mp-host b { flex: none; display: grid; place-items: center; width: 20px; height: 20px; border-radius: 6px; background: rgba(255, 107, 107, .16); color: #ff8e86; font: 700 12px/1 ui-monospace, monospace; }
    .mp-host code { font: 600 13px/1.35 ui-monospace, "SF Mono", Consolas, monospace; color: #ffd9d5; overflow-wrap: anywhere; }
    .mp-reasons { list-style: none; display: grid; gap: 10px; margin: 0 0 18px; padding: 0; }
    .mp-reasons li { display: flex; gap: 12px; align-items: flex-start; padding: 12px 14px; border-radius: 14px; background: rgba(255, 255, 255, .028); border: 1px solid rgba(255, 255, 255, .055); }
    .mp-reasons li::before { content: ""; flex: none; width: 6px; height: 6px; margin-top: 6px; border-radius: 50%; background: #ffb454; box-shadow: 0 0 10px rgba(255, 180, 84, .45); }
    .mp-reasons strong { display: block; font-size: 13.5px; font-weight: 600; line-height: 1.4; color: #eef6f0; }
    .mp-reasons small { display: block; margin-top: 2px; font-size: 12.5px; line-height: 1.5; color: #8fa596; }
    .mp-note { margin: 0 0 22px; font-size: 12.5px; line-height: 1.6; color: #809588; }
    .mp-actions { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    button { appearance: none; border: 0; cursor: pointer; font: 650 14px/1 -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; border-radius: 12px; padding: 14px 20px; transition: transform .15s ease, background .15s ease, border-color .15s ease; }
    button:focus-visible { outline: 2px solid #c8ffd9; outline-offset: 3px; }
    button:hover { transform: translateY(-1px); }
    button.mp-leave { background: #8bf5ad; color: #05130b; box-shadow: 0 10px 30px rgba(80, 220, 130, .22); }
    button.mp-leave:hover { background: #a5ffc0; }
    button.mp-continue { background: transparent; color: #9aafa0; border: 1px solid rgba(255, 255, 255, .1); }
    button.mp-continue:hover { color: #dbe9df; border-color: rgba(255, 255, 255, .2); }
    .mp-foot { margin: 14px 0 0; font-size: 11.5px; line-height: 1.55; color: #657a6c; }
    .mp-bottom { position: relative; margin-top: 18px; font: 600 10px/1.6 ui-monospace, "SF Mono", Consolas, monospace; letter-spacing: .12em; color: #506459; text-align: center; overflow-wrap: anywhere; }
    @keyframes mp-rise { from { opacity: 0; transform: translateY(14px) scale(.985); } to { opacity: 1; transform: none; } }
    @media (max-width: 560px) { .mp-card { padding: 24px 20px 22px; border-radius: 22px; } .mp-top { margin-bottom: 22px; } button { width: 100%; } }
    @media (prefers-reduced-motion: reduce) { .mp-card { animation: none; } button { transition: none; } }
  `;

  const GLYPH_FIELD = Array.from({ length: 30 }, (_, row) => {
    const fragments = ['01', '{ }', '7F', '</>', 'A9', '0x4D', '[ ]', '10', 'FF', '//', '4E', 'C3'];
    let line = '';
    let seed = row * 97 + 13;
    for (let col = 0; col < 34; col += 1) {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      if (seed % 4 === 0) line += fragments[seed % fragments.length];
      else line += seed % 2 ? '0' : '1';
      line += seed % 5 === 0 ? '   ' : ' ';
    }
    return line;
  }).join('\n');

  function buildOverlay(result) {
    const host = document.createElement('mp-shield-warning');
    host.setAttribute('role', 'presentation');
    host.style.cssText = 'all: initial; position: fixed; inset: 0; z-index: 2147483647; display: block;';
    const shadow = host.attachShadow({ mode: 'closed' });
    try {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(OVERLAY_CSS);
      shadow.adoptedStyleSheets = [sheet];
    } catch {
      const style = document.createElement('style');
      style.textContent = OVERLAY_CSS;
      shadow.appendChild(style);
    }

    const backdrop = document.createElement('div');
    backdrop.className = 'mp-backdrop';
    const glyphs = document.createElement('div');
    glyphs.className = 'mp-glyphs';
    glyphs.setAttribute('aria-hidden', 'true');
    glyphs.textContent = GLYPH_FIELD;

    const card = document.createElement('section');
    card.className = 'mp-card';
    card.setAttribute('role', 'alertdialog');
    card.setAttribute('aria-modal', 'true');
    card.setAttribute('aria-labelledby', 'mp-title');
    card.setAttribute('aria-describedby', 'mp-desc');

    const top = document.createElement('div');
    top.className = 'mp-top';
    const brand = document.createElement('div');
    brand.className = 'mp-brand';
    const diamond = document.createElement('i');
    const brandText = document.createElement('span');
    brandText.style.color = '#b9d8c4';
    brandText.textContent = 'MATRIX PROTECTOR';
    const slash = document.createElement('span');
    slash.textContent = '/ SITE WARNING';
    brand.append(diamond, brandText, slash);
    const chip = document.createElement('div');
    chip.className = 'mp-chip';
    chip.textContent = `High risk · ${Math.min(100, Number(result.score) || 0)}/100`;
    top.append(brand, chip);

    const eyebrow = document.createElement('p');
    eyebrow.className = 'mp-eyebrow';
    eyebrow.textContent = 'Local phishing heuristics';
    const heading = document.createElement('h1');
    heading.id = 'mp-title';
    heading.textContent = 'This page shows signs of a phishing or scam site.';

    const hostRow = document.createElement('div');
    hostRow.className = 'mp-host';
    const bang = document.createElement('b');
    bang.textContent = '!';
    const hostCode = document.createElement('code');
    hostCode.textContent = result.host || location.hostname;
    hostRow.append(bang, hostCode);

    const list = document.createElement('ul');
    list.className = 'mp-reasons';
    list.id = 'mp-desc';
    const reasons = (Array.isArray(result.reasons) ? result.reasons : []).slice(0, 5);
    for (const reason of reasons) {
      const item = document.createElement('li');
      const body = document.createElement('div');
      const title = document.createElement('strong');
      title.textContent = reason.label || 'Suspicious signal';
      const detail = document.createElement('small');
      detail.textContent = reason.detail || '';
      body.append(title, detail);
      item.appendChild(body);
      list.appendChild(item);
    }

    const note = document.createElement('p');
    note.className = 'mp-note';
    note.textContent = 'Nothing about this page was sent anywhere. The verdict came from local rules running inside your browser.';

    const actions = document.createElement('div');
    actions.className = 'mp-actions';
    const leave = document.createElement('button');
    leave.type = 'button';
    leave.className = 'mp-leave';
    leave.textContent = 'Leave this site';
    const proceed = document.createElement('button');
    proceed.type = 'button';
    proceed.className = 'mp-continue';
    proceed.textContent = 'Continue anyway';
    actions.append(leave, proceed);

    const foot = document.createElement('p');
    foot.className = 'mp-foot';
    foot.textContent = 'If you continue, never enter passwords, payment details, recovery phrases, or one-time codes.';

    card.append(top, eyebrow, heading, hostRow, list, note, actions, foot);

    const bottom = document.createElement('div');
    bottom.className = 'mp-bottom';
    bottom.textContent = `MATRIX PROTECTOR SHIELD · LOCAL-ONLY CHECK · ${location.hostname}`;
    backdrop.append(glyphs, card, bottom);
    shadow.appendChild(backdrop);

    const previousFocus = document.activeElement;
    const dismiss = () => {
      bypassedHref = location.href;
      host.remove();
      warningHost = null;
      try {
        if (previousFocus && typeof previousFocus.focus === 'function') previousFocus.focus({ preventScroll: true });
      } catch {
        // Focus restoration is best-effort.
      }
    };
    leave.addEventListener('click', () => {
      try {
        window.stop();
        location.replace('about:blank');
      } catch {
        location.href = 'about:blank';
      }
    });
    proceed.addEventListener('click', () => {
      dismiss();
      reportEvent('bypass-warning', { reasons: reasons.map((reason) => reason.label).filter(Boolean).slice(0, 4) });
    });
    host.addEventListener('keydown', (event) => {
      if (event.key !== 'Tab') return;
      const first = leave;
      const second = proceed;
      if (event.shiftKey && shadow.activeElement === first) {
        event.preventDefault();
        second.focus();
      } else if (!event.shiftKey && shadow.activeElement === second) {
        event.preventDefault();
        first.focus();
      }
    });
    requestAnimationFrame(() => {
      try {
        leave.focus({ preventScroll: true });
      } catch {
        // Ignore focus failures.
      }
    });
    return host;
  }

  function showWarning(result) {
    if (warningHost || document.querySelector('mp-shield-warning')) return;
    warningHost = buildOverlay(result);
    (document.documentElement || document.body).appendChild(warningHost);
    reportEvent('site-warning', {
      reasons: (result.reasons || []).slice(0, 4).map((reason) => reason.label).filter(Boolean)
    });
  }

  async function classifyCurrentPage() {
    if (checking || warningHost) return;
    if (bypassedHref === location.href) return;
    checking = true;
    try {
      const response = await sendMessage({ type: 'mp:classify', url: location.href });
      const result = response && response.result;
      if (result && result.verdict === 'dangerous') showWarning(result);
    } finally {
      checking = false;
    }
  }

  classifyCurrentPage().catch(() => {});

  // Catch single-page-app route changes that do not reload the document.
  let lastHref = location.href;
  setInterval(() => {
    if (location.href === lastHref) return;
    lastHref = location.href;
    if (warningHost) return;
    classifyCurrentPage().catch(() => {});
  }, 1200);
})();
