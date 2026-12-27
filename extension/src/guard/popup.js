/**
 * Matrix Protector — popup guard (MAIN world, document_start).
 *
 * Blocks window.open() calls that are not tied to a recent click or key press,
 * plus programmatic target=_blank clicks without a gesture. Popups opened by a
 * real user action pass through. Blocked attempts are reported to the content
 * script via window.postMessage and counted in the dashboard.
 */
(() => {
  if (globalThis.__matrixProtectorPopup) return;
  try {
    Object.defineProperty(globalThis, '__matrixProtectorPopup', { value: true, configurable: false, enumerable: false });
  } catch {
    return;
  }

  const GESTURE_WINDOW_MS = 3000;
  let lastGesture = -Infinity;
  const markGesture = () => {
    lastGesture = performance.now();
  };
  for (const eventName of ['pointerdown', 'mousedown', 'touchstart', 'keydown', 'click']) {
    window.addEventListener(eventName, markGesture, { capture: true, passive: true });
  }

  const hasUserIntent = () => {
    try {
      if (navigator.userActivation && navigator.userActivation.isActive) return true;
    } catch {
      // Fall back to the recent-gesture timer.
    }
    return performance.now() - lastGesture <= GESTURE_WINDOW_MS;
  };

  const report = (target) => {
    try {
      window.postMessage({
        source: 'matrix-protector',
        type: 'popup-blocked',
        target: String(target || '').slice(0, 300)
      }, '*');
    } catch {
      // Reporting is best-effort.
    }
  };

  const originalOpen = window.open;
  if (typeof originalOpen === 'function') {
    window.open = function patchedOpen(...args) {
      if (!hasUserIntent()) {
        report(args[0]);
        return null;
      }
      try {
        const destination = new URL(String(args[0] ?? ''), location.href);
        if (destination.protocol !== 'http:' && destination.protocol !== 'https:') {
          report(destination.href);
          return null;
        }
      } catch {
        report(args[0]);
        return null;
      }
      return originalOpen.apply(this, args);
    };
  }

  if (window.HTMLAnchorElement && HTMLAnchorElement.prototype && typeof HTMLAnchorElement.prototype.click === 'function') {
    const originalClick = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function patchedClick(...args) {
      try {
        const target = (this.getAttribute('target') || '').toLowerCase();
        const href = this.getAttribute('href') || '';
        const opensNewContext = target === '_blank' || /^javascript:/i.test(href);
        if (opensNewContext && !hasUserIntent()) {
          report(href);
          return undefined;
        }
      } catch {
        // Let normal click behaviour proceed if attribute reading fails.
      }
      return originalClick.apply(this, args);
    };
  }
})();
