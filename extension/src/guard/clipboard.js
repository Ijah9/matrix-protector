/**
 * Matrix Protector — clipboard peek guard (MAIN world, document_start).
 *
 * Browsers already gate clipboard reads, but pages still try, and a few embed
 * contexts are looser. This guard refuses asynchronous clipboard reads and
 * execCommand('paste') unless the user has activated the page (a recent click
 * or key press). Explicit paste actions keep working.
 */
(() => {
  if (globalThis.__matrixProtectorClipboard) return;
  try {
    Object.defineProperty(globalThis, '__matrixProtectorClipboard', { value: true, configurable: false, enumerable: false });
  } catch {
    return;
  }

  const userActivated = () => {
    try {
      return Boolean(navigator.userActivation && navigator.userActivation.isActive);
    } catch {
      return false;
    }
  };

  const report = () => {
    try {
      window.postMessage({ source: 'matrix-protector', type: 'clipboard-blocked' }, '*');
    } catch {
      // Best-effort reporting only.
    }
  };

  const refuse = (api) => {
    report();
    try {
      throw new DOMException(
        `Matrix Protector blocked ${api} because the page was not responding to a recent click or key press.`,
        'NotAllowedError'
      );
    } catch (error) {
      return Promise.reject(error);
    }
  };

  const patchMethod = (proto, name, wrap) => {
    if (!proto) return;
    try {
      const descriptor = Object.getOwnPropertyDescriptor(proto, name);
      if (!descriptor || typeof descriptor.value !== 'function') return;
      const original = descriptor.value;
      Object.defineProperty(proto, name, {
        ...descriptor,
        value: function patchedClipboardMethod(...args) {
          return wrap(original, this, args, name);
        }
      });
    } catch {
      // Ignore read-only prototypes.
    }
  };

  const clipboardProto = window.Clipboard && Clipboard.prototype;
  for (const method of ['read', 'readText']) {
    patchMethod(clipboardProto, method, (original, receiver, args, name) => {
      if (!userActivated()) return refuse(`navigator.clipboard.${name}()`);
      return original.apply(receiver, args);
    });
  }

  if (window.Document && Document.prototype && typeof Document.prototype.execCommand === 'function') {
    const originalExec = Document.prototype.execCommand;
    Document.prototype.execCommand = function patchedExecCommand(command, ...args) {
      if (String(command).toLowerCase() === 'paste' && !userActivated()) {
        report();
        return false;
      }
      return originalExec.call(this, command, ...args);
    };
  }
})();
