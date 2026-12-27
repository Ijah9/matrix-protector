/**
 * Matrix Protector — fingerprint cloak (MAIN world, document_start).
 *
 * Registered dynamically by the background worker when `fingerprintCloak` is
 * on. It reduces casual browser fingerprinting by:
 *   - adding subtle per-document noise to canvas pixel and data-URL readbacks
 *   - blending common WebGL vendor/renderer strings
 *   - rounding a few high-entropy hardware values to a shared crowd value
 *
 * This is privacy hardening, not anonymity. It may break canvas-heavy apps or
 * sites that validate pixel-exact output; users can switch it off in Web Shield.
 */
(() => {
  if (globalThis.__matrixProtectorFingerprint) return;
  try {
    Object.defineProperty(globalThis, '__matrixProtectorFingerprint', { value: true, configurable: false, enumerable: false });
  } catch {
    return;
  }

  /* ----------------------------- navigator ----------------------------- */
  const defineGetter = (proto, prop, getter) => {
    try {
      Object.defineProperty(proto, prop, { get: getter, configurable: true, enumerable: true });
    } catch {
      // Some browsers lock these down; skip quietly.
    }
  };
  if (window.Navigator && Navigator.prototype) {
    defineGetter(Navigator.prototype, 'hardwareConcurrency', () => 4);
    if ('deviceMemory' in Navigator.prototype) defineGetter(Navigator.prototype, 'deviceMemory', () => 8);
    if ('webdriver' in Navigator.prototype) defineGetter(Navigator.prototype, 'webdriver', () => false);
  }

  /* ------------------------------ canvas ------------------------------- */
  let prngState = 0;
  try {
    const seed = new Uint32Array(1);
    crypto.getRandomValues(seed);
    prngState = seed[0] || 0x9e3779b9;
  } catch {
    prngState = (Date.now() ^ (Math.random() * 0xffffffff)) >>> 0 || 0x9e3779b9;
  }
  const nextDelta = () => {
    // xorshift32 -> one of -1, 0, +1. Deterministic within this document.
    prngState ^= prngState << 13;
    prngState ^= prngState >>> 17;
    prngState ^= prngState << 5;
    return ((prngState >>> 0) % 3) - 1;
  };
  const perturb = (data) => {
    if (!data || data.length < 4) return;
    for (let i = 0; i < data.length; i += 4) {
      const d = nextDelta();
      if (d === 0) continue;
      for (let channel = 0; channel < 3; channel += 1) {
        const value = data[i + channel] + d;
        data[i + channel] = value < 0 ? 0 : value > 255 ? 255 : value;
      }
    }
  };

  const C2D = window.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype;
  const originalGetImageData = C2D && C2D.getImageData;
  if (C2D && typeof originalGetImageData === 'function') {
    C2D.getImageData = function patchedGetImageData(...args) {
      const result = originalGetImageData.apply(this, args);
      try {
        perturb(result.data);
      } catch {
        // Never break a page because noise failed.
      }
      return result;
    };
  }

  if (window.HTMLCanvasElement && HTMLCanvasElement.prototype && typeof originalGetImageData === 'function') {
    const originalToDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function patchedToDataURL(...args) {
      try {
        const width = this.width;
        const height = this.height;
        if (!width || !height) return originalToDataURL.apply(this, args);
        const copy = document.createElement('canvas');
        copy.width = width;
        copy.height = height;
        const context = copy.getContext('2d');
        if (!context) return originalToDataURL.apply(this, args);
        context.drawImage(this, 0, 0);
        const image = originalGetImageData.call(context, 0, 0, width, height);
        perturb(image.data);
        context.putImageData(image, 0, 0);
        return originalToDataURL.apply(copy, args);
      } catch {
        // Tainted or unusual canvas: preserve the browser's normal behaviour.
        return originalToDataURL.apply(this, args);
      }
    };
  }

  /* ------------------------------- WebGL ------------------------------- */
  const patchWebGL = (proto) => {
    if (!proto || typeof proto.getParameter !== 'function') return;
    const original = proto.getParameter;
    proto.getParameter = function patchedGetParameter(parameter) {
      // UNMASKED_VENDOR_WEBGL / UNMASKED_RENDERER_WEBGL (WEBGL_debug_renderer_info).
      if (parameter === 37445) return 'Google Inc. (Intel)';
      if (parameter === 37446) return 'ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)';
      return original.call(this, parameter);
    };
  };
  try {
    if (window.WebGLRenderingContext) patchWebGL(WebGLRenderingContext.prototype);
    if (window.WebGL2RenderingContext) patchWebGL(WebGL2RenderingContext.prototype);
  } catch {
    // Ignore blocked WebGL contexts.
  }
})();
