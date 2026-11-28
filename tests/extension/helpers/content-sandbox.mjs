// Evaluate the fingerprinting content script in an isolated node:vm context,
// the way the browser runs it in a page's main world. Each context has fresh
// builtins (Date, Intl, Function.prototype, ...) and a small fake DOM: just
// enough of navigator (with a PluginArray), screen, document, canvas,
// OffscreenCanvas, WebGL, AudioBuffer, AnalyserNode and frame elements to
// exercise the wrappers.
// The fakes keep the browser's shape where the script depends on it:
// accessors live on prototypes and throw "Illegal invocation" for a wrong
// receiver, a tainted canvas throws SecurityError on readback, and WebGL
// rows come back bottom-up with PACK_ALIGNMENT padding.
//
// The time zone is process-wide in Node (process.env.TZ, honoured at run
// time), not per context; see withTimeZone().

import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const SCRIPT_FILE = path.join(HERE, "..", "..", "..", "extension", "content", "fingerprint.js");
export const SCRIPT_SOURCE = readFileSync(SCRIPT_FILE, "utf8");

const FAKE_DOM = String.raw`
(function (cfg) {
  "use strict";
  const g = globalThis;
  const illegal = () => { throw new TypeError("Illegal invocation"); };
  const check = (self, C) => { if (!(self instanceof C)) illegal(); };

  class DOMException extends Error {
    constructor(message, name) { super(message); this.name = name || "Error"; }
  }

  function accessors(C, map) {
    for (const [key, get] of Object.entries(map)) {
      Object.defineProperty(C.prototype, key, {
        get: { [key]() { check(this, C); return get.call(this); } }[key],
        enumerable: true, configurable: true,
      });
      // Browser getters are named "get x".
      Object.defineProperty(Object.getOwnPropertyDescriptor(C.prototype, key).get, "name",
        { value: "get " + key });
    }
  }

  // --- Plugins -------------------------------------------------------------
  // Just enough to check the script leaves them alone. Platform objects are
  // branded: a method called on anything but the real object throws.
  const branded = new WeakSet();
  const brand = (self) => { if (!branded.has(self)) illegal(); };

  class Plugin { constructor() { illegal(); } }
  accessors(Plugin, { name() { return this._name; } });
  class PluginArray { constructor() { illegal(); } }
  accessors(PluginArray, { length() { brand(this); return this._list.length; } });
  Object.defineProperty(PluginArray.prototype, "item", {
    value: function item(index) {
      brand(this);
      const i = Number(index) >>> 0;
      return i < this._list.length ? this._list[i] : null;
    },
    writable: true, enumerable: true, configurable: true,
  });
  Object.defineProperty(PluginArray.prototype, Symbol.iterator,
    { value: Array.prototype.values, writable: true, enumerable: false, configurable: true });
  const plugins = Object.create(PluginArray.prototype);
  Object.defineProperty(plugins, "_list", { value: cfg.plugins.map((name) => {
    const p = Object.create(Plugin.prototype);
    p._name = name;
    return p;
  }) });
  plugins._list.forEach((p, i) => Object.defineProperty(plugins, i, { value: p, enumerable: true, configurable: true }));
  branded.add(plugins);

  // --- Navigator, screen, window -----------------------------------------
  class Navigator { constructor() { illegal(); } }
  const navAccessors = {
    language: () => cfg.languages[0],
    languages: () => cfg.languages.slice(),
    hardwareConcurrency: () => cfg.hardwareConcurrency,
    userAgent: () => "Mozilla/5.0 (Fake)",
    plugins: () => plugins,
  };
  if (cfg.deviceMemory !== null) navAccessors.deviceMemory = () => cfg.deviceMemory;
  accessors(Navigator, navAccessors);

  class Screen { constructor() { illegal(); } }
  accessors(Screen, {
    width: () => cfg.screen.width, height: () => cfg.screen.height,
    availWidth: () => cfg.screen.width, availHeight: () => cfg.screen.height - 40,
    availLeft: () => cfg.screen.left, availTop: () => 25,
    colorDepth: () => 30, pixelDepth: () => 30,
  });

  const win = {
    innerWidth: () => cfg.innerWidth, innerHeight: () => cfg.innerHeight,
    outerWidth: () => cfg.innerWidth + 16, outerHeight: () => cfg.innerHeight + 90,
    screenX: () => cfg.screen.left + 40, screenY: () => 60,
    screenLeft: () => cfg.screen.left + 40, screenTop: () => 60,
  };
  for (const [key, get] of Object.entries(win)) {
    Object.defineProperty(g, key, {
      get: { [key]() { return get(); } }[key],
      set: { [key](v) { Object.defineProperty(g, key, { value: v, writable: true, configurable: true, enumerable: true }); } }[key],
      enumerable: true, configurable: true,
    });
  }

  // --- crypto --------------------------------------------------------------
  let state = (cfg.seed >>> 0) || 1;
  class Crypto {
    getRandomValues(arr) {
      for (let i = 0; i < arr.length; i++) {
        state ^= state << 13; state >>>= 0;
        state ^= state >>> 17;
        state ^= state << 5; state >>>= 0;
        arr[i] = state;
      }
      return arr;
    }
  }

  // --- Canvas ----------------------------------------------------------------
  class ImageData {
    constructor(width, height, data) {
      this._w = width; this._h = height;
      this._d = data || new Uint8ClampedArray(width * height * 4);
    }
  }
  accessors(ImageData, { width() { return this._w; }, height() { return this._h; }, data() { return this._d; } });

  // Pixel store shared by every kind of fake canvas: straight RGBA bytes.
  function surface(target, w, h) {
    target._w = w; target._h = h; target._px = new Uint8ClampedArray(w * h * 4); target._tainted = false;
  }
  function copyInto(dst, src, dx, dy) {
    if (!src || !src._px) throw new TypeError("bad image source");
    if (!src._w || !src._h) throw new DOMException("zero-size source", "InvalidStateError");
    if (src._tainted) dst._tainted = true;
    for (let y = 0; y < src._h; y++) {
      for (let x = 0; x < src._w; x++) {
        const tx = x + dx, ty = y + dy;
        if (tx < 0 || ty < 0 || tx >= dst._w || ty >= dst._h) continue;
        const s = (y * src._w + x) * 4, d = (ty * dst._w + tx) * 4;
        for (let c = 0; c < 4; c++) dst._px[d + c] = src._px[s + c];
      }
    }
  }
  function encode(c, type) {
    if (c._tainted) throw new DOMException("tainted", "SecurityError");
    return "data:" + (type === undefined ? "image/png" : String(type)) + ";" + c._w + "x" + c._h + ";" +
      Array.prototype.join.call(c._px, ",");
  }

  function make2D(name) {
    const C = { [name]: class { constructor() { illegal(); } } }[name];
    Object.assign(C.prototype, {
      fillRect(x, y, w, h) {
        check(this, C);
        const c = this._c, [r, gg, b, a] = this.fillStyle;
        for (let yy = y; yy < y + h; yy++) for (let xx = x; xx < x + w; xx++) {
          if (xx < 0 || yy < 0 || xx >= c._w || yy >= c._h) continue;
          const i = (yy * c._w + xx) * 4;
          c._px[i] = r; c._px[i + 1] = gg; c._px[i + 2] = b; c._px[i + 3] = a;
        }
      },
      getImageData(sx, sy, sw, sh) {
        check(this, C);
        const c = this._c;
        if (c._tainted) throw new DOMException("tainted", "SecurityError");
        if (!sw || !sh) throw new DOMException("zero size", "IndexSizeError");
        const out = new ImageData(sw, sh);
        for (let y = 0; y < sh; y++) for (let x = 0; x < sw; x++) {
          const tx = x + sx, ty = y + sy;
          if (tx < 0 || ty < 0 || tx >= c._w || ty >= c._h) continue;
          const s = (ty * c._w + tx) * 4, d = (y * sw + x) * 4;
          for (let k = 0; k < 4; k++) out._d[d + k] = c._px[s + k];
        }
        g.__calls.push(name + ".getImageData");
        return out;
      },
      putImageData(img, dx, dy) {
        check(this, C);
        copyInto(this._c, { _w: img._w, _h: img._h, _px: img._d }, dx, dy);
      },
      drawImage(src, dx, dy) {
        check(this, C);
        copyInto(this._c, src, dx, dy);
      },
    });
    return C;
  }
  const CanvasRenderingContext2D = make2D("CanvasRenderingContext2D");
  const OffscreenCanvasRenderingContext2D = make2D("OffscreenCanvasRenderingContext2D");
  function newContext(C, canvas, opts) {
    const ctx = Object.create(C.prototype);
    ctx._c = canvas; ctx.fillStyle = [0, 0, 0, 255]; ctx._opts = opts;
    return ctx;
  }

  function makeGL(name, isWebGL2) {
    const C = { [name]: class { constructor() { illegal(); } } }[name];
    Object.assign(C.prototype, {
      getParameter(pname) {
        check(this, C);
        if (arguments.length === 0) throw new TypeError("1 argument required");
        switch (+pname >>> 0) {
          case 36006: return this._fb;
          case 37445: return "Fake Vendor Inc.";
          case 37446: return "Fake Renderer 9000";
          case 7936: return "WebKit";
          case 3333: return this._align;
          case 3330: case 3331: case 3332: return isWebGL2 ? this._pack : null;
          default: return null;
        }
      },
      isContextLost() { check(this, C); return false; },
      getSupportedExtensions() {
        check(this, C);
        return ["ANGLE_instanced_arrays", "WEBGL_debug_renderer_info", "OES_texture_float"];
      },
      getExtension(name) {
        check(this, C);
        const n = String(name).toLowerCase();
        if (n === "webgl_debug_renderer_info") this._debugEnabled = true;
        return this.getSupportedExtensions().some((e) => e.toLowerCase() === n) ? { name: n } : null;
      },
      createFramebuffer() { check(this, C); return { framebuffer: true }; },
      bindFramebuffer(target, fb) { check(this, C); this._fb = fb || null; },
      pixelStorei(p, v) { check(this, C); if (p === 3333) this._align = v; else this._pack = v; },
      readPixels(x, y, w, h, format, type, pixels, offset) {
        check(this, C);
        if (!(pixels instanceof Uint8Array) && pixels !== null && typeof pixels === "object" &&
            !(pixels instanceof Uint8ClampedArray)) throw new TypeError("bad pixels");
        if (typeof pixels !== "object" || pixels === null) return;
        const c = this._c, bpp = format === 6407 ? 3 : 4;
        const stride = Math.ceil((w * bpp) / this._align) * this._align;
        offset = offset ? offset >>> 0 : 0;
        // GL rows run bottom-up.
        for (let row = 0; row < h; row++) for (let col = 0; col < w; col++) {
          const sx = x + col, sy = c._h - 1 - (y + row);
          const s = (sy * c._w + sx) * 4, d = offset + row * stride + col * bpp;
          for (let k = 0; k < bpp; k++) pixels[d + k] = c._px[s + k];
        }
      },
    });
    return C;
  }
  const WebGLRenderingContext = makeGL("WebGLRenderingContext", false);
  const WebGL2RenderingContext = makeGL("WebGL2RenderingContext", true);
  function newGL(C, canvas) {
    const gl = Object.create(C.prototype);
    gl._c = canvas; gl._fb = null; gl._align = 4; gl._pack = 0;
    return gl;
  }

  class HTMLElement { constructor() { illegal(); } }
  class HTMLCanvasElement extends HTMLElement {}
  function newCanvas() {
    const c = Object.create(HTMLCanvasElement.prototype);
    surface(c, 300, 150);
    c._ctx = null;
    return c;
  }
  for (const key of ["width", "height"]) {
    Object.defineProperty(HTMLCanvasElement.prototype, key, {
      get: { [key]() { check(this, HTMLCanvasElement); return key === "width" ? this._w : this._h; } }[key],
      set: { [key](v) {
        check(this, HTMLCanvasElement);
        const w = key === "width" ? v >>> 0 : this._w, h = key === "height" ? v >>> 0 : this._h;
        const t = this._tainted;
        surface(this, w, h);
        this._tainted = t;
      } }[key],
      enumerable: true, configurable: true,
    });
  }
  Object.assign(HTMLCanvasElement.prototype, {
    getContext(type, opts) {
      check(this, HTMLCanvasElement);
      if (this._ctx) return this._ctxType === type ? this._ctx : null;
      this._ctxType = type;
      if (type === "2d") this._ctx = newContext(CanvasRenderingContext2D, this, opts);
      else if (type === "webgl") this._ctx = newGL(WebGLRenderingContext, this);
      else if (type === "webgl2") this._ctx = newGL(WebGL2RenderingContext, this);
      else return null;
      return this._ctx;
    },
    toDataURL(type, quality) {
      check(this, HTMLCanvasElement);
      return encode(this, type);
    },
    toBlob(callback, type, quality) {
      check(this, HTMLCanvasElement);
      if (typeof callback !== "function") throw new TypeError("callback is not a function");
      const url = encode(this, type);
      callback({ type: type === undefined ? "image/png" : String(type), url });
    },
  });

  class OffscreenCanvas {
    constructor(w, h) { surface(this, w >>> 0, h >>> 0); this._ctx = null; }
    getContext(type, opts) {
      check(this, OffscreenCanvas);
      if (this._ctx) return this._ctx;
      if (type === "2d") this._ctx = newContext(OffscreenCanvasRenderingContext2D, this, opts);
      else if (type === "webgl") this._ctx = newGL(WebGLRenderingContext, this);
      else return null;
      return this._ctx;
    }
    convertToBlob(options) {
      check(this, OffscreenCanvas);
      if (!this._w || !this._h) return Promise.reject(new DOMException("zero size", "IndexSizeError"));
      const type = options && options.type;
      return Promise.resolve({ type: type || "image/png", url: encode(this, type) });
    }
  }
  accessors(OffscreenCanvas, { width() { return this._w; }, height() { return this._h; } });

  // --- Audio -------------------------------------------------------------------
  class AudioBuffer {
    constructor({ length, numberOfChannels = 1, sampleRate = 44100 }) {
      this._ch = [];
      for (let c = 0; c < numberOfChannels; c++) this._ch.push(new Float32Array(length));
      this._rate = sampleRate;
    }
    getChannelData(channel) {
      check(this, AudioBuffer);
      const c = channel >>> 0;
      if (c >= this._ch.length) throw new DOMException("bad channel", "IndexSizeError");
      return this._ch[c];
    }
    copyFromChannel(dest, channel, offset = 0) {
      check(this, AudioBuffer);
      const c = channel >>> 0;
      if (c >= this._ch.length) throw new DOMException("bad channel", "IndexSizeError");
      const src = this._ch[c];
      for (let i = 0; i < dest.length && i + offset < src.length; i++) dest[i] = src[i + offset];
    }
  }
  accessors(AudioBuffer, {
    numberOfChannels() { return this._ch.length; }, length() { return this._ch[0].length; },
  });

  class AnalyserNode {
    constructor() { this._fft = 64; }
    getFloatFrequencyData(arr) {
      check(this, AnalyserNode);
      if (!(arr instanceof Float32Array)) throw new TypeError("not a Float32Array");
      const n = Math.min(arr.length, this._fft / 2);
      for (let i = 0; i < n; i++) arr[i] = i === 0 ? -Infinity : -30 - i * 1.25;
    }
    getFloatTimeDomainData(arr) {
      check(this, AnalyserNode);
      if (!(arr instanceof Float32Array)) throw new TypeError("not a Float32Array");
      const n = Math.min(arr.length, this._fft);
      for (let i = 0; i < n; i++) arr[i] = i % 8 === 0 ? 0 : Math.sin(i / 3) * 0.5;
    }
    getByteFrequencyData(arr) {
      check(this, AnalyserNode);
      const n = Math.min(arr.length, this._fft / 2);
      for (let i = 0; i < n; i++) arr[i] = (i * 7) & 255;
    }
    getByteTimeDomainData(arr) {
      check(this, AnalyserNode);
      const n = Math.min(arr.length, this._fft);
      for (let i = 0; i < n; i++) arr[i] = 128 + ((i * 5) % 40);
    }
  }
  accessors(AnalyserNode, { fftSize() { return this._fft; }, frequencyBinCount() { return this._fft / 2; } });

  // --- Document and frames ---------------------------------------------------
  class Document { constructor() { illegal(); } }
  accessors(Document, {
    lastModified: () => cfg.lastModified,
    defaultView: () => g,
  });
  Object.assign(Document.prototype, {
    createElementNS(ns, name) {
      check(this, Document);
      g.__calls.push("createElementNS:" + ns + ":" + name);
      if (name === "canvas" && ns === "http://www.w3.org/1999/xhtml") return newCanvas();
      return { localName: name, namespaceURI: ns };
    },
    createElement(name) {
      check(this, Document);
      if (cfg.xml) return { localName: name, namespaceURI: null };
      return name === "canvas" ? newCanvas() : { localName: name };
    },
  });
  const document = Object.create(Document.prototype);

  // A cross-origin WindowProxy: any touch throws, and is counted.
  function crossOriginWindow() {
    const deny = () => {
      g.__crossOriginTouches++;
      throw new DOMException("Blocked a frame from accessing a cross-origin frame.", "SecurityError");
    };
    return new Proxy({}, {
      get: deny, set: deny, has: deny, getOwnPropertyDescriptor: deny, defineProperty: deny,
      ownKeys: deny, getPrototypeOf: deny, deleteProperty: deny,
    });
  }

  function makeFrame(name) {
    const C = { [name]: class extends HTMLElement {} }[name];
    accessors(C, {
      contentWindow() {
        const f = this._frame;
        if (!f) return null;
        return f.crossOrigin ? (f.proxy || (f.proxy = crossOriginWindow())) : f.win;
      },
      contentDocument() {
        const f = this._frame;
        return !f || f.crossOrigin ? null : f.doc;
      },
    });
    return C;
  }
  const HTMLIFrameElement = makeFrame("HTMLIFrameElement");
  const HTMLFrameElement = makeFrame("HTMLFrameElement");
  const HTMLObjectElement = makeFrame("HTMLObjectElement");

  Object.assign(g, {
    DOMException, Navigator, Screen, Crypto, ImageData, HTMLElement, HTMLCanvasElement,
    CanvasRenderingContext2D, OffscreenCanvas, OffscreenCanvasRenderingContext2D,
    WebGLRenderingContext, WebGL2RenderingContext, AudioBuffer, AnalyserNode,
    Document, HTMLIFrameElement, HTMLFrameElement, HTMLObjectElement, Plugin, PluginArray,
    navigator: Object.create(Navigator.prototype),
    // What the native getters return, kept before the script runs.
    __nativePlugins: plugins,
    __nativePluginsGetter: Object.getOwnPropertyDescriptor(Navigator.prototype, "plugins").get,
    __nativePluginItem: PluginArray.prototype.item,
    screen: Object.create(Screen.prototype),
    crypto: new Crypto(),
    window: g,
    __calls: [],
    __crossOriginTouches: 0,
    __resize(w, h) { cfg.innerWidth = w; cfg.innerHeight = h; },
    __setCores(n) { cfg.hardwareConcurrency = n; },
    __newCanvas: newCanvas,
    __taint(c) { c._tainted = true; },
    __makeFrame(kind, frame) {
      const C = { iframe: HTMLIFrameElement, frame: HTMLFrameElement, object: HTMLObjectElement }[kind];
      const el = Object.create(C.prototype);
      el._frame = frame;
      return el;
    },
  });
  // document is unforgeable in browsers: an own accessor on the window.
  Object.defineProperty(g, "document", { get: function document() { return documentObj; }, enumerable: true });
  const documentObj = document;
})
`;

const DEFAULTS = {
  seed: 1,
  innerWidth: 1280,
  innerHeight: 720,
  screen: { width: 2560, height: 1600, left: 1920 },
  hardwareConcurrency: 16,
  deviceMemory: 16,
  // Chromium's fixed list of built-in PDF viewers, in its own order.
  plugins: ["PDF Viewer", "Chrome PDF Viewer", "Chromium PDF Viewer", "Microsoft Edge PDF Viewer", "WebKit built-in PDF"],
  languages: ["fr-CA", "fr", "en"],
  lastModified: "03/15/2026 14:05:09",
  xml: false,
};

/**
 * A fake page. `shim: false` gives the same fakes without the content
 * script, as the reference. Options override DEFAULTS; `deviceMemory: null`
 * leaves the property out, as in browsers that do not have it.
 */
export function createPage(options = {}) {
  const { shim = true, ...rest } = options;
  const cfg = { ...DEFAULTS, ...rest, screen: { ...DEFAULTS.screen, ...(rest.screen || {}) } };
  const context = vm.createContext({});
  vm.runInContext(FAKE_DOM, context, { filename: "fake-dom.js" })(cfg);
  const global = vm.runInContext("globalThis", context);
  const page = {
    context,
    global,
    /** Evaluate code in the page and return the result. */
    run(code) {
      return vm.runInContext(code, context, { filename: "page.js" });
    },
    /** Run the content script (again) in this page. */
    inject() {
      vm.runInContext(SCRIPT_SOURCE, context, { filename: "fingerprint.js" });
    },
    /**
     * Put a frame element for `child` (another page) into this page, as a
     * global named `name`. A cross-origin frame's window throws on any touch.
     */
    attachFrame(name, child, { kind = "iframe", crossOrigin = false } = {}) {
      const frame = crossOrigin
        ? { crossOrigin: true }
        : { crossOrigin: false, win: child.global, doc: child.run("document") };
      global[name] = global.__makeFrame(kind, frame);
      return global[name];
    },
  };
  if (shim) page.inject();
  return page;
}

/**
 * Run `fn` with the process time zone set to `zone`, then restore it. Node
 * re-reads TZ when it changes, for every context at once, so anything that
 * depends on the zone has to be computed inside `fn`.
 */
export function withTimeZone(zone, fn) {
  const had = Object.prototype.hasOwnProperty.call(process.env, "TZ");
  const before = process.env.TZ;
  process.env.TZ = zone;
  try {
    return fn();
  } finally {
    if (had) process.env.TZ = before;
    else delete process.env.TZ;
  }
}
