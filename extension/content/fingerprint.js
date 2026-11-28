/**
 * Fingerprinting protection, injected into the page's own JavaScript world
 * at document_start in every frame, before any page script runs.
 *
 * The page sees one common profile instead of this browser's own: language
 * en-US, time zone UTC, a screen size rounded to a common bucket and capped
 * hardware values. Canvas, WebGL and audio readbacks get a little noise, and
 * the processor count is picked from a seed, all stable within a document
 * and different in the next one, so a hash of them stops following the
 * browser across sites and visits.
 *
 * The script takes no input and produces no output: no messaging, storage,
 * events, network or logging. It must never break a page, so every patch
 * group is guarded on its own, and a wrapper whose own work fails falls back
 * to the native call with the caller's arguments, which then raises the same
 * native error it always did.
 */
(function () {
  "use strict";

  // Everything used at call time is captured now, before any page script can
  // replace it. These are only used for internal computation; anything handed
  // back to the page comes from the realm being patched.
  const G = globalThis;
  const apply = G.Reflect.apply;
  const construct = G.Reflect.construct;
  const defineProperty = G.Object.defineProperty;
  const getOwnPropertyDescriptor = G.Object.getOwnPropertyDescriptor;
  const getPrototypeOf = G.Object.getPrototypeOf;
  const objectCreate = G.Object.create;
  const objectKeys = G.Object.keys;
  const freeze = G.Object.freeze;
  const hasOwn = G.Object.prototype.hasOwnProperty;
  const isArray = G.Array.isArray;
  const imul = G.Math.imul;
  const trunc = G.Math.trunc;
  const ceil = G.Math.ceil;
  const mathRandom = G.Math.random;
  const regexExec = G.RegExp.prototype.exec;
  const toLowerCase = G.String.prototype.toLowerCase;
  const SymbolToPrimitive = G.Symbol.toPrimitive;
  const WeakMapCtor = G.WeakMap;
  const weakMapGet = G.WeakMap.prototype.get;
  const weakMapSet = G.WeakMap.prototype.set;
  const typedArrayProto = getPrototypeOf(G.Uint8Array.prototype);
  const typedArrayTag = getOwnPropertyDescriptor(typedArrayProto, G.Symbol.toStringTag).get;
  const typedArrayLength = getOwnPropertyDescriptor(typedArrayProto, "length").get;
  const typedArrayBuffer = getOwnPropertyDescriptor(typedArrayProto, "buffer").get;
  const typedArrayOffset = getOwnPropertyDescriptor(typedArrayProto, "byteOffset").get;

  // Registry-wide so a second copy of this script in the same realm, or a
  // parent frame that already patched this one, can tell.
  const MARK = G.Symbol.for("fingerprint-shield.installed");

  const LOCALE = "en-US";
  const ZONE_NAME = "UTC";
  const UTC_SUFFIX = "GMT+0000 (Coordinated Universal Time)";
  const XHTML = "http://www.w3.org/1999/xhtml";
  const HIDDEN_EXTENSION = "webgl_debug_renderer_info";
  const UNMASKED_VENDOR = 37445;
  const UNMASKED_RENDERER = 37446;
  const FRAMEBUFFER_BINDING = 36006;
  const PACK_ALIGNMENT = 3333;
  const PACK_ROW_LENGTH = 3330;
  const PACK_SKIP_ROWS = 3331;
  const PACK_SKIP_PIXELS = 3332;
  const RGBA = 6408;
  const UNSIGNED_BYTE = 5121;
  const SCREEN_SIZES = [[1366, 768], [1536, 864], [1920, 1080], [2560, 1440], [3840, 2160]];
  // Above this many pixels only a seeded subset of 16-row bands is altered,
  // which keeps very large readbacks cheap.
  const FULL_SCAN_PIXELS = 2000000;
  const BAND_ROWS = 16;
  const MAX_CORES = 8;
  const MAX_MEMORY = 8;
  const AUDIO_NOISE = 1e-7;
  // Keeps the processor count independent of the canvas and audio noise
  // drawn from the same seed.
  const CORES_SALT = 0x3c6ef372;

  // Wrapper -> the native it stands in for, shared by every realm this
  // closure patches so each realm's toString can see through any wrapper.
  const originals = new WeakMapCtor();
  // ArrayBuffer -> byte offsets of audio channels that already carry noise.
  const noisedAudio = new WeakMapCtor();
  // Four 32-bit words, drawn once for the top-level document and shared with
  // same-origin child frames patched from here.
  let seed = null;

  /** Plain object without a prototype, immune to Object.prototype changes. */
  function bare(fields) {
    const out = objectCreate(null);
    const keys = objectKeys(fields);
    for (let i = 0; i < keys.length; i++) out[keys[i]] = fields[keys[i]];
    return out;
  }

  function isObject(v) {
    return (typeof v === "object" && v !== null) || typeof v === "function";
  }

  function argAt(args, i) {
    return i < args.length ? args[i] : undefined;
  }

  /** Copy an argument list, optionally replacing some slots. */
  function withArgs(args, replace) {
    const out = [];
    const n = args.length;
    for (let i = 0; i < n; i++) setIndex(out, i, args[i]);
    const keys = objectKeys(replace);
    for (let k = 0; k < keys.length; k++) setIndex(out, +keys[k], replace[keys[k]]);
    return out;
  }

  function setIndex(arr, i, value) {
    defineProperty(arr, i, bare({ value, writable: true, enumerable: true, configurable: true }));
  }

  function test(re, s) {
    return apply(regexExec, re, [s]) !== null;
  }

  function pad2(n) {
    return n < 10 ? "0" + n : "" + n;
  }

  function guard(fn) {
    try {
      fn();
    } catch (e) {
      // A missing or unusual API only means that patch group is skipped.
    }
  }

  // --- Hashing ------------------------------------------------------------

  function mix32(h) {
    h ^= h >>> 16;
    h = imul(h, 0x7feb352d);
    h ^= h >>> 15;
    h = imul(h, 0x846ca68b);
    h ^= h >>> 16;
    return h >>> 0;
  }

  function makeSeed(win) {
    const words = [0, 0, 0, 0];
    try {
      const buf = new win.Uint32Array(4);
      win.crypto.getRandomValues(buf);
      for (let i = 0; i < 4; i++) words[i] = buf[i] >>> 0;
    } catch (e) {
      for (let i = 0; i < 4; i++) words[i] = (mathRandom() * 4294967296) >>> 0;
    }
    return words;
  }

  // --- Wrappers -----------------------------------------------------------

  function originalOf(fn) {
    const o = apply(weakMapGet, originals, [fn]);
    return o === undefined ? fn : o;
  }

  /**
   * A Proxy keeps the native's name, length, missing prototype and
   * constructor behaviour without copying any of it by hand.
   */
  function wrap(P, target, traps) {
    const w = new P(target, bare(traps));
    apply(weakMapSet, originals, [w, target]);
    return w;
  }

  /** Replace a method; returns the native, or null when it is absent. */
  function hookMethod(P, holder, key, trap) {
    const d = holder ? getOwnPropertyDescriptor(holder, key) : undefined;
    if (!d || typeof d.value !== "function") return null;
    const w = wrap(P, d.value, { apply: trap });
    defineProperty(holder, key, bare({
      value: w, writable: d.writable, enumerable: d.enumerable, configurable: d.configurable,
    }));
    return d.value;
  }

  /** Replace an accessor's getter, keeping its setter and flags. */
  function hookGetter(P, holder, key, trap) {
    const d = holder ? getOwnPropertyDescriptor(holder, key) : undefined;
    if (!d || typeof d.get !== "function") return null;
    const w = wrap(P, d.get, { apply: trap });
    defineProperty(holder, key, bare({
      get: w, set: d.set, enumerable: d.enumerable, configurable: d.configurable,
    }));
    return d.get;
  }

  /** Wrap a constructor that may also be called without new. */
  function hookConstructor(P, holder, key, fixArgs) {
    const d = holder ? getOwnPropertyDescriptor(holder, key) : undefined;
    if (!d || typeof d.value !== "function") return null;
    const Native = d.value;
    const w = wrap(P, Native, {
      apply: (t, self, args) => apply(t, self, safeArgs(fixArgs, args)),
      construct: (t, args, newTarget) => construct(t, safeArgs(fixArgs, args), newTarget),
    });
    defineProperty(holder, key, bare({
      value: w, writable: d.writable, enumerable: d.enumerable, configurable: d.configurable,
    }));
    pointConstructorAt(Native, w);
    return Native;
  }

  function pointConstructorAt(Native, w) {
    const proto = Native.prototype;
    const c = proto ? getOwnPropertyDescriptor(proto, "constructor") : undefined;
    if (c && c.value === Native) {
      defineProperty(proto, "constructor", bare({
        value: w, writable: c.writable, enumerable: c.enumerable, configurable: c.configurable,
      }));
    }
  }

  /** Our own argument fix-up failing means the caller gets native behaviour. */
  function safeArgs(fixArgs, args) {
    try {
      return fixArgs(args);
    } catch (e) {
      return args;
    }
  }

  function getterOf(holder, key) {
    const d = holder ? getOwnPropertyDescriptor(holder, key) : undefined;
    return d && typeof d.get === "function" ? d.get : null;
  }

  function setterOf(holder, key) {
    const d = holder ? getOwnPropertyDescriptor(holder, key) : undefined;
    return d && typeof d.set === "function" ? d.set : null;
  }

  function methodOf(holder, key) {
    const d = holder ? getOwnPropertyDescriptor(holder, key) : undefined;
    return d && typeof d.value === "function" ? d.value : null;
  }

  // --- Install ------------------------------------------------------------

  /** Patch one realm. Safe to call again: a marked realm is left alone. */
  function install(win) {
    if (apply(hasOwn, win, [MARK])) return;
    defineProperty(win, MARK, bare({ value: true }));
    if (seed === null) seed = makeSeed(win);
    const P = win.Proxy;
    const NativeDate = win.Date;

    guard(() => patchToString(win, P));
    guard(() => patchLanguage(win, P));
    guard(() => patchIntl(win, P));
    guard(() => patchDate(win, P, NativeDate));
    guard(() => patchTemporal(win, P));
    guard(() => patchLastModified(win, P, NativeDate));
    guard(() => patchCanvas(win, P));
    guard(() => patchWebGL(win, P));
    guard(() => patchAudio(win, P));
    guard(() => patchHardware(win, P));
    guard(() => patchScreen(win, P));
    guard(() => patchFrames(win, P));
  }

  // A. Native look ---------------------------------------------------------

  function patchToString(win, P) {
    hookMethod(P, win.Function.prototype, "toString",
      (t, self, args) => apply(t, originalOf(self), args));
  }

  // B. Language ------------------------------------------------------------

  /** `undefined` and an empty list both mean "the browser's own locale". */
  function defaultLocale(locales) {
    if (locales === undefined) return LOCALE;
    if (isArray(locales) && locales.length === 0) return LOCALE;
    return locales;
  }

  function localeArgs(args) {
    return withArgs(args, { 0: defaultLocale(argAt(args, 0)) });
  }

  /**
   * Options with timeZone defaulted to UTC. The caller's object stays the
   * prototype, so every other option getter is still read once, by the
   * native code, and timeZone itself is read exactly once, here.
   */
  function zoneOptions(win, options) {
    if (options === null) return options;
    if (options === undefined) {
      return objectCreate(null, bare({ timeZone: bare({ value: ZONE_NAME, enumerable: true }) }));
    }
    const tz = options.timeZone;
    return objectCreate(win.Object(options), bare({
      timeZone: bare({ value: tz === undefined ? ZONE_NAME : tz, enumerable: true }),
    }));
  }

  function zonedLocaleArgs(win, args) {
    return withArgs(args, {
      0: defaultLocale(argAt(args, 0)),
      1: zoneOptions(win, argAt(args, 1)),
    });
  }

  function patchLanguage(win, P) {
    const proto = win.Navigator.prototype;
    const languages = freeze(apply(win.Array.of, win.Array, [LOCALE, "en"]));
    hookGetter(P, proto, "language", (t, self, args) => {
      apply(t, self, args);
      return LOCALE;
    });
    hookGetter(P, proto, "languages", (t, self, args) => {
      apply(t, self, args);
      return languages;
    });
  }

  function patchIntl(win, P) {
    const Intl = win.Intl;
    hookConstructor(P, Intl, "DateTimeFormat", (args) => zonedLocaleArgs(win, args));
    const plain = ["NumberFormat", "Collator", "PluralRules", "RelativeTimeFormat",
      "ListFormat", "DisplayNames", "Segmenter", "DurationFormat"];
    for (let i = 0; i < plain.length; i++) {
      const name = plain[i];
      guard(() => hookConstructor(P, Intl, name, localeArgs));
    }
    const localeOnly = (t, self, args) => apply(t, self, safeArgs(localeArgs, args));
    hookMethod(P, win.Number.prototype, "toLocaleString", localeOnly);
    if (win.BigInt) hookMethod(P, win.BigInt.prototype, "toLocaleString", localeOnly);
  }

  // C. Time zone -----------------------------------------------------------

  const UTC_TEXT = /^(\w{3}), (\d\d) (\w{3}) (-?\d+) (\d\d:\d\d:\d\d) GMT$/;
  const STRICT_ISO_ZONED =
    /^(?:[+-]\d{6}|\d{4})-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:\d\d)$/;
  const EXPLICIT_ZONE =
    /(?:^|[^a-z])(?:z|ut|utc|gmt|[ecmp][sd]t)(?:[^a-z]|$)|:\d{2}(?:\.\d+)?\s*(?:[ap]m)?\s*[+-]\d/i;

  /** Drop "(...)" comments, which the native parser ignores too. */
  function stripComments(s) {
    let out = "";
    let depth = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === "(") depth++;
      else if (c === ")" && depth > 0) { depth--; out += " "; } else if (depth === 0) out += c;
    }
    return out;
  }

  function patchDate(win, P, D) {
    const DP = D.prototype;
    const getTime = methodOf(DP, "getTime");
    const setTime = methodOf(DP, "setTime");
    const toUTCString = methodOf(DP, "toUTCString");
    const getUTCFullYear = methodOf(DP, "getUTCFullYear");
    const setUTCFullYear = methodOf(DP, "setUTCFullYear");
    const nativeParse = methodOf(D, "parse");
    const nativeUTC = methodOf(D, "UTC");
    // The local-time natives, kept before they are replaced below: parseUTC
    // needs to know what a real local reading would have produced.
    const localSetFullYear = methodOf(DP, "setFullYear");
    const localSetHours = methodOf(DP, "setHours");
    const utcGetters = ["getUTCFullYear", "getUTCMonth", "getUTCDate",
      "getUTCHours", "getUTCMinutes", "getUTCSeconds", "getUTCMilliseconds"];
    const utcGet = [];
    for (let i = 0; i < utcGetters.length; i++) utcGet[i] = methodOf(DP, utcGetters[i]);
    const parse = (s) => apply(nativeParse, D, [s]);

    /**
     * Parse as if the system zone were UTC. Strings that carry their own
     * zone keep the native result; for the rest the native parser is probed
     * with an explicit zone appended, and that reading is used only when the
     * plain parse really was a local-time reading of the same fields.
     */
    function parseUTC(s) {
      if (test(STRICT_ISO_ZONED, s)) return parse(s);
      const t = parse(s);
      if (t !== t) return t;
      const g = parse(s + " GMT");
      const u = g === g ? g : parse(s + "Z");
      if (u !== u || u === t) return t;
      if (test(EXPLICIT_ZONE, stripComments(s))) return t;
      // Would a local reading of the same wall-clock fields give t?
      const x = new D(u);
      const f = [];
      for (let i = 0; i < utcGet.length; i++) f[i] = apply(utcGet[i], x, []);
      const local = new D(0);
      apply(localSetFullYear, local, [f[0], f[1], f[2]]);
      apply(localSetHours, local, [f[3], f[4], f[5], f[6]]);
      return apply(getTime, local, []) === t ? u : t;
    }

    /** 0 = toString, 1 = toDateString, 2 = toTimeString; null if unexpected. */
    function utcText(self, part) {
      const s = apply(toUTCString, self, []);
      const m = apply(regexExec, UTC_TEXT, [s]);
      if (m === null) return s === "Invalid Date" ? s : null;
      const date = m[1] + " " + m[3] + " " + m[2] + " " + m[4];
      const time = m[5] + " " + UTC_SUFFIX;
      return part === 1 ? date : part === 2 ? time : date + " " + time;
    }

    // Local getters and setters become their UTC twins. Reflect.apply on the
    // twin raises the same TypeError for a non-Date receiver.
    const fields = ["FullYear", "Month", "Date", "Hours", "Minutes", "Seconds", "Milliseconds"];
    for (let i = 0; i < fields.length; i++) {
      twin(P, DP, "get" + fields[i], "getUTC" + fields[i]);
      twin(P, DP, "set" + fields[i], "setUTC" + fields[i]);
    }
    twin(P, DP, "getDay", "getUTCDay");

    hookMethod(P, DP, "getYear", (t, self) => apply(getUTCFullYear, self, []) - 1900);

    // Annex B setYear: two-digit years mean 19xx, NaN invalidates the date.
    hookMethod(P, DP, "setYear", (t, self, args) => {
      const tv = apply(getTime, self, []);
      const y = +argAt(args, 0);
      if (y !== y) return apply(setTime, self, [NaN]);
      const yi = trunc(y);
      const year = yi >= 0 && yi <= 99 ? 1900 + yi : y;
      const tmp = new D(tv !== tv ? 0 : tv);
      apply(setUTCFullYear, tmp, [year]);
      return apply(setTime, self, [apply(getTime, tmp, [])]);
    });

    // getTime first: it throws for a non-Date exactly like the native does.
    hookMethod(P, DP, "getTimezoneOffset", (t, self) => {
      const tv = apply(getTime, self, []);
      return tv !== tv ? NaN : 0;
    });

    const textMethod = (part) => (t, self, args) => {
      const s = utcText(self, part);
      return s === null ? apply(t, self, args) : s;
    };
    hookMethod(P, DP, "toString", textMethod(0));
    hookMethod(P, DP, "toDateString", textMethod(1));
    hookMethod(P, DP, "toTimeString", textMethod(2));

    const zonedLocale = (t, self, args) => {
      apply(getTime, self, []);
      return apply(t, self, safeArgs((a) => zonedLocaleArgs(win, a), args));
    };
    hookMethod(P, DP, "toLocaleString", zonedLocale);
    hookMethod(P, DP, "toLocaleDateString", zonedLocale);
    hookMethod(P, DP, "toLocaleTimeString", zonedLocale);

    hookMethod(P, D, "parse", (t, self, args) => {
      let s;
      try {
        s = `${argAt(args, 0)}`;
      } catch (e) {
        return apply(t, self, args);
      }
      return parseUTC(s);
    });

    /** ToPrimitive with the default hint, or `undefined` to defer to native. */
    function toPrimitive(v) {
      const exotic = v[SymbolToPrimitive];
      if (exotic !== undefined && exotic !== null) {
        if (typeof exotic !== "function") return undefined;
        const r = apply(exotic, v, ["default"]);
        return isObject(r) ? undefined : { value: r };
      }
      const order = ["valueOf", "toString"];
      for (let i = 0; i < 2; i++) {
        const f = v[order[i]];
        if (typeof f === "function") {
          const r = apply(f, v, []);
          if (!isObject(r)) return { value: r };
        }
      }
      return undefined;
    }

    function constructorArgs(args) {
      if (args.length === 0) return args;
      if (args.length >= 2) return [apply(nativeUTC, D, args)];
      const v = args[0];
      if (isObject(v)) {
        try {
          apply(getTime, v, []);
          return args;
        } catch (e) {
          // Not a Date: convert below.
        }
        const prim = toPrimitive(v);
        if (prim === undefined) return args;
        return [typeof prim.value === "string" ? parseUTC(prim.value) : prim.value];
      }
      return typeof v === "string" ? [parseUTC(v)] : args;
    }

    const DateProxy = wrap(P, D, {
      apply: () => {
        const s = utcText(new D(), 0);
        return s === null ? D() : s;
      },
      construct: (t, args, newTarget) => construct(t, constructorArgs(args), newTarget),
    });
    pointConstructorAt(D, DateProxy);
    const d = getOwnPropertyDescriptor(win, "Date");
    defineProperty(win, "Date", bare({
      value: DateProxy, writable: d.writable, enumerable: d.enumerable, configurable: d.configurable,
    }));
  }

  function twin(P, DP, local, utc) {
    const u = methodOf(DP, utc);
    if (u) hookMethod(P, DP, local, (t, self, args) => apply(u, self, args));
  }

  function patchTemporal(win, P) {
    const T = win.Temporal;
    if (!T) return;
    const Now = T.Now;
    hookMethod(P, Now, "timeZoneId", (t, self, args) => {
      apply(t, self, args);
      return ZONE_NAME;
    });
    const nowMethods = ["zonedDateTimeISO", "plainDateTimeISO", "plainDateISO", "plainTimeISO"];
    for (let i = 0; i < nowMethods.length; i++) {
      hookMethod(P, Now, nowMethods[i], (t, self, args) => apply(t, self,
        argAt(args, 0) === undefined ? withArgs(args, { 0: ZONE_NAME }) : args));
    }
    if (T.Instant) {
      hookMethod(P, T.Instant.prototype, "toLocaleString",
        (t, self, args) => apply(t, self, safeArgs((a) => zonedLocaleArgs(win, a), args)));
    }
    const others = ["ZonedDateTime", "PlainDateTime", "PlainDate", "PlainTime",
      "PlainYearMonth", "PlainMonthDay", "Duration"];
    for (let i = 0; i < others.length; i++) {
      const C = T[others[i]];
      if (C) {
        hookMethod(P, C.prototype, "toLocaleString",
          (t, self, args) => apply(t, self, safeArgs(localeArgs, args)));
      }
    }
  }

  const LAST_MODIFIED = /^(\d\d)\/(\d\d)\/(\d{4}) (\d\d):(\d\d):(\d\d)$/;

  function patchLastModified(win, P, D) {
    const DP = D.prototype;
    const getters = ["getUTCMonth", "getUTCDate", "getUTCFullYear",
      "getUTCHours", "getUTCMinutes", "getUTCSeconds"];
    const natives = [];
    for (let i = 0; i < getters.length; i++) natives[i] = methodOf(DP, getters[i]);
    hookGetter(P, win.Document.prototype, "lastModified", (t, self, args) => {
      const s = apply(t, self, args);
      try {
        const m = apply(regexExec, LAST_MODIFIED, [s]);
        if (m === null) return s;
        // The native string is local time; read it with the native Date.
        const d = new D(+m[3], +m[1] - 1, +m[2], +m[4], +m[5], +m[6]);
        const v = [];
        for (let i = 0; i < natives.length; i++) v[i] = apply(natives[i], d, []);
        if (v[2] !== v[2]) return s;
        let year = "" + v[2];
        while (year.length < 4) year = "0" + year;
        return pad2(v[0] + 1) + "/" + pad2(v[1]) + "/" + year + " " +
          pad2(v[3]) + ":" + pad2(v[4]) + ":" + pad2(v[5]);
      } catch (e) {
        return s;
      }
    });
  }

  // D. Canvas --------------------------------------------------------------

  /**
   * Nudge one channel by 1 on pixels whose colour differs from their left
   * neighbour, so flat fills stay exact. The change depends only on the
   * seed and the two pixels' own colours, which keeps repeated or
   * overlapping reads of the same drawing consistent within a document.
   * Alpha is never touched, nor are fully transparent pixels.
   */
  function alterPixels(px, offset, width, height, stride, banded) {
    let changed = 0;
    const total = width * height;
    const step = banded && total > FULL_SCAN_PIXELS ? ceil(total / FULL_SCAN_PIXELS) : 1;
    const phase = seed[3] % step;
    for (let y = 0; y < height; y++) {
      if (step > 1 && ((y / BAND_ROWS) | 0) % step !== phase) continue;
      const row = offset + y * stride;
      // Right to left, so each left neighbour is still unaltered.
      for (let x = width - 1; x > 0; x--) {
        const i = row + x * 4;
        const a = px[i + 3];
        if (a === 0) continue;
        const r = px[i], g = px[i + 1], b = px[i + 2];
        const lr = px[i - 4], lg = px[i - 3], lb = px[i - 2];
        if (r === lr && g === lg && b === lb) continue;
        const k = mix32(mix32(seed[0] ^ (r | (g << 8) | (b << 16) | (a << 24))) ^
          seed[1] ^ (lr | (lg << 8) | (lb << 16)));
        const c = i + (k % 3);
        const v = px[c];
        px[c] = k & 8 ? (v === 255 ? 254 : v + 1) : (v === 0 ? 1 : v - 1);
        changed++;
      }
    }
    return changed;
  }

  function isByteArray(v) {
    const tag = apply(typedArrayTag, v, []);
    return tag === "Uint8ClampedArray" || tag === "Uint8Array";
  }

  function patchCanvas(win, P) {
    const ImageDataProto = win.ImageData.prototype;
    const imageWidth = getterOf(ImageDataProto, "width");
    const imageHeight = getterOf(ImageDataProto, "height");
    const imageData = getterOf(ImageDataProto, "data");

    function noiseImage(img) {
      const data = apply(imageData, img, []);
      if (apply(typedArrayTag, data, []) !== "Uint8ClampedArray") return;
      const w = apply(imageWidth, img, []);
      const h = apply(imageHeight, img, []);
      alterPixels(data, 0, w, h, w * 4, true);
    }

    /**
     * Draw `source` onto a fresh 2D surface of the same size and alter that,
     * band by band for large surfaces. Returns the surface, or null when
     * nothing needed to change, so the caller can export the original.
     */
    function noisyCopy(source, w, h, surface, ctxProto) {
      const draw = methodOf(ctxProto, "drawImage");
      const read = methodOf(ctxProto, "getImageData");
      const write = methodOf(ctxProto, "putImageData");
      return (ctx) => {
        apply(draw, ctx, [source, 0, 0]);
        let changed = 0;
        const total = w * h;
        if (total <= FULL_SCAN_PIXELS) {
          const img = apply(read, ctx, [0, 0, w, h]);
          changed = alterPixels(apply(imageData, img, []), 0, w, h, w * 4, false);
          if (changed) apply(write, ctx, [img, 0, 0]);
        } else {
          const step = ceil(total / FULL_SCAN_PIXELS);
          const phase = seed[3] % step;
          for (let y0 = 0; y0 < h; y0 += BAND_ROWS) {
            if (((y0 / BAND_ROWS) | 0) % step !== phase) continue;
            const bh = h - y0 < BAND_ROWS ? h - y0 : BAND_ROWS;
            const img = apply(read, ctx, [0, y0, w, bh]);
            const n = alterPixels(apply(imageData, img, []), 0, w, bh, w * 4, false);
            if (n) apply(write, ctx, [img, 0, y0]);
            changed += n;
          }
        }
        return changed ? surface : null;
      };
    }

    const readOptions = bare({ willReadFrequently: true });

    const C2D = win.CanvasRenderingContext2D;
    const HCE = win.HTMLCanvasElement;
    if (HCE && C2D) {
      const HP = HCE.prototype;
      const width = getterOf(HP, "width");
      const height = getterOf(HP, "height");
      const setWidth = setterOf(HP, "width");
      const setHeight = setterOf(HP, "height");
      const getContext = methodOf(HP, "getContext");
      const createElementNS = methodOf(win.Document.prototype, "createElementNS");
      const documentGetter = getterOf(win, "document");
      const C2DProto = C2D.prototype;

      const canvasCopy = (canvas) => {
        const w = apply(width, canvas, []);
        const h = apply(height, canvas, []);
        if (!w || !h) return null;
        const doc = documentGetter ? apply(documentGetter, win, []) : win.document;
        // createElementNS gives an HTML canvas in XML documents too.
        const tmp = apply(createElementNS, doc, [XHTML, "canvas"]);
        apply(setWidth, tmp, [w]);
        apply(setHeight, tmp, [h]);
        const ctx = apply(getContext, tmp, ["2d", readOptions]);
        return noisyCopy(canvas, w, h, tmp, C2DProto)(ctx);
      };

      const exportVia = (t, self, args) => {
        let tmp = null;
        try {
          tmp = canvasCopy(self);
        } catch (e) {
          tmp = null;
        }
        if (tmp !== null) {
          try {
            return apply(t, tmp, args);
          } catch (e) {
            // Fall through: the native call reports the error.
          }
        }
        return apply(t, self, args);
      };
      hookMethod(P, HP, "toDataURL", exportVia);
      hookMethod(P, HP, "toBlob", exportVia);
    }

    const readTrap = (t, self, args) => {
      const img = apply(t, self, args);
      try {
        noiseImage(img);
      } catch (e) {
        // The page still gets the native pixels.
      }
      return img;
    };
    if (C2D) hookMethod(P, C2D.prototype, "getImageData", readTrap);

    const OC = win.OffscreenCanvas;
    const OC2D = win.OffscreenCanvasRenderingContext2D;
    if (OC2D) hookMethod(P, OC2D.prototype, "getImageData", readTrap);
    if (OC && OC2D) {
      const OP = OC.prototype;
      const width = getterOf(OP, "width");
      const height = getterOf(OP, "height");
      const getContext = methodOf(OP, "getContext");
      const OC2DProto = OC2D.prototype;
      const offscreenCopy = (canvas) => {
        const w = apply(width, canvas, []);
        const h = apply(height, canvas, []);
        if (!w || !h) return null;
        const tmp = construct(OC, [w, h]);
        const ctx = apply(getContext, tmp, ["2d", readOptions]);
        return noisyCopy(canvas, w, h, tmp, OC2DProto)(ctx);
      };
      hookMethod(P, OP, "convertToBlob", (t, self, args) => {
        let tmp = null;
        try {
          tmp = offscreenCopy(self);
        } catch (e) {
          tmp = null;
        }
        if (tmp !== null) {
          try {
            return apply(t, tmp, args);
          } catch (e) {
            // Fall through to the native call.
          }
        }
        return apply(t, self, args);
      });
    }
  }

  // E. WebGL ---------------------------------------------------------------

  function patchWebGL(win, P) {
    const protos = [[win.WebGLRenderingContext, false], [win.WebGL2RenderingContext, true]];
    for (let i = 0; i < protos.length; i++) {
      const C = protos[i][0];
      const isWebGL2 = protos[i][1];
      if (C) guard(() => patchWebGLProto(P, C.prototype, isWebGL2));
    }
  }

  function patchWebGLProto(P, proto, isWebGL2) {
    const getParameter = methodOf(proto, "getParameter");
    const isContextLost = methodOf(proto, "isContextLost");

    hookMethod(P, proto, "getParameter", (t, self, args) => {
      if (args.length === 0) return apply(t, self, args);
      // Convert once, the way the binding does, so an object whose valueOf
      // returns the hidden enum cannot slip past the check.
      let pname;
      try {
        pname = +args[0] >>> 0;
      } catch (e) {
        return apply(t, self, args);
      }
      const r = apply(t, self, withArgs(args, { 0: pname }));
      return pname === UNMASKED_VENDOR || pname === UNMASKED_RENDERER ? null : r;
    });

    hookMethod(P, proto, "getExtension", (t, self, args) => {
      if (args.length === 0) return apply(t, self, args);
      let name;
      try {
        name = `${args[0]}`;
      } catch (e) {
        return apply(t, self, args);
      }
      if (apply(toLowerCase, name, []) === HIDDEN_EXTENSION) {
        // Receiver check without enabling the extension.
        apply(isContextLost, self, []);
        return null;
      }
      return apply(t, self, withArgs(args, { 0: name }));
    });

    hookMethod(P, proto, "getSupportedExtensions", (t, self, args) => {
      const list = apply(t, self, args);
      if (!isArray(list)) return list;
      try {
        let hidden = -1;
        for (let i = 0; i < list.length; i++) {
          if (typeof list[i] === "string" && apply(toLowerCase, list[i], []) === HIDDEN_EXTENSION) hidden = i;
        }
        if (hidden >= 0) {
          for (let i = hidden; i < list.length - 1; i++) list[i] = list[i + 1];
          list.length = list.length - 1;
        }
      } catch (e) {
        // Leave the list as the native returned it.
      }
      return list;
    });

    hookMethod(P, proto, "readPixels", (t, self, args) => {
      const r = apply(t, self, args);
      try {
        noiseReadPixels(self, args);
      } catch (e) {
        // The page still gets the native pixels.
      }
      return r;
    });

    /**
     * Only the default framebuffer, RGBA bytes into a typed array, and plain
     * packing: off-screen framebuffers are how maps and 3D apps do GPU
     * picking, and those must read back exactly.
     */
    function noiseReadPixels(gl, args) {
      if (args.length < 7) return;
      const pixels = args[6];
      if (!isByteArray(pixels)) return;
      if ((+args[4] >>> 0) !== RGBA || (+args[5] >>> 0) !== UNSIGNED_BYTE) return;
      if (apply(getParameter, gl, [FRAMEBUFFER_BINDING]) !== null) return;
      const w = args[2] | 0;
      const h = args[3] | 0;
      if (w <= 0 || h <= 0) return;
      if (isWebGL2 && (apply(getParameter, gl, [PACK_ROW_LENGTH]) ||
        apply(getParameter, gl, [PACK_SKIP_ROWS]) || apply(getParameter, gl, [PACK_SKIP_PIXELS]))) return;
      const align = apply(getParameter, gl, [PACK_ALIGNMENT]) || 4;
      const rowBytes = w * 4;
      const stride = ceil(rowBytes / align) * align;
      const offset = args.length > 7 ? +args[7] >>> 0 : 0;
      if (offset + stride * (h - 1) + rowBytes > apply(typedArrayLength, pixels, [])) return;
      alterPixels(pixels, offset, w, h, stride, true);
    }
  }

  // F. Audio ---------------------------------------------------------------

  /** Per-index factor 1 ± (0.5..1)e-7: far below hearing, not a uniform scale. */
  function audioFactor(i) {
    const k = mix32(seed[2] ^ mix32((i ^ seed[3]) >>> 0));
    const magnitude = (0.5 + (k & 0xffff) / 131072) * AUDIO_NOISE;
    return k & 0x10000 ? 1 + magnitude : 1 - magnitude;
  }

  function noiseFloats(arr, count) {
    for (let i = 0; i < count; i++) {
      const v = arr[i];
      if (v !== 0 && v === v && v !== Infinity && v !== -Infinity) arr[i] = v * audioFactor(i);
    }
  }

  /** Noise a channel's storage once, however often the page reads it. */
  function noiseChannelOnce(arr) {
    if (apply(typedArrayTag, arr, []) !== "Float32Array") return;
    const buffer = apply(typedArrayBuffer, arr, []);
    const offset = apply(typedArrayOffset, arr, []);
    let done = apply(weakMapGet, noisedAudio, [buffer]);
    if (done === undefined) {
      done = objectCreate(null);
      apply(weakMapSet, noisedAudio, [buffer, done]);
    }
    if (done[offset]) return;
    done[offset] = true;
    noiseFloats(arr, apply(typedArrayLength, arr, []));
  }

  function patchAudio(win, P) {
    const AB = win.AudioBuffer;
    if (AB) {
      const proto = AB.prototype;
      const getChannelData = methodOf(proto, "getChannelData");
      hookMethod(P, proto, "getChannelData", (t, self, args) => {
        const arr = apply(t, self, args);
        try {
          noiseChannelOnce(arr);
        } catch (e) {
          // Native data is still correct data.
        }
        return arr;
      });
      hookMethod(P, proto, "copyFromChannel", (t, self, args) => {
        try {
          if (args.length >= 2) noiseChannelOnce(apply(getChannelData, self, [args[1]]));
        } catch (e) {
          // An invalid channel is reported by the native call below.
        }
        return apply(t, self, args);
      });
    }

    const AN = win.AnalyserNode;
    if (AN) {
      const proto = AN.prototype;
      const fftSize = getterOf(proto, "fftSize");
      const binCount = getterOf(proto, "frequencyBinCount");
      // The byte variants are left alone: their values are already
      // quantised to 8 bits, and noise large enough to survive that would be
      // a visible change rather than an invisible one.
      const floatTrap = (sizeGetter) => (t, self, args) => {
        const r = apply(t, self, args);
        try {
          const arr = args[0];
          if (apply(typedArrayTag, arr, []) === "Float32Array") {
            const len = apply(typedArrayLength, arr, []);
            const filled = apply(sizeGetter, self, []);
            noiseFloats(arr, len < filled ? len : filled);
          }
        } catch (e) {
          // Keep the native values.
        }
        return r;
      };
      if (binCount) hookMethod(P, proto, "getFloatFrequencyData", floatTrap(binCount));
      if (fftSize) hookMethod(P, proto, "getFloatTimeDomainData", floatTrap(fftSize));
    }
  }

  // G. Hardware and screen -------------------------------------------------

  /**
   * A processor count between half the real one (at least 2) and the real
   * one, capped at MAX_CORES, picked by the seed: stable within a document,
   * different in the next, and never more than the machine really has.
   */
  function seededCores(real) {
    if (typeof real !== "number" || real !== real) return real;
    const hi = real < MAX_CORES ? real : MAX_CORES;
    const half = ceil(hi / 2);
    const lo = half > 2 ? half : 2;
    if (hi <= lo) return hi;
    const h = mix32(mix32(seed[1] ^ CORES_SALT) ^ seed[2]);
    return lo + (h % (hi - lo + 1));
  }

  function patchHardware(win, P) {
    const proto = win.Navigator.prototype;
    hookGetter(P, proto, "hardwareConcurrency", (t, self, args) => seededCores(apply(t, self, args)));
    hookGetter(P, proto, "deviceMemory", (t, self, args) => {
      const v = apply(t, self, args);
      return typeof v === "number" && v > MAX_MEMORY ? MAX_MEMORY : v;
    });
  }

  function patchScreen(win, P) {
    const innerWidth = getterOf(win, "innerWidth");
    const innerHeight = getterOf(win, "innerHeight");
    const readInner = (getter, key) => (getter ? apply(getter, win, []) : win[key]);

    /** Smallest common size that holds the window, or null to keep the real one. */
    function bucket() {
      const w = readInner(innerWidth, "innerWidth");
      const h = readInner(innerHeight, "innerHeight");
      for (let i = 0; i < SCREEN_SIZES.length; i++) {
        if (SCREEN_SIZES[i][0] >= w && SCREEN_SIZES[i][1] >= h) return SCREEN_SIZES[i];
      }
      return null;
    }

    const proto = win.Screen.prototype;
    const sized = (index) => (t, self, args) => {
      const v = apply(t, self, args);
      const b = bucket();
      return b === null ? v : b[index];
    };
    const fixed = (value) => (t, self, args) => {
      apply(t, self, args);
      return value;
    };
    hookGetter(P, proto, "width", sized(0));
    hookGetter(P, proto, "height", sized(1));
    hookGetter(P, proto, "availWidth", sized(0));
    hookGetter(P, proto, "availHeight", sized(1));
    hookGetter(P, proto, "availLeft", fixed(0));
    hookGetter(P, proto, "availTop", fixed(0));
    hookGetter(P, proto, "colorDepth", fixed(24));
    hookGetter(P, proto, "pixelDepth", fixed(24));

    // A maximised window then looks like any other, and the window position
    // no longer tells where on a multi-screen desktop it sits.
    hookGetter(P, win, "outerWidth", (t, self, args) => {
      apply(t, self, args);
      return readInner(innerWidth, "innerWidth");
    });
    hookGetter(P, win, "outerHeight", (t, self, args) => {
      apply(t, self, args);
      return readInner(innerHeight, "innerHeight");
    });
    const positions = ["screenX", "screenY", "screenLeft", "screenTop"];
    for (let i = 0; i < positions.length; i++) hookGetter(P, win, positions[i], fixed(0));
  }

  // H. Child frames --------------------------------------------------------

  /**
   * A same-origin frame's realm is reachable before its own copy of this
   * script runs (an about:blank iframe, for instance), so it is patched on
   * first access from here. contentDocument is null for a cross-origin
   * frame, which tells the cases apart without touching a cross-origin
   * window at all.
   */
  function patchFrames(win, P) {
    const classes = ["HTMLIFrameElement", "HTMLFrameElement", "HTMLObjectElement"];
    for (let i = 0; i < classes.length; i++) {
      const C = win[classes[i]];
      if (!C) continue;
      const proto = C.prototype;
      const documentOf = getterOf(proto, "contentDocument");
      if (!documentOf) continue;
      const prepare = (el) => {
        try {
          const doc = apply(documentOf, el, []);
          if (doc === null || doc === undefined) return;
          const child = doc.defaultView;
          if (child) install(child);
        } catch (e) {
          // Unreachable or unusual frame: leave it to its own copy.
        }
      };
      hookGetter(P, proto, "contentWindow", (t, self, args) => {
        const r = apply(t, self, args);
        if (r !== null) prepare(self);
        return r;
      });
      hookGetter(P, proto, "contentDocument", (t, self, args) => {
        const r = apply(t, self, args);
        if (r !== null) prepare(self);
        return r;
      });
    }
  }

  try {
    install(globalThis);
  } catch (e) {
    // Never let protection break the page.
  }
})();
