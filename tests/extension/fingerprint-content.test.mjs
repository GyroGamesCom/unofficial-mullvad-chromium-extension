// Tests for the fingerprinting content script (extension/content/fingerprint.js).
//
// The script runs inside node:vm contexts with a small fake DOM (see
// helpers/content-sandbox.mjs). Time zone behaviour is checked against an
// oracle: an unshimmed context while the process runs in UTC must agree,
// method for method, with a shimmed context while the process runs in other
// zones. Node applies process.env.TZ at run time and to every context at
// once, so each side is computed inside its own withTimeZone() call, and the
// results never depend on the zone the suite was started in.

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";

import { SCRIPT_SOURCE, createPage, withTimeZone } from "./helpers/content-sandbox.mjs";

const ZONES = ["America/New_York", "Asia/Kolkata", "Pacific/Chatham"];

// --- Date oracle -------------------------------------------------------------

// Runs inside a context. `locale` is what the toLocale* calls receive: the
// shimmed side passes undefined (it must default to en-US), the oracle side
// passes "en-US" explicitly so the host's own locale cannot leak in.
function dateBattery(locale) {
  const out = [];
  const show = (v) => {
    if (typeof v === "number") return Object.is(v, -0) ? "-0" : String(v);
    if (typeof v === "string") return JSON.stringify(v);
    return typeof v + ":" + String(v);
  };
  const rec = (label, f) => {
    let v;
    try {
      v = show(f());
    } catch (e) {
      v = "throws " + e.name;
    }
    out.push(label + " => " + v);
  };

  const times = [0, -1, 1, 1e12, 1.7e12, -1e12, 8.64e15, -8.64e15, NaN, 951782400000, 951868800000];
  const year = (y, m = 0, d = 1, h = 0) => {
    const x = new Date(0);
    x.setUTCFullYear(y, m, d);
    x.setUTCHours(h);
    return x.getTime();
  };
  for (const y of [0, 1, 50, 99, 100, -1, -100, -271821, 275760, 1900, 1969, 9999, 10000]) times.push(year(y, 5, 15, 12));
  times.push(year(-271821, 3, 20, 0), year(275760, 8, 13, 0));
  // Every 30 minutes around DST changes in the three zones (2026 and 1990).
  for (const [y, m, d] of [[2026, 2, 8], [2026, 10, 1], [2026, 3, 4], [2026, 3, 5], [2026, 8, 26],
    [2026, 8, 27], [2026, 2, 29], [1990, 9, 28], [2026, 11, 31], [2027, 0, 1]]) {
    const base = Date.UTC(y, m, d);
    for (let k = -2; k <= 50; k++) times.push(base + k * 1800000 + (k % 3) * 1234);
  }

  const getters = ["getFullYear", "getMonth", "getDate", "getDay", "getHours", "getMinutes",
    "getSeconds", "getMilliseconds", "getYear", "getTimezoneOffset", "getTime", "valueOf",
    "toString", "toDateString", "toTimeString", "toUTCString", "toGMTString", "toISOString",
    "toJSON", "getUTCHours", "getUTCDay"];
  const setters = [
    ["setFullYear", [2000]], ["setFullYear", [2000, 5, 15]], ["setFullYear", [50]], ["setFullYear", [NaN]],
    ["setMonth", [1]], ["setMonth", [13, 40]], ["setDate", [31]], ["setDate", [0]],
    ["setHours", [25]], ["setHours", [1, 2, 3, 4]], ["setHours", [2, 30]], ["setMinutes", [90]],
    ["setMinutes", [1, 2, 3]], ["setSeconds", [-5]], ["setMilliseconds", [1500]],
    ["setYear", [5]], ["setYear", [99.5]], ["setYear", [1999]], ["setYear", [-1]], ["setYear", [100]],
    ["setYear", [NaN]], ["setYear", []], ["setYear", ["7"]], ["setUTCHours", [3]], ["setTime", [5]],
  ];
  for (const t of times) {
    for (const g of getters) rec(`${t}.${g}`, () => new Date(t)[g]());
    rec(`${t} toPrimitive default`, () => new Date(t)[Symbol.toPrimitive]("default"));
    rec(`${t} concat`, () => "" + new Date(t));
    rec(`${t} String`, () => String(new Date(t)));
    rec(`${t} toLocaleString`, () => new Date(t).toLocaleString(locale));
    rec(`${t} toLocaleDateString`, () => new Date(t).toLocaleDateString(locale));
    rec(`${t} toLocaleTimeString`, () => new Date(t).toLocaleTimeString(locale));
    rec(`${t} toLocaleString opts`, () => new Date(t).toLocaleString(locale,
      { weekday: "long", hour: "numeric", minute: "2-digit", timeZoneName: "long" }));
    rec(`${t} DTF format`, () => new Intl.DateTimeFormat(locale, { dateStyle: "full", timeStyle: "full" }).format(t));
    rec(`${t} DTF parts`, () => JSON.stringify(Intl.DateTimeFormat(locale).formatToParts(t)));
    for (const [name, args] of setters) {
      rec(`${t}.${name}(${args})`, () => {
        const d = new Date(t);
        const r = d[name](...args);
        return r + " | " + d.getTime();
      });
    }
  }

  const ctorArgs = [
    [2026, 2, 8, 2, 30], [2026, 10, 1, 1, 30], [2026, 3, 5, 2, 45], [2026, 8, 27, 2, 50],
    [99, 0], [0, 0], [50, 5, 15], [-1, 0], [100, 0], [1970, 0, 1], [2026, 0, 1, 0, 0, 0, 0],
    [2026, 13, 40, 25, 61, 61, 1001], [NaN, 0], [275760, 8, 13], [275760, 8, 13, 0, 0, 0, 1],
    [-271821, 3, 20], [-271821, 3, 19, 23, 59], ["2026", "1"], [2026, 0, 1, 0, 0, 0, 0, 99],
    [1e20, 0], [2026.7, 0.9, 1.5],
  ];
  for (const a of ctorArgs) rec(`new Date(${a.join(",")})`, () => new Date(...a).getTime());
  for (const a of ctorArgs) rec(`Date.UTC(${a.join(",")})`, () => Date.UTC(...a));

  const strings = [
    "2026-01-01", "2026-06-15", "2026-01-01T10:00", "2026-01-01T10:00:00", "2026-01-01T10:00:00.123",
    "2026-03-08T02:30", "2026-11-01T01:30", "2026-04-05T02:30", "2026-09-27T02:50", "1990-10-28T01:30",
    "2026-01-01T10:00Z", "2026-01-01T10:00:00Z", "2026-01-01T10:00:00+05:30", "2026-01-01T10:00:00-08:00",
    "+002026-01-01T00:00:00Z", "-000001-01-01T00:00:00Z", "+275760-09-13T00:00:00Z", "0050-01-01",
    "0050-01-01T00:00", "2026-1-1", "2026-01-1", "2026/01/01", "2026/01/01 10:00", "01/02/2026",
    "1/2/2026 3:04:05 PM", "Jan 2 2026", "January 2, 2026 10:00:00", "2 January 2026", "1 Jan 2026 10:00",
    "Thu, 01 Jan 2026 10:00:00 GMT", "Thu, 01 Jan 2026 10:00:00 +0100", "Thu, 01 Jan 2026 10:00:00 -0000",
    "Thu, 01 Jan 2026 10:00:00", "Sun, 08 Mar 2026 02:30:00", "Thu, 01 Jan 0050 00:00:00 GMT",
    "Thu Jan 01 2026 10:00:00 GMT+0100 (Central European Standard Time)",
    "Thu Jan 01 2026 10:00:00 GMT+0100 (any text here)", "Thu Jan 01 2026 10:00:00 GMT-0500",
    "Thu Jan 01 2026 10:00:00 (no zone given)", "Thu Jan 01 2026", "Jan 1 2026 10:00 EST",
    "Jul 1 2026 10:00 PDT", "Jul 1 2026 10:00 CDT", "Jan 1 2026 10:00 MST", "Jan 1 2026 10:00 AM -0500",
    "Jan 1 2026 10:00 PM", "Jan 1 2026 10:00 pm", "Sun Mar 8 2026 2:30 AM", "2026-01-01t10:00:00z",
    "2026-01-01T10:00:00z", "2026-01-01t10:00", "2026-01-01 10:00:00 UTC", "2026-01-01 10:00:00 UT",
    "2026-01-01 10:00:00 Z", "2026-01-01 10:00:00 gmt", "2026-01-01 10:00", "2026-02-30", "2026-01-01T24:00",
    "garbage", "", "   ", "2026", "202601", "12:00", "Tuesday", "Jan 2026", "2026 Jan 5 10:00:00",
    "10:00 2026-01-01", "Mon, 30 Mar 2026 02:30:00 Z", "2026-07-04T12:00:00.5", "Fri Jul 04 2025 12:00:00 GMT+0000",
  ];
  for (const s of strings) {
    rec(`parse ${JSON.stringify(s)}`, () => Date.parse(s));
    rec(`new ${JSON.stringify(s)}`, () => new Date(s).getTime());
  }

  // Single non-number, non-string arguments go through ToPrimitive.
  const objects = [
    ["date", () => new Date(5)], ["valueOf", () => ({ valueOf: () => 5 })],
    ["toString only", () => ({ valueOf: undefined, toString: () => "2026-01-01T00:00" })],
    ["toPrimitive", () => ({ [Symbol.toPrimitive]: () => "2026-06-01 10:00" })],
    ["toPrimitive number", () => ({ [Symbol.toPrimitive]: (hint) => (hint === "default" ? 7 : 8) })],
    ["boolean", () => true], ["null", () => null], ["undefined", () => undefined], ["array", () => [2026]],
    ["bigint", () => 5n], ["symbol", () => Symbol("x")], ["bad toPrimitive", () => ({ [Symbol.toPrimitive]: 1 })],
    ["object result", () => ({ valueOf: () => ({}), toString: () => ({}) })],
  ];
  for (const [label, make] of objects) rec(`new Date(${label})`, () => new Date(make()).getTime());
  rec("parse(undefined)", () => Date.parse());
  rec("parse(symbol)", () => Date.parse(Symbol("x")));
  rec("parse(number)", () => Date.parse(2026));
  rec("Date.UTC", () => Date.UTC(2026, 0, 1));
  rec("Date.length", () => Date.length);
  rec("Date.name", () => Date.name);
  rec("typeof Date()", () => typeof Date());

  // Wrong receivers raise the same error as native.
  for (const name of ["getHours", "setHours", "getTimezoneOffset", "toString", "toLocaleString", "getYear", "setYear"]) {
    rec(`${name} on {}`, () => Date.prototype[name].call({}, 1));
  }
  return JSON.stringify(out);
}

function runBattery(page, locale) {
  return JSON.parse(page.run(`(${dateBattery})(${locale === undefined ? "undefined" : JSON.stringify(locale)})`));
}

function assertSameLines(actual, expected, label) {
  assert.equal(actual.length, expected.length, `${label}: battery length differs`);
  const diffs = [];
  for (let i = 0; i < expected.length; i++) {
    if (actual[i] !== expected[i]) diffs.push(`  got:  ${actual[i]}\n  want: ${expected[i]}`);
  }
  assert.equal(diffs.length, 0, `${label}: ${diffs.length} mismatches\n${diffs.slice(0, 15).join("\n")}`);
}

describe("time zone", () => {
  test("Node applies TZ changes at run time, to new and existing contexts", () => {
    const page = createPage({ shim: false });
    const offsets = ZONES.map((z) => withTimeZone(z, () => page.run("new Date(Date.UTC(2026, 0, 15)).getTimezoneOffset()")));
    assert.deepEqual(offsets, [300, -330, -825]);
    const fresh = withTimeZone("Asia/Kolkata", () => createPage({ shim: false }).run("new Date(0).getHours()"));
    assert.equal(fresh, 5);
    assert.equal(withTimeZone("UTC", () => page.run("new Date(0).getTimezoneOffset()")), 0);
  });

  const oracle = withTimeZone("UTC", () => runBattery(createPage({ shim: false }), "en-US"));

  test("the oracle itself is a UTC reading", () => {
    assert.ok(oracle.includes('0.toString => "Thu Jan 01 1970 00:00:00 GMT+0000 (Coordinated Universal Time)"'));
  });

  for (const zone of ZONES) {
    test(`every Date method in ${zone} matches a real UTC run`, () => {
      const shimmed = withTimeZone(zone, () => {
        const page = createPage();
        // Sanity: the zone really is in effect for an unshimmed context.
        assert.notEqual(createPage({ shim: false }).run("new Date(Date.UTC(2026,0,15)).getTimezoneOffset()"), 0);
        return runBattery(page, undefined);
      });
      assertSameLines(shimmed, oracle, zone);
    });
  }

  test("the battery is sensitive: an unshimmed run in another zone differs", () => {
    const unshimmed = withTimeZone("Asia/Kolkata", () => runBattery(createPage({ shim: false }), "en-US"));
    const differing = unshimmed.filter((line, i) => line !== oracle[i]).length;
    assert.ok(differing > unshimmed.length / 4, `only ${differing} lines differ`);
    const parses = unshimmed.filter((line, i) => line.startsWith("parse ") && line !== oracle[i]).length;
    assert.ok(parses >= 20, `only ${parses} parse lines differ`);
  });

  test("a shimmed run in UTC also matches (no double shift)", () => {
    const shimmed = withTimeZone("UTC", () => runBattery(createPage(), undefined));
    assertSameLines(shimmed, oracle, "UTC");
  });

  test("Date() as a function prints now in the UTC format", () => {
    withTimeZone("Asia/Kolkata", () => {
      const page = createPage();
      const s = page.run("Date()");
      assert.match(s, /^\w{3} \w{3} \d\d \d{4} \d\d:\d\d:\d\d GMT\+0000 \(Coordinated Universal Time\)$/);
      const now = page.run("Date.now()");
      assert.ok(Math.abs(Date.parse(s.replace(/ \(.*\)$/, "")) - now) < 2000);
      assert.equal(page.run("Date(2026, 0, 1) === Date()"), true);
    });
  });

  test("document.lastModified is re-expressed in UTC", () => {
    const at = (zone) => withTimeZone(zone, () => createPage({ lastModified: "03/15/2026 14:05:09" }).run("document.lastModified"));
    assert.equal(at("America/New_York"), "03/15/2026 18:05:09");
    assert.equal(at("Asia/Kolkata"), "03/15/2026 08:35:09");
    assert.equal(at("Pacific/Chatham"), "03/15/2026 00:20:09");
    assert.equal(at("UTC"), "03/15/2026 14:05:09");
    const odd = withTimeZone("Asia/Kolkata", () => createPage({ lastModified: "not a date" }).run("document.lastModified"));
    assert.equal(odd, "not a date");
  });
});

describe("Date constructor", () => {
  const page = createPage();

  test("subclasses, instanceof, constructor and statics", () => {
    withTimeZone("America/New_York", () => {
      assert.equal(page.run(`
        class X extends Date { tag() { return "x" + this.getHours(); } }
        const x = new X(2026, 0, 1, 5);
        [x instanceof X, x instanceof Date, x.tag(), x.getTime() === Date.UTC(2026, 0, 1, 5),
         Object.getPrototypeOf(X.prototype) === Date.prototype, X.name, new X() instanceof X].join()`),
      "true,true,x5,true,true,X,true");
      assert.equal(page.run("new Date(2026, 0, 1) instanceof Date"), true);
      assert.equal(page.run("Date.prototype.constructor === Date"), true);
      assert.equal(page.run("new Date().constructor === Date"), true);
      assert.equal(page.run("Date.length"), 7);
      assert.equal(page.run("Date.name"), "Date");
      assert.equal(page.run("typeof Date.now()"), "number");
      assert.equal(page.run("Date.UTC(2026, 0)"), Date.UTC(2026, 0));
      assert.equal(page.run("Reflect.construct(Date, [2026, 0], Array) instanceof Array"), true);
      assert.equal(page.run("Object.prototype.toString.call(Reflect.construct(Date, [0], Array))"), "[object Date]");
    });
  });

  test("valueOf and toString of an argument run exactly once", () => {
    assert.equal(page.run(`
      let n = 0;
      new Date({ valueOf() { n++; return "x"; }, toString() { n += 10; return "2026-01-01"; } });
      let m = 0;
      new Date(2026, { valueOf() { m++; return 1; } });
      [n, m].join()`), "1,1");
  });

  test("errors from argument conversion surface as native errors", () => {
    assert.equal(page.run("try { new Date(Symbol()); } catch (e) { e instanceof TypeError }"), true);
    assert.equal(page.run("try { new Date({ valueOf() { throw new RangeError('mine'); } }); } catch (e) { e.message }"), "mine");
  });
});

describe("Intl and language", () => {
  test("defaults: en-US and UTC", () => {
    withTimeZone("Asia/Kolkata", () => {
      const page = createPage();
      assert.equal(page.run("Intl.DateTimeFormat().resolvedOptions().timeZone"), "UTC");
      for (const [ctor, extra] of [["DateTimeFormat", ""], ["NumberFormat", ""], ["Collator", ""], ["PluralRules", ""],
        ["RelativeTimeFormat", ""], ["ListFormat", ""], ["DisplayNames", ", { type: 'region' }"], ["Segmenter", ""]]) {
        const same = `new Intl.${ctor}(undefined${extra}).resolvedOptions().locale === new Intl.${ctor}("en-US"${extra}).resolvedOptions().locale`;
        assert.equal(page.run(same), true, ctor);
        assert.equal(page.run(same.replace("undefined", "[]")), true, ctor + " []");
      }
      assert.equal(page.run("new Intl.DateTimeFormat().resolvedOptions().locale"), "en-US");
      assert.equal(page.run("(1234567.891).toLocaleString()"), "1,234,567.891");
      assert.equal(page.run("(12345n).toLocaleString()"), "12,345");
      assert.equal(page.run("new Date(0).toLocaleString()"), "1/1/1970, 12:00:00 AM");
      assert.equal(page.run("new Date(0).toLocaleTimeString(undefined, { timeZoneName: 'short' })"), "12:00:00 AM UTC");
    });
  });

  test("explicit locale and timeZone are respected", () => {
    withTimeZone("America/New_York", () => {
      const page = createPage();
      assert.equal(page.run("new Intl.DateTimeFormat('de-DE').resolvedOptions().locale"), "de-DE");
      assert.equal(page.run("new Intl.DateTimeFormat('en-US', { timeZone: 'Pacific/Chatham' }).resolvedOptions().timeZone"), "Pacific/Chatham");
      assert.equal(page.run("new Date(0).toLocaleString('en-US', { timeZone: 'Asia/Kolkata' })"), "1/1/1970, 5:30:00 AM");
      assert.equal(page.run("(1234.5).toLocaleString('de-DE')"), "1.234,5");
      assert.equal(page.run("new Intl.NumberFormat('de-DE').format(1234.5)"), "1.234,5");
    });
  });

  test("options: getters read as often as natively, the object is not modified, null still throws", () => {
    const page = createPage();
    const probe = `
      const reads = {};
      const opts = {};
      for (const k of ["timeZone", "hour", "minute"]) Object.defineProperty(opts, k, {
        get() { reads[k] = (reads[k] || 0) + 1; return k === "timeZone" ? undefined : "numeric"; }, enumerable: true });
      new Intl.DateTimeFormat(undefined, opts).format(0);
      JSON.stringify([Object.entries(reads).sort(), Object.keys(opts).length, opts.hasOwnProperty("timeZone")])`;
    assert.equal(page.run(probe), createPage({ shim: false }).run(probe));
    assert.equal(page.run("try { new Intl.DateTimeFormat('en-US', null); 'no' } catch (e) { e.constructor === TypeError }"), true);
    assert.equal(page.run("try { new Date(0).toLocaleString('en-US', null); 'no' } catch (e) { e.constructor === TypeError }"), true);
    assert.equal(page.run("Object.prototype.hour = 'numeric'; const s = new Date(0).toLocaleDateString(); delete Object.prototype.hour; s"), "1/1/1970");
  });

  test("DateTimeFormat without new, subclassing and constructor link", () => {
    const page = createPage();
    assert.equal(page.run("Intl.DateTimeFormat() instanceof Intl.DateTimeFormat"), true);
    assert.equal(page.run("Intl.DateTimeFormat.prototype.constructor === Intl.DateTimeFormat"), true);
    assert.equal(page.run("class F extends Intl.DateTimeFormat {}; new F().resolvedOptions().timeZone + (new F() instanceof F)"), "UTCtrue");
    assert.equal(page.run("Intl.DateTimeFormat.supportedLocalesOf(['en-US']).join()"), "en-US");
    assert.equal(page.run("Intl.DateTimeFormat.name + Intl.DateTimeFormat.length"), "DateTimeFormat0");
    assert.equal(page.run("try { Intl.PluralRules(); 'no' } catch (e) { e.constructor === TypeError }"), true);
  });

  test("navigator.language and languages", () => {
    const page = createPage();
    assert.equal(page.run("navigator.language"), "en-US");
    assert.equal(page.run("navigator.languages === navigator.languages"), true);
    assert.equal(page.run("Object.isFrozen(navigator.languages)"), true);
    assert.equal(page.run("JSON.stringify(navigator.languages)"), '["en-US","en"]');
    assert.equal(page.run("Array.isArray(navigator.languages) && navigator.languages instanceof Array"), true);
    assert.equal(page.run("try { Object.getOwnPropertyDescriptor(Navigator.prototype, 'language').get.call({}); 'no' } catch (e) { e.message }"),
      "Illegal invocation");
  });

  test("Temporal defaults to UTC where it exists", { skip: typeof Temporal === "undefined" && "no Temporal in this Node" }, () => {
    withTimeZone("Asia/Kolkata", () => {
      const page = createPage();
      if (page.run("typeof Temporal") === "undefined") return;
      assert.equal(page.run("Temporal.Now.timeZoneId()"), "UTC");
      assert.equal(page.run("Temporal.Now.zonedDateTimeISO().timeZoneId"), "UTC");
      assert.equal(page.run("Temporal.Now.zonedDateTimeISO('Asia/Kolkata').timeZoneId"), "Asia/Kolkata");
      assert.equal(page.run(`
        const z = Temporal.Now.zonedDateTimeISO();
        const p = Temporal.Now.plainDateTimeISO();
        Math.abs(z.toPlainDateTime().until(p).total('second')) < 5`), true);
      assert.equal(page.run("Temporal.Instant.fromEpochMilliseconds(0).toLocaleString()"), "1/1/1970, 12:00:00 AM");
      assert.equal(page.run("Temporal.Instant.fromEpochMilliseconds(0).toLocaleString('en-US', { timeZone: 'Asia/Kolkata' })"), "1/1/1970, 5:30:00 AM");
    });
  });
});

// The documented range for a real processor count: [lo, hi], or exactly hi.
function coreRange(real) {
  const hi = Math.min(real, 8);
  const lo = Math.max(2, Math.ceil(hi / 2));
  return hi <= lo ? [hi, hi] : [lo, hi];
}

describe("hardware and screen", () => {
  test("processor count: within half..real (at most 8), never above real, per seed", () => {
    const seen = new Set();
    for (let seed = 1; seed <= 60; seed++) {
      const page = createPage({ seed });
      for (const real of [1, 2, 3, 4, 6, 8, 12, 64]) {
        page.run(`__setCores(${real})`);
        const v = page.run("navigator.hardwareConcurrency");
        const [lo, hi] = coreRange(real);
        assert.ok(Number.isInteger(v) && v >= lo && v <= hi && v <= real, `real ${real}, seed ${seed}: ${v}`);
        if (real === 8) seen.add(v);
      }
    }
    assert.ok(seen.size >= 4, `only ${[...seen]} seen for 8 cores`);
    assert.deepEqual([1, 2].map((real) => createPage({ hardwareConcurrency: real }).run("navigator.hardwareConcurrency")), [1, 2]);
  });

  test("processor count: stable in a document, shared with a same-origin child frame", () => {
    for (const seed of [3, 40, 77]) {
      const page = createPage({ seed, hardwareConcurrency: 16 });
      const v = page.run("navigator.hardwareConcurrency");
      assert.equal(page.run("[1, 2, 3, 4, 5].map(() => navigator.hardwareConcurrency).join()"), [v, v, v, v, v].join());
      const child = createPage({ shim: false, seed: seed + 1000, hardwareConcurrency: 16 });
      page.attachFrame("f", child);
      page.run("f.contentWindow");
      assert.equal(child.run("navigator.hardwareConcurrency"), v);
    }
    assert.equal(createPage().run("try { Object.getOwnPropertyDescriptor(Navigator.prototype, 'hardwareConcurrency').get.call({}); 'no' } catch (e) { e.message }"),
      "Illegal invocation");
    assert.equal(createPage({ hardwareConcurrency: "x" }).run("navigator.hardwareConcurrency"), "x");
  });

  test("memory is capped at 8", () => {
    assert.equal(createPage({ deviceMemory: 32 }).run("navigator.deviceMemory"), 8);
    assert.equal(createPage({ deviceMemory: 2 }).run("navigator.deviceMemory"), 2);
    assert.equal(createPage({ deviceMemory: null }).run("'deviceMemory' in navigator"), false);
  });

  test("screen reports the smallest common size that fits the window", () => {
    const cases = [
      [800, 600, 1366, 768], [1366, 768, 1366, 768], [1367, 700, 1536, 864], [1500, 900, 1920, 1080],
      [1920, 1080, 1920, 1080], [2000, 1000, 2560, 1440], [3000, 2000, 3840, 2160],
    ];
    for (const [iw, ih, w, h] of cases) {
      const page = createPage({ innerWidth: iw, innerHeight: ih });
      assert.deepEqual(page.run("[screen.width, screen.height, screen.availWidth, screen.availHeight].join()"),
        [w, h, w, h].join(), `${iw}x${ih}`);
    }
    const huge = createPage({ innerWidth: 5000, innerHeight: 3000, screen: { width: 5120, height: 2880 } });
    assert.equal(huge.run("[screen.width, screen.height].join()"), "5120,2880");
  });

  test("screen follows a resize; window geometry and depth are fixed", () => {
    const page = createPage({ innerWidth: 1200, innerHeight: 700 });
    assert.equal(page.run("screen.width"), 1366);
    page.run("__resize(1700, 950)");
    assert.equal(page.run("screen.width"), 1920);
    assert.equal(page.run("[outerWidth, outerHeight].join()"), "1700,950");
    assert.equal(page.run("[screenX, screenY, screenLeft, screenTop, screen.availLeft, screen.availTop].join()"), "0,0,0,0,0,0");
    assert.equal(page.run("[screen.colorDepth, screen.pixelDepth].join()"), "24,24");
    assert.equal(page.run("try { Object.getOwnPropertyDescriptor(Screen.prototype, 'width').get.call({}); 'no' } catch (e) { e.message }"),
      "Illegal invocation");
  });
});

// --- Plugins ---------------------------------------------------------------

describe("plugins", () => {
  test("navigator.plugins and PluginArray are left alone", () => {
    const page = createPage({ seed: 9 });
    const real = createPage({ shim: false });
    const probe = "JSON.stringify(Array.from(navigator.plugins, (p) => p.name))";
    assert.equal(page.run(probe), real.run(probe));
    assert.deepEqual(JSON.parse(page.run(probe)), ["PDF Viewer", "Chrome PDF Viewer", "Chromium PDF Viewer",
      "Microsoft Edge PDF Viewer", "WebKit built-in PDF"]);
    // The very object the native getter returns, and the original methods.
    assert.equal(page.run("navigator.plugins === __nativePlugins"), true);
    assert.equal(page.run("Object.getOwnPropertyDescriptor(Navigator.prototype, 'plugins').get === __nativePluginsGetter"), true);
    assert.equal(page.run("PluginArray.prototype.item === __nativePluginItem"), true);
  });
});

// --- Canvas ----------------------------------------------------------------

// A drawing with flat areas and sharp edges; runs inside a page.
const DRAW = `
  function draw(c) {
    const ctx = c.getContext("2d");
    ctx.fillStyle = [200, 40, 40, 255]; ctx.fillRect(0, 0, 40, 20);
    ctx.fillStyle = [10, 120, 250, 255]; ctx.fillRect(10, 5, 12, 6);
    ctx.fillStyle = [0, 0, 0, 128]; ctx.fillRect(30, 12, 6, 6);
    ctx.fillStyle = [255, 255, 255, 255]; ctx.fillRect(24, 2, 3, 3);
    ctx.fillStyle = [0, 0, 0, 0]; ctx.fillRect(0, 16, 8, 4);
    ctx.fillStyle = [9, 9, 9, 0]; ctx.fillRect(4, 18, 2, 2);
    return ctx;
  }
  function fresh() { const c = __newCanvas(); c.width = 40; c.height = 20; draw(c); return c; }
`;

function pixels(page, expr) {
  return Array.from(page.run(`Array.from(${expr})`));
}

describe("canvas", () => {
  test("getImageData: deterministic within a page, different with another seed", () => {
    const a = createPage({ seed: 11 });
    const b = createPage({ seed: 99 });
    const real = createPage({ shim: false });
    for (const p of [a, b, real]) p.run(DRAW);
    const read = "fresh().getContext('2d').getImageData(0, 0, 40, 20).data";
    const a1 = pixels(a, read), a2 = pixels(a, read), b1 = pixels(b, read), r = pixels(real, read);
    assert.deepEqual(a1, a2);
    assert.notDeepEqual(a1, r);
    assert.notDeepEqual(a1, b1);
  });

  test("only edge pixels change, by one on one channel, never alpha or transparent pixels", () => {
    const page = createPage({ seed: 5 });
    const real = createPage({ shim: false });
    for (const p of [page, real]) p.run(DRAW);
    const read = "fresh().getContext('2d').getImageData(0, 0, 40, 20).data";
    const got = pixels(page, read), want = pixels(real, read);
    let changed = 0;
    for (let i = 0; i < want.length; i += 4) {
      const x = (i / 4) % 40;
      const diff = [0, 1, 2].filter((c) => got[i + c] !== want[i + c]);
      assert.equal(got[i + 3], want[i + 3], "alpha untouched");
      if (diff.length === 0) continue;
      changed++;
      assert.equal(diff.length, 1);
      assert.equal(Math.abs(got[i + diff[0]] - want[i + diff[0]]), 1);
      assert.notEqual(want[i + 3], 0, "transparent pixel changed");
      assert.ok(x > 0, "first column has no left neighbour");
      const same = [0, 1, 2].every((c) => want[i + c] === want[i - 4 + c]);
      assert.ok(!same, "flat pixel changed");
    }
    assert.ok(changed > 0);
  });

  test("a flat fill reads back exactly, and a get/put round trip is stable", () => {
    const page = createPage({ seed: 3 });
    assert.equal(page.run(`
      const c = __newCanvas(); c.width = 32; c.height = 16;
      const ctx = c.getContext("2d"); ctx.fillStyle = [12, 34, 56, 255]; ctx.fillRect(0, 0, 32, 16);
      const d = ctx.getImageData(0, 0, 32, 16).data;
      let ok = true;
      for (let i = 0; i < d.length; i += 4) ok = ok && d[i] === 12 && d[i + 1] === 34 && d[i + 2] === 56 && d[i + 3] === 255;
      ctx.putImageData(ctx.getImageData(0, 0, 32, 16), 0, 0);
      ok && c.toDataURL() === c.toDataURL()`), true);
  });

  test("exports change, are stable, and leave the source canvas untouched", () => {
    const page = createPage({ seed: 21 });
    const real = createPage({ shim: false });
    for (const p of [page, real]) p.run(DRAW + "var c = fresh();");
    const url1 = page.run("c.toDataURL()");
    assert.equal(page.run("c.toDataURL()"), url1);
    assert.notEqual(url1, real.run("c.toDataURL()"));
    assert.equal(page.run("c.toDataURL('image/jpeg', 0.5).slice(0, 16)"), "data:image/jpeg;");
    // The page's own pixels are still the real ones.
    assert.equal(page.run("Array.from(c._px).join()"), real.run("Array.from(c._px).join()"));
    let blob;
    page.global.__got = (b) => { blob = b; };
    page.run("c.toBlob((b) => __got(b), 'image/webp')");
    assert.equal(blob.type, "image/webp");
    assert.equal(blob.url, page.run("c.toDataURL('image/webp')"));
    assert.ok(page.run("__calls").includes("createElementNS:http://www.w3.org/1999/xhtml:canvas"));
  });

  test("a blank canvas exports through the native path", () => {
    const page = createPage();
    const real = createPage({ shim: false });
    const code = "const b = __newCanvas(); b.getContext('2d'); b.toDataURL()";
    assert.equal(page.run(code), real.run(code));
    assert.equal(createPage().run("const z = __newCanvas(); z.width = 0; z.toDataURL()"),
      real.run("const z = __newCanvas(); z.width = 0; z.toDataURL()"));
  });

  test("native errors propagate unchanged", () => {
    const page = createPage();
    page.run(DRAW + "var t = fresh(); __taint(t);");
    assert.equal(page.run("try { t.toDataURL(); 'no' } catch (e) { e.name }"), "SecurityError");
    assert.equal(page.run("try { t.toBlob(() => {}); 'no' } catch (e) { e.name }"), "SecurityError");
    assert.equal(page.run("try { t.getContext('2d').getImageData(0, 0, 4, 4); 'no' } catch (e) { e.name }"), "SecurityError");
    assert.equal(page.run("try { fresh().toBlob(null); 'no' } catch (e) { e.constructor === TypeError }"), true);
    assert.equal(page.run("try { HTMLCanvasElement.prototype.toDataURL.call({}); 'no' } catch (e) { e.message }"), "Illegal invocation");
    assert.equal(page.run("try { fresh().getContext('2d').getImageData(0, 0, 0, 4); 'no' } catch (e) { e.name }"), "IndexSizeError");
  });

  test("WebGL canvases export through a copy too", () => {
    const page = createPage({ seed: 8 });
    const real = createPage({ shim: false });
    const code = `
      const g = __newCanvas(); g.width = 16; g.height = 8; g.getContext("webgl");
      for (let i = 0; i < g._px.length; i++) g._px[i] = (i * 37) & 255;
      for (let i = 3; i < g._px.length; i += 4) g._px[i] = 255;
      var before = Array.from(g._px).join();
      g.toDataURL()`;
    assert.notEqual(page.run(code), real.run(code));
    assert.equal(page.run("Array.from(g._px).join() === before"), true);
  });

  test("OffscreenCanvas: getImageData and convertToBlob", async () => {
    const page = createPage({ seed: 4 });
    const real = createPage({ shim: false });
    const code = `
      var o = new OffscreenCanvas(24, 12);
      var octx = o.getContext("2d");
      octx.fillStyle = [1, 2, 3, 255]; octx.fillRect(0, 0, 24, 12);
      octx.fillStyle = [200, 100, 50, 255]; octx.fillRect(5, 3, 7, 5);
      Array.from(octx.getImageData(0, 0, 24, 12).data).join()`;
    assert.notEqual(page.run(code), real.run(code));
    const blobA = await page.run("o.convertToBlob()");
    const blobB = await real.run("o.convertToBlob()");
    assert.notEqual(blobA.url, blobB.url);
    assert.equal((await page.run("o.convertToBlob()")).url, blobA.url);
    assert.equal(page.run("Array.from(o._px).join()"), real.run("Array.from(o._px).join()"));
    const err = await page.run("new OffscreenCanvas(0, 0).convertToBlob().then(() => 'ok', (e) => e.name)");
    assert.equal(err, "IndexSizeError");
  });

  test("large readbacks only alter sampled bands", () => {
    const page = createPage({ seed: 2 });
    const real = createPage({ shim: false });
    const code = `
      var big = __newCanvas(); big.width = 2000; big.height = 1200;
      for (let i = 0; i < big._px.length; i += 4) { big._px[i] = (i >> 2) & 255; big._px[i + 3] = 255; }
      var data = big.getContext("2d").getImageData(0, 0, 2000, 1200).data; 0`;
    page.run(code);
    real.run(code);
    const rowsChanged = page.run(`
      const ref = new Uint8ClampedArray(big._px.length);
      for (let i = 0; i < ref.length; i += 4) { ref[i] = (i >> 2) & 255; ref[i + 3] = 255; }
      const rows = new Set();
      for (let i = 0; i < ref.length; i++) if (ref[i] !== data[i]) rows.add(Math.floor(i / 8000));
      rows.size`);
    assert.ok(rowsChanged > 0 && rowsChanged < 1200, `rows changed: ${rowsChanged}`);
  });
});

describe("WebGL", () => {
  const setup = `
    var c = __newCanvas(); c.width = 8; c.height = 4;
    var gl = c.getContext(KIND);
    for (let i = 0; i < c._px.length; i++) c._px[i] = (i * 53) & 255;
    for (let i = 3; i < c._px.length; i += 4) c._px[i] = 255;
  `;

  for (const kind of ["webgl", "webgl2"]) {
    test(`${kind}: debug renderer info is hidden`, () => {
      const page = createPage();
      page.run(setup.replace("KIND", JSON.stringify(kind)));
      assert.equal(page.run("gl.getExtension('WEBGL_debug_renderer_info')"), null);
      assert.equal(page.run("gl.getExtension('webgl_DEBUG_renderer_info')"), null);
      assert.equal(page.run("gl._debugEnabled === undefined"), true);
      assert.notEqual(page.run("gl.getExtension('OES_texture_float')"), null);
      assert.equal(page.run("gl.getSupportedExtensions().join()"), "ANGLE_instanced_arrays,OES_texture_float");
      assert.equal(page.run("gl.getParameter(37445)"), null);
      assert.equal(page.run("gl.getParameter(37446)"), null);
      assert.equal(page.run("gl.getParameter('37445')"), null);
      assert.equal(page.run("gl.getParameter({ valueOf: () => 37446 })"), null);
      assert.equal(page.run("gl.getParameter(7936)"), "WebKit");
      assert.equal(page.run("try { gl.getParameter(); 'no' } catch (e) { e.constructor === TypeError }"), true);
      assert.equal(page.run("try { gl.getExtension.call({}, 'WEBGL_debug_renderer_info'); 'no' } catch (e) { e.message }"), "Illegal invocation");
    });

    test(`${kind}: readPixels is altered only for the default framebuffer and RGBA bytes`, () => {
      const page = createPage({ seed: 77 });
      const real = createPage({ shim: false });
      for (const p of [page, real]) p.run(setup.replace("KIND", JSON.stringify(kind)));
      const read = (p, args, ctor = "Uint8Array", size = 128) =>
        p.run(`var out = new ${ctor}(${size}); gl.readPixels(${args}, out); Array.from(out).join()`);
      const rgba = "0, 0, 8, 4, 6408, 5121";
      assert.notEqual(read(page, rgba), read(real, rgba));
      assert.equal(read(page, rgba), read(page, rgba));
      assert.notEqual(read(page, rgba, "Uint8ClampedArray"), read(real, rgba, "Uint8ClampedArray"));
      // Another format or type: untouched.
      assert.equal(read(page, "0, 0, 8, 4, 6407, 5121"), read(real, "0, 0, 8, 4, 6407, 5121"));
      assert.equal(read(page, "0, 0, 8, 4, 6408, 5126"), read(real, "0, 0, 8, 4, 6408, 5126"));
      // A bound framebuffer (GPU picking): untouched.
      for (const p of [page, real]) p.run("gl.bindFramebuffer(36160, gl.createFramebuffer())");
      assert.equal(read(page, rgba), read(real, rgba));
      for (const p of [page, real]) p.run("gl.bindFramebuffer(36160, null)");
      // Odd width with 8-byte packing: rows are padded, padding stays zero.
      for (const p of [page, real]) p.run("gl.pixelStorei(3333, 8)");
      const odd = "0, 0, 3, 4, 6408, 5121";
      const got = read(page, odd).split(",").map(Number);
      const want = read(real, odd).split(",").map(Number);
      for (let row = 0; row < 4; row++) for (let k = 12; k < 16; k++) assert.equal(got[row * 16 + k], 0);
      assert.notDeepEqual(got, want);
    });
  }
});

describe("audio", () => {
  const fill = `
    var buf = new AudioBuffer({ length: 2048, numberOfChannels: 2 });
    var raw = buf._ch[0];
    for (let i = 0; i < raw.length; i++) raw[i] = i % 5 === 0 ? 0 : Math.sin(i / 7) * 0.8;
    var copy = Float32Array.from(raw);
  `;

  test("AudioBuffer noise: tiny, once, and zeros stay zero", () => {
    const page = createPage({ seed: 13 });
    page.run(fill);
    const result = JSON.parse(page.run(`
      const d1 = buf.getChannelData(0);
      const first = Array.from(d1);
      const d2 = buf.getChannelData(0);
      let changed = 0, maxRel = 0, zerosOk = true;
      for (let i = 0; i < copy.length; i++) {
        if (copy[i] === 0) { zerosOk = zerosOk && d1[i] === 0; continue; }
        if (d1[i] !== copy[i]) changed++;
        maxRel = Math.max(maxRel, Math.abs(d1[i] - copy[i]) / Math.abs(copy[i]));
      }
      const scaleRatios = new Set();
      for (let i = 1; i < 200; i++) if (copy[i]) scaleRatios.add(d1[i] / copy[i]);
      JSON.stringify({ changed, maxRel, zerosOk, again: Array.from(d2).every((v, i) => v === first[i]), ratios: scaleRatios.size })`));
    assert.ok(result.changed > 100, `changed ${result.changed}`);
    assert.ok(result.maxRel > 0 && result.maxRel < 3e-7, `maxRel ${result.maxRel}`);
    assert.equal(result.zerosOk, true);
    assert.equal(result.again, true);
    assert.ok(result.ratios > 2, "not a uniform scale");
  });

  test("copyFromChannel sees the same noised data; different seeds differ", () => {
    const a = createPage({ seed: 13 });
    const b = createPage({ seed: 14 });
    for (const p of [a, b]) p.run(fill);
    const viaCopy = a.run("const dest = new Float32Array(2048); buf.copyFromChannel(dest, 0); Array.from(dest).join()");
    assert.equal(a.run("Array.from(buf.getChannelData(0)).join()"), viaCopy);
    assert.notEqual(b.run("Array.from(buf.getChannelData(0)).join()"), viaCopy);
    assert.equal(a.run("try { buf.copyFromChannel(new Float32Array(4), 5); 'no' } catch (e) { e.name }"), "IndexSizeError");
    assert.equal(a.run("try { buf.getChannelData(9); 'no' } catch (e) { e.name }"), "IndexSizeError");
  });

  test("AnalyserNode float data is perturbed slightly; byte data is not", () => {
    const page = createPage({ seed: 31 });
    const real = createPage({ shim: false });
    const code = `
      const n = new AnalyserNode();
      const f = new Float32Array(40); f.fill(7); n.getFloatFrequencyData(f);
      const t = new Float32Array(64); n.getFloatTimeDomainData(t);
      const bf = new Uint8Array(32); n.getByteFrequencyData(bf);
      const bt = new Uint8Array(64); n.getByteTimeDomainData(bt);
      JSON.stringify([Array.from(f), Array.from(t), Array.from(bf), Array.from(bt)])`;
    const [f, t, bf, bt] = JSON.parse(page.run(code));
    const [rf, rt, rbf, rbt] = JSON.parse(real.run(code));
    assert.deepEqual(bf, rbf);
    assert.deepEqual(bt, rbt);
    assert.equal(f[0], null); // -Infinity survives (JSON shows it as null)
    assert.deepEqual(f.slice(32), rf.slice(32), "values past the filled part are the caller's");
    assert.notDeepEqual(f, rf);
    assert.notDeepEqual(t, rt);
    for (let i = 0; i < 64; i++) {
      if (rt[i] === 0) assert.equal(t[i], 0);
      else assert.ok(Math.abs(t[i] - rt[i]) / Math.abs(rt[i]) < 3e-7);
    }
  });
});

describe("native look", () => {
  const patched = [
    "Function.prototype.toString", "Date", "Date.parse", "Date.prototype.getHours", "Date.prototype.setHours",
    "Date.prototype.getTimezoneOffset", "Date.prototype.toString", "Date.prototype.toLocaleString",
    "Date.prototype.getYear", "Date.prototype.setYear", "Intl.DateTimeFormat", "Intl.NumberFormat",
    "Number.prototype.toLocaleString", "HTMLCanvasElement.prototype.toDataURL",
    "CanvasRenderingContext2D.prototype.getImageData", "OffscreenCanvas.prototype.convertToBlob",
    "WebGLRenderingContext.prototype.getParameter", "WebGL2RenderingContext.prototype.readPixels",
    "AudioBuffer.prototype.getChannelData", "AnalyserNode.prototype.getFloatFrequencyData",
    "Object.getOwnPropertyDescriptor(Navigator.prototype, 'languages').get",
    "Object.getOwnPropertyDescriptor(Navigator.prototype, 'hardwareConcurrency').get",
    "Object.getOwnPropertyDescriptor(Screen.prototype, 'width').get",
    "Object.getOwnPropertyDescriptor(globalThis, 'outerWidth').get",
    "Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow').get",
  ];

  test("patched functions print, name and measure like the originals", () => {
    const real = createPage({ shim: false });
    const page = createPage();
    for (const expr of patched) {
      const probe = `(() => { const f = ${expr}; return JSON.stringify([Function.prototype.toString.call(f), String(f), f.name, f.length, "prototype" in f, typeof f]); })()`;
      assert.equal(page.run(probe), real.run(probe), expr);
    }
    assert.equal(page.run("Function.prototype.toString.call(Function.prototype.toString)"), "function toString() { [native code] }");
    assert.equal(page.run("Function.prototype.toString.toString()"), "function toString() { [native code] }");
    assert.equal(page.run("try { Function.prototype.toString.call({}); 'no' } catch (e) { e.constructor === TypeError }"), true);
    assert.equal(page.run("try { new Date.prototype.getHours(); 'no' } catch (e) { e.constructor === TypeError }"), true);
  });

  test("descriptors keep their flags", () => {
    const real = createPage({ shim: false });
    const page = createPage();
    for (const [holder, key] of [["Navigator.prototype", "language"], ["Screen.prototype", "width"], ["globalThis", "screenX"],
      ["Date.prototype", "getHours"], ["globalThis", "Date"], ["Intl", "DateTimeFormat"], ["Document.prototype", "lastModified"]]) {
      const probe = `(() => { const d = Object.getOwnPropertyDescriptor(${holder}, ${JSON.stringify(key)}); return JSON.stringify([d.enumerable, d.configurable, d.writable, typeof d.get, typeof d.set]); })()`;
      assert.equal(page.run(probe), real.run(probe), `${holder}.${key}`);
    }
  });
});

describe("install", () => {
  test("a second run is a no-op", () => {
    const page = createPage();
    const before = page.run("[Date, Date.prototype.getHours, Function.prototype.toString, Intl.DateTimeFormat]");
    page.inject();
    const after = page.run("[Date, Date.prototype.getHours, Function.prototype.toString, Intl.DateTimeFormat]");
    for (let i = 0; i < before.length; i++) assert.equal(after[i], before[i]);
    assert.equal(page.run("Object.keys(globalThis).some((k) => k.includes('fingerprint'))"), false);
    assert.equal(page.run("Object.getOwnPropertySymbols(globalThis).length"), 1);
  });

  test("a same-origin child frame is patched on first access, sharing the seed", () => {
    for (const [kind, getter] of [["iframe", "contentWindow"], ["frame", "contentDocument"], ["object", "contentWindow"]]) {
      const parent = createPage({ seed: 40 });
      const child = createPage({ shim: false, seed: 999 });
      parent.attachFrame("frameEl", child, { kind });
      assert.equal(child.run("navigator.language"), "fr-CA");
      parent.run(`frameEl.${getter}`);
      assert.equal(child.run("navigator.language"), "en-US", kind);
      assert.equal(child.run("Date.prototype.getTimezoneOffset.call(new Date(0))"), 0);
      // Seed shared with the parent: same drawing, same noise.
      for (const p of [parent, child]) p.run(DRAW);
      const read = "Array.from(fresh().getContext('2d').getImageData(0, 0, 40, 20).data).join()";
      assert.equal(child.run(read), parent.run(read));
      // Its toString sees through wrappers from both realms.
      assert.equal(child.run("Function.prototype.toString.call(Date)"), "function Date() { [native code] }");
      assert.equal(parent.run("frameEl." + getter + " !== null"), true);
    }
  });

  test("a child frame that ran its own copy is left alone", () => {
    const parent = createPage({ seed: 1 });
    const child = createPage({ seed: 2 });
    parent.attachFrame("f", child);
    const before = child.run("Date.prototype.getHours");
    parent.run("f.contentWindow");
    assert.equal(child.run("Date.prototype.getHours"), before);
  });

  test("a cross-origin child is never touched and nothing throws", () => {
    const parent = createPage();
    parent.attachFrame("x", null, { crossOrigin: true });
    assert.equal(parent.run("typeof x.contentWindow"), "object");
    assert.equal(parent.run("x.contentDocument"), null);
    assert.equal(parent.run("__crossOriginTouches"), 0);
    assert.equal(parent.run("try { x.contentWindow.location; 'no' } catch (e) { e.name }"), "SecurityError");
    assert.equal(parent.run("try { Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow').get.call({}); 'no' } catch (e) { e.message }"),
      "Illegal invocation");
  });

  test("a child whose document misbehaves does not throw out", () => {
    const parent = createPage();
    const child = createPage({ shim: false });
    child.run("Object.defineProperty(Document.prototype, 'defaultView', { get() { throw new Error('boom'); } })");
    parent.attachFrame("f", child);
    assert.equal(parent.run("f.contentWindow === f.contentWindow"), true);
    assert.equal(child.run("navigator.language"), "fr-CA");
  });

  test("a page missing whole APIs still gets the rest", () => {
    const page = createPage({ shim: false });
    page.run("delete globalThis.WebGLRenderingContext; delete globalThis.AudioBuffer; delete globalThis.OffscreenCanvas; delete Intl.Segmenter; delete globalThis.Screen");
    page.inject();
    assert.equal(page.run("navigator.language"), "en-US");
    assert.equal(page.run("new Date(0).getTimezoneOffset()"), 0);
  });
});

describe("script source", () => {
  test("parses as a classic script", () => {
    assert.doesNotThrow(() => new vm.Script(SCRIPT_SOURCE, { filename: "fingerprint.js" }));
  });

  test("has no module syntax, extension APIs or output channels", () => {
    assert.ok(!/^\s*(import|export)\b/m.test(SCRIPT_SOURCE), "import/export statement");
    assert.ok(!SCRIPT_SOURCE.includes("import("), "dynamic import");
    assert.ok(!SCRIPT_SOURCE.includes("chrome."), "extension API");
    for (const word of ["console", "postMessage", "dispatchEvent", "localStorage", "sessionStorage",
      "indexedDB", "fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "document.cookie"]) {
      assert.ok(!SCRIPT_SOURCE.includes(word), word);
    }
  });

  test("evaluating it touches no global except the marker and the patched APIs", () => {
    const real = createPage({ shim: false });
    const page = createPage();
    const names = "JSON.stringify(Object.getOwnPropertyNames(globalThis).sort())";
    assert.equal(page.run(names), real.run(names));
  });
});
