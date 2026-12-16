'use strict';

/*
 * Minimal Node test for the history/chart logic in status.js.
 * LuCI's loader injects rpc/uci/baseclass/E/document; we stub just enough
 * to execute the module in a vm context and call its internal helpers.
 */
var assert = require('assert');
var fs = require('fs');
var path = require('path');
var vm = require('vm');

var srcPath = path.join(__dirname, '..', 'luci-app-antilag', 'www',
    'luci-static', 'resources', 'antilag', 'status.js');
var src = fs.readFileSync(srcPath, 'utf8').replace(
    'return baseclass.extend(', 'var __cls = baseclass.extend(');

function node(tag, attrs, children) {
    var c = (children === undefined || children === null) ? []
        : (Array.isArray(children) ? children : [children]);
    return { tag: tag, attrs: attrs || {}, children: c };
}

var sandbox = {
    console: console,
    Math: Math,
    Date: Date,
    Number: Number,
    Array: Array,
    String: String,
    Object: Object,
    isFinite: isFinite,
    setTimeout: setTimeout,
    setInterval: setInterval,
    clearInterval: clearInterval,
    rpc: { declare: function() { return function() { return Promise.resolve({}); }; } },
    uci: { get: function() { return null; }, load: function() { return Promise.resolve(); },
           sections: function() { return []; } },
    baseclass: { extend: function(o) { return o; } },
    _: function(s) { return s; },
    E: node,
    document: {
        createElementNS: function(ns, tag) {
            return {
                tag: tag,
                attrs: {},
                children: [],
                setAttribute: function(k, v) { this.attrs[k] = v; },
                appendChild: function(c) { this.children.push(c); }
            };
        }
    },
    window: { localStorage: { getItem: function() { return null; },
                             setItem: function() {} } },
    MutationObserver: function() {
        this.observe = function() {};
        this.disconnect = function() {};
    },
    requestAnimationFrame: function() {}
};

var exposed = vm.runInNewContext(
    src + '\n;({ recordHistory: recordHistory, buildCharts: buildCharts, ' +
    'buildInstanceParts: buildInstanceParts, buildReflectorTable: buildReflectorTable, ' +
    'historyFromDaemon: historyFromDaemon, history: history });',
    sandbox, { filename: srcPath });

var sample = function(ts, deltaDl, baseDl) {
    return {
        ts_ms: ts,
        shaper_dl_kbps: 50000, shaper_ul_kbps: 20000,
        achieved_dl_kbps: 40000, achieved_ul_kbps: 15000,
        baseline_dl_ms10: baseDl, baseline_ul_ms10: 250,
        delta_dl_ms10: deltaDl, delta_ul_ms10: -20,
        load_dl: 'high', load_ul: 'low',
        bb_dl: 0, bb_ul: 0,
        active_reflectors: 2, spare_reflectors: 1
    };
};

/* Daemon history is preferred and signed int32 deltas are decoded. */
exposed.recordHistory('wan', {
    history: [
        sample(1000, 15, 12345),
        sample(2000, 0xfffffff1, 12450) /* 0xfffffff1 == -15 signed */
    ]
});
var h = exposed.history.wan;
assert.strictEqual(h.source, 'daemon');
assert.strictEqual(h.dl.length, 2);
assert.deepStrictEqual(Array.from(h.dl), [40000, 40000]);
assert.deepStrictEqual(Array.from(h.owdDl), [1.5, -1.5]);
assert.deepStrictEqual(Array.from(h.owdUl), [-2, -2]);
assert.deepStrictEqual(Array.from(h.baseDl), [1234.5, 1245]);
assert.deepStrictEqual(Array.from(h.loadDl), [2, 2]);
assert.deepStrictEqual(Array.from(h.loadUl), [1, 1]);
assert.strictEqual(h.span_s, 1);

var chart = exposed.buildCharts('wan');
assert(chart && chart.tag === 'div');
assert(chart.children[0].children[0].indexOf('daemon') >= 0);
assert.strictEqual(chart.children[1].children.length, 4);
chart.children[1].children.forEach(function(card) {
    var svg = card.children[1];
    assert.strictEqual(svg.tag, 'svg');
    var texts = svg.children.filter(function(c) { return c.tag === 'text'; });
    assert(texts.length >= 4); /* >=3 Y ticks + rotated axis legend */
});

/* Browser fallback builds local history when daemon history is absent. */
exposed.recordHistory('lan', {
    shaper_dl_kbps: 30000, shaper_ul_kbps: 10000,
    achieved_dl_kbps: 25000, achieved_ul_kbps: 9000,
    avg_owd_dl_ms10: 12, avg_owd_ul_ms10: -8,
    load_dl: 'bufferbloat', load_ul: 'idle',
    reflectors: [
        { valid: 1, dl_baseline_us: 10000, ul_baseline_us: 20000 },
        { valid: 1, dl_baseline_us: 12000, ul_baseline_us: 24000 },
        { valid: 0, dl_baseline_us: 99999, ul_baseline_us: 99999 }
    ]
});
var lh = exposed.history.lan;
assert.strictEqual(lh.source, 'browser');
assert.strictEqual(lh.dl.length, 1);
assert.deepStrictEqual(Array.from(lh.dl), [25000]);
assert.deepStrictEqual(Array.from(lh.shaperDl), [30000]);
assert.deepStrictEqual(Array.from(lh.owdDl), [1.2]);
assert.deepStrictEqual(Array.from(lh.owdUl), [-0.8]);
assert.deepStrictEqual(Array.from(lh.baseDl), [11]);
assert.deepStrictEqual(Array.from(lh.loadDl), [3]);
assert.deepStrictEqual(Array.from(lh.loadUl), [0]);

/* The page tabs split instance data into independent buckets: main
 * (warnings/stats/probe), reflectors and history.  Reflector tables
 * inside a dedicated tab must not repeat the section heading. */
var tabSt = sample(3000, 20, 12345);
tabSt.state = 'running';
tabSt.mode = 'dynamic';
tabSt.avg_owd_dl_ms10 = 20;
tabSt.avg_owd_ul_ms10 = -20;
tabSt.ping_type = 'timestamp';
tabSt.ping_dscp = 46;
tabSt.reflectors = [
    { valid: 1, dl_baseline_us: 10000, ul_baseline_us: 20000,
      replies: 5, missed: 0, responded: true, last_response_ms: 25,
      dl_delta_ms10: 10, ul_delta_ms10: 10, offences: 0 }
];
tabSt.cake_dl = { kind: 'cake', tin_cnt: 1, tins: [] };
tabSt.cake_ul = { kind: 'cake', tin_cnt: 1, tins: [] };
var parts = exposed.buildInstanceParts({ sid: 'wan', exists: true, status: tabSt }, false);
assert(parts.main.length >= 3);
assert.strictEqual(parts.reflectors.length, 1);
assert.strictEqual(parts.history.length, 1);
assert.strictEqual(parts.reflectors[0].children[0].tag, 'div');
var titled = exposed.buildReflectorTable(tabSt, true);
assert.strictEqual(titled.children[0].tag, 'h3');

/* TCP/TC BPF stats block: disabled notice and enabled metrics table. */
tabSt.tcp_tc = { enabled: 0, ok: 0 };
parts = exposed.buildInstanceParts({ sid: 'wan', exists: true, status: tabSt }, false);
var closed = parts.main.filter(function(n) { return n.attrs && n.attrs.id === 'antilag_tcp_tc_section_wan'; })[0];
assert(closed && closed.children[1].children[0].indexOf('Disabled') >= 0);
tabSt.tcp_tc = {
    enabled: 1, ok: 1, shadow: 1, delay_attribution: 1,
    ul_congest_ack_share: 0, blamed: 'dl', ack_priority: 0,
    packets: 100, bytes: 12345, tcp_packets: 50,
    pure_ack_packets: 10, pure_ack_bytes: 500, rtt_samples: 3,
    rtt_avg_us: 25000, rtt_min_us: 20000, rtt_max_us: 30000, rtt_last_us: 24000
};
parts = exposed.buildInstanceParts({ sid: 'wan', exists: true, status: tabSt }, false);
var open = parts.main.filter(function(n) { return n.attrs && n.attrs.id === 'antilag_tcp_tc_section_wan'; })[0];
assert(open && open.children.length === 2);
assert.strictEqual(open.children[1].children[0].children.length, 7);

console.log('test_status_charts: ok');
