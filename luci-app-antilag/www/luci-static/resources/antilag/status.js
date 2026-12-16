'use strict';
'require baseclass';
'require rpc';
'require uci';

/*
 * antilag/status.js  –  shared Antilag live-status renderer.
 *
 * Used by both the LuCI Overview widget (status/include/75_antilag.js)
 * and the Antilag settings page.  render(container, options) fills
 * <container> with one status block per UCI 'antilag' section and polls
 * every POLL_MS.  A MutationObserver stops the poller when the container
 * leaves the DOM (LuCI swaps status includes / page nodes).
 *
 * The per-tin CAKE tables are only available on the Antilag settings
 * page: `options.tinToggle` renders the checkbox controlling them and
 * the choice is remembered per browser in localStorage.  The Overview
 * widget passes no options and therefore always renders the basic
 * status data only.
 *
 * Multi-instance: every UCI 'antilag' section runs its own daemon
 * process with its own status file (/var/run/antilag-<section>.json).
 * Static-mode sections have no daemon; their status file is written once
 * by `antilag apply` and rendered as a compact fixed-rate block.
 *
 * Per-instance state logic (in priority order):
 *   1. dynamic ubus `antilag.<sid>.status` succeeds → live stats
 *   2. status file exists and parses   → stats (+ optional tin tables) (dynamic)
 *                                        or compact block (static)
 *   3. file exists but content invalid → red parse-error row (never silent)
 *   4. file exists but unreadable      → red unreadable row (never silent)
 *   5. UCI enabled = 1 but no status   → enabled but not started / crashed
 *   6. UCI enabled = 0                 → disabled
 */

var callFileRead = rpc.declare({
    object: 'file',
    method: 'read',
    params: [ 'path' ],
    expect: { data: '' }
});

var callFileStat = rpc.declare({
    object: 'file',
    method: 'stat',
    params: [ 'path' ],
    expect: { type: '' }
});

/*
 * ── CAKE tin statistics visibility ──────────────────────────────
 *
 * The per-tin tables are large, so they are hidden by default.  The
 * preference is a per-browser display setting (not a UCI option):
 * it is toggled by the checkbox shown only on the Services → Antilag
 * page and persists in localStorage across page loads.
 */
var TIN_PREF_KEY = 'antilag.showCakeTins';

function showCakeTins() {
    try { return window.localStorage.getItem(TIN_PREF_KEY) === '1'; }
    catch (e) { return false; }
}

function setShowCakeTins(on) {
    try { window.localStorage.setItem(TIN_PREF_KEY, on ? '1' : '0'); }
    catch (e) { /* private mode / storage disabled – keep in-memory default */ }
}

/* ── Formatting helpers ───────────────────────────────────────── */

function fmtKbps(kbps) {
    if (kbps >= 1000)
        return (kbps / 1000).toFixed(1) + ' Mbps';
    return kbps + ' kbps';
}

function fmtOwd(ms10) {
    var sign = ms10 >= 0 ? '+' : '';
    return sign + (ms10 / 10).toFixed(1) + ' ms';
}

function fmtUptime(s) {
    if (s < 60)   return s + 's';
    if (s < 3600) return Math.floor(s / 60) + 'm ' + (s % 60) + 's';
    var h = Math.floor(s / 3600);
    var m = Math.floor((s % 3600) / 60);
    return h + 'h ' + m + 'm';
}

function fmtPkts(n) {
    if (n >= 1000000) return (n / 1000000).toFixed(1) + 'M';
    if (n >= 1000)    return (n / 1000).toFixed(1) + 'k';
    return String(n);
}

function fmtBytes(b) {
    if (b >= 1073741824) return (b / 1073741824).toFixed(1) + ' GiB';
    if (b >= 1048576)    return (b / 1048576).toFixed(1) + ' MiB';
    if (b >= 1024)       return (b / 1024).toFixed(1) + ' KiB';
    return b + ' B';
}

function fmtBps(bps) {
    if (bps >= 1000000) return (bps / 1000000).toFixed(1) + ' Mbps';
    if (bps >= 1000)    return (bps / 1000).toFixed(1) + ' kbps';
    return bps + ' bps';
}

function fmtUs(us) {
    if (us >= 1000) return (us / 1000).toFixed(1) + ' ms';
    return us + ' µs';
}

/* ── History and SVG mini-charts ─────────────────────────────── */

var HISTORY_MAX = 60;
var history = {};

function toSigned32(v) {
    var n = Number(v) || 0;
    if (!isFinite(n))
        return 0;
    if (n > 2147483647)
        n -= 4294967296;
    return n;
}

function loadValue(name) {
    if (name === 'low')
        return 1;
    if (name === 'high')
        return 2;
    if (name === 'bufferbloat')
        return 3;
    return 0;
}

function fmtLoadValue(v) {
    var n = Math.max(0, Math.min(3, Math.round(Number(v) || 0)));
    return [ _('Idle'), _('Low'), _('High'), _('Bufferbloat') ][n];
}

function newHistory(source) {
    return {
        source: source,
        ts: 0,
        span_s: 0,
        dl: [], ul: [],
        shaperDl: [], shaperUl: [],
        owdDl: [], owdUl: [],
        baseDl: [], baseUl: [],
        loadDl: [], loadUl: []
    };
}

function historyFromDaemon(points) {
    if (!Array.isArray(points) || !points.length)
        return null;

    var h = newHistory('daemon');
    var firstTs = 0, lastTs = 0;

    points.forEach(function(p) {
        if (!p || typeof p !== 'object')
            return;
        var ts = Number(p.ts_ms) || 0;
        if (!firstTs && ts)
            firstTs = ts;
        lastTs = ts;

        h.dl.push(Number(p.achieved_dl_kbps) || 0);
        h.ul.push(Number(p.achieved_ul_kbps) || 0);
        h.shaperDl.push(Number(p.shaper_dl_kbps) || 0);
        h.shaperUl.push(Number(p.shaper_ul_kbps) || 0);
        h.owdDl.push(toSigned32(p.delta_dl_ms10) / 10);
        h.owdUl.push(toSigned32(p.delta_ul_ms10) / 10);
        h.baseDl.push(toSigned32(p.baseline_dl_ms10) / 10);
        h.baseUl.push(toSigned32(p.baseline_ul_ms10) / 10);
        h.loadDl.push(loadValue(p.load_dl));
        h.loadUl.push(loadValue(p.load_ul));
    });

    if (!h.dl.length)
        return null;
    h.ts = lastTs;
    h.span_s = (firstTs && lastTs >= firstTs)
        ? Math.round((lastTs - firstTs) / 1000)
        : Math.max(0, h.dl.length - 1);
    return h;
}

function avgReflectorBaselineMs10(st, key) {
    var sum = 0, n = 0;
    (st.reflectors || []).forEach(function(r) {
        if (r && r.valid && Number(r[key]) > 0) {
            sum += Number(r[key]);
            n++;
        }
    });
    return n ? Math.round((sum / n) / 100) : 0;
}

function recordHistory(sid, st) {
    /* Prefer the daemon ring buffer when available (works across reloads
     * and contains 120 one-second samples).  Fall back to a local
     * browser-side ring for older daemons or status-file-only reads. */
    var daemon = historyFromDaemon(st.history);
    if (daemon) {
        history[sid] = daemon;
        return;
    }

    var now = Date.now();
    var h = history[sid];
    if (h && h.source === 'daemon')
        h = null;
    if (h && now - h.ts < 1000)
        return;

    if (!h)
        h = history[sid] = newHistory('browser');
    h.ts = now;

    function push(arr, val) {
        if (arr.length >= HISTORY_MAX)
            arr.shift();
        arr.push(val);
    }

    push(h.dl,       Number(st.achieved_dl_kbps) || 0);
    push(h.ul,       Number(st.achieved_ul_kbps) || 0);
    push(h.shaperDl, Number(st.shaper_dl_kbps) || 0);
    push(h.shaperUl, Number(st.shaper_ul_kbps) || 0);
    push(h.owdDl,    (Number(st.avg_owd_dl_ms10) || 0) / 10);
    push(h.owdUl,    (Number(st.avg_owd_ul_ms10) || 0) / 10);
    push(h.baseDl,   avgReflectorBaselineMs10(st, 'dl_baseline_us') / 10);
    push(h.baseUl,   avgReflectorBaselineMs10(st, 'ul_baseline_us') / 10);
    push(h.loadDl,   loadValue(st.load_dl));
    push(h.loadUl,   loadValue(st.load_ul));
    h.span_s = Math.max(0, h.dl.length - 1);
}

function svgEl(tag, attrs) {
    var el = document.createElementNS('http://www.w3.org/2000/svg', tag);
    if (attrs) {
        for (var k in attrs)
            el.setAttribute(k, attrs[k]);
    }
    return el;
}

/*
 * buildMiniChart – render a small dependency-free SVG line chart.
 * series: [{ label, color, values }], fmt: value formatter.
 * yLabel: optional rotated Y-axis legend/unit label.
 * yTicks: optional [{ value, label }] custom Y-axis ticks (e.g. load levels).
 */
function buildMiniChart(title, series, fmt, forceMinMax, yLabel, yTicks) {
    var W = 360, H = 124;
    var padL = 70, padR = 10, padT = 10, padB = 18;
    var plotH = H - padT - padB;

    var vals = [];
    series.forEach(function(s) { vals = vals.concat(s.values); });
    if (!vals.length)
        vals = [0];

    var min = Math.min.apply(null, vals);
    var max = Math.max.apply(null, vals);
    if (forceMinMax) {
        min = Math.min(min, forceMinMax[0]);
        max = Math.max(max, forceMinMax[1]);
    }
    if (max === min) {
        max += 1;
        min -= 1;
    }
    var span = max - min;

    function px(i, count) {
        if (count <= 1)
            return padL;
        return padL + (W - padL - padR) * (i / (count - 1));
    }
    function py(v) {
        return padT + plotH * (1 - (v - min) / span);
    }

    var svg = svgEl('svg', {
        viewBox: '0 0 ' + W + ' ' + H,
        width: '100%',
        role: 'img',
        'aria-label': title,
        style: 'display:block;width:100%;height:auto;max-width:100%;overflow:visible'
    });

    /* Y-axis ticks, labels and horizontal guide lines. */
    var ticks = yTicks;
    if (!ticks) {
        var mid = (min + max) / 2;
        ticks = [
            { value: max, label: fmt(max) },
            { value: mid, label: fmt(mid) },
            { value: min, label: fmt(min) }
        ];
    }
    ticks.forEach(function(t) {
        var y = py(t.value);
        svg.appendChild(svgEl('line', {
            x1: padL, x2: W - padR, y1: y, y2: y,
            stroke: 'currentColor', 'stroke-opacity': '0.16',
            'stroke-width': '1'
        }));
        var text = svgEl('text', {
            x: padL - 6,
            y: (y + 3).toFixed(1),
            'text-anchor': 'end',
            'font-size': '8.5',
            'font-family': 'inherit',
            fill: 'currentColor',
            'fill-opacity': '0.78'
        });
        text.textContent = t.label;
        svg.appendChild(text);
    });

    if (yLabel) {
        var midY = (padT + plotH / 2).toFixed(1);
        var axisTitle = svgEl('text', {
            x: '10',
            y: midY,
            'text-anchor': 'middle',
            'font-size': '8.5',
            'font-weight': '600',
            'font-family': 'inherit',
            fill: 'currentColor',
            'fill-opacity': '0.75',
            transform: 'rotate(-90 10 ' + midY + ')'
        });
        axisTitle.textContent = yLabel;
        svg.appendChild(axisTitle);
    }

    series.forEach(function(s) {
        if (!s.values.length)
            return;
        var pts = [];
        for (var i = 0; i < s.values.length; i++)
            pts.push(px(i, s.values.length).toFixed(1) + ',' + py(s.values[i]).toFixed(1));
        var attrs = {
            points: pts.join(' '),
            fill: 'none',
            stroke: s.color,
            'stroke-width': '1.8',
            'stroke-linejoin': 'round',
            'stroke-linecap': 'round',
            'vector-effect': 'non-scaling-stroke'
        };
        if (s.dash)
            attrs['stroke-dasharray'] = s.dash;
        svg.appendChild(svgEl('polyline', attrs));
    });

    var latest = series.map(function(s) {
        var last = s.values.length ? s.values[s.values.length - 1] : 0;
        return s.label + ': ' + fmt(last);
    }).join(' · ');

    return E('div', {
        'class': 'antilag-chart-card',
        'style': 'border:1px solid rgba(127,127,127,0.25);' +
                 'border-radius:4px;padding:0.55em 0.7em;min-width:0;box-sizing:border-box;' +
                 'color:var(--text-color-high,inherit)'
    }, [
        E('div', { 'style': 'display:flex;justify-content:space-between;gap:0.5em;flex-wrap:wrap;font-size:90%' }, [
            E('strong', {}, title),
            E('span', { 'style': 'color:var(--text-color-medium,#555)' }, latest)
        ]),
        svg,
        E('div', { 'style': 'display:flex;justify-content:space-between;color:var(--text-color-low,#888);font-size:80%' }, [
            E('span', {}, _('older')),
            E('span', {}, _('now'))
        ]),
        E('div', { 'style': 'display:flex;gap:0.8em;flex-wrap:wrap;font-size:85%;margin-top:0.15em' },
            series.map(function(s) {
                return E('span', { 'style': 'color:' + s.color }, '● ' + s.label);
            }))
    ]);
}

function fmtSpan(s) {
    if (!s || s <= 0)
        return '';
    if (s < 60)
        return s + ' s';
    return Math.round(s / 60) + ' min';
}

function buildCharts(sid) {
    var h = history[sid];
    if (!h || !h.dl.length)
        return null;

    var throughput = buildMiniChart(
        _('Throughput history'),
        [
            { label: _('DL achieved'), color: '#2b7de9', values: h.dl },
            { label: _('UL achieved'), color: '#1a9e55', values: h.ul },
            { label: _('DL shaper'), color: '#7fb3f5', values: h.shaperDl, dash: '5 4' },
            { label: _('UL shaper'), color: '#7fd3a8', values: h.shaperUl, dash: '5 4' }
        ],
        fmtKbps, [0, 0], _('Bandwidth'));

    var owd = buildMiniChart(
        _('OWD delta history'),
        [
            { label: _('DL'), color: '#2b7de9', values: h.owdDl },
            { label: _('UL'), color: '#1a9e55', values: h.owdUl }
        ],
        function(v) { return v.toFixed(1) + ' ms'; }, [-5, 5], _('OWD delta'));

    var baseline = buildMiniChart(
        _('OWD baseline history'),
        [
            { label: _('DL'), color: '#2b7de9', values: h.baseDl },
            { label: _('UL'), color: '#1a9e55', values: h.baseUl }
        ],
        function(v) { return v.toFixed(1) + ' ms'; }, null, _('Baseline'));

    var load = buildMiniChart(
        _('Load history'),
        [
            { label: _('DL'), color: '#2b7de9', values: h.loadDl },
            { label: _('UL'), color: '#1a9e55', values: h.loadUl }
        ],
        fmtLoadValue, [0, 3], _('Load'), [
            { value: 3, label: _('Bufferbloat') },
            { value: 2, label: _('High') },
            { value: 1, label: _('Low') },
            { value: 0, label: _('Idle') }
        ]);

    var src = h.source === 'daemon' ? _('daemon') : _('browser');
    var span = fmtSpan(h.span_s);
    var title = _('Live history') + ' (' + src + ', ' + h.dl.length + ' ' +
        _('samples') + (span ? ', ~' + span : '') + ')';

    return E('div', { 'class': 'cbi-section', 'style': 'margin-top:0.5em' }, [
        E('h3', {}, title),
        E('div', {
            'style': 'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,420px),1fr));' +
                     'gap:0.8em'
        }, [ throughput, owd, baseline, load ])
    ]);
}

/* ── Warnings ────────────────────────────────────────────────── */

function buildWarnings(st, sid) {
    var warnings = [];
    function add(level, text) {
        warnings.push({ level: level, text: text });
    }

    if (st.error)
        add('error', _('Daemon error') + ': ' + st.error);

    if (st.state === 'stall')
        add('error', _('Link stall detected by the daemon.'));

    if (typeof st.active_reflectors === 'number' && st.active_reflectors <= 0)
        add('error', _('No active reflectors are configured or running.'));

    if (st.global_timeout)
        add('error', _('No ICMP responses from reflectors within the timeout.'));

    if (st.global_response_seen && st.global_last_response_ms > 30000)
        add('warn', _('No reflector response for') + ' ' +
            (st.global_last_response_ms / 1000).toFixed(1) + ' s.');

    if (typeof st.spare_reflectors === 'number' && st.spare_reflectors === 0)
        add('warn', _('No spare reflectors configured; unhealthy reflectors cannot be replaced.'));

    if (st.reflectors && st.reflectors.length) {
        var stale = st.reflectors.filter(function(r) {
            return r.responded && r.last_response_ms > 30000;
        });
        if (stale.length)
            add('warn', _('One or more reflectors have not replied for over 30 s.'));

        var unhealthy = st.reflectors.filter(function(r) {
            var replies = Number(r.replies) || 0;
            var missed = Number(r.missed) || 0;
            return (replies + missed) >= 10 && missed > replies;
        });
        if (unhealthy.length)
            add('warn', _('One or more reflectors are missing most health checks.'));
    }

    if (st.bb_dl)
        add('error', _('Bufferbloat detected on download.'));
    if (st.bb_ul)
        add('error', _('Bufferbloat detected on upload.'));

    if (st.load_dl === 'high')
        add('warn', _('High load on download.'));
    if (st.load_ul === 'high')
        add('warn', _('High load on upload.'));

    if (st.avg_owd_dl_ms10 > 100)
        add('warn', _('High download OWD delta') + ': ' + fmtOwd(st.avg_owd_dl_ms10));
    if (st.avg_owd_ul_ms10 > 100)
        add('warn', _('High upload OWD delta') + ': ' + fmtOwd(st.avg_owd_ul_ms10));

    /* Perceived vs configured shaper discrepancy: if measured traffic
     * clearly exceeds the configured shaper rate, shaping is likely not
     * taking effect on that direction. */
    if (st.shaper_dl_kbps > 0 && st.achieved_dl_kbps > st.shaper_dl_kbps * 1.2)
        add('warn', _('Download achieved rate exceeds configured shaper') +
            ': ' + fmtKbps(st.achieved_dl_kbps) + ' > ' + fmtKbps(st.shaper_dl_kbps));
    if (st.shaper_ul_kbps > 0 && st.achieved_ul_kbps > st.shaper_ul_kbps * 1.2)
        add('warn', _('Upload achieved rate exceeds configured shaper') +
            ': ' + fmtKbps(st.achieved_ul_kbps) + ' > ' + fmtKbps(st.shaper_ul_kbps));

    /* Qdisc fallback / unexpected kernel kind. */
    if (st.cake_ul && st.cake_ul.kind) {
        var wantMq = uci.get('antilag', sid, 'cake_mq') === '1';
        if (wantMq && st.cake_ul.kind === 'cake')
            add('warn', _('cake_mq requested but upload is using plain cake (fallback).'));
        if (!wantMq && st.cake_ul.kind === 'cake_mq')
            add('warn', _('Upload is using cake_mq although the option is disabled.'));
    }

    if (!st.cake_dl || !st.cake_ul)
        add('warn', _('CAKE qdisc statistics unavailable for one or both directions.'));

    if (st.tcp_tc && st.tcp_tc.enabled && !st.tcp_tc.ok)
        add('warn', _('TCP/TC BPF unavailable (echo fallback)') + ': ' +
            (st.tcp_tc.reason || _('unknown error')));

    if (!warnings.length)
        return null;

    return E('div', { 'class': 'cbi-section', 'style': 'margin-top:0.4em' },
        warnings.map(function(w) {
            var err = w.level === 'error';
            return E('div', {
                role: 'alert',
                'style': 'padding:0.35em 0.55em;margin-bottom:0.3em;border-radius:3px;' +
                         'border-left:4px solid ' + (err ? 'var(--error-color-medium,#c00)' : 'var(--warn-color-medium,#c07700)') + ';' +
                         'background:rgba(127,127,127,0.08)'
            }, (err ? '✖ ' : '⚠ ') + w.text);
        }));
}

function loadCell(load, bb) {
    if (bb)
        return E('td', { 'class': 'td', 'style': 'color:var(--error-color-medium,#c00);font-weight:bold' },
                 _('Bufferbloat'));
    var map = {
        high:    [ 'color:var(--warn-color-medium,#c07700);font-weight:bold', _('▲ High')   ],
        low:     [ 'color:var(--text-color-low,#888)',                        _('▼ Low')    ],
        running: [ 'color:var(--success-color-medium,#1a7f1a)',               _('● Normal') ]
    };
    var e = map[load] || [ '', _('— Idle') ];
    return E('td', { 'class': 'td', 'style': e[0] }, e[1]);
}

/* ── Table builders ──────────────────────────────────────────── */

function buildStatsTable(st) {
    var stateColors = { running: 'var(--success-color-medium,#1a7f1a)', idle: 'var(--text-color-low,#888)', stall: 'var(--error-color-medium,#c00)' };
    var color = stateColors[st.state] || 'var(--text-color-low,#888)';
    var stateLabels = { running: _('Running'), idle: _('Idle'), stall: _('Stall') };
    var label = stateLabels[st.state] || '?';
    var owdDlStyle = (st.avg_owd_dl_ms10 > 100) ? 'color:var(--error-color-medium,#c00)' : 'color:var(--text-color-medium,#555)';
    var owdUlStyle = (st.avg_owd_ul_ms10 > 100) ? 'color:var(--error-color-medium,#c00)' : 'color:var(--text-color-medium,#555)';

    return E('div', { 'style': 'overflow-x:auto' }, [
        E('table', { 'class': 'table', 'id': 'antilag_status_table', 'style': 'min-width:760px' }, [
        E('tr', { 'class': 'tr table-titles' }, [
            E('th', { 'class': 'th' }, _('Status')),
            E('th', { 'class': 'th' }, _('DL Shaped')),
            E('th', { 'class': 'th' }, _('DL Actual')),
            E('th', { 'class': 'th' }, _('DL Load')),
            E('th', { 'class': 'th' }, _('OWD DL Δ')),
            E('th', { 'class': 'th' }, _('UL Shaped')),
            E('th', { 'class': 'th' }, _('UL Actual')),
            E('th', { 'class': 'th' }, _('UL Load')),
            E('th', { 'class': 'th' }, _('OWD UL Δ')),
            E('th', { 'class': 'th' }, _('Uptime'))
        ]),
        E('tr', { 'class': 'tr' }, [
            E('td', { 'class': 'td', 'style': 'font-weight:bold;color:' + color }, label),
            E('td', { 'class': 'td', 'style': 'font-weight:bold' }, fmtKbps(st.shaper_dl_kbps)),
            E('td', { 'class': 'td', 'style': 'color:var(--text-color-medium,#555)' },       fmtKbps(st.achieved_dl_kbps)),
            loadCell(st.load_dl, st.bb_dl),
            E('td', { 'class': 'td', 'style': owdDlStyle },         fmtOwd(st.avg_owd_dl_ms10)),
            E('td', { 'class': 'td', 'style': 'font-weight:bold' }, fmtKbps(st.shaper_ul_kbps)),
            E('td', { 'class': 'td', 'style': 'color:var(--text-color-medium,#555)' },       fmtKbps(st.achieved_ul_kbps)),
            loadCell(st.load_ul, st.bb_ul),
            E('td', { 'class': 'td', 'style': owdUlStyle },         fmtOwd(st.avg_owd_ul_ms10)),
            E('td', { 'class': 'td', 'style': 'color:var(--text-color-medium,#555)' },       fmtUptime(st.uptime_s))
        ])
        ])
    ]);
}

function fmtTcpTcUs(us) {
    var v = Number(us) || 0;
    if (v >= 1000)
        return (v / 1000).toFixed(2) + ' ms';
    return v + ' µs';
}

function tcpTcBlamedLabel(blamed) {
    if (blamed === 'dl')
        return _('Download');
    if (blamed === 'ul')
        return _('Upload');
    return _('None');
}

/*
 * buildTcpTcBlock – TCP/TC BPF observer and attribution stats.
 * Always rendered when the daemon reports a tcp_tc object so users can
 * confirm whether the opt-in TCP/TC features are active and what they
 * observe; a disabled observer shows a compact status note instead of
 * empty counters.
 */
function buildTcpTcBlock(st, sid) {
    var t = st.tcp_tc;
    if (!t)
        return null;

    var title = E('h3', {}, _('TCP/TC BPF'));
    var wrapAttrs = {
        'class': 'cbi-section',
        'id': 'antilag_tcp_tc_section' + (sid ? '_' + sid : ''),
        'style': 'margin-top:0.5em'
    };

    if (!t.enabled) {
        return E('div', wrapAttrs, [
            title,
            E('div', {
                'style': 'color:var(--text-color-medium,#555)'
            }, _('Disabled (all TCP/TC BPF options are off).'))
        ]);
    }

    var features = [];
    if (t.shadow)
        features.push(_('Shadow observer'));
    if (t.delay_attribution)
        features.push(_('Delay attribution'));
    if (t.ul_congest_ack_share)
        features.push(_('Upload TCP ACK prioritization'));

    var ackPriority = (Number(t.ack_priority) >>> 0).toString(16);
    var rttSamples = Number(t.rtt_samples) || 0;
    var statusText = t.ok ? _('Attached') : _('Unavailable (echo fallback)');
    var statusColor = t.ok
        ? 'color:var(--success-color-medium,#1a7f1a)'
        : 'color:var(--warn-color-medium,#c07700)';
    var statusValue = E('span', {
        'style': 'font-weight:bold;' + statusColor
    }, statusText);

    function pair(label, value) {
        return [
            E('th', { 'class': 'th', 'style': 'text-align:left;width:24%' }, label),
            E('td', { 'class': 'td', 'style': 'width:26%' }, value)
        ];
    }

    var rows = [
        E('tr', { 'class': 'tr table-titles' }, [
            E('th', { 'class': 'th', 'style': 'text-align:left' }, _('Metric')),
            E('th', { 'class': 'th', 'style': 'text-align:left' }, _('Value')),
            E('th', { 'class': 'th', 'style': 'text-align:left' }, _('Metric')),
            E('th', { 'class': 'th', 'style': 'text-align:left' }, _('Value'))
        ]),
        E('tr', { 'class': 'tr' }, pair(_('Status'), statusValue).concat(
            pair(_('Features'), features.length ? features.join(', ') : _('None')))),
        E('tr', { 'class': 'tr' }, pair(_('Blamed direction'),
            tcpTcBlamedLabel(t.blamed)).concat(pair(_('ACK priority'),
            t.ul_congest_ack_share || Number(t.ack_priority) ? '0x' + ackPriority : '—'))),
        E('tr', { 'class': 'tr' }, pair(_('Packets / bytes'),
            fmtPkts(t.packets || 0) + ' / ' + fmtBytes(t.bytes || 0)).concat(
            pair(_('TCP packets'), fmtPkts(t.tcp_packets || 0)))),
        E('tr', { 'class': 'tr' }, pair(_('Pure ACK packets / bytes'),
            fmtPkts(t.pure_ack_packets || 0) + ' / ' + fmtBytes(t.pure_ack_bytes || 0)).concat(
            pair(_('RTT samples'), fmtPkts(rttSamples)))),
        E('tr', { 'class': 'tr' }, pair(_('RTT average'),
            rttSamples ? fmtTcpTcUs(t.rtt_avg_us) : '—').concat(
            pair(_('RTT minimum'), rttSamples ? fmtTcpTcUs(t.rtt_min_us) : '—'))),
        E('tr', { 'class': 'tr' }, pair(_('RTT maximum'),
            rttSamples ? fmtTcpTcUs(t.rtt_max_us) : '—').concat(
            pair(_('RTT last'), rttSamples ? fmtTcpTcUs(t.rtt_last_us) : '—')))
    ];

    var children = [title];
    if (!t.ok && t.reason) {
        children.push(E('div', {
            'style': 'margin-bottom:0.4em;color:var(--warn-color-medium,#c07700)'
        }, _('Reason') + ': ' + t.reason));
    }
    children.push(E('div', { 'style': 'overflow-x:auto' }, [
        E('table', { 'class': 'table', 'style': 'min-width:560px' }, rows)
    ]));
    return E('div', wrapAttrs, children);
}

/*
 * buildTinTable – live per-tin CAKE statistics (tc -s qdisc show style)
 * for one direction. Data comes from the kernel via the daemon's status
 * JSON ("cake_dl" / "cake_ul" sections, RTM_GETQDISC dump).
 */
function buildTinTable(title, qd) {
    var rows = [
        E('tr', { 'class': 'tr table-titles' }, [
            E('th', { 'class': 'th' }, _('Tin')),
            E('th', { 'class': 'th' }, _('Threshold')),
            E('th', { 'class': 'th' }, _('Sent')),
            E('th', { 'class': 'th' }, _('Dropped')),
            E('th', { 'class': 'th' }, _('ECN Marks')),
            E('th', { 'class': 'th' }, _('Backlog')),
            E('th', { 'class': 'th' }, _('Avg Delay'))
        ])
    ];

    for (var i = 0; i < qd.tin_cnt; i++) {
        var t = qd.tins[i];
        rows.push(E('tr', { 'class': 'tr' }, [
            E('td', { 'class': 'td' }, 'T' + (i + 1)),
            E('td', { 'class': 'td' }, fmtBps(t.threshold_bps)),
            E('td', { 'class': 'td' },
                fmtPkts(t.sent_packets) + ' / ' + fmtBytes(t.sent_bytes)),
            E('td', {
                'class': 'td',
                'style': t.dropped_packets ? 'color:var(--error-color-medium,#c00)' : 'color:var(--text-color-medium,#555)'
            }, t.dropped_packets + ' / ' + fmtBytes(t.dropped_bytes)),
            E('td', { 'class': 'td' },
                t.ecn_packets ? fmtPkts(t.ecn_packets) : '—'),
            E('td', { 'class': 'td' }, fmtBytes(t.backlog_bytes)),
            E('td', { 'class': 'td', 'style': 'color:var(--text-color-medium,#555)' }, fmtUs(t.avg_delay_us))
        ]));
    }

    var header = [ E('h3', {}, _('CAKE tin stats') + ' – ' + title + ' (' + qd.kind + ')') ];
    var meta   = [];
    if (qd.capacity_bps)
        meta.push(_('Capacity estimate') + ': ' + fmtBps(qd.capacity_bps));
    if (qd.memory_limit)
        meta.push(_('Memory') + ': ' + fmtBytes(qd.memory_used) + ' / ' + fmtBytes(qd.memory_limit));
    if (meta.length)
        header.push(E('div', { 'style': 'color:var(--text-color-medium,#555);margin-bottom:0.4em' }, meta.join(' · ')));

    return E('div', { 'class': 'cbi-section', 'style': 'margin-top:0.5em' },
        header.concat([ E('div', { 'style': 'overflow-x:auto' },
            E('table', { 'class': 'table', 'style': 'min-width:620px' }, rows)) ]));
}

function fmtUsSigned(us) {
    var v = Number(us) || 0;
    var sign = v > 0 ? '+' : '';
    if (Math.abs(v) >= 1000)
        return sign + (v / 1000).toFixed(1) + ' ms';
    return sign + v + ' µs';
}

/*
 * buildReflectorTable – reflector health diagnostics shared by the
 * ubus and JSON status formats.
 */
function buildReflectorTable(st, showTitle) {
    var rows = [
        E('tr', { 'class': 'tr table-titles' }, [
            E('th', { 'class': 'th' }, _('Reflector')),
            E('th', { 'class': 'th' }, _('Baseline DL / UL')),
            E('th', { 'class': 'th' }, _('OWD delta DL / UL')),
            E('th', { 'class': 'th' }, _('Replies / missed')),
            E('th', { 'class': 'th' }, _('Offences')),
            E('th', { 'class': 'th' }, _('Last reply'))
        ])
    ];

    for (var i = 0; i < st.reflectors.length; i++) {
        var r = st.reflectors[i];
        var replies = Number(r.replies) || 0;
        var missed = Number(r.missed) || 0;
        var total = replies + missed;
        var replyText = replies + ' / ' + missed +
            (total > 0 ? ' (' + Math.round(replies * 100 / total) + '%)' : '');
        var last = r.responded
            ? ((r.last_response_ms >= 1000)
                ? (r.last_response_ms / 1000).toFixed(1) + ' s'
                : r.last_response_ms + ' ms')
            : '—';
        rows.push(E('tr', { 'class': 'tr' }, [
            E('td', { 'class': 'td' }, r.address || '?'),
            E('td', { 'class': 'td' },
                fmtUs(r.dl_baseline_us) + ' / ' + fmtUs(r.ul_baseline_us)),
            E('td', { 'class': 'td' },
                fmtUsSigned(r.dl_delta_ewma_us) + ' / ' + fmtUsSigned(r.ul_delta_ewma_us)),
            E('td', {
                'class': 'td',
                'style': total >= 10 && missed > replies
                    ? 'color:var(--warn-color-medium,#c07700)' : ''
            }, replyText),
            E('td', {
                'class': 'td',
                'style': r.offences ? 'color:var(--warn-color-medium,#c07700)' : ''
            }, String(r.offences || 0)),
            E('td', { 'class': 'td', 'style': 'color:var(--text-color-medium,#555)' }, last)
        ]));
    }

    var summary = _('Active') + ': ' + (st.active_reflectors || 0) +
        ' · ' + _('Spare') + ': ' + (st.spare_reflectors || 0) +
        ' · ' + _('Replacements') + ': ' + (st.reflector_replacements || 0);
    if (st.global_response_seen)
        summary += ' · ' + _('Last global reply') + ': ' +
            (st.global_last_response_ms >= 1000
                ? (st.global_last_response_ms / 1000).toFixed(1) + ' s ago'
                : st.global_last_response_ms + ' ms ago');
    else
        summary += ' · ' + _('No reflector response yet');

    var children = [];
    if (showTitle !== false)
        children.push(E('h3', {}, _('Reflector health')));
    children.push(E('div', { 'style': 'color:var(--text-color-medium,#555);margin-bottom:0.4em' }, summary));
    children.push(E('div', { 'style': 'overflow-x:auto' },
        E('table', { 'class': 'table', 'style': 'min-width:620px' }, rows)));
    return E('div', { 'class': 'cbi-section', 'style': 'margin-top:0.5em' }, children);
}

function buildSimpleTable(text, color) {
    return E('table', { 'class': 'table', 'id': 'antilag_status_table' }, [
        E('tr', { 'class': 'tr table-titles' }, [
            E('th', { 'class': 'th' }, _('Status'))
        ]),
        E('tr', { 'class': 'tr' }, [
            E('td', { 'class': 'td', 'style': 'color:' + color + ';font-weight:bold' }, text)
        ])
    ]);
}

/*
 * buildStaticTable – compact block for a static (fixed-rate) instance.
 * There is no daemon, so there are no live metrics: show the installed
 * shaper rates and which directions are actually shaped.
 */
function buildStaticTable(st) {
    function rate(active, kbps) {
        return active ? fmtKbps(kbps) : '—';
    }

    return E('table', { 'class': 'table', 'id': 'antilag_status_table' }, [
        E('tr', { 'class': 'tr table-titles' }, [
            E('th', { 'class': 'th' }, _('Status')),
            E('th', { 'class': 'th' }, _('DL Shaped')),
            E('th', { 'class': 'th' }, _('UL Shaped')),
            E('th', { 'class': 'th' }, _('Interfaces'))
        ]),
        E('tr', { 'class': 'tr' }, [
            E('td', {
                'class': 'td',
                'style': 'font-weight:bold;color:var(--success-color-medium,#1a7f1a)'
            }, _('Static')),
            E('td', { 'class': 'td', 'style': 'font-weight:bold' },
                rate(st.dl_active, st.shaper_dl_kbps)),
            E('td', { 'class': 'td', 'style': 'font-weight:bold' },
                rate(st.ul_active, st.shaper_ul_kbps)),
            E('td', { 'class': 'td', 'style': 'color:var(--text-color-medium,#555)' },
                (st.dl_if || '—') + ' / ' + (st.ul_if || '—'))
        ])
    ]);
}

/* ── Per-instance status block ───────────────────────────────── */

function statusPath(sid) {
    return '/var/run/antilag-' + sid + '.json';
}

function instanceEnabled(sid) {
    return uci.get('antilag', sid, 'enabled') === '1';
}

/*
 * decodePayload – normalize whatever `file read` resolved to into text.
 * Shape varies by rpcd/LuCI version: raw file text (current rpc.js
 * unwraps expect:{data} to the string), the full {data:...} object
 * (no unwrap), or base64-encoded text (older rpcd). Raw JSON never
 * matches the base64 alphabet ({, ", : are outside it), so the
 * probe below only fires on real base64.
 */
function decodePayload(v) {
    if (v == null)
        return '';
    if (typeof v === 'object')
        v = v.data || '';
    if (typeof v !== 'string')
        return '';
    var s = v.replace(/\s+/g, '');
    if (s.length >= 8 && (s.length % 4) === 0 &&
        /^[A-Za-z0-9+/]+={0,2}$/.test(s)) {
        try {
            var bin = atob(s);
            var bytes = new Uint8Array(bin.length);
            for (var i = 0; i < bin.length; i++)
                bytes[i] = bin.charCodeAt(i) & 0xff;
            if (typeof TextDecoder !== 'undefined')
                return new TextDecoder().decode(bytes);
            return bin;
        } catch (e) { /* not base64 – fall through to raw */ }
    }
    return v;
}

var ubusStatusCalls = {};

/*
 * normalizeUbusStatus – convert the ubus status payload to the same
 * flat shape as the JSON status file (cake_dl / cake_ul sections).
 * Everything else is already shared between both formats.
 */
function normalizeUbusStatus(st) {
    function qdisc(dir) {
        if (!dir || !Array.isArray(dir.tins))
            return null;
        return {
            kind: dir.qdisc || '',
            tin_cnt: dir.tins.length,
            capacity_bps: dir.capacity_bps || 0,
            memory_limit: dir.memory_limit || 0,
            memory_used: dir.memory_used || 0,
            active_queues: dir.active_queues || 0,
            tins: dir.tins
        };
    }

    st.cake_dl = qdisc(st.download);
    st.cake_ul = qdisc(st.upload);
    return st;
}

function fetchUbusInstance(sid) {
    var fn = ubusStatusCalls[sid];
    if (!fn) {
        fn = ubusStatusCalls[sid] = rpc.declare({
            object: 'antilag.' + sid,
            method: 'status',
            reject: true
        });
    }
    return fn().then(function(res) {
        if (!res || typeof res !== 'object' || !res.state)
            throw new Error('invalid ubus status payload');
        return normalizeUbusStatus(res);
    });
}

function fetchFileInstance(sid) {
    return Promise.all([
        callFileStat(statusPath(sid)).catch(function() { return ''; }),
        callFileRead(statusPath(sid)).catch(function() { return ''; })
    ]).then(function(res) {
        return { sid: sid, exists: !!res[0], raw: decodePayload(res[1]) };
    });
}

function fetchInstance(sid) {
    if (uci.get('antilag', sid, 'mode') === 'static')
        return fetchFileInstance(sid);

    return fetchUbusInstance(sid).then(function(st) {
        return { sid: sid, exists: true, raw: '', status: st };
    }).catch(function() {
        return fetchFileInstance(sid);
    });
}

function buildInstanceParts(inst, withTins) {
    var st = inst.status || null;
    if (!st) {
        try { if (inst.raw) st = JSON.parse(inst.raw); } catch (e) {}
    }

    var parts = { main: [], tins: [], reflectors: [], history: [] };

    if (inst.exists && st && st.state) {
        if (st.mode === 'static') {
            parts.main.push(buildStaticTable(st));
            return parts;
        }

        recordHistory(inst.sid, st);

        var warnings = buildWarnings(st, inst.sid);
        if (warnings)
            parts.main.push(warnings);

        parts.main.push(buildStatsTable(st));

        var tcpTc = buildTcpTcBlock(st, inst && inst.sid);
        if (tcpTc)
            parts.main.push(tcpTc);

        if (st.ping_type || st.ping_dscp !== undefined) {
            var probe = st.ping_type === 'timestamp'
                ? _('ICMP Timestamp (type 13)') : _('ICMP Echo (type 8)');
            if (st.ping_dscp > 0)
                probe += ' · DSCP ' + st.ping_dscp;
            parts.main.push(E('div', {
                'style': 'color:var(--text-color-medium,#555);margin:0.25em 0'
            }, _('Measurement probes') + ': ' + probe));
        }

        if (st.reflectors && st.reflectors.length)
            parts.reflectors.push(buildReflectorTable(st, false));

        var charts = buildCharts(inst.sid);
        if (charts)
            parts.history.push(charts);

        /*
         * The per-tin CAKE tables are opt-in: they dominate the status
         * block, so they are only rendered when the user enabled the
         * "Show CAKE tin statistics" checkbox on the Antilag page.
         */
        if (withTins) {
            var tinsAdded = false;
            if (st.cake_dl && st.cake_dl.tin_cnt) {
                parts.tins.push(buildTinTable(_('Download') + ' (' + (st.dl_if || '') + ')', st.cake_dl));
                tinsAdded = true;
            }
            if (st.cake_ul && st.cake_ul.tin_cnt) {
                parts.tins.push(buildTinTable(_('Upload') + ' (' + (st.ul_if || '') + ')', st.cake_ul));
                tinsAdded = true;
            }

            if (!tinsAdded)
                parts.tins.push(E('div', {
                    'style': 'color:var(--text-color-medium,#555);margin-top:0.5em'
                }, _('CAKE per-tin statistics unavailable (qdisc not up).')));
        }

        return parts;
    }

    if (inst.exists && inst.raw)
        parts.main.push(buildSimpleTable(_('Running – status parse error'), 'var(--error-color-medium,#c00)'));
    else if (inst.exists)
        parts.main.push(buildSimpleTable(_('Running – status unreadable'), 'var(--error-color-medium,#c00)'));
    else if (instanceEnabled(inst.sid))
        parts.main.push(buildSimpleTable(
            uci.get('antilag', inst.sid, 'mode') === 'static'
                ? _('Enabled – not applied (waiting for interface)')
                : _('Enabled – not running'),
            'var(--warn-color-medium,#c07700)'));
    else
        parts.main.push(buildSimpleTable(_('Disabled'), 'var(--text-color-low,#888)'));

    return parts;
}

function buildInstanceBlock(inst, withTins) {
    var parts = buildInstanceParts(inst, withTins);
    var wrap = E('div', { 'class': 'cbi-section', 'style': 'margin-bottom:1em' },
        [ E('h3', {}, _('Antilag') + ' – ' + inst.sid) ]);
    var all = parts.main.concat(parts.reflectors, parts.history, parts.tins);
    for (var i = 0; i < all.length; i++)
        wrap.appendChild(all[i]);
    return wrap;
}

/* ── Poller ──────────────────────────────────────────────────── */

var POLL_MS = 3000;

function clearNode(node) {
    while (node.firstChild)
        node.removeChild(node.firstChild);
}

function buildInstancePane(inst, nodes) {
    if (!nodes.length)
        return null;
    var wrap = E('div', { 'class': 'cbi-section', 'style': 'margin-bottom:1em' },
        [ E('h3', {}, _('Antilag') + ' – ' + inst.sid) ]);
    for (var i = 0; i < nodes.length; i++)
        wrap.appendChild(nodes[i]);
    return wrap;
}

function emptyTabSection(text) {
    return E('div', { 'class': 'cbi-section' }, E('p', {}, text));
}

function startPoller(container, allowTins, panes) {
    function poll() {
        uci.load('antilag').then(function() {
            var sections = uci.sections('antilag', 'antilag');
            var sids = [];
            for (var i = 0; i < sections.length; i++)
                sids.push(sections[i]['.name']);

            return Promise.all(sids.map(fetchInstance)).then(function(results) {
                var withTins = allowTins && showCakeTins();

                clearNode(container);
                if (panes) {
                    clearNode(panes.reflectors);
                    clearNode(panes.history);
                }

                if (!results.length) {
                    container.appendChild(emptyTabSection(_('No antilag instances configured.')));
                    if (panes) {
                        panes.reflectors.appendChild(emptyTabSection(_('No antilag instances configured.')));
                        panes.history.appendChild(emptyTabSection(_('No antilag instances configured.')));
                    }
                    return;
                }

                if (!panes) {
                    results.forEach(function(inst) {
                        container.appendChild(buildInstanceBlock(inst, withTins));
                    });
                    return;
                }

                var hasReflectors = false;
                var hasHistory = false;

                results.forEach(function(inst) {
                    var parts = buildInstanceParts(inst, withTins);

                    var mainNode = buildInstancePane(inst, parts.main.concat(parts.tins));
                    if (mainNode)
                        container.appendChild(mainNode);

                    if (parts.reflectors.length) {
                        panes.reflectors.appendChild(buildInstancePane(inst, parts.reflectors));
                        hasReflectors = true;
                    }

                    if (parts.history.length) {
                        panes.history.appendChild(buildInstancePane(inst, parts.history));
                        hasHistory = true;
                    }
                });

                if (!hasReflectors)
                    panes.reflectors.appendChild(emptyTabSection(
                        _('No reflector diagnostics available for any instance.')));
                if (!hasHistory)
                    panes.history.appendChild(emptyTabSection(
                        _('No live history available for any instance.')));
            });
        });
    }

    poll();

    return {
        interval: setInterval(poll, POLL_MS),
        refresh:  poll
    };
}

return baseclass.extend({
    /*
     * render(container, options) – populate <container> with the
     * per-instance status blocks and start the poll loop.  Polling
     * stops automatically once the container is removed from the DOM.
     *
     * options.tinToggle – when true, the per-tin CAKE tables may be
     * shown and the "Show CAKE tin statistics" checkbox is rendered.
     * Only the Antilag settings page opts in; the Overview widget
     * always shows the basic status data only.
     */
    render: function(container, options) {
        options = options || {};

        var poller, content = container;

        if (options.tinToggle) {
            var toggle = E('input', {
                'type': 'checkbox',
                'id': 'antilag-cake-tins-toggle',
                'style': 'margin:0 0.5em 0 0;vertical-align:middle'
            });
            toggle.checked = showCakeTins();
            toggle.addEventListener('change', function(ev) {
                setShowCakeTins(ev.currentTarget.checked);
                if (poller)
                    poller.refresh();
            });

            container.appendChild(E('div', {
                'class': 'cbi-section',
                'style': 'margin-bottom:1em'
            }, [
                E('label', {
                    'for': 'antilag-cake-tins-toggle',
                    'style': 'cursor:pointer'
                }, [
                    toggle,
                    E('strong', {}, _('Show CAKE tin statistics'))
                ]),
                E('div', {
                    'class': 'cbi-section-descr'
                }, _('Display the live per-tin CAKE qdisc counters (threshold, ' +
                     'sent, dropped, ECN marks, backlog and average delay) ' +
                     'below each instance. Hidden by default.'))
            ]));

            content = E('div', {});
            container.appendChild(content);
        }

        poller = startPoller(content, !!options.tinToggle, options.panes || null);

        var observer = new MutationObserver(function(mutations) {
            mutations.forEach(function(m) {
                m.removedNodes.forEach(function(node) {
                    if (node === container ||
                        (node.contains && node.contains(container))) {
                        clearInterval(poller.interval);
                        observer.disconnect();
                    }
                });
            });
        });
        requestAnimationFrame(function() {
            if (container.parentNode)
                observer.observe(container.parentNode, { childList: true });
        });

        return container;
    }
});
