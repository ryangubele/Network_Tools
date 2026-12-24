'use strict';

// Run with node tests/web/trace-graph-parity.cjs. PWSH can select a PowerShell 7 executable.
const assert = require('node:assert/strict');
const {spawnSync} = require('node:child_process');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {runInContext} = require('node:vm');
const {JSDOM} = require('jsdom');

const dom = new JSDOM('<input id="trace-raw-counts" type="checkbox">', {runScripts:'outside-only'});
const context = dom.getInternalVMContext();
context.Blob = Blob;
runInContext('function byId(id) { return document.getElementById(id); }', context);
for (const file of ['traceroute.js', 'trace-peers.js']) {
    runInContext(readFileSync(join(__dirname, '../../web', file), 'utf8'), context, {filename:file});
}
const {document, tracerouteGraph, traceComparisonGraph, traceBuckets, traceSourceStyle,
    traceOverlap, trimSilentHops, traceGraphExport} = dom.window;

const target = '2001:db8:9876:5432:1a:2b:3c:1234';
const hostile = '<script/> & "unsafe" 🚦';
function reply(Address, Received, HostName, min) {
    return {Address, Received, HostName, MinMs:min, AvgMs:min + 1, MaxMs:min + 2};
}
function hop(Hop, Sent, Responders, DestinationReplies = 0, extra = {}) {
    const Received = Responders.reduce((sum, responder) => sum + responder.Received, 0);
    const only = Responders.length === 1 ? Responders[0] : null;
    return {Hop, Protocol:'ICMP', Destination:target, Sent, Received, Responders, DestinationReplies,
        DestinationReached:DestinationReplies > 0, MinMs:only?.MinMs, AvgMs:only?.AvgMs, MaxMs:only?.MaxMs, ...extra};
}
const solo = [
    hop(1, 3, [reply('2001:db8::1', 3, hostile, 1)]),
    hop(2, 3, [reply(target, 1, 'destination.example.test', 12), reply('2001:db8::2', 2, 'router.example.test', 2)], 1),
    hop(3, 1, []),
    hop(4, 1, [reply(target, 1, 'destination.example.test', 13)], 1),
    hop(1, 1, [reply(target, 1, 'destination.example.test', 4)], 1, {Protocol:'UDP'}),
    hop(2, 1, [], 0, {Protocol:'UDP'})
];
const local = {Source:'Local', SourceAddress:'2001:db8::100', SourceId:'local', IsLocal:true,
    SourceDirect:true, SourceState:'Completed'};
const remote = {Source:hostile, SourceAddress:'2001:db8:0:0:0:ffff:192.0.2.1', SourceId:'remote',
    SourceDirect:true, SourceState:'Completed'};
const gateway = reply('2001:db8::1', 4, 'same-gateway.example.test', 1);
const comparison = [
    hop(1, 4, [gateway], 0, local),
    hop(1, 4, [gateway], 0, remote),
    hop(2, 4, [reply('2001:db8::10', 2, 'branch-ten.example.test', 4), reply('2001:db8::2', 1, null, 2)], 0, local),
    hop(2, 4, [reply('2001:db8::3', 4, 'different.example.test', 3)], 0, remote),
    hop(3, 4, [reply(target, 4, 'destination.example.test', 7)], 4, local),
    hop(3, 4, [], 0, remote),
    hop(4, 4, [reply(target, 3, 'destination.example.test', 8)], 3, remote)
];

function columns(hops) {
    const points = [];
    for (const row of hops) {
        for (const responder of row.Responders) {
            const Reached = row.Destination === responder.Address && row.DestinationReached;
            points.push({Hop:row.Hop, Count:responder.Received, Reached, Address:responder.Address,
                HostName:responder.HostName, Min:responder.MinMs, Sum:responder.AvgMs * responder.Received,
                Max:responder.MaxMs});
        }
        if (row.Sent > row.Received) points.push({Hop:row.Hop, Count:row.Sent - row.Received, Reached:false});
    }
    return traceBuckets(points, Infinity, true);
}

function webGraph(rows, rawCounts) {
    document.getElementById('trace-raw-counts').checked = rawCounts;
    const container = document.createElement('div');
    const sources = [...new Map(rows.filter(row => row.SourceId).map(row => [row.SourceId, row])).values()];
    let overlap = '';
    for (const protocol of ['ICMP', 'UDP']) {
        const hops = rows.filter(row => row.Protocol === protocol).sort((a,b) => a.Hop - b.Hop);
        if (!hops.length) continue;
        const panel = document.createElement('div');
        panel.className = 'trace-path';
        panel.dataset.protocol = protocol;
        if (sources.length) {
            const paths = sources.map((source, i) => ({
                name:source.Source, address:source.SourceAddress, direct:source.SourceDirect, state:source.SourceState,
                columns:columns(hops.filter(row => row.SourceId === source.SourceId)), ...traceSourceStyle(i)
            }));
            if (protocol === 'UDP') for (const path of paths) trimSilentHops(path.columns);
            overlap = traceOverlap(paths[0].columns, paths[1].columns);
            panel.append(traceComparisonGraph(paths, false));
        } else {
            const visible = protocol === 'UDP' ? hops.slice(0, hops.findLastIndex(hop => hop.Received > 0) + 1) : hops;
            panel.append(tracerouteGraph(visible, protocol));
        }
        container.append(panel);
    }
    return {blob:traceGraphExport(container, rows[0].Destination).blob, overlap};
}

function parse(svg) {
    const xml = new dom.window.DOMParser().parseFromString(svg, 'image/svg+xml');
    assert.equal(xml.documentElement.localName, 'svg', xml.documentElement.textContent);
    return xml.documentElement;
}

// Compare the rendered text and all coordinates, including the arrowheads and
// branch curves. CSS on the web graph and presentation attributes on the CLI
// graph supply the same colors and fonts through different SVG mechanisms.
const geometry = new Set('x y x1 y1 x2 y2 cx cy r refX refY markerWidth markerHeight orient points d dy transform width height viewBox role aria-label class'.split(' '));
function signature(element) {
    const attrs = {};
    for (const {name, value} of element.attributes) {
        if (geometry.has(name)) attrs[name] = value;
        if (name === 'marker-end') {
            const match = value.match(/^url\(#([\w-]+)\)$/);
            assert.ok(match);
            assert.equal(element.ownerDocument.getElementById(match[1])?.localName, 'marker');
            attrs[name] = 'internal SVG marker';
        }
    }
    const label = [...element.childNodes].filter(child => child.nodeType === 3).map(child => child.data).join('');
    return [element.localName, attrs, label.replace(/ · first different reply at hop \d+$/, ''),
        [...element.children].filter(child => child.localName !== 'style').map(signature)];
}

async function main() {
    const cases = [solo, comparison].flatMap(rows => [false, true].map(rawCounts => ({rows, rawCounts})));
    const unsafe = hostile + '\u0000\u001b\u202e';
    cases.push({rows:[hop(1, 1, [reply('2001:db8::1', 1, unsafe, 1)], 0,
        {...remote, Source:unsafe, Destination:unsafe})], rawCounts:false});
    const cli = spawnSync(process.env.PWSH || 'pwsh',
        ['-NoProfile', '-NonInteractive', '-File', join(__dirname, '../TraceGraph.Tests.ps1'), '-RenderFromStdin'],
        {input:JSON.stringify(cases), encoding:'utf8'});
    if (cli.error) throw cli.error;
    assert.equal(cli.status, 0, cli.stderr);
    const graphs = JSON.parse(cli.stdout);
    for (const [i, {rows, rawCounts}] of cases.slice(0, -1).entries()) {
        const actual = parse(graphs[i]);
        const {blob, overlap} = webGraph(rows, rawCounts);
        assert.deepEqual(signature(actual), signature(parse(await blob.text())), `graph ${i + 1}`);
        assert.ok(actual.textContent.includes(hostile));
        if (rows === comparison) {
            assert.equal(overlap, 'first different reply at hop 2');
            assert.ok(actual.textContent.includes(overlap));
            assert.ok(actual.textContent.includes(rawCounts ? 'hop 3 · 4/4 replies' : 'hop 3 · 100% replies'));
            assert.ok(actual.textContent.includes(rawCounts ? 'hop 4 · 3/4 replies' : 'hop 4 · 75% replies'));
            assert.equal(actual.querySelectorAll('circle[r="9"]').length, 2, 'shared gateway and destination');
            assert.ok(actual.querySelector('path[stroke-dasharray="4 4"]'), 'uncertain connection');
        }
    }
    const escaped = parse(graphs.at(-1));
    assert.ok(escaped.textContent.includes(hostile + '\ufffd\ufffd\ufffd'));
    assert.equal(escaped.querySelector('script, image, foreignObject, [href], [onload]'), null);
    assert.doesNotMatch(graphs.at(-1), /[\u0000\u001b\u202e]/);
    console.log('Trace graph parity passed for solo and peer SVG exports in both count modes.');
}

main().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
