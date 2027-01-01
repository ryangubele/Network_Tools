'use strict';

function configureTraceAccess(form, updates) {
    const {Probe, UdpCapture} = form.elements;
    const field = UdpCapture.closest('.field');
    UdpCapture.querySelector('[value="PacketMonitor"]').textContent = 'Packet Monitor';
    const note = el('p',undefined,'field-note field-hint');
    field.append(note);
    const start = el('button','Start with network access');
    start.type = 'button';
    start.name = 'TraceElevation';
    start.id = 'trace-elevate';
    start.title = 'Windows may show PowerShell in the administrator prompt.';
    const status = el('span',undefined,'field-note');
    status.setAttribute('role','status');
    let state = 'Inactive', busy = false, error = '';

    async function requestAccess(action) {
        state = await requestNetworkAccess(action);
    }

    async function changeAccess(action) {
        if (!online || busy) return false;
        error = '';
        busy = true;
        refresh();
        try {
            await requestAccess(action);
            return action === 'start' && ['Active','Direct'].includes(state);
        } catch (failure) {
            error = failure.message;
            return false;
        } finally {
            busy = false;
            refresh();
        }
    }

    function refresh() {
        const access = catalog.discoveryAccess;
        const visible = access?.windows && Probe.value !== 'ICMP';
        setNpcapVisible(field,visible);
        UdpCapture.disabled = !visible;
        const npcap = UdpCapture.value === 'Npcap';
        const needsAccess = npcap ? access?.npcap?.requiresElevation : access?.pktmon && !access.raw;
        note.replaceChildren();
        if (visible && needsAccess && access.canElevate && state !== 'Active') {
            start.disabled = !online || busy;
            note.append(start, ' ');
        } else if (visible && npcap && state !== 'Active') note.append(access.npcap?.reason || '');
        else if (visible && !npcap && !access.pktmon) note.append('Packet Monitor unavailable on this version of Windows.');
        status.textContent = busy ? 'Waiting for Windows' : error;
        if (status.textContent) note.append(status);
        note.hidden = !note.textContent;
    }

    const readStatus = async () => {
        if (!catalog.discoveryAccess?.windows || !online || busy) return;
        try { await requestAccess('status'); refresh(); } catch { }
    };
    form.startTraceAccess = () => changeAccess('start');
    start.onclick = () => form.submitWithTraceAccess?.();
    form.setTraceAccess = value => { state = value; refresh(); };
    form.addEventListener('change',() => { refresh(); if (form.isConnected) controls(); });
    updates.push(refresh);
    refresh();
    if (catalog.discoveryAccess?.windows) {
        window.addEventListener('focus',readStatus);
        void readStatus();
    }
}

function traceDownloads(container, file, title, columns, rows) {
    const actions = el('div',undefined,'downloads');
    const csv = el('button',columns ? 'Download table CSV' : 'Save CSV');
    const format = el('select',undefined,'trace-graph-format');
    format.setAttribute('aria-label','Graph format');
    format.append(new Option('SVG','svg'),new Option('PNG','png'));
    const copy = el('button','Copy graph');
    const graph = el('button','Download graph');
    csv.type = copy.type = graph.type = 'button';
    if (columns) csv.onclick = () => downloadTable(columns,rows(),file);
    graph.onclick = async () => {
        const name = file + '.' + format.value;
        const snapshot = traceGraphExport(container,title());
        try {
            downloadBlob(format.value === 'png' ? await traceGraphPng(snapshot) : snapshot.blob,name);
        } catch {
            showCopyNotice(graph,'Download failed. Try SVG.');
        }
    };
    copy.onclick = async () => {
        const snapshot = traceGraphExport(container,title());
        let message;
        try {
            if (format.value === 'png') {
                if (!navigator.clipboard?.write || !window.ClipboardItem) throw Error();
                // Submit the clipboard request during the click, before rendering finishes.
                const png = traceGraphPng(snapshot);
                await Promise.all([png,navigator.clipboard.write([new ClipboardItem({'image/png':png})])]);
                message = 'PNG copied';
            } else if (navigator.clipboard?.write && window.ClipboardItem?.supports?.('image/svg+xml')) {
                await navigator.clipboard.write([new ClipboardItem({'image/svg+xml':snapshot.blob})]);
                message = 'SVG copied';
            } else {
                await navigator.clipboard.writeText(await snapshot.blob.text());
                message = 'SVG source copied';
            }
            flashCopyFeedback(copy);
        } catch {
            message = 'Copy failed. Try Download graph.';
        }
        showCopyNotice(copy,message);
    };
    actions.append(csv,format,copy,graph);
    return actions;
}

async function traceGraphPng({blob,width,height}) {
    // Render at double resolution when possible, bounding memory for long multi-peer traces.
    const scale = Math.min(2,16384 / Math.max(width,height),Math.sqrt(16000000 / (width * height)));
    const canvas = document.createElement('canvas');
    canvas.width = Math.max(1,Math.floor(width * scale));
    canvas.height = Math.max(1,Math.floor(height * scale));
    const image = new Image();
    const url = URL.createObjectURL(blob);
    try {
        image.src = url;
        await image.decode();
        canvas.getContext('2d').drawImage(image,0,0,canvas.width,canvas.height);
        return await new Promise((resolve,reject) => canvas.toBlob(
            result => result ? resolve(result) : reject(Error('PNG encoding failed')), 'image/png'));
    } finally {
        URL.revokeObjectURL(url);
    }
}

function traceGraphExport(container,title) {
    const charts = [...container.querySelectorAll('.trace-path svg')];
    // Name each source in full, since labels inside the graph can be shortened.
    const legends = charts.map(chart => (chart.traceSources || []).map(source =>
        ({...source,text:source.name + (source.address ? ' · ' + source.address : '')})));
    const width = Math.max(500,...charts.map(chart => Number(chart.getAttribute('width'))),
        ...legends.flat().map(source => 48 + source.text.length * 7));
    const offsets = legends.map(sources => 50 + sources.length * 16);
    const height = charts.reduce((sum,chart,i) => sum + Number(chart.getAttribute('height')) + offsets[i],0);
    const svg = traceSvgElement('svg',{width,height,viewBox:`0 0 ${width} ${height}`});
    // Keep the complete scrollable graph legible without the application's theme or stylesheets.
    svg.append(traceSvgElement('style',{},`
        svg{--surface:white;--ink:#172536;--sub:#55677a;--accent:#1456ba;--positive:#067251;--pending:#954700;--violet:#7a35b5}
        text{font:12px monospace;text-anchor:middle;fill:var(--ink)}
        .heading{font-weight:bold;text-anchor:start}
        .trace-caption,.trace-label{font-size:11px;fill:#42556a}
        .trace-data{font-size:11px;font-weight:600}
        .legend{font-size:11px;text-anchor:start}
        .trace-node,.trace-edge{stroke:var(--accent);stroke-width:2;fill:none}
        marker path{fill:var(--accent)}
        .trace-gap{stroke:#55677a;stroke-dasharray:4 4}`));
    svg.append(traceSvgElement('rect',{width,height,fill:'white'}));
    let y = 0;
    for (const [i,chart] of charts.entries()) {
        const protocol = chart.closest('[data-protocol]').dataset.protocol;
        svg.append(traceSvgElement('text',{x:14,y:y+21,class:'heading'},protocol + ' · ' + title));
        svg.append(traceSvgElement('text',{x:14,y:y+38,class:'legend'},'Latency: minimum / average / maximum in milliseconds'));
        for (const [row,{glyph,color,text}] of legends[i].entries()) {
            const label = traceSvgElement('text',{x:14,y:y+54+row*16,class:'legend'},' ' + text);
            label.prepend(traceSvgElement('tspan',{fill:color},glyph));
            svg.append(label);
        }
        const copy = chart.cloneNode(true);
        for (const share of copy.querySelectorAll('tspan[data-count]')) share.replaceWith(share.textContent);
        copy.setAttribute('y',y+offsets[i]);
        svg.append(copy);
        y += Number(chart.getAttribute('height')) + offsets[i];
    }
    const blob = new Blob([new XMLSerializer().serializeToString(svg)],{type:'image/svg+xml'});
    return {blob,width,height};
}

function traceSvgElement(tag, attributes, label) {
    const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
    if (label !== undefined) node.textContent = label;
    return node;
}

function traceLatency(value) {
    return value == null ? '—' : value.toLocaleString(undefined, {maximumFractionDigits: 2});
}

function updateTraceShare(span) {
    const count = Number(span.dataset.count), sent = Number(span.dataset.sent);
    span.textContent = byId('trace-raw-counts').checked ? `${count}/${sent}` : tracePercent(count,sent);
}

function tracePercent(count,sent) {
    const percent = Math.round(1000 * count / sent) / 10;
    // A rare loss should remain visible even during a long capture.
    return !sent ? '—' : count && !percent ? '<0.1%' :
        count < sent && percent === 100 ? '>99.9%' : percent + '%';
}

function traceShareLabel(attributes, count, sent, prefix, suffix) {
    const label = traceSvgElement('text',attributes);
    const share = traceSvgElement('tspan',{'data-count':count,'data-sent':sent});
    updateTraceShare(share);
    label.append(prefix,share,suffix);
    return label;
}

function tracerouteGraph(hops, protocol) {
    const firstX = 75, y = 66, branch = 125;
    const splits = hops.map((hop,i) => hop.DestinationReached &&
        (i < hops.length - 1 || hop.DestinationReplies < hop.Received));
    const width = firstX * 2 + 148 * hops.length + 32 * splits.filter(Boolean).length;
    const height = 149 + (splits.some(Boolean) ? branch : 0);
    const svg = traceSvgElement('svg', {viewBox: `0 0 ${width} ${height}`, width, height, role: 'img', 'aria-label': 'Traceroute in hop order'});
    const marker = traceSvgElement('marker', {id: 'trace-arrow-' + protocol, markerWidth: 7, markerHeight: 7, refX: 6, refY: 3, orient: 'auto'});
    marker.append(traceSvgElement('path', {d: 'M0 0L6 3L0 6Z'}));
    const defs = traceSvgElement('defs', {});
    defs.append(marker);
    svg.append(defs);
    svg.append(traceSvgElement('circle', {cx: firstX, cy: y, r: 7, class: 'trace-node'}));
    svg.append(traceSvgElement('text', {x: firstX, y: 97, class: 'trace-name'}, 'Local'));

    function node(hop, x, offset, responders, received, destination) {
        const group = traceSvgElement('g', {transform:`translate(0 ${offset})`});
        const description = responders.map(item => [item.Address,item.HostName,`(${item.Received} replies)`].filter(Boolean).join(' ')).join(', ');
        group.append(traceSvgElement('title', {}, description || 'No replies at this hop'));
        const name = responders.length === 1 && responders[0].HostName;
        group.append(traceSvgElement('text', {x, y:name ? 27 : 43, class:'trace-caption'}, destination ? `Destination · ${hop.Hop}` : `Hop ${hop.Hop}`));
        if (name) group.append(traceSvgElement('text',{x,y:43,class:'trace-caption'},shortenTraceLabel(name,20)));
        group.append(traceSvgElement('circle', {cx: x, cy: y, r: 8, class: responders.length ? 'trace-node' : 'trace-node trace-gap'}));
        const address = responders.length === 1 ? responders[0].Address : responders.length ? `${responders.length} responders` : 'No reply';
        const shortAddress = address.length > 22 ? address.slice(0, 19) + '…' : address;
        group.append(traceSvgElement('text', {x, y: 97, class: 'trace-name'}, shortAddress));
        const missed = hop.Sent - hop.Received;
        group.append(traceShareLabel({x, y:116, class:'trace-caption'}, received || missed, hop.Sent,
            '', received ? ' replies' : ' unanswered'));
        // The latency aggregate belongs to the entire TTL, never to just one of several responders.
        if (received && received === hop.Received && hop.AvgMs != null) {
            const times = traceSvgElement('text', {x, y: 134, class: 'trace-caption'}, [hop.MinMs, hop.AvgMs, hop.MaxMs].map(traceLatency).join(' / '));
            times.append(traceSvgElement('title', {}, 'Minimum / average / maximum latency in milliseconds'));
            group.append(times);
        }
        svg.append(group);
    }
    let x = firstX, previousGap = false, canContinue = true;
    const arrow = 'url(#trace-arrow-' + protocol + ')';
    for (const [index, hop] of hops.entries()) {
        const start = x + 10;
        x += splits[index] ? 180 : 148;
        let responders = hop.Responders, received = hop.Received;
        if (splits[index]) {
            // Keep destination replies separate from intermediate replies at this TTL.
            const replies = hop.DestinationReplies;
            const mid = x - 90;
            if (canContinue) svg.append(traceSvgElement('path', {
                d:`M${start} ${y} H${mid-12} q12 0 12 12 V${y+branch-12} q0 12 12 12 H${x-12}`,
                fill:'none', class:'trace-edge trace-gap', 'marker-end':arrow
            }));
            node(hop, x, branch, [{Address:hop.Destination, Received:replies,
                HostName:responders.find(r => r.Address === hop.Destination)?.HostName}], replies, true);
            received -= replies;
            responders = responders.map(r => r.Address === hop.Destination ?
                {...r, Received:r.Received-replies} : r).filter(r => r.Received);
        }
        const gap = splits[index] || responders.length !== 1;
        const uncertain = gap || previousGap || hop.Hop !== (hops[index-1]?.Hop ?? 0) + 1;
        if (canContinue) svg.append(traceSvgElement('line', {
            x1:start, y1:y, x2:x-12, y2:y,
            class: uncertain ? 'trace-edge trace-gap' : 'trace-edge', 'marker-end':arrow
        }));
        node(hop, x, 0, responders, received, hop.DestinationReached && !splits[index]);
        canContinue = !splits[index] || received > 0;
        previousGap = gap;
    }
    return svg;
}

function traceRecordingStatus(button,notice,recording) {
    button.disabled = !!recording?.active;
    notice.textContent = recording ? recording.error || (recording.active ? 'Recording to ' : 'Saved to ') + recording.path : '';
    notice.classList.toggle('trace-recording-error',!!recording?.error);
}

function tracerouteReadings(run, box) {
    let results = box.querySelector('.trace-readings');
    if (!results || results.runId !== run.id) {
        results = el('div',undefined,'trace-readings');
        results.runId = run.id;
        results.append(traceDownloads(results,'traceroute',() => results.rows[0].Destination,
            ['Destination','Protocol','CaptureMethod','Hop','Responders','HostNames','Sent','Received','LossPercent','LastMs','MinMs','AvgMs','MaxMs','StdDevMs','DestinationReached','DestinationReplies','FirstProbeUTC','LastProbeUTC'],
            () => results.rows.map(hop => ({...hop, Protocol:hop.Protocol || 'ICMP',
                HostNames:hop.Responders.filter(r => r.HostName).map(r => r.Address + ' ' + r.HostName).join(', '),
                Responders:hop.Responders.map(item => `${item.Address} (${item.Received})`).join(', ')}))));
        const captureId = run.rows[0].CaptureId;
        if (captureId) {
            const save = el('button','Save CSV');
            save.type = 'button';
            save.title = 'Save raw probes and keep recording until the trace stops';
            const status = el('div',undefined,'trace-recording-status');
            status.setAttribute('role','status');
            results.showRecording = recording => traceRecordingStatus(save,status,recording);
            save.onclick = () => browseLocalPath(null,'csv',{
                name:timestampedName('traceroute-probes.csv'),
                submit:fields => traceWorkspace.saveLocal(captureId,fields)
            });
            results.querySelector('.downloads button').after(save);
            results.append(status);
        }
        box.replaceChildren(results);
    }
    results.toggleAttribute('data-live',running(run));
    results.rows = run.rows;
    for (const protocol of ['ICMP','UDP']) {
        const hops = run.rows.filter(h => (h.Protocol || 'ICMP') === protocol).sort((a, b) => a.Hop - b.Hop);
        if (hops.length) tracerouteProtocolReadings(run, results, hops, protocol);
    }
}

function tracerouteProtocolReadings(run, results, hops, protocol) {
    const destination = hops[0].Destination;
    const capture = hops[0].CaptureMethod;
    let tail = '';
    if (protocol === 'UDP') {
        const start = hops.findLastIndex(hop => hop.Received > 0) + 1;
        if (start < hops.length) {
            const first = hops[start].Hop, last = hops.at(-1).Hop;
            tail = 'No UDP replies at ' + (first === last ? 'hop ' + first : `hops ${first}–${last}`);
            hops = hops.slice(0,start);
        }
    }
    const reached = hops.filter(hop => hop.DestinationReached);
    const summary = reached.length > 1 ? 'Reached at ' +
        reached.map(h => `hop ${h.Hop} (${h.DestinationReplies}×)`).join(', ') :
        reached.length ? `Reached at hop ${reached[0].Hop}` : running(run) ? 'Probing' :
        run.status === 'Completed' ? 'Destination did not reply within the hop limit' : 'Trace ended before reaching the destination';
    const rejections = hops.filter(hop => hop.RejectionStatus).map(hop =>
        `Rejected at hop ${hop.Hop} by ${hop.RejectionAddress} (${hop.RejectionStatus})`);
    // Keep each protocol's scroll containers mounted across live updates.
    let result = results.querySelector('[data-protocol="' + protocol + '"]');
    if (!result) {
        result = el('div', undefined, 'trace-results');
        result.dataset.protocol = protocol;
        const graph = el('div',undefined,'trace-path');
        graph.tabIndex = 0;
        graph.setAttribute('aria-label','Scroll the ' + protocol + ' route graph');
        const scroller = el('div',undefined,'scroll');
        const stats = el('table');
        const header = stats.createTHead().insertRow();
        for (const label of ['Hop', 'Responders (replies)', 'Sent', 'Replies', 'Loss', 'Last ms', 'Min ms', 'Avg ms', 'Max ms', 'StDev ms']) {
            const cell = el('th', label);
            cell.scope = 'col';
            header.append(cell);
        }
        scroller.append(stats);
        result.append(el('p',undefined,'trace-summary'),graph,
            el('p',undefined,'trace-note'),scroller);
        results.insertBefore(result,protocol === 'ICMP' ? results.querySelector('[data-protocol="UDP"]') : null);
    }
    const heading = result.querySelector('.trace-summary');
    heading.replaceChildren(el('strong',protocol + ' · ' + destination));
    if (reached.length || !rejections.length) heading.append(el('span',summary));
    for (const rejection of rejections) heading.append(el('span',rejection));
    if (capture) heading.append(el('span',capture));
    if (tail) heading.append(el('span',tail));
    const graph = result.querySelector('.trace-path');
    graph.replaceChildren(tracerouteGraph(hops,protocol));
    graph.hidden = result.querySelector('.scroll').hidden = !hops.length;
    const note = result.querySelector('.trace-note');
    note.hidden = !graph.querySelector('.trace-gap');
    note.textContent = reached.slice(0,-1).some(h => h.Sent > h.Received) ?
        'A later destination reply after a timeout does not confirm a path change.' :
        'Dashed links indicate gaps or multiple possible responders.';
    const stats = result.querySelector('table');
    const body = el('tbody');
    for (const hop of hops) {
        const row = body.insertRow();
        row.insertCell().textContent = hop.Hop;
        const responders = row.insertCell();
        for (const item of hop.Responders || []) responders.append(el('code',
            [item.Address,item.HostName,`(${item.Received})`].filter(Boolean).join(' ')));
        if (!responders.childElementCount) responders.textContent = '—';
        for (const value of [hop.Sent, hop.Received, hop.LossPercent + '%', ...['LastMs', 'MinMs', 'AvgMs', 'MaxMs', 'StdDevMs'].map(key => traceLatency(hop[key]))]) {
            row.insertCell().textContent = value;
        }
    }
    if (stats.tBodies.length) stats.tBodies[0].replaceWith(body);
    else stats.append(body);
}
