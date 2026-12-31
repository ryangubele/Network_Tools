'use strict';

let traceWorkspace;
function setTraceWorkspace(active) {
    if (!traceWorkspace && active) traceWorkspace = createTraceWorkspace();
    traceWorkspace?.activate(active);
}

const liveTraceStates = ['Running','Serving','Pending','Interrupted'];
const traceAddressOrder = new Intl.Collator('en',{numeric:true});
const traceRejectionStatuses = new Set([
    'DestinationUnreachable','DestinationNetworkUnreachable','DestinationHostUnreachable',
    'DestinationProtocolUnreachable','DestinationPortUnreachable','DestinationProhibited','DestinationScopeMismatch'
]);

function traceBuckets(samples, round, cumulative = false, names) {
    const groups = new Map();
    for (const sample of samples) {
        if (sample.Round > round) continue;
        if (!groups.has(sample.Hop)) groups.set(sample.Hop, new Map());
        const responders = groups.get(sample.Hop);
        const key = sample.Reached ? 'destination/' + sample.Address : sample.Address || 'No reply';
        if (!responders.has(key)) responders.set(key, []);
        responders.get(key).push(sample);
    }
    return [...groups].sort(([a], [b]) => a - b).map(([hop, responders]) => {
        const sent = [...responders.values()].reduce((sum, values) => sum + (cumulative ? values[0].Count : values.length), 0);
        const nodes = [...responders.values()].map(points => {
            const address = points[0].Address || 'No reply';
            const first = points[0], count = cumulative ? first.Count : points.length;
            const times = cumulative ? [] : points.map(p => p.Ms).filter(ms => ms != null);
            const sum = cumulative ? first.Sum : times.reduce((sum,ms) => sum + ms,0);
            const values = !first.Address ? [] : cumulative ? [first.Min,sum / count,first.Max] :
                [Math.min(...times),sum / count,Math.max(...times)];
            const lastMs = cumulative ? first.LastMs : points.at(-1).Ms;
            const sumSquaredDeviations = cumulative ? first.M2 :
                times.reduce((sum,ms) => sum + (ms - values[1]) ** 2,0);
            const stdDevMs = first.Address && sumSquaredDeviations != null
                ? Math.sqrt(Math.max(0,sumSquaredDeviations / count)) : null;
            const rejection = !cumulative && points.findLast(p => p.Address && !p.Reached && traceRejectionStatuses.has(p.Status));
            const rejectionStatus = cumulative ? first.RejectionStatus : rejection?.Status;
            const rejectionAddress = cumulative ? first.RejectionAddress : rejection?.Address;
            return {hop,address,sent,count,reached:first.Reached,missing:!first.Address,
                hostName:first.HostName || names?.[address],
                values,lastMs,stdDevMs,rejectionStatus,rejectionAddress,stats:values.map(traceLatency).join(' / ')};
        });
        // The oldest retained sample changes as the history window advances.
        return nodes.sort((a,b) => a.missing - b.missing ||
            traceAddressOrder.compare(a.address,b.address) || a.reached - b.reached);
    });
}

function traceOverlap(local, remote) {
    const intermediate = columns => columns.flat().filter(n => !n.missing && !n.reached);
    const here = intermediate(local), there = intermediate(remote);
    const shared = there.find(n => here.some(a => a.address === n.address));
    if (!shared) return '';
    const first = here.find(n => n.address === shared.address);
    // A shared responder is evidence of an address at two TTLs, not a route merge.
    if (first.hop === 1 && shared.hop === 1) {
        for (let hop = 1; ; hop++) {
            const a = here.filter(n => n.hop === hop), b = there.filter(n => n.hop === hop);
            if (!a.length || !b.length) break;
            if (!a.some(n => b.some(m => m.address === n.address)))
                return 'first different reply at hop ' + hop;
        }
    }
    return 'also saw ' + shared.address + ' at hop ' + shared.hop + ' (Local hop ' + first.hop + ')';
}

// UDP probes past a silent destination add nothing to the graph. Return them so
// the table can still account for every probe.
function trimSilentHops(columns) {
    const end = columns.findLastIndex(column => column.some(node => !node.missing)) + 1;
    return columns.splice(end);
}

// Shape and color together identify a source, including in grayscale.
const traceSourceColors = ['var(--accent)','var(--positive)','var(--pending)','var(--violet)'];
function traceSourceStyle(index) {
    const shape = index % 4;
    return {shape,glyph:'●■◆▲'[shape],color:traceSourceColors[(index + Math.floor(index / 4)) % 4]};
}

function traceSourceName(path) {
    const label = el('span',undefined,'trace-source');
    const glyph = el('span',path.glyph + ' ');
    glyph.style.color = path.color;
    glyph.setAttribute('aria-hidden','true');
    label.append(glyph,path.name);
    return label;
}

// Similar names and addresses often differ only at the end.
function shortenTraceLabel(text, limit = 25) {
    const chars = [...text];
    if (chars.length <= limit) return text;
    const tail = Math.ceil((limit - 1) / 2);
    return chars.slice(0,limit - 1 - tail).join('') + '…' + chars.slice(-tail).join('');
}

function traceAddressLines(address) {
    if (address.length <= 25) return [address];
    const split = address.lastIndexOf(':',24) + 1 || 25;
    return [address.slice(0,split),shortenTraceLabel(address.slice(split))];
}

function traceComparisonGraph(paths, link) {
    // Text stays within this distance of its node. Paths change height only in
    // the gutter between those columns, so they cannot cross a label.
    const clear = 86, gutter = 56, step = clear * 2 + gutter, start = clear + 8;
    const header = 20;
    const last = Math.max(1, ...paths.flatMap(path => path.columns.map(column => column[0].hop)));
    const first = paths[0].columns[0]?.[0];
    const observed = paths.filter(path => path.columns.length);
    const compare = !link && observed.length > 1;
    const commonGateway = compare && first && !first.missing && !first.reached && first.hop === 1 &&
        observed.every(path => path.direct && path.columns[0]?.length === 1 &&
            !path.columns[0][0].reached && path.columns[0][0].hop === 1 && path.columns[0][0].address === first.address);
    // Align the endpoints, never the measurements. A missed probe at the
    // destination is already counted in its denominator and adds no new route.
    const destination = observed[0]?.columns.at(-1).find(node => node.reached)?.address;
    const commonDestination = compare && destination && observed.every(path => {
        const end = path.columns.at(-1);
        return end.some(node => node.reached && node.address === destination) &&
            end.every(node => node.reached || node.missing);
    });
    const isEnd = (path,column) => commonDestination && column === path.columns.at(-1);
    // A long IPv6 address takes a second line.
    const extra = (paths.some(path => (path.address || '').length > 25 ||
        path.columns.some(column => column.some(node => node.address.length > 25))) ? 14 : 0) +
        (paths.some(path => path.columns.some(column => column.some(node => node.hostName))) ? 14 : 0);
    const rowHeight = 108 + extra * 2, lossOffset = 68;
    let height = header;
    for (const path of paths) {
        let above = 0, below = 0;
        for (const column of path.columns) {
            const replies = isEnd(path,column) ? 1 : column.filter(node => !node.missing).length;
            const spread = Math.max(0,replies - 1) * rowHeight / 2;
            above = Math.max(above,spread);
            below = Math.max(below,spread + (!isEnd(path,column) && replies && replies < column.length ?
                lossOffset + 32 - rowHeight / 2 : 0));
        }
        path.y = height + above + rowHeight / 2;
        height = path.y + below + rowHeight / 2;
    }
    // Keep shared nodes between lanes, including when there are three sources.
    const middle = Math.floor(observed.length / 2);
    const sharedY = compare && (observed[middle-1].y + observed[middle].y) / 2;
    const width = start * 2 + step * last;
    const svg = traceSvgElement('svg', {width, height:height + 24, viewBox:`0 0 ${width} ${height+24}`,
        role:'img', 'aria-label':link ? 'Bidirectional paths between peers' : 'Observed paths to the destination'});
    // Exported images name every source in full above the graph.
    svg.traceSources = paths.map(({glyph,color,name,address}) => ({glyph,color,name,address}));
    const edges = traceSvgElement('g', {});
    const nodes = traceSvgElement('g', {});
    svg.append(edges, nodes);
    function textAt(x, y, text, cls, source) {
        const short = shortenTraceLabel(text,source ? 23 : 25);
        const label = traceSvgElement('text', {x,y,class:cls}, short);
        if (source) label.prepend(traceSvgElement('tspan',{fill:source.color},source.glyph + ' '));
        if (short !== text) label.append(traceSvgElement('title',{},text));
        nodes.append(label);
        return label;
    }
    function addressAt(x, y, address, cls, down) {
        const lines = traceAddressLines(address);
        if (lines.length === 1) return textAt(x,y,address,cls);
        const label = traceSvgElement('text',{x,y:down ? y : y - 14,class:cls});
        for (const [i,line] of lines.entries()) label.append(traceSvgElement('tspan',{x,dy:i * 14},line));
        if (label.textContent !== address) label.append(traceSvgElement('title',{},address));
        nodes.append(label);
    }
    function latencyAt(x, y, node) {
        // Drop decimals before three large values can reach the next hop.
        const text = node.stats.length > 25 ? node.values.map(ms => Math.round(ms).toLocaleString()).join(' / ') : node.stats;
        const label = textAt(x,y,text,'trace-data');
        if (text) label.append(traceSvgElement('title',{},node.stats + ' ms (minimum / average / maximum)'));
    }
    function dot(x, y, {shape,color}, cls = '', r = 6) {
        const style = {class:'trace-marker' + cls,stroke:color,fill:'var(--surface)','stroke-width':2};
        if (cls === ' trace-silent') style['stroke-dasharray'] = '3 2';
        nodes.append(shape === 1 ? traceSvgElement('rect',{x:x-r,y:y-r,width:r*2,height:r*2,...style}) :
            shape === 2 ? traceSvgElement('polygon',{points:`${x},${y-r-2} ${x+r+2},${y} ${x},${y+r+2} ${x-r-2},${y}`,...style}) :
            shape === 3 ? traceSvgElement('polygon',{points:`${x},${y-r-1} ${x+r+1},${y+r-1} ${x-r-1},${y+r-1}`,...style}) :
            traceSvgElement('circle',{cx:x,cy:y,r,...style}));
    }
    function connect(from, to, color, uncertain, loss) {
        const dir = Math.sign(to.x - from.x);
        const end = to.fork ? to.x : to.x - dir * (loss ? 5 : 11);
        let route = '';
        if (from.y !== to.y) {
            const arrive = to.fork ? to.x : to.x - dir * clear;
            const leave = dir * Math.max(dir * (from.fork ? from.x : from.x + dir * clear),dir * (arrive - dir * gutter));
            const mid = (leave + arrive) / 2;
            route = `${leave === from.x ? '' : ' H' + leave} C${mid} ${from.y} ${mid} ${to.y} ${arrive} ${to.y}`;
        }
        edges.append(traceSvgElement('path', {
            d:`M${from.x} ${from.y}${route} H${end}`,
            stroke:loss ? 'var(--sub)' : color, 'stroke-width':loss ? 1 : 2, fill:'none',
            'stroke-dasharray':uncertain ? '4 4' : 'none'
        }));
        if (!to.fork && !loss) edges.append(traceSvgElement('path', {d:`M${end} ${to.y} l${-dir*7} -4 v8 Z`, fill:color}));
    }
    const endpoints = new Set();
    const headings = new Set();
    for (const path of paths) {
        const {y,color} = path;
        const dir = path.reverse ? -1 : 1;
        const x = path.reverse ? width - start : start;
        // Several paths can share a marker without covering each other.
        const lane = observed.indexOf(path) - (observed.length - 1) / 2;
        const sharedLane = sharedY + lane * Math.min(6,12 / Math.max(1,observed.length - 1));
        dot(x,y,path);
        textAt(x,y-16,path.name,'trace-data');
        const address = path.address || '';
        addressAt(x,y+23,address,'trace-label',true);
        textAt(x,y+39+(address.length > 25 ? 14 : 0),path.state || 'Waiting','trace-label');
        let previous = {x,y,hop:0};
        for (const samples of path.columns) {
            const commonEnd = isEnd(path,samples);
            const column = commonEnd ? samples.filter(node => node.reached) : samples;
            const hop = column[0].hop;
            const columnX = x + dir * step * (commonEnd ? last : hop);
            // Peer-link traces run in opposite directions, so label the return path along the bottom.
            const axis = path.reverse ? height + 13 : header;
            const heading = axis + '/' + columnX;
            if (!headings.has(heading)) {
                headings.add(heading);
                textAt(columnX,axis,commonEnd ? 'Destination' : 'Hop ' + hop,'trace-label');
            }
            const multi = column.length > 1;
            const replies = column.filter(node => !node.missing).length;
            const uncertain = !replies;
            if (multi && previous) {
                // Ambiguous hops use a shared junction, avoiding a cartesian product of invented links.
                const junction = {x:columnX - dir * (clear + 22),y,hop:hop-1,fork:true};
                // We can show each responder, but cannot match two sets of parallel branches.
                connect(previous, junction, color, previous.uncertain || hop !== previous.hop + 1 ||
                    (previous.branches && replies > 1));
                previous = junction;
            }
            // A fully silent TTL is a gap. A timeout beside a reply is not another known route.
            const continues = node => !node.reached && (!multi || !node.missing);
            const merge = column !== path.columns.at(-1) && column.filter(continues).length > 1 ?
                {x:columnX + dir * (clear + 22),y,fork:true} : null;
            let next = null;
            for (const [index, node] of column.entries()) {
                const commonFirst = commonGateway && node.hop === 1;
                const loss = node.missing && replies > 0;
                // Missing replies follow the responders, keeping a lone responder on its lane.
                const rowY = commonFirst || commonEnd ? sharedLane : loss ? y + (replies - 1) / 2 * rowHeight + lossOffset :
                    y + (index - (Math.max(1,replies) - 1) / 2) * rowHeight;
                const marker = {x:columnX,y:rowY};
                if (previous) connect(previous, marker, color,
                    node.missing || uncertain || previous.uncertain || hop !== previous.hop + 1, loss);
                if (commonFirst || commonEnd) {
                    const identity = columnX + '/' + node.address;
                    if (!endpoints.has(identity)) {
                        endpoints.add(identity);
                        dot(columnX,sharedY,{shape:0,color:'var(--ink)'},'',9);
                        const labelY = sharedY-33-(node.address.length > 25 ? 14 : 0);
                        if (node.hostName) textAt(columnX,labelY,node.hostName,'trace-label');
                        if (commonFirst) textAt(columnX,labelY-(node.hostName ? 14 : 0),'Same first-hop IP','trace-label');
                        addressAt(columnX,sharedY-17,node.address,'trace-data');
                    }
                    const top = y < sharedY ? y - 30 - extra : y - 6;
                    textAt(columnX,top,path.name,'trace-label',path);
                    nodes.append(traceShareLabel({x:columnX,y:top+16,class:'trace-label'},node.count,node.sent,
                        commonEnd ? 'hop ' + hop + ' · ' : '',' replies'));
                    latencyAt(columnX,top+32,node);
                } else {
                    if (loss) dot(columnX,rowY,{shape:0,color:'var(--sub)'},' trace-loss',3);
                    else dot(columnX,rowY,path,node.missing ? ' trace-silent' : '');
                    const labelY = rowY-31-(node.address.length > 25 ? 14 : 0);
                    if (node.hostName) textAt(columnX,labelY,node.hostName,'trace-label');
                    if (node.reached) textAt(columnX,labelY-(node.hostName ? 14 : 0),'Destination','trace-label');
                    if (loss) textAt(columnX,rowY-10,node.address,'trace-data');
                    else addressAt(columnX,rowY-15,node.address,'trace-data');
                    nodes.append(traceShareLabel({x:columnX,y:rowY+(loss ? 18 : 22),class:'trace-label'},node.count,node.sent,
                        '',node.missing ? ' unanswered' : ' replies'));
                    latencyAt(columnX,rowY+39,node);
                }
                if (!continues(node)) continue;
                if (merge) connect(marker, merge, color, false);
                next = {...(merge || marker),hop,uncertain,branches:!!merge};
            }
            previous = next;
        }
    }
    return svg;
}

// Cumulative results for one protocol. Rows stay mounted across live updates so
// a refresh cannot move keyboard focus, a text selection or the scroll position.
function createTraceHopTable(protocol) {
    const element = el('details',undefined,'trace-hops');
    const scroller = el('div',undefined,'scroll');
    scroller.tabIndex = 0;
    scroller.setAttribute('role','region');
    scroller.setAttribute('aria-label','Scroll the ' + protocol + ' results by hop');
    const table = el('table');
    const caption = table.createCaption();
    const header = table.createTHead().insertRow();
    for (const title of ['Hop','Source','Responder','Replies','Last ms','Min ms','Avg ms','Max ms','Std dev ms','Rejection']) {
        const cell = el('th',title);
        cell.scope = 'col';
        header.append(cell);
    }
    const body = table.createTBody();
    scroller.append(table);
    element.append(el('summary',protocol + ' results by hop'),
        el('p','Replies are the share of probes sent at that hop. Latency is in milliseconds.'),scroller);
    const rows = new Map();

    function createRow(path, node) {
        const row = el('tr');
        const hop = el('th'), source = el('th');
        hop.scope = source.scope = 'row';
        row.append(hop,source);
        const responder = row.insertCell();
        responder.append(node.missing ? node.address : createCopyValue(node.address,'responder',node.address,undefined,'code'));
        if (node.reached) responder.append(el('small','Destination'));
        const hostName = el('small');
        responder.append(hostName);
        const share = el('span');
        row.insertCell().append(share,node.missing ? ' unanswered' : '');
        for (let i = 0; i < 6; i++) row.insertCell();
        return {row,share,hostName};
    }

    return {element,update(paths, link, scope) {
        setText(caption,scope);
        const readings = paths.flatMap((path,index) => {
            const items = path.columns.flat().map(node => ({path,index,node,hop:String(node.hop)}));
            const silent = path.silent;
            if (silent.length) {
                const from = silent[0][0].hop, to = silent.at(-1)[0].hop;
                const sent = silent.reduce((sum,column) => sum + column[0].sent,0);
                items.push({path,index,hop:from === to ? String(from) : from + '–' + to,
                    node:{hop:from,address:'No reply',missing:true,count:sent,sent,values:[]}});
            }
            return items;
        });
        // Peer links run in opposite directions, so their hop numbers are not comparable.
        const group = item => link ? item.index : item.node.hop;
        readings.sort((a,b) => group(a) - group(b) || a.index - b.index || a.node.hop - b.node.hop);
        const current = new Set();
        for (const [position,{path,hop,node}] of readings.entries()) {
            const key = [path.id,node.hop,node.address,!!node.reached].join('/');
            current.add(key);
            if (!rows.has(key)) rows.set(key,createRow(path,node));
            const {row,share,hostName} = rows.get(key);
            hostName.hidden = !node.hostName;
            setText(hostName,node.hostName || '');
            row.classList.toggle('trace-hop-start',position > 0 && group(readings[position-1]) !== group(readings[position]));
            setText(row.cells[0],hop);
            const source = traceSourceName(path);
            if (row.cells[1].textContent !== source.textContent) row.cells[1].replaceChildren(source);
            row.cells[1].title = path.address || '';
            if (Number(share.dataset.count) !== node.count || Number(share.dataset.sent) !== node.sent) {
                share.dataset.count = node.count;
                share.dataset.sent = node.sent;
                updateTraceShare(share);
            }
            const [min,avg,max] = node.values;
            [node.lastMs,min,avg,max,node.stdDevMs].forEach((value,index) =>
                setText(row.cells[4+index],traceLatency(value)));
            setText(row.cells[9],node.rejectionStatus ? node.rejectionStatus + ' by ' + node.rejectionAddress : '—');
        }
        for (const [key,{row}] of rows) {
            if (current.has(key)) continue;
            row.remove();
            rows.delete(key);
        }
        for (const [position,key] of [...current].entries()) {
            const {row} = rows.get(key);
            if (body.rows[position] !== row) body.insertBefore(row,body.rows[position] || null);
        }
    }};
}

// Render a snapshot in a detached container. An agent request should never
// change the operator's selected trace, replay round, or scroll position.
function traceAgentSnapshot(trace) {
    const container = el('div');
    for (const protocol of ['ICMP','UDP']) {
        const paths = trace.sources.map((source,index) => {
            const points = [];
            for (const row of source.rows.filter(r => r.Protocol === protocol)) {
                for (const responder of row.Responders) {
                    points.push({...responder,Hop:row.Hop,Count:responder.Received});
                }
                if (row.Sent > row.Received) points.push({Hop:row.Hop,Count:row.Sent - row.Received,Address:null});
            }
            const columns = traceBuckets(points,Infinity,true);
            const observed = columns.length > 0;
            if (protocol === 'UDP') trimSilentHops(columns);
            return {columns,observed,name:source.name,address:source.address || '',state:source.status,
                reverse:index > 0 && trace.kind === 'link',...traceSourceStyle(index)};
        });
        if (!paths.some(path => path.observed)) continue;
        const graph = el('div',undefined,'trace-path');
        graph.dataset.protocol = protocol;
        graph.append(traceComparisonGraph(paths,trace.kind === 'link'));
        container.append(graph);
    }
    return traceGraphExport(container,trace.endpoint);
}

const traceAgentJobs = new Set();
function renderAgentTraceGraphs(jobs) {
    for (const id of traceAgentJobs) if (!jobs.some(job => job.id === id)) traceAgentJobs.delete(id);
    for (const {id,trace,format} of jobs) {
        if (traceAgentJobs.has(id)) continue;
        traceAgentJobs.add(id);
        Promise.resolve().then(async () => {
            const snapshot = traceAgentSnapshot(trace);
            const body = format === 'png' ? await traceGraphPng(snapshot) : snapshot.blob;
            if (traceAgentJobs.has(id)) await fetch('/agent/trace-graph/' + id,
                {method:'POST',headers:{'X-Network-Tools':'1'},body});
        }).catch(() => {}); // The server times out if no open browser can render this graph.
    }
}

function createTraceWorkspace() {
    const panel = byId('trace-peers'), contacts = byId('trace-contacts'), tabs = byId('trace-tabs');
    const board = byId('trace-comparison'), localBoard = byId('trace-local'), connections = byId('trace-connect');
    const recipients = el('fieldset');
    let prefilledPeers;
    recipients.id = 'trace-recipients';
    recipients.hidden = true;
    const checkedPeers = () => [...recipients.querySelectorAll('input:checked')].map(input => input.value);
    recipients.onchange = () => {
        const form = recipients.form;
        const comparing = checkedPeers().length > 0;
        form.elements.Count.max = comparing ? 30 : 1000;
        form.elements.TimeoutMs.max = comparing ? 3000 : 10000;
        if (active) {
            if (form.isConnected) updateToolCommandCopy(form);
            controls();
        }
    };
    const listen = byId('trace-listen');
    const localIP = listen.elements.address;
    const setAddresses = bindListenAddressPicker(localIP,listen.querySelector('select'));
    let addressEdited = false;
    localIP.addEventListener('input',() => { addressEdited = true; });
    function refreshAddresses() {
        const addresses = catalog.fields.ListenAddress.suggestions || [];
        setAddresses(addresses);
        if (addressEdited) return;
        // Loopback and link-local addresses remain available for explicit selection.
        const candidates = new Set(addresses.map(a => a.value).filter(ip =>
            !/^(?:127\.|169\.254\.|::1$|fe[89ab][0-9a-f]:)/i.test(ip)));
        localIP.value = candidates.size === 1 ? [...candidates][0] : '';
        updateListenButton();
    }
    function updateListenButton() {
        listen.querySelector('button').disabled = !localIP.value.trim() || networkInputBlocked(listen);
    }
    const identity = byId('trace-name');
    const nameField = identity.elements.namedItem('name');
    const saveName = identity.querySelector('button');
    nameField.oninput = () => { saveName.disabled = nameField.value === view?.displayName; };
    identity.onsubmit = event => {
        event.preventDefault();
        request('name',{name:nameField.value});
    };
    // An address (especially a forwarded loopback port) can be reused by another peer.
    const nicknames = new Map();
    const nicknameKey = peer => 'network-tools.traceroute.peer.' + peer.key;
    function nickname(peer) {
        if (!peer.key) return '';
        if (!nicknames.has(peer.key)) {
            let stored;
            try { stored = localStorage.getItem(nicknameKey(peer)); } catch {}
            nicknames.set(peer.key,stored || '');
        }
        return nicknames.get(peer.key);
    }
    function peerLabel(peer) {
        const name = nickname(peer) || peer.name || peer.address;
        const normalized = s => (s || '').trim().replace(/\s+/g,' ').toLowerCase();
        const others = view.peers.filter(p => p.id !== peer.id &&
            normalized(nickname(p) || p.name || p.address) === normalized(name));
        if (!others.length) return name;
        const shared = others.some(p => peer.endpoint === p.endpoint);
        return name + ' (' + (shared ? (peer.key || peer.id).slice(0,8) : peer.endpoint) + ')';
    }
    function peerNameEditor(peer,item) {
        const rename = el('button','Rename','trace-rename');
        rename.type = 'button';
        rename.setAttribute('aria-label','Rename ' + peerLabel(peer) + ' locally');
        const form = el('form',undefined,'trace-nickname');
        form.hidden = true;
        const label = el('label','Local nickname');
        const input = el('input');
        input.maxLength = 32;
        input.autocomplete = 'off';
        input.placeholder = peer.name || peer.address;
        input.oninput = () => input.setCustomValidity('');
        label.append(input);
        const cancel = el('button','Cancel');
        cancel.type = 'button';
        cancel.onclick = () => { form.hidden = true; rename.hidden = false; rename.focus(); };
        rename.onclick = () => {
            rename.hidden = true;
            form.hidden = false;
            input.value = nickname(peer);
            input.setCustomValidity('');
            input.select();
        };
        form.onkeydown = event => { if (event.key === 'Escape') cancel.click(); };
        form.onsubmit = event => {
            event.preventDefault();
            const value = input.value.trim().replace(/\s+/g,' ');
            if (/^local$|^[\d.]+$|:/i.test(value)) {
                input.setCustomValidity('Local and IP addresses are reserved.');
                input.reportValidity();
                return;
            }
            nicknames.set(peer.key,value);
            try {
                if (value) localStorage.setItem(nicknameKey(peer),value);
                else localStorage.removeItem(nicknameKey(peer));
            } catch { byId('trace-connection-error').textContent = 'Browser storage unavailable. Nickname changed for this page only.'; }
            contactKey = activityKey = null;
            renderPeers();
        };
        form.append(label,el('button','Save'),cancel,el('small','Leave blank to use the peer’s name.'));
        item.append(rename,form);
    }
    byId('trace-raw-counts').onchange = () => {
        for (const span of document.querySelectorAll('.trace-path [data-count], .trace-hops [data-count]')) updateTraceShare(span);
        updateUsage();
    };
    let active = false, selected = '', selectedPeer = '', view, serial = 0;
    let watch = 0, loading;
    let contactKey, activityKey, workerRun;
    // Restart retires the old tab only after the server has accepted the new
    // run. Keep the original samples available for export until closed/expired.
    const historyKey = 'network-tools.traceroute.restarted';
    const restarted = new Set();
    try {
        for (const id of JSON.parse(sessionStorage.getItem(historyKey) || '[]')) restarted.add(id);
    } catch {}
    const previousRuns = el('select',undefined,'trace-graph-format');
    previousRuns.setAttribute('aria-label','Restore previous trace');
    previousRuns.hidden = true;
    byId('trace-modes').append(previousRuns);
    function saveRestarts() {
        try { sessionStorage.setItem(historyKey,JSON.stringify([...restarted])); } catch {}
    }
    const mode = () => {
        byId('trace-modes').hidden = !active;
        panel.hidden = byId('trace-main').hidden = !active;
        byId('results').hidden = active && !!selected && selected !== 'worker';
        if (active) refreshAddresses();
        if (active && online) request('view');
        else if (!active && (watch || loading)) {
            watch = 0;
            loading = null;
            peerRequest({action:'leave',watch:++serial}).catch(() => {});
        }
    };
    function keepComparison(next) {
        if (!selectedPeer || !selected || selected === 'link' || next.peers.some(p => p.id === selectedPeer && p.traces.some(t => t.id === selected))) return false;
        // If the selected peer was removed, another participant can still show this capture.
        for (const peer of view.peers) {
            const other = peer.traces.find(t => t.id !== 'link' && Array.isArray(t.remote));
            if (other && next.peers.some(p => p.id === peer.id && p.traces.some(t => t.id === other.id))) {
                selectedPeer = peer.id;
                selected = other.id;
                return true;
            }
        }
        return false;
    }
    async function peerRequest(payload,ticket) {
        const response = await fetch('/trace/peers', {
            method:'POST', headers:{'Content-Type':'application/json','X-Network-Tools':'1','X-Network-Tools-Owner':clientOwner,
                ...(ticket ? {'X-Network-Tools-Ticket':ticket} : {})},
            body:JSON.stringify(payload)
        });
        if (!response.ok) throw new Error(await response.text() || 'Unable to update peer session.');
        return response.json();
    }
    // Only an expanded disclosure requests work. Write into its original nodes
    // so a late response can never label a replacement key.
    function loadWordsOnOpen(details,entries,fallback) {
        let busy = false;
        async function load() {
            if (busy || !details.open || !details.isConnected) return;
            busy = true;
            try {
                while (entries.length && details.open && details.isConnected) {
                    const {key,node,caption} = entries.shift();
                    let words;
                    try {
                        const result = await peerRequest({action:'words',key});
                        if (result.key === key) words = result.words;
                    } catch { /* The full fingerprint is already available. */ }
                    if (!node.isConnected) return;
                    if (words) {
                        node.textContent = words;
                        if (caption) node.before(caption('verification words',words));
                    } else {
                        node.remove();
                        fallback?.();
                    }
                }
            } finally { busy = false; }
        }
        details.ontoggle = load;
        if (details.open) queueMicrotask(load);
    }
    const peerLink = peer => peer.traces.find(t => t.id === 'link');
    function applyView(next, action) {
        renderStorage(next);
        if (action === 'name' || view?.displayName !== next.displayName) {
            nameField.value = next.displayName || '';
            saveName.disabled = true;
        }
        view = next;
        renderPeers();
    }
    function appendProbes(previous,next) {
        const old = new Map(previous.peers.flatMap(p => p.traces.map(t => [t.streamId,t])));
        for (const peer of next.peers) for (const trace of peer.traces) {
            const prior = old.get(trace.streamId);
            if (!prior) continue;
            for (const side of ['local','remote']) {
                if (Array.isArray(trace[side]) && prior[side])
                    trace[side] = prior[side].concat(trace[side]).slice(-512);
            }
        }
    }
    function receive(update) {
        if (!active || !update?.view) return;
        // The event can beat its initial HTTP snapshot. While an action is in
        // flight, retain at most one merged update per subscription.
        if (loading) {
            if (update.watch !== serial && update.watch !== watch) return;
            const prior = loading.get(update.watch);
            if (prior) appendProbes(prior.view,update.view);
            loading.set(update.watch,update);
            return;
        }
        if (update.watch !== watch || !view || update.view.revision <= view.revision) return;
        if (keepComparison(update.view)) { request('view'); return; }
        appendProbes(view,update.view);
        applyView(update.view);
    }
    async function request(action, fields = {}, restartId = '', ticket) {
        const overtook = !!loading;
        const current = ++serial;
        const early = loading = new Map();
        const errorBox = byId(['pair','listen','stop','name','always','revoke','forget','auto','manual','verify','approve','retryLink'].includes(action) ? 'trace-connection-error' : 'trace-error');
        try {
            const data = await peerRequest({action,watch:current,selectedPeer,selectedTrace:selected,trace:selected,...fields},ticket);
            if (ticket && recipients.form?.dataset.agentTicket === ticket) delete recipients.form.dataset.agentTicket;
            const starting = ['compare','open','local'].includes(action);
            if (current !== serial) return;
            watch = current;
            loading = null;
            if (action !== 'view') errorBox.textContent = '';
            if (!starting && keepComparison(data.view)) {
                request('view');
                return;
            }
            if (starting) {
                selectedPeer = action === 'compare' ? fields.peers[0] : fields.peer || '';
                selected = data.selected;
                if (restartId && selected) {
                    restarted.add(restartId);
                    saveRestarts();
                }
            }
            applyView(data.view,action);
            receive(early.get(watch));
        } catch (error) {
            if (current === serial) {
                loading = null;
                const message = error instanceof TypeError ?
                    'Lost contact with the local Network Tools server. Check that it is running.' : error.message;
                errorBox.textContent = message;
                // A superseded request may have installed a different server
                // watch. Re-select once, without retrying the failed action.
                if (overtook && active && online) request('view');
                else receive(early.get(watch));
            }
        }
    }
    function button(label, action, peer, trace) {
        const control = el('button', label);
        control.type = 'button';
        control.onclick = () => {
            if (action === 'forget' && !confirm('Forget this key and disconnect all its sessions? This stops sharing results and removes saved auto-accept. Pair again to reconnect.')) return;
            if (action === 'show') {
                selectedPeer = peer.id;
                selected = trace.id;
                request('view').then(() => {
                    if (trace.id === 'link' && selectedPeer === peer.id && control.closest('.trace-contact'))
                        panels.get('link/' + peer.id)?.element.scrollIntoView?.({block:'nearest'});
                });
            } else request(action, {peer:peer?.id, key:peer?.key, trace:trace?.id || selected,
                resolveDns:action === 'open' ? recipients.form?.elements.ResolveDns?.checked : undefined});
        };
        return control;
    }
    function validateAddress(form,input,kind,refresh) {
        const validate = bindNetworkInputValidation(input,input.closest('label,.trace-local-address'),form.id + '-error',() => kind,refresh);
        input.oninput = () => validate();
        refresh();
    }
    for (const form of [connections,listen]) {
        const button = form.querySelector('button');
        validateAddress(form,form.elements.address,form === listen ? 'address' : 'peer-host',form === listen ? updateListenButton : () => {
            button.disabled = networkInputBlocked(form);
        });
        form.onsubmit = event => {
            event.preventDefault();
            if (!networkInputBlocked(form)) request(form === listen ? 'listen' : 'pair',
                Object.fromEntries(new FormData(form)));
        };
    }
    function renderContacts() {
        const listener = byId('trace-listener');
        listen.hidden = !!view.listening;
        listener.replaceChildren();
        if (view.listening) listener.append(el('span','Listening on ' + view.listening),button('Stop listening','stop'));
        else if (view.listenerError) listener.append(el('span',view.listenerError));
        const saved = new Map([...recipients.querySelectorAll('input:checked')].map(input => [input.value,input.dataset.key]));
        const ready = view.peers.filter(p => p.ready);
        recipients.replaceChildren(el('legend', 'Request from'));
        recipients.hidden = !ready.length;
        const existing = new Map([...contacts.children].map(item => [item.dataset.peer,item]));
        for (const peer of view.peers) {
            const item = el('div', undefined, 'trace-contact');
            const alias = nickname(peer);
            const previous = existing.get(peer.id);
            existing.delete(peer.id);
            item.dataset.peer = peer.id;
            const {traces,...state} = peer;
            item.contactState = JSON.stringify([alias,peerLabel(peer),state]);
            item.append(el('strong', alias || peer.name ? peerLabel(peer) : peer.endpoint));
            if (peer.ready && peer.key) peerNameEditor(peer,item);
            if (alias || peer.name) item.append(el('div',alias && peer.name ? peer.name + ' · ' + peer.endpoint : peer.endpoint,'trace-peer-status'));
            item.append(el('div', peer.status, 'trace-peer-status'));
            if (peer.error) item.append(el('small',peer.error,'trace-peer-status'));
            if (peer.name && !peer.verified) item.append(el('small','Name supplied by an unverified peer'));
            if (peer.waitingOn) item.append(el('small','Listening for this peer on ' + peer.waitingOn));
            if (peer.key) {
                const details = el('details');
                details.dataset.peer = peer.id;
                details.dataset.key = peer.key;
                const prior = previous?.querySelector('details');
                details.open = prior?.dataset.key === peer.key && prior.open;
                const changed = peer.expected && !peer.verified;
                details.append(el('summary', peer.verified ? 'Key verified' : changed ? 'Key changed' : 'Key unverified',
                    peer.verified ? 'verified' : changed ? 'changed' : ''));
                const full = el('details');
                full.append(el('summary','Full SHA-256 fingerprints'));
                full.open = changed || previous?.querySelector('details details')?.open || false;
                const entries = [];
                for (const [label,key] of [['Yours',view.key],['Presented',peer.key],['Expected',peer.expected]]) {
                    if (!key || (label === 'Expected' && !changed)) continue;
                    const caption = (kind,value) => {
                        const row = el('small',label,'field-caption');
                        row.append(createCopyButton(label + ' — ' + kind,() => value));
                        return row;
                    };
                    const node = el('code',label + ' · Computing words…','trace-words');
                    entries.push({key,node,caption});
                    details.append(node);
                    full.append(caption('SHA-256 fingerprint',key),el('code',key.match(/.{1,8}/g).join(' ')));
                }
                details.append(full);
                loadWordsOnOpen(details,entries,() => {
                    full.open = true;
                    const hint = details.querySelector('.trace-hint');
                    if (hint && !changed) hint.textContent = 'Compare the full fingerprints both ways over a trusted channel.';
                });
                if (!peer.verified && peer.status !== 'Disconnected') {
                    const hint = changed ? 'Confirm this new fingerprint independently. Verifying adds a key. Forget the old one under Verified peers if it was replaced.' :
                        full.open ? 'Compare the full fingerprints both ways over a trusted channel.' :
                        'Over a trusted channel, compare Yours with Presented on the other screen, then swap. Check all five words each way.';
                    details.append(el('p',hint,'trace-hint'),button(changed ? 'Verify new fingerprint' : 'Verify peer','verify',peer));
                }
                item.append(details);
            }
            const actions = el('div',undefined,'trace-actions');
            if (peer.ready) {
                const label = el('label');
                const input = el('input');
                input.type = 'checkbox';
                input.name = 'peer';
                input.value = peer.id;
                input.dataset.key = peer.key;
                input.checked = prefilledPeers ? prefilledPeers.includes(peer.id) :
                    saved.has(peer.id) && saved.get(peer.id) === peer.key;
                label.append(input,peerLabel(peer));
                label.title = peer.endpoint;
                recipients.append(label);
                const link = button('Peer link','show',peer,{id:'link'});
                const auto = peer.always ? button('Disable saved auto-accept','revoke',peer) :
                    button(peer.auto ? 'Disable session auto-accept' : 'Auto-accept this session',peer.auto ? 'manual' : 'auto',peer);
                const help = createHelpBubble('Peer link and auto-accept',
                    'Peer link shows both directions. Auto-accept permits public and private targets until you disconnect. Loopback always needs approval. Turning it off stops auto-accepted traces.' +
                    (peer.verified ? ' Always applies to this key until revoked.' : ''),auto);
                describe(link,help.querySelector('.help-text').id);
                const group = el('span',undefined,'field-caption');
                group.append(auto,help);
                actions.append(link,group);
                if (peer.retryLink) actions.append(button('Retry peer link','retryLink',peer));
                if (peer.verified && !peer.always)
                    actions.append(button('Always accept requests from this key','always',peer));
            } else if (peer.status === 'Awaiting approval' && !peer.approved && (!peer.expected || peer.verified)) {
                actions.append(button('Approve pairing','approve',peer));
            }
            actions.append(button(peer.status === 'Disconnected' ? 'Remove' : 'Disconnect','disconnect',peer));
            item.append(actions);
            if (!previous) contacts.append(item);
            else if (previous.contactState !== item.contactState) {
                const edit = previous.querySelector('.trace-nickname:not([hidden]) input');
                const focused = previous.contains(document.activeElement) ? document.activeElement : null;
                previous.replaceWith(item);
                if (edit && peer.ready) {
                    item.querySelector('.trace-rename').click();
                    const input = item.querySelector('.trace-nickname input');
                    input.value = edit.value;
                    input.setSelectionRange(edit.selectionStart,edit.selectionEnd);
                } else if (focused) {
                    [...item.querySelectorAll('button,summary')].find(e => e.textContent === focused.textContent)?.focus({preventScroll:true});
                }
            }
        }
        for (const item of existing.values()) item.remove();
        renderSavedKeys();
        prefilledPeers = undefined;
        recipients.onchange();
    }
    function renderSavedKeys() {
        const permissions = byId('trace-saved');
        const known = (view.verifiedKeys || []).map(key => {
            const peer = view.peers.find(p => p.key === key) || {key};
            return {key,id:peer.id,name:nickname(peer) || peer.name,always:view.savedKeys?.includes(key)};
        });
        // Unrelated connection activity must not restart an open list's work.
        const state = JSON.stringify(known);
        if (permissions.savedState === state) return;
        permissions.savedState = state;
        permissions.hidden = !known.length;
        const list = permissions.querySelector('div');
        list.replaceChildren();
        const savedWords = [];
        for (const peer of known) {
            const {key,name} = peer;
            if (name) list.append(el('strong',name));
            const node = el('code','Computing words…','trace-words');
            savedWords.push({key,node});
            list.append(node,el('code',key));
            if (peer.always) list.append(button('Revoke auto-accept','revoke',peer));
            list.append(button('Forget verified key','forget',peer));
        }
        loadWordsOnOpen(permissions,savedWords);
    }
    tabs.onkeydown = event => {
        const items = [...tabs.querySelectorAll('[role=tab]')];
        const index = items.indexOf(event.target);
        const next = {ArrowLeft:index-1,ArrowRight:index+1,Home:0,End:items.length-1}[event.key];
        if (next === undefined || index < 0) return;
        event.preventDefault();
        items[(next+items.length) % items.length].focus();
    };
    function renderActivity() {
        const requests = byId('trace-requests'), current = byId('trace-current');
        const focusId = tabs.contains(document.activeElement) && document.activeElement.id;
        const scroll = tabs.scrollLeft;
        // Keep existing approvals in arrival order, even when a newer run takes
        // the first tab. A click stays bound to its original key and request.
        const pending = new Map([...requests.children].map(row => [row.requestId,row]));
        for (const peer of view.peers) {
            const reviewing = peer.status === 'Awaiting approval' && !peer.approved && peer.key;
            for (const trace of reviewing ? [null] : peer.traces.filter(t => t.incoming && t.state === 'Pending')) {
                const id = [peer.id,peer.key,trace?.id || 'pair'].join('/');
                let entry = pending.get(id);
                pending.delete(id);
                if (!entry) {
                    entry = el('div',undefined,'trace-activity-row');
                    entry.requestId = id;
                    const label = el('div');
                    label.append(el('strong'),el('small'));
                    entry.append(label);
                    if (trace) entry.append(button('Allow','allow',peer,trace),button('Decline','decline',peer,trace));
                    else {
                        const review = el('button','Review pairing');
                        review.onclick = () => {
                            const contact = [...contacts.children].find(c => c.dataset.peer === peer.id);
                            const details = contact?.querySelector('details');
                            if (details) { details.open = true; details.querySelector('summary').focus(); }
                        };
                        entry.append(review);
                    }
                    requests.append(entry);
                }
                const name = peerLabel(peer);
                const identity = [nickname(peer) && peer.name ? 'Advertised as ' + peer.name : '',
                    peer.endpoint,peer.verified ? 'Verified key' : 'Unverified peer'].filter(Boolean);
                const title = trace ? trace.target + ' · Requested by ' + name : 'Pairing request · ' + name;
                if (trace) identity.push(trace.probe || 'ICMP',trace.rounds ? trace.rounds + ' rounds' : 'Until stopped',
                    trace.hops + ' hops',trace.timeout + ' ms timeout');
                for (const [tag,text] of [['strong',title],['small',identity.join(' · ')]]) {
                    const line = entry.querySelector(tag);
                    if (line.textContent !== text) line.textContent = text;
                }
            }
        }
        for (const row of pending.values()) row.remove();
        current.replaceChildren();
        tabs.replaceChildren();
        board.removeAttribute('aria-labelledby');
        localBoard.removeAttribute('aria-labelledby');
        const groups = new Map();
        for (const peer of view.peers) {
            for (const trace of peer.traces.slice().reverse()) {
                if (trace.incoming && trace.state === 'Pending') continue;
                const key = trace.id === 'link' ? 'link' : trace.captureId || peer.id + '/' + trace.id;
                if (!groups.has(key)) groups.set(key,[]);
                groups.get(key).push({peer,trace});
            }
        }
        // A local trace becomes a comparison as soon as a selected peer joins it.
        // Give it one tab, still keyed by the original local capture.
        for (const trace of [...(view.locals || [])].reverse()) {
            if (!groups.has(trace.id)) groups.set(trace.id,[{peer:{id:''},trace}]);
        }
        if (workerRun) groups.set('worker',[{peer:{id:''},trace:workerRun}]);
        for (const id of restarted) if (!groups.has(id)) restarted.delete(id);
        previousRuns.replaceChildren(new Option('Previous runs',''));
        previousRuns.onchange = () => {
            const id = previousRuns.value;
            if (!restarted.delete(id)) return;
            saveRestarts();
            const {peer,trace} = groups.get(id)[0];
            selectedPeer = peer.id;
            selected = trace.id;
            activityKey = null;
            request('view');
        };
        for (const [id,members] of groups) {
            const selectedMember = members.find(m => m.peer.id === selectedPeer && m.trace.id === selected);
            const {peer,trace} = selectedMember || members[0];
            if (restarted.has(id) && !selectedMember && members.every(m => m.trace.canClose)) {
                const sources = members.map(m => m.peer.id ? peerLabel(m.peer) : 'Local').join(', ');
                previousRuns.add(new Option(trace.target + ' · ' + sources + ' · ' + trace.probe,id));
                continue;
            }
            const link = trace.id === 'link';
            const local = !peer.id;
            const output = local ? (trace === workerRun ? byId('results') : localBoard) : board;
            const info = `${trace.probe || 'ICMP'} · ${trace.rounds ? trace.rounds + ' rounds' : 'Until stopped'} · ${trace.hops} hops · ${trace.timeout} ms timeout`;
            const open = !link && trace.incoming && !trace.open && trace.localState && trace.state !== 'Stopped';
            const tab = button(link ? 'Peer links' : trace.target,open ? 'open' : 'show',peer,trace);
            tab.id = 'trace-tab-' + (link || local ? trace.id : trace.captureId || peer.id + '-' + trace.id);
            tab.setAttribute('role','tab');
            tab.setAttribute('aria-controls',output.id);
            tab.setAttribute('aria-selected',String(!!selectedMember));
            tab.tabIndex = selectedMember ? 0 : -1;
            const group = members.length > 1;
            const states = new Set(members.map(m => m.trace.state));
            const state = states.size === 1 ? trace.state : [...states].join(' / ');
            const label = link ? members.filter(m => m.peer.ready).length + '/' + members.length + ' connected' :
                (local ? 'Local' : group ? members.length + ' peers' : peerLabel(peer)) + ' · ' + state;
            tab.append(el('small',label));
            tab.title = local ? trace.target : members.map(m => peerLabel(m.peer) + ' · ' + m.peer.endpoint).join('\n');
            const wrap = el('div',undefined,'trace-tab');
            wrap.setAttribute('role','presentation');
            wrap.append(tab);
            if (!link && members.every(m => m.trace.canClose)) {
                const close = button('×',local ? 'closeLocal' : 'close',peer,trace);
                close.className = 'trace-close';
                close.title = 'Close ' + trace.target + ' · ' + (local ? 'Local' : members.map(m => peerLabel(m.peer)).join(', '));
                close.setAttribute('aria-label',close.title);
                wrap.append(close);
            }
            tabs.append(wrap);
            if (!selectedMember) continue;
            output.setAttribute('aria-labelledby',tab.id);
            if (link || trace === workerRun) continue;
            current.append(el('span',info));
            if (trace.error) current.append(el('span',trace.error,'trace-recording-error'));
            const running = t => liveTraceStates.includes(t.state) || t.localState === 'Running';
            const canStopTogether = trace.open && trace.captureId && members.some(m => running(m.trace));
            if (canStopTogether) current.append(button(group ? 'Stop all' : 'Stop trace','stopGroup',peer,trace));
            for (const member of members) {
                const {peer,trace} = member;
                if (running(trace)) {
                    if (!group && canStopTogether) continue;
                    current.append(button(group ? 'Stop ' + peerLabel(peer) : 'Stop trace',local ? 'stopLocal' : 'cancel',peer,trace));
                } else if (local || (peer.ready && trace.localState)) {
                    const restart = el('button',group ? 'Restart ' + peerLabel(peer) : 'Restart trace');
                    restart.type = 'button';
                    restart.title = local ? 'Repeat this local trace' : 'Request the same trace from ' + peerLabel(peer);
                    restart.onclick = async () => {
                        restart.disabled = true;
                        await request(local ? 'local' : 'compare',{peers:local ? [] : [peer.id],target:trace.target,probe:trace.probe,provider:trace.provider,
                            resolveDns:trace.resolveDns,
                            rounds:trace.rounds,hops:trace.hops,timeout:trace.timeout},group ? '' : id);
                        restart.disabled = false;
                    };
                    current.append(restart);
                }
            }
        }
        previousRuns.hidden = previousRuns.options.length === 1;
        const active = tabs.querySelector('[aria-selected=true]');
        if (!active && tabs.firstChild) tabs.querySelector('[role=tab]').tabIndex = 0;
        tabs.hidden = !tabs.childElementCount;
        tabs.scrollLeft = scroll;
        if (focusId) byId(focusId)?.focus({preventScroll:true});
        if (active && (active.offsetLeft < tabs.scrollLeft || active.offsetLeft + active.offsetWidth > tabs.scrollLeft + tabs.clientWidth))
            tabs.scrollLeft = active.offsetLeft;
    }

    const storage = el('div',undefined,'trace-storage');
    storage.hidden = true;
    const meter = el('progress');
    meter.setAttribute('aria-label','Sample buffer');
    const usage = el('span');
    storage.append(usage,meter,createHelpBubble('Sample buffer',
        'Memory used by unsaved probes across all traces. When the buffer fills, the oldest samples are dropped. Save CSV writes samples to disk and frees buffer space.',meter));
    byId('trace-modes').append(storage);

    // Keep each peer's scroll containers, format picker and history mounted
    // across events. A link always has two directions and its own CSV source.
    const panels = new Map();
    function renderComparison() {
        const visible = new Map();
        for (const peer of view.peers) {
            if (selected !== 'link' && peer.id !== selectedPeer) continue;
            const trace = peer.traces.find(t => t.id === selected);
            if (!trace) continue;
            // Another peer can take over the same comparison when one disconnects.
            const id = selected === 'link' ? 'link/' + peer.id : trace.captureId || peer.id + '/' + selected;
            visible.set(id,{peer,trace});
        }
        for (const [id,panel] of panels) {
            if (visible.has(id)) continue;
            panel.element.remove();
            panels.delete(id);
        }
        for (const [id,{peer,trace}] of visible) {
            if (!panels.has(id)) {
                const panel = createPanel();
                panels.set(id,panel);
                board.append(panel.element);
            }
            panels.get(id).update(peer,trace);
        }
    }

    function createPanel() {
        const element = el('section',undefined,'trace-panel');
        let graphKey, round = null, peer, trace;
        const heading = el('div',undefined,'trace-summary');
        const target = el('strong');
        let exportTitle;
        const downloads = traceDownloads(element,'traceroute-peers',() => exportTitle);
        const save = downloads.querySelector('button');
        save.title = 'Save all retained probes and keep recording until the trace stops';
        const sourceKeys = el('input');
        sourceKeys.type = 'checkbox';
        sourceKeys.checked = true;
        const sourceKeysLabel = el('label');
        sourceKeysLabel.title = 'Public SHA-256 fingerprints identify the same sources across exports';
        sourceKeysLabel.append(sourceKeys,' Include source keys');
        save.after(sourceKeysLabel);
        save.onclick = () => {
            const selection = {trace:trace.id,selectedPeer:peer.id,omitSourceKey:!sourceKeys.checked};
            browseLocalPath(null,'csv',{name:timestampedName('traceroute-peers.csv'),
                submit:fields => request('save',{...selection,...fields})});
        };
        const saved = el('span');
        saved.setAttribute('role','status');
        heading.append(target,downloads,saved);
        const caption = el('p',undefined,'trace-hint');
        const timeline = el('div',undefined,'trace-timeline');
        const slider = el('input');
        slider.type = 'range';
        slider.setAttribute('aria-label','Replay through round');
        const latest = el('button','Latest');
        latest.type = 'button';
        latest.onclick = () => { round = null; render(); };
        slider.oninput = () => {
            timeline.firstChild.textContent = 'Through round ' + slider.value;
        };
        slider.onchange = () => {
            round = slider.value === slider.max ? null : Number(slider.value);
            render();
        };
        timeline.append(el('span'),slider,latest);
        const history = el('details',undefined,'trace-history');
        const scroller = el('div',undefined,'scroll');
        history.append(el('summary','Probe history'),scroller);
        const table = el('table');
        const header = table.createTHead().insertRow();
        for (const title of ['Source','Protocol','Round','Hop','Sequence','Responder','RTT (ms)','Time','Status']) header.append(el('th',title));
        const body = table.createTBody();
        scroller.append(table);
        let historyRows = new Map();
        const graphs = new Map();
        // A source keeps its marker when another peer leaves the comparison.
        const slots = new Map();
        function assignMarkers(paths) {
            for (const id of slots.keys()) if (!paths.some(path => path.id === id)) slots.delete(id);
            for (const path of paths) {
                if (!slots.has(path.id)) {
                    const used = new Set(slots.values());
                    let slot = 0;
                    while (used.has(slot)) slot++;
                    slots.set(path.id,slot);
                }
                Object.assign(path,traceSourceStyle(slots.get(path.id)));
            }
        }
        for (const protocol of ['ICMP','UDP']) {
            const summary = el('div',undefined,'trace-summary');
            const graph = el('div',undefined,'trace-path');
            graph.dataset.protocol = protocol;
            graph.tabIndex = 0;
            graph.setAttribute('role','region');
            graph.setAttribute('aria-label','Scroll the ' + protocol + ' peer graph');
            graphs.set(protocol,{summary,graph,hops:createTraceHopTable(protocol)});
        }

        element.append(heading);
        for (const {summary,graph,hops} of graphs.values()) element.append(summary,graph,hops.element);
        element.append(caption,timeline,history);

        function render() {
            const link = trace.id === 'link';
            const paths = [
                {id:'',name:'Local', address:peer.local, state:trace.localState || 'Waiting', direct:true, points:trace.local || [],
                    totals:trace.localTotals,names:trace.localNames},
                {id:peer.id,name:peerLabel(peer), address:peer.address, state:trace.state, gap:trace.missing, direct:peer.direct,
                    points:trace.remote || [], reverse:link, totals:trace.remoteTotals,names:trace.remoteNames}
            ];
            if (!link) {
                for (const other of view.peers) {
                    if (other === peer) continue;
                    const match = other.traces.find(t => t.id !== 'link' && Array.isArray(t.remote));
                    if (match) paths.push({id:other.id,name:peerLabel(other), address:other.address, state:match.state,
                        gap:match.missing, direct:other.direct, points:match.remote,
                        totals:match.remoteTotals,names:match.remoteNames});
                }
            }
            assignMarkers(paths);
            element.toggleAttribute('data-live',paths.some(path => liveTraceStates.includes(path.state)));
            const rounds = paths.flatMap(path => path.points.map(p => p.Round));
            const minimum = rounds.length ? Math.min(...rounds) : 1;
            const maximum = rounds.length ? Math.max(...rounds) : 1;
            if (round !== null && round < minimum) round = minimum;
            if (round >= maximum) round = null;
            traceRecordingStatus(save,saved,trace.recording);
            const key = JSON.stringify([round, peer.loopback, peer.status, paths]);
            if (graphKey === key) return;
            graphKey = key;
            target.textContent = link ? 'Local ↔ ' + peerLabel(peer) : trace.target;
            if (link) {
                element.setAttribute('aria-label',target.textContent);
                if (!peer.ready) target.append(' · ' + peer.status);
            }
            const readings = path => !round && path.totals ? path.totals : path.points.filter(p => !round || p.Round <= round);
            const protocols = new Set(paths.flatMap(path => readings(path).map(p => p.Protocol || 'ICMP')));
            if (!protocols.size) protocols.add(trace.probe === 'UDP' ? 'UDP' : 'ICMP');
            for (const [protocol,{summary,graph,hops}] of graphs) {
                summary.hidden = graph.hidden = hops.element.hidden = !protocols.has(protocol);
                if (graph.hidden) {
                    graph.replaceChildren();
                    summary.replaceChildren();
                    continue;
                }
                summary.replaceChildren(el('strong',protocol));
                for (const path of paths) {
                    path.columns = traceBuckets(readings(path).filter(p => (p.Protocol || 'ICMP') === protocol),
                        round ?? Infinity, !round && !!path.totals, path.names);
                    path.silent = protocol === 'UDP' ? trimSilentHops(path.columns) : [];
                    const overlap = !link && path !== paths[0] && traceOverlap(paths[0].columns, path.columns);
                    const label = traceSourceName(path);
                    label.append(' · ' + (path.state || 'Waiting'));
                    if (overlap) label.append(' · ' + overlap);
                    label.title = path.address || '';
                    summary.append(label);
                }
                graph.replaceChildren(traceComparisonGraph(paths, link));
                hops.update(paths, link, round ? 'Retained probes through round ' + round :
                    paths.every(path => path.totals) ? 'All observed probes' : 'Latest results');
            }
            caption.textContent = 'Dashed lines mark uncertain paths. Latency is minimum / average / maximum in milliseconds.';
            if (link && peer.loopback) {
                caption.append(' Loopback endpoints show only the local hosts. A forwarded connection hides the path between them.');
            } else if (link && peer.direct) {
                caption.append(' Both endpoints replied at hop 1. A shared LAN is possible.');
            }
            if (paths.some(path => path.totals)) caption.append(round ? ' Viewing recent probes only.' : ' Live statistics include all observed probes.');
            if (paths.some(path => path.gap)) caption.append(' Earlier samples are missing or expired.');
            slider.min = minimum;
            slider.max = maximum;
            if (!slider.matches(':active')) {
                slider.value = round ?? slider.max;
                timeline.firstChild.textContent = round ? 'Through round ' + round : 'Latest · round ' + slider.max;
            }
            latest.disabled = round == null;
            timeline.hidden = Number(slider.max) <= Number(slider.min);
            downloads.hidden = !rounds.length;
            exportTitle = target.textContent + ' · through round ' + (round ?? maximum);
            // A delta retains the same probe objects. Keep their DOM nodes too,
            // so appending or aging out a probe leaves selected text intact.
            const visible = new Map();
            for (const path of paths) {
                for (const point of path.points) {
                    if (round && point.Round > round) continue;
                    let row = historyRows.get(point);
                    if (row) {
                        if (row.cells[0].textContent !== path.name) row.cells[0].textContent = path.name;
                        visible.set(point,row);
                        continue;
                    }
                    row = el('tr');
                    for (const value of [path.name,point.Protocol || 'ICMP',point.Round,point.Hop,point.Sequence,point.Address || 'No reply',traceLatency(point.Ms),
                        point.Time == null ? '—' : new Date(point.Time).toLocaleTimeString(),point.Status || '—']) row.insertCell().textContent = value;
                    visible.set(point,row);
                }
            }
            for (const [point,row] of historyRows) if (!visible.has(point)) row.remove();
            let next = body.firstChild;
            for (const row of visible.values()) {
                if (row !== next) body.insertBefore(row,next);
                else next = next.nextSibling;
            }
            historyRows = visible;
        }
        return {element,update(source,reading) {
            peer = source;
            trace = reading;
            render();
        }};
    }
    function updateUsage() {
        const mib = bytes => bytes > 0 && bytes < 104858 ? '<0.1' :
            (bytes / 1048576).toLocaleString(undefined,{maximumFractionDigits:1});
        const raw = mib(meter.value) + ' / ' + mib(meter.max) + ' MiB';
        const percent = tracePercent(meter.value,meter.max);
        usage.textContent = 'Sample buffer · ' + (byId('trace-raw-counts').checked ? raw : percent);
        meter.setAttribute('aria-valuetext',percent + ' used, ' + raw);
    }
    function renderStorage(state) {
        storage.hidden = !state.storage;
        if (state.storage) {
            const {used,capacity} = state.storage;
            meter.max = capacity;
            meter.value = Math.min(used,capacity);
            updateUsage();
        }
    }
    function renderPeers() {
        const connectionsKey = JSON.stringify([view.key,view.listening,view.listenerError,view.savedKeys,view.verifiedKeys,view.peers.map(({traces,...peer}) => peer)]);
        if (contactKey !== connectionsKey) { renderContacts(); contactKey = connectionsKey; }
        const locals = view.locals || [];
        const local = !selectedPeer && locals.find(t => t.id === selected);
        const peer = view.peers.find(p => p.id === selectedPeer);
        const chosen = peer?.traces.find(t => t.id === selected);
        const joined = local && view.peers.find(p => p.traces.some(t => t.captureId === selected));
        if (joined) {
            selectedPeer = joined.id;
            selected = joined.traces.find(t => t.captureId === selected).id;
            request('view');
            return;
        }
        if (!local && !chosen && !(workerRun && selected === 'worker')) {
            const link = view.peers.find(p => p.ready && peerLink(p)) || view.peers.find(peerLink);
            const next = selected === 'link' && link ? 'link' : locals.findLast(t => !restarted.has(t.id))?.id || (link ? 'link' : workerRun ? 'worker' : '');
            selectedPeer = next === 'link' ? link.id : '';
            selected = next;
            if (next) { request('view'); return; }
        }
        const eventsKey = JSON.stringify([selectedPeer,selected,workerRun,locals.map(({rows,names,...t}) => t),
            view.peers.map(p => [p.id,p.key,p.endpoint,p.name,p.verified,p.approved,p.status,p.ready,p.traces.map(({local,remote,localTotals,remoteTotals,localNames,remoteNames,...item}) => item)])]);
        if (activityKey !== eventsKey) { renderActivity(); activityKey = eventsKey; }
        byId('results').hidden = !!(local || chosen);
        board.hidden = !chosen;
        localBoard.hidden = !local;
        if (local) {
            if (local.rows?.length) {
                const rows = local.rows.map(row => ({...row,Responders:row.Responders.map(r =>
                    ({...r,HostName:local.names?.[r.Address] || r.HostName}))}));
                tracerouteReadings({id:local.id,status:local.state,rows},localBoard);
                localBoard.firstChild.showRecording?.(local.recording);
            } else localBoard.replaceChildren(el('p',local.error || (local.state === 'Running' ? 'Waiting for probes…' : local.state),'trace-summary'));
        } else if (localBoard.hasChildNodes()) localBoard.replaceChildren();
        controls();
        renderComparison();
    }
    return {refreshAddresses,receive,reset() { if (active) request('view'); },
        activate(value) { active = value; mode(); },
        mount(form) { form.prepend(recipients); },
        commandName() { return view?.displayName; },
        commandPeers() {
            return checkedPeers().map(id => view.peers.find(peer => peer.id === id));
        },
        prefillPeers(ids) {
            if (!view) { prefilledPeers = ids; return; }
            for (const input of recipients.querySelectorAll('input')) input.checked = ids.includes(input.value);
            recipients.onchange();
        },
        start(args) {
            const peers = checkedPeers();
            return request(peers.length ? 'compare' : 'local',{peers,target:args.Destination,probe:args.Probe,
                resolveDns:args.ResolveDns,
                rounds:args.Count || 0,hops:args.MaxHops || 30,timeout:args.TimeoutMs || 1000,provider:args.UdpCapture},
                '',recipients.form.dataset.agentTicket);
        },
        status(run) {
            // Linux packet-access workers stream over the tool API.
            if (run?.id && run.id !== workerRun?.runId) {
                workerRun = {id:'worker',runId:run.id,target:run.settings?.Destination || 'Local trace',state:run.status};
                selected = 'worker';
                selectedPeer = '';
                if (active && online && view && !loading) request('view');
            } else if (workerRun && workerRun.state !== run?.status) {
                workerRun.state = run?.status;
                if (active && view) renderActivity();
            }
            if (!selectedPeer) return view?.locals?.find(t => t.id === selected)?.state;
            return view?.peers.find(p => p.id === selectedPeer)?.traces.find(t => t.id === selected)?.state;
        },
        saveLocal(captureId,fields) {
            return request('save',{...fields,trace:captureId,selectedPeer:''});
        }};
}
