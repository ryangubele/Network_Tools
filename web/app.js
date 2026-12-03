'use strict';
const byId = id => document.getElementById(id);
const el = (tag, text, cls) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (cls) node.className = cls;
    return node;
};
const labels = {
    IPAddress:'IP address', Hostname:'Host', MACAddress:'MAC address', MACVendor:'Vendor', LatencyMs:'Latency (ms)',
    ResolvedAddress:'Address', InputMac:'Input', NormalizedMac:'MAC address', OuiPrefix:'OUI', PrefixLength:'Prefix',
    SubnetMask:'Subnet mask', OperStatus:'Link', TotalInErrors:'In errors', TotalOutErrors:'Out errors',
    TotalInDiscards:'In discards', TotalOutDiscards:'Out discards', InBps:'Inbound', OutBps:'Outbound',
    InRate:'Inbound', OutRate:'Outbound', SpeedMbps:'Speed (Mbps)', InAvgBps:'Average in', OutAvgBps:'Average out',
    InLossPct:'In loss (%)', OutLossPct:'Out loss (%)', RttMsAvg:'RTT (ms)', PayloadSize:'Payload (bytes)'
};
const emptyMessages = {
    bandwidth:'Start a bandwidth test to see live readings.',
    monitor:'Start monitoring to see interface traffic and errors.',
    scan:'Discovered hosts appear here as they reply.',
    interfaces:'Read a device to see its interfaces and counters.',
    tcp:'Run a port test to see reachability and connection times.',
    cidr:'Enter an IPv4 prefix to see its subnet mask.',
    vendor:'Enter MAC addresses to look up their vendors.',
    stimulus:'Send packets to see the broadcast summary.'
};
Object.assign(labels, {
    InPeakBps:'Peak in', OutPeakBps:'Peak out', RttMsMin:'Min RTT (ms)', RttMsMax:'Max RTT (ms)',
    InJitterMs:'In jitter (ms)', OutJitterMs:'Out jitter (ms)', InLayer:'In layer', OutLayer:'Out layer',
    StreamState:'Stream state', InPackets:'In packets', OutPackets:'Out packets', InLost:'In lost', OutLost:'Out lost',
    RemoteSentBytes:'Peer sent (bytes)', RemoteReceivedBytes:'Peer received (bytes)'
});
const rates = new Set(['InBps','OutBps','InAvgBps','OutAvgBps','InPeakBps','OutPeakBps']);
function rate(value) {
    if (value == null) return '—';
    let i = 0, n = Number(value);
    while (n >= 1000 && i < 4) { n /= 1000; i++; }
    return Number(n.toFixed(2)) + ' ' + ['bps','Kbps','Mbps','Gbps','Tbps'][i];
}
function printable(key, value) {
    if (value == null || value === '') return '—';
    if (rates.has(key)) return rate(value);
    if (key === 'Reachable') return value ? 'Open' : 'Unreachable';
    if (key === 'OperStatus' && typeof value === 'number') return ['','Up','Down','Testing','Unknown','Dormant','Not present','Lower layer down'][value] || value;
    return typeof value === 'number' ? value.toLocaleString(undefined, {maximumFractionDigits:3}) : String(value);
}
let catalog, tool, online = false, runs = {}, pending = false;
let monitorTabs = [], selectedMonitor = sessionStorage.getItem('network-tools.monitor');
const activeSlot = () => tool.id === 'monitor' ? selectedMonitor : tool.id;
const monitorPath = slot => slot && slot !== 'monitor' ? 'monitor/' + slot : 'monitor';
const forms = new Map();
const rowFilters = new Map();
const running = run => run && ['Running','Stopping'].includes(run.status);
function renderNav() {
    const nav = byId('nav');
    nav.replaceChildren();
    for (const group of new Set(catalog.tools.map(t => t.group))) {
        nav.append(el('h2',group));
        for (const t of catalog.tools.filter(t => t.group === group)) {
            const link = el('a',t.title);
            link.href = '#' + t.id;
            if (t === tool) link.setAttribute('aria-current','page');
            if (t.id === 'monitor' ? monitorTabs.some(id => running(runs[id])) : running(runs[t.id])) {
                link.dataset.running = '';
                link.setAttribute('aria-label',t.title + ', running');
            }
            nav.append(link);
        }
    }
}
function fieldDef(t,key) { return t.overrides?.[key] || catalog.fields[key]; }
function buildForm(t,slot) {
    const form = el('form');
    form.id = 'settings';
    const advanced = el('details');
    advanced.append(el('summary','More options'));
    const snmp = ['interfaces','monitor'].includes(t.id);
    for (const [index,key] of t.fields.entries()) {
        const f = fieldDef(t,key);
        const label = el('label',undefined,f.type === 'switch' ? 'check' : 'field');
        const input = el(f.type === 'select' ? 'select' : 'input');
        input.name = key;
        if (f.type === 'select') {
            input.append(new Option(key === 'Interop' ? 'Network Tools' : 'Default',''));
            for (const v of f.options) input.append(new Option(v,v));
        } else {
            input.type = {switch:'checkbox',number:'number',password:'password'}[f.type] || 'text';
            if (f.type === 'password') input.autocomplete = 'off';
            for (const attr of ['min','max','step','placeholder']) if (f[attr] !== undefined) input[attr] = f[attr];
        }
        input.required = t.required.includes(key);
        const caption = el('span',f.label);
        if (f.type === 'switch') label.append(input,caption);
        else label.append(caption,input);
        if (input.type === 'number' && !input.placeholder) {
            const defaults = {Count:100,LocalPort:0,DelayMs:50,Port:t.id === 'bandwidth' ? 5301 : 161,IntervalSeconds:0.5,AverageSeconds:3,SampleSeconds:0};
            if (Object.hasOwn(defaults,key)) input.placeholder = String(defaults[key]);
        }
        const always = snmp ? ['ComputerName','Version','Community','Port','SampleSeconds','IntervalSeconds'].includes(key) :
            index < (t.advanced ?? t.fields.length);
        (always ? form : advanced).append(label);
    }
    if (advanced.children.length > 1) form.append(advanced);
    if (t.id === 'stimulus') form.append(el('p','Sends UDP broadcasts to port 9 from the selected local interface.','field-note'));
    if (t.id === 'bandwidth') {
        const note = el('p',undefined,'field-note');
        const nativeFields = ['Peer','Duration','Port','LocalAddress','Direction','Bandwidth','Streams',
            'MaxStreams','MaxPerPeer','PacketRate','PacketSize','ProbeRate','Multicast','MulticastTtl'];
        const protocol = form.elements.namedItem('Interop');
        const updateMode = () => {
            const interop = protocol.value;
            for (const key of [...nativeFields, 'InteropArgs', 'InteropUsername', 'InteropPassword']) {
                const input = form.elements.namedItem(key);
                if (key === 'InteropArgs') input.disabled = !interop;
                else if (key === 'InteropUsername' || key === 'InteropPassword') input.disabled = interop !== 'btest';
                else input.disabled = Boolean(interop);
                input.closest('label').style.display = input.disabled ? 'none' : '';
            }
            form.elements.namedItem('InteropArgs').placeholder = interop === 'btest'
                ? '-c 192.0.2.20 -r -d 10' : '-c 192.0.2.20 -R -t 10';
            note.textContent = interop === 'btest'
                ? 'Use -s to listen or -c HOST to connect. Use -t to transmit, -r to receive, or both flags.'
                : interop ? 'Use -s to listen or -c HOST to connect. Add -R to receive from the server.'
                : 'Start a bandwidth test on each endpoint and list the other endpoint as its peer.';
        };
        protocol.addEventListener('change',updateMode);
        updateMode();
        form.append(note);
    }
    const buttons = el('div',undefined,'actions');
    const start = el('button',t.action,'primary');
    start.type = 'submit';
    const stop = el('button','Stop');
    stop.type = 'button';
    stop.onclick = () => send(t,slot,'stop',{});
    buttons.append(start,stop);
    form.append(buttons);
    form.onsubmit = e => {
        e.preventDefault();
        const args = {};
        for (const key of t.fields) {
            const input = form.elements.namedItem(key), type = fieldDef(t,key).type;
            if (input.disabled) continue;
            if (type === 'switch') { if (input.checked) args[key] = true; }
            else if (key === 'InteropPassword' && form.elements.namedItem('InteropUsername').value.trim()) args[key] = input.value;
            else if (input.value.trim()) {
                if (type === 'list') args[key] = input.value.trim().split(/[\s,]+/).filter(Boolean);
                else if (type === 'number') args[key] = Number(input.value);
                else args[key] = type === 'password' ? input.value : input.value.trim();
            }
        }
        if (t.id === 'bandwidth') {
            if (args.Interop && !args.InteropArgs) {
                byId('problem').textContent = 'Enter the protocol arguments.';
                return;
            }
            if (!args.Interop && Boolean(args.Peer) === Boolean(args.Multicast)) {
                byId('problem').textContent = 'Enter peers or a multicast group.';
                return;
            }
        }
        send(t,slot,'start',args);
    };
    return form;
}
async function send(t,slot,action,args) {
    pending = true;
    controls();
    try {
        const response = await fetch('/tools/' + (t.id === 'monitor' ? monitorPath(slot) : t.id) + '/' + action, {
            method:'POST',headers:{'Content-Type':'application/json','X-Network-Tools':'1'},body:JSON.stringify(args)
        });
        if (!response.ok) throw Error(await response.text() || 'Request failed (' + response.status + ')');
        if (t === tool && activeSlot() === slot) byId('problem').textContent = '';
        if (action === 'add') return (await response.json()).slot;
    } catch (e) {
        if (t === tool) byId('problem').textContent = e.message;
    } finally { pending = false; controls(); }
}
function controls() {
    if (!tool) return;
    const [start,stop] = byId('settings').querySelectorAll('button');
    const run = runs[activeSlot()];
    start.disabled = !online || (tool.id === 'monitor' && !monitorTabs.includes(activeSlot())) || pending || Boolean(running(run));
    stop.hidden = !running(run);
    stop.disabled = !online || pending || run?.status === 'Stopping';
    byId('state').textContent = run?.status || 'Idle';
    renderMonitorTabs();
}
function openTool() {
    tool = catalog.tools.find(t => '#' + t.id === location.hash) || catalog.tools[0];
    showForm();
    renderMonitorTabs();
    byId('title').textContent = tool.title;
    document.title = tool.title + ' · Network Tools';
    byId('command').textContent = tool.command;
    byId('result-title').textContent = ({monitor:'Interface traffic',bandwidth:'Bandwidth test results',scan:'Discovered hosts',tcp:'Port results'})[tool.id] || 'Results';
    renderNav(); render(); controls();
}
function showForm() {
    const slot = tool.id === 'monitor' && !monitorTabs.includes(selectedMonitor) ? null : activeSlot();
    if (!forms.has(slot)) {
        const form = buildForm(tool,slot);
        if (tool.id === 'monitor') {
            for (const [key,value] of Object.entries(runs[slot]?.settings || {})) {
                form.elements.namedItem(key).value = Array.isArray(value) ? value.join(', ') : value;
            }
        }
        forms.set(slot,form);
    }
    byId('settings').replaceWith(forms.get(slot));
}
function selectMonitor(slot) {
    selectedMonitor = slot;
    sessionStorage.setItem('network-tools.monitor',slot);
    if (tool.id === 'monitor') {
        byId('results').replaceChildren();
        showForm(); renderMonitorTabs(); render(); controls();
    }
}
function renderMonitorTabs() {
    const strip = byId('monitor-tabs');
    strip.hidden = tool.id !== 'monitor';
    if (strip.hidden) return;
    const names = monitorTabs.map((slot,i) => runs[slot]?.settings?.ComputerName || 'Monitor ' + (i + 1));
    const signature = JSON.stringify([monitorTabs,names,selectedMonitor,online,pending]);
    if (strip.dataset.layout === signature) return;
    strip.dataset.layout = signature;
    strip.replaceChildren();
    for (const [i,slot] of monitorTabs.entries()) {
        const group = el('div',undefined,'monitor-tab');
        const pick = el('button',names[i]);
        pick.setAttribute('aria-pressed',String(slot === selectedMonitor));
        pick.onclick = () => selectMonitor(slot);
        const close = el('button','×','tab-close');
        close.setAttribute('aria-label','Close ' + names[i]);
        close.title = 'Close ' + names[i];
        close.disabled = !online || pending;
        close.onclick = () => send(tool,slot,'close',{});
        group.append(pick,close);
        strip.append(group);
    }
    const add = el('button','+','tab-add');
    add.title = 'Add monitor';
    add.setAttribute('aria-label','Add monitor');
    add.disabled = !online || pending;
    add.onclick = async () => {
        const slot = await send(tool,'monitor','add',{});
        if (slot) {
            if (!monitorTabs.includes(slot)) monitorTabs.push(slot);
            selectMonitor(slot);
        }
    };
    strip.append(add);
}
function downloadTable(columns,rows,file) {
    const cell = value => {
        if (value == null) return '';
        let text = String(value);
        if (typeof value === 'string' && /^[\s]*[=+@-]|^[\t\r\n]/.test(text)) text = "'" + text;
        return '"' + text.replaceAll('"','""') + '"';
    };
    const lines = [columns,...rows.map(row => columns.map(key => row[key]))];
    const csv = lines.map(line => line.map(cell).join(',')).join('\r\n') + '\r\n';
    const url = URL.createObjectURL(new Blob(['\uFEFF',csv],{type:'text/csv;charset=utf-8'}));
    const a = document.createElement('a');
    a.href = url; a.download = file + '.csv'; a.click();
    setTimeout(() => URL.revokeObjectURL(url),1000);
}
function table(columns,rows,file = tool.id) {
    const container = el('div',undefined,'scroll');
    const grid = el('table'), head = grid.createTHead().insertRow();
    for (const key of columns) head.append(el('th',labels[key] || key));
    const body = grid.createTBody();
    for (const item of rows) {
        const tr = body.insertRow();
        for (const key of columns) tr.insertCell().textContent = printable(key,item[key]);
    }
    container.append(grid);
    const section = el('div',undefined,'table-result');
    const button = el('button','Download table CSV');
    button.type = 'button';
    button.onclick = () => downloadTable(columns,rows,file);
    section.append(button,container);
    return section;
}
function tiles(items) {
    const strip = el('div',undefined,'tiles');
    for (const [name,val] of items) {
        const tile = el('div',undefined,'tile');
        tile.append(el('span',name),el('strong',val));
        strip.append(tile);
    }
    return strip;
}
function link(text,url,download) {
    const a = el('a',text);
    a.href = url;
    if (download) a.download = download;
    else { a.target = '_blank'; a.rel = 'noopener'; }
    return a;
}
function bandwidthReadings(snap,active) {
    const section = el('section',undefined,'live-bandwidth');
    const peers = snap.Rows.filter(r => r.Kind !== 'Total');
    const count = peers.filter(r => r.Status === 'Up').length;
    const elapsed = Math.floor(snap.Elapsed);
    const clock = [Math.floor(elapsed / 3600),Math.floor(elapsed / 60) % 60,elapsed % 60].map(n => String(n).padStart(2,'0')).join(':');
    const meta = el('div',undefined,'reading-meta');
    meta.append(el('span',snap.Mode + ' · ' + snap.Listen),el('span',count + '/' + peers.length + ' up · ' + clock));
    section.append(meta);
    const rows = peers.length === 1 && peers[0].Kind === 'Peer' ? peers :
        [...snap.Rows.filter(r => r.Kind === 'Total'),...peers];
    for (const r of rows) {
        const card = el('article',undefined,'flow');
        const heading = el('div',undefined,'flow-heading');
        heading.append(el('h3',r.Peer),el('span',[r.Status,r.Layer].filter(Boolean).join(' · ')));
        card.append(heading);
        if (r.TcpStatus) card.append(el('p',r.TcpStatus,'flow-event'));
        if (r.Status === 'Up') {
            const numbers = el('div',undefined,'flow-rates');
            for (const [direction,bps] of [['Inbound',r.InBps],['Outbound',r.OutBps]]) {
                const value = el('div');
                value.append(el('span',direction),el('strong',rate(bps)));
                numbers.append(value);
            }
            const track = el('div',undefined,'ratio-track');
            track.setAttribute('role','img');
            const sum = r.InBps + r.OutBps;
            if (r.InBps != null && r.OutBps != null && sum > 0) {
                const share = 100 * r.InBps / sum;
                track.classList.add('has-traffic');
                const inbound = el('div',undefined,'ratio-in');
                inbound.style.width = share + '%';
                track.append(inbound);
                track.title = 'Inbound ' + share.toFixed(1) + '% · Outbound ' + (100-share).toFixed(1) + '%';
            } else { track.title = sum === 0 ? 'No traffic' : 'Traffic split unavailable'; }
            track.setAttribute('aria-label',track.title);
            card.append(numbers,track);
            const details = el('dl',undefined,'flow-metrics');
            for (const [label,key,unit] of [['In loss','InLossPct','%'],['Out loss','OutLossPct','%'],['RTT','RttMsAvg',' ms'],
                ['In jitter','InJitterMs',' ms'],['Out jitter','OutJitterMs',' ms'],['Streams','Streams',''],['State','StreamState','']]) {
                const metric = el('div');
                metric.append(el('dt',label),el('dd',printable(key,r[key]) + (r[key] == null ? '' : unit)));
                details.append(metric);
            }
            card.append(details);
        }
        section.append(card);
    }
    if (snap.Events?.length) section.append(el('p',snap.Events.at(-1),'flow-event'));
    byId('updated').textContent = (active ? 'Updated ' : 'Last reading ') + new Date(snap.Time).toLocaleTimeString();
    return section;
}
function render() {
    const box = byId('results'), run = runs[activeSlot()];
    const oldImg = box.querySelector('img');
    const previousScroll = box.querySelector('.scroll')?.scrollTop || 0;
    const nodes = [];
    byId('updated').textContent = '';
    byId('problem').textContent = run?.monitor?.Error || run?.live?.Error || run?.message || '';
    if (run?.monitor) {
        const snap = run.monitor, rows = snap.Rows || [];
        byId('updated').textContent = new Date(snap.Time).toLocaleTimeString();
        const stats = [['Device',snap.Device || snap.Address],['Ports up',rows.filter(r => Number(r.OperStatus) === 1).length + ' / ' + rows.length],['Poll time',snap.PollMs + ' ms']];
        if (snap.CpuLoads?.length) stats.push(['CPU',Math.round(snap.CpuLoads.reduce((a,b) => a + b,0) / snap.CpuLoads.length) + '%']);
        if (snap.MemoryTotal && snap.MemoryUsed != null) stats.push(['Memory',Math.round(100 * snap.MemoryUsed / snap.MemoryTotal) + '%']);
        nodes.push(tiles(stats));
        const filter = box.querySelector('.filterbar') || el('div',undefined,'filterbar');
        const options = rowFilters.get(activeSlot()) || {onlyUp:false,sort:'Index'};
        rowFilters.set(activeSlot(),options);
        if (!filter.children.length) {
            const sort = el('select');
            for (const [name,key] of [['Interface index','Index'],['Highest inbound','InBps'],['Highest outbound','OutBps']]) sort.append(new Option(name,key));
            sort.value = options.sort;
            sort.onchange = () => { options.sort = sort.value; render(); };
            const onlyUp = el('input');
            onlyUp.type = 'checkbox';
            onlyUp.checked = options.onlyUp;
            onlyUp.onchange = () => { options.onlyUp = onlyUp.checked; render(); };
            const order = el('label','Sort by ');
            order.append(sort);
            const toggle = el('label',' Up interfaces only');
            toggle.prepend(onlyUp);
            filter.append(order,toggle);
        }
        const visible = rows.filter(r => !options.onlyUp || Number(r.OperStatus) === 1);
        visible.sort((a,b) => options.sort === 'Index' ? a.Index - b.Index : (b[options.sort] || 0) - (a[options.sort] || 0));
        nodes.push(filter,table(tool.columns,visible));
        if (snap.Events?.length) {
            const events = el('details',undefined,'details');
            events.open = Boolean(box.querySelector('details[open]'));
            events.append(el('summary','Recent events'));
            for (const event of snap.Events) events.append(el('p',event.Text));
            nodes.push(events);
        }
    } else {
        if (run?.live) nodes.push(bandwidthReadings(run.live,running(run)));
        const actions = el('div',undefined,'downloads');
        if (run?.plot) actions.append(link('Open SVG',run.plot),link('Download SVG',run.plot,'plot.svg'));
        if (run?.files?.includes('samples.csv')) {
            actions.append(link('Download recording CSV','/recordings/' + run.id + '/samples.csv','samples.csv'));
        }
        if (actions.childNodes.length) nodes.push(actions);
        if (run?.plot) {
            const img = oldImg || el('img',undefined,'recording');
            img.alt = 'Bandwidth, loss, stream count, RTT and jitter over time';
            if (img.getAttribute('src') !== run.plot) img.src = run.plot;
            nodes.push(img);
        }
        if (run?.rows?.length) {
            byId('updated').textContent = (run.rows.length + run.omitted).toLocaleString() + ' results';
            if (tool.id === 'cidr') {
                const row = run.rows[0];
                nodes.push(tiles(tool.columns.map(c => [labels[c] || c, printable(c,row[c])])));
            } else {
                if (tool.id === 'tcp') nodes.push(tiles([['Open',run.rows.filter(r => r.Reachable).length],['Unreachable',run.rows.filter(r => !r.Reachable).length]]));
                if (tool.id === 'bandwidth') nodes.push(el('h3','Run summary','subheading'));
                const columns = tool.id === 'bandwidth'
                    ? tool.columns.filter(key => !key.startsWith('Remote') || run.rows.some(row => row[key] != null))
                    : tool.columns;
                nodes.push(table(columns,run.rows));
            }
        }
        if (run?.omitted) nodes.push(el('p','Showing the latest ' + run.rows.length + ' rows.','details'));
    }
    if (!nodes.length) {
        const text = run?.status === 'Completed' ? 'Completed with no results.' : run?.status === 'Failed' ? 'Run failed.' :
            run?.status === 'Stopped' ? 'Run stopped.' : running(run) ? 'Waiting for results…' : emptyMessages[tool.id];
        nodes.push(el('div',text,'empty'));
    }
    box.replaceChildren(...nodes);
    if (box.querySelector('.scroll')) box.querySelector('.scroll').scrollTop = previousScroll;
}
async function init() {
    const response = await fetch('/tools.json');
    if (!response.ok) throw Error('Could not load tool definitions.');
    catalog = await response.json();
    openTool();
    window.addEventListener('hashchange',openTool);
    const events = new EventSource('/events');
    events.onopen = () => {
        online = true;
        byId('connection').textContent = 'Connected';
        byId('connection').className = 'live';
        controls();
    };
    events.onerror = () => {
        online = false;
        byId('connection').textContent = 'Reconnecting…';
        byId('connection').className = '';
        controls();
    };
    events.onmessage = e => {
        const change = JSON.parse(e.data);
        if (change.reset) runs = {};
        for (const run of change.runs) runs[run.slot || run.tool] = run;
        for (const slot of monitorTabs.filter(id => !change.monitors.includes(id))) {
            delete runs[slot]; forms.delete(slot); rowFilters.delete(slot);
        }
        monitorTabs = change.monitors;
        if (!monitorTabs.includes(selectedMonitor)) selectMonitor(monitorTabs[0]);
        else if (change.reset && tool.id === 'monitor') showForm();
        renderNav(); renderMonitorTabs();
        if (change.reset || change.runs.some(r => r.slot === activeSlot())) render();
        controls();
    };
}
init().catch(e => { byId('problem').textContent = e.message; });
