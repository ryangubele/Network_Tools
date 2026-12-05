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
    InLossPct:'In loss (%)', OutLossPct:'Out loss (%)', RttMsAvg:'RTT (ms)', PayloadSize:'Payload (bytes)',
    AddressFamily:'Family', LocalAddress:'Local address', LocalPort:'Local port', RemoteAddress:'Remote address',
    RemotePort:'Remote port', ProcessId:'PID', ProcessName:'Process'
};
const emptyMessages = {
    bandwidth:'Start a bandwidth test to see live readings.',
    monitor:'Start monitoring to see interface traffic and errors.',
    dns:'Enter a name to compare DNS replies.',
    dhcp:'Start a client to see DHCP packets and options.',
    scan:'Discovered hosts appear here as they reply.',
    interfaces:'Read a device to see its interfaces and counters.',
    sockets:'Refresh sockets to read the local socket table.',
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
    if (['LocalPort','RemotePort','ProcessId'].includes(key)) return String(value);
    if (key === 'Reachable') return value ? 'Open' : 'Unreachable';
    if (key === 'OperStatus' && typeof value === 'number') return ['','Up','Down','Testing','Unknown','Dormant','Not present','Lower layer down'][value] || value;
    return typeof value === 'number' ? value.toLocaleString(undefined, {maximumFractionDigits:3}) : String(value);
}
let catalog, tool, online = false, runs = {}, pending = false;
let elevating = false;
const randomId = () => crypto.randomUUID().replaceAll('-','');
const dhcpOwner = randomId();
const tabs = {monitor:[], dns:[], dhcp:['h-' + randomId()]};
const selected = {monitor:sessionStorage.getItem('network-tools.monitor'), dns:sessionStorage.getItem('network-tools.dns'), dhcp:tabs.dhcp[0]};
const activeSlot = () => Object.hasOwn(tabs,tool.id) ? selected[tool.id] : tool.id;
const forms = new Map();
const rowFilters = new Map();
const running = run => run && ['Running','Stopping'].includes(run.status);
const dhcpLocked = () => tool.id === 'dhcp' && !catalog.dhcpAccess.available;
function renderNav() {
    const nav = byId('nav');
    nav.replaceChildren();
    for (const group of new Set(catalog.tools.map(t => t.group))) {
        nav.append(el('h2',group));
        for (const t of catalog.tools.filter(t => t.group === group)) {
            const link = el('a',t.title);
            link.href = '#' + t.id;
            if (t === tool) link.setAttribute('aria-current','page');
            if (tabs[t.id] ? tabs[t.id].some(id => running(runs[id])) : running(runs[t.id])) {
                link.dataset.running = '';
                link.setAttribute('aria-label',t.title + ', running');
            }
            nav.append(link);
        }
    }
}
function fieldDef(t,key) { return t.overrides?.[key] || catalog.fields[key]; }
function renderToolHint(form) {
    const hint = byId('tool-hint');
    hint.textContent = form.dataset.hint;
    hint.hidden = !hint.textContent;
}
function buildForm(t,slot) {
    const form = el('form');
    form.id = 'settings';
    const setHint = text => {
        form.dataset.hint = text;
        if (form.isConnected) renderToolHint(form);
    };
    setHint(t.hint ?? '');
    const advanced = el('details');
    advanced.append(el('summary','More options'));
    const snmp = ['interfaces','monitor'].includes(t.id);
    for (const [index,key] of t.fields.entries()) {
        const f = fieldDef(t,key);
        const label = el('label',undefined,f.type === 'switch' ? 'check' : 'field');
        const input = el(f.type === 'select' ? 'select' : 'input');
        input.name = key;
        if (f.type === 'select') {
            input.append(new Option(f.defaultLabel || (key === 'Interop' ? 'Network Tools' : 'Default'),''));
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
        if (f.disabled) {
            input.disabled = true;
            label.classList.add('unavailable');
        }
        if (input.type === 'number' && !input.placeholder) {
            const defaults = {Count:100,LocalPort:0,DelayMs:50,Port:t.id === 'bandwidth' ? 5301 : 161,IntervalSeconds:0.5,AverageSeconds:3,SampleSeconds:0};
            if (Object.hasOwn(defaults,key)) input.placeholder = String(defaults[key]);
        }
        const always = snmp ? ['ComputerName','Version','Community','Port','SampleSeconds','IntervalSeconds'].includes(key) :
            index < (t.advanced ?? t.fields.length);
        const section = always ? form : advanced;
        section.append(label);
        if (f.disabledReason) {
            const hint = el('p',f.disabledReason,'field-note field-hint');
            hint.id = `${slot || t.id}-${key}-hint`;
            input.setAttribute('aria-describedby',hint.id);
            section.append(hint);
        }
    }
    if (advanced.children.length > 1) form.append(advanced);
    if (t.id === 'dhcp' && !fieldDef(t,'UseNpcap').disabled) {
        const {InterfaceName,UseNpcap} = form.elements;
        const access = catalog.dhcpAccess;
        const label = UseNpcap.closest('label');
        const hint = el('p',undefined,'field-note field-hint');
        hint.id = `${slot || t.id}-UseNpcap-hint`;
        UseNpcap.setAttribute('aria-describedby',hint.id);
        label.after(hint);
        const updateNpcap = () => {
            const adapter = InterfaceName.value || access.automaticAdapter;
            const reason = !Object.hasOwn(access,'automaticAdapter') ? 'Restart the web UI to load adapter selection.' :
                !adapter ? 'Select a local adapter to use Npcap.' : '';
            UseNpcap.disabled = Boolean(reason);
            if (UseNpcap.disabled) UseNpcap.checked = false;
            label.classList.toggle('unavailable',UseNpcap.disabled);
            hint.textContent = reason;
            hint.hidden = !reason;
        };
        form.addEventListener('change',updateNpcap);
        updateNpcap();
    }
    if (t.id === 'bandwidth') {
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
            setHint(interop === 'btest'
                ? 'Use -s to listen or -c HOST to connect. Use -t to transmit, -r to receive, or both flags.'
                : interop ? 'Use -s to listen or -c HOST to connect. Add -R to receive from the server.'
                : 'Start a bandwidth test on each endpoint and list the other endpoint as its peer.');
        };
        protocol.addEventListener('change',updateMode);
        updateMode();
    }
    if (t.id === 'dns') {
        const fields = form.elements;
        const update = () => {
            const type = fields.Type.value;
            fields.Selector.closest('label').hidden = type !== 'DKIM';
            fields.Selector.required = type === 'DKIM';
            fields.Service.closest('label').hidden = type !== 'SRV';
            fields.Protocol.closest('label').hidden = type !== 'SRV';
            const custom = Boolean(fields.Server.value.trim());
            fields.LocalOnly.disabled = fields.Trace.checked || custom;
            fields.Trace.disabled = fields.LocalOnly.checked || custom;
            fields.Server.disabled = fields.LocalOnly.checked || fields.Trace.checked;
            setHint(fields.Trace.checked ? 'Starts at the public root servers and follows delegations.' :
                fields.LocalOnly.checked ? 'Sends queries only to your configured DNS servers.' : custom ?
                    'Sends queries to the listed resolvers.' : 'Sends queries to your configured DNS servers, Cloudflare, Google, and Quad9.');
        };
        form.addEventListener('input',update);
        form.addEventListener('change',update);
        update();
    }
    if (t.id === 'sockets') {
        const {Protocol,State} = form.elements;
        const updateState = () => { State.disabled = Protocol.value === 'UDP'; };
        Protocol.addEventListener('change',updateState);
        updateState();
    }
    const buttons = el('div',undefined,'actions');
    const start = el('button',t.action,'primary');
    start.type = 'submit';
    const stop = el('button',({dns:'Stop refresh',dhcp:'Stop and release'})[t.id] || 'Stop');
    stop.type = 'button';
    stop.onclick = () => send(t,slot,'stop',{});
    buttons.append(start,stop);
    form.append(buttons);
    form.onsubmit = e => {
        e.preventDefault();
        if (t.id === 'dhcp' && !catalog.dhcpAccess.available) return;
        const args = {};
        for (const key of t.fields) {
            const input = form.elements.namedItem(key), type = fieldDef(t,key).type;
            if (input.disabled || input.closest('label').hidden) continue;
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
        const path = slot && slot !== t.id ? t.id + '/' + slot : t.id;
        const response = await fetch('/tools/' + path + '/' + action,toolRequest(t.id,args));
        if (!response.ok) throw Error(await response.text() || 'Request failed (' + response.status + ')');
        if (t === tool && activeSlot() === slot) byId('problem').textContent = '';
        if (action === 'add') return (await response.json()).slot;
        return true;
    } catch (e) {
        if (t === tool && (activeSlot() === slot || action === 'add')) byId('problem').textContent = e.message;
    } finally { pending = false; controls(); }
}
function toolRequest(id,args) {
    const headers = {'Content-Type':'application/json','X-Network-Tools':'1'};
    if (id === 'dhcp') headers['X-Network-Tools-Owner'] = dhcpOwner;
    return {method:'POST',headers,body:JSON.stringify(args)};
}
function controls() {
    if (!tool) return;
    const [start,stop] = byId('settings').querySelectorAll('button');
    const run = runs[activeSlot()];
    const locked = dhcpLocked();
    start.disabled = locked || !online || (tabs[tool.id] && !tabs[tool.id].includes(activeSlot())) || pending || Boolean(running(run));
    stop.hidden = !running(run);
    stop.disabled = !online || pending || run?.status === 'Stopping';
    byId('state').textContent = locked ? 'Locked' : (tool.id === 'dns' && run?.status === 'Running' ? 'Watching' : run?.status) || 'Idle';
    byId('tool-content').inert = locked;
    byId('dhcp-access').hidden = !locked;
    byId('dhcp-elevate').disabled = !online || elevating;
    renderTabs();
}
async function elevateDhcp() {
    elevating = true;
    controls();
    const status = byId('dhcp-elevation-status');
    status.textContent = 'Waiting for Windows approval…';
    try {
        const response = await fetch('/tools/dhcp/elevate',toolRequest('dhcp',{}));
        if (!response.ok) throw Error(response.statusText || 'Could not open the web UI as administrator.');
        status.textContent = 'Windows started a separate web UI.';
    } catch (error) {
        status.textContent = error.message;
    } finally {
        elevating = false;
        controls();
    }
}
function openTool() {
    tool = catalog.tools.find(t => '#' + t.id === location.hash) || catalog.tools[0];
    showForm();
    renderTabs();
    byId('title').textContent = tool.title;
    document.title = tool.title + ' · Network Tools';
    byId('command').textContent = tool.command;
    byId('result-title').textContent = ({dns:'Resolver replies',dhcp:'DHCP packets',monitor:'Interface traffic',bandwidth:'Bandwidth test results',scan:'Discovered hosts',tcp:'Port results'})[tool.id] || 'Results';
    renderNav(); render(); controls();
}
function showForm() {
    const slot = tabs[tool.id] && !tabs[tool.id].includes(activeSlot()) ? null : activeSlot();
    const key = slot || tool.id + '-loading';
    if (!forms.has(key)) {
        const form = buildForm(tool,slot);
        for (const [name,value] of Object.entries(runs[slot]?.settings || {})) {
            const input = form.elements.namedItem(name);
            if (input.type === 'checkbox') input.checked = value;
            else input.value = Array.isArray(value) ? value.join(', ') : value;
        }
        form.dispatchEvent(new Event('change'));
        forms.set(key,form);
    }
    const form = forms.get(key);
    byId('settings').replaceWith(form);
    renderToolHint(form);
}
function selectTab(id,slot) {
    selected[id] = slot;
    if (id !== 'dhcp') sessionStorage.setItem('network-tools.' + id,slot);
    if (tool.id === id) {
        byId('results').replaceChildren();
        showForm(); render(); controls();
    }
}
function renderTabs() {
    const strip = byId('tool-tabs'), t = tool, list = tabs[t.id];
    strip.hidden = !list;
    if (strip.hidden) return;
    const noun = {monitor:'monitor',dns:'DNS query',dhcp:'DHCP client'}[t.id];
    strip.setAttribute('aria-label',noun + ' tabs');
    const names = list.map((slot,i) => {
        const config = runs[slot]?.settings;
        if (t.id === 'dhcp') return config?.InterfaceName || 'Client ' + (i + 1);
        return t.id === 'dns' ? (config?.Name ? [config.Name,config.Type].filter(Boolean).join(' · ') : 'Query ' + (i + 1)) :
            config?.ComputerName || 'Monitor ' + (i + 1);
    });
    const signature = JSON.stringify([t.id,list,names,selected[t.id],online,pending]);
    if (strip.dataset.layout === signature) return;
    strip.dataset.layout = signature;
    strip.replaceChildren();
    for (const [i,slot] of list.entries()) {
        const group = el('div',undefined,'tool-tab');
        const pick = el('button',names[i]);
        pick.title = names[i];
        pick.setAttribute('aria-pressed',String(slot === selected[t.id]));
        pick.onclick = () => selectTab(t.id,slot);
        const close = el('button','×','tab-close');
        close.setAttribute('aria-label','Close ' + names[i]);
        close.title = 'Close ' + names[i];
        close.disabled = !online || pending;
        close.onclick = async () => {
            if (!await send(t,slot,'close',{}) || t.id !== 'dhcp') return;
            list.splice(list.indexOf(slot),1);
            delete runs[slot]; forms.delete(slot);
            if (!list.length) list.push('h-' + randomId());
            if (selected.dhcp === slot) selectTab('dhcp',list[Math.min(i,list.length - 1)]);
            renderTabs(); renderNav();
        };
        group.append(pick,close);
        strip.append(group);
    }
    const add = el('button','+','tab-add');
    add.title = 'Add ' + noun;
    add.setAttribute('aria-label','Add ' + noun);
    add.disabled = !online || pending || list.length >= 9;
    add.onclick = async () => {
        const slot = t.id === 'dhcp' ? 'h-' + randomId() : await send(t,t.id,'add',{});
        if (slot) {
            if (!tabs[t.id].includes(slot)) tabs[t.id].push(slot);
            selectTab(t.id,slot);
        }
    };
    strip.append(add);
}
const dhcpDate = new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'medium'});
function formatDhcpLease(value) {
    if (value === 'Infinite') return 'Infinite';
    const match = /^(\d+) s$/.exec(value || '');
    if (!match) return '';
    let seconds = Number(match[1]);
    const units = [];
    for (const [label,size] of [['day',86400],['hour',3600],['minute',60],['second',1]]) {
        const count = Math.floor(seconds / size);
        if (count) units.push(count.toLocaleString() + ' ' + label + (count === 1 ? '' : 's'));
        seconds %= size;
    }
    return units.join(', ') || '0 seconds';
}
function dhcpReadings(run,box) {
    const section = el('section',undefined,'dhcp-packets');
    const expanded = new Map(Array.from(box.querySelectorAll('details[data-packet]'), item => [item.dataset.packet,item.open]));
    for (const [index,packet] of run.rows.entries()) {
        const entry = el('details',undefined,'dhcp-packet');
        entry.dataset.packet = run.omitted + index;
        entry.open = expanded.get(entry.dataset.packet) ?? (packet.Message === 'DHCPOFFER');
        const summary = el('summary');
        const time = dhcpDate.format(new Date(packet.Time));
        summary.append(el('span',time + ' · ' + packet.Direction),el('strong',packet.Message));
        if (packet.Address && packet.Address !== '0.0.0.0') summary.append(el('span',packet.Address));
        if (['DHCPOFFER','DHCPACK'].includes(packet.Message)) {
            const lease = formatDhcpLease(packet.Options.find(option => option.Code === 51)?.Value);
            if (lease) summary.append(el('span',(packet.Message === 'DHCPOFFER' ? 'Offered lease ' : 'Lease ') + lease));
        }
        entry.append(summary);
        if (packet.TransactionId) {
            entry.append(el('p',packet.Source + ' → ' + packet.Destination + ' · ' + packet.Phase + ' · XID ' + packet.TransactionId + ' · DHCP MAC ' + packet.ClientMac,'dhcp-meta'));
        }
        if (packet.EthernetSourceMac) {
            entry.append(el('p','Ethernet ' + packet.EthernetSourceMac + ' → ' + packet.EthernetDestinationMac,'dhcp-meta'));
        }
        if (packet.ExpiresAt) {
            const at = key => dhcpDate.format(new Date(packet[key]));
            entry.append(el('p','Renew ' + at('RenewAt') + ' · Rebind ' + at('RebindAt') + ' · Expires ' + at('ExpiresAt'),'dhcp-meta'));
        }
        if (packet.Detail) entry.append(el('p',packet.Detail,'dhcp-meta'));
        if (packet.Options.length) {
            const scroller = el('div',undefined,'scroll');
            const list = el('table'), header = list.createTHead().insertRow();
            for (const title of ['Code','Option','Value']) header.append(el('th',title));
            const body = list.createTBody();
            for (const option of packet.Options) {
                const row = body.insertRow();
                row.insertCell().textContent = option.Code;
                row.insertCell().textContent = option.Name;
                const value = row.insertCell();
                value.textContent = option.Value;
                if (option.Hex !== option.Value) value.title = option.Hex;
            }
            scroller.append(list);
            entry.append(scroller);
        }
        section.prepend(entry);
    }
    return section;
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
function updateDnsClock() {
    const now = Date.now();
    for (const ttl of byId('results').querySelectorAll('.dns-ttl')) {
        const remaining = (Number(ttl.dataset.expiresAt) - now) / 1000;
        const expired = remaining <= 0;
        const seconds = expired ? Math.min(-1, Math.floor(remaining)) : Math.ceil(remaining);
        const text = '(' + seconds + 's)';
        if (ttl.textContent !== text) ttl.textContent = text;
        ttl.toggleAttribute('data-expired',expired);
    }
    const clock = byId('dns-clock');
    if (!clock) return;
    if (!online) { clock.textContent = 'Waiting for server…'; return; }
    const seconds = Math.ceil((Date.parse(clock.dateTime) - now) / 1000);
    if (seconds <= 0) clock.textContent = 'Refreshing all sources…';
    else if (seconds >= 3600) clock.textContent = 'Refresh in ' + Math.ceil(seconds / 3600) + ' h';
    else if (seconds >= 60) clock.textContent = 'Refresh in ' + Math.floor(seconds / 60) + 'm ' + (seconds % 60) + 's';
    else clock.textContent = 'Refresh in ' + seconds + 's';
}
function dnsTtl(received,expiresAt) {
    const ttl = el('span',undefined,'dns-ttl');
    ttl.dataset.expiresAt = expiresAt;
    const value = el('span');
    value.append(received + 's ',ttl);
    return value;
}
const dnsDataOrder = new Intl.Collator('en',{sensitivity:'base'});
function compareDnsData(a,b) {
    const left = a.Exchange || a.Data, right = b.Exchange || b.Data;
    return (a.Preference ?? -1) - (b.Preference ?? -1) ||
        dnsDataOrder.compare(left,right) || (left < right ? -1 : Number(left > right)) ||
        dnsDataOrder.compare(a.Name,b.Name) || dnsDataOrder.compare(a.Type,b.Type);
}
function dnsRecords(records,receivedAt) {
    const mx = records.every(r => r.Type === 'MX' && r.Preference != null);
    const table = el('table',undefined,mx ? 'dns-records dns-mx-records' : 'dns-records'), head = table.createTHead().insertRow();
    const labels = mx ? ['Name','TTL','Priority','Mail server'] : ['Name','TTL','Type','Data'];
    for (const label of labels) head.append(el('th',label));
    const body = table.createTBody();
    for (const r of [...records].sort(compareDnsData)) {
        const row = body.insertRow();
        row.insertCell().textContent = r.Name;
        row.insertCell().append(dnsTtl(r.Ttl,r.ExpiresAt ? Date.parse(r.ExpiresAt) : receivedAt + r.Ttl * 1000));
        row.insertCell().textContent = mx ? r.Preference : r.Type;
        const data = row.insertCell();
        data.textContent = r.Exchange || r.Data;
        if (!mx && r.Preference != null) data.append(el('span','Priority ' + r.Preference,'dns-record-note'));
        if (r.Different) {
            row.className = 'dns-different';
            data.append(el('span','Missing from another reply','dns-tag'));
        }
    }
    return table;
}
const dnsFlagHints = {
    qr:'This packet is a DNS reply.',
    aa:'The server answered authoritatively.',
    rd:'The query requested recursion.',
    ra:'The server offers recursion.',
    ad:'The resolver reports DNSSEC validation.',
    cd:'The query asked to skip DNSSEC checks.'
};
function dnsReply(r,snap,previous,key,groupedTxt = false) {
    const source = el('article',undefined,'dns-source');
    const heading = el('div',undefined,'dns-source-head');
    const receivedAt = Date.parse(r.ReceivedAt);
    const stats = el('span',[r.Status,r.Transport,r.LatencyMs == null ? null : r.LatencyMs + ' ms'].filter(Boolean).join(' · '));
    if (r.ExpiresAt) stats.append(' · TTL ',dnsTtl(r.Ttl,Date.parse(r.ExpiresAt)));
    if (snap.Dnssec && !r.Error && r.Resolver !== 'Root trace') stats.append(r.AuthenticatedData ? ' · AD set' : ' · AD clear');
    heading.append(el('h3',r.Resolver),stats);
    source.append(heading);
    if (r.Server) {
        const endpoint = el('div',r.Server,'dns-endpoint');
        if (r.Flags) {
            endpoint.append(' ·');
            for (const name of r.Flags.split(' ')) {
                const flag = el('abbr',name,'dns-flag');
                if (Object.hasOwn(dnsFlagHints,name)) flag.title = dnsFlagHints[name];
                endpoint.append(' ',flag);
            }
        }
        source.append(endpoint);
    }
    if (r.Error) source.append(el('p',r.Error,'dns-error'));
    if (r.Trace.length) {
        const hops = el('ol',undefined,'dns-trace');
        for (const step of r.Trace) {
            const hop = el('li');
            hop.append(el('strong',step.Status),el('span',step.Server + ' · ' + step.Name + ' ' + step.Type),
                el('small',step.Detail || step.Transport));
            hops.append(hop);
        }
        source.append(hops);
    }
    const answers = groupedTxt ? r.Answer.filter(a => a.Type !== 'TXT') : r.Answer;
    if (answers.length) source.append(dnsRecords(answers,receivedAt));
    else if (!r.Error && !r.Answer.length) source.append(el('p','No answer records.','dns-muted'));
    if (r.Checks.length) {
        const checks = el('ul',undefined,'dns-checks');
        for (const check of r.Checks) checks.append(el('li',check));
        source.append(checks);
    }
    for (const name of ['Authority','Additional']) {
        if (!r[name].length) continue;
        const extra = el('details',undefined,'dns-extra');
        extra.dataset.dnsKey = key + '|' + name;
        extra.open = previous.get(extra.dataset.dnsKey) ?? false;
        extra.append(el('summary',name + ' (' + r[name].length + ')'),dnsRecords(r[name],receivedAt));
        source.append(extra);
    }
    return source;
}
function dnsVerdict(comparison,missing) {
    const status = el('span',comparison + (missing ? ' · ' + missing + ' unavailable' : ''),'dns-verdict');
    status.dataset.rating = comparison;
    return status;
}
function dnsTxtGroups(queries) {
    const groups = new Map();
    for (const q of queries) {
        for (const r of q.Responses) {
            for (const record of r.Answer.filter(a => a.Type === 'TXT')) {
                const kind = record.TxtKind || 'Other TXT';
                if (!groups.has(kind)) groups.set(kind,new Map());
                const records = groups.get(kind);
                const id = JSON.stringify([record.Name,record.Data]);
                if (!records.has(id)) records.set(id,{record, sources:new Map()});
                const expires = Date.parse(record.ExpiresAt || r.ReceivedAt) + (record.ExpiresAt ? 0 : record.Ttl * 1000);
                const sources = records.get(id).sources;
                const existing = sources.get(r.Resolver);
                if (!existing || expires < existing.expires) sources.set(r.Resolver,{record, expires});
            }
        }
    }
    return groups;
}
function dnsSpfReferences(reply,previous,key) {
    if (!reply.SpfReferences?.length) return null;
    const details = el('details',undefined,'dns-txt-replies');
    details.dataset.dnsKey = key;
    details.open = previous.get(key) ?? false;
    const label = el('summary');
    label.append(el('span','SPF references · ' + reply.Resolver),el('span',String(reply.SpfReferences.length),'dns-verdict'));
    details.append(label);
    const list = el('ol',undefined,'dns-spf-references');
    for (const ref of reply.SpfReferences) {
        const row = el('li');
        const head = el('div',undefined,'dns-txt-head');
        head.append(el('code',ref.Parent),el('code',ref.Term),el('strong',ref.Status));
        if (ref.ExpiresAt) head.append(dnsTtl(ref.Ttl,Date.parse(ref.ExpiresAt)));
        row.append(head);
        for (const policy of ref.Policies) row.append(el('code',policy,'dns-txt-data'));
        if (ref.Error) row.append(el('p',ref.Error,'dns-record-note'));
        list.append(row);
    }
    details.append(list);
    if (reply.SpfReferencesTruncated) details.append(el('p','SPF reference display limit reached.','dns-explanation'));
    return details;
}
function dnsTxtPanel(queries,snap,previous,openByDefault) {
    const details = el('details',undefined,'dns-question');
    const key = 'TXT ' + queries[0].Name;
    details.dataset.dnsKey = key;
    details.open = previous.get(key) ?? openByDefault;
    const groups = dnsTxtGroups(queries);
    const order = ['SPF','DKIM','DMARC','DMARC reporting authorization','MTA-STS','SMTP TLS reporting','BIMI',
        'Domain verification','Possible verification','Other TXT'];
    const rank = new Map(order.map((kind,index) => [kind,index]));
    const kinds = [...groups.keys()].sort((a,b) => (rank.get(a) ?? order.length) - (rank.get(b) ?? order.length) || dnsDataOrder.compare(a,b));
    const title = el('span',undefined,'dns-question-title');
    title.append(el('strong','TXT'),el('small',queries[0].Name));
    if (kinds.length) title.append(el('small',kinds.join(' · '),'dns-txt-kinds'));
    const comparison = queries.find(q => q.Comparison === 'Different')?.Comparison ||
        queries.find(q => q.Comparison === 'Match')?.Comparison ||
        queries.find(q => q.Comparison === 'Single response')?.Comparison || 'Unavailable';
    const summary = el('summary');
    summary.append(title,dnsVerdict(comparison,queries.reduce((count,q) => count + q.Missing,0)));
    details.append(summary);
    if (!groups.size) details.append(el('p','No TXT answers received.','dns-explanation'));
    for (const kind of kinds) {
        const block = el('section',undefined,'dns-txt-group');
        block.append(el('h3',kind));
        const explanation = queries.find(q => q.Explanation?.startsWith(kind + ' '))?.Explanation;
        if (explanation) block.append(el('p',explanation,'dns-record-note'));
        const records = [...groups.get(kind).values()].sort((a,b) => compareDnsData(a.record,b.record));
        for (const {record,sources} of records) {
            const entry = el('div',undefined,'dns-txt-record');
            const head = el('div',undefined,'dns-txt-head');
            head.append(el('code',record.Name));
            if (record.TxtLabel) head.append(el('strong',record.TxtLabel));
            entry.append(head,el('code',record.Data,'dns-txt-data'));
            const replies = el('ul',undefined,'dns-txt-sources');
            for (const [resolver,reading] of sources) {
                const item = el('li');
                item.append(resolver + ' ',dnsTtl(reading.record.Ttl,reading.expires));
                replies.append(item);
            }
            if ([...sources.values()].some(reading => reading.record.Different)) {
                entry.append(el('span','Missing from another reply','dns-tag'));
            }
            entry.append(replies);
            block.append(entry);
        }
        details.append(block);
        if (kind === 'SPF') {
            for (const q of queries) {
                for (const [index,reply] of q.Responses.entries()) {
                    const refs = dnsSpfReferences(reply,previous,key + '|SPF|' + q.Name + '|' + index);
                    if (refs) details.append(refs);
                }
            }
        }
    }
    for (const q of queries) {
        const replies = el('details',undefined,'dns-txt-replies');
        replies.dataset.dnsKey = key + '|' + q.Request + '|' + q.Name;
        replies.open = previous.get(replies.dataset.dnsKey) ?? !groups.size;
        const label = el('summary');
        label.append(el('span','Resolver replies · ' + q.Name),dnsVerdict(q.Comparison,q.Missing));
        replies.append(label);
        if (q.Explanation && !kinds.some(kind => q.Explanation.startsWith(kind + ' '))) {
            replies.append(el('p',q.Explanation,'dns-explanation'));
        }
        for (const [i,r] of q.Responses.entries()) replies.append(dnsReply(r,snap,previous,replies.dataset.dnsKey + '|' + i,true));
        details.append(replies);
    }
    return details;
}
function dnsReadings(run,box) {
    const snap = run.dns;
    const previous = new Map(Array.from(box.querySelectorAll('details[data-dns-key]'), d => [d.dataset.dnsKey,d.open]));
    const section = el('section',undefined,'dns-results');
    const overview = el('div',undefined,'dns-overview');
    overview.append(el('strong',snap.Name),el('span',snap.Queries.length + (snap.Queries.length === 1 ? ' question' : ' questions')));
    if (run.status === 'Running') {
        const clock = el('time');
        clock.id = 'dns-clock';
        clock.dateTime = snap.RefreshAt;
        overview.append(clock);
    }
    section.append(overview);
    byId('updated').textContent = 'Last query ' + new Date(snap.Time).toLocaleTimeString();
    const txt = snap.Queries.filter(q => q.Type === 'TXT');
    const openByDefault = snap.Queries.length === 1;
    for (const q of snap.Queries) {
        if (q.Type === 'TXT') {
            if (q === txt[0]) section.append(dnsTxtPanel(txt,snap,previous,openByDefault));
            continue;
        }
        const details = el('details',undefined,'dns-question');
        const key = q.Request + ' ' + q.Name;
        details.dataset.dnsKey = key;
        details.open = previous.get(key) ?? openByDefault;
        const summary = el('summary');
        const title = el('span',undefined,'dns-question-title');
        title.append(el('strong',q.Request),el('small',q.Name));
        summary.append(title,dnsVerdict(q.Comparison,q.Missing));
        details.append(summary);
        if (q.Explanation) details.append(el('p',q.Explanation,'dns-explanation'));
        for (const [i,r] of q.Responses.entries()) details.append(dnsReply(r,snap,previous,key + '|' + i));
        section.append(details);
    }
    if (snap.Dnssec) section.append(el('p','AD reports the responding resolver’s DNSSEC validation.','dns-explanation'));
    return section;
}
const socketOptions = {query:'',column:null,direction:1};
const socketTextOrder = new Intl.Collator(undefined,{numeric:true,sensitivity:'accent'});
const socketCopyColumns = new Set(['LocalAddress','LocalPort','RemoteAddress','RemotePort','ProcessId','ProcessName']);
const socketCopyTimers = new WeakMap();
let socketView;

function socketAddressKey(value) {
    let address = value.split('%',1)[0].toLowerCase();
    if (!address.includes(':')) return '4' + address.split('.').map(octet => octet.padStart(3,'0')).join('');
    const last = address.split(':').at(-1);
    if (last.includes('.')) {
        const [a,b,c,d] = last.split('.').map(Number);
        address = address.slice(0,-last.length) + (a * 256 + b).toString(16) + ':' + (c * 256 + d).toString(16);
    }
    const [prefix,suffix] = address.split('::');
    const left = prefix ? prefix.split(':') : [];
    const right = suffix ? suffix.split(':') : [];
    const zeros = suffix === undefined ? [] : Array(8 - left.length - right.length).fill('0');
    return '6' + [...left,...zeros,...right].map(word => word.padStart(4,'0')).join('');
}

function sortedSocketEntries(entries,column,direction) {
    if (!column) return entries;
    const address = column === 'LocalAddress' || column === 'RemoteAddress';
    const values = new Map(entries.map(entry => {
        const value = entry.row[column];
        if (value == null || value === '') return [entry,null];
        return [entry,address ? socketAddressKey(value) : value];
    }));
    return entries.sort((a,b) => {
        const left = values.get(a), right = values.get(b);
        if (left === null || right === null) return Number(left === null) - Number(right === null);
        if (typeof left === 'number' && typeof right === 'number') return direction * (left - right);
        if (address && left !== right) return direction * (left < right ? -1 : 1);
        return direction * socketTextOrder.compare(a.row[column],b.row[column]);
    });
}

function flashSocketCopy(element) {
    clearTimeout(socketCopyTimers.get(element));
    element.setAttribute('data-copy-feedback','');
    socketCopyTimers.set(element,setTimeout(() => {
        element.removeAttribute('data-copy-feedback');
        socketCopyTimers.delete(element);
    },1000));
}

async function copySocketValue(button,value,notice) {
    let message = 'Copied!';
    try {
        await navigator.clipboard.writeText(String(value));
        flashSocketCopy(button);
    } catch {
        button.removeAttribute('data-copy-feedback');
        message = 'Clipboard unavailable';
    }
    if (!button.isConnected) return;
    notice.textContent = message;
    const anchor = button.getBoundingClientRect();
    const {clientWidth,clientHeight} = document.documentElement;
    const right = anchor.right + 5;
    const left = right + notice.offsetWidth <= clientWidth - 4 ? right : anchor.left - notice.offsetWidth - 5;
    const top = anchor.top + (anchor.height - notice.offsetHeight) / 2;
    notice.style.left = Math.max(4,left) + 'px';
    notice.style.top = Math.max(4,Math.min(top,clientHeight - notice.offsetHeight - 4)) + 'px';
    flashSocketCopy(notice);
}

function socketRow(row,columns,notice) {
    const tr = el('tr');
    for (const key of columns) {
        const cell = tr.insertCell(), value = row[key], text = printable(key,value);
        if (!socketCopyColumns.has(key) || value == null || value === '') {
            cell.textContent = text;
            continue;
        }
        const pair = el('span',undefined,'socket-value');
        const button = el('button',undefined,'socket-copy');
        button.type = 'button';
        button.title = 'Copy ' + labels[key] + ' ' + value;
        button.setAttribute('aria-label',button.title);
        button.onclick = () => copySocketValue(button,value,notice);
        pair.append(el('span',text),button);
        cell.append(pair);
    }
    return tr;
}

function updateSocketResults(view) {
    const {query,column,direction} = socketOptions;
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const entries = sortedSocketEntries(view.entries.filter(entry => terms.every(term => entry.search.includes(term))),column,direction);
    view.visible = entries.map(entry => entry.row);
    view.notice.removeAttribute('data-copy-feedback');
    view.body.replaceChildren(...entries.map(entry => entry.element ??= socketRow(entry.row,view.columns,view.notice)));
    for (const [index,key] of view.columns.entries()) {
        const cell = view.header.cells[index];
        if (key === column) cell.setAttribute('aria-sort',direction === 1 ? 'ascending' : 'descending');
        else cell.removeAttribute('aria-sort');
    }

    const count = entries.length, total = view.entries.length;
    const omitted = view.run?.omitted ?? 0;
    byId('updated').textContent = total ? (count === total ? (total + omitted).toLocaleString() :
        count.toLocaleString() + ' of ' + total.toLocaleString()) + ' results' : '';
    view.download.disabled = !count;
    view.scroller.hidden = !total;
    view.empty.hidden = Boolean(count);
    const status = view.run?.status;
    view.empty.textContent = total ? 'No sockets match this filter.' :
        status === 'Completed' ? 'Completed with no results.' : status === 'Failed' ? 'Run failed.' :
        status === 'Stopped' ? 'Run stopped.' : running(view.run) ? 'Waiting for results…' : emptyMessages.sockets;
    view.omitted.hidden = !omitted;
    view.omitted.textContent = omitted ? 'Showing the latest ' + total + ' rows.' : '';
}

function createSocketView(columns) {
    const panel = el('div',undefined,'socket-results');
    const tableSection = table(columns,[],'sockets');
    const scroller = tableSection.querySelector('.scroll');
    const header = tableSection.querySelector('thead').rows[0];
    const notice = el('span',undefined,'socket-copy-notice');
    notice.setAttribute('role','status');
    const empty = el('div',undefined,'empty');
    const omitted = el('p',undefined,'details');
    const download = tableSection.firstElementChild;
    const view = {panel,scroller,header,notice,empty,omitted,download,columns,body:tableSection.querySelector('tbody'),entries:[],visible:[]};
    for (const [index,key] of columns.entries()) {
        const button = el('button',labels[key] || key,'socket-sort');
        button.type = 'button';
        const icon = el('span',undefined,'socket-sort-indicator');
        icon.setAttribute('aria-hidden','true');
        button.append(icon);
        button.onclick = () => {
            socketOptions.direction = socketOptions.column === key ? -socketOptions.direction : 1;
            socketOptions.column = key;
            updateSocketResults(view);
        };
        header.cells[index].replaceChildren(button);
    }
    const label = el('label','Filter sockets');
    const search = el('input');
    search.type = 'search';
    search.value = socketOptions.query;
    search.oninput = () => {
        socketOptions.query = search.value;
        updateSocketResults(view);
    };
    label.append(search);
    const toolbar = el('div',undefined,'filterbar socket-toolbar');
    toolbar.append(label,download);
    tableSection.prepend(toolbar);
    download.onclick = () => downloadTable(columns,view.visible,'sockets');
    scroller.addEventListener('scroll',() => notice.removeAttribute('data-copy-feedback'));
    panel.append(tableSection,empty,omitted,notice);
    return view;
}

function renderSockets(box,run) {
    if (!socketView || socketView.panel.parentNode !== box) {
        socketView = createSocketView(tool.columns);
        box.replaceChildren(socketView.panel);
    }
    socketView.run = run;
    if (socketView.source !== run?.rows) {
        socketView.source = run?.rows;
        socketView.entries = (run?.rows ?? []).map(row => ({
            row,search:socketView.columns.map(key => row[key] ?? '').join('\n').toLowerCase()
        }));
    }
    updateSocketResults(socketView);
}

function render() {
    const box = byId('results'), run = runs[activeSlot()];
    const oldImg = box.querySelector('img');
    const previousScroll = box.querySelector('.scroll')?.scrollTop || 0;
    const nodes = [];
    byId('updated').textContent = '';
    byId('problem').textContent = run?.monitor?.Error || run?.live?.Error || run?.message || '';
    if (tool.id === 'sockets') {
        renderSockets(box,run);
        return;
    }
    socketView = null;
    if (run?.dns) {
        nodes.push(dnsReadings(run,box));
    } else if (tool.id === 'dhcp' && run?.rows?.length) {
        byId('updated').textContent = (run.rows.length + run.omitted).toLocaleString() + ' events';
        nodes.push(dhcpReadings(run,box));
        if (run.omitted) nodes.push(el('p','Showing the latest ' + run.rows.length + ' events.','details'));
    } else if (run?.monitor) {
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
    if (!nodes.length && !(tool.id === 'dhcp' && run?.status === 'Failed' && run.message)) {
        const failure = tool.id === 'dhcp' ? 'The DHCP client stopped unexpectedly. Check the PowerShell session hosting the web UI for details, then retry.' : 'Run failed.';
        const text = run?.status === 'Completed' ? 'Completed with no results.' : run?.status === 'Failed' ? failure :
            run?.status === 'Stopped' ? 'Run stopped.' : running(run) ? 'Waiting for results…' : emptyMessages[tool.id];
        nodes.push(el('div',text,'empty'));
    }
    box.replaceChildren(...nodes);
    if (run?.dns) updateDnsClock();
    if (box.querySelector('.scroll')) box.querySelector('.scroll').scrollTop = previousScroll;
}
async function init() {
    const response = await fetch('/tools.json');
    if (!response.ok) throw Error('Could not load tool definitions.');
    catalog = await response.json();
    const access = catalog.dhcpAccess;
    catalog.dhcpAccess ??= {available:false};
    byId('dhcp-access-title').textContent = !access ? 'Restart required' : access.windows ? 'Administrator access required' : 'Packet privileges required';
    byId('dhcp-access-hint').textContent = !access ? 'Restart Network Tools to load the adapter list and DHCP privileges.' :
        access.canElevate ? 'Approve the Windows prompt to open DHCP in a separate web UI.' :
            access.windows ? 'Start Network Tools from an administrator PowerShell session.' : 'Start Network Tools with CAP_NET_RAW or from a root PowerShell session.';
    byId('dhcp-elevate').hidden = !access?.canElevate;
    byId('dhcp-elevate').onclick = elevateDhcp;
    openTool();
    window.addEventListener('hashchange',openTool);
    const events = new EventSource('/events?owner=' + dhcpOwner);
    window.addEventListener('pagehide',() => {
        if (tabs.dhcp.some(slot => runs[slot] || forms.has(slot))) {
            fetch('/tools/dhcp/leave',{...toolRequest('dhcp',{}),keepalive:true}).catch(() => {});
        }
    });
    window.addEventListener('pageshow',event => {
        if (!event.persisted) return;
        for (const slot of tabs.dhcp) delete runs[slot];
        renderNav(); render(); controls();
    });
    setInterval(updateDnsClock, 500);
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
        for (const run of change.runs) {
            if (run.tool !== 'dhcp' || tabs.dhcp.includes(run.slot)) runs[run.slot || run.tool] = run;
        }
        for (const [id,next] of [['monitor',change.monitors],['dns',change.dnsTabs]]) {
            for (const slot of tabs[id].filter(slot => !next.includes(slot))) {
                delete runs[slot]; forms.delete(slot); rowFilters.delete(slot);
            }
            tabs[id] = next;
            if (!next.includes(selected[id])) selectTab(id,next[0]);
            else if (change.reset && tool.id === id) showForm();
        }
        renderNav(); renderTabs();
        if (change.reset || change.runs.some(r => r.slot === activeSlot())) render();
        controls();
    };
}
init().catch(e => { byId('problem').textContent = e.message; });
