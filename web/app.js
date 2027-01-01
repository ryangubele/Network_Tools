'use strict';
const byId = id => document.getElementById(id);
const el = (tag, text, cls) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (cls) node.className = cls;
    return node;
};
function setText(node,value) {
    const text = String(value ?? '');
    if (node.textContent !== text) node.textContent = text;
}
function describe(control,id) {
    const previous = control.getAttribute('aria-describedby');
    control.setAttribute('aria-describedby',previous ? previous + ' ' + id : id);
}
let activeHelp, helpId = 0;
function createHelpBubble(label,description,control) {
    const element = el('span',undefined,'help-bubble');
    const button = el('button','?','help-trigger');
    button.type = 'button';
    button.setAttribute('aria-label','Help for ' + label);
    button.setAttribute('aria-expanded','false');
    const note = el('span',description,'help-text');
    note.id = 'help-' + ++helpId;
    note.hidden = true;
    note.setAttribute('role','tooltip');
    describe(button,note.id);
    if (control) describe(control,note.id);
    element.append(button,note);
    const position = () => {
        const anchor = button.getBoundingClientRect();
        const width = document.documentElement.clientWidth;
        const height = document.documentElement.clientHeight;
        note.style.maxHeight = '';
        const left = Math.max(8,Math.min(anchor.left,width - note.offsetWidth - 8));
        const above = height - anchor.bottom < note.offsetHeight + 8 && anchor.top > height - anchor.bottom;
        const space = above ? anchor.top : height - anchor.bottom;
        if (space > 8) note.style.maxHeight = (space - 8) + 'px';
        note.style.left = left + 'px';
        note.style.top = (above ? Math.max(8,anchor.top - note.offsetHeight) : anchor.bottom) + 'px';
    };
    const help = {element,position,close() {
        note.hidden = true;
        button.setAttribute('aria-expanded','false');
        if (activeHelp === help) activeHelp = undefined;
    }};
    const show = () => {
        if (activeHelp !== help) activeHelp?.close();
        activeHelp = help;
        note.hidden = false;
        button.setAttribute('aria-expanded','true');
        position();
    };
    // Help opens only on click (or Enter/Space), so every bubble behaves the same way.
    button.addEventListener('click',() => {
        if (note.hidden) show();
        else help.close();
    });
    return element;
}
function addLabelHelp(input,description) {
    const field = input.closest('label.field');
    const caption = field.firstElementChild;
    const label = el('label',caption.textContent);
    label.htmlFor = input.id;
    const heading = el('span',undefined,'field-caption');
    heading.append(label,createHelpBubble(label.textContent,description,input));
    const wrapper = el('div',undefined,'field');
    wrapper.append(heading,input);
    field.replaceWith(wrapper);
}
const networkInputKinds = {
    bandwidth:{Peer:'peer-list',LocalAddress:'address',Multicast:'multicast'},
    dhcpserver:{ServerAddress:'dhcp-address',PoolStart:'dhcp-address',PoolEnd:'dhcp-address',
        Router:'dhcp-address-list',DnsServer:'dhcp-address-list',NtpServer:'dhcp-address-list',NextServer:'dhcp-address'},
    dns:{Name:'dns-name',Server:'dns-servers'},
    dnsserver:{ListenAddress:'address',Forwarder:'dns-forwarders'},
    interfaces:{ComputerName:'host'},
    monitor:{ComputerName:'host'},
    ntp:{Server:'ntp-servers',LocalAddress:'ntp-local-address'},
    ntpcontrol:{Server:'ntp-server'},
    ntplistener:{ListenAddress:'address',MulticastGroup:'ntp-multicast-groups',InterfaceAddress:'ntp-local-address'},
    ntpserver:{ListenAddress:'address',Upstream:'ntp-servers',Broadcast:'ntp-broadcasts'},
    whois:{Target:'whois-target',Server:'whois-server'},
    scan:{Target:'scan-target'},
    snmpserver:{ListenAddress:'address'},
    stimulus:{InterfaceIP:'ipv4'},
    subnetcalc:{SubnetAddress:'subnet'},
    syslog:{ListenAddress:'address'},
    tcp:{ComputerName:'host'},
    traceroute:{Destination:'host'},
    tftpclient:{TftpHost:'host'},
    tftpserver:{LocalAddress:'address'},
    tls:{ComputerName:'tls-endpoint',ServerName:'tls-name'}
};
function networkInputBlocked(form) {
    return [...form.querySelectorAll('[data-network-input]')].some(input =>
        !input.disabled && !input.closest('[hidden]') &&
        (input.dataset.networkValidation || input.required && !input.value.trim()));
}
const snmpValidationHeaders = editor => ({
    'X-Network-Tools':'1','X-Network-Tools-Validation':editor,'X-Network-Tools-Owner':clientOwner
});
async function validateNetworkInput(kind,value,signal,editor) {
    const headers = {'Content-Type':'application/json',...(editor ? snmpValidationHeaders(editor) : {'X-Network-Tools':'1'})};
    const reply = await fetch('/tools/validate',{
        method:'POST', headers,
        body:JSON.stringify({kind,value}), signal
    });
    if (!reply.ok) throw Object.assign(new Error(),{status:reply.status});
    return reply.json();
}
function bindNetworkInputValidation(input,container,id,getKind,onChange,{nativeValidity = true,readValue = () => input.value.trim()} = {}) {
    input.dataset.networkInput = '';
    const note = el('p','','field-note input-validation-error');
    note.id = id;
    note.hidden = true;
    note.setAttribute('aria-live','polite');
    describe(input,id);
    container.append(note);
    let timer, request, previous, revision = 0;
    const show = message => {
        if (nativeValidity) input.setCustomValidity(message);
        note.textContent = message;
        note.hidden = !message;
        if (message) input.setAttribute('aria-invalid','true');
        else input.removeAttribute('aria-invalid');
    };
    return (alreadyValidated = false) => {
        const kind = getKind();
        const value = readValue();
        const active = Boolean(kind && value && !input.disabled && !input.closest('[hidden]'));
        const signature = JSON.stringify([active,kind,value]);
        if (signature === previous) return;
        previous = signature;
        const token = ++revision;
        clearTimeout(timer);
        request?.abort();
        show('');
        if (!active || alreadyValidated) delete input.dataset.networkValidation;
        else {
            input.dataset.networkValidation = 'pending';
            timer = setTimeout(async () => {
                const controller = request = new AbortController();
                let message, result;
                try {
                    result = await validateNetworkInput(kind,value,controller.signal);
                    message = result.ok ? '' : result.message;
                } catch {
                    message = 'Could not validate this field. Edit the value to retry.';
                }
                if (token !== revision) return;
                if (message) input.dataset.networkValidation = 'invalid';
                else delete input.dataset.networkValidation;
                show(message);
                onChange(result);
            },150);
        }
        onChange();
    };
}
function countLabel(count,noun) {
    return count.toLocaleString() + ' ' + noun + (count === 1 ? '' : 's');
}
const labels = {
    ReceivedUtc:'Received (UTC)',AppName:'Application',ProcId:'Process ID',MsgId:'Message ID',StructuredData:'Structured data',
    IPAddress:'IP address', Hostname:'Host', MACAddress:'MAC address', MACVendor:'Vendor', LatencyMs:'Latency (ms)',
    ResolvedAddress:'Address', InputMac:'Input', NormalizedMac:'MAC address', OuiPrefix:'OUI', PrefixLength:'Prefix',
    SubnetMask:'Subnet mask', OperStatus:'Link', TotalInErrors:'In errors', TotalOutErrors:'Out errors',
    TotalInDiscards:'In discards', TotalOutDiscards:'Out discards', InBps:'Inbound', OutBps:'Outbound',
    InRate:'Inbound', OutRate:'Outbound', SpeedMbps:'Speed (Mbps)', InAvgBps:'Average in', OutAvgBps:'Average out',
    InLossPct:'In loss (%)', OutLossPct:'Out loss (%)', RttMsAvg:'RTT (ms)', PayloadSize:'Payload (bytes)',
    Oid:'OID', OldValue:'Previous value', NewValue:'Requested value', Endpoint:'Endpoint', RemoteFile:'File', Time:'Time', LastSend:'Last send', NextSend:'Next send', InterfaceName:'Adapter',
    AddressFamily:'Family', LocalAddress:'Local address', LocalPort:'Local port', RemoteAddress:'Remote address',
    RemotePort:'Remote port', ProcessId:'PID', ProcessName:'Process'
};
const emptyMessages = {
    traceroute:'Start a trace to see the route and hop statistics.',
    bandwidth:'Start a bandwidth test to see live readings.',
    monitor:'Start monitoring to see interface traffic and errors.',
    dns:'Enter a name to compare DNS replies.',
    whois:'Enter a domain, IP address, network prefix, or ASN to look up its registration.',
    dhcp:'Start a client to see DHCP packets and options.',
    dhcpserver:'Start a server to see assigned leases and DHCP packets.',
    scan:'Discovered hosts appear here as they reply.',
    discovery:'Start listening to see local discovery traffic.',
    'discovery-sender':'Start advertising to see protocol status.',
    interfaces:'Read a device to see its interfaces and counters.',
    sockets:'Refresh sockets to read the local socket table.',
    tcp:'Run a port test to see reachability and connection times.',
    tls:'Enter a hostname, IP address, or direct TLS URL.',
    subnetcalc:'Enter an IPv4 address and prefix or subnet mask to see its subnet details.',
    vendor:'Enter MAC addresses to look up their vendors.',
    stimulus:'Send packets to see the broadcast summary.',
    syslog:'Start the server to receive UDP syslog messages.',
    snmpserver:'Start the server to see its listening address and incoming queries.',
    tftpserver:'Start the server to see its listening address and transfers.',
    tftpclient:'Enter a server and remote file path.',
    ntp:'Query servers to compare their time and check their replies.',
    ntpserver:'Start the server to see clients and the packets they exchange.',
    ntpcontrol:'Enter a server to read its NTP system and peer variables.',
    ntplistener:'Start listening to see broadcast and multicast NTP packets.'
};
Object.assign(labels, {
    InPeakBps:'Peak in', OutPeakBps:'Peak out', RttMsMin:'Min RTT (ms)', RttMsMax:'Max RTT (ms)',
    InJitterMs:'In jitter (ms)', OutJitterMs:'Out jitter (ms)', InLayer:'In layer', OutLayer:'Out layer',
    StreamState:'Stream state', InPackets:'In packets', OutPackets:'Out packets', InLost:'In lost', OutLost:'Out lost',
    RemoteSentBytes:'Peer sent (bytes)', RemoteReceivedBytes:'Peer received (bytes)'
});
Object.assign(labels, {
    Cidr:'Network', NetworkAddress:'Network address', FirstUsableAddress:'First usable', LastUsableAddress:'Last usable',
    BroadcastAddress:'Broadcast', TotalAddresses:'Total addresses', UsableHostCount:'Usable hosts', WildcardMask:'Wildcard mask',
    BinarySubnetMask:'Binary subnet mask', AddressClass:'Class', AddressType:'Address type', BinaryAddress:'Binary address',
    IntegerAddress:'Integer', HexAddress:'Hexadecimal', ReverseDnsName:'Reverse DNS name', IPv4MappedAddress:'IPv4-mapped IPv6',
    SixToFourPrefix:'6to4 prefix'
});
const rates = new Set(['InBps','OutBps','InAvgBps','OutAvgBps','InPeakBps','OutPeakBps']);
// Result keys use PascalCase, including identifier suffixes such as Port and Index.
const resultIdentifier = /^(?:IntegerAddress|PID|Pid)$|(?:Port(?:Number)?|I[Dd]|Index|Sequence(?:Number)?|PacketNumber)$/;
function rate(value) {
    if (value == null) return '—';
    let i = 0, n = Number(value);
    while (n >= 1000 && i < 4) { n /= 1000; i++; }
    return Number(n.toFixed(2)) + ' ' + ['bps','Kbps','Mbps','Gbps','Tbps'][i];
}
function printable(key, value) {
    if (value == null || value === '') return '—';
    if (rates.has(key)) return rate(value);
    if (key === 'Time' && typeof value === 'string') return new Date(value).toLocaleTimeString();
    if (key === 'ReceivedUtc' && typeof value === 'string') return value.replace('T',' ');
    if (key === 'Reachable') return value ? 'Open' : 'Unreachable';
    if (key === 'Details') return Object.entries(value).map(([name,detail]) =>
        name + ': ' + (Array.isArray(detail) ? detail.join(' · ') : detail)).join(' · ');
    if (key === 'OperStatus' && typeof value === 'number') return ['','Up','Down','Testing','Unknown','Dormant','Not present','Lower layer down'][value] || value;
    return typeof value === 'number' && !resultIdentifier.test(key)
        ? value.toLocaleString(undefined, {maximumFractionDigits:3}) : String(value);
}
let catalog, tool, online = false, runs = {}, pending = false;
let agentState = {blocked:false,lastSeen:null,recent:[],prefills:[]};
const appliedPrefills = new Set();
const closingTabs = new Set();
// After an agent changes a form, its start button waits this long so the user sees the change first.
const agentHoldMs = 3000, agentReviewMs = 9000;
let elevating = false;
let networkAccessState = 'Inactive';
let dhcpSlotsAvailable;
let xdpInstalling = false;
const randomId = () => crypto.randomUUID().replaceAll('-','');
const clientOwner = randomId();
const dhcpTabTools = ['dhcp','dhcpserver'];
const ownsDhcpTabs = id => dhcpTabTools.includes(id);
const tabs = {monitor:[], snmp:[], dns:[], dnsserver:[], ntpserver:[], dhcp:[randomId()], dhcpserver:[randomId()]};
const selected = {monitor:sessionStorage.getItem('network-tools.monitor'), dns:sessionStorage.getItem('network-tools.dns'),
    snmp:sessionStorage.getItem('network-tools.snmp'),
    dnsserver:sessionStorage.getItem('network-tools.dnsserver'), ntpserver:sessionStorage.getItem('network-tools.ntpserver'),
    dhcp:tabs.dhcp[0], dhcpserver:tabs.dhcpserver[0]};
const activeSlot = () => Object.hasOwn(tabs,tool.id) ? selected[tool.id] : tool.id;
const forms = new Map();
let capabilityLoad, capabilityInFlight, capabilityExpiry, serverStopped = false;
// One capability refresh runs at a time. A fresh request (e.g. after installing XDP) queues behind any earlier
// probe so it sees the new state; other callers share the request already in flight.
function refreshToolCapabilities(fresh = false) {
    if (capabilityInFlight && !fresh) return capabilityInFlight;
    const queued = capabilityInFlight ? capabilityInFlight.catch(() => {}) : Promise.resolve();
    const request = queued.then(() => {
        if (serverStopped) throw Error('The server has stopped.');
        return loadToolCapabilities();
    }).finally(() => {
        if (capabilityInFlight === request) capabilityInFlight = null;
    });
    capabilityInFlight = request;
    capabilityLoad = request.catch(() => {});
    return request;
}
let networkRevision;
const rowFilters = new Map();
const navLinks = new Map();
const toolScroll = new Map();
let monitorView, discoveryView;
let certificateTools;
const tftpClient = {id:sessionStorage.getItem('network-tools.tftp'), transfers:[], submitting:false, awaiting:false, stopping:false, error:''};
const activeTftpTransfer = () => tftpClient.transfers.find(transfer => transfer.id === tftpClient.id);
const activeTftp = transfer => transfer && ['Uploading','Downloading','Stopping'].includes(transfer.status);
const running = run => run && ['Running','Stopping'].includes(run.status);
const dhcpAccess = id => id === 'dhcp' ? catalog.dhcpAccess : catalog.dhcpServerAccess;
const dhcpLocked = id => ownsDhcpTabs(id) && !dhcpAccess(id)?.available &&
    networkAccessState !== 'Active' && !(id === 'dhcp' && catalog.dhcpAccess.windows && catalog.discoveryAccess?.npcap?.available) &&
    (catalog.dhcpAccess.windows || !dhcpAccess(id)?.canElevate);
const dhcpCapacityReached = (id,slot) => ownsDhcpTabs(id) && !runs[slot] && dhcpSlotsAvailable === 0;
const usesUdpBind = id => ['tftpserver','snmpserver','ntpserver','ntplistener','syslog','dnsserver'].includes(id);
function toolElevation(id,form) {
    if (networkAccessState === 'Active') return;
    const bind = catalog.udpBind;
    const protectedPort = value => bind && !bind.available && value > 0 && value < bind.firstUnprivilegedPort;
    if (usesUdpBind(id)) {
        const port = Number(form.elements.Port.value || form.elements.Port.placeholder);
        const ntsPort = form.elements.Nts?.checked ? Number(form.elements.NtsPort?.value || form.elements.NtsPort?.placeholder) : 0;
        const faultPort = protectedPort(form.ntpFaultSourcePort);
        if (!faultPort && !protectedPort(port) && !protectedPort(ntsPort)) return;
        const label = faultPort ? 'The NTP fault reply source port' : 'This port';
        return {required:true,canElevate:bind.canElevate,
            message:label + ' requires network access on Linux. For a regular start, use ' + bind.firstUnprivilegedPort + ' or higher.'};
    }
    if (ownsDhcpTabs(id)) {
        if (catalog.dhcpAccess.windows || !dhcpAccess(id)?.canElevate) return;
        return {required:true,canElevate:true,message:id === 'dhcp' ? 'Approve packet access for this DHCP client.' :
            'Approve packet access and use of UDP port 67 for this DHCP server.'};
    }
    const access = catalog.discoveryAccess;
    if (id === 'scan' && catalog.linuxIcmp === false) return {required:true,canElevate:access.canElevate,
        message:'Linux requires network access to send ICMP probes.'};
    if (id === 'bandwidth' && !catalog.dhcpAccess?.windows && (access?.canElevate ||
        (!catalog.udpBind?.available && catalog.udpBind?.canElevate))) {
        return {required:false,canElevate:true,message:'Access enables packet observation and protected local ports.'};
    }
    const traceIcmp = id === 'traceroute' && form.elements.Destination?.value.includes(':') ? catalog.linuxIcmpV6 : catalog.linuxIcmp;
    if (id === 'traceroute' && traceIcmp === false && access?.canElevate && !access.windows && form.elements.Probe.value !== 'UDP' &&
        !form.querySelector('#trace-recipients input:checked')) {
        return {required:false,canElevate:true,
            message:'If Linux denies ICMP, approve packet access for this local trace. UDP needs no approval.'};
    }
    if (!form.discoveryProtocols) return;
    const sender = id === 'discovery-sender';
    if (sender && !form.discoverySenderReady) return;
    const selection = form.discoveryProtocols.read();
    const senderEthernet = ['LLDP','CDP'];
    if (access.windows) {
        if (sender && form.senderNpcapNeedsApproval && (!selection || selection.some(protocol => senderEthernet.includes(protocol)))) {
            return {required:true,canElevate:catalog.dhcpAccess.canElevate,
                message:'Npcap requires administrator network access to send LLDP and CDP.'};
        }
        return;
    }
    const raw = sender ? senderEthernet : [...(access.captureProtocols ?? []),'OSPF'];
    const allPorts = access.udpPorts ?? {};
    const adapter = form.elements.InterfaceName.value || access.automaticAdapter;
    const listenerPorts = access.listenerUdpPortsByAdapter;
    const adapterKnown = adapter && listenerPorts && Object.hasOwn(listenerPorts,adapter);
    if (!sender && !adapterKnown && (selection ?? Object.keys(allPorts)).some(protocol => allPorts[protocol]?.some(protectedPort))) {
        const message = catalog.capabilitiesPending ? 'Checking protected UDP ports for local adapters.' :
            'Choose an available adapter to check its protected UDP ports.';
        return {required:true,canElevate:false,message};
    }
    const udp = !sender && adapterKnown ? listenerPorts[adapter] : allPorts;
    const automaticUdp = sender ? (form.senderRequiresEthernet ? [] : ['MNDP','UBNT']) : Object.keys(udp);
    const packetApproval = access.canElevate &&
        (!selection || selection.some(protocol => raw.includes(protocol) || protocol === 'PTP'));
    const protectedUdp = (selection ?? automaticUdp).some(protocol => udp[protocol]?.some(protectedPort));
    if (!packetApproval && !protectedUdp) return;
    const needsApproval = protocol =>
        (!access.raw && raw.includes(protocol)) ||
        (udp[protocol]?.every(protectedPort) && !(protocol === 'PTP' && access.raw));
    const available = sender ? selection :
        selection?.filter(protocol => raw.includes(protocol) || Object.hasOwn(udp,protocol) || (protocol === 'PTP' && access.raw));
    const required = available ? available.length > 0 && available.every(needsApproval) :
        sender && [...raw,...automaticUdp].every(needsApproval);
    const features = [];
    if (packetApproval) features.push(sender ? 'LLDP and CDP' : 'Ethernet capture and OSPF');
    if (protectedUdp) features.push('protected UDP ports');
    const canElevate = packetApproval || bind?.canElevate;
    const message = canElevate
        ? 'Approval enables ' + features.join(' and ') + '.' + (required ? '' : ' A regular start uses the available protocols.')
        : 'Protected UDP ports require network access. Start PowerShell with permission to bind them.';
    return {required,canElevate,message};
}
function buildNav() {
    const nav = byId('nav');
    for (const group of new Set(catalog.tools.map(t => t.group))) {
        nav.append(el('h2',group));
        for (const t of catalog.tools.filter(t => t.group === group)) {
            const link = el('a',t.title);
            link.href = '#' + t.id;
            navLinks.set(t.id,link);
            nav.append(link);
        }
    }
}
let traceActivity;
function renderNav() {
    for (const t of catalog.tools) {
        const link = navLinks.get(t.id);
        const activity = t.id === 'traceroute' && traceActivity;
        const isRunning = activity?.running || (t.id === 'tftpclient' ? activeTftp(activeTftpTransfer()) :
            tabs[t.id] ? tabs[t.id].some(id => running(runs[id])) : running(runs[t.id]));
        if (activity?.waiting) link.dataset.waiting = activity.waiting;
        else delete link.dataset.waiting;
        if (isRunning || activity?.waiting) link.setAttribute('aria-label',t.title + (isRunning ? ', running' : '') +
            (activity?.waiting ? ', pending peer requests: ' + activity.waiting : ''));
        else link.removeAttribute('aria-label');
        link.toggleAttribute('data-running',Boolean(isRunning));
        if (t === tool) link.setAttribute('aria-current','page');
        else link.removeAttribute('aria-current');
    }
}
function fieldDef(t,key) { return t.overrides?.[key] || catalog.fields[key]; }
async function checkLocalDestination(path,file,signal) {
    const query = new URLSearchParams({path,file});
    const response = await fetch('/tftp/destination?' + query,{headers:{'X-Network-Tools':'1'},signal});
    if (!response.ok) throw new Error('Could not check this filename. Try another name or folder.');
    return response.json();
}
function browseLocalPath(input,mode,save) {
    const dialog = byId('path-chooser');
    const items = byId('path-items');
    const status = byId('path-status');
    const current = byId('path-current');
    const locationsButton = byId('path-locations');
    const up = byId('path-up');
    const more = byId('path-more');
    const select = byId('path-select');
    const includeFiles = mode !== 'folder';
    const filename = byId('path-filename');
    filename.hidden = !save;
    filename.value = save?.name || '';
    const kind = {csv:'CSV',log:'log'}[mode];
    const allowed = name => name.length > mode.length + 1 && name.toLowerCase().endsWith('.' + mode);
    if (save) filename.setAttribute('aria-label',kind === 'CSV' ? 'CSV filename' : 'Log filename');
    let directory, append, lookup;
    const updateSave = async () => {
        if (!save) return;
        lookup?.abort();
        const name = filename.value.trim();
        select.disabled = true;
        select.textContent = 'Save ' + kind;
        if (!directory || !allowed(name) || /[\\/:]/.test(name)) return;
        // Typed names can refer to files outside the current directory page.
        const request = new AbortController();
        lookup = request;
        try {
            const result = await checkLocalDestination(directory,name,request.signal);
            if (request.signal.aborted) return;
            if (result.blocked) { status.textContent = result.blocked; return; }
            append = result.exists;
            select.textContent = (append ? 'Append ' : 'Save ') + kind;
            select.disabled = false;
            status.textContent = '';
        } catch (error) {
            if (!request.signal.aborted) status.textContent = error.message;
        }
    };
    filename.oninput = updateSave;
    select.textContent = save ? 'Save ' + kind : 'Choose folder';
    let controller;
    const choose = path => {
        input.value = path;
        input.dispatchEvent(new Event('input',{bubbles:true}));
        input.dispatchEvent(new Event('change',{bubbles:true}));
        dialog.close();
        input.focus();
    };
    async function list(path = '',locations = false,offset = 0,focusResults = false) {
        controller?.abort();
        const request = new AbortController();
        controller = request;
        if (!offset) {
            items.replaceChildren();
            byId('path-list').scrollTop = 0;
            current.textContent = '';
            directory = null;
            lookup?.abort();
            up.disabled = select.disabled = true;
        }
        more.hidden = true;
        if (focusResults) locationsButton.focus();
        status.textContent = 'Loading…';
        const query = new URLSearchParams({path,offset,locations:locations ? '1' : '0',files:includeFiles ? '1' : '0'});
        try {
            const response = await fetch('/tftp/paths?' + query,{headers:{'X-Network-Tools':'1'},signal:request.signal});
            if (!response.ok) throw new Error('Could not open this folder.');
            const listing = await response.json();
            if (request.signal.aborted) return;
            current.textContent = listing.path || 'Local locations';
            up.disabled = !listing.parent;
            up.onclick = () => list(listing.parent,false,0,true);
            const blocked = mode === 'folder' && listing.blocked;
            select.disabled = !listing.path || Boolean(blocked);
            directory = listing.path;
            select.onclick = () => {
                if (!save) return choose(listing.path);
                const file = filename.value.trim();
                dialog.close();
                save.submit({directory,file,append});
            };
            const entries = listing.entries.map(entry => {
                const item = el('li');
                const button = el('button');
                button.type = 'button';
                button.append(el('span',entry.name),el('small',entry.directory ? 'Folder' : 'File'));
                if (save && !entry.directory) {
                    button.disabled = !allowed(entry.name);
                    button.onclick = () => { filename.value = entry.name; updateSave(); filename.focus(); };
                } else button.onclick = () => entry.directory ? list(entry.path,false,0,true) : choose(entry.path);
                item.append(button);
                return item;
            });
            items.append(...entries);
            updateSave();
            if (focusResults && document.activeElement === locationsButton) {
                (entries[0]?.firstElementChild || (!select.hidden && !select.disabled ? select : locationsButton)).focus();
            }
            more.hidden = listing.nextOffset == null;
            more.onclick = () => list(listing.path,false,listing.nextOffset,true);
            status.textContent = blocked || (!entries.length && !offset ? 'No items to show.' : '');
        } catch (error) {
            if (!request.signal.aborted) {
                status.textContent = 'Could not open this folder. Try another location.';
                more.hidden = !offset;
            }
        }
    }
    byId('path-chooser-title').textContent = {folder:'Choose a folder',file:'Choose a file','file-or-folder':'Choose a file or folder',csv:'Save traceroute probes as CSV',log:'Save syslog on this computer'}[mode];
    select.hidden = mode === 'file';
    locationsButton.onclick = () => list('',true,0,true);
    byId('path-cancel').onclick = () => dialog.close();
    dialog.onclose = () => { controller.abort(); lookup?.abort(); };
    list(input?.value);
    dialog.showModal();
}
function configureTftpOverwrite(form) {
    const destination = form.elements.TftpFolder;
    const remoteFile = form.elements.TftpRemoteFile;
    const label = el('label',undefined,'check path-overwrite');
    const checkbox = el('input');
    checkbox.type = 'checkbox';
    checkbox.name = 'TftpOverwrite';
    label.hidden = true;
    label.append(checkbox,el('span','Overwrite'));
    destination.closest('.path-field').append(label);

    let timer, pending;
    const refresh = () => {
        clearTimeout(timer);
        pending?.abort();
        label.hidden = true;
        checkbox.checked = false;
        checkbox.value = '';
        if (!destination.value.trim() || !remoteFile.value.trim()) return;
        const request = new AbortController();
        pending = request;
        timer = setTimeout(async () => {
            try {
                const result = await checkLocalDestination(destination.value,remoteFile.value,request.signal);
                if (request.signal.aborted || !result.exists) return;
                checkbox.value = result.path;
                label.hidden = false;
            } catch {
                // The transfer request reports invalid paths and preserves existing files by default.
            }
        },250);
    };
    destination.addEventListener('input',refresh);
    remoteFile.addEventListener('input',refresh);
    form.refreshTftpOverwrite = refresh;
}
function createProtocolPicker(config) {
    const field = el('fieldset',undefined,'field protocol-field');
    const menu = el('details',undefined,'protocol-picker');
    const summary = el('summary');
    const choices = el('div',undefined,'protocol-choices');
    const addChoice = (label, value, checked = false) => {
        const input = el('input');
        input.type = 'checkbox';
        input.value = value;
        input.checked = checked;
        const choice = el('label',undefined,'check');
        choice.append(input,el('span',label));
        choices.append(choice);
        return input;
    };
    menu.append(summary,choices);
    const automatic = addChoice('Automatic','',true);
    const protocols = config.options.map(({label,value}) => addChoice(label,value));
    const selected = () => protocols.filter(input => !input.disabled && input.checked).map(input => input.value);
    const refresh = () => {
        if (automatic.checked) for (const input of protocols) input.checked = !input.disabled;
        const selection = selected();
        const caption = automatic.checked ? 'Automatic' : selection.length > 3
            ? selection.length + ' protocols selected' : selection.join(', ') || 'Select protocols';
        setText(summary,caption);
        summary.setAttribute('aria-label',config.label + ': ' + caption);
    };
    menu.onchange = event => {
        if (event.target !== automatic) {
            automatic.checked = false;
        } else if (!automatic.checked) {
            for (const input of protocols) input.checked = false;
        }
        refresh();
    };
    refresh();
    const legend = el('legend',config.label);
    if (config.help) legend.append(createHelpBubble(config.label,config.help,summary));
    field.append(legend,menu);
    return {
        field,
        read:() => automatic.checked ? null : selected(),
        select(values) {
            automatic.checked = false;
            for (const input of protocols) input.checked = !input.disabled && values.includes(input.value);
            refresh();
        },
        setAvailability(reasons) {
            for (const input of protocols) {
                const reason = reasons[input.value] || '';
                input.disabled = Boolean(reason);
                const label = input.closest('label');
                label.title = reason;
                label.classList.toggle('unavailable',input.disabled);
            }
            refresh();
        }
    };
}

function appendXdpInstallAction(note, access) {
    if (!access || access.installed || !access.canInstall) return;
    const link = el('a','Install XDP');
    link.href = '#dhcp';
    const status = el('span',undefined,'field-note');
    status.setAttribute('role','status');
    const panelTool = note.dataset.dhcpTool;
    link.onclick = async event => {
        event.preventDefault();
        if (!online || xdpInstalling || catalog.dhcpAccess.xdp?.installed || !catalog.dhcpAccess.xdp?.canInstall) return;
        xdpInstalling = true;
        link.hidden = true;
        status.textContent = 'Approve the Windows installation prompt if it appears.';
        let message;
        try {
            const response = await fetch('/tools/discovery-sender/install-xdp',toolRequest('dhcp',{}));
            message = response.headers.get('content-type')?.includes('application/json')
                ? (await response.json()).message : await response.text();
            await refreshToolCapabilities(true);
        } catch (error) {
            if (catalog.dhcpAccess.xdp) catalog.dhcpAccess.xdp.canInstall = false;
            if (!message) message = error.message;
        } finally {
            xdpInstalling = false;
            if (note.dataset.dhcpTool === panelTool) note.append(' ',status);
            status.textContent = message || 'Could not start XDP setup.';
        }
    };
    note.append(' ',link,' ',status);
}

function configureDhcpTransport(form, slot) {
    const {InterfaceName,UseEthernet,UseNpcap} = form.elements;
    const access = catalog.dhcpAccess;
    const npcapOption = UseNpcap.closest('.npcap-option');
    const npcapReason = npcapOption.querySelector('.npcap-reason');
    const label = UseEthernet.closest('label');
    const notice = el('p',undefined,'field-note field-hint');
    notice.id = `${slot}-UseEthernet-access`;
    describe(UseEthernet,notice.id);
    const option = label.closest('.switch-option');
    option.after(notice);
    const refresh = event => {
        const xdp = access.xdp;
        const npcap = catalog.discoveryAccess?.npcap;
        const adapter = InterfaceName.value || access.automaticAdapter;
        const granted = networkAccessState === 'Active';
        const ethernetAvailable = xdp?.available || (granted && xdp?.needsNetworkAccess);
        UseEthernet.disabled = !adapter || !ethernetAvailable;
        UseNpcap.disabled = npcapOption.hidden || !(npcap?.available || (granted && npcap?.requiresElevation));
        if (UseEthernet.disabled && !catalog.capabilitiesPending) UseEthernet.checked = false;
        if (UseNpcap.disabled) UseNpcap.checked = false;
        UseNpcap.closest('label').classList.toggle('unavailable',UseNpcap.disabled);
        setText(npcapReason,UseNpcap.disabled ? npcap?.reason : '');
        option.hidden = !access.windows;
        label.classList.toggle('unavailable',UseEthernet.disabled);
        const reason = !adapter ? 'Select a local adapter to use Ethernet framing.' : '';
        notice.textContent = [reason,ethernetAvailable ? '' : xdp?.reason].filter(Boolean).join(' ');
        appendXdpInstallAction(notice,xdp);
        notice.hidden = !access.windows || !notice.hasChildNodes();
        if (event?.target === UseEthernet && UseEthernet.checked) UseNpcap.checked = false;
        if (event?.target === UseNpcap && UseNpcap.checked) UseEthernet.checked = false;
        if (event && form.isConnected) controls();
    };
    form.refreshDhcpTransport = refresh;
    form.addEventListener('change',refresh);
    refresh();
}

function createLicenseHelp(title,description,disclaimer,linkText,url) {
    const help = el('details',undefined,'license-help');
    const summary = el('summary','?');
    summary.setAttribute('aria-label',title);
    const note = el('div',undefined,'license-note');
    const terms = el('a',linkText);
    terms.href = url;
    terms.target = '_blank';
    terms.rel = 'noopener noreferrer';
    note.append(el('p',description),el('p',disclaimer),terms);
    help.append(summary,note);
    help.addEventListener('keydown',event => {
        if (event.key !== 'Escape' || !help.open) return;
        event.preventDefault();
        help.open = false;
        summary.focus();
    });
    return help;
}

function createNpcapRow(label,description) {
    const row = el('div',undefined,'license-row');
    const help = createLicenseHelp('Npcap licensing help',description,
        'Npcap may require a paid license. Review the terms for your use.',
        'Npcap licensing terms','https://npcap.com/guide/#npcap-license');
    row.append(label,help);
    return row;
}

function createNpcapOption(label,input,field,id) {
    const option = el('div',undefined,'npcap-option');
    const reason = el('p',field.disabledReason || '', 'field-note field-hint npcap-reason');
    reason.id = id + '-UseNpcap-hint';
    describe(input,reason.id);
    option.append(createNpcapRow(label,field.help),reason);
    return option;
}

function setNpcapVisible(option,visible) {
    option.hidden = !visible;
    if (!visible) option.querySelector('.license-help').open = false;
}

const fieldCopyRefresh = new WeakMap();
function setAdapterOptions(input,names,label,selected = input.value) {
    const options = [new Option(label,''), ...names.map(name => new Option(name,name))];
    if (selected && !names.includes(selected)) {
        const unavailable = new Option(selected + ' (unavailable)',selected);
        unavailable.disabled = true;
        options.push(unavailable);
    }
    input.replaceChildren(...options);
    input.value = selected;
    fieldCopyRefresh.get(input)?.();
}

function bindListenAddressPicker(input, choices, includeWildcard = false) {
    choices.setAttribute('aria-label','Choose a listen address');
    choices.onchange = () => {
        if (!choices.value) return;
        input.value = choices.value;
        choices.selectedIndex = 0;
        input.dispatchEvent(new Event('input',{bubbles:true}));
        input.focus();
    };
    return suggestions => {
        const addresses = new Map([['127.0.0.1','Loopback'],['::1','Loopback']]);
        if (includeWildcard) {
            addresses.set('0.0.0.0','All IPv4 interfaces');
            addresses.set('::','All IPv6 interfaces');
        }
        for (const {value,label} of suggestions || []) {
            if (!addresses.has(value)) addresses.set(value,label);
        }
        choices.replaceChildren(new Option('Choose an address',''),
            ...Array.from(addresses,([ip,label]) => new Option(ip + ' — ' + label,ip)));
    };
}

function fieldCopyButton(input,label) {
    const button = createCopyButton(label,() => input.value);
    const update = () => { button.hidden = !input.value.trim(); };
    input.addEventListener('input',update);
    input.addEventListener('change',update);
    fieldCopyRefresh.set(input,update);
    update();
    return button;
}

function configureDiscoveryAccess(form, picker) {
    const access = catalog.discoveryAccess;
    const {InterfaceName,UseNpcap} = form.elements;
    const label = UseNpcap.closest('label');
    const option = label.closest('.npcap-option');
    const note = el('p',undefined,'field-note field-hint');
    note.id = 'discovery-access-hint';
    describe(picker.field.querySelector('summary'),note.id);
    option.after(note);
    let elevation, status;
    if (access.windows && access.canElevate) {
        elevation = el('a','Start with network access');
        elevation.href = '#discovery';
        elevation.dataset.discoveryElevate = '';
        status = el('span',undefined,'field-note');
        status.setAttribute('role','status');
        elevation.onclick = event => {
            event.preventDefault();
            if (online && !elevating) requestToolNetworkAccess('discovery',status);
        };
    }
    const refresh = () => {
        const adapter = InterfaceName.value || access.automaticAdapter;
        const hasGrant = networkAccessState === 'Active';
        const npcapReason = (!hasGrant || !access.npcap.requiresElevation ? access.npcap.reason : '') ||
            (!adapter ? 'Select a local adapter to use Npcap.' : '');
        UseNpcap.disabled = Boolean(npcapReason);
        if (UseNpcap.disabled && !catalog.capabilitiesPending) UseNpcap.checked = false;
        setNpcapVisible(option,access.windows);
        option.querySelector('.npcap-reason').textContent = npcapReason;
        label.classList.toggle('unavailable',UseNpcap.disabled);
        const builtInCapture = access.pktmon;
        const pktmonNeedsAdmin = access.windows && builtInCapture && !access.raw && !hasGrant && !UseNpcap.checked;
        let ethernetReason = '';
        if (access.windows && !UseNpcap.checked && !(builtInCapture && (access.raw || hasGrant))) {
            ethernetReason = builtInCapture ? 'Allow administrator access for Packet Monitor capture.' : 'Use Npcap for Ethernet capture.';
        } else if (!access.windows && !access.raw && !hasGrant && !access.canElevate) {
            ethernetReason = 'Ethernet discovery needs packet access. Run PowerShell as root and restart the web UI to use it.';
        }
        const ospfReason = !access.raw && !hasGrant && !UseNpcap.checked && (access.windows || !access.canElevate)
            ? (access.windows ? 'OSPF requires administrator access or Npcap.' : 'OSPF needs packet access.') : '';
        const reasons = Object.fromEntries((access.captureProtocols ?? ['LLDP','CDP']).map(protocol => [protocol,ethernetReason]));
        picker.setAvailability({...reasons,OSPF:ospfReason});
        note.replaceChildren();
        if (elevation && pktmonNeedsAdmin) note.append(elevation,' for Packet Monitor capture. ');
        else if (ethernetReason) note.append(ethernetReason,' ');
        if (ospfReason) note.append(ospfReason,' ');
        if (elevation && !pktmonNeedsAdmin && (ospfReason || (!hasGrant && access.npcap.requiresElevation))) note.append(elevation,'. ');
        if (elevation && (pktmonNeedsAdmin || ospfReason)) note.append(status);
        note.hidden = !note.hasChildNodes();
        if (form.isConnected) controls();
    };
    form.discoveryProtocols = picker;
    form.refreshDiscoveryAccess = refresh;
    form.addEventListener('change',refresh);
    refresh();
}

function configureDiscoverySender(form,picker) {
    const {InterfaceName,UseNpcap} = form.elements;
    const adapterNote = el('p',undefined,'field-note adapter-note');
    adapterNote.id = 'discovery-sender-adapter';
    adapterNote.hidden = true;
    adapterNote.setAttribute('role','status');
    describe(InterfaceName,adapterNote.id);
    InterfaceName.closest('.field').after(adapterNote);
    const npcapOption = UseNpcap.closest('.npcap-option');
    UseNpcap.disabled = true;
    setNpcapVisible(npcapOption,false);
    const note = el('p','Checking discovery capabilities…','field-note field-hint');
    note.id = 'discovery-sender-access';
    note.setAttribute('role','status');
    picker.field.after(note);
    describe(picker.field.querySelector('summary'),note.id);
    const actions = el('div',undefined,'discovery-access-actions field-note field-hint');
    const install = el('button','Install XDP','inline-link');
    install.type = 'button';
    const grant = el('button','enable XDP for your account','inline-link');
    grant.type = 'button';
    const check = el('a','Check availability');
    const elevate = el('a','start with network access');
    const restart = el('a','Restart the driver');
    check.href = elevate.href = restart.href = '#discovery-sender';
    const actionStatus = el('span',undefined,'field-note');
    actionStatus.setAttribute('role','status');
    actions.append(check,actionStatus);
    note.after(actions);
    let revision = 0, checking = false, installing = false, access;
    // Resolves once the latest capability check finishes; a newer check keeps it waiting.
    const settledWaiters = [];
    form.discoverySenderSettled = () => checking ? new Promise(resolve => settledWaiters.push(resolve)) : Promise.resolve();
    let restartAttempted = false;
    const syncButtons = () => {
        const busy = !online || pending || installing || checking || elevating || Boolean(running(runs['discovery-sender']));
        install.disabled = grant.disabled = busy;
        UseNpcap.disabled = busy || npcapOption.hidden;
        UseNpcap.closest('.check').classList.toggle('unavailable',UseNpcap.disabled);
        check.setAttribute('aria-disabled',String(busy));
        elevate.setAttribute('aria-disabled',String(busy));
        restart.setAttribute('aria-disabled',String(busy));
        actions.hidden = check.hidden && !actionStatus.textContent;
    };
    const updateProtocols = () => {
        const {ethernetReason,udpReason} = access;
        const hasGrant = networkAccessState === 'Active';
        const useNpcap = UseNpcap.checked && !npcapOption.hidden;
        form.senderNpcapNeedsApproval = useNpcap && access.npcapRequiresElevation;
        const reason = useNpcap || access.canElevate || (hasGrant && access.xdpEligible && access.xdp?.canElevate) ? '' : ethernetReason;
        form.senderRequiresEthernet = Boolean(udpReason);
        picker.setAvailability({LLDP:reason,CDP:reason,MNDP:udpReason,UBNT:udpReason});
        form.discoverySenderReady = !reason || !udpReason;
    };
    const refresh = async () => {
        const requestId = ++revision;
        checking = true;
        form.discoverySenderReady = false;
        if (form.isConnected) controls();
        else syncButtons();
        try {
            const selectedAdapter = InterfaceName.value;
            const query = new URLSearchParams({interface:selectedAdapter});
            const response = await fetch('/tools/discovery-sender/capabilities?' + query,{
                headers:{'X-Network-Tools':'1'},cache:'no-store'
            });
            if (!response.ok) throw Error(await response.text() || 'Could not check discovery capabilities.');
            const result = await response.json();
            if (requestId !== revision) return;
            access = result;
            const {adapters,automaticAdapter,adapterReason,ethernetReason,udpReason,xdp,npcapAvailable,npcapRequiresElevation,pendingRestart} = access;
            setAdapterOptions(InterfaceName,adapters,automaticAdapter ? 'Automatic' : 'Select an adapter',selectedAdapter);
            adapterNote.textContent = adapterReason;
            adapterNote.hidden = !adapterReason;
            const xdpReady = Boolean(xdp?.usable && !ethernetReason);
            setNpcapVisible(npcapOption,(npcapAvailable || npcapRequiresElevation) && !xdpReady);
            npcapOption.querySelector('.npcap-reason').textContent =
                npcapRequiresElevation && networkAccessState !== 'Active' ? access.npcapReason : '';
            if (npcapOption.hidden) UseNpcap.checked = false;
            updateProtocols();
            if (form.discoverySenderSelection) {
                picker.select(form.discoverySenderSelection);
                delete form.discoverySenderSelection;
            }
            const canElevateXdp = access.xdpEligible && xdp?.canElevate;
            const mayInstall = access.xdpEligible && xdp?.supported && xdp.canInstall && !xdp.installed && !xdp.usable && !pendingRestart;
            const mayRestart = access.xdpEligible && !xdp?.usable && xdp?.canRestartDriver && !pendingRestart && !restartAttempted;
            const reasons = adapterReason ? [] : [udpReason];
            if (!mayInstall && !mayRestart && !canElevateXdp) {
                if (npcapRequiresElevation) reasons.push('LLDP and CDP can use Npcap.');
                else if (access.xdpEligible && xdp && !xdp.usable) reasons.push(xdp.reason);
                else if (!adapterReason && !access.canElevate) reasons.push(ethernetReason);
            }
            note.textContent = reasons.filter(Boolean).join(' ');
            if ((mayInstall || mayRestart || canElevateXdp) && note.textContent) note.append(' ');
            if (mayInstall) {
                note.append(install,' for wired LLDP and CDP.');
            } else if (mayRestart) {
                note.append('Your XDP access is saved. ',restart,' to apply it.');
                if (canElevateXdp) note.append(' You can also ',elevate,'.');
            } else if (canElevateXdp && !pendingRestart && networkAccessState !== 'Active') {
                note.append('To use XDP, ');
                if (xdp.canEnableForCurrentUser && !xdp.canRestartDriver) note.append(grant,' or ');
                note.append(elevate);
                note.append('.');
            }
            note.hidden = !note.textContent;
            check.hidden = note.hidden || Boolean(xdp?.usable && !mayRestart);
            if (xdpReady) actionStatus.textContent = '';
        } catch (error) {
            if (requestId !== revision) return;
            setNpcapVisible(npcapOption,false);
            adapterNote.hidden = true;
            note.hidden = false;
            note.textContent = error.message;
            check.hidden = false;
        } finally {
            if (requestId === revision) {
                checking = false;
                if (form.isConnected) controls();
                else syncButtons();
                for (const resolve of settledWaiters.splice(0)) resolve();
            }
        }
    };
    const setupXdp = async (configureOnly,enableForCurrentUser) => {
        installing = true;
        syncButtons();
        actionStatus.textContent = configureOnly ? 'Waiting for Windows approval to grant XDP access…' :
            'Preparing Microsoft XDP. Approve the Windows prompt if it appears.';
        actions.hidden = false;
        try {
            const path = '/tools/discovery-sender/install-xdp' + (enableForCurrentUser ? '?enableForCurrentUser=1' : '');
            const response = await fetch(path,toolRequest('discovery-sender',{}));
            const result = await response.json().catch(() => ({}));
            if (!response.ok) throw Error(result.message || 'Could not start the XDP installer.');
            const restartAfterSetup = result.state === 'PendingDriverRestart' || result.state === 'AccessUnchanged';
            if (restartAfterSetup) restartAttempted = false;
            actionStatus.textContent = restartAfterSetup || result.state === 'Ready' ? '' : result.message;
        } catch (error) {
            actionStatus.textContent = error.message;
        } finally {
            installing = false;
            await refresh();
        }
    };
    form.refreshDiscoveryAccess = refresh;
    const openXdpSetup = configureOnly => {
        const dialog = byId('xdp-setup');
        const currentUser = byId('xdp-current-user');
        const apply = byId('xdp-setup-apply');
        byId('xdp-setup-title').textContent = configureOnly ? 'Enable XDP access' : 'Install XDP';
        apply.textContent = configureOnly ? 'Apply' : 'Install';
        currentUser.checked = configureOnly;
        apply.disabled = false;
        currentUser.onchange = () => { apply.disabled = configureOnly && !currentUser.checked; };
        dialog.returnValue = '';
        dialog.onclose = () => {
            if (dialog.returnValue === 'apply' && !install.disabled && (!configureOnly || currentUser.checked)) {
                setupXdp(configureOnly,currentUser.checked);
            }
        };
        dialog.showModal();
    };
    install.onclick = () => { if (!install.disabled) openXdpSetup(false); };
    grant.onclick = () => { if (!grant.disabled) openXdpSetup(true); };
    check.onclick = event => {
        event.preventDefault();
        if (check.getAttribute('aria-disabled') === 'false') return refresh();
    };
    elevate.onclick = event => {
        event.preventDefault();
        if (elevate.getAttribute('aria-disabled') === 'false') return requestToolNetworkAccess('discovery-sender',actionStatus);
    };
    restart.onclick = async event => {
        event.preventDefault();
        if (restart.getAttribute('aria-disabled') !== 'false') return;
        installing = true;
        form.discoverySenderReady = false;
        controls();
        actionStatus.textContent = 'Restarting XDP. Approve the Windows prompt if it appears.';
        try {
            const response = await fetch('/tools/discovery-sender/restart-xdp',toolRequest('discovery-sender',{}));
            const result = await response.json().catch(() => ({}));
            if (!response.ok) throw Error(result.message || 'Could not restart XDP.');
            restartAttempted = result.state === 'Ready' || result.state === 'Unavailable';
            actionStatus.textContent = result.state === 'Ready' ? '' : result.message;
        } catch (error) {
            actionStatus.textContent = error.message;
        } finally {
            installing = false;
            await refresh();
        }
    };
    InterfaceName.addEventListener('change',() => {
        adapterNote.hidden = true;
        UseNpcap.checked = false;
        refresh();
    });
    UseNpcap.addEventListener('change',() => {
        if (access) updateProtocols();
        if (form.isConnected) controls();
    });
    picker.field.addEventListener('change',() => { if (form.isConnected) controls(); });
    form.discoveryProtocols = picker;
    form.syncDiscoverySender = syncButtons;
    form.refreshDiscoverySender = refresh;
}

function bindSnmpValidation(control,read,show) {
    let editor, previous, timer, request, inFlight = false;
    return (visible = true) => {
        const shown = visible && control.isConnected && !control.closest('[hidden]');
        if (shown && !online) {
            // Offline: keep a finished result for unchanged input, but interrupt work in flight so it reruns on reconnect.
            if (inFlight) {
                clearTimeout(timer);
                request?.abort();
                inFlight = false;
                previous = undefined;
                show([],true);
            }
            return;
        }
        const value = shown ? read() : null;
        if (previous === value) return;
        previous = value;
        clearTimeout(timer);
        request?.abort();
        show([],value !== null);
        inFlight = value !== null;
        if (value === null) {
            if (editor) {
                fetch('/tools/validate',{method:'DELETE',headers:snmpValidationHeaders(editor),keepalive:true}).catch(() => {});
                editor = undefined;
            }
            return;
        }
        timer = setTimeout(async () => {
            const controller = request = new AbortController();
            editor ??= randomId();
            for (const delay of [0,100,250,500,1000]) {
                if (delay) await new Promise(resolve => setTimeout(resolve,delay));
                if (controller.signal.aborted) return;
                try {
                    const result = await validateNetworkInput('snmp-records',value,controller.signal,editor);
                    if (!controller.signal.aborted) {
                        inFlight = false;
                        show(result.issues ?? (result.ok ? [] : [{message:result.message}]),false,result.blocking,result.total);
                    }
                    return;
                } catch (error) {
                    if (error.status !== 429) break;
                }
            }
            if (!controller.signal.aborted) {
                inFlight = false;
                show([{message:'Could not validate the OID records. Edit to retry.'}]);
            }
        },150);
    };
}

function configureSnmpServer(form,checkAddresses) {
    const {Mode,OidJson,AllowWrite,AllowFaults,Version,Community,UserName,AuthProtocol,AuthPassword,PrivProtocol,PrivPassword,Context} = form.elements;
    AuthProtocol.options[0].text = 'No authentication';
    PrivProtocol.options[0].text = 'No encryption';
    AuthProtocol.value = 'SHA256';
    PrivProtocol.value = 'AES';
    const show = (control,visible) => {
        control.disabled = !visible;
        control.closest('.field,.check').hidden = !visible;
    };
    const editor = OidJson.closest('.field');
    editor.classList.add('snmp-editor');
    editor.querySelector('.field-heading label').replaceWith(el('strong','OID records'));
    editor.querySelector('.copy-button').remove();
    OidJson.setAttribute('aria-label','OID records (JSON)');
    OidJson.spellcheck = false;
    OidJson.rows = 12;
    const records = el('div');
    const bar = el('div',undefined,'snmp-actions');
    const button = (label,action) => {
        const control = el('button',label);
        control.type = 'button';
        control.onclick = action;
        return control;
    };
    const source = el('section',undefined,'snmp-source');
    const head = el('div',undefined,'section-head');
    const tabs = el('div',undefined,'snmp-tabs');
    tabs.setAttribute('role','tablist');
    tabs.setAttribute('aria-label','Data source');
    const host = el('div');
    const custom = el('div',undefined,'snmp-custom');
    const warning = el('p',undefined,'field-note snmp-value-warning');
    const warningIcon = el('span','\u26a0\ufe0e');
    warningIcon.setAttribute('aria-hidden','true');
    warning.append(warningIcon,el('span',
        'Faults mode is on. Invalid values are served as entered so you can test how clients handle them.'));
    warning.hidden = true;
    const warningStatus = el('div');
    warningStatus.setAttribute('role','status');
    warningStatus.append(warning);
    const blocking = issue => !issue.advisory || !AllowFaults.checked;
    const validation = (control,read,render) => {
        let issues = [], pending = false, hardBlock = false, total = 0;
        const refresh = () => render(issues,hardBlock,total);
        return {
            check: bindSnmpValidation(control,read,(result,checking = false,blocked = false,count = result.length) => {
                issues = result;
                pending = checking;
                hardBlock = blocked;
                total = count;
                refresh();
                if (form.isConnected) queueMicrotask(() => { if (form.isConnected) controls(); });
            }),
            refresh,
            blocks: () => pending || hardBlock || issues.some(blocking)
        };
    };
    const locked = el('span','Stop the server to change the data source.','field-note');
    const panels = {Host:host,Custom:custom};
    Mode.closest('.field').hidden = true;
    for (const [mode,panel] of Object.entries(panels)) {
        const tab = button(mode,() => {
            Mode.value = mode;
            update();
        });
        tab.id = 'snmp-tab-' + mode;
        panel.id = 'snmp-panel-' + mode;
        tab.setAttribute('role','tab');
        tab.setAttribute('aria-controls',panel.id);
        panel.setAttribute('role','tabpanel');
        panel.setAttribute('aria-labelledby',tab.id);
        tab.onkeydown = event => {
            if (!['ArrowLeft','ArrowRight','Home','End'].includes(event.key)) return;
            event.preventDefault();
            const next = event.key === 'Home' ? tabs.firstChild : event.key === 'End' ? tabs.lastChild :
                tab === tabs.firstChild ? tabs.lastChild : tabs.firstChild;
            next.click();
            next.focus();
        };
        tabs.append(tab);
    }
    const dataHeading = el('div',undefined,'field-caption');
    dataHeading.append(el('h2','Data source'),createHelpBubble('Data source',
        'Host serves read-only system details and live interface counters. Custom serves the OIDs you enter.'));
    const writeNotice = el('p','SET changes or creates OIDs until the server stops. The activity log shows submitted values.',
        'field-note field-warning');
    writeNotice.id = 'snmp-write-notice';
    describe(AllowWrite,writeNotice.id);
    const securityNotice = el('p',undefined,'field-note field-warning');
    securityNotice.id = 'snmp-security-notice';
    describe(Version,securityNotice.id);
    Version.closest('.field').after(securityNotice);
    head.append(dataHeading,tabs,locked);
    custom.append(warningStatus,AllowFaults.closest('.switch-option'),AllowWrite.closest('.switch-option'),writeNotice,editor);
    source.append(head,host,custom);
    form.append(source);
    form.snmpSource = source;
    const validationNote = (container,id,input) => {
        const note = el('div',undefined,'field-note snmp-validation');
        note.id = id;
        note.hidden = true;
        note.setAttribute('aria-live','polite');
        if (input) {
            input.setAttribute('aria-describedby',[input.getAttribute('aria-describedby'),id].filter(Boolean).join(' '));
        }
        container.append(note);
        return (issues,hardBlock,total,shown = issues.length) => {
            note.replaceChildren(...issues.map(issue =>
                el('div',issue.message,blocking(issue) ? 'input-validation-error' : 'snmp-validation-advisory')));
            if (total > shown) note.append(el('div','Showing ' + shown + ' of ' + total + ' issues.'));
            note.hidden = !note.childElementCount;
            if (input) {
                if (hardBlock || issues.some(blocking)) input.setAttribute('aria-invalid','true');
                else input.removeAttribute('aria-invalid');
            }
        };
    };
    let nextRow = 0;
    const add = (name = '',text = '') => {
        const row = el('div',undefined,'snmp-record');
        const oid = el('input'), type = el('select'), value = el('textarea');
        oid.value = name;
        oid.placeholder = '1.3.6.1.2.1.1.5.0';
        oid.setAttribute('aria-label','OID');
        type.setAttribute('aria-label','SNMP type');
        for (const label of ['OctetString','Integer','Counter32','Counter64','Gauge32','TimeTicks',
            'IpAddress','ObjectIdentifier','Opaque','Null','NoSuchInstance','NoSuchObject','EndOfMibView']) {
            type.append(new Option(label,label));
        }
        value.rows = 2;
        value.placeholder = 'Value';
        value.value = text;
        value.setAttribute('aria-label','Value');
        const remove = button('Remove',() => {
            row.remove();
            if (!records.children.length) add();
            validateRecords();
        });
        row.append(oid,type,value,remove);
        row.read = () => ({Oid:oid.value.trim(),Type:type.value,Value:value.value});
        records.append(row);
        const prefix = 'snmp-record-' + ++nextRow;
        const notes = Object.entries({Oid:oid,Type:type,Value:value,Record:null}).map(([field,input]) =>
            [field,validationNote(row,prefix + '-' + field,input)]);
        row.showValidation = issues => {
            for (const [field,showNote] of notes) {
                showNote(issues.filter(issue => (issue.field ?? 'Record') === field));
            }
        };
        for (const [input,event] of [[oid,'input'],[type,'change'],[value,'input']]) {
            input.addEventListener(event,() => validateRecords());
        }
        return oid;
    };
    const addRow = button('Add OID',() => {
        add().focus();
        validateRecords();
    });
    const serializeRows = () => JSON.stringify(Array.from(records.children,row => row.read()),null,2);
    const useJson = button('Edit JSON',() => {
        if (!records.hidden) OidJson.value = serializeRows();
        else if (OidJson.value !== serializeRows()) {
            if (!confirm('Discard your JSON edits and return to the previous OID rows?')) return;
        }
        records.hidden = !records.hidden;
        update();
    });
    const showJson = value => {
        OidJson.value = value;
        records.hidden = true;
        update();
    };
    const file = el('input');
    file.type = 'file';
    file.accept = '.json,application/json';
    file.hidden = true;
    file.onchange = async () => {
        const source = file.files[0];
        file.value = '';
        if (!source) return;
        try {
            if (source.size > 1048576) throw Error('Choose a JSON file up to 1 MiB.');
            showJson(new TextDecoder('utf-8',{fatal:true}).decode(await source.arrayBuffer()));
            if (form.isConnected) byId('problem').textContent = '';
        } catch (error) {
            if (form.isConnected) byId('problem').textContent = error.message;
        }
    };
    const read = () => records.hidden ? OidJson.value : serializeRows();
    const save = button('Download',() => {
        downloadBlob(new Blob([read()],{type:'application/json'}),'snmp-server.json');
    });
    bar.append(addRow,useJson,button('Import JSON',() => file.click()),save,file);
    editor.append(records);
    const showRowErrors = validationNote(editor,'snmp-row-errors');
    const rowValidation = validation(records,serializeRows,(issues,hardBlock,total) => {
        const byRecord = new Map();
        for (const issue of issues) {
            const index = issue.record ?? 0;
            if (!byRecord.has(index)) byRecord.set(index,[]);
            byRecord.get(index).push(issue);
        }
        Array.from(records.children).forEach((row,index) =>
            row.showValidation(byRecord.get(index + 1) ?? []));
        showRowErrors(byRecord.get(0) ?? [],hardBlock,total,issues.length);
    });
    const showJsonErrors = validationNote(editor,'snmp-json-errors',OidJson);
    const jsonValidation = validation(OidJson,() => OidJson.value,(issues,hardBlock,total) => {
        showJsonErrors(issues.map(issue => {
            const {record,field,message} = issue;
            return {...issue,message:record ? 'Record ' + record + (field === 'Record' ? '' : ' (' + field + ')') + ' · ' + message : message};
        }),hardBlock,total);
    });
    OidJson.addEventListener('input',() => validateRecords());
    const validateRecords = visible => {
        rowValidation.check(visible);
        jsonValidation.check(visible);
    };
    form.snmpRecordsBlocked = () => !editor.hidden && (records.hidden ? jsonValidation : rowValidation).blocks();
    let activeId, draft;
    const update = () => {
        const v3 = Version.value === '3';
        const auth = v3 && Boolean(AuthProtocol.value);
        const privacy = auth && Boolean(PrivProtocol.value);
        show(Community,!v3);
        for (const field of [UserName,AuthProtocol,Context]) show(field,v3);
        show(AuthPassword,auth);
        show(PrivProtocol,auth);
        show(PrivPassword,privacy);
        UserName.required = v3;
        AuthPassword.required = auth;
        PrivPassword.required = privacy;
        for (const tab of tabs.children) {
            const selected = tab.textContent === Mode.value;
            tab.setAttribute('aria-selected',String(selected));
            tab.tabIndex = selected ? 0 : -1;
            panels[tab.textContent].hidden = !selected;
        }
        editor.hidden = Boolean(activeId) || custom.hidden;
        show(AllowWrite,!custom.hidden);
        show(AllowFaults,!custom.hidden);
        if (custom.hidden) AllowWrite.checked = AllowFaults.checked = false;
        if (activeId) {
            AllowWrite.disabled = AllowFaults.disabled = true;
            for (const input of form.querySelectorAll('.field input,.field select')) input.disabled = true;
        }
        warning.hidden = custom.hidden || !AllowFaults.checked;
        OidJson.hidden = !records.hidden;
        addRow.hidden = records.hidden;
        useJson.textContent = records.hidden ? 'Back to rows' : 'Edit JSON';
        writeNotice.hidden = editor.hidden || !AllowWrite.checked;
        const access = !v3 ? 'Community strings travel in clear text.' : !auth ? 'This user has no authentication.' :
            privacy ? '' : 'SNMP traffic is authenticated but unencrypted.';
        setText(securityNotice,access ? access + ' Use a trusted test network.' : '');
        securityNotice.hidden = !access;
        validateRecords();
    };
    editor.append(bar);
    form.showSnmpJson = showJson;
    form.readSnmpRecords = read;
    form.validateSnmpRecords = validateRecords;
    form.syncSnmpRun = run => {
        const active = Boolean(running(run));
        const id = active ? run.id : null;
        if (activeId === id) return;
        activeId = id;
        // Live settings omit credentials and OIDs. Never reuse them to start a new listener.
        if (active) {
            draft ??= {ListenAddress:form.elements.ListenAddress.value,Port:form.elements.Port.value,
                Mode:Mode.value,Version:Version.value,AllowWrite:AllowWrite.checked,AllowFaults:AllowFaults.checked};
            fillForm(form,run.settings);
        } else if (draft) {
            fillForm(form,draft);
            draft = null;
        }
        update();
        locked.hidden = !active;
        for (const tab of tabs.children) tab.disabled = active;
        if (!active) {
            for (const input of form.querySelectorAll('.field input,.field select')) {
                input.disabled = input.closest('.field').hidden;
            }
        }
        checkAddresses();
    };
    for (const field of [Mode,AllowWrite,Version,AuthProtocol,PrivProtocol]) field.addEventListener('change',update);
    AllowFaults.addEventListener('change',() => {
        warning.hidden = custom.hidden || !AllowFaults.checked;
        rowValidation.refresh();
        jsonValidation.refresh();
        controls();
    });
    add('1.3.6.1.2.1.1.5.0','lab-switch');
    update();
}

function addAgentReview(form,protocolPickers) {
    const review = el('p','Review agent changes before you start.','field-note agent-review');
    review.setAttribute('role','status');
    review.hidden = true;
    form.append(review);
    form.protocolPickers = protocolPickers;
}
// Shows a section only while it holds an option that isn't hidden. A disabled option still counts,
// because the reason beside it says how to enable it. Returns the update for code that can't wait for the observer.
function hideWhenEmpty(section) {
    const update = () => {
        const empty = ![...section.querySelectorAll('input,select,textarea')].some(input => {
            const hidden = input.closest('[hidden]');
            return !hidden || hidden.contains(section);
        });
        // The observer also sees this section's own attribute, so write it only when it changes.
        if (section.hidden !== empty) section.hidden = empty;
    };
    new MutationObserver(update).observe(section,{subtree:true,childList:true,attributeFilter:['hidden']});
    update();
    return update;
}
function buildForm(t,slot) {
    const form = el('form');
    form.id = 'settings';
    if (t.id === 'whois') {
        form.whoisEditedFields = new Set();
        const markEdited = ({target}) => {
            if (t.fields.includes(target.name)) form.whoisEditedFields.add(target.name);
        };
        form.addEventListener('input',markEdited);
        form.addEventListener('change',markEdited);
    }
    const advanced = el('details');
    advanced.append(el('summary','More options'));
    advanced.addEventListener('toggle',() => {
        if (!advanced.open) {
            for (const help of advanced.querySelectorAll('.license-help[open]')) help.open = false;
        }
    });
    const snmp = ['interfaces','monitor','snmp'].includes(t.id);
    const protocolPickers = new Map();
    const addressChecks = [];
    const capabilityUpdates = [];
    for (const [index,key] of t.fields.entries()) {
        const f = fieldDef(t,key);
        const always = snmp ? ['ComputerName','Version','Community','Port','SampleSeconds','IntervalSeconds'].includes(key) :
            index < (t.advanced ?? t.fields.length);
        const section = always ? form : advanced;
        if (f.type === 'list' && f.options) {
            const picker = createProtocolPicker(f);
            protocolPickers.set(key,picker);
            section.append(picker.field);
            continue;
        }
        const isSwitch = f.type === 'switch';
        const field = isSwitch ? el('label',undefined,'check') : el('div',undefined,'field');
        const input = el(['select','textarea'].includes(f.type) ? f.type : 'input');
        input.name = key;
        const help = f.help && key !== 'UseNpcap' && key !== 'UdpCapture' ? createHelpBubble(f.label,f.help,input) : null;
        let wrapper = field;
        if (f.type === 'select') {
            if (f.defaultValue === undefined) {
                input.append(new Option(f.defaultLabel || (key === 'Interop' ? 'Network Tools' : 'Default'),''));
            }
            for (const v of f.options) input.append(new Option(snmp && key === 'Version' ? 'v' + v : v,v));
            input.value = f.defaultValue ?? '';
            if (key === 'InterfaceName' && t.id !== 'discovery-sender') {
                capabilityUpdates.push(() => setAdapterOptions(input,f.options,f.defaultLabel || 'Default'));
            }
        } else {
            if (f.type === 'textarea') input.rows = 4;
            else input.type = {switch:'checkbox',number:'number',password:'password',file:'file'}[f.type] || 'text';
            if (f.type === 'switch') input.checked = f.defaultValue === true;
            if (f.type === 'password') input.autocomplete = 'off';
            for (const attr of ['min','max','step','placeholder']) if (f[attr] !== undefined) input[attr] = f[attr];
            if (f.defaultValue !== undefined) input.value = f.defaultValue;
        }
        input.required = t.required.includes(key);
        if (isSwitch) {
            field.append(input,el('span',f.label));
            if (help || f.disabledReason) {
                wrapper = el('div',undefined,'switch-option');
                const row = el('div',undefined,'field-caption');
                row.append(field);
                if (help) row.append(help);
                wrapper.append(row);
            }
        } else {
            input.id = `${slot || t.id}-${key}`;
            const caption = el('label',f.label);
            caption.htmlFor = input.id;
            const heading = el('div',undefined,'field-heading');
            if (key === 'UdpCapture') {
                heading.classList.add('npcap-option');
                heading.append(createNpcapRow(caption,f.help));
            } else {
                const captionGroup = el('span',undefined,'field-caption');
                captionGroup.append(caption);
                if (help) captionGroup.append(help);
                heading.append(captionGroup);
            }
            if (['text','list','number','string','textarea'].includes(f.type) || key === 'InterfaceName') {
                heading.append(fieldCopyButton(input,f.label));
            }
            field.append(heading,input);
        }
        if (f.disabled) {
            input.disabled = true;
            field.classList.add('unavailable');
        }
        if (input.type === 'number' && !input.placeholder) {
            const defaults = {Count:100,LocalPort:0,DelayMs:50,Port:t.id === 'bandwidth' ? 5301 : 161,IntervalSeconds:0.5,AverageSeconds:3,SampleSeconds:0};
            if (Object.hasOwn(defaults,key)) input.placeholder = String(defaults[key]);
        }
        if (f.browse) {
            const pathField = el('div',undefined,'path-field');
            const browse = el('button','Browse…');
            browse.type = 'button';
            browse.dataset.pathBrowse = '';
            browse.setAttribute('aria-label','Browse for ' + f.label.toLowerCase());
            browse.setAttribute('aria-haspopup','dialog');
            browse.onclick = () => browseLocalPath(input,f.browse);
            pathField.append(field,browse);
            section.append(pathField);
        } else if (key === 'UseNpcap') {
            const option = createNpcapOption(field,input,f,slot || t.id);
            setNpcapVisible(option,catalog.dhcpAccess?.windows);
            if (option.hidden) input.disabled = true;
            section.append(option);
        } else section.append(wrapper);
        if (t.id === 'syslog' && key === 'MessagesPerSecond') {
            const allowance = el('span',undefined,'field-note');
            const update = () => {
                allowance.textContent = input.value && input.validity.valid
                    ? (input.value * 60).toLocaleString() + ' messages per rolling minute' : '';
            };
            field.append(allowance);
            input.addEventListener('input',update);
            form.addEventListener('change',update);
            update();
        }
        if (['snmpserver','syslog'].includes(t.id) && key === 'ListenAddress') {
            const address = el('div',undefined,'listen-address');
            const choices = el('select');
            const refreshAddresses = bindListenAddressPicker(input,choices,true);
            capabilityUpdates.push(() => refreshAddresses(f.suggestions));
            refreshAddresses(f.suggestions);
            address.append(input,choices);
            field.append(address);
        } else if (key === 'ListenAddress' || f.suggestions?.length) {
            const list = el('datalist');
            list.id = `${slot || t.id}-${key}-choices`;
            const refreshSuggestions = () => {
                list.replaceChildren(...(f.suggestions || []).map(item => new Option(item.label,item.value)));
            };
            if (key === 'ListenAddress') capabilityUpdates.push(refreshSuggestions);
            refreshSuggestions();
            input.setAttribute('list',list.id);
            field.append(list);
        }
        if (key !== 'UseNpcap' && f.disabledReason) {
            const notice = el('p',f.disabledReason,'field-note field-hint');
            notice.id = `${slot || t.id}-${key}-access`;
            describe(input,notice.id);
            wrapper.append(notice);
        }
        if (t.id === 'ntpserver' && key === 'Fault') {
            addressChecks.push(bindNetworkInputValidation(input,field,input.id + '-error',() => 'ntp-server-fault',result => {
                form.ntpFaultSourcePort = result?.sourcePort;
                if (form.isConnected) controls();
            }));
        }
        const kind = networkInputKinds[t.id]?.[key];
        if (kind) {
            const endpoint = kind === 'whois-server';
            const readValue = endpoint ? () => {
                const server = input.value.trim(), protocol = form.elements.Protocol.value, port = form.elements.Port.value;
                return server || port ? JSON.stringify({server,protocol,port}) : '';
            } : undefined;
            addressChecks.push(bindNetworkInputValidation(input,field,input.id + '-error',
                () => endpoint ? 'whois-endpoint' : kind,() => { if (form.isConnected) controls(); },{readValue}));
        }
    }
    const checkAddresses = () => { for (const check of addressChecks) check(); };
    if (advanced.children.length > 1) form.append(advanced);
    const updateAdvanced = hideWhenEmpty(advanced);
    if (snmp) {
        const syncVersion = () => {
            const v3 = form.elements.Version.value === '3';
            for (const name of ['Community','UserName','AuthProtocol','AuthPassword','PrivProtocol','PrivPassword','Context']) {
                const input = form.elements.namedItem(name);
                input.disabled = name === 'Community' ? v3 : !v3;
                input.closest('.field').hidden = input.disabled;
            }
            form.elements.UserName.required = v3;
            if (v3) advanced.open = true;
        };
        form.addEventListener('change',event => {
            if (event.target === form.elements.Version || event.target === form) syncVersion();
        });
        syncVersion();
    }
    if (t.id === 'tls') {
        const {TlsSource,ComputerName,External,ServerName,FetchIssuers,TimeoutMs,SkipKeyExchangeProbe,SkipRevocationCheck,CheckRevocation,CertificateData,CertificateText,Password} = form.elements;
        const fileProblem = el('p',undefined,'field-note');
        fileProblem.id = 'tls-file-problem';
        fileProblem.setAttribute('role','status');
        fileProblem.hidden = true;
        for (const input of [CertificateData,CertificateText]) describe(input,fileProblem.id);
        CertificateData.after(fileProblem);
        const showSource = () => {
            const fromFile = TlsSource.value === 'Local file';
            const pasted = TlsSource.value === 'Pasted text';
            const server = !fromFile && !pasted;
            (pasted ? CertificateText : CertificateData).after(fileProblem);
            for (const [input,visible] of [...[ComputerName,External,ServerName,FetchIssuers,TimeoutMs,SkipKeyExchangeProbe,SkipRevocationCheck].map(input => [input,server]),
                [CertificateData,fromFile],[Password,fromFile],[CertificateText,pasted],[CheckRevocation,!server]]) {
                input.disabled = !visible;
                input.closest('.field,.switch-option').hidden = input.disabled;
            }
            updateAdvanced();
            fileProblem.hidden = server;
            CertificateData.required = fromFile;
            CertificateText.required = pasted;
            ComputerName.required = server;
            if (!fromFile) Password.value = '';
            if (!pasted) CertificateText.value = '';
        };
        CertificateData.onchange = () => {
            Password.value = '';
            fileProblem.dataset.dismissedRun = runs.tls?.id ?? '';
            setText(fileProblem,'');
        };
        CertificateText.oninput = () => {
            fileProblem.dataset.dismissedRun = runs.tls?.id ?? '';
            setText(fileProblem,'');
        };
        form.addEventListener('change',event => { if (event.target === TlsSource || event.target === form) showSource(); });
        showSource();
    }
    if (catalog.discoveryAccess && t.id === 'discovery') {
        configureDiscoveryAccess(form,protocolPickers.get('Protocol'));
    }
    if (t.id === 'traceroute') {
        configureTraceAccess(form,capabilityUpdates);
        if (!traceWorkspace) traceWorkspace = createTraceWorkspace();
        traceWorkspace.mount(form);
    }
    if (t.id === 'discovery-sender') configureDiscoverySender(form,protocolPickers.get('Protocol'));
    if (t.id === 'tftpclient') {
        if (fieldDef(t,'TftpFolder').confirmOverwrite) configureTftpOverwrite(form);
        const actions = el('div',undefined,'actions tftp-actions');
        for (const [value,label] of [['get','Download'],['put','Upload']]) {
            const button = el('button',label,value === 'get' ? 'primary' : undefined);
            button.type = 'submit';
            button.value = value;
            actions.append(button);
        }
        const stop = el('button','Stop');
        stop.type = 'button';
        stop.onclick = stopTftpTransfer;
        actions.append(stop);
        let suggestedName = '';
        form.elements.TftpUpload.onchange = () => {
            const remote = form.elements.TftpRemoteFile;
            if (!remote.value || remote.value === suggestedName) {
                const source = form.elements.TftpUpload;
                suggestedName = source.files ? source.files[0]?.name || '' : source.value.split(/[/\\]/).at(-1);
                remote.value = suggestedName;
                remote.dispatchEvent(new Event('input'));
            }
        };
        form.onsubmit = e => {
            e.preventDefault();
            checkAddresses();
            if (networkInputBlocked(form)) return;
            sendTftpTransfer(form,e.submitter?.value || 'get');
        };
        form.append(actions);
        form.addEventListener('input',() => updateTftpCopyCommands(form));
        form.addEventListener('change',() => updateTftpCopyCommands(form));
        form.addEventListener('input',checkAddresses);
        form.addEventListener('change',checkAddresses);
        checkAddresses();
        addAgentReview(form,protocolPickers);
        return form;
    }
    if (t.id === 'scan') {
        const target = form.elements.Target;
        const limits = el('span',undefined,'scan-limits');
        limits.id = 'scan-limits';
        limits.setAttribute('role','status');
        describe(target,limits.id);
        target.closest('.field').append(limits);
        target.addEventListener('input',() => renderScanLimits(form));
    }
    if (t.id === 'dhcp') configureDhcpTransport(form,slot || t.id);
    if (t.id === 'bandwidth') {
        const nativeFields = ['Peer','Duration','Port','LocalAddress','Direction','Bandwidth','Streams',
            'MaxStreams','MaxPerPeer','PacketRate','PacketSize','ProbeRate','Multicast','MulticastTtl'];
        const protocol = form.elements.namedItem('Interop');
        const argumentsField = form.elements.namedItem('InteropArgs');
        const argumentsHelp = argumentsField.closest('.field').querySelector('.help-text');
        const defaultArgumentsHelp = argumentsHelp.textContent;
        const npcap = form.elements.namedItem('UseNpcap');
        const npcapOption = npcap.closest('.npcap-option');
        const npcapField = fieldDef(t,'UseNpcap');
        const npcapReason = npcapOption.querySelector('.npcap-reason');
        const refreshNpcap = () => {
            const requiresAccess = catalog.discoveryAccess?.npcap?.requiresElevation;
            const granted = requiresAccess && networkAccessState === 'Active';
            const selectable = !npcapField.disabled || requiresAccess;
            npcap.disabled = npcapOption.hidden || !selectable;
            if (!selectable) npcap.checked = false;
            npcap.closest('label').classList.toggle('unavailable',npcap.disabled);
            setText(npcapReason,granted ? '' : npcapField.disabledReason);
        };
        const updateMode = () => {
            const interop = protocol.value;
            for (const key of [...nativeFields, 'InteropArgs', 'InteropUsername', 'InteropPassword']) {
                const input = form.elements.namedItem(key);
                if (key === 'InteropArgs') input.disabled = !interop;
                else if (key === 'InteropUsername' || key === 'InteropPassword') input.disabled = interop !== 'btest';
                else input.disabled = Boolean(interop);
                input.closest('.field').hidden = input.disabled;
            }
            setNpcapVisible(npcapOption,!interop && catalog.dhcpAccess?.windows);
            refreshNpcap();
            argumentsField.placeholder = interop === 'btest'
                ? '-c 192.0.2.20 -r -d 10' : '-c 192.0.2.20 -R -t 10';
            setText(argumentsHelp,interop === 'btest'
                ? 'Use -s to listen or -c HOST to connect. Use -t to transmit, -r to receive, or both flags.'
                : defaultArgumentsHelp);
        };
        protocol.addEventListener('change',() => {
            updateMode();
            if (form.isConnected) controls();
        });
        capabilityUpdates.push(refreshNpcap);
        form.refreshBandwidthAccess = released => {
            if (released && npcapField.disabled) npcap.checked = false;
            refreshNpcap();
        };
        updateMode();
    }
    if (t.id === 'dns') {
        const fields = form.elements;
        const update = () => {
            const type = fields.Type.value;
            fields.Selector.closest('.field').hidden = type !== 'DKIM';
            fields.Selector.required = type === 'DKIM';
            fields.Service.closest('.field').hidden = type !== 'SRV';
            fields.Protocol.closest('.field').hidden = type !== 'SRV';
            const custom = Boolean(fields.Server.value.trim());
            fields.LocalOnly.disabled = fields.Trace.checked || custom;
            fields.Trace.disabled = fields.LocalOnly.checked || custom;
            fields.Server.disabled = fields.LocalOnly.checked || fields.Trace.checked;
        };
        form.addEventListener('input',update);
        form.addEventListener('change',update);
        update();
    }
    if (t.id === 'snmpserver') configureSnmpServer(form,checkAddresses);
    if (t.id === 'dnsserver') {
        const {ListenAddress,Port,Mode,ClientQueriesPerSecond,Forwarder,ZoneText} = form.elements;
        const listenerFields = el('div',undefined,'dns-listener-fields');
        listenerFields.append(...[ListenAddress,Port,Mode,ClientQueriesPerSecond,Forwarder].map(input => input.closest('.field')));
        form.prepend(listenerFields);
        const update = () => {
            Forwarder.disabled = Mode.value !== 'Forward';
            Forwarder.closest('.field').hidden = Forwarder.disabled;
        };
        const zoneField = ZoneText.closest('.field');
        const zoneEditor = el('div',undefined,'zone-editor');
        const zoneBar = el('div',undefined,'zone-bar');
        const zoneCaption = zoneField.querySelector('.field-caption');
        ZoneText.id = (slot || 'dnsserver-loading') + '-zone';
        zoneCaption.querySelector('label').htmlFor = ZoneText.id;
        ZoneText.rows = 15;
        ZoneText.wrap = 'off';
        ZoneText.spellcheck = false;
        const zoneActions = el('div',undefined,'zone-actions');
        const file = el('input');
        file.type = 'file';
        file.hidden = true;
        const open = el('button','Import zone');
        open.type = 'button';
        open.onclick = () => file.click();
        file.onchange = async () => {
            const source = file.files[0];
            file.value = '';
            if (!source) return;
            try {
                if (source.size > 262144) throw Error('Zone files are limited to 256 KiB.');
                ZoneText.value = new TextDecoder('utf-8',{fatal:true}).decode(await source.arrayBuffer());
                ZoneText.dispatchEvent(new Event('input',{bubbles:true}));
                if (activeSlot() === slot) byId('problem').textContent = '';
            } catch (error) {
                if (activeSlot() === slot) byId('problem').textContent = error.message;
            }
        };
        const save = el('button','Download zone');
        save.type = 'button';
        save.onclick = () => {
            downloadBlob(new Blob([ZoneText.value],{type:'text/plain;charset=utf-8'}),'dns-server.zone');
        };
        zoneActions.append(zoneField.querySelector('.copy-button'),open,save,file);
        zoneBar.append(zoneCaption,zoneActions);
        zoneEditor.append(zoneBar,ZoneText);
        zoneField.replaceWith(zoneEditor);
        form.addEventListener('input',() => {
            form.dataset.edits = Number(form.dataset.edits || 0) + 1;
            form.dataset.dirty = 'true';
            update();
        });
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
    stop.name = 'stop';
    stop.onclick = () => send(t,slot,'stop',{});
    buttons.append(start,stop);
    if (['bandwidth','dhcp'].includes(t.id) && catalog.dhcpAccess?.windows) {
        const grant = el('button','Start with network access','primary');
        grant.type = 'button';
        grant.dataset.windowsElevation = '';
        grant.hidden = true;
        const status = el('p',undefined,'field-note');
        status.setAttribute('role','status');
        grant.onclick = () => requestToolNetworkAccess(t.id,status);
        buttons.append(grant);
        form.append(status);
    }
    if (usesUdpBind(t.id) || ownsDhcpTabs(t.id) || form.discoveryProtocols || ['traceroute','scan','bandwidth'].includes(t.id)) {
        const elevate = el('button','Start with network access','primary');
        elevate.type = 'button';
        elevate.name = 'LinuxElevate';
        elevate.hidden = true;
        const access = el('p',undefined,'field-note');
        access.dataset.elevationNotice = '';
        access.hidden = true;
        const guidance = el('span');
        guidance.dataset.elevationGuidance = '';
        const status = el('span');
        status.dataset.elevationStatus = '';
        status.setAttribute('role','status');
        access.append(guidance,' ',status);
        buttons.append(elevate);
        form.append(access);
        const refreshAccess = () => { if (form.isConnected) controls(); };
        if (usesUdpBind(t.id)) form.elements.Port.addEventListener('input',refreshAccess);
        if (t.id === 'ntpserver') {
            form.elements.Nts.addEventListener('change',refreshAccess);
            form.elements.NtsPort.addEventListener('input',refreshAccess);
            if (typeof setupNtpServerForm === 'function') setupNtpServerForm(form);
        }
    }
    if (t.id === 'ntp' && typeof setupNtpClientForm === 'function') {
        setupNtpClientForm(form);
    } else if (t.id === 'syslog') {
        const meter = el('div',undefined,'syslog-buffer');
        const endpoint = el('span',undefined,'syslog-endpoint');
        meter.append(endpoint);
        const toggle = el('input');
        toggle.type = 'checkbox';
        function addMeter(title,cls) {
            const bar = el('progress',undefined,cls);
            bar.setAttribute('aria-label',title);
            const caption = el('span',undefined,'field-caption');
            const value = el('span');
            const help = createHelpBubble(title,'',bar);
            const note = help.querySelector('.help-text');
            caption.append(value,help);
            meter.append(caption,bar);
            return (used,total,counts,detail) => {
                const percent = total ? used * 100 / total : 0;
                if (bar.max !== total) bar.max = total || 1;
                if (bar.position < 0 || bar.value !== used) bar.value = used;
                const level = percent >= 96 ? 'red' : percent >= 85 ? 'yellow' : 'green';
                if (cls && bar.dataset.level !== level) bar.dataset.level = level;
                setText(value,title + ' · ' + (toggle.checked ? counts : percent.toFixed(1) + '%'));
                setText(note,detail);
                if (activeHelp?.element === help) activeHelp.position();
            };
        }
        const bufferUsage = addMeter('Unsaved buffer');
        const rateUsage = addMeter('Rate limit','syslog-rate');
        const label = el('label');
        label.append(toggle,' Show raw counts');
        meter.append(label);
        form.prepend(meter);
        const save = el('button','Save log');
        save.type = 'button';
        const notice = el('p',undefined,'field-note syslog-notice');
        notice.setAttribute('role','status');
        save.onclick = () => {
            const id = runs[slot].id;
            browseLocalPath(null,'log',{
                name:timestampedName('syslog.log'),
                submit:async destination => {
                    const ok = await send(t,slot,'save',{id,...destination});
                    if (!ok) {
                        notice.textContent = byId('problem').textContent;
                        notice.classList.add('field-warning');
                    }
                }
            });
        };
        const clear = el('button','Clear log');
        clear.type = 'button';
        clear.name = 'clearLog';
        clear.onclick = () => send(t,slot,'reset',{});
        const download = el('button','Download','syslog-download');
        download.type = 'button';
        download.onclick = () => link('','/syslog.log','syslog.log').click();
        const logActions = el('div',undefined,'syslog-log-actions');
        logActions.setAttribute('role','group');
        logActions.setAttribute('aria-label','Log actions');
        logActions.append(save,download,clear);
        buttons.classList.add('syslog-actions');
        buttons.append(logActions);
        form.append(notice);
        const rateInput = form.elements.MessagesPerSecond;
        toggle.onchange = () => form.syncSyslog(runs[slot]);
        rateInput.addEventListener('input',toggle.onchange);
        form.syncSyslog = run => {
            setText(endpoint,run?.listening ?
                (running(run) ? 'UDP ' : 'Last bound · UDP ') + run.listening.Endpoint : '');
            const size = run?.logBytes || 0;
            const capacity = run?.logCapacity || catalog.syslogLogCapacity;
            const rec = run?.recording;
            const used = size < 1048576 ? size.toLocaleString() + ' bytes' : (size / 1048576).toFixed(1) + ' MiB';
            const space = capacity ? used + ' of ' + (capacity / 1048576).toFixed(1) + ' MiB' : used;
            bufferUsage(size,capacity,space,countLabel(run?.unsaved || 0,'unsaved message') + ' · ' + space +
                '. Select “Save log” to write these messages to disk and free up buffer space.');
            // A new run has settings before its listener (and possible Linux approval) is ready.
            const active = running(run) ? run : null;
            const limit = active?.listening?.Limit || 60 * (active?.settings?.MessagesPerSecond || Number(rateInput.value) || 0);
            const accepted = active?.rate?.Used || 0;
            const counts = accepted.toLocaleString() + ' of ' + limit.toLocaleString();
            rateUsage(accepted,limit,counts,counts + ' messages accepted in the rolling 60-second window across all senders.');
            clear.disabled = !online || pending || !(size || run?.rows?.length || run?.evicted);
            download.disabled = !online || !size;
            download.title = 'Download unsaved messages without clearing the buffer';
            save.disabled = !online || pending || rec?.active || run?.status === 'Stopping' || (!size && !run?.listening) ||
                (!size && run?.status !== 'Running');
            save.title = 'Write unsaved messages to disk. If the listener is running, keep appending until it stops.';
            const message = rec?.error ? 'Recording stopped. ' + rec.error :
                rec?.active ? 'Recording to ' + rec.path + ' every five seconds.' :
                rec?.path ? 'Last saved to ' + rec.path : '';
            if (notice.dataset.current !== message || notice.dataset.run !== run?.id) {
                notice.dataset.current = message;
                notice.dataset.run = run?.id || '';
                notice.textContent = message;
                notice.classList.toggle('field-warning',!!rec?.error);
            }
        };
    } else if (t.id === 'discovery') {
        const reset = el('button','Reset inventory','discovery-reset');
        reset.type = 'button';
        reset.onclick = () => send(t,slot,'reset',{});
        buttons.classList.add('discovery-actions');
        buttons.append(reset);
    }
    form.append(buttons);
    if (ownsDhcpTabs(t.id)) {
        const capacity = el('p','Close a DHCP tab with a session to start another.','field-note field-warning');
        capacity.dataset.dhcpCapacity = '';
        capacity.setAttribute('role','status');
        capacity.hidden = true;
        buttons.before(capacity);
    }
    if (t.warning) buttons.before(el('p',t.warning,'field-note field-warning'));
    form.addEventListener('input',checkAddresses);
    form.addEventListener('change',checkAddresses);
    checkAddresses();
    addAgentReview(form,protocolPickers);
    const refreshCopy = () => {
        if (tool === t && form.isConnected) updateToolCommandCopy(form);
    };
    form.addEventListener('input',refreshCopy);
    form.addEventListener('change',refreshCopy);
    form.refreshCapabilities = () => {
        for (const update of capabilityUpdates) update();
        form.refreshDhcpTransport?.();
        form.refreshDiscoveryAccess?.();
    };
    const submitTool = async submitter => {
        checkAddresses();
        form.validateSnmpRecords?.();
        if (networkInputBlocked(form) || form.snmpRecordsBlocked?.() || form.ntpServerMissing?.() || dhcpLocked(t.id) || dhcpCapacityReached(t.id,slot)) return;
        const elevate = submitter?.name === 'LinuxElevate';
        const access = toolElevation(t.id,form);
        if (elevate ? !access?.canElevate || submitter.disabled : access?.required) return;
        if (t.id === 'tls' && form.elements.TlsSource.value !== 'Server') {
            await submitTlsFile(t,slot,form);
            return;
        }
        const {args,emptyPicker} = readToolForm(t,form);
        if (elevate) {
            if (!form.reportValidity()) return;
            await requestToolNetworkAccess(t.id,form.querySelector('[data-elevation-status]'));
            return;
        }
        if (t.id === 'traceroute') {
            if (!form.reportValidity() || start.disabled) return;
            if (submitter?.name === 'TraceElevation' && !await form.startTraceAccess()) return;
            await traceWorkspace.start(args);
            return;
        }
        if (emptyPicker) {
            byId('problem').textContent = 'Select a protocol or choose Automatic.';
            emptyPicker.field.querySelector('summary').focus();
            return;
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
        if (t.id === 'dnsserver') {
            const edits = form.dataset.edits;
            const action = running(runs[slot]) ? 'apply' : 'start';
            if (action === 'apply') args.BaseRevision = form.dataset.revision;
            const savedRevision = await send(t,slot,action,args);
            if (savedRevision) {
                form.dataset.revision = savedRevision;
                if (edits === form.dataset.edits) {
                    form.dataset.dirty = 'false';
                    if (runs[slot] && dnsServerRevision(runs[slot]) === savedRevision) syncDnsServer(form,runs[slot]);
                }
            }
            return;
        }
        const submitted = await send(t,slot,'start',args);
        if (submitted && t.id === 'ntp' && form.elements.FetchIssuers.checked) {
            form.elements.FetchIssuers.checked = false;
            form.elements.FetchIssuers.dispatchEvent(new Event('change',{bubbles:true}));
        }
    };
    form.onsubmit = event => {
        event.preventDefault();
        return submitTool(event.submitter);
    };
    if (t.id === 'traceroute') form.submitWithTraceAccess = () => submitTool(form.elements.TraceElevation);
    if (form.elements.LinuxElevate) form.elements.LinuxElevate.onclick = () => submitTool(form.elements.LinuxElevate);
    form.submitWithNetworkAccess = async () => {
        if (t.id === 'discovery-sender') await form.discoverySenderSettled();
        if (!form.reportValidity() || start.disabled) return;
        await submitTool(start);
    };
    return form;
}
function readToolForm(t,form) {
    const args = {};
    for (const key of t.fields) {
        const picker = form.protocolPickers?.get(key);
        if (picker) {
            const protocols = picker.read();
            if (protocols && !protocols.length) return {args,emptyPicker:picker};
            if (protocols) args[key] = protocols;
            continue;
        }
        const input = form.elements.namedItem(key), field = fieldDef(t,key), type = field.type;
        if (input.disabled || input.closest('[hidden]')) continue;
        if (type === 'switch') {
            if (input.checked || (t.id !== 'scan' && field.defaultValue === true)) args[key] = input.checked;
        } else if (key === 'InteropPassword' && form.elements.InteropUsername.value.trim()) args[key] = input.value;
        else if (type === 'textarea') args[key] = input.value;
        else if (input.value.trim()) {
            if (type === 'list') args[key] = readListField(input.value);
            else if (type === 'number') args[key] = Number(input.value);
            else args[key] = type === 'password' ? input.value : input.value.trim();
        }
    }
    if (t.id === 'snmpserver') {
        args.Mode = form.elements.Mode.value;
        if (args.Mode === 'Custom') args.OidJson = form.readSnmpRecords();
    }
    return {args};
}
function readListField(value) {
    return value.trim().split(/[\s,]+/).filter(Boolean);
}
async function submitTlsFile(t,slot,form) {
    if (pending || running(runs[slot])) return;
    const source = form.elements.TlsSource.value;
    const file = form.elements.CertificateData.files[0];
    const pasted = source === 'Pasted text';
    const text = form.elements.CertificateText.value;
    if (pasted ? !text.trim() || text.length > 2 * 1024 * 1024 : !file?.size || file.size > 2 * 1024 * 1024) {
        byId('problem').textContent = 'Choose or paste a certificate or CSR up to 2 MiB.';
        return;
    }
    const password = form.elements.Password;
    const args = {TlsSource:source,FileName:pasted ? 'Pasted text' : file.name,Password:password.value};
    const warningDays = form.elements.ExpiryWarningDays.value;
    if (warningDays) args.ExpiryWarningDays = Number(warningDays);
    if (form.elements.CheckRevocation.checked) args.CheckRevocation = true;
    password.value = '';
    password.dispatchEvent(new Event('input',{bubbles:true}));
    pending = true;
    controls();
    try {
        const bytes = pasted ? new TextEncoder().encode(text) : new Uint8Array(await file.arrayBuffer());
        try {
            if (bytes.length > 2 * 1024 * 1024) throw Error('Paste up to 2 MiB of certificate or CSR text.');
            let binary = '';
            for (let offset = 0; offset < bytes.length; offset += 16384) {
                binary += String.fromCharCode(...bytes.subarray(offset,offset + 16384));
            }
            args.CertificateData = btoa(binary);
        } finally { bytes.fill(0); }
        await send(t,slot,'start',args);
    } catch (error) {
        if (tool === t && activeSlot() === slot) byId('problem').textContent = error.message;
    } finally {
        delete args.CertificateData;
        delete args.Password;
        pending = false;
        controls();
    }
}
async function send(t,slot,action,args) {
    pending = true;
    controls();
    try {
        const path = slot && slot !== t.id ? t.id + '/' + slot : t.id;
        const request = toolRequest(t.id,args);
        // Tell the server which agent prefill the user is starting, so the agent can follow this run.
        const form = forms.get(slot || t.id);
        const ticket = ['start','apply'].includes(action) ? form?.dataset.agentTicket : null;
        if (ticket) request.headers['X-Network-Tools-Ticket'] = ticket;
        const response = await fetch('/tools/' + path + '/' + action,request);
        if (!response.ok) throw Error(await response.text() || 'Request failed (' + response.status + ')');
        if (ticket && form.dataset.agentTicket === ticket) delete form.dataset.agentTicket;
        if (t === tool && activeSlot() === slot) byId('problem').textContent = '';
        if (action === 'add') return (await response.json()).slot;
        if (t.id === 'dnsserver' && (action === 'apply' || action === 'start')) return response.headers.get('X-Network-Tools-Revision');
        return true;
    } catch (e) {
        if (t === tool && (activeSlot() === slot || action === 'add')) byId('problem').textContent = e.message;
    } finally { pending = false; controls(); }
}
async function sendTftpTransfer(form,action) {
    if (tftpClient.submitting || tftpClient.awaiting || activeTftp(activeTftpTransfer()) || !online) return;
    const server = form.elements.TftpHost.value.trim();
    const remoteFile = form.elements.TftpRemoteFile.value;
    const destination = form.elements.TftpFolder.value;
    const source = form.elements.TftpUpload;
    const file = source.files?.[0];
    const upload = action === 'put';
    const streamUpload = upload && source.type === 'file';
    let error = '';
    if (!server) error = 'Enter a TFTP server.';
    else if (!remoteFile.trim()) error = 'Enter a remote file path.';
    else if (upload && !(streamUpload ? file : source.value.trim())) error = 'Choose a file to upload.';
    else if ((!upload || streamUpload) && !destination.trim()) error = upload ? 'Enter a local folder.' : 'Enter a local download path.';
    if (error) {
        tftpClient.error = error;
        render(); controls();
        return;
    }
    const id = crypto.randomUUID().replaceAll('-','');
    tftpClient.id = id;
    sessionStorage.setItem('network-tools.tftp',id);
    tftpClient.submitting = true;
    tftpClient.error = '';
    render(); controls();
    try {
        const query = new URLSearchParams({id,server,port:form.elements.Port.value || '69',file:remoteFile,mode:form.elements.TftpMode.value});
        if (upload && !streamUpload) query.set('source',source.value);
        else query.set('folder',destination);
        const overwrite = form.elements.TftpOverwrite;
        if (!upload && overwrite?.checked) query.set('overwrite',overwrite.value);
        const headers = {'X-Network-Tools':'1'};
        if (streamUpload) headers['Content-Type'] = 'application/octet-stream';
        const ticket = form.dataset.agentTicket;
        if (ticket) headers['X-Network-Tools-Ticket'] = ticket;
        const response = await fetch('/tftp/client/' + action + '?' + query,{method:'POST',headers,body:streamUpload ? file : undefined});
        if (!response.ok) throw Error(await response.text() || 'Transfer failed (' + response.status + ')');
        if (ticket && form.dataset.agentTicket === ticket) delete form.dataset.agentTicket;
        tftpClient.awaiting = !activeTftpTransfer();
    } catch (error) {
        if (!activeTftpTransfer()) tftpClient.error = error.message;
        if (!upload) form.refreshTftpOverwrite?.();
    } finally {
        tftpClient.submitting = false;
        if (tool.id === 'tftpclient') { render(); controls(); }
    }
}
async function stopTftpTransfer() {
    const transfer = activeTftpTransfer();
    if (!online || tftpClient.stopping || !activeTftp(transfer) || transfer.status === 'Stopping') return;
    tftpClient.stopping = true;
    tftpClient.error = '';
    controls();
    try {
        const response = await fetch('/tftp/client/stop?id=' + transfer.id,{method:'POST',headers:{'X-Network-Tools':'1'}});
        if (!response.ok) throw Error('Could not stop the transfer (' + response.status + ').');
    } catch (error) {
        tftpClient.error = error.message;
    } finally {
        tftpClient.stopping = false;
        if (tool.id === 'tftpclient') { render(); controls(); }
    }
}
function toolRequest(id,args) {
    const headers = {'Content-Type':'application/json','X-Network-Tools':'1'};
    if (ownsDhcpTabs(id)) headers['X-Network-Tools-Owner'] = clientOwner;
    return {method:'POST',headers,body:JSON.stringify(args)};
}
async function requestNetworkAccess(action,toolId = 'traceroute') {
    const request = toolRequest('traceroute',{});
    if (action === 'start') request.headers['X-Network-Tools-Grant-Tool'] = toolId;
    const response = await fetch('/network/access/' + action,request);
    if (!response.ok) throw Error(await response.text() || 'Network access approval is unavailable.');
    const status = await response.json();
    setNetworkAccess(status.State,status.MissingWorkers);
    return networkAccessState;
}
function setNetworkAccess(state,missing = []) {
    const changed = state !== networkAccessState;
    const released = changed && networkAccessState === 'Active';
    networkAccessState = state;
    byId('release-network-access').hidden = !['Active','Releasing','Pending'].includes(state);
    const restore = byId('restore-network-access');
    if (restore) {
        restore.hidden = state !== 'Active' || !missing?.length;
        restore.textContent = missing?.includes('packet') ? 'Restore packet access' : 'Restore protected port access';
    }
    forms.get('traceroute')?.setTraceAccess?.(state);
    if (changed) for (const form of forms.values()) {
        form.refreshDhcpTransport?.();
        form.refreshDiscoveryAccess?.();
        form.refreshBandwidthAccess?.(released);
    }
}
function renderScanLimits(form) {
    const limits = form.elements.Target.value.trim() ? null : runs.scan?.scanLimits;
    const warnings = [];
    if (limits?.prefixCapped) warnings.push('Auto selection capped at /22');
    if (limits?.totalCapped) warnings.push('Auto scan list capped at 4096');
    setText(form.querySelector('#scan-limits'),warnings.join('\n'));
}
function controls() {
    if (!tool) return;
    if (tool.id === 'certificate-tools') {
        certificateTools.setOnline(online);
        return;
    }
    const form = byId('settings');
    const [start,stop,extra] = form.querySelectorAll('.actions > button');
    form.querySelectorAll('[data-path-browse]').forEach(button => { button.disabled = !online; });
    if (tool.id === 'scan') renderScanLimits(form);
    const run = runs[activeSlot()];
    const sendEarly = byId('discovery-send-early');
    sendEarly.hidden = tool.id !== 'discovery-sender' || run?.status !== 'Running' ||
        !Object.values(run.sender || {}).some(row => row.NextSend);
    sendEarly.disabled = !online || pending;
    const locked = dhcpLocked(tool.id);
    let state;
    if (tool.id === 'tftpclient') {
        const transfer = activeTftpTransfer();
        const busy = activeTftp(transfer);
        start.disabled = stop.disabled = !online || tftpClient.submitting || tftpClient.awaiting || Boolean(busy) ||
            networkInputBlocked(form);
        extra.hidden = !busy;
        extra.disabled = !online || tftpClient.stopping || transfer?.status === 'Stopping';
        state = transfer?.status || (tftpClient.submitting || tftpClient.awaiting ? 'Starting' : tftpClient.error ? 'Failed' : 'Idle');
    } else {
        start.disabled = locked || !online || (tabs[tool.id] && !tabs[tool.id].includes(activeSlot())) || pending ||
            (!['dnsserver','traceroute'].includes(tool.id) && Boolean(running(run))) || dhcpCapacityReached(tool.id,activeSlot());
        if (tool.id === 'dnsserver') {
            form.elements.ListenAddress.disabled = form.elements.Port.disabled = Boolean(running(run));
            start.textContent = running(run) ? 'Apply changes' : tool.action;
        }
        if (form.discoveryProtocols) start.disabled ||= form.discoveryProtocols.read()?.length === 0;
        if (form.ntpServerMissing) start.disabled ||= form.ntpServerMissing();
        if (tool.id === 'discovery-sender') {
            start.disabled ||= !form.discoverySenderReady;
            form.syncDiscoverySender();
        }
        stop.hidden = !running(run);
        stop.disabled = !online || pending || run?.status === 'Stopping';
        if (tool.id === 'discovery') form.querySelector('.discovery-reset').disabled = !online || pending || !(run?.packetCount || run?.discovery?.length || run?.rows?.length);
        state = tool.id === 'dns' && run?.status === 'Running' ? 'Watching' : run?.status;
        if (tool.id === 'syslog') {
            form.syncSyslog(run);
        }
        if (tool.id === 'snmpserver') {
            form.syncSnmpRun(run);
            start.disabled ||= form.snmpRecordsBlocked();
            if (run?.status === 'Running') state = run.rows.length ? 'Listening' : 'Starting';
        }
        start.disabled ||= networkInputBlocked(form);
        const elevate = form.elements.LinuxElevate;
        if (elevate) {
            const access = !running(run) && toolElevation(tool.id,form);
            const notice = form.querySelector('[data-elevation-notice]');
            const status = notice.querySelector('[data-elevation-status]');
            notice.hidden = !access && !status.textContent;
            setText(notice.querySelector('[data-elevation-guidance]'),status.textContent ? '' : access?.message);
            elevate.hidden = !access?.canElevate;
            elevate.disabled = start.disabled || elevate.hidden || elevating;
            start.disabled ||= Boolean(access?.required);
            start.hidden = usesUdpBind(tool.id) && !elevate.hidden;
            if (access?.required && !run?.message) state = 'Locked';
            if (run?.status === 'Running') {
                if (usesUdpBind(tool.id) && (run.listening || (tool.id !== 'syslog' && run.rows.length))) state = 'Listening';
            }
        }
        state = locked ? 'Locked' : state || 'Idle';
    }
    if (Number(form.dataset.agentHold || 0) > Date.now()) {
        for (const button of form.querySelectorAll('button[type=submit]')) button.disabled = true;
    }
    const review = form.querySelector('.agent-review');
    if (review) review.hidden = !(Number(form.dataset.agentReview || 0) > Date.now());
    if (tool.id === 'traceroute') state = traceWorkspace.status(run) || state;
    const status = byId('state');
    setText(status,state);
    status.dataset.tone = ['Running','Watching','Listening','Downloading','Uploading','Completed'].includes(state) ? 'positive' :
        ['Starting','Stopping','Waiting for approval','Locked'].includes(state) ? 'pending' : state === 'Failed' ? 'error' : '';
    byId('tool-content').inert = locked;
    byId('dhcp-access').hidden = !locked;
    if (locked && byId('dhcp-access-hint').dataset.dhcpTool !== tool.id) refreshDhcpAccess(tool.id);
    byId('dhcp-elevate').disabled = !online || elevating;
    const capacity = form.querySelector('[data-dhcp-capacity]');
    if (capacity) capacity.hidden = !dhcpCapacityReached(tool.id,activeSlot());
    const discoveryElevate = form.querySelector('[data-discovery-elevate]');
    if (discoveryElevate) discoveryElevate.setAttribute('aria-disabled',String(!online || elevating));
    const windowsElevate = form.querySelector('[data-windows-elevation]');
    if (windowsElevate) {
        windowsElevate.hidden = !catalog.dhcpAccess.canElevate || networkAccessState === 'Active' ||
            Boolean(locked || form.elements.Interop?.value || form.elements.Multicast?.value || running(run));
        windowsElevate.disabled = !online || pending || elevating;
        if (tool.id === 'dhcp' && !windowsElevate.hidden && !form.elements.UseNpcap.checked) start.disabled = true;
    }
    renderTabs();
}
async function requestToolNetworkAccess(id,status) {
    if (elevating) return;
    const form = forms.get(activeSlot());
    elevating = true;
    status.textContent = 'Waiting for network access approval…';
    controls();
    try {
        await requestNetworkAccess('start',id);
        status.textContent = '';
        if (tool?.id === id && form?.isConnected) {
            elevating = false;
            controls();
            await form.submitWithNetworkAccess();
        }
    } catch (error) {
        status.textContent = error.message;
    } finally {
        elevating = false;
        controls();
    }
}
function openTool() {
    const next = catalog.tools.find(t => '#' + t.id === location.hash) || catalog.tools[0];
    const page = document.documentElement;
    const changed = tool !== next;
    if (tool && changed) toolScroll.set(tool.id,page.scrollTop);
    tool = next;
    if (tool.id !== 'snmpserver') byId('settings').validateSnmpRecords?.(false);
    byId('nav-toggle').setAttribute('aria-expanded','false');
    const certificates = tool.id === 'certificate-tools';
    if (certificates && !certificateTools) certificateTools = createCertificateTools(byId('certificate-tools-panel'));
    certificateTools?.setActive(certificates);
    byId('tool-workspace').hidden = certificates;
    if (typeof setTraceWorkspace === 'function') setTraceWorkspace(tool.id === 'traceroute');
    byId('title').textContent = tool.title;
    setText(byId('tool-description'),tool.description);
    document.title = tool.title + ' · Network Tools';
    const command = byId('command');
    command.textContent = tool.command || '';
    command.parentElement.hidden = !tool.command;
    const copy = byId('tool-copy-command');
    copy.hidden = !tool.command;
    copy.value = '';
    copy.firstElementChild.textContent = 'Copy as command';
    byId('tool-copy-upload').hidden = true;
    byId('tool-copy-secrets').hidden = true;
    if (tool.command) labelCopyButton(command.nextElementSibling,'PowerShell command ' + tool.command);
    byId('state').hidden = certificates;
    if (certificates) {
        activeHelp?.close();
        byId('tool-content').inert = false;
        byId('dhcp-access').hidden = true;
        renderNav(); renderTabs(); controls();
        if (changed) page.scrollTop = toolScroll.get(tool.id) || 0;
        return;
    }
    const resultCard = byId('results').closest('.output');
    const dnsServer = tool.id === 'dnsserver';
    resultCard.hidden = dnsServer;
    resultCard.parentElement.classList.toggle('dns-server-workspace',dnsServer);
    (dnsServer ? byId('settings') : byId('results')).before(byId('problem'));
    showForm();
    renderTabs();
    byId('result-title').textContent = ({dns:'Resolver replies',dhcp:'DHCP packets',dhcpserver:'Leases and packets',monitor:'Interface traffic',bandwidth:'Bandwidth test results',scan:'Discovered hosts',tcp:'Port results',tls:'Certificate report',snmpserver:'SNMP activity',syslog:'Syslog messages',tftpserver:'Server activity',tftpclient:'Transfer',discovery:'Discovered devices',ntp:'Server replies',ntpserver:'Server activity',ntpcontrol:'Control variables',ntplistener:'Broadcast packets'})[tool.id] || 'Results';
    renderNav(); render(); controls();
    if (changed) page.scrollTop = toolScroll.get(tool.id) || 0;
}
function showForm() {
    const slot = tabs[tool.id] && !tabs[tool.id].includes(activeSlot()) ? null : activeSlot();
    const key = slot || tool.id + '-loading';
    if (!forms.has(key)) {
        const form = buildForm(tool,slot);
        if (tool.id === 'dnsserver') syncDnsServer(form,runs[slot]);
        else if (tool.id !== 'snmpserver') fillForm(form,runs[slot]?.settings,tool.id === 'monitor');
        forms.set(key,form);
    }
    const form = forms.get(key);
    hideCopyNotices();
    activeHelp?.close();
    for (const help of document.querySelectorAll('.license-help[open]')) help.open = false;
    const output = byId('results').closest('.output');
    output.querySelector('.snmp-source')?.remove();
    byId('settings').replaceWith(form);
    updateToolCommandCopy(form);
    if (tool.id === 'tftpclient') updateTftpCopyCommands(form);
    if (form.snmpSource) {
        // Keep the right-hand editor associated with this form across tool switches.
        for (const input of form.snmpSource.querySelectorAll('[name]')) input.setAttribute('form',form.id);
        output.prepend(form.snmpSource);
        form.validateSnmpRecords();
    }
    form.refreshTftpOverwrite?.();
    form.refreshNtpDhcp?.();
    if (!form.discoverySenderReady && !running(runs[slot])) form.refreshDiscoverySender?.();
}
function fillForm(form,settings,monitor = false) {
    for (const [name,value] of Object.entries(settings || {})) {
        const input = form.elements.namedItem(name);
        if (!input && name === 'Protocol' && form.refreshDiscoverySender) {
            form.discoverySenderSelection = value;
            continue;
        }
        if ((form.refreshDiscoverySender || catalog.capabilitiesPending) && name === 'InterfaceName' && value &&
            !Array.from(input.options).some(option => option.value === value)) {
            const previous = new Option(value + ' (unavailable)',value);
            previous.disabled = true;
            input.add(previous);
        }
        if (input.type === 'checkbox') input.checked = value;
        else if (name === 'Version' && value === '2') input.value = '2c';
        else input.value = Array.isArray(value) ? value.join(', ') : value;
        fieldCopyRefresh.get(input)?.();
    }
    if (monitor && settings?.UserName && !settings.Version) form.elements.Version.value = '3';
    form.dispatchEvent(new Event('change'));
}
function syncDnsServer(form,run) {
    if (!form || !run?.revision || form.dataset.dirty === 'true') return;
    const revision = dnsServerRevision(run);
    if (form.dataset.syncedRevision === revision) return;
    fillForm(form,run.settings);
    form.dataset.revision = revision;
    form.dataset.syncedRevision = revision;
}
function dnsServerRevision(run) { return run.id + ':' + run.revision; }
function selectTab(id,slot) {
    selected[id] = slot;
    if (!ownsDhcpTabs(id)) sessionStorage.setItem('network-tools.' + id,slot);
    if (tool.id === id) {
        byId('results').replaceChildren();
        showForm(); render(); controls();
    }
}
function renderTabs() {
    const strip = byId('tool-tabs'), t = tool, list = tabs[t.id];
    strip.hidden = !list;
    if (strip.hidden) return;
    const noun = {monitor:'monitor',snmp:'SNMP browser',dns:'DNS query',dnsserver:'DNS server',ntpserver:'NTP server',dhcp:'DHCP client',dhcpserver:'DHCP server'}[t.id];
    strip.setAttribute('aria-label',noun + ' tabs');
    const names = list.map((slot,i) => {
        const config = runs[slot]?.settings;
        if (ownsDhcpTabs(t.id)) return config?.InterfaceName || (t.id === 'dhcp' ? 'Client ' : 'Server ') + (i + 1);
        if (t.id === 'dnsserver') return runs[slot]?.endpoint || 'Server ' + (i + 1);
        if (t.id === 'snmp') return config?.ComputerName || 'Browser ' + (i + 1);
        if (t.id === 'ntpserver') return runs[slot]?.listening?.Endpoint || 'Server ' + (i + 1);
        return t.id === 'dns' ? (config?.Name ? [config.Name,config.Type].filter(Boolean).join(' · ') : 'Query ' + (i + 1)) :
            config?.ComputerName || 'Monitor ' + (i + 1);
    });
    const dhcpTabLimitReached = ownsDhcpTabs(t.id) && tabs.dhcp.length + tabs.dhcpserver.length >= catalog.dhcpTabLimit;
    const signature = JSON.stringify([t.id,list,names,selected[t.id],online,pending,dhcpTabLimitReached]);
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
            closingTabs.add(slot);
            try {
                if (!await send(t,slot,'close',{}) || !ownsDhcpTabs(t.id)) return;
                list.splice(list.indexOf(slot),1);
                delete runs[slot]; forms.delete(slot);
                if (!list.length) list.push(randomId());
                if (selected[t.id] === slot) selectTab(t.id,list[Math.min(i,list.length - 1)]);
                renderTabs(); renderNav();
            } finally {
                closingTabs.delete(slot);
            }
            applyPendingPrefills();
        };
        group.append(pick,close);
        strip.append(group);
    }
    const add = el('button','+','tab-add');
    add.title = 'Add ' + noun;
    add.setAttribute('aria-label','Add ' + noun);
    if (dhcpTabLimitReached) add.title = 'DHCP clients and servers share the tab limit.';
    add.disabled = !online || pending || list.length >= 9 || dhcpTabLimitReached;
    add.onclick = async () => {
        const slot = ownsDhcpTabs(t.id) ? randomId() : await send(t,t.id,'add',{});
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
        if (packet.Address && packet.Address !== '0.0.0.0') summary.append(createCopyValue(packet.Address,'lease address'));
        if (['DHCPOFFER','DHCPACK'].includes(packet.Message)) {
            const lease = formatDhcpLease(packet.Options.find(option => option.Code === 51)?.Value);
            if (lease) summary.append(el('span',(packet.Message === 'DHCPOFFER' ? 'Offered lease ' : 'Lease ') + lease));
        }
        entry.append(summary);
        if (packet.TransactionId) {
            const meta = el('p',undefined,'dhcp-meta');
            meta.append(createCopyValue(packet.Source,'source address'),' → ',createCopyValue(packet.Destination,'destination address'),
                ' · ' + packet.Phase + ' · XID ',createCopyValue(packet.TransactionId,'transaction ID'),
                ' · DHCP MAC ',createCopyValue(packet.ClientMac,'client MAC address'));
            entry.append(meta);
        }
        if (packet.EthernetSourceMac) {
            const meta = el('p','Ethernet ','dhcp-meta');
            meta.append(createCopyValue(packet.EthernetSourceMac,'Ethernet source MAC address'),' → ',
                createCopyValue(packet.EthernetDestinationMac,'Ethernet destination MAC address'));
            entry.append(meta);
        }
        if (packet.ExpiresAt) {
            const at = key => dhcpDate.format(new Date(packet[key]));
            entry.append(el('p','Renew ' + at('RenewAt') + ' · Rebind ' + at('RebindAt') + ' · Expires ' + at('ExpiresAt'),'dhcp-meta'));
        }
        if (packet.Detail) entry.append(el('p',packet.Detail,'dhcp-meta'));
        if (packet.Options.length) {
            const scroller = el('div',undefined,'wide-table');
            const list = el('table'), header = list.createTHead().insertRow();
            for (const title of ['Code','Option','Value']) header.append(el('th',title));
            const body = list.createTBody();
            for (const option of packet.Options) {
                const row = body.insertRow();
                row.insertCell().textContent = option.Code;
                row.insertCell().textContent = option.Name;
                const value = row.insertCell();
                value.append(createCopyValue(option.Value,option.Name));
                if (option.Hex !== option.Value) value.title = option.Hex;
            }
            scroller.append(list);
            entry.append(scroller);
        }
        section.prepend(entry);
    }
    return section;
}
function protectCsvText(text) {
    // Keep this whitespace set and rule in sync with the discovery packet writer.
    // Match each padding run once, then check the character after it.
    const padding = /;?["\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+|;|^/g;
    return text.replace(padding,(prefix,index) => {
        const formula = /[=+@-]/.test(text.charAt(index + prefix.length));
        const leading = index === 0 && (/^[\t\r\n]/.test(prefix) || (formula && !prefix.startsWith(';')));
        return (leading ? "'" : '') + (formula ? prefix.replace(/[;\t\r\n]/g,"$&'") : prefix);
    });
}
function downloadTable(columns,rows,file) {
    const cell = value => {
        if (value == null) return '';
        let text;
        if (typeof value === 'string') text = protectCsvText(value);
        else if (typeof value === 'object') {
            text = JSON.stringify(value);
            // For a JSON string, an added apostrophe belongs inside its quotes.
            if (text.startsWith('"')) text = '"' + protectCsvText(text.slice(1,-1)) + '"';
            else if (text.startsWith('{') || text.startsWith('[')) text = protectCsvText(text);
        } else text = String(value);
        return '"' + text.replaceAll('"','""') + '"';
    };
    const lines = [columns,...rows.map(row => columns.map(key => row[key]))];
    const csv = lines.map(line => line.map(cell).join(',')).join('\r\n') + '\r\n';
    downloadBlob(new Blob(['\uFEFF',csv],{type:'text/csv;charset=utf-8'}), file + '.csv');
}
function timestampedName(file) {
    const stamp = new Date().toISOString().replace(/[:.]/g,'-');
    // Keep .der.b64 together. Other dots before the extension belong to the name.
    return file.replace(/(?:\.der\.b64|\.[^.]+|)$/i,extension => '-' + stamp + extension);
}
function downloadBlob(blob,file) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = timestampedName(file); a.click();
    setTimeout(() => URL.revokeObjectURL(url),1000);
}
function createTable(columns,download = true) {
    const container = el('div',undefined,'scroll');
    const grid = el('table'), head = grid.createTHead().insertRow();
    for (const key of columns) head.append(el('th',labels[key] || key));
    const body = grid.createTBody();
    container.append(grid);
    const section = el('div',undefined,'table-result');
    const button = el('button','Download table CSV');
    button.type = 'button';
    if (download) section.append(button);
    section.append(container);
    return {section,body,button};
}
const resultCopyColumns = new Set([
    'IPAddress','Hostname','MACAddress','MACVendor','ResolvedAddress','Port','InputMac','NormalizedMac','OuiPrefix',
    'Vendor','SubnetMask','LocalAddress','LocalPort','RemoteAddress','RemotePort','ProcessId','ProcessName',
    'InterfaceIP','InterfaceName','Target','Name','Alias','Index','Description','Peer','RemoteFile','Source','Summary','Error',
    'Endpoint','Oid'
]);

function updateResultCell(cell,key,value,canCopy = true) {
    const text = printable(key,value);
    if (canCopy && resultCopyColumns.has(key) && value != null && value !== '' && value !== 'Unknown') {
        if (cell.firstElementChild?.dataset.value !== String(value)) {
            const content = createCopyValue(value,labels[key] || key,text);
            content.dataset.value = String(value);
            cell.replaceChildren(content);
        }
    } else if (key === 'Reachable' || key === 'OperStatus') {
        if (!cell.firstElementChild || cell.textContent !== text) {
            const state = el('span',text,'result-state');
            if (key === 'Reachable' && typeof value === 'boolean') state.dataset.tone = value ? 'positive' : 'error';
            if (key === 'OperStatus' && text === 'Up') state.dataset.tone = 'positive';
            if (key === 'OperStatus' && text === 'Down') state.dataset.tone = 'error';
            cell.replaceChildren(state);
        }
    } else if (cell.firstElementChild || cell.textContent !== text) {
        cell.textContent = text;
    }
}

function table(columns,rows,file = tool.id) {
    const {section,body,button} = createTable(columns,file !== null);
    for (const item of rows) {
        const tr = body.insertRow();
        for (const key of columns) updateResultCell(tr.insertCell(),key,item[key]);
    }
    if (file !== null) button.onclick = () => downloadTable(columns,rows,file);
    return section;
}
function subnetResults(columns,row) {
    const list = el('dl',undefined,'subnet-results');
    for (const key of columns) {
        const label = labels[key] || key, text = printable(key,row[key]);
        const value = el('dd',text);
        if (row[key] != null && row[key] !== '') value.replaceChildren(createCopyValue(row[key],label,text));
        list.append(el('dt',label),value);
    }
    return list;
}
function tiles(items,strip = el('div',undefined,'tiles')) {
    for (const [index,[name,value,copy]] of items.entries()) {
        let tile = strip.children[index];
        if (!tile) {
            tile = el('div',undefined,'tile');
            tile.append(el('span',undefined,'tile-label'),el('strong'));
            strip.append(tile);
        }
        setText(tile.firstElementChild,name);
        const reading = tile.lastElementChild;
        if (reading.textContent !== String(value) || reading.copyValue !== copy) {
            reading.copyValue = copy;
            if (copy != null) reading.replaceChildren(createCopyValue(copy,name,value));
            else reading.textContent = value;
        }
    }
    while (strip.children.length > items.length) strip.lastElementChild.remove();
    return strip;
}
function link(text,url,download) {
    const a = el('a',text);
    a.href = url;
    if (download) {
        const rename = () => { a.download = timestampedName(download); };
        rename();
        a.onclick = rename;
    }
    else { a.target = '_blank'; a.rel = 'noopener'; }
    return a;
}
const scanTextOrder = new Intl.Collator(undefined,{sensitivity:'accent'});
const scanSort = {column:null,direction:1};
let scanView;
function sortedScanRows(rows) {
    const {column,direction} = scanSort;
    if (!column) return rows;
    const byAddress = column === 'IPAddress' || column === 'Hostname';
    const addresses = byAddress ? new Map(rows.map(({IPAddress}) => [
        IPAddress,IPAddress.split('.').reduce((value,octet) => value * 256 + Number(octet),0)
    ])) : null;
    const compare = (a,b) => {
        if (column === 'LatencyMs') return a.LatencyMs - b.LatencyMs;
        if (column !== 'IPAddress') {
            const text = scanTextOrder.compare(a[column] ?? '',b[column] ?? '');
            if (column !== 'Hostname' || text) return text;
        }
        return addresses.get(a.IPAddress) - addresses.get(b.IPAddress);
    };
    const missingValue = value => !value || (column === 'MACVendor' && value === 'Unknown');
    return [...rows].sort((a,b) => {
        if (column === 'Hostname' || column === 'MACVendor') {
            const missing = Number(missingValue(a[column])) - Number(missingValue(b[column]));
            if (missing) return missing;
        }
        return direction * compare(a,b);
    });
}
function renderScan(box,run) {
    const {columns,id} = tool;
    if (!scanView || scanView.section.parentNode !== box) {
        const {section,body,button:download} = createTable(columns);
        section.classList.add('scan-results');
        const header = section.querySelector('thead').rows[0];
        for (const [index,key] of columns.entries()) {
            const button = el('button',key === 'Hostname' ? 'Hostname' : labels[key] || key,'scan-sort');
            button.type = 'button';
            const indicator = el('span',undefined,'scan-sort-indicator');
            indicator.setAttribute('aria-hidden','true');
            button.append(indicator);
            button.onclick = () => {
                scanSort.direction = scanSort.column === key ? -scanSort.direction : 1;
                scanSort.column = key;
                hideCopyNotices();
                render();
            };
            header.cells[index].replaceChildren(button);
        }
        const omitted = el('p',undefined,'details');
        scanView = {section,header,body,download,omitted};
        box.replaceChildren(section,omitted);
    }

    const {header,body,download,omitted} = scanView;
    const canCopy = run.status === 'Completed' || run.status === 'Stopped';
    const rows = sortedScanRows(run.rows);
    for (const [index,key] of columns.entries()) {
        const cell = header.cells[index];
        if (key === scanSort.column) cell.setAttribute('aria-sort',scanSort.direction === 1 ? 'ascending' : 'descending');
        else cell.removeAttribute('aria-sort');
    }
    for (const [index,item] of rows.entries()) {
        const row = body.rows[index] ?? body.insertRow();
        for (const [column,key] of columns.entries()) {
            const cell = row.cells[column] ?? row.insertCell();
            updateResultCell(cell,key,item[key],canCopy);
        }
    }
    while (body.rows.length > rows.length) body.deleteRow(-1);
    download.onclick = () => downloadTable(columns,rows,id);
    byId('updated').textContent = countLabel(rows.length + run.omitted,'result');
    omitted.hidden = !run.omitted;
    omitted.textContent = run.omitted ? 'Showing the latest ' + rows.length + ' rows.' : '';
}
function appendBandwidthRates(card,r) {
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
function bandwidthReadings(snap,active) {
    const section = el('section',undefined,'live-bandwidth');
    const peers = snap.Rows.filter(r => r.Kind !== 'Total');
    const count = peers.filter(r => r.Status === 'Up').length;
    const elapsed = Math.floor(snap.Elapsed);
    const clock = [Math.floor(elapsed / 3600),Math.floor(elapsed / 60) % 60,elapsed % 60].map(n => String(n).padStart(2,'0')).join(':');
    const time = new Date(snap.Time).toLocaleTimeString();
    const meta = el('div',undefined,'reading-meta');
    const reading = (active ? '' : 'Last reading ' + time + ' · ') + snap.Mode + ' · ' + snap.Listen;
    meta.append(el('span',reading),el('span',count + '/' + peers.length + ' up · ' + clock));
    section.append(meta);
    const finished = peers.filter(r => r.Status === 'Finished').length;
    if (finished) {
        const remaining = peers.length - finished;
        const connected = remaining ? count + '/' + remaining + ' up · ' : '';
        meta.lastElementChild.textContent = connected + finished + ' finished · ' + clock;
    }
    const rows = peers.length === 1 && peers[0].Kind === 'Peer' ? peers :
        [...snap.Rows.filter(r => r.Kind === 'Total'),...peers];
    for (const r of rows) {
        const card = el('article',undefined,'flow');
        const heading = el('div',undefined,'flow-heading');
        heading.append(el('h3',r.Peer),el('span',[r.Status,r.Layer].filter(Boolean).join(' · ')));
        card.append(heading);
        if (active && r.TcpStatus) card.append(el('p',r.TcpStatus,'flow-event'));
        if (r.Status === 'Up') {
            appendBandwidthRates(card,r);
        } else if (r.Status === 'Finished' && r.InBps != null) {
            appendBandwidthRates(card,r);
        }
        section.append(card);
    }
    if (snap.Events?.length) section.append(el('p',snap.Events.at(-1),'flow-event'));
    if (active) byId('updated').textContent = 'Updated ' + time;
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
function dnsSeconds(value) {
    return Number(value).toLocaleString() + ' s · ' + formatDhcpLease(value + ' s');
}
// An SOA record's fields come from the module as structured data, so the page never re-splits the text.
// Names and the mailbox break only after a dot, so a narrow column never splits a label in the middle.
function dnsBreakableText(text) {
    const span = el('span');
    String(text).split(/(?<=[.])/).forEach(part => { span.append(part); span.append(document.createElement('wbr')); });
    return span;
}
const dnsBreakableCopyValue = (value,label) => dnsSoaCopyValue(value,label);
function dnsSoaCopyValue(value,label) {
    const item = createCopyValue(value,label);
    const content = item.firstElementChild;
    content.replaceChildren(dnsBreakableText(content.textContent));
    content.classList.add('dns-soa-value');
    return item;
}
function dnsSoaFields(r) {
    const soa = r.Soa;
    const list = el('dl',undefined,'dns-soa');
    const row = (label,help,...content) => {
        const term = el('dt');
        term.append(el('span',label,'dns-soa-label'),createHelpBubble(label,help));
        const value = el('dd');
        value.append(...content);
        list.append(term,value);
    };
    const primaryNote = el('span','Primary only. The zone’s name servers are in its NS records.','dns-soa-note');
    row('Primary name server (MNAME)','The server that holds the master copy of the zone. Secondary servers copy the zone from it. It is not a list of the zone’s name servers.',
        dnsSoaCopyValue(soa.PrimaryNameServer,'primary name server'),primaryNote);
    if (soa.Contact) {
        row('Contact (RNAME)','The zone administrator’s mailbox. Its first label is the part before the @, and a dot inside that label is written \\. in the raw record.',
            dnsSoaCopyValue(soa.Contact,'contact address'));
    } else row('Contact (RNAME)','The zone administrator’s mailbox. A root name means the zone lists no contact.',el('span','None'));
    row('Serial','The zone version. Secondary servers copy the zone when this number grows.',createCopyValue(String(soa.Serial),'serial'));
    row('Refresh','How long a secondary server waits before asking the primary whether the zone changed.',dnsSeconds(soa.Refresh));
    row('Retry','How long a secondary server waits before trying again after a failed refresh.',dnsSeconds(soa.Retry));
    row('Expire','How long a secondary server keeps answering after it can no longer reach the primary.',dnsSeconds(soa.Expire));
    row('Minimum (negative TTL)','How long resolvers may cache an answer that says a name or record type does not exist.',dnsSeconds(soa.Minimum));
    // The full raw record stays available for copying, but folded away so it does not repeat the fields above.
    const raw = el('details',undefined,'dns-soa-raw');
    raw.append(el('summary','Raw SOA record'),createCopyValue(r.Data,'SOA record data',r.Data,undefined,'code'));
    const box = el('div',undefined,'dns-soa-box');
    box.append(list,raw);
    return box;
}
function dnsRecords(records,receivedAt) {
    const mx = records.every(r => r.Type === 'MX' && r.Preference != null);
    const table = el('table',undefined,mx ? 'dns-records dns-mx-records' : 'dns-records'), head = table.createTHead().insertRow();
    const labels = mx ? ['Name','TTL','Priority','Mail server'] : ['Name','TTL','Type','Data'];
    for (const label of labels) head.append(el('th',label));
    const body = table.createTBody();
    for (const r of [...records].sort(compareDnsData)) {
        const row = body.insertRow();
        row.insertCell().append(dnsBreakableCopyValue(r.Name,'record name'));
        row.insertCell().append(dnsTtl(r.Ttl,r.ExpiresAt ? Date.parse(r.ExpiresAt) : receivedAt + r.Ttl * 1000));
        row.insertCell().textContent = mx ? r.Preference : r.Type;
        const data = row.insertCell();
        if (r.Soa) {
            // The SOA fields get a row of their own across the whole table, so the label/value grid has room.
            row.classList.add('dns-soa-row');
            data.textContent = '';
            const detail = body.insertRow();
            detail.className = 'dns-soa-detail';
            const cell = detail.insertCell();
            cell.colSpan = 4;
            cell.append(dnsSoaFields(r));
            if (r.Different) {
                row.className += ' dns-different';
                detail.className += ' dns-different';
                data.append(el('span','Missing from another reply','dns-tag'));
            }
            continue;
        }
        else data.append(createCopyValue(r.Exchange || r.Data,mx ? 'mail server' : 'record data'));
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
function dnsRawText(r) {
    const status = ({NODATA:'NOERROR (no data)',REFERRAL:'NOERROR (referral)'})[r.Status] || r.Status;
    const lines = [';; ' + [r.Resolver,r.Transport,r.Server && r.Server !== r.Resolver ? r.Server : null].filter(Boolean).join(' · '),
        ';; ->>HEADER<<- status: ' + status + ', flags: ' + (r.Flags || 'none') + '; ANSWER: ' + r.Answer.length +
        ', AUTHORITY: ' + r.Authority.length + ', ADDITIONAL: ' + r.Additional.length];
    if (r.Error) lines.push(';; ERROR: ' + r.Error);
    for (const [name,records] of [['ANSWER',r.Answer],['AUTHORITY',r.Authority],['ADDITIONAL',r.Additional]]) {
        if (!records.length) continue;
        lines.push('',';; ' + name + ' SECTION:');
        for (const record of records) lines.push([record.Name,record.Ttl,record.Class,record.Type,record.Data].join('\t'));
    }
    return lines.join('\n');
}
function dnsHexDump(base64) {
    const bytes = Uint8Array.from(atob(base64),c => c.charCodeAt(0));
    const lines = [];
    for (let offset = 0; offset < bytes.length; offset += 16) {
        const row = Array.from(bytes.subarray(offset,offset + 16));
        const hex = row.map(b => b.toString(16).padStart(2,'0')).join(' ').padEnd(47);
        const text = row.map(b => b >= 32 && b < 127 ? String.fromCharCode(b) : '.').join('');
        lines.push(offset.toString(16).padStart(4,'0') + '  ' + hex + '  ' + text);
    }
    return lines.join('\n');
}
// The raw view is built only when it is opened, so a refresh never pays for it while it is closed.
function dnsRawView(r,previous,key) {
    const details = el('details',undefined,'dns-raw');
    details.dataset.dnsKey = key + '|raw';
    details.append(el('summary','Raw reply'));
    const fill = () => {
        if (details.dataset.filled) return;
        details.dataset.filled = 'true';
        const text = dnsRawText(r);
        const head = el('div',undefined,'dns-raw-head');
        head.append(el('span','Presentation format, as dig prints it','dns-record-note'),createCopyValue(text,'raw reply','Copy'));
        details.append(head,el('pre',text));
        if (!r.WireBase64) return;
        const wire = el('details',undefined,'dns-raw-wire');
        wire.dataset.dnsKey = key + '|hex';
        wire.append(el('summary','Wire bytes (hex)'));
        const show = () => {
            if (wire.dataset.filled) return;
            wire.dataset.filled = 'true';
            wire.append(el('pre',dnsHexDump(r.WireBase64)));
        };
        wire.open = previous.get(wire.dataset.dnsKey) ?? false;
        if (wire.open) show();
        wire.addEventListener('toggle',() => { if (wire.open) show(); });
        details.append(wire);
    };
    details.open = previous.get(details.dataset.dnsKey) ?? false;
    if (details.open) fill();
    details.addEventListener('toggle',() => { if (details.open) fill(); });
    return details;
}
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
        const endpoint = el('div',undefined,'dns-endpoint');
        endpoint.append(createCopyValue(r.Server,'resolver address'));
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
    source.append(dnsRawView(r,previous,key));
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
            head.append(createCopyValue(record.Name,'record name',record.Name,undefined,'code'));
            if (record.TxtLabel) head.append(el('strong',record.TxtLabel));
            const data = createCopyValue(record.Data,'TXT record',record.Data,undefined,'code');
            data.classList.add('dns-txt-data');
            entry.append(head,data);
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
function updateMonitorRate(cell,key,row,logScale) {
    const inbound = key === 'InBps';
    const fraction = row[(inbound ? 'In' : 'Out') + (logScale ? 'LogFraction' : 'Fraction')];
    let meter = cell.firstElementChild;
    if (!meter) {
        meter = el('div',undefined,inbound ? 'monitor-rate' : 'monitor-rate monitor-rate-out');
        const track = el('div',undefined,'monitor-rate-track');
        track.setAttribute('aria-hidden','true');
        track.append(el('div',undefined,'monitor-rate-fill'));
        meter.append(el('span'),track);
        cell.append(meter);
    }
    const [label,track] = meter.children;
    const fill = track.firstElementChild;
    const width = Number.isFinite(fraction) && fraction > 0 ? Math.min(fraction,1) * 100 + '%' : '';
    fill.hidden = !width;
    if (fill.style.width !== width) fill.style.width = width;
    setText(label,printable(key,row[key]));
}
function createMonitorView(slot,options,columns) {
    const panel = el('div',undefined,'monitor-results');
    const filter = el('div',undefined,'filterbar');
    const sort = el('select');
    for (const [name,key] of [['Interface index','Index'],['Highest inbound','InBps'],['Highest outbound','OutBps']]) sort.append(new Option(name,key));
    sort.value = options.sort;
    sort.onchange = () => { options.sort = sort.value; render(); };
    const order = el('label','Sort by ');
    order.append(sort);
    filter.append(order);
    for (const [key,label] of [['onlyUp','Up interfaces only'],['logScale','Log scale']]) {
        const toggle = el('input');
        toggle.type = 'checkbox';
        toggle.checked = options[key];
        toggle.onchange = () => { options[key] = toggle.checked; render(); };
        const control = el('label',label);
        control.prepend(toggle);
        filter.append(control);
    }
    const stats = el('div',undefined,'tiles');
    const {section,body,button} = createTable(columns);
    const events = el('details',undefined,'details');
    const eventList = el('div');
    events.append(el('summary','Recent events'),eventList);
    panel.append(stats,filter,section,events);
    const view = {slot,panel,stats,body,events,eventList,columns,rowElements:new Map(),visible:[]};
    button.onclick = () => downloadTable(columns,view.visible,'monitor');
    return view;
}
function updateMonitorRows(view,rows,logScale) {
    const indexes = new Set(rows.map(row => row.Index));
    for (const [index,element] of view.rowElements) {
        if (!indexes.has(index)) {
            element.remove();
            view.rowElements.delete(index);
        }
    }
    let next = view.body.firstElementChild;
    for (const row of rows) {
        let element = view.rowElements.get(row.Index);
        if (!element) {
            element = el('tr');
            for (const key of view.columns) element.insertCell();
            view.rowElements.set(row.Index,element);
        }
        if (element === next) next = next.nextElementSibling;
        else view.body.insertBefore(element,next);
        for (const [index,key] of view.columns.entries()) {
            const cell = element.cells[index];
            if (key === 'InBps' || key === 'OutBps') updateMonitorRate(cell,key,row,logScale);
            else updateResultCell(cell,key,row[key]);
        }
    }
    view.visible = rows;
}
function renderMonitor(box,snap) {
    const slot = activeSlot();
    const options = rowFilters.get(slot) || {onlyUp:false,sort:'Index',logScale:false};
    rowFilters.set(slot,options);
    if (!monitorView || monitorView.slot !== slot || monitorView.panel.parentNode !== box) {
        // Keep the scroll container and controls mounted for the lifetime of this view.
        monitorView = createMonitorView(slot,options,tool.columns);
        box.replaceChildren(monitorView.panel);
    }

    setText(byId('updated'),new Date(snap.Time).toLocaleTimeString());
    const rows = snap.Rows || [];
    const device = snap.Device || snap.Address;
    const stats = [['Device',device,device],['Ports up',rows.filter(r => Number(r.OperStatus) === 1).length + ' / ' + rows.length],['Poll time',snap.PollMs + ' ms']];
    if (snap.CpuLoads?.length) stats.push(['CPU',Math.round(snap.CpuLoads.reduce((a,b) => a + b,0) / snap.CpuLoads.length) + '%']);
    if (snap.MemoryTotal && snap.MemoryUsed != null) stats.push(['Memory',Math.round(100 * snap.MemoryUsed / snap.MemoryTotal) + '%']);
    tiles(stats,monitorView.stats);
    const visible = rows.filter(r => !options.onlyUp || Number(r.OperStatus) === 1);
    visible.sort((a,b) => options.sort === 'Index' ? a.Index - b.Index : (b[options.sort] || 0) - (a[options.sort] || 0));
    updateMonitorRows(monitorView,visible,options.logScale);

    const events = snap.Events ?? [];
    const list = monitorView.eventList;
    monitorView.events.hidden = !events.length;
    for (const [index,event] of events.entries()) {
        const line = list.children[index];
        if (line) setText(line,event.Text);
        else list.append(el('p',event.Text));
    }
    while (list.children.length > events.length) list.lastElementChild.remove();
}
const socketOptions = {query:'',column:null,direction:1};
const syslogOptions = {query:'',column:'ReceivedUtc',direction:-1};
const resultTextOrder = new Intl.Collator(undefined,{numeric:true,sensitivity:'accent'});
let filteredView;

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

function sortedResultEntries(entries,column,direction) {
    if (!column) return entries;
    const address = column === 'LocalAddress' || column === 'RemoteAddress';
    const values = new Map(entries.map(entry => {
        const value = entry.row[column];
        if (value == null || value === '') return [entry,null];
        if (column === 'Severity' && entry.row.Priority != null) return [entry,entry.row.Priority % 8];
        return [entry,address ? socketAddressKey(value) : value];
    }));
    return entries.sort((a,b) => {
        const left = values.get(a), right = values.get(b);
        if (left === null || right === null) return Number(left === null) - Number(right === null);
        if (typeof left === 'number' && typeof right === 'number') return direction * (left - right);
        if (address && left !== right) return direction * (left < right ? -1 : 1);
        return direction * resultTextOrder.compare(a.row[column],b.row[column]);
    });
}

function resultRow(row,columns) {
    const tr = el('tr');
    for (const key of columns) updateResultCell(tr.insertCell(),key,row[key]);
    return tr;
}

function updateFilteredResults(view) {
    const {query,column,direction} = view.options;
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const entries = sortedResultEntries(view.entries.filter(entry => terms.every(term => entry.search.includes(term))),column,direction);
    view.visible = entries.map(entry => entry.row);
    hideCopyNotices();
    view.body.replaceChildren(...entries.map(entry => entry.element ??= resultRow(entry.row,view.columns)));
    for (const [index,key] of view.columns.entries()) {
        const cell = view.header.cells[index];
        if (key === column) cell.setAttribute('aria-sort',direction === 1 ? 'ascending' : 'descending');
        else cell.removeAttribute('aria-sort');
    }

    const count = entries.length, total = view.entries.length;
    const omitted = view.run?.omitted ?? 0;
    const noun = view.syslog ? 'message' : 'result';
    setText(byId('updated'),total ? (terms.length ? count.toLocaleString() + ' of ' + countLabel(total,noun) :
        countLabel(total + omitted,noun)) : '');
    if (view.download) view.download.disabled = !count;
    view.scroller.hidden = !total;
    view.empty.hidden = Boolean(count);
    const status = view.run?.status;
    view.empty.textContent = total ? (view.syslog ? 'No messages match this filter.' : 'No sockets match this filter.') :
        status === 'Completed' ? 'Completed with no results.' : status === 'Failed' ? 'Run failed.' :
        status === 'Stopped' ? 'Run stopped.' : running(view.run) ? (view.syslog ? 'Waiting for messages…' : 'Waiting for results…') : emptyMessages[view.id];
    view.omitted.hidden = !omitted;
    view.omitted.textContent = view.syslog ? 'Filtering and sorting cover the latest ' + total +
        ' messages. Download includes all unsaved messages.' : 'Showing the latest ' + total + ' rows.';
}

function createFilteredView(id,columns) {
    const syslog = id === 'syslog';
    const options = syslog ? syslogOptions : socketOptions;
    const panel = el('div',undefined,'filtered-results');
    const {section,body,button} = createTable(columns,false);
    if (syslog) section.classList.add('syslog-log');
    const scroller = section.querySelector('.scroll');
    const header = section.querySelector('thead').rows[0];
    const empty = el('div',undefined,'empty');
    const omitted = el('p',undefined,'details');
    const view = {id,syslog,options,panel,scroller,header,empty,omitted,columns,body,entries:[],visible:[]};
    for (const [index,key] of columns.entries()) {
        const button = el('button',labels[key] || key,'result-sort');
        button.type = 'button';
        const icon = el('span',undefined,'result-sort-indicator');
        icon.setAttribute('aria-hidden','true');
        button.append(icon);
        button.onclick = () => {
            options.direction = options.column === key ? -options.direction : 1;
            options.column = key;
            scroller.scrollTop = 0;
            updateFilteredResults(view);
        };
        header.cells[index].replaceChildren(button);
    }
    const label = el('label',syslog ? 'Filter messages' : 'Filter sockets');
    const search = el('input');
    search.type = 'search';
    search.value = options.query;
    search.oninput = () => {
        options.query = search.value;
        scroller.scrollTop = 0;
        updateFilteredResults(view);
    };
    label.append(search);
    const toolbar = el('div',undefined,'filterbar result-toolbar');
    toolbar.append(label);
    if (syslog) {
        view.info = el('div',undefined,'syslog-info');
        view.warning = el('p',undefined,'details field-warning');
        toolbar.append(view.info);
        section.prepend(view.warning);
    } else {
        view.download = button;
        button.onclick = () => downloadTable(columns,view.visible,id);
        toolbar.append(button);
    }
    section.prepend(toolbar);
    panel.append(section,empty,omitted);
    return view;
}

function renderFilteredResults(box,run) {
    if (filteredView?.id !== tool.id || filteredView.panel.parentNode !== box) {
        filteredView = createFilteredView(tool.id,tool.columns);
        box.replaceChildren(filteredView.panel);
    }
    const view = filteredView;
    view.run = run;
    if (view.syslog) {
        const info = [];
        if (run?.rate?.Dropped) info.push(run.rate.Dropped.toLocaleString() + ' dropped this run');
        if (run?.recording?.saved) info.push(countLabel(run.recording.saved,'message') + ' saved');
        setText(view.info,info.join(' · '));
        const warning = run?.evicted ? countLabel(run.evicted,'message') + ' evicted since last clear. The log keeps the newest messages.' :
            run?.logCapacity && run.logBytes >= run.logCapacity * 0.875 ? 'Large log in memory. Download before the oldest messages are evicted.' : '';
        view.warning.hidden = !warning;
        setText(view.warning,warning);
    }
    if (view.source !== run?.rows) {
        view.source = run?.rows;
        view.entries = (run?.rows ?? []).map(row => ({
            row,search:view.columns.map(key => row[key] ?? '').join('\n').toLowerCase()
        }));
        if (view.syslog) view.entries.reverse(); // Newest first for ties.
    }
    updateFilteredResults(view);
}

function tlsFingerprint(value) {
    return value?.match(/.{2}/g)?.join(':');
}

function tlsDate(value) {
    const date = new Date(value);
    return value && !Number.isNaN(date.getTime()) ? date.toISOString().replace('T',' ').replace(/\.\d{3}Z$/,' UTC') : value;
}

function tlsFields(entries) {
    const list = el('dl',undefined,'tls-fields');
    for (const [label,value] of entries) {
        if (value == null || value === '') continue;
        list.append(el('dt',label),el('dd',value));
    }
    return list;
}

function tlsHandshakeFields(handshake,leaf) {
    const fields = [
        ['Negotiated TLS',[handshake.Protocol,handshake.CipherSuite].filter(Boolean).join(' · ')],
        ['Leaf subject name',leaf.Name],
        ['Leaf issuer',leaf.IssuerName],
        ['Leaf valid from',tlsDate(leaf.ValidFrom)],
        ['Leaf expires',tlsDate(leaf.ValidTo)],
        ['Expiry warning',leaf.ExpiryWarning],
        ['Leaf SHA-256',tlsFingerprint(leaf.Fingerprint)]
    ];
    return tlsFields(fields.map(([label,value]) => [label,value || 'Unavailable']));
}

function appendTlsValidity(badges,cert) {
    const badge = {
        Expired:['Expired','Error'],
        NotYetValid:['Not yet valid','Error'],
        ExpiresSoon:['Expires soon','Warning']
    }[cert.ValidityStatus];
    if (badge) {
        const severity = cert.Issues?.find(issue => issue.Validity)?.Severity ?? badge[1];
        badges.append(tlsBadge(badge[0],severity));
    }
}

function tlsBadge(text,tone) {
    const badge = el('span',text,'tls-badge');
    badge.dataset.tone = tone;
    return badge;
}

const tlsRevocationStatus = {
    Good:['Good','Good'], Revoked:['Revoked','Error'], Unknown:['Could not check','Warning'],
    NotApplicable:['Not applicable','Neutral'], Skipped:['Not checked','Neutral']
};

function tlsRevocationSummary(result) {
    const section = el('section',undefined,'tls-view');
    const [label,tone] = tlsRevocationStatus[result.Status];
    section.append(el('h3','Revocation'),tlsBadge(label,tone),el('p',result.Detail,'tls-endpoint'));
    return section;
}

function appendTlsAltNames(view,names,source) {
    if (!names) return;
    const details = el('details',undefined,'tls-raw tls-alt-names');
    details.dataset.detail = source + '-alt-names';
    details.append(el('summary','Subject alternative names'),el('pre',names));
    view.append(details);
}

function tlsFindings(findings) {
    const list = el('ul',undefined,'tls-findings');
    for (const finding of findings) {
        const item = el('li',finding.Message);
        item.dataset.tone = finding.Severity;
        list.append(item);
    }
    return list;
}

function tlsDownloads(runId,selection,bundle) {
    const formats = [['pem','PEM'],['pkcs7','PKCS#7'],['pkcs12','PKCS#12 (certificates only)']];
    if (!bundle) formats.splice(1,0,['der','DER'],['base64','Base64 DER']);
    const group = el('div',undefined,'tls-downloads downloads');
    group.append(el('span',bundle ? 'Download all' : 'Download certificate'));
    for (const [format,label] of formats) {
        const download = el('a',label);
        download.href = `/tools/tls/export/${runId}/${selection}/${format}`;
        download.download = '';
        group.append(download);
    }
    return group;
}

function tlsCertificate(cert,open,runId,index,view='') {
    const card = el('details',undefined,'tls-cert');
    card.dataset.detail = view + 'cert-' + index + '-' + cert.Fingerprint;
    card.open = open;
    const title = el('summary');
    const heading = el('span',undefined,'tls-cert-name');
    if (cert.Role) heading.append(el('small',cert.Role));
    heading.append(el('strong',cert.Name || cert.Subject));
    const tone = cert.Source === 'Missing from handshake' ? 'Warning' : 'Neutral';
    title.append(heading);
    if (cert.Source !== 'File') title.append(tlsBadge(cert.Source,tone));
    appendTlsValidity(title,cert);
    if (cert.Revocation) {
        const [label,tone] = tlsRevocationStatus[cert.Revocation.Status];
        title.append(tlsBadge('Revocation: ' + label,tone));
    }
    const otherIssues = cert.Issues?.filter(issue => !issue.Validity);
    if (otherIssues?.length || cert.ChainStatus?.length) {
        const error = cert.ChainStatus?.length || otherIssues.some(issue => issue.Severity === 'Error');
        title.append(tlsBadge(error ? 'Check failed' : 'Warning',error ? 'Error' : 'Warning'));
    }
    card.append(title);
    const details = el('div',undefined,'tls-cert-body');
    if (cert.Issues?.length) details.append(tlsFindings(cert.Issues));
    const positions = cert.PresentedPosition?.join(', ');
    details.append(tlsFields([
        ['Subject',cert.Subject], ['Issuer',cert.Issuer], ['Sent position',positions], ['Trust path position',cert.PathPosition],
        ['Valid from',tlsDate(cert.ValidFrom)], ['Valid until',tlsDate(cert.ValidTo)],
        ['Expiry warning',cert.ExpiryWarning],
        ['Subject alternative names',cert.SubjectAltNames], ['Public key',[cert.KeyAlgorithm,cert.KeySize && cert.KeySize + ' bits'].filter(Boolean).join(' · ')],
        ['Signature',cert.SignatureAlgorithm], ['Basic constraints',cert.BasicConstraints], ['Key usage',cert.KeyUsage],
        ['Extended key usage',cert.ExtendedKeyUsage], ['Issuer and OCSP URLs',cert.AuthorityInformationAccess],
        ['Serial number',cert.SerialNumber], ['SHA-256 fingerprint',tlsFingerprint(cert.Fingerprint)],
        ['Path checks',cert.ChainStatus?.join(', ')],
        ['Revocation source',cert.Revocation?.Method], ['Revocation details',cert.Revocation?.Detail],
        ['Revocation last update',tlsDate(cert.Revocation?.ThisUpdate)], ['Revocation next update',tlsDate(cert.Revocation?.NextUpdate)],
        ['Revoked at',tlsDate(cert.Revocation?.RevokedAt)], ['Revocation reason',cert.Revocation?.Reason]
    ]));
    details.append(tlsDownloads(runId,index,false));
    for (const [key,label,value] of [
        ['x509','X.509 certificate details',cert.CertificateText], ['pem','PEM certificate',cert.Pem]
    ]) {
        if (!value) continue;
        const raw = el('details',undefined,'tls-raw');
        raw.dataset.detail = view + key + '-' + index + '-' + cert.Fingerprint;
        raw.append(el('summary',label),el('pre',value));
        details.append(raw);
    }
    card.append(details);
    return card;
}

function tlsReportActions(runId) {
    const actions = el('div',undefined,'tls-report-actions');
    const format = el('select');
    format.setAttribute('aria-label','Report format');
    for (const [value,label] of [['text','Plain text'],['markdown','Markdown'],['html','HTML'],['json','JSON']]) {
        const option = el('option',label);
        option.value = value;
        format.append(option);
    }
    actions.append(format);
    const flags = new Map();
    for (const [key,label] of [['details','Full details'],['pem','Include PEM'],['raw','Include raw details']]) {
        const wrapper = el('label');
        const checkbox = el('input');
        checkbox.type = 'checkbox';
        wrapper.append(checkbox,document.createTextNode(label));
        actions.append(wrapper);
        flags.set(key,checkbox);
    }
    const copy = el('button','Copy report');
    copy.type = 'button';
    const download = el('a','Download report');
    download.download = '';
    const update = () => {
        const query = new URLSearchParams();
        for (const [key,checkbox] of flags) if (checkbox.checked) query.set(key,'1');
        const settings = query.toString();
        download.href = '/tools/tls/report/' + runId + '/' + format.value + (settings ? '?' + settings : '');
    };
    actions.addEventListener('change',update);
    update();
    copy.onclick = async () => {
        try {
            const response = await fetch(download.getAttribute('href'),{cache:'no-store'});
            if (!response.ok) throw Error();
            await copyToClipboard(copy,await response.text());
        } catch {
            showCopyNotice(copy,'Report unavailable');
        }
    };
    actions.append(copy,download);
    return actions;
}

function renderTls(box,run) {
    const report = run.tls;
    const previous = box.querySelector('.tls-results');
    const priorDetails = previous?.dataset.run === run.id
        ? new Map(Array.from(previous.querySelectorAll('details[data-detail]'),node => [node.dataset.detail,node.open])) : null;
    const panel = el('div',undefined,'tls-results');
    panel.dataset.run = run.id;
    panel.append((priorDetails && previous.querySelector('.tls-report-actions')) || tlsReportActions(run.id));
    if (report.Revocation) panel.append(tlsRevocationSummary(report.Revocation));
    if (report.File?.Request) {
        const {Name,Format,Request} = report.File;
        const card = el('section',undefined,'tls-chain');
        const signature = Request.SignatureValid;
        card.append(el('h3',Name),el('p',Format,'tls-endpoint'),
            tlsBadge(signature == null ? 'Signature check unavailable' : signature ? 'Self-signature verified' : 'Self-signature invalid',
                signature == null ? 'Neutral' : signature ? 'Good' : 'Error'),
            tlsFields([['Subject',Request.Subject || 'Empty subject'],
                ['Public key',[Request.KeyAlgorithm,Request.KeySize && `${Request.KeySize} bits`,Request.Curve].filter(Boolean).join(' · ')],
                ['Signature algorithm',Request.SignatureAlgorithm]]));
        if (Request.Extensions?.length) {
            card.append(el('h4','Requested extensions'),tlsFields(Request.Extensions.map(extension =>
                [`${extension.Name} (${extension.Oid})${extension.Critical ? ' · Critical' : ''}`,extension.Value])));
        }
        const pem = el('details',undefined,'tls-raw');
        pem.dataset.detail = 'csr-pem';
        pem.append(el('summary','PEM request'),el('pre',Request.Pem));
        const download = el('button','Download PEM');
        download.type = 'button';
        download.onclick = () => downloadBlob(new Blob([Request.Pem]),'request.csr');
        card.append(download,pem);
        panel.append(card);
    } else if (report.File) {
        const {Name,Format,Certificates} = report.File;
        const file = el('section',undefined,'tls-chain');
        file.append(el('h3',Name),el('p',Format + ' · ' + Certificates.length +
            (Certificates.length === 1 ? ' certificate' : ' certificates'),'tls-endpoint'));
        if (Certificates.length > 1) file.append(tlsDownloads(run.id,'all',true));
        for (const [index,cert] of Certificates.entries()) file.append(tlsCertificate(cert,index === 0,run.id,index));
        panel.append(file);
    } else appendTlsHandshakeReport(panel,report,run.id);
    const readiness = tlsPostQuantum(report.PostQuantum,report.File?.Certificates ?? tlsChainCertificates(report.Local));
    const views = panel.querySelector(':scope > .tls-views');
    if (readiness && views) views.after(readiness);
    else if (readiness) panel.append(readiness);
    if (priorDetails) {
        for (const node of panel.querySelectorAll('details[data-detail]')) {
            if (priorDetails.has(node.dataset.detail)) node.open = priorDetails.get(node.dataset.detail);
        }
    }
    box.replaceChildren(panel);
}

function appendTlsHandshakeReport(panel,report,runId) {
    const local = report.Local;
    const external = report.External;
    if (report.Comparison) {
        const same = report.Comparison === 'Match';
        const comparison = el('div',undefined,'tls-comparison');
        comparison.append(tlsBadge(same ? 'Same leaf certificate' : 'Different leaf certificates',same ? 'Good' : 'Warning'));
        if (!same) comparison.append(el('p','TLS interception, different backends, or certificate rotation can explain the difference.'));
        panel.append(comparison);
    }
    const views = el('div',undefined,'tls-views');
    const localSummary = el('section',undefined,'tls-view');
    localSummary.append(el('h3','Local handshake'));
    const target = local?.Endpoint || [report.ComputerName,'port ' + report.Port].join(' · ');
    localSummary.append(el('p',target,'tls-endpoint'));
    if (local) {
        const badges = el('div',undefined,'tls-badges');
        badges.append(
            local.NameMatches == null ? tlsBadge('Name check unavailable','Neutral') :
                tlsBadge(local.NameMatches ? 'Name matches' : 'Name mismatch',local.NameMatches ? 'Good' : 'Error'),
            local.Trusted == null ? tlsBadge('Trust unavailable','Neutral') :
                tlsBadge(local.Trusted ? 'Trusted path' : 'Path validation failed',local.Trusted ? 'Good' : 'Error')
        );
        appendTlsValidity(badges,local.Leaf);
        localSummary.append(badges,tlsHandshakeFields(local,local.Leaf));
        appendTlsAltNames(localSummary,local.Leaf.SubjectAltNames,'local');
        const connection = [local.ServerName && 'Server name ' + local.ServerName,
            local.Address && 'Connected IP ' + local.Address].filter(Boolean).join(' · ');
        if (connection) localSummary.append(el('p',connection,'tls-endpoint'));
    } else {
        localSummary.append(tlsFindings([{Severity:'Error',Message:report.LocalError}]));
    }
    views.append(localSummary);
    if (external || report.ExternalError) {
        const remoteSummary = el('section',undefined,'tls-view');
        remoteSummary.append(el('h3','External handshake'),el('p',external ? external.Endpoint + ' · Domainee' : 'Domainee','tls-endpoint'));
        if (external) {
            const badges = el('div',undefined,'tls-badges');
            if (external.Authorized != null) badges.append(tlsBadge(
                external.Authorized ? 'Trusted by Domainee' : 'Provider validation failed',external.Authorized ? 'Good' : 'Error'));
            appendTlsValidity(badges,external);
            remoteSummary.append(badges,tlsHandshakeFields(external,external));
            appendTlsAltNames(remoteSummary,external.SubjectAltNames?.join('\n'),'external');
            if (external.AuthorizationError) remoteSummary.append(tlsFindings([{Severity:'Error',Message:external.AuthorizationError}]));
        } else {
            remoteSummary.append(tlsFindings([{Severity:'Warning',Message:report.ExternalError}]));
        }
        views.append(remoteSummary);
    }
    panel.append(views);
    if (local) {
        const chain = el('section',undefined,'tls-chain');
        const hasPresentedList = local.PresentedCount != null;
        chain.append(el('h3','Peer certificates'));
        if (hasPresentedList) {
            chain.append(el('p',`${local.PresentedCount} sent by the server.`,'tls-endpoint'));
        } else {
            chain.append(el('p','The server’s certificate list was unavailable from the local TLS provider. ' +
                'Try inspecting the same endpoint from a machine with a different TLS provider.','tls-endpoint'));
        }
        if (local.ChainStatus?.length) chain.append(tlsFields([['Path checks',local.ChainStatus.join(', ')]]));
        if (local.Findings?.length) chain.append(tlsFindings(local.Findings));
        if (local.PresentedCount > 1) chain.append(tlsDownloads(runId,'all',true));
        const path = [];
        for (const [index,cert] of local.Certificates.entries()) {
            if (cert.Source === 'Presented' || cert.Source === 'Peer leaf') {
                chain.append(tlsCertificate(cert,index === 0,runId,index));
            } else if (!hasPresentedList && cert.Role === 'Leaf') {
                chain.append(tlsCertificate({...cert,Source:'Peer leaf'},true,runId,index));
            }
            if (cert.PathPosition != null) path.push({index,cert});
        }
        panel.append(chain);
        if (path.length) {
            const trust = el('details',undefined,'tls-chain');
            trust.dataset.detail = 'local-trust-path';
            trust.open = !hasPresentedList && path.length > 1;
            trust.append(el('summary','Trust path'),
                el('p','Trust uses this machine’s certificate store.','tls-endpoint'),
                tlsDownloads(runId,'path',true));
            path.sort((a,b) => a.cert.PathPosition - b.cert.PathPosition);
            for (const {index,cert} of path) trust.append(tlsCertificate(cert,false,runId,index,'path-'));
            panel.append(trust);
        }
    }
    if (external?.Certificates?.length) {
        const chain = el('details',undefined,'tls-external-chain');
        chain.dataset.detail = 'external-chain';
        chain.append(el('summary','Certificate chain reported by Domainee'));
        for (const cert of external.Certificates) {
            chain.append(tlsFields([
                ['Subject',cert.Name], ['Issuer',cert.IssuerName], ['Valid from',tlsDate(cert.ValidFrom)],
                ['Valid until',tlsDate(cert.ValidTo)], ['Serial number',cert.SerialNumber], ['SHA-256 fingerprint',tlsFingerprint(cert.Fingerprint)]
            ]));
        }
        panel.append(chain);
    }
}

const tlsKeyExchangeTones = {Preferred:'Good',LargeHelloBlocked:'Warning'};
const tlsChainTones = {PostQuantum:'Good',Mixed:'Good',Unacceptable:'Error'};
const tlsCertificateTones = {PostQuantum:'Good',Unacceptable:'Error'};

function tlsChainCertificates(local) {
    const certificates = local?.Certificates ?? [];
    const path = certificates.filter(cert => cert.PathPosition != null).sort((a,b) => a.PathPosition - b.PathPosition);
    return path.length ? path : certificates.filter(cert => cert.Role !== 'Extra certificate');
}

function tlsPostQuantum(readiness,certificates) {
    if (!readiness?.Summary?.length) return null;
    const section = el('section',undefined,'tls-chain tls-pq');
    const heading = el('div',undefined,'field-caption');
    heading.append(el('h3','Post-quantum readiness'),createHelpBubble('Post-quantum readiness',
        'Hybrid key exchange combines ML-KEM with a classical group, so recorded traffic stays protected against a future quantum computer. ' +
        'NIST IR 8547 deprecates RSA, ECDSA, and EdDSA after 2030 and disallows them after 2035. ' +
        'Public certificate authorities do not issue post-quantum certificates yet, so a classical-only chain is expected today ' +
        'and is not something the server operator can change.'));
    section.append(heading);
    const {KeyExchange,Chain} = readiness;
    const verdicts = el('div',undefined,'tls-pq-verdicts');
    for (const [part,tones] of [[KeyExchange,tlsKeyExchangeTones],[Chain,tlsChainTones]]) {
        if (!part?.Summary) continue;
        const [label,...rest] = part.Summary.split(': ');
        const line = el('p',undefined,'tls-pq-verdict');
        line.append(el('span',label),tlsBadge(rest.join(': ') || part.Status,tones[part.Status] || 'Neutral'));
        verdicts.append(line);
    }
    section.append(verdicts);
    for (const advice of KeyExchange?.Advice ?? []) section.append(el('p',advice,'tls-endpoint tls-pq-advice'));
    if (KeyExchange?.Groups?.length) {
        const groups = el('details',undefined,'tls-raw tls-pq-groups');
        groups.dataset.detail = 'pq-groups';
        groups.append(el('summary','Key exchange groups'),tlsFields([
            ...KeyExchange.Groups.map(group => [`${group.Group} (${group.Code})`,
                [group.Obsolete && group.Result === 'Supported' ? 'Supported, obsolete draft' : group.Result,group.Detail].filter(Boolean).join(' · ')]),
            ['Chosen when offered with X25519',KeyExchange.PreferredGroup]
        ]));
        section.append(groups);
    }
    const audited = certificates.filter(cert => cert.PostQuantum);
    if (audited.length) {
        const chain = el('details',undefined,'tls-raw tls-pq-chain');
        chain.dataset.detail = 'pq-chain';
        chain.open = Chain?.Status === 'Unacceptable';
        chain.append(el('summary','Certificate algorithms'));
        const list = tlsFields(audited.map(cert => {
            const audit = cert.PostQuantum;
            const signature = audit.SignatureStatus === 'Not relied on (self-signed)' ? audit.Signature + ' (self-signed, not relied on)' : audit.Signature;
            return [[cert.Role,cert.Name || cert.Subject].filter(Boolean).join(' · '),
                ['Key ' + audit.Key,'Signature ' + signature,[audit.Timeline,...(audit.Reasons ?? [])].join(' · ')].join('\n')];
        }));
        for (const [index,value] of Array.from(list.querySelectorAll('dd')).entries()) {
            value.dataset.tone = tlsCertificateTones[audited[index].PostQuantum.Status] || 'Neutral';
        }
        chain.append(list);
        section.append(chain);
    }
    return section;
}

function createRowToggle() {
    const button = el('button','Show all rows','show-rows');
    button.type = 'button';
    button.onclick = () => {
        const list = button.previousElementSibling;
        const compact = list.classList.toggle('compact');
        button.textContent = compact ? 'Show all rows' : 'Show fewer rows';
        if (compact) list.scrollIntoView?.({block:'nearest'});
    };
    return button;
}
const rowToggles = new Map();
// A finished result shows every row, so a full-page screenshot includes it. A list that is still
// growing, or has more than 100 rows, scrolls in a short box with a button that opens it.
function fitLists() {
    const slot = activeSlot(), results = byId('results');
    let tables = 0;
    for (const list of results.closest('.output').querySelectorAll('.scroll,.discovery-events,.snmp-pins ul')) {
        const table = list.classList.contains('scroll') && list.querySelector('table');
        // Many tables are rebuilt on each update, so their buttons are kept by tool tab and position.
        const key = table && results.contains(list) ? slot + '/' + tables++ : null;
        const panel = list.closest('.trace-panel,.trace-readings');
        const live = panel ? 'live' in panel.dataset : running(runs[slot]);
        // Each limit is more than the short box can show, so the button always has rows to reveal.
        const rows = table ? table.rows.length - (table.tHead?.rows.length || 0) : list.children.length;
        const long = rows > (!live ? 100 : table ? 25 : 8);
        let toggle = key ? rowToggles.get(key) : list.rowToggle;
        if (long && !toggle) {
            toggle = createRowToggle();
            if (key) rowToggles.set(key,toggle); else list.rowToggle = toggle;
        }
        list.classList.toggle('compact',long && toggle.textContent === 'Show all rows');
        if (!long) toggle?.remove();
        else if (list.nextSibling !== toggle) list.after(toggle);
    }
}
function render() {
    const focused = document.activeElement;
    renderResults();
    fitLists();
    if (focused?.classList.contains('show-rows') && focused.isConnected) focused.focus({preventScroll:true});
}
function renderWhoisResult(result,box,runId) {
    const panel = el('section',undefined,'whois-result');
    panel.dataset.run = runId;
    const labels = {
        Target:'Target',TargetType:'Type',Protocol:'Protocol',Server:'Server',Name:'Registered name',Handle:'Handle',
        Registrar:'Registrar',Organization:'Organization',Registry:'Regional registry',Country:'Country',Range:'Range',
        Cidr:'CIDR',Status:'Registration status',Created:'Created',Updated:'Updated',Expires:'Expires',
        NameServers:'Name servers',Dnssec:'DNSSEC',AbuseContact:'Abuse contact',ReferralChain:'Referral chain'
    };
    const status = {Found:'Registration found',NotFound:'Registration not found',Unparsed:'See the raw response for registration details'}[result.LookupStatus];
    const rows = el('dl');
    const report = [status];
    for (const [key,label] of Object.entries(labels)) {
        const values = [].concat(result[key] ?? []).filter(value => value !== '');
        if (!values.length) continue;
        const items = el('dd');
        for (const value of values) items.append(createCopyValue(String(value),label));
        rows.append(el('dt',label),items);
        report.push(label + ': ' + values.join(', '));
    }
    panel.append(el('h3',status,'subheading'),rows);
    for (const notice of result.Notices ?? []) {
        panel.append(el('p',notice,'details'));
        report.push(notice);
    }
    panel.append(createCopyValue(report.join('\n'),'result','Copy result'));
    if (result.Raw) {
        const details = el('details',undefined,'dns-raw whois-raw');
        details.append(el('summary','Raw response'));
        const fill = () => {
            if (details.childElementCount > 1) return;
            details.append(createCopyValue(result.Raw,'raw response','Copy raw response'),el('pre',result.Raw));
        };
        details.open = box.querySelector('.whois-result')?.dataset.run === runId &&
            Boolean(box.querySelector('.whois-raw')?.open);
        if (details.open) fill();
        details.addEventListener('toggle',() => { if (details.open) fill(); });
        panel.append(details);
    }
    return panel;
}
function renderResults() {
    if (tool.id === 'certificate-tools') return;
    const box = byId('results'), run = runs[activeSlot()];
    const scanProgress = byId('scan-progress');
    const progress = tool.id !== 'scan' || !running(run) ? '' : run.status === 'Stopping' ? 'Stopping…' : 'Scanning…';
    if (scanProgress.textContent !== progress) scanProgress.textContent = progress;
    const fileProblem = tool.id === 'tls' && byId('tls-file-problem');
    const fileFailure = fileProblem && ['Local file','Pasted text'].includes(run?.settings?.TlsSource) && run.status === 'Failed';
    if (fileProblem) setText(fileProblem,fileFailure && fileProblem.dataset.dismissedRun !== run.id ? run.message : '');
    const problem = run?.monitor?.Error || run?.live?.Error || (fileFailure ? '' : run?.message);
    const warnings = tool.id === 'bandwidth' ? (run?.warnings ?? []) : [];
    const problemBox = byId('problem');
    problemBox.classList.toggle('bandwidth-warnings',warnings.length > 1);
    setText(problemBox,[warnings.includes(problem) ? '' : problem,...warnings].filter(Boolean).join('\n'));
    if (tool.id === 'snmp') {
        renderSnmpBrowser(box,run,byId('settings'));
        return;
    }
    if (run?.monitor) {
        renderMonitor(box,run.monitor);
        return;
    }
    monitorView = null;
    if (tool.id === 'dnsserver') {
        const draft = forms.get(activeSlot())?.dataset;
        if (running(run) && draft?.dirty === 'true' && draft.revision && draft.revision !== dnsServerRevision(run)) {
            byId('problem').textContent = 'The active configuration changed. Download your draft and reload the page before applying it.';
        }
        return;
    }
    if (tool.id === 'discovery' && typeof createDiscoveryView === 'function') {
        if (!discoveryView) discoveryView = createDiscoveryView();
        if (box.firstChild !== discoveryView.panel) box.replaceChildren(discoveryView.panel);
        updateDiscoveryView(discoveryView,run);
        return;
    }
    if (tool.id === 'sockets' || tool.id === 'syslog') {
        renderFilteredResults(box,run);
        return;
    }
    filteredView = null;
    byId('updated').textContent = '';
    if (tool.id === 'scan' && run?.rows?.length) {
        renderScan(box,run);
        return;
    }
    scanView = null;
    const oldImg = box.querySelector('img');
    const previousScroll = box.querySelector('.scroll')?.scrollTop || 0;
    const nodes = [];
    if (tool.id === 'tftpclient') {
        const transfer = activeTftpTransfer();
        const status = transfer?.status;
        byId('problem').textContent = tftpClient.error || (status === 'Failed' ? transfer.message : '');
        let message = tftpClient.submitting || tftpClient.awaiting ? 'Starting transfer…' : emptyMessages.tftpclient;
        if (activeTftp(transfer)) message = status + '…';
        if (status === 'Stopped') message = transfer.message;
        if (status === 'Completed') {
            const upload = transfer.operation === 'put';
            const path = upload ? transfer.remoteFile : transfer.localFile;
            box.replaceChildren(tiles([
                [upload ? 'Uploaded to' : 'Downloaded to',path,path],
                ['Bytes transferred',transfer.bytes.toLocaleString(),transfer.bytes]
            ]));
        } else box.replaceChildren(el('div',message,'empty'));
        return;
    }
    if (tool.id === 'tls' && run?.tls) {
        renderTls(box,run);
        return;
    }
    if (run?.dns) {
        nodes.push(dnsReadings(run,box));
    } else if (tool.id === 'discovery-sender' && run?.sender && Object.keys(run.sender).length) {
        const rows = Object.values(run.sender).map(row => ({
            ...row,
            Protocol:row.Protocol === 'UBNT' ? 'UBDP' : row.Protocol,
            LastSend:row.Time ? printable('Time',row.Time) : null,
            NextSend:run.status !== 'Running' ? null :
                row.AwaitingProbe ? 'On probe' : row.NextSend ? printable('Time',row.NextSend) : null
        }));
        nodes.push(table(tool.columns,rows,null));
    } else if (tool.id === 'traceroute' && run?.rows?.length) {
        tracerouteReadings(run, box);
        return;
    } else if (tool.id === 'whois' && run?.rows?.length) {
        nodes.push(renderWhoisResult(run.rows[0],box,run.id));
    } else if (['ntp','ntpserver','ntpcontrol','ntplistener'].includes(tool.id) && (run?.rows?.length || run?.listening) && typeof ntpReadings === 'function') {
        byId('updated').textContent = countLabel(run.rows.length + run.omitted,{ntp:'reply',ntpcontrol:'server'}[tool.id] || 'event');
        nodes.push(ntpReadings(tool.id,run,box));
        if (run.omitted) nodes.push(el('p','Showing the latest ' + run.rows.length + ' events.','details'));
    } else if (ownsDhcpTabs(tool.id) && run?.rows?.length) {
        byId('updated').textContent = countLabel(run.rows.length + run.omitted,'event');
        if (tool.id === 'dhcpserver' && running(run) && run.leases) {
            nodes.push(el('h3','Active leases (' + run.leases.length + ')','subheading'));
            if (run.leases.length) {
                const leases = run.leases.map(lease => ({
                    IPAddress:lease.Address, MACAddress:lease.ClientMac, Expires:dhcpDate.format(new Date(lease.ExpiresAt))
                }));
                nodes.push(table(['IPAddress','MACAddress','Expires'],leases,'dhcp-leases'));
            }
        }
        nodes.push(dhcpReadings(run,box));
        if (run.omitted) nodes.push(el('p','Showing the latest ' + run.rows.length + ' events.','details'));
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
            byId('updated').textContent = countLabel(run.rows.length + run.omitted,'result');
            if (tool.id === 'subnetcalc') {
                const row = run.rows[0];
                nodes.push(subnetResults(tool.columns,row));
                if (row.Subnets?.length) {
                    nodes.push(el('h3',countLabel(row.Subnets.length,'/' + row.PrefixLength + ' network') + ' in ' + row.SubnetParent,'subheading'));
                    nodes.push(table(['Cidr','FirstUsableAddress','LastUsableAddress','BroadcastAddress'],row.Subnets,'subnetcalc-networks'));
                }
                if (row.Hosts?.length) {
                    nodes.push(el('h3',countLabel(row.Hosts.length,'usable host') + ' in ' + row.Cidr,'subheading'));
                    nodes.push(table(['IPAddress'],row.Hosts.map(address => ({IPAddress:address})),'subnetcalc-hosts'));
                }
            } else {
                if (tool.id === 'tcp') nodes.push(tiles([['Open',run.rows.filter(r => r.Reachable).length],['Unreachable',run.rows.filter(r => !r.Reachable).length]]));
                if (tool.id === 'bandwidth') nodes.push(el('h3','Run summary','subheading'));
                let columns = tool.columns;
                if (tool.id === 'bandwidth') columns = columns.filter(key => !key.startsWith('Remote') || run.rows.some(row => row[key] != null));
                if (tool.id === 'snmpserver' && !run.rows.some(row => row.Operation === 'Set')) {
                    columns = columns.filter(key => !['Type','OldValue','NewValue'].includes(key));
                }
                nodes.push(table(columns,run.rows));
            }
        }
        if (run?.omitted) nodes.push(el('p','Showing the latest ' + run.rows.length + ' rows.','details'));
    }
    if (!nodes.length && !(ownsDhcpTabs(tool.id) && run?.status === 'Failed' && run.message)) {
        const failure = tool.id === 'dhcp' ? 'The DHCP client stopped unexpectedly. Check the PowerShell session hosting the web UI for details, then retry.' : 'Run failed.';
        const text = run?.status === 'Completed' ? 'Completed with no results.' : run?.status === 'Failed' ? failure :
            run?.status === 'Stopped' ? 'Run stopped.' : running(run) ? 'Waiting for results…' : emptyMessages[tool.id];
        nodes.push(el('div',text,'empty'));
    }
    box.replaceChildren(...nodes);
    if (run?.dns) updateDnsClock();
    fitLists();
    const scroll = box.querySelector('.scroll');
    if (scroll) scroll.scrollTop = previousScroll;
}
function refreshDhcpAccess(id) {
    const access = catalog.dhcpAccess;
    const server = id === 'dhcpserver';
    byId('dhcp-access-title').textContent = access.windows ? 'Administrator access required' : 'Packet privileges required';
    const note = byId('dhcp-access-hint');
    note.dataset.dhcpTool = id;
    note.textContent = server ? catalog.dhcpServerAccess?.reason || 'Restart Network Tools to load DHCP server support.' :
        access.canElevate ? 'Approve the Windows prompt to use DHCP in this session.' :
            access.windows ? 'Start Network Tools from an administrator PowerShell session.' : 'Start Network Tools with CAP_NET_RAW or from a root PowerShell session.';
    if (!server && access.windows) {
        if (access.xdp?.reason) note.append(' ',access.xdp.reason);
        appendXdpInstallAction(note, access.xdp);
    }
    byId('dhcp-elevate').hidden = server || !access.canElevate;
}

function prefillSlot(t,prefill) {
    if (ownsDhcpTabs(t.id)) {
        const list = tabs[t.id];
        const idle = [selected[t.id],...list].find(slot => list.includes(slot) && !closingTabs.has(slot) && !running(runs[slot]));
        if (idle) return idle;
        if (tabs.dhcp.length + tabs.dhcpserver.length >= catalog.dhcpTabLimit) return null;
        const slot = randomId();
        list.push(slot);
        return slot;
    }
    if (tabs[t.id]) return tabs[t.id].includes(prefill.tab) && !closingTabs.has(prefill.tab) ? prefill.tab : null;
    return t.id;
}
function applyPendingPrefills() {
    for (const prefill of agentState.prefills) {
        if (!appliedPrefills.has(prefill.ticket)) applyAgentPrefill(prefill);
    }
}
let deferredSnmpTicket;
async function applyAgentPrefill(prefill) {
    const t = catalog.tools.find(item => item.id === prefill.tool);
    if (!t) return;
    if (capabilityLoad && t.id !== 'discovery-sender' && (t.id === 'discovery' ||
        ['InterfaceName','UseEthernet','UseNpcap'].some(key => Object.hasOwn(prefill.values,key)))) {
        await capabilityLoad;
    }
    if (appliedPrefills.has(prefill.ticket) || !agentState.prefills.some(item => item.ticket === prefill.ticket)) return;
    const slot = prefillSlot(t,prefill);
    if (!slot) return;
    const snmp = t.id === 'snmpserver';
    const defer = snmp && running(runs[slot]);
    if (defer && deferredSnmpTicket === prefill.ticket) return;
    if (snmp && tool !== t) {
        history.pushState(null,'','#' + t.id);
        openTool();
    }
    // Leave the ticket pending in the agent snapshot while the listener owns the form.
    if (defer) {
        deferredSnmpTicket = prefill.ticket;
        return;
    }
    if (snmp) {
        deferredSnmpTicket = undefined;
        byId('settings').syncSnmpRun(runs[slot]);
    }
    appliedPrefills.add(prefill.ticket);
    const snmpJson = snmp && Object.hasOwn(prefill.values,'OidJson');
    const values = snmpJson ? {...prefill.values,Mode:'Custom'} : prefill.values;
    let form = forms.get(slot);
    if (!form) {
        form = buildForm(t,slot);
        if (t.id === 'dnsserver') syncDnsServer(form,runs[slot]);
        else fillForm(form,runs[slot]?.settings,t.id === 'monitor');
        forms.set(slot,form);
    }
    // Apply fields in the form's own order and run each field's listeners before the next one, so a field
    // that depends on an earlier one (for example, Npcap after the adapter) keeps the agent's value.
    const keys = [...t.fields.filter(key => Object.hasOwn(values,key)),
        ...Object.keys(values).filter(key => !t.fields.includes(key))];
    const changed = [];
    for (const key of keys) {
        if (t.id === 'traceroute' && key === 'Peers') {
            traceWorkspace.prefillPeers(values[key]);
            continue;
        }
        const picker = form.protocolPickers?.get(key);
        const field = picker?.field || form.elements.namedItem(key);
        if (!field) continue;
        // The discovery sender holds its protocol selection until its capability check finishes.
        if (picker && !form.refreshDiscoverySender) picker.select(values[key]);
        else if (snmpJson && key === 'OidJson') form.showSnmpJson(values.OidJson);
        else fillForm(form,{[key]:values[key]});
        field.dispatchEvent(new Event('input',{bubbles:true}));
        field.dispatchEvent(new Event('change',{bubbles:true}));
        changed.push(field);
    }
    form.dataset.agentTicket = prefill.ticket;
    holdAgentStart(form);
    form.dataset.agentReview = String(Date.now() + agentReviewMs);
    setTimeout(controls,agentReviewMs + 50);
    if (tabs[t.id]) {
        selected[t.id] = slot;
        if (!ownsDhcpTabs(t.id)) sessionStorage.setItem('network-tools.' + t.id,slot);
    }
    if (tool !== t) location.hash = '#' + t.id;
    else if (tabs[t.id]) selectTab(t.id,slot);
    else controls();
    // Let adapter-dependent capabilities settle before deciding what is hidden.
    if (form.refreshDiscoverySender) {
        form.refreshDiscoverySender();
        await form.discoverySenderSettled();
    }
    for (const field of changed) {
        for (let section = field.parentElement?.closest('details'); section && form.contains(section); section = section.parentElement?.closest('details')) {
            section.open = true;
        }
    }
    // Fields that other settings hide stay invisible and aren't submitted, so tell the agent about them.
    const hidden = Object.keys(prefill.values).filter(key => {
        const field = form.protocolPickers?.get(key)?.field || form.elements.namedItem(key);
        return field && (field.disabled || field.closest('[hidden]'));
    });
    const firstVisible = changed.find(field => !field.disabled && !field.closest('[hidden]'));
    if (t.id === 'dnsserver') form.dataset.dirty = 'true';
    setTimeout(() => firstVisible?.scrollIntoView?.({block:'nearest'}),50);
    // The server holds starts from when this confirmation arrives, so the button waits that long too.
    fetch('/agent/prefill/' + prefill.ticket,{method:'POST',headers:{'Content-Type':'application/json','X-Network-Tools':'1'},
        body:JSON.stringify({tab:slot,hidden})}).then(response => {
        if (!response.ok || form.dataset.agentTicket !== prefill.ticket) return;
        holdAgentStart(form);
        controls();
    }).catch(() => {});
}
function holdAgentStart(form) {
    form.dataset.agentHold = String(Date.now() + agentHoldMs);
    setTimeout(controls,agentHoldMs + 50);
}
let agentExpiryTimer;
function renderAgent() {
    const light = byId('agent-light'), block = byId('agent-block');
    const remaining = Date.parse(agentState.lastSeen) + 90000 - Date.now();
    const connected = remaining > 0;
    clearTimeout(agentExpiryTimer);
    if (connected && !agentState.blocked) agentExpiryTimer = setTimeout(renderAgent,remaining);
    setText(light,agentState.blocked ? 'Agents blocked' : connected ? 'Agent connected' : 'No agent');
    light.className = agentState.blocked ? 'blocked' : connected ? 'live' : '';
    const recent = (agentState.recent || []).map(item => new Date(item.time).toLocaleTimeString() + '  ' + item.text);
    light.title = recent.length ? 'Recent agent actions:\n' + recent.join('\n') : 'No recent agent actions';
    block.checked = agentState.blocked;
    block.disabled = !online;
}
function agentPrompt() {
    const info = catalog.agent || {};
    const port = Number(location.port) || info.port;
    const lines = [
        'Help me use Network Tools, which is running on this computer at ' + location.origin + '/.',
        '',
        'Connect to its MCP server:',
        '- If an MCP server named network-tools is already set up, use it. Don\'t add a second one.',
        '- Otherwise, add a stdio MCP server named network-tools that runs this command:',
        '  ' + info.bridgeCommand,
        '- If you can only add HTTP MCP servers, use ' + location.origin + '/mcp with the same name. If a network-tools entry already points at another port, change its URL instead of adding another entry.',
        '- If your environment only loads new MCP servers after a restart, tell me.',
        '- If you can\'t add an MCP server at all, use the same tools from the command line. This command lists them with their arguments. If your shell is already PowerShell 7, run the part inside the double quotes directly:',
        '  ' + info.clientCommand
    ];
    // Name the port even when it's a default one: another web UI may be running on the other default port.
    lines.push('- This web UI is on port ' + port + '. If you use the stdio server, call its connect tool with port ' + port + ' first. If you use the command line, add -Port ' + port + '.');
    lines.push('','Before you help me with a test, read the network-tools://skill resource, or ' + location.origin + '/agents/skill.md.');
    return lines.join('\n');
}

function loadHelpScript(url) {
    return new Promise((resolve,reject) => {
        const script = el('script');
        script.src = url;
        script.onload = resolve;
        script.onerror = () => { script.remove(); reject(Error('Could not load Help.')); };
        document.head.append(script);
    });
}
let toolkitHelp;
function loadToolkitHelp() {
    toolkitHelp ??= (async () => {
        if (typeof createToolkitHelp !== 'function') await loadHelpScript('/help.js');
        return createToolkitHelp();
    })().catch(error => { toolkitHelp = null; throw error; });
    return toolkitHelp;
}
function initHelp() {
    const opener = byId('help-open'), dialog = byId('help-dialog');
    dialog.addEventListener('close',() => opener.focus());
    opener.onclick = async () => {
        const id = tool?.id;
        dialog.showModal();
        if (byId('help-controls').hidden) {
            dialog.querySelector('button').focus();
            setText(byId('help-status'),'Loading Help…');
        }
        try { await (await loadToolkitHelp()).open(id); }
        catch { if (dialog.open) setText(byId('help-status'),'Help could not be loaded. Close and reopen to try again.'); }
    };
    for (const id of ['tool-copy-command','tool-copy-upload']) {
        const copy = byId(id);
        copy.onclick = () => copyCurrentToolCommand(copy,byId('settings'),byId('problem'));
    }
    const actions = createCommandCopyActions((button,part) =>
        copyCurrentToolCommand(button,byId('settings'),byId('problem'),part));
    actions.id = 'tool-copy-secrets';
    actions.hidden = true;
    byId('tool-copy-upload').after(actions);
}
function createCommandCopyActions(copy) {
    const actions = el('span',undefined,'command-copy-actions');
    for (const [part,label] of [['all','Copy all'],['variables','Copy variables'],['command','Copy command']]) {
        const button = el('button',undefined,'copy-command-link');
        button.type = 'button';
        button.dataset.copyPart = part;
        button.append(el('span',label),el('span','Copied'));
        button.onclick = () => copy(button,part);
        actions.append(button);
    }
    return actions;
}
function showCommandCopyActions(button,actions,hasSecrets) {
    button.hidden = hasSecrets;
    actions.hidden = !hasSecrets;
}
function configuredToolSecrets(tool,form) {
    const secrets = {};
    if (tool.id === 'certificate-tools') {
        const input = form.querySelector('#certificate-old-passphrase');
        const output = form.querySelector('#certificate-new-passphrase');
        if (!input.disabled && input.value) secrets.InputPassword = {password:input.value,label:'Input passphrase'};
        if (!output.disabled) secrets.OutputPassword = {password:output.value,label:'Output passphrase'};
        return secrets;
    }
    const fields = form.elements;
    for (const [name,protocol] of [['AuthPassword','AuthProtocol'],['PrivPassword','PrivProtocol'],['Password',null]]) {
        const input = fields.namedItem(name);
        if (input && !input.disabled && !input.closest('[hidden]') &&
            (input.value || input.required || protocol && fields.namedItem(protocol)?.value)) {
            secrets[name] = {password:input.value};
        }
    }
    const username = fields.namedItem('InteropUsername');
    if (username && !username.disabled && username.value.trim()) {
        secrets.InteropCredential = {
            username:username.value.trim(),password:fields.InteropPassword.value,label:'MikroTik btest credentials'
        };
    }
    return secrets;
}
function updateToolCommandCopy(form) {
    const button = byId('tool-copy-command'), reason = byId('tool-copy-reason');
    const peers = tool.id === 'traceroute' ? traceWorkspace?.commandPeers() ?? [] : [];
    const duplicate = new Set(peers.map(peer => peer.pairEndpoint)).size < peers.length;
    const message = duplicate ? 'Some peers share a copied address and port. Correct their addresses before replaying.' :
        peers.some(peer => !peer.dialEndpoint) ? 'For incoming peers, the command assumes both sides use the same port.' : '';
    setText(reason,message);
    reason.hidden = !message;
    if (!tool.command || tool.id === 'tftpclient') return;
    showCommandCopyActions(button,byId('tool-copy-secrets'),
        Object.keys(configuredToolSecrets(tool,form)).length > 0);
}
function updateTftpCopyCommands(form) {
    if (!form.isConnected) return;
    const {TftpHost,TftpRemoteFile,TftpFolder,TftpUpload} = form.elements;
    const upload = Boolean(TftpUpload.files?.[0] || TftpUpload.value.trim());
    const both = upload && TftpHost.value.trim() && TftpRemoteFile.value.trim() && TftpFolder.value.trim();
    const copy = byId('tool-copy-command');
    copy.value = upload && !both ? 'put' : 'get';
    copy.firstElementChild.textContent = both ? 'Copy download command' : 'Copy as command';
    byId('tool-copy-upload').hidden = !both;
}
async function copyCurrentToolCommand(button,form,status,part = 'all') {
    const active = tool;
    const action = button.value;
    try {
        // A peer can disconnect while the help catalog loads. Capture the selection
        // and its trace settings together at the time of the click.
        let traceArgs;
        if (active.id === 'traceroute') {
            traceArgs = readToolForm(active,form).args;
            const peers = traceWorkspace.commandPeers();
            if (peers.length) {
                traceArgs.Peer = peers.map(peer => peer.pairEndpoint);
                const name = traceWorkspace.commandName();
                if (name) traceArgs.DisplayName = name;
            }
        }
        const help = await loadToolkitHelp();
        const command = await help.toolCommand(active,form,action,traceArgs);
        if (tool === active && form.isConnected && !form.closest('[hidden]') && command[part]) {
            await copyToClipboard(button,command[part]);
        }
    } catch (error) {
        if (tool === active && form.isConnected && !form.closest('[hidden]')) setText(status,error.message);
    }
}
async function loadToolCapabilities() {
    const response = await fetch('/tools.json?details=1',{cache:'no-store'});
    if (!response.ok) throw Error('Could not check local network capabilities.');
    const {adapters,serverAdapters,automaticAdapter,xdp,npcap,listenAddresses,listenerUdpPortsByAdapter} = await response.json();
    catalog.fields.InterfaceName.options = adapters;
    catalog.tools.find(t => t.id === 'dhcpserver').overrides.InterfaceName.options = serverAdapters;
    catalog.fields.ListenAddress.suggestions = listenAddresses;
    traceWorkspace?.refreshAddresses();
    Object.assign(catalog.dhcpAccess,{automaticAdapter,xdp});
    Object.assign(catalog.discoveryAccess,{automaticAdapter,npcap,listenerUdpPortsByAdapter});
    for (const field of [catalog.fields.UseNpcap,catalog.tools.find(t => t.id === 'bandwidth').overrides.UseNpcap]) {
        Object.assign(field,{disabled:!npcap.available,disabledReason:npcap.reason});
    }
    catalog.capabilitiesPending = false;
    for (const form of forms.values()) form.refreshCapabilities?.();
    if (byId('dhcp-access-hint').dataset.dhcpTool === 'dhcp') refreshDhcpAccess('dhcp');
    controls();
}

async function init() {
    const startup = byId('startup-catalog');
    if (startup) catalog = JSON.parse(startup.textContent);
    else {
        const response = await fetch('/tools.json?startup=1');
        if (!response.ok) throw Error('Could not load tool definitions.');
        catalog = await response.json();
    }
    catalog.dhcpAccess ??= {available:false};
    byId('command').after(createCopyButton('PowerShell command',() => tool?.command));
    const xdp = byId('xdp-current-user');
    xdp.closest('label').after(createHelpBubble('Enable XDP for this Windows account',
        'Lets apps under this account use XDP without running as administrator. Windows asks for approval to make the change.',xdp));
    const agentBlock = byId('agent-block');
    agentBlock.closest('label').after(createHelpBubble('Block agents',
        'Blocks agent access except for stopping runs.',agentBlock));
    const agentTitle = byId('agent-dialog-title');
    const agentHeading = el('div',undefined,'field-caption');
    agentTitle.replaceWith(agentHeading);
    agentHeading.append(agentTitle,createHelpBubble('Connect an agent',
        'Agents can read results, fill in forms, and stop runs. Only you can start a run.'));
    document.addEventListener('pointerdown',event => {
        if (!activeHelp?.element.contains(event.target)) activeHelp?.close();
        for (const help of document.querySelectorAll('.license-help[open]')) {
            if (!help.contains(event.target)) help.open = false;
        }
    });
    document.addEventListener('focusin',event => {
        if (!activeHelp?.element.contains(event.target)) activeHelp?.close();
    });
    document.addEventListener('keydown',event => {
        if (event.key !== 'Escape' || !activeHelp) return;
        activeHelp.close();
        event.preventDefault();
        event.stopPropagation();
    },true);
    document.addEventListener('toggle',event => {
        if (!event.target.open && activeHelp && event.target.contains(activeHelp.element)) activeHelp.close();
    },true);
    document.addEventListener('change',() => activeHelp?.close());
    document.addEventListener('scroll',event => {
        if (!activeHelp?.element.contains(event.target)) activeHelp?.position();
    },true);
    window.addEventListener('resize',() => activeHelp?.position());
    byId('dhcp-elevate').onclick = async () => {
        if (!online || elevating) return;
        await requestToolNetworkAccess('dhcp',byId('dhcp-elevation-status'));
    };
    byId('release-network-access').onclick = async () => {
        try { await requestNetworkAccess('stop'); }
        catch (error) { byId('problem').textContent = error.message; }
        finally { controls(); }
    };
    if (byId('restore-network-access')) byId('restore-network-access').onclick = async () => {
        const restore = byId('restore-network-access');
        restore.disabled = true;
        try { await requestNetworkAccess('start'); }
        catch (error) { byId('problem').textContent = error.message; }
        finally { restore.disabled = false; }
    };
    byId('discovery-send-early').onclick = () => send(tool,'discovery-sender','send-early',{});
    initHelp();
    buildNav();
    history.scrollRestoration = 'manual';
    openTool();
    // Some lists change without a render, such as when a filter is typed or a device is opened.
    new MutationObserver(fitLists).observe(byId('results').closest('.output'),{childList:true,subtree:true});
    // The sidebar fills the window below the header, whose height varies with its text.
    // jsdom has no ResizeObserver.
    if (window.ResizeObserver) new ResizeObserver(([{target}]) => {
        document.documentElement.style.setProperty('--header-height',target.getBoundingClientRect().height + 'px');
    }).observe(document.querySelector('header'));
    const navToggle = byId('nav-toggle');
    navToggle.onclick = () => navToggle.setAttribute('aria-expanded',String(navToggle.getAttribute('aria-expanded') !== 'true'));
    byId('nav').addEventListener('click',event => {
        if (!event.target.closest('a') || !navToggle.getClientRects().length) return;
        navToggle.setAttribute('aria-expanded','false');
        byId('tool-pane').focus({preventScroll:true});
    });
    window.addEventListener('hashchange',openTool);
    const events = new EventSource('/events?owner=' + clientOwner);
    let receivedInitialReset = false;
    let startupDetailsStarted = false;
    const loadStartupDetails = () => {
        if (startupDetailsStarted) return;
        startupDetailsStarted = true;
        clearTimeout(startupDetailsFallback);
        loadHostSummary();
        const refreshAfter = catalog.capabilitiesRefreshAfter, now = Date.now();
        if (!catalog.capabilitiesPending && refreshAfter > now) {
            // A page opened with a fresh snapshot refreshes it in the background when the snapshot expires.
            capabilityExpiry = setTimeout(() => {
                capabilityExpiry = null;
                if (!serverStopped) refreshToolCapabilities().catch(() => {});
            },refreshAfter - now);
        } else if (catalog.capabilitiesPending || now >= (refreshAfter ?? Infinity)) capabilityLoad = refreshToolCapabilities().catch(() => {
            if (!catalog.capabilitiesPending) return;
            const reason = 'Could not check Npcap availability.';
            catalog.capabilitiesPending = false;
            catalog.discoveryAccess.npcap.reason = reason;
            for (const field of [catalog.fields.UseNpcap,catalog.tools.find(t => t.id === 'bandwidth').overrides.UseNpcap]) {
                field.disabledReason = reason;
            }
            for (const form of forms.values()) form.refreshCapabilities?.();
        });
    };
    // Give the event connection priority over starting background jobs on a cold server.
    const startupDetailsFallback = setTimeout(loadStartupDetails,250);
    window.addEventListener('pagehide',() => {
        byId('settings').validateSnmpRecords?.(false);
        if ([...tabs.dhcp,...tabs.dhcpserver].some(slot => runs[slot] || forms.has(slot))) {
            fetch('/tools/dhcp/leave',{...toolRequest('dhcp',{}),keepalive:true}).catch(() => {});
        }
    });
    window.addEventListener('pageshow',event => {
        if (!event.persisted) return;
        if (tool.id === 'snmpserver') byId('settings').validateSnmpRecords();
        for (const slot of [...tabs.dhcp,...tabs.dhcpserver]) delete runs[slot];
        renderNav(); render(); controls();
    });
    setInterval(updateDnsClock, 500);
    setInterval(() => { if (discoveryView?.panel.isConnected) updateDiscoveryClock(discoveryView); },1000);
    byId('agent-connect').onclick = () => {
        byId('agent-prompt').value = agentPrompt();
        byId('agent-dialog').showModal();
    };
    byId('agent-copy').onclick = () => copyToClipboard(byId('agent-copy'),agentPrompt(),byId('agent-copy-status'));
    byId('agent-block').onchange = async event => {
        const blocked = event.target.checked;
        event.target.disabled = true;
        try {
            const response = await fetch('/agent/block',{method:'POST',headers:{'Content-Type':'application/json','X-Network-Tools':'1'},
                body:JSON.stringify({blocked})});
            if (!response.ok) throw Error();
            agentState.blocked = blocked;
        } catch {
            event.target.checked = agentState.blocked;
        } finally { renderAgent(); }
    };
    byId('shutdown').onclick = async () => {
        if (!confirm('Shut down Network Tools? Running tools will stop.')) return;
        byId('shutdown').disabled = true;
        try {
            const response = await fetch('/shutdown',{method:'POST',headers:{'X-Network-Tools':'1'}});
            if (!response.ok) throw Error();
        } catch {
            byId('shutdown').disabled = false;
            return;
        }
        events.close();
        online = false;
        serverStopped = true;
        clearTimeout(capabilityExpiry);
        capabilityExpiry = null;
        byId('connection').textContent = 'Server stopped';
        byId('connection').className = '';
        controls();
        renderAgent();
    };
    events.onopen = () => {
        online = true;
        if (tool.id === 'snmpserver') byId('settings').validateSnmpRecords();
        byId('connection').textContent = 'Connected';
        byId('connection').className = 'live';
        controls();
        renderAgent();
        loadStartupDetails();
        byId('settings').refreshNtpDhcp?.(true);
    };
    events.onerror = () => {
        online = false;
        byId('settings').validateSnmpRecords?.();
        byId('connection').textContent = 'Reconnecting…';
        byId('connection').className = '';
        controls();
        renderAgent();
    };
    events.onmessage = e => {
        const change = JSON.parse(e.data);
        if (change.networkAccess) setNetworkAccess(change.networkAccess,change.missingElevationWorkers);
        if (change.trace || change.reset) {
            traceActivity = change.trace?.activity;
            if (change.reset) traceWorkspace?.reset();
            else traceWorkspace?.receive(change.trace);
        }
        if (change.traceOnly) { renderNav(); return; }
        dhcpSlotsAvailable = change.dhcpSlotsAvailable;
        if (change.networkRevision !== networkRevision) {
            const known = networkRevision !== undefined;
            networkRevision = change.networkRevision;
            if (known) byId('settings').refreshNtpDhcp?.(true);
        }
        const previousDiscovery = runs.discovery;
        if (change.reset) runs = {};
        const oldTftp = activeTftpTransfer();
        tftpClient.transfers = change.tftp || [];
        if (change.reset || activeTftpTransfer()) tftpClient.awaiting = false;
        if (change.reset && !tftpClient.submitting && !activeTftpTransfer()) {
            const recent = [...tftpClient.transfers].sort((a,b) => b.started.localeCompare(a.started));
            tftpClient.id = (recent.find(activeTftp) || recent[0])?.id || null;
            if (tftpClient.id) sessionStorage.setItem('network-tools.tftp',tftpClient.id);
        }
        for (const run of change.runs) {
            if (!ownsDhcpTabs(run.tool) || tabs[run.tool].includes(run.slot)) runs[run.slot || run.tool] = run;
            if (run.tool === 'dnsserver') syncDnsServer(forms.get(run.slot),run);
            if (change.reset && run.tool === 'discovery-sender' && running(run)) {
                const form = forms.get(run.slot);
                if (form) {
                    fillForm(form,run.settings);
                    form.refreshDiscoverySender();
                }
            }
        }
        if (change.reset && !receivedInitialReset) {
            receivedInitialReset = true;
            const form = forms.get('whois');
            if (form && runs.whois?.settings) {
                const settings = Object.entries(runs.whois.settings).filter(([name]) => !form.whoisEditedFields.has(name));
                fillForm(form,Object.fromEntries(settings));
            }
        }
        if (previousDiscovery !== runs.discovery) updateHostLinks(runs.discovery);
        for (const [id,next] of [['monitor',change.monitors],['snmp',change.snmpTabs ?? ['snmp']],['dns',change.dnsTabs],['dnsserver',change.dnsServers ?? []],['ntpserver',change.ntpServers ?? []]]) {
            for (const slot of tabs[id].filter(slot => !next.includes(slot))) {
                delete runs[slot]; forms.delete(slot); rowFilters.delete(slot);
            }
            tabs[id] = next;
            if (!next.includes(selected[id])) selectTab(id,next[0]);
            else if (change.reset && tool.id === id) showForm();
        }
        if (change.agent) {
            agentState = change.agent;
            renderAgentTraceGraphs(agentState.blocked ? [] : agentState.graphs || []);
        }
        applyPendingPrefills();
        if (change.agent) renderAgent();
        const transfer = activeTftpTransfer();
        if (tool.id === 'tftpclient' && transfer?.operation === 'get' && oldTftp?.status !== transfer.status &&
            ['Completed','Failed','Stopped'].includes(transfer.status)) byId('settings').refreshTftpOverwrite?.();
        renderNav(); renderTabs();
        if (change.reset || change.runs.some(r => r.slot === activeSlot()) ||
            tool.id === 'tftpclient' && oldTftp?.status !== activeTftpTransfer()?.status) render();
        controls();
    };
}
init().catch(e => { byId('problem').textContent = e.message; });
