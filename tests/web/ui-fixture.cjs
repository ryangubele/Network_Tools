'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { JSDOM } = require('jsdom');

const readAsset = name => readFileSync(join(__dirname,'../../web',name),'utf8');
const flush = () => new Promise(resolve => setImmediate(resolve));

const firstReading = '2026-01-01T12:00:00Z';
const nextReading = '2026-01-01T12:00:01Z';

function testDns({find, update}) {
    const name = 'example.test';
    const question = (type, data, time) => ({
        Request:type, Name:name, Type:type, Comparison:'Single source',
        Responses:[{
            Resolver:'System', Status:'NOERROR', ReceivedAt:time,
            Answer:[{Name:name, Type:type, Data:data, Ttl:60}],
            Trace:[], Checks:[], Authority:[], Additional:[]
        }]
    });
    const deliver = (time, address) => update({
        Time:time, Name:name, RefreshAt:'2026-01-01T12:01:00Z',
        Queries:[question('A',address,time),question('AAAA','2001:db8::10',time)]
    });
    const aQuestion = () => find('details.dns-question[data-dns-key="A example.test"]');
    const result = () => aQuestion().querySelector('.dns-records tbody td:last-child').textContent;

    deliver(firstReading,'192.0.2.10');
    assert.equal(aQuestion().open,false,'A question starts closed when there are multiple questions');
    assert.equal(result(),'192.0.2.10');
    aQuestion().querySelector('summary').click();
    assert.equal(aQuestion().open,true,'Clicking the summary opens the A question');

    deliver(nextReading,'192.0.2.20');
    assert.equal(aQuestion().open,true,'The A question stays open after refresh');
    assert.equal(result(),'192.0.2.20','The refreshed A record is displayed');
    assert.ok(!find('#results').textContent.includes('192.0.2.10'),'The previous A record disappears');
}

function testMonitor({find, update, window}) {
    const port = (index, name, inbound, outbound, operStatus = 1) => ({
        Index:index, Name:name, InBps:inbound, OutBps:outbound, OperStatus:operStatus
    });
    const down = port(9,'spare',90000000,1000000,2);
    const deliver = (time, rows) => update({Time:time, Device:'Test switch', PollMs:25, Rows:rows});
    const rows = () => Array.from(find('.monitor-results tbody').rows);
    const values = () => rows().map(row => [0,1,4,5].map(column => row.cells[column].textContent));
    const upOnly = () => find('.monitor-results input[type="checkbox"]');
    const sort = () => find('.monitor-results select');

    deliver(firstReading,[
        down,port(7,'office',1000000,9000000),port(4,'lab',4000000,8000000),port(2,'uplink',2000000,6000000)
    ]);
    assert.deepEqual(rows().map(row => row.cells[0].textContent),['2','4','7','9']);
    upOnly().click();
    sort().value = 'InBps';
    sort().dispatchEvent(new window.Event('change'));
    assert.deepEqual(values(),[
        ['4','lab','4 Mbps','8 Mbps'],
        ['2','uplink','2 Mbps','6 Mbps'],
        ['7','office','1 Mbps','9 Mbps']
    ]);
    const [removed,uplink,office] = rows();

    deliver(nextReading,[port(2,'uplink',3000000,7000000),down,port(7,'office',8000000,5000000)]);
    assert.equal(upOnly().checked,true,'The Up interfaces only filter stays selected');
    assert.equal(sort().value,'InBps','The inbound sort stays selected');
    assert.deepEqual(values(),[
        ['7','office','8 Mbps','5 Mbps'],
        ['2','uplink','3 Mbps','7 Mbps']
    ],'The new values follow their interfaces, with the removed and down ports absent');
    assert.ok(!removed.isConnected,'The removed interface row is detached');
    assert.ok(rows()[0] === office && rows()[1] === uplink,'Rows follow interface indexes when they change order');
}

function testBandwidth({find, update}) {
    const row = (name, kind, status) => ({Peer:name, Kind:kind, Status:status, InBps:2000000, OutBps:1000000});
    const up = row('192.0.2.20','Peer','Up');
    const lost = row('192.0.2.30','Peer','Lost');
    const total = row('Total','Total','Up');
    const deliver = (time, elapsed, rows) => update({
        Time:time, Elapsed:elapsed, Mode:'TCP', Listen:'0.0.0.0:5001', Rows:rows
    });
    const headings = () => Array.from(find('.live-bandwidth').querySelectorAll('article h3'), heading => heading.textContent);
    const upCount = () => find('.live-bandwidth .reading-meta span:last-child').textContent;

    deliver(firstReading,1,[up,total]);
    assert.deepEqual(headings(),[up.Peer],'A single peer is displayed without a redundant Total');
    assert.match(upCount(),/^1\/1 up\b/);

    deliver(nextReading,2,[up,lost,total]);
    assert.deepEqual(headings(),['Total',up.Peer,lost.Peer],'Total appears first with two peers');
    assert.match(upCount(),/^1\/2 up\b/,'Only live peers count as up, excluding Total');
}

async function testDhcp({find, update, startDhcp}) {
    const slot = await startDhcp();
    const packet = (message, time, value, hex) => ({
        Time:time, Direction:'Received', Message:message, Address:'192.0.2.20',
        Options:[{Code:51, Name:'IP Address Lease Time', Value:value, Hex:hex}]
    });
    const offer = packet('DHCPOFFER',firstReading,'3661 s','00 00 0E 4D');
    const ack = packet('DHCPACK',nextReading,'7200 s','00 00 1C 20');
    const entry = message => Array.from(find('.dhcp-packets').querySelectorAll('details'))
        .find(details => details.querySelector('summary strong').textContent === message);
    const summary = message => entry(message).querySelector('summary');

    update([offer],slot);
    assert.equal(entry('DHCPOFFER').open,true,'The offer starts expanded');
    const lease = entry('DHCPOFFER').querySelector('tbody tr');
    assert.deepEqual(Array.from(lease.cells,cell => cell.textContent),['51','IP Address Lease Time','3661 s']);
    assert.match(summary('DHCPOFFER').textContent,/Offered lease 1 hour, 1 minute, 1 second/);
    summary('DHCPOFFER').click();
    assert.equal(entry('DHCPOFFER').open,false,'Clicking the offer summary collapses it');

    update([offer,ack],slot);
    assert.match(summary('DHCPACK').textContent,/Lease 2 hours/);
    assert.equal(entry('DHCPOFFER').open,false,'The collapsed offer stays closed when an acknowledgement arrives');
}

const rendererTests = {dns:testDns, monitor:testMonitor, bandwidth:testBandwidth, dhcp:testDhcp};

async function exerciseUi() {
    const isRendererTest = process.argv[2] === '--renderer';
    const renderer = isRendererTest ? process.argv[3] : undefined;
    if (isRendererTest) assert.ok(Object.hasOwn(rendererTests,renderer),'Unknown renderer test: ' + renderer);
    const {window} = new JSDOM(readAsset('index.html'),{
        url:'http://127.0.0.1/#' + (renderer || 'bandwidth'),
        runScripts:'outside-only'
    });
    try {
        const fixture = process.argv[2];
        const catalog = JSON.parse(readAsset('tools.json'));
        catalog.fields.ListenAddress.suggestions = [{value:'192.0.2.8',label:'Test adapter'}];
        catalog.udpBind = {available:true,firstUnprivilegedPort:1024,canElevate:true};
        catalog.dhcpAccess = {available:true,windows:true,xdp:{available:true}};
        catalog.dhcpServerAccess = {available:true};
        catalog.discoveryAccess = {windows:true,raw:true,pktmon:true,npcap:{},automaticAdapter:'Fallback adapter'};
        catalog.fields.InterfaceName.options = ['Fallback adapter','XDP adapter'];

        const linux = fixture === 'linux-elevation';
        const launches = [];
        if (linux) {
            catalog.dhcpAccess = {available:false,windows:false,canElevate:true};
            catalog.dhcpServerAccess = {available:false,canElevate:true};
            catalog.discoveryAccess = {windows:false,raw:false,canElevate:true,npcap:{},captureProtocols:['ARP','LLDP','CDP']};
            catalog.tools.find(t => t.id === 'dhcpserver').overrides.InterfaceName.options = ['Test adapter'];
        }
        let events, dhcpSlot, copied, clipboardAvailable = true;
        Object.defineProperty(window.navigator,'clipboard',{
            value:{writeText:async value => {
                if (!clipboardAvailable) throw Error('Clipboard denied');
                copied = value;
            }}
        });
        const truncationError = 'Certificate 2 of the bundle starts but has no matching END CERTIFICATE line. ' +
            'The file may have been cut off or copied only partly. Re-export or recopy the full certificate chain.';
        window.TextEncoder = TextEncoder;
        const snmpActions = [];
        const secondSlot = 'b'.repeat(32);
        const tabRequests = [];
        window.fetch = async (path,options) => {
            if (path.startsWith('/tools/snmp/')) {
                tabRequests.push(path);
                if (path === '/tools/snmp/add') return {ok:true,json:async () => ({slot:secondSlot})};
                snmpActions.push(JSON.parse(options.body));
                return {ok:true};
            }
            if (path === '/tools.json') return {ok:true,json:async () => catalog};
            if (path === '/host-info') {
                if (fixture !== 'result-numbers') return {ok:false,status:503};
                return {ok:true,json:async () => ({
                    Hostname:'Fixture host', CapturedAt:'2026-01-01T00:00:00Z', Interfaces:[],
                    Routes:[{Destination:'192.0.2.0/24',InterfaceIndex:13579,EffectiveMetric:24680}],
                    Dns:{}, Dhcp:[], System:{Disks:[]}
                })};
            }
            if (path === '/certificate-tools/convert') return {ok:false,status:400,text:async () => truncationError};
            if (linux && path === '/tools/validate') return {ok:true,json:async () => ({ok:true})};
            if (linux && path.endsWith('/elevate')) {
                launches.push({path,headers:options.headers,args:JSON.parse(options.body)});
                return {ok:true};
            }
            const start = /^\/tools\/dhcp\/([^/]+)\/start$/.exec(path);
            if (start) {
                dhcpSlot = start[1];
                return {ok:true};
            }
            if (path.startsWith('/tools/discovery-sender/capabilities?')) {
                if (linux) return {ok:true,json:async () => ({canElevate:true,ethernetReason:'Needs CAP_NET_RAW',udpReason:''})};
                const usable = path.includes('XDP+adapter');
                return {ok:true,json:async () => ({
                    adapterReason:'',udpReason:'',ethernetReason:usable ? '' : 'XDP unavailable.',
                    npcapAvailable:true,xdp:{usable}
                })};
            }
            throw Error('Unexpected request to ' + path);
        };
        window.EventSource = class {
            constructor() { events = this; }
        };
        window.eval(['host-info.js','discovery.js','snmp.js','certificate-tools.js','certificate-requests.js','app.js'].map(readAsset).join('\n'));
        await flush();
        const find = selector => window.document.querySelector(selector);
        assert.ok(events?.onopen,'The web app did not initialize: ' + find('#problem').textContent);
        events.onopen();

        if (renderer) {
            const payload = {dns:'dns', monitor:'monitor', bandwidth:'live', dhcp:'rows'}[renderer];
            const update = (reading, slot = renderer) => events.onmessage({data:JSON.stringify({
                monitors:renderer === 'monitor' ? [slot] : [],
                dnsTabs:renderer === 'dns' ? [slot] : [],
                runs:[{tool:renderer, slot, status:'Running', omitted:0, [payload]:reading}]
            })});
            const startDhcp = async () => {
                find('#settings button[type="submit"]').click();
                await flush();
                assert.ok(dhcpSlot,'The DHCP form did not start a client: ' + find('#problem').textContent);
                return dhcpSlot;
            };
            await rendererTests[renderer]({find, update, startDhcp, window});
            return;
        }

        const navigate = async id => {
            window.history.replaceState(null,'','#' + id);
            window.dispatchEvent(new window.Event('hashchange'));
            await flush();
        };
        if (linux) {
            for (const id of ['dhcp','dhcpserver','discovery','discovery-sender']) {
                await navigate(id);
                const form = find('#settings');
                const elevate = form.elements.LinuxElevate;
                const start = form.querySelector('.actions button');
                const picker = form.querySelector('.protocol-picker');
                if (picker) {
                    assert.equal(start.disabled,false,'Automatic still offers UDP');
                    assert.equal(elevate.hidden,false);
                    picker.querySelector('input[value=""]').click();
                    picker.querySelector('input[value="MNDP"]').click();
                    assert.equal(elevate.hidden,true);
                    assert.equal(start.disabled,false);
                    picker.querySelector('input[value="MNDP"]').click();
                    if (id === 'discovery') {
                        const ptp = picker.querySelector('input[value="PTP"]');
                        ptp.click();
                        assert.equal(elevate.hidden,false,'PTP can use Ethernet capture');
                        assert.equal(start.disabled,false,'PTP can also use UDP');
                        ptp.click();
                    }
                    picker.querySelector(id === 'discovery' ? 'input[value="OSPF"]' : 'input[value="LLDP"]').click();
                } else {
                    assert.equal(find('#dhcp-access').hidden,true);
                    if (id === 'dhcpserver') {
                        form.elements.InterfaceName.value = 'Test adapter';
                        form.elements.PoolStart.value = '192.0.2.100';
                        form.elements.PoolEnd.value = '192.0.2.110';
                        form.elements.PoolEnd.dispatchEvent(new window.Event('input',{bubbles:true}));
                        assert.equal(elevate.disabled,true,'Wait for address validation');
                        for (let i = 0; elevate.disabled && i < 40; i++) await new Promise(resolve => setTimeout(resolve,25));
                    }
                }
                assert.equal(start.disabled,true,id);
                assert.equal(elevate.hidden,false,id);
                assert.equal(elevate.disabled,false,id);
                elevate.click();
                await flush();
                const launch = launches.pop();
                assert.ok(launch,id + ' did not start: ' + find('#problem').textContent);
                if (picker) {
                    assert.equal(launch.path,'/tools/' + id + '/elevate');
                    assert.deepEqual(launch.args.Protocol,[id === 'discovery' ? 'OSPF' : 'LLDP']);
                } else {
                    assert.match(launch.path,new RegExp('^/tools/' + id + '/[a-f0-9]{32}/elevate$'));
                    assert.match(launch.headers['X-Network-Tools-Owner'],/^[a-f0-9]{32}$/);
                    if (id === 'dhcpserver') assert.equal(launch.args.PoolEnd,'192.0.2.110');
                    const slot = launch.path.split('/')[3];
                    const update = elevatedBind => events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[
                        {id:slot,tool:id,slot,status:'Running',rows:[],elevatedBind}
                    ]})});
                    update(true);
                    assert.equal(find('#state').textContent,'Waiting for approval');
                    assert.equal(elevate.hidden,true);
                    update(false);
                    assert.equal(find('#state').textContent,'Running');
                }
            }
            // NTP server shares the UDP-bind approval path with TFTP and SNMP.
            await navigate('ntpserver');
            events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],ntpServers:['ntpserver'],runs:[]})});
            const ntp = find('#settings');
            catalog.udpBind.available = false;
            ntp.elements.ListenAddress.value = '127.0.0.2';
            ntp.elements.Port.value = '123';
            ntp.elements.Port.dispatchEvent(new window.Event('input'));
            assert.equal(ntp.elements.LinuxElevate.hidden,false,'ntpserver offers approval for a protected port');
            assert.equal(find('#state').textContent,'Locked');
            ntp.requestSubmit(ntp.elements.LinuxElevate);
            await flush();
            const ntpLaunch = launches.pop();
            assert.ok(ntpLaunch,'ntpserver did not start: ' + find('#problem').textContent);
            assert.match(ntpLaunch.path,/^\/tools\/ntpserver(\/[a-f0-9]{32})?\/elevate$/);
            catalog.udpBind.available = true;
            return;
        }
        if (fixture === 'result-numbers') {
            const cells = (selector, columns) => {
                const row = find(selector);
                return columns.map(index => row.cells[index].textContent);
            };
            const renderRow = async (id, row, columns) => {
                await navigate(id);
                events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[
                    {id:'a'.repeat(32),slot:id,tool:id,status:'Completed',omitted:0,rows:[row]}
                ]})});
                return cells('#results tbody tr',columns);
            };
            assert.deepEqual({
                tcp:await renderRow('tcp',{Port:13579,Reachable:true,LatencyMs:1234.5},[0,2]),
                stimulus:await renderRow('stimulus',{LocalPort:13579,Port:24680,Count:12345},[1,3,4]),
                sockets:await renderRow('sockets',{LocalPort:13579,RemotePort:24680,ProcessId:12345},[3,5,7]),
                interfaces:await renderRow('interfaces',{Index:13579,SpeedMbps:10000},[0,4]),
                route:cells('#host-details tbody tr',[2,3])
            },{
                tcp:['13579',(1234.5).toLocaleString()],
                stimulus:['13579','24680',(12345).toLocaleString()],
                sockets:['13579','24680','12345'],
                interfaces:['13579',(10000).toLocaleString()],
                route:['13579',(24680).toLocaleString()]
            });
            return;
        }
        const tlsCase = fixture;
        if (['external','leaf','bundles'].includes(tlsCase)) {
            await navigate('tls');
            const leaf = {Name:'Loopback leaf',Fingerprint:'AA',Role:'Leaf',Source:'Trust path',PathPosition:1};
            const issuer = {Name:'Local issuer',Fingerprint:'BB',Source:'Trust path',PathPosition:2};
            const external = {Name:'External leaf',Endpoint:'tls-fixture.test:443',Certificates:[
                {Name:'External leaf',Fingerprint:'CC'}, {Name:'External issuer',Fingerprint:'DD'}
            ]};
            const local = {Leaf:leaf,PresentedCount:null,Certificates:[leaf,issuer]};
            if (tlsCase === 'bundles') {
                local.PresentedCount = 2;
                Object.assign(leaf,{Source:'Presented',PresentedPosition:[1]});
                issuer.Source = 'Missing from handshake';
                local.Certificates.push({Name:'Extra peer certificate',Fingerprint:'EE',Source:'Presented',PresentedPosition:[2]});
            }
            events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[
                {id:'a'.repeat(32),slot:'tls',tool:'tls',status:'Completed',tls:{Local:local,External:external}}
            ]})});
            if (tlsCase === 'external') {
                const chain = find('.tls-external-chain');
                assert.ok(chain,'Expected the chain section for the external report');
                assert.equal(chain.querySelector('summary').textContent,'Certificate chain reported by Domainee');
                assert.match(chain.textContent,/External leaf.*External issuer/);
            } else if (tlsCase === 'leaf') {
                const peer = find('.tls-chain');
                assert.deepEqual(Array.from(peer.querySelectorAll('.tls-cert strong'),name => name.textContent),['Loopback leaf']);
                assert.match(peer.textContent,/server.s certificate list was unavailable/i);
                assert.match(peer.textContent,/local TLS provider/i);
                assert.match(peer.textContent,/different TLS provider/i);
                assert.ok(peer.querySelector('a[href$="/0/pem"]'));
                assert.equal(peer.querySelector('a[href$="/1/pem"]'),null);
                assert.equal(peer.querySelector('a[href$="/all/pem"]'),null);
                const trust = find('[data-detail="local-trust-path"]');
                assert.ok(trust.open,'Expected other known certificates to be visible in the trust path');
                assert.deepEqual(Array.from(trust.querySelectorAll('.tls-cert strong'),name => name.textContent),
                    ['Loopback leaf','Local issuer']);
            } else {
                assert.ok(find('section.tls-chain > .tls-downloads a[href$="/all/pem"]'));
                assert.ok(find('[data-detail="local-trust-path"] > .tls-downloads a[href$="/path/pem"]'),
                    'Expected a separate trust path download');
            }
            return;
        }
        // A reloaded client gets the listener settings without the community or OID draft.
        const serverEvent = (status,settings) => events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[
            {id:'b'.repeat(32),tool:'snmpserver',slot:'snmpserver',status,rows:[],files:[],settings}
        ]})});
        const remote = {Mode:'Custom',AllowWrite:true,AllowFaults:true,Version:'1/2c',ListenAddress:'192.0.2.8',Port:1161};
        serverEvent('Running',remote);
        for (const tool of catalog.tools) {
            await navigate(tool.id);
            assert.equal(find('#tool-hint, .tool-hint'),null,tool.id);
            assert.equal(find('header h1').textContent,tool.title);
            assert.equal(find('header #state').hidden,tool.id === 'certificate-tools');
            assert.equal(find('nav a[href="#' + tool.id + '"]').textContent,tool.title);
            assert.equal(find('header #tool-description').textContent,tool.description ?? '');
            assert.equal(find('header #command').textContent,tool.command ?? '');
            assert.equal(find('#command').parentElement.hidden,!tool.command);
            if (tool.command) {
                const copy = find('header .tool-command .copy-button');
                assert.equal(copy.getAttribute('aria-label'),'Copy PowerShell command ' + tool.command);
                copy.click();
                await flush();
                assert.equal(copied,tool.command);
            }
        }

        await navigate('certificate-tools');
        const input = find('#certificate-input');
        const format = find('#certificate-format');
        for (const [type,outputs] of [
            ['certificates',['pem','der','base64','pkcs7','pfx']],
            ['pfx',['pem','der','base64','pkcs7','pfx','key-pem','key-der']],
            ['key',['pfx','key-pem','key-der']]
        ]) {
            input.value = type;
            input.dispatchEvent(new window.Event('change'));
            assert.deepEqual(Array.from(format.options,option => option.value).slice(1),outputs);
        }
        const source = find('#certificate-source');
        Object.defineProperty(source,'files',{value:[new window.File(['test certificate'],'bundle.cer')]});
        source.dispatchEvent(new window.Event('change'));
        format.value = 'pem';
        format.dispatchEvent(new window.Event('change'));
        await find('#certificate-converter').onsubmit(new window.Event('submit'));
        const converterStatus = find('#certificate-status');
        assert.equal(converterStatus.textContent,truncationError);
        assert.ok(source.getAttribute('aria-describedby').split(' ').includes(converterStatus.id));
        assert.equal(converterStatus.previousElementSibling.querySelector('input').id,'certificate-chain');
        find('#certificate-show-csr').click();
        assert.equal(find('#certificate-csr').hidden,false);
        assert.equal(find('#certificate-converter').hidden,true);

        await navigate('tls');
        const inspectorForm = find('#settings');
        const external = inspectorForm.elements.External;
        const externalOption = external.closest('.switch-option');
        const trigger = externalOption.querySelector('.help-trigger');
        const note = window.document.getElementById(trigger.getAttribute('aria-describedby'));
        assert.equal(trigger.type,'button');
        assert.equal(trigger.closest('label'),null);
        assert.equal(trigger.getAttribute('aria-label'),'Help for Compare with an external handshake');
        assert.equal(external.getAttribute('aria-describedby'),note.id);
        assert.equal(note.getAttribute('role'),'tooltip');
        assert.match(note.textContent,/Domainee/);
        assert.equal(externalOption.querySelector('.field-hint'),null);
        assert.equal(note.hidden,true);
        const bubble = trigger.parentElement;
        bubble.dispatchEvent(new window.Event('pointerenter'));
        assert.equal(note.hidden,true);
        trigger.focus();
        assert.equal(note.hidden,true);
        trigger.click();
        assert.equal(note.hidden,false);
        trigger.dispatchEvent(new window.KeyboardEvent('keydown',{key:'Escape',bubbles:true}));
        assert.equal(note.hidden,true);
        assert.equal(window.document.activeElement,trigger);
        Object.defineProperties(window.document.documentElement,{
            clientWidth:{value:320},
            clientHeight:{value:500}
        });
        Object.defineProperties(note,{offsetWidth:{value:205},offsetHeight:{value:90}});
        trigger.getBoundingClientRect = () => ({left:289,top:457,bottom:481});
        trigger.click();
        assert.equal(note.hidden,false);
        assert.equal(trigger.getAttribute('aria-expanded'),'true');
        assert.equal(note.style.left,'107px');
        assert.equal(note.style.top,'367px');
        trigger.click();
        assert.equal(note.hidden,true);
        assert.equal(external.checked,false);
        trigger.click();
        inspectorForm.dispatchEvent(new window.Event('pointerdown',{bubbles:true}));
        assert.equal(note.hidden,true);
        trigger.click();
        inspectorForm.elements.TlsSource.value = 'Local file';
        inspectorForm.elements.TlsSource.dispatchEvent(new window.Event('change',{bubbles:true}));
        const fileInput = inspectorForm.elements.CertificateData;
        assert.equal(externalOption.hidden,true);
        assert.equal(note.hidden,true);
        assert.match(fileInput.closest('.field').querySelector('.help-text').textContent,/2 MiB/);
        const failedUpload = {runs:[{id:'failed-file',tool:'tls',slot:'tls',status:'Failed',rows:[],
            settings:{TlsSource:'Local file'},message:truncationError}],monitors:[],dnsTabs:[]};
        events.onmessage({data:JSON.stringify(failedUpload)});
        const inspectorStatus = fileInput.closest('.field').querySelector('[role=status]');
        assert.equal(inspectorStatus?.textContent,truncationError);
        assert.equal(find('#problem').textContent,'');
        fileInput.dispatchEvent(new window.Event('change'));
        events.onmessage({data:JSON.stringify(failedUpload)});
        assert.equal(inspectorStatus.textContent,'');

        await navigate('dnsserver');
        assert.equal(find('.workspace').classList.contains('dns-server-workspace'),true);
        assert.match(find('.zone-bar .help-text').textContent,/\$ORIGIN.*SOA/);
        await navigate('bandwidth');
        const bandwidth = find('#settings');
        const bandwidthOption = bandwidth.querySelector('.npcap-option');
        const bandwidthHelp = bandwidthOption.querySelector('details');
        bandwidthHelp.open = true;
        bandwidth.elements.Interop.value = 'iperf3';
        bandwidth.elements.Interop.dispatchEvent(new window.Event('change',{bubbles:true}));
        assert.ok(bandwidthOption.hidden);
        assert.equal(bandwidthHelp.open,false);
        assert.match(bandwidth.elements.InteropArgs.closest('.field').querySelector('.help-text').textContent,/Add -R/);
        bandwidth.elements.Interop.value = 'btest';
        bandwidth.elements.Interop.dispatchEvent(new window.Event('change',{bubbles:true}));
        assert.match(bandwidth.elements.InteropArgs.closest('.field').querySelector('.help-text').textContent,/Use -t to transmit/);

        const publishDhcpCapacity = dhcpSlotsAvailable => events.onmessage({data:JSON.stringify({
            monitors:['monitor'],dnsTabs:['dns'],runs:[],dhcpSlotsAvailable
        })});
        for (const id of ['dhcp','dhcpserver']) {
            await navigate(id);
            const capacity = find('#settings [data-dhcp-capacity]');
            assert.equal(capacity.hidden,true,id);
            publishDhcpCapacity(0);
            assert.equal(capacity.hidden,false,id);
            assert.match(capacity.textContent,/Close a DHCP tab/);
            assert.equal(find('#settings .actions button[type=submit]').disabled,true,id);
            publishDhcpCapacity(1);
            assert.equal(capacity.hidden,true,id);
        }

        for (const id of ['dhcp','discovery','discovery-sender']) {
            await navigate(id);
            const form = find('#settings');
            const options = form.querySelectorAll('.npcap-option');
            assert.equal(options.length,1,id);
            assert.equal(form.querySelectorAll('.license-help').length,1,id);
            assert.equal(form.elements.UseNpcap.labels[0].textContent,'Use Npcap');
            assert.equal(options[0].hidden,false,id);
        }

        const option = find('.npcap-option');
        const help = option.querySelector('details');
        const summary = help.querySelector('summary');
        const adapter = find('#settings').elements.InterfaceName;
        const selectAdapter = async name => {
            adapter.value = name;
            adapter.dispatchEvent(new window.Event('change',{bubbles:true}));
            await flush();
        };
        summary.click();
        assert.equal(help.open,true);
        summary.dispatchEvent(new window.KeyboardEvent('keydown',{key:'Escape',bubbles:true}));
        assert.equal(help.open,false);
        summary.click();
        await selectAdapter('XDP adapter');
        assert.equal(option.hidden,true);
        assert.equal(help.open,false);
        assert.equal(find('#settings').elements.UseNpcap.disabled,true);
        await selectAdapter('Fallback adapter');
        assert.equal(option.hidden,false);
        assert.equal(help.open,false);

        await navigate('snmp');
        const snmpForm = find('#settings');
        snmpForm.elements.Version.value = '3';
        snmpForm.elements.Version.dispatchEvent(new window.Event('change',{bubbles:true}));
        assert.equal(snmpForm.elements.Community.disabled,true);
        assert.equal(snmpForm.elements.UserName.required,true);
        assert.equal(snmpForm.elements.UserName.closest('details').open,true);
        snmpForm.elements.Version.value = '2c';
        snmpForm.elements.Version.dispatchEvent(new window.Event('change',{bubbles:true}));
        assert.equal(snmpForm.elements.Community.disabled,false);
        assert.equal(snmpForm.elements.AuthPassword.disabled,true);
        const oid = '1.3.6.1.2.1.1.5.0';
        const snapshot = {id:'session',slot:'snmp',tool:'snmp',status:'Running',browser:{Compact:true,Interval:5,Watches:0,Rows:[
            {Oid:'1.3.6.1',Depth:0,Label:'iso.org.dod.internet',Open:true},
            {Oid:'1.3.6.1.2.1.1',Depth:1,Parent:'1.3.6.1',Label:'mgmt.mib-2.system',Open:true},
            {Oid:oid,Depth:2,Parent:'1.3.6.1.2.1.1',Label:'sysName.0',Type:'OctetString',Value:'<router>'},
            {Oid:'1.3.6.1.2.1.1.3.0',Depth:2,Parent:'1.3.6.1.2.1.1',Label:'sysUpTime.0',Type:'TimeTicks',Value:'123'}
        ]}};
        events.onmessage({data:JSON.stringify({monitors:['monitor'],dnsTabs:['dns'],runs:[snapshot]})});
        const symbolicOid = 'iso.org.dod.internet.mgmt.mib-2.system.sysName.0';
        const object = find('.snmp-browser tbody').rows[2].cells[0];
        assert.ok(!object.textContent.includes(oid));
        const [symbolic,numeric] = object.querySelectorAll('.copy-button');
        assert.equal(symbolic.title,'Copy symbolic OID ' + symbolicOid);
        assert.equal(numeric.title,'Copy numeric OID ' + oid);
        symbolic.click();
        await flush();
        assert.equal(copied,symbolicOid);
        numeric.click();
        await flush();
        assert.equal(copied,oid);
        find('[aria-label="Copy value for ' + oid + '"]').click();
        await flush();
        assert.equal(copied,'<router>');
        assert.equal(find('.snmp-browser router'),null);
        const type = find('.snmp-browser select');
        type.value = 'TimeTicks';
        type.dispatchEvent(new window.Event('change'));
        assert.equal(find('.snmp-browser tbody').rows.length,3);
        assert.ok(!find('.snmp-browser tbody').textContent.includes('sysName'));
        const vendors = find('.snmp-mibs input[type=checkbox]');
        assert.equal(vendors.checked,false);
        assert.equal(vendors.labels[0].textContent.trim(),'Include LibreNMS vendor MIBs');
        const vendorHelp = find('.snmp-mibs .license-help');
        const vendorSummary = vendorHelp.querySelector('summary');
        assert.equal(vendorHelp.open,false);
        vendorSummary.click();
        assert.equal(vendorHelp.open,true);
        assert.match(vendorHelp.textContent,/4,700\+.*400 MiB/);
        assert.match(vendorHelp.textContent,/responsible for reviewing and complying/);
        vendorSummary.dispatchEvent(new window.KeyboardEvent('keydown',{key:'Escape',bubbles:true}));
        assert.equal(vendorHelp.open,false);
        assert.equal(vendors.checked,false);
        find('.snmp-mibs button').click();
        assert.equal(snmpActions.at(-1).vendors,false);
        vendors.click();
        find('.snmp-mibs button').click();
        assert.equal(snmpActions.at(-1).vendors,true);
        assert.equal(vendors.checked,false);
        find('.snmp-browser tbody .snmp-refresh').click();
        assert.deepEqual(snmpActions.at(-1),{id:'session',kind:'refresh',oid:'1.3.6.1'});
        find('.snmp-browser tbody input[type=checkbox]').click();
        assert.deepEqual(snmpActions.at(-1),{id:'session',kind:'watch',oid:'1.3.6.1'});
        const showPins = (value,ReadError) => events.onmessage({data:JSON.stringify({
            monitors:['monitor'],snmpTabs:['snmp'],dnsTabs:['dns'],runs:[{...snapshot,browser:{
                ...snapshot.browser,Rows:[{...snapshot.browser.Rows[0],Open:false}],Watches:2,
                Pins:[{...snapshot.browser.Rows[2],Path:symbolicOid,Value:value,ReadError,Time:'12:00:01'},
                    {Oid:'1.3.6.1.4',Label:'private',Path:'iso.org.dod.internet.private'}]
            }}]
        })});
        showPins('router-a','Read timed out');
        const pins = find('.snmp-pins');
        const pinTime = pins.querySelector('time');
        assert.equal(pinTime.title,'Read timed out');
        assert.equal(pinTime.textContent,'⚠ 12:00:01');
        assert.equal(pins.hidden,false);
        assert.equal(pins.querySelectorAll('li').length,2);
        assert.ok(pins.textContent.includes('sysName.0'));
        assert.ok(pins.textContent.includes('router-a'));
        assert.equal(find('.snmp-browser tbody').rows.length,1);
        assert.equal(find('.snmp-browser').lastElementChild,find('.snmp-mibs'));
        const pin = pins.querySelector('li');
        assert.equal(pin.lastElementChild,pin.querySelector('input[type=checkbox]'));
        const [pinSymbolic,pinNumeric,pinValue] = pin.querySelectorAll('.copy-button');
        assert.equal(pinSymbolic.title,'Copy symbolic OID ' + symbolicOid);
        assert.equal(pinNumeric.title,'Copy numeric OID ' + oid);
        const beforeCopy = snmpActions.length;
        pinSymbolic.click();
        await flush();
        assert.equal(copied,symbolicOid);
        pinNumeric.click();
        await flush();
        assert.equal(copied,oid);
        assert.equal(snmpActions.length,beforeCopy);
        assert.equal(pins.querySelector('li:last-child .copy-button').title,'Copy symbolic OID iso.org.dod.internet.private');
        showPins('router-b');
        pinValue.click();
        await flush();
        assert.equal(copied,'router-b');
        assert.equal(pinTime.title,'');
        assert.equal(pinTime.textContent,'12:00:01');
        assert.equal(pinTime.hasAttribute('aria-label'),false);
        assert.ok(pins.textContent.includes('router-b'));
        pins.querySelector('input').click();
        assert.deepEqual(snmpActions.at(-1),{id:'session',kind:'unwatch',oid});
        pins.querySelector('button').click();
        assert.deepEqual(snmpActions.at(-1),{id:'session',kind:'clear-watches',oid:'1.3.6.1'});
        find('#tool-tabs .tab-add').click();
        await flush();
        assert.equal(tabRequests.at(-1),'/tools/snmp/add');
        const second = {...snapshot,id:'second',slot:secondSlot,settings:{ComputerName:'router2'}};
        const emitTabs = (snmpTabs,runs) => events.onmessage({data:JSON.stringify({
            monitors:['monitor'],dnsTabs:['dns'],snmpTabs,runs
        })});
        emitTabs(['snmp',secondSlot],[second]);
        assert.equal(find('.snmp-pins').hidden,true);
        assert.equal(find('.snmp-browser select').value,'');
        assert.equal(find('#tool-tabs [aria-pressed="true"]').textContent,'router2');
        find('.snmp-browser tbody .snmp-refresh').click();
        assert.equal(tabRequests.at(-1),'/tools/snmp/' + secondSlot + '/browse');
        assert.equal(snmpActions.at(-1).id,'second');
        find('#tool-tabs .tool-tab button').click();
        assert.equal(find('.snmp-pins').hidden,false);
        assert.equal(find('.snmp-browser select').value,'TimeTicks');
        find('[aria-label="Close router2"]').click();
        await flush();
        assert.equal(tabRequests.at(-1),'/tools/snmp/' + secondSlot + '/close');
        emitTabs(['snmp'],[]);
        assert.equal(find('.snmp-browser select').value,'TimeTicks');
        await navigate('monitor');
        assert.equal(find('input[name=Community]').closest('.field').querySelector('.copy-button'),null);
        await navigate('snmpserver');
        const snmp = find('#settings');
        const originalFetch = window.fetch;
        const integerWarning = 'Integer needs a whole number from -2147483648 to 2147483647.';
        const faults = snmp.elements.AllowFaults, start = snmp.querySelector('.actions > button');
        const validations = [], confirmations = [], cancelled = [];
        let busy = 0, pending, submitted, disconnected = false, route = '/tools/snmpserver/start';
        window.fetch = async (path,options) => {
            if (path === '/tools/validate') {
                const editor = options.headers['X-Network-Tools-Validation'];
                if (options.method === 'DELETE') {
                    cancelled.push(editor);
                    return {ok:true};
                }
                const request = JSON.parse(options.body);
                validations.push(request);
                if (disconnected) return {ok:false,status:409};
                if (busy > 0) {
                    busy--;
                    return {ok:false,status:429};
                }
                if (pending) {
                    pending.editor = editor;
                    pending.signal = options.signal;
                    return new Promise(resolve => { pending.resolve = resolve; });
                }
                const payload = JSON.parse(request.value);
                const records = request.kind === 'snmp-record' ? [payload] : payload;
                const seen = new Set();
                const issues = records.flatMap(({Oid,Type,Value,Hex},i) => {
                    if (Oid === 'invalid') return [{record:i+1,field:'Oid',message:'Invalid OID.'}];
                    const oid = Oid.replace(/^\./,'').split('.').map(Number).join('.');
                    if (seen.has(oid)) return [{record:i+1,field:'Oid',message:'Duplicate OID ' + oid + '.'}];
                    seen.add(oid);
                    if (Hex === 'xz') return [{record:i+1,field:'Hex',message:'Enter pairs of hex digits in Hex, and remove Value.'}];
                    if (Type === 'Integer' && Value === 'lab-switch') {
                        return [{record:i+1,field:'Value',message:integerWarning,advisory:true}];
                    }
                    return [];
                });
                if (request.kind === 'snmp-records') {
                    assert.match(options.headers['X-Network-Tools-Validation'],/^[0-9a-f]{32}$/);
                }
                const blocking = issues.find(issue => !issue.advisory);
                const shown = issues.slice(0,50);
                if (blocking && !shown.includes(blocking)) shown[49] = blocking;
                return {ok:true,json:async () => ({
                    ok:!issues.length,issues:shown,total:issues.length,blocking:Boolean(blocking)
                })};
            }
            if (path.startsWith('/agent/prefill/')) {
                confirmations.push({path,...JSON.parse(options.body)});
                return {ok:true};
            }
            assert.equal(path,route);
            submitted = JSON.parse(options.body);
            return {ok:true};
        };
        assert.equal(snmp.elements.ListenAddress.value,remote.ListenAddress);
        assert.ok(snmp.elements.AllowWrite.checked && snmp.elements.AllowWrite.disabled);
        assert.ok(faults.checked && faults.disabled);
        assert.equal(find('.snmp-value-warning').hidden,false);
        serverEvent('Stopped',remote);
        snmp.requestSubmit();
        await flush();
        assert.deepEqual(submitted,{ListenAddress:'127.0.0.1',Mode:'Host',Version:'1/2c'});
        assert.equal(snmp.elements.Port.placeholder,'161');
        const chooser = find('.snmp-address select');
        assert.match(chooser.textContent,/192\.0\.2\.8.*Test adapter/);
        chooser.value = '192.0.2.8';
        chooser.dispatchEvent(new window.Event('change'));
        assert.equal(snmp.elements.ListenAddress.value,'192.0.2.8');
        snmp.elements.ListenAddress.value = '127.0.0.2';
        catalog.udpBind.available = false;
        const portInput = () => snmp.elements.Port.dispatchEvent(new window.Event('input'));
        portInput();
        assert.equal(find('#state').textContent,'Locked');
        assert.equal(snmp.elements.LinuxElevate.hidden,false);
        route = '/tools/snmpserver/elevate';
        snmp.requestSubmit(snmp.elements.LinuxElevate);
        await flush();
        assert.equal(submitted.ListenAddress,'127.0.0.2');
        route = '/tools/snmpserver/start';
        snmp.elements.Port.value = '0';
        portInput();
        assert.equal(snmp.elements.LinuxElevate.hidden,true);
        assert.equal(find('#state').textContent,'Stopped');
        catalog.udpBind.available = true;
        snmp.elements.Port.value = '';
        portInput();
        snmp.elements.ListenAddress.value = '127.0.0.1';
        assert.equal(snmp.elements.Mode.value,'Host');
        const host = find('.output #snmp-tab-Host'), custom = find('.output #snmp-tab-Custom');
        assert.equal(host.getAttribute('aria-selected'),'true');
        snmp.requestSubmit();
        await flush();
        assert.deepEqual(submitted,{ListenAddress:'127.0.0.1',Mode:'Host',Version:'1/2c'});
        assert.equal(snmp.elements.AllowWrite.disabled,true);
        assert.equal(snmp.elements.UserName.disabled,true);
        assert.equal(find('.snmp-editor').hidden,true);
        custom.click();
        assert.equal(custom.getAttribute('aria-selected'),'true');
        assert.equal(find('.snmp-editor').hidden,false);
        const record = find('.snmp-record');
        const recordType = record.querySelector('select');
        const recordValue = record.querySelector('textarea');
        const warningFor = input => find('#' + input.getAttribute('aria-describedby').split(' ').at(-1));
        const waitForValidation = () => new Promise(resolve => window.setTimeout(resolve,180));
        const warnings = snmp.snmpSource.querySelectorAll('.snmp-value-warning');
        assert.equal(warnings.length,1);
        const [warning] = warnings;
        assert.equal(warning.lastElementChild.textContent,
            'Faults mode is on. Invalid values are served as entered so you can test how clients handle them.');
        assert.equal(warning.parentElement.parentElement,find('#snmp-panel-Custom'));
        assert.equal(warning.firstElementChild.getAttribute('aria-hidden'),'true');
        assert.equal(warning.hidden,true);
        assert.equal(faults.checked,false);
        assert.equal(faults.closest('label').textContent,'Serve invalid values (test faults)');
        recordType.value = 'Integer';
        recordType.dispatchEvent(new window.Event('change'));
        await waitForValidation();
        assert.equal(validations.at(-1).kind,'snmp-records');
        assert.deepEqual(JSON.parse(validations.at(-1).value),[{
            Oid:'1.3.6.1.2.1.1.5.0',Type:'Integer',Value:'lab-switch'
        }]);
        assert.equal(recordValue.getAttribute('aria-invalid'),'true');
        assert.equal(warningFor(recordValue).textContent,integerWarning);
        assert.equal(warningFor(recordValue).hidden,false);
        assert.ok(warningFor(recordValue).querySelector('.input-validation-error'));
        assert.equal(start.disabled,true);
        submitted = undefined;
        snmp.requestSubmit();
        await flush();
        assert.equal(submitted,undefined);
        faults.click();
        assert.equal(warning.hidden,false);
        assert.equal(start.disabled,false);
        assert.equal(recordValue.hasAttribute('aria-invalid'),false);
        assert.equal(warningFor(recordValue).textContent,integerWarning);
        assert.ok(warningFor(recordValue).querySelector('.snmp-validation-advisory'));
        snmp.requestSubmit();
        await flush();
        assert.equal(submitted.AllowFaults,true);
        assert.equal(JSON.parse(submitted.OidJson)[0].Value,'lab-switch');
        faults.click();
        assert.equal(warning.hidden,true);
        assert.equal(recordValue.getAttribute('aria-invalid'),'true');
        assert.equal(start.disabled,true);
        faults.click();
        find('.snmp-actions button').click();
        const added = find('.snmp-record:last-child');
        const addedValue = added.querySelector('textarea');
        added.querySelector('input').value = '1.3.6.1.2.1.1.3.0';
        added.querySelector('select').value = 'Integer';
        addedValue.value = 'lab-switch';
        addedValue.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(warningFor(addedValue).hidden,false);
        recordValue.value = '42';
        recordValue.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(recordValue.hasAttribute('aria-invalid'),false);
        assert.equal(warningFor(recordValue).hidden,true);
        addedValue.value = '43';
        addedValue.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(start.disabled,false);
        if (fixture !== 'snmp-prefill') {
            const settled = validations.length;
            disconnected = true;
            events.onerror();
            disconnected = false;
            events.onopen();
            await waitForValidation();
            assert.equal(validations.length,settled,'A reconnect re-validated unchanged valid records');
            assert.equal(start.disabled,false,'A reconnect disabled Start for unchanged valid records');
            disconnected = true;
            events.onerror();
            const attempt = validations.length;
            addedValue.value = '44';
            addedValue.dispatchEvent(new window.Event('input'));
            await waitForValidation();
            assert.equal(validations.length,attempt,'An offline row edit must not submit a validation');
            assert.equal(start.disabled,true);
            disconnected = false;
            events.onopen();
            assert.equal(start.disabled,true);
            await waitForValidation();
            assert.equal(validations.length,attempt + 1);
            assert.equal(validations.at(-1).value,snmp.readSnmpRecords());
            assert.equal(start.disabled,false,'The edited row validates after reconnect without a second edit');
            addedValue.value = '43';
        }
        const addedOid = added.querySelector('input');
        addedOid.value = '.1.03.6.1.2.1.1.05.0';
        addedOid.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(warningFor(record.querySelector('input')).hidden,true);
        assert.equal(warningFor(addedOid).textContent,'Duplicate OID 1.3.6.1.2.1.1.5.0.');
        assert.equal(start.disabled,true);
        addedOid.value = 'invalid';
        added.querySelector('input').dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.ok(warningFor(added.querySelector('input')).querySelector('.input-validation-error'));
        assert.equal(start.disabled,true);
        added.querySelector('input').value = '1.3.6.1.2.1.1.3.0';
        assert.deepEqual(JSON.parse(snmp.readSnmpRecords())[1],{Oid:'1.3.6.1.2.1.1.3.0',Type:'Integer',Value:'43'});
        find('.snmp-actions button:nth-child(2)').click();
        assert.equal(snmp.elements.OidJson.hidden,false);
        assert.equal(JSON.parse(snmp.elements.OidJson.value).length,2);
        snmp.elements.OidJson.value = '[{"Oid":"1.3.2","Type":"Integer","Value":"lab-switch"}]';
        snmp.elements.OidJson.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(snmp.elements.OidJson.hasAttribute('aria-invalid'),false);
        assert.equal(warningFor(snmp.elements.OidJson).textContent,'Record 1 (Value) · ' + integerWarning);
        assert.equal(start.disabled,false);
        faults.click();
        assert.equal(warning.hidden,true);
        assert.equal(snmp.elements.OidJson.getAttribute('aria-invalid'),'true');
        assert.equal(start.disabled,true);
        faults.click();
        snmp.elements.OidJson.value = '[{"Oid":"1.3.2","Type":"OctetString","Hex":"xz"}]';
        snmp.elements.OidJson.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(warningFor(snmp.elements.OidJson).hidden,false);
        assert.equal(start.disabled,true);
        snmp.elements.OidJson.value = JSON.stringify([
            ...Array.from({length:50},(_,i) => ({Oid:'1.3.' + i,Type:'Integer',Value:'lab-switch'})),
            {Oid:'invalid',Type:'Integer',Value:0}
        ]);
        snmp.elements.OidJson.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(warningFor(snmp.elements.OidJson).lastElementChild.textContent,'Showing 50 of 51 issues.');
        assert.equal(warningFor(snmp.elements.OidJson).querySelector('.input-validation-error').textContent,
            'Record 51 (Oid) · Invalid OID.');
        assert.equal(snmp.elements.OidJson.getAttribute('aria-invalid'),'true');
        assert.equal(start.disabled,true);
        snmp.elements.OidJson.value = '[{"Oid":"1.3.2","Type":"Counter64","Value":18446744073709551615}]';
        snmp.elements.OidJson.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.deepEqual(validations.at(-1),{kind:'snmp-records',value:snmp.elements.OidJson.value});
        assert.equal(snmp.elements.OidJson.hasAttribute('aria-invalid'),false);
        assert.equal(warningFor(snmp.elements.OidJson).hidden,true);
        assert.equal(start.disabled,false);
        faults.click();
        assert.equal(warning.hidden,true);
        assert.equal(start.disabled,false);
        snmp.requestSubmit();
        await flush();
        assert.equal(submitted.OidJson,snmp.elements.OidJson.value);
        if (fixture !== 'snmp-prefill') {
            pending = {};
            snmp.elements.OidJson.value = '[{"Oid":"1.3.2","Type":"Integer","Value":"45"}]';
            snmp.elements.OidJson.dispatchEvent(new window.Event('input'));
            await waitForValidation();
            const interrupted = pending;
            const attempt = validations.length;
            pending = null;
            events.onerror();
            assert.equal(interrupted.signal.aborted,true);
            interrupted.resolve({ok:false,status:409});
            events.onopen();
            assert.equal(start.disabled,true);
            await waitForValidation();
            assert.equal(validations.length,attempt + 1);
            assert.equal(validations.at(-1).value,snmp.elements.OidJson.value);
            assert.equal(start.disabled,false,'An interrupted JSON validation recovers after reconnect');
            snmp.requestSubmit();
            await flush();
            if (fixture === 'snmp-reconnect') return;
        }
        const changeField = (field,value) => {
            field.value = value;
            field.dispatchEvent(new window.Event('change'));
        };
        snmp.elements.AllowWrite.click();
        snmp.elements.Community.value = 'unused-community';
        changeField(snmp.elements.Version,'3');
        assert.equal(snmp.elements.Community.disabled,true);
        assert.equal(snmp.elements.UserName.required,true);
        assert.equal(snmp.elements.PrivPassword.required,true);
        snmp.elements.UserName.value = 'lab';
        snmp.elements.AuthPassword.value = 'test-auth-pass';
        snmp.elements.PrivPassword.value = 'test-priv-pass';
        snmp.requestSubmit();
        await flush();
        assert.equal(submitted.AllowWrite,true);
        assert.equal(submitted.Version,'3');
        assert.equal(submitted.Community,undefined);
        assert.equal(submitted.AuthProtocol,'SHA256');
        assert.equal(submitted.PrivProtocol,'AES');
        changeField(snmp.elements.AuthProtocol,'');
        serverEvent('Running',{Mode:'Custom',AllowWrite:true,Version:'3',ListenAddress:'127.0.0.1',Port:161});
        assert.ok(host.disabled && custom.disabled && snmp.elements.AllowWrite.disabled);
        assert.equal(snmp.elements.ListenAddress.disabled,true);
        host.click();
        assert.equal(snmp.elements.Mode.value,'Custom');
        await navigate('subnetcalc');
        assert.equal(find('.snmp-source'),null);
        await navigate('snmpserver');
        assert.equal(snmp.elements.AllowWrite.checked,true);
        assert.ok(custom.disabled);
        serverEvent('Stopping');
        assert.ok(custom.disabled);
        serverEvent('Stopped');
        assert.equal(custom.disabled,false);
        assert.equal(snmp.elements.ListenAddress.disabled,false);
        assert.equal(snmp.elements.OidJson.value,submitted.OidJson);
        assert.equal(snmp.elements.Port.value,'');
        host.click();
        assert.equal(warning.hidden,true);
        snmp.requestSubmit();
        await flush();
        assert.deepEqual(submitted,{ListenAddress:'127.0.0.1',Version:'3',UserName:'lab',Mode:'Host'});

        custom.click();
        window.confirm = () => true;
        find('.snmp-actions button:nth-child(2)').click();
        assert.equal(snmp.elements.OidJson.hidden,true);
        const emitPrefill = (ticket,values) => events.onmessage({data:JSON.stringify({
            monitors:[],dnsTabs:[],runs:[],agent:{prefills:[{tool:'snmpserver',ticket,values}]}
        })});
        const prefilled = '[{"Oid":"1.3.2","Type":"Integer","Value":"lab-switch"}]';
        emitPrefill('records',{Mode:'Custom',OidJson:prefilled});
        assert.equal(snmp.elements.OidJson.hidden,false);
        assert.equal(snmp.readSnmpRecords(),prefilled);
        assert.equal(start.disabled,true);
        await waitForValidation();
        assert.deepEqual(confirmations.at(-1),{path:'/agent/prefill/records',tab:'snmpserver',hidden:['Mode']});
        delete snmp.dataset.agentHold;
        serverEvent('Stopped');
        assert.equal(start.disabled,true);
        assert.equal(snmp.elements.OidJson.getAttribute('aria-invalid'),'true');
        submitted = undefined;
        snmp.requestSubmit();
        await flush();
        assert.equal(submitted,undefined);

        await navigate('subnetcalc');
        assert.equal(snmp.isConnected,false);
        const liveHost = {...remote,Mode:'Host',AllowWrite:false,AllowFaults:false,ListenAddress:'127.0.0.2',Port:2161};
        serverEvent('Running',liveHost);
        emitPrefill('faults',{
            ListenAddress:'192.0.2.8',Port:1161,Version:'1/2c',Community:'prefill-fixture',
            AllowWrite:true,AllowFaults:true,OidJson:prefilled
        });
        await flush();
        assert.equal(find('#settings'),snmp);
        assert.equal(find('.snmp-editor').hidden,true);
        assert.equal(start.disabled,true);
        assert.equal(host.getAttribute('aria-selected'),'true','The running Host listener stays selected');
        assert.equal(custom.disabled,true);
        assert.equal(warning.hidden,true,'A deferred prefill must not show the faults warning on the running listener');
        assert.equal(faults.checked,false);
        assert.equal(snmp.elements.ListenAddress.value,liveHost.ListenAddress);
        assert.equal(snmp.elements.Port.value,String(liveHost.Port));
        assert.equal(confirmations.some(({path}) => path === '/agent/prefill/faults'),false,
            'The ticket stays pending while the server runs');
        busy = 1;
        const attempts = validations.length;
        serverEvent('Stopped');
        assert.equal(snmp.elements.Mode.value,'Custom');
        assert.equal(faults.checked,true);
        assert.equal(snmp.elements.OidJson.hidden,false);
        assert.equal(warning.hidden,false);
        assert.equal(start.disabled,true);
        await flush();
        assert.deepEqual(confirmations.at(-1),{path:'/agent/prefill/faults',tab:'snmpserver',hidden:[]});
        assert.equal(snmp.dataset.agentTicket,'faults');
        delete snmp.dataset.agentHold;
        await waitForValidation();
        assert.equal(start.disabled,true);
        await waitForValidation();
        assert.deepEqual(validations.slice(attempts),Array.from({length:2},() => ({kind:'snmp-records',value:prefilled})));
        assert.equal(start.disabled,false);
        snmp.requestSubmit();
        await flush();
        assert.deepEqual(submitted,{
            ListenAddress:'192.0.2.8',Port:1161,Version:'1/2c',Community:'prefill-fixture',
            Mode:'Custom',AllowWrite:true,AllowFaults:true,OidJson:prefilled
        });
        pending = {};
        snmp.elements.OidJson.value = prefilled.replace('lab-switch','44');
        snmp.elements.OidJson.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        const abandoned = pending;
        pending = null;
        await navigate('subnetcalc');
        assert.equal(abandoned.signal.aborted,true);
        assert.ok(cancelled.includes(abandoned.editor));
        abandoned.resolve({ok:true,json:async () => ({ok:true})});
        await navigate('snmpserver');
        await waitForValidation();
        assert.equal(start.disabled,false);
        host.click();
        assert.equal(warning.hidden,true);
        window.fetch = originalFetch;

        await navigate('subnetcalc');
        const subnet = find('#settings');
        assert.deepEqual(Array.from(subnet.querySelectorAll('input:not([type=checkbox])'),input => input.name),['SubnetAddress']);
        const subnetHelp = subnet.querySelector('.help-text');
        assert.equal(subnetHelp.hidden,true);
        assert.match(subnetHelp.textContent,/192\.168\.1\.1\/24.*192\.168\.1\.1\/255\.255\.255\.0/);
        const field = subnet.elements.SubnetAddress;
        const button = field.closest('.field').querySelector('.copy-button');
        assert.equal(button.hidden,true);
        field.value = '192.0.2.0/24';
        field.dispatchEvent(new window.Event('input',{bubbles:true}));
        assert.equal(button.hidden,false);
        button.click();
        await flush();
        assert.equal(copied,'192.0.2.0/24');
        assert.equal(find('#copy-status').textContent,'Copied!');
        clipboardAvailable = false;
        button.click();
        await flush();
        assert.equal(find('#copy-status').textContent,'Clipboard unavailable');
        assert.equal(button.hasAttribute('data-copy-feedback'),false);
    } finally {
        window.close();
    }
}

exerciseUi().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
