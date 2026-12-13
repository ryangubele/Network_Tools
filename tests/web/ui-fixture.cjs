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
        const catalog = JSON.parse(readAsset('tools.json'));
        catalog.fields.ListenAddress.suggestions = [{value:'192.0.2.8',label:'Test adapter'}];
        catalog.udpBind = {available:true,firstUnprivilegedPort:1024,canElevate:true};
        catalog.dhcpAccess = {available:true,windows:true,xdp:{available:true}};
        catalog.dhcpServerAccess = {available:true};
        catalog.discoveryAccess = {windows:true,raw:true,pktmon:true,npcap:{},automaticAdapter:'Fallback adapter'};
        catalog.fields.InterfaceName.options = ['Fallback adapter','XDP adapter'];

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
        window.fetch = async path => {
            if (path === '/tools.json') return {ok:true,json:async () => catalog};
            if (path === '/host-info') return {ok:false,status:503};
            if (path === '/certificate-tools/convert') return {ok:false,status:400,text:async () => truncationError};
            const start = /^\/tools\/dhcp\/([^/]+)\/start$/.exec(path);
            if (start) {
                dhcpSlot = start[1];
                return {ok:true};
            }
            if (path.startsWith('/tools/discovery-sender/capabilities?')) {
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
        window.eval(['host-info.js','discovery.js','certificate-tools.js','certificate-requests.js','app.js'].map(readAsset).join('\n'));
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
        const tlsCase = process.argv[2];
        if (tlsCase) {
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
        const remote = {Mode:'Custom',AllowWrite:true,Version:'1/2c',ListenAddress:'192.0.2.8',Port:1161};
        serverEvent('Running',remote);
        for (const tool of catalog.tools) {
            await navigate(tool.id);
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
        assert.equal(source.getAttribute('aria-describedby'),converterStatus.id);
        assert.equal(converterStatus.previousElementSibling.querySelector('input').id,'certificate-chain');
        find('#certificate-show-csr').click();
        assert.equal(find('#certificate-csr').hidden,false);
        assert.equal(find('#certificate-converter').hidden,true);

        await navigate('tls');
        const inspectorForm = find('#settings');
        inspectorForm.elements.TlsSource.value = 'Local file';
        inspectorForm.elements.TlsSource.dispatchEvent(new window.Event('change',{bubbles:true}));
        const fileInput = inspectorForm.elements.CertificateData;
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
        await navigate('bandwidth');
        const bandwidth = find('#settings');
        const bandwidthOption = bandwidth.querySelector('.npcap-option');
        const bandwidthHelp = bandwidthOption.querySelector('details');
        bandwidthHelp.open = true;
        bandwidth.elements.Interop.value = 'iperf3';
        bandwidth.elements.Interop.dispatchEvent(new window.Event('change',{bubbles:true}));
        assert.ok(bandwidthOption.hidden);
        assert.equal(bandwidthHelp.open,false);

        for (const id of ['dhcp','discovery','discovery-sender']) {
            await navigate(id);
            const form = find('#settings');
            const options = form.querySelectorAll('.npcap-option');
            assert.equal(options.length,1,id);
            assert.equal(form.querySelectorAll('.npcap-license-help').length,1,id);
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

        await navigate('monitor');
        assert.equal(find('input[name=Community]').closest('.field').querySelector('.copy-button'),null);
        await navigate('snmpserver');
        const snmp = find('#settings');
        const originalFetch = window.fetch;
        let submitted, route = '/tools/snmpserver/start';
        window.fetch = async (path,options) => {
            assert.equal(path,route);
            submitted = JSON.parse(options.body);
            return {ok:true};
        };
        assert.equal(snmp.elements.ListenAddress.value,remote.ListenAddress);
        assert.ok(snmp.elements.AllowWrite.checked && snmp.elements.AllowWrite.disabled);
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
        assert.equal(snmp.elements.UdpElevate.hidden,false);
        route = '/tools/snmpserver/elevate';
        snmp.requestSubmit(snmp.elements.UdpElevate);
        await flush();
        assert.equal(submitted.ListenAddress,'127.0.0.2');
        route = '/tools/snmpserver/start';
        snmp.elements.Port.value = '0';
        portInput();
        assert.equal(snmp.elements.UdpElevate.hidden,true);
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
        find('.snmp-actions button').click();
        const added = find('.snmp-record:last-child');
        added.querySelector('input').value = '1.3.6.1.2.1.1.3.0';
        added.querySelector('select').value = 'TimeTicks';
        added.querySelector('textarea').value = '-1';
        assert.deepEqual(JSON.parse(snmp.readSnmpRecords())[1],{Oid:'1.3.6.1.2.1.1.3.0',Type:'TimeTicks',Value:'-1'});
        find('.snmp-actions button:nth-child(2)').click();
        assert.equal(snmp.elements.OidJson.hidden,false);
        assert.equal(JSON.parse(snmp.elements.OidJson.value).length,2);
        snmp.elements.OidJson.value = '[{"Oid":"1.3.2","Type":"Counter64","Value":18446744073709551615}]';
        snmp.requestSubmit();
        await flush();
        assert.equal(submitted.OidJson,snmp.elements.OidJson.value);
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
        snmp.requestSubmit();
        await flush();
        assert.deepEqual(submitted,{ListenAddress:'127.0.0.1',Version:'3',UserName:'lab',Mode:'Host'});
        window.fetch = originalFetch;

        await navigate('subnetcalc');
        const subnet = find('#settings');
        assert.deepEqual(Array.from(subnet.querySelectorAll('input:not([type=checkbox])'),input => input.name),['SubnetAddress']);
        assert.match(subnet.textContent,/192\.168\.1\.1\/24.*192\.168\.1\.1\/255\.255\.255\.0/);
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
