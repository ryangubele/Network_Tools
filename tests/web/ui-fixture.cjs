'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { JSDOM } = require('jsdom');

const readAsset = name => readFileSync(join(__dirname,'../../web',name),'utf8');
const flush = () => new Promise(resolve => setImmediate(resolve));

async function exerciseUi() {
    const {window} = new JSDOM(readAsset('index.html'),{
        url:'http://127.0.0.1/#bandwidth',
        runScripts:'outside-only'
    });
    try {
        const catalog = JSON.parse(readAsset('tools.json'));
        catalog.dhcpAccess = {available:true,windows:true,xdp:{available:true}};
        catalog.dhcpServerAccess = {available:true};
        catalog.discoveryAccess = {windows:true,raw:true,pktmon:true,npcap:{},automaticAdapter:'Fallback adapter'};
        catalog.fields.InterfaceName.options = ['Fallback adapter','XDP adapter'];

        let events, copied, clipboardAvailable = true;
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
        events.onopen();

        const find = selector => window.document.querySelector(selector);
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
