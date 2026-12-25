'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { JSDOM } = require('jsdom');

const readAsset = name => readFileSync(join(__dirname,'../../web',name),'utf8');
const flush = async () => {
    for (let i = 0; i < 3; i++) await new Promise(resolve => setImmediate(resolve));
};
// Address fields check their value with the server a moment after each change.
const settleValidation = async form => {
    for (let i = 0; i < 50 && form.querySelector('[data-network-validation]'); i++) await new Promise(resolve => setTimeout(resolve,20));
    await flush();
};
const bridgeCommand = 'pwsh -NoProfile -Command "Import-Module Network-Tools; Start-NetworkToolsMcpBridge"';
const clientCommand = 'pwsh -NoProfile -Command "Import-Module Network-Tools; Invoke-NetworkToolsMcpClient"';

async function openUi(url) {
    const {window} = new JSDOM(readAsset('index.html'),{url,runScripts:'outside-only'});
    const catalog = JSON.parse(readAsset('tools.json'));
    catalog.dhcpAccess = {available:true,windows:true,xdp:{available:true}};
    catalog.dhcpServerAccess = {available:true};
    catalog.discoveryAccess = {windows:true,raw:true,pktmon:true,npcap:{},automaticAdapter:'Adapter'};
    catalog.fields.InterfaceName.options = ['Adapter'];
    catalog.tools.find(tool => tool.id === 'discovery-sender').overrides.InterfaceName = {
        ...catalog.fields.InterfaceName,defaultLabel:'Select an adapter',options:[]
    };
    catalog.agent = {port:13579,defaultPorts:[13579,17080],bridgeCommand,clientCommand,mcpUrl:'',skillUrl:''};
    const requests = [];
    let events, copied;
    Object.defineProperty(window.navigator,'clipboard',{value:{writeText:async value => { copied = value; }}});
    window.fetch = async (path,options = {}) => {
        requests.push({path,method:options.method || 'GET',body:options.body && JSON.parse(options.body),headers:options.headers});
        if (path === '/tools.json?startup=1') return {ok:true,json:async () => catalog};
        if (path === '/host-info?wait=1') return {ok:false,status:503};
        if (path.startsWith('/agent/')) return {ok:true,status:204,text:async () => ''};
        if (path === '/tools/validate') return {ok:true,json:async () => ({ok:true})};
        if (path.startsWith('/tools/') && path.endsWith('/start')) return {ok:true,status:202,text:async () => '',headers:{get:() => null}};
        if (path.startsWith('/tools/discovery-sender/capabilities?')) {
            // Answer slowly, like a real adapter check, so overlapping checks can race.
            await new Promise(resolve => setTimeout(resolve,30));
            return {ok:true,json:async () => ({adapters:['Adapter'],automaticAdapter:'Adapter',
                adapterReason:'',udpReason:'',ethernetReason:'',npcapAvailable:true,xdp:{usable:false}})};
        }
        throw Error('Unexpected request to ' + path);
    };
    window.EventSource = class { constructor() { events = this; } close() {} };
    window.HTMLDialogElement.prototype.showModal ??= function () { this.open = true; };
    let now = Date.now();
    window.Date.now = () => now;
    window.eval(['host-info.js','discovery.js','certificate-tools.js','certificate-requests.js',
        'traceroute.js','trace-peers.js','app.js'].map(readAsset).join('\n'));
    await flush();
    events.onopen();
    const send = async change => {
        events.onmessage({data:JSON.stringify({reset:false,runs:[],monitors:['monitor'],dnsTabs:['dns'],dnsServers:['dnsserver'],tftp:[],...change})});
        await flush();
    };
    return {
        window, requests, send, find: selector => window.document.querySelector(selector),
        copied: () => copied, advance: ms => { now += ms; }, now: () => now
    };
}

async function exercisePrefill() {
    const ui = await openUi('http://127.0.0.1:13579/#tcp');
    try {
        const ticket = 't' + 'a'.repeat(32);
        const agent = {blocked:false,lastSeen:new Date(ui.now()).toISOString(),recent:[{time:new Date(ui.now()).toISOString(),text:'Filled in Subnet calculator'}],
            prefills:[{ticket,tool:'subnetcalc',tab:null,values:{SubnetAddress:'10.0.0.0/8'}}]};
        await ui.send({agent});
        assert.equal(ui.window.location.hash,'#subnetcalc');
        const form = ui.find('#settings');
        assert.equal(form.elements.SubnetAddress.value,'10.0.0.0/8');
        const start = form.querySelector('.actions > button[type=submit]');
        assert.equal(start.disabled,true,'start waits after an agent change');
        assert.equal(form.querySelector('.agent-review').hidden,false);
        const ack = ui.requests.find(request => request.path === '/agent/prefill/' + ticket);
        assert.ok(ack,'the browser confirms the prefill');
        assert.deepEqual(ack.body,{tab:'subnetcalc',hidden:[]});
        assert.equal(ack.headers['X-Network-Tools'],'1');
        assert.equal(ui.find('#agent-light').textContent,'Agent connected');
        assert.match(ui.find('#agent-light').title,/Filled in Subnet calculator/);

        // The same ticket again doesn't refill the form or reset the wait.
        form.elements.SubnetAddress.value = '192.0.2.0/24';
        form.elements.SubnetAddress.dispatchEvent(new ui.window.Event('input',{bubbles:true}));
        ui.advance(3100);
        await ui.send({agent});
        assert.equal(form.elements.SubnetAddress.value,'192.0.2.0/24');
        await settleValidation(form);
        assert.equal(start.disabled,false,'start is available after the wait');
        // Start carries the prefill's ticket once, so the agent can follow this run and no later one.
        form.requestSubmit(start);
        await flush();
        const started = ui.requests.filter(request => request.path === '/tools/subnetcalc/start');
        assert.equal(started.at(-1).headers['X-Network-Tools-Ticket'],ticket);
        form.requestSubmit(start);
        await flush();
        assert.equal(ui.requests.filter(request => request.path === '/tools/subnetcalc/start').at(-1).headers['X-Network-Tools-Ticket'],undefined);
        assert.equal(form.querySelector('.agent-review').hidden,false,'the review note stays a little longer');
        ui.advance(6000);
        await ui.send({agent});
        assert.equal(form.querySelector('.agent-review').hidden,true);

        // A new prefill for a monitor tab selects that tab and fills it in.
        await ui.send({agent:{...agent,prefills:[{ticket:'t' + 'b'.repeat(32),tool:'monitor',tab:'monitor',values:{ComputerName:'192.0.2.1',Version:'3'}}]}});
        assert.equal(ui.window.location.hash,'#monitor');
        await ui.send({agent});
        const monitor = ui.find('#settings');
        assert.equal(monitor.elements.ComputerName.value,'192.0.2.1');
        assert.equal(monitor.elements.Version.value,'3');

        // A prefill runs each field's own change handling: UDP sockets have no TCP state to filter.
        await ui.send({agent:{...agent,prefills:[{ticket:'t' + 'e'.repeat(32),tool:'sockets',tab:null,values:{Protocol:'UDP'}}]}});
        assert.equal(ui.window.location.hash,'#sockets');
        await ui.send({agent});
        assert.equal(ui.find('#settings').elements.State.disabled,true);

        // Fields apply in form order, so the adapter's own reset can't undo a later Npcap choice.
        // LLDP needs Npcap on this adapter, so the protocol waits for the capability check.
        const senderTicket = 't' + 'f'.repeat(32);
        await ui.send({agent:{...agent,prefills:[{ticket:senderTicket,tool:'discovery-sender',tab:null,values:{Protocol:['LLDP'],UseNpcap:true,InterfaceName:'Adapter'}}]}});
        await ui.send({agent});
        await new Promise(resolve => setTimeout(resolve,250));
        await flush();
        assert.equal(ui.window.location.hash,'#discovery-sender');
        const sender = ui.find('#settings');
        assert.equal(sender.elements.InterfaceName.value,'Adapter');
        assert.equal(sender.elements.InterfaceName.selectedOptions[0].disabled,false);
        assert.equal(sender.elements.UseNpcap.checked,true,'Npcap stays selected after the adapter is applied');
        assert.deepEqual(sender.protocolPickers.get('Protocol').read(),['LLDP']);
        assert.deepEqual(ui.requests.find(request => request.path === '/agent/prefill/' + senderTicket).body.hidden,[]);

        // A prefill that sets an advanced field opens the section that holds it.
        await ui.send({agent:{...agent,prefills:[{ticket:'t' + 'c'.repeat(32),tool:'scan',tab:null,values:{Target:'192.0.2.0/24',TimeoutMs:750}}]}});
        assert.equal(ui.window.location.hash,'#scan');
        await ui.send({agent});
        const scan = ui.find('#settings');
        assert.equal(scan.elements.TimeoutMs.value,'750');
        assert.equal(scan.elements.TimeoutMs.closest('details').open,true,'the agent changed a field under More options, so it is open');

        const bandwidthTicket = 't' + '1'.repeat(32);
        await ui.send({agent:{...agent,prefills:[{ticket:bandwidthTicket,tool:'bandwidth',tab:null,values:{Interop:'btest'}}]}});
        assert.equal(ui.window.location.hash,'#bandwidth');
        const bandwidth = ui.find('#settings').elements;
        assert.equal(bandwidth.Interop.value,'btest');
        for (const [field,value] of [[bandwidth.InteropUsername,'fixture-user'],[bandwidth.InteropPassword,'fixture-password']]) {
            field.value = value;
            field.dispatchEvent(new ui.window.Event('input',{bubbles:true}));
        }
        assert.equal(ui.find('#tool-copy-secrets').hidden,false,'An agent-created form shows the three copy actions after entering credentials');
        assert.equal(ui.find('#tool-copy-command').hidden,true);

        // A field that another setting hides is reported back, because the user can't see it and it isn't submitted.
        const tlsTicket = 't' + 'd'.repeat(32);
        await ui.send({agent:{...agent,prefills:[{ticket:tlsTicket,tool:'tls',tab:null,values:{TlsSource:'Local file',ComputerName:'example.org'}}]}});
        await ui.send({agent});
        const tlsAck = ui.requests.find(request => request.path === '/agent/prefill/' + tlsTicket);
        assert.deepEqual(tlsAck.body.hidden,['ComputerName']);
        // Switching back shows More options again before the hidden fields are reported.
        const serverTicket = 't' + '7'.repeat(32);
        await ui.send({agent:{...agent,prefills:[{ticket:serverTicket,tool:'tls',tab:null,values:{TlsSource:'Server',TimeoutMs:4000}}]}});
        await ui.send({agent});
        const serverAck = ui.requests.find(request => request.path === '/agent/prefill/' + serverTicket);
        assert.deepEqual(serverAck.body.hidden,[]);

        // Blocking reaches the server and shows on the light.
        const block = ui.find('#agent-block');
        block.checked = true;
        block.dispatchEvent(new ui.window.Event('change'));
        await flush();
        const blockRequest = ui.requests.find(request => request.path === '/agent/block');
        assert.deepEqual(blockRequest.body,{blocked:true});
        assert.equal(ui.find('#agent-light').textContent,'Agents blocked');

        ui.advance(120000);
        await ui.send({agent:{...agent,blocked:false,prefills:[]}});
        assert.equal(ui.find('#agent-light').textContent,'No agent');
    } finally {
        ui.window.close();
    }
}

async function exerciseConnectPrompt() {
    const usual = await openUi('http://127.0.0.1:13579/#subnetcalc');
    try {
        usual.find('#agent-connect').click();
        const prompt = usual.find('#agent-prompt').value;
        assert.equal(usual.find('#agent-dialog').open,true);
        assert.match(prompt,/http:\/\/127\.0\.0\.1:13579\//);
        assert.ok(prompt.includes(bridgeCommand));
        assert.match(prompt,/named network-tools is already set up/);
        assert.match(prompt,/http:\/\/127\.0\.0\.1:13579\/mcp/);
        assert.match(prompt,/network-tools:\/\/skill/);
        assert.match(prompt,/can't add an MCP server at all, use the same tools from the command line/);
        assert.ok(prompt.includes(clientCommand));
        assert.match(prompt,/This web UI is on port 13579\. If you use the stdio server, call its connect tool with port 13579 first\./);
        usual.find('#agent-copy').click();
        await flush();
        assert.equal(usual.copied(),prompt);
    } finally {
        usual.window.close();
    }
    const unusual = await openUi('http://127.0.0.1:50123/#subnetcalc');
    try {
        unusual.find('#agent-connect').click();
        assert.match(unusual.find('#agent-prompt').value,/call its connect tool with port 50123 first\. If you use the command line, add -Port 50123\./);
    } finally {
        unusual.window.close();
    }
}

(async () => {
    await exercisePrefill();
    await exerciseConnectPrompt();
})().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
