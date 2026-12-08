'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const { setTimeout: delay } = require('node:timers/promises');
const { runInNewContext } = require('node:vm');
const { JSDOM } = require('jsdom');

const asset = name => readFileSync(join(__dirname, '../../web', name), 'utf8');
const model = { URL };
runInNewContext(asset('discovery.js'), model);
const now = Date.now();
const timeAt = seconds => new Date(now + seconds * 1000).toISOString();
const lldp = {
    InterfaceName: 'Ethernet', Protocol: 'LLDP', Name: 'XXXCORE', PortId: 'Gi1/0/24',
    Source: '02:11:22:33:44:24', SourceMac: '02:11:22:33:44:24', SourceMacOrigin: 'Frame',
    Details: { ChassisId: '02:11:22:33:44:00' }, Summary: 'Advertisement', TtlSeconds: 120,
    Time: timeAt(-2), HistorySource: 'lldp'
};
const ubiquiti = {
    InterfaceName: 'Ethernet', Protocol: 'UBNT', Name: 'XXXCORE-1',
    Source: '192.0.2.10', SourceMac: '02:11:22:33:44:00', SourceMacOrigin: 'Advertisement',
    Summary: 'Advertisement', Time: timeAt(-1), HistorySource: 'ubnt'
};

test('resolves the full name and LLDP port from independent sightings of the same MAC', () => {
    const portMac = { ...ubiquiti, SourceMac: lldp.SourceMac };
    const dhcp = { ...ubiquiti, Protocol: 'DHCPV4', Source: '0.0.0.0', SourceMacOrigin: 'Frame',
        IdentityMac: ubiquiti.SourceMac, Summary: 'DHCPDISCOVER', HistorySource: 'dhcp' };
    for (const discovery of [ubiquiti, portMac, dhcp]) {
        for (const rows of [[lldp, discovery], [discovery, lldp]]) {
            const { groups } = model.discoveryInventory(rows, rows);
            assert.equal(groups.length, 1);
            const [group] = groups;
            assert.equal(group.title, 'XXXCORE-1');
            assert.equal(group.names.get('LLDP').name, 'XXXCORE');
            assert.equal(group.latest.get('LLDP').PortId, 'Gi1/0/24');
            assert.equal(group.latest.get(discovery.Protocol).Name, 'XXXCORE-1');
            assert.ok(group.macs.has(lldp.SourceMac));
            assert.ok(group.macs.has(lldp.Details.ChassisId));
            const [prior] = model.discoveryInventory([discovery], []).groups;
            assert.ok(group.keys.has(prior.id));
            assert.deepEqual([...group.historySources].sort(), [discovery.HistorySource, 'lldp'].sort());
        }
    }
    assert.equal(model.discoveryInventory([lldp, { ...ubiquiti, InterfaceName: 'USB Ethernet' }], []).groups.length, 2);
    const localId = { ...lldp, Details:{ ...lldp.Details, ChassisIdSubtype:'7' } };
    assert.equal(model.discoveryInventory([localId,ubiquiti], []).groups.length, 2);
});

test('resolves two switches that advertise the same truncated name by their own MACs', () => {
    const link = { ...lldp, Details: { ...lldp.Details, ManagementAddresses: '192.0.2.10' } };
    const otherLink = { ...link, Source: '02:11:22:33:55:24', SourceMac: '02:11:22:33:55:24',
        PortId: 'Gi1/0/25', Details: { ChassisId: '02:11:22:33:55:00', ManagementAddresses: '192.0.2.11' } };
    const otherName = { ...ubiquiti, Name: 'XXXCORE-2', Source: '192.0.2.11', SourceMac: otherLink.Details.ChassisId };
    const { groups } = model.discoveryInventory([link, otherLink, ubiquiti, otherName], []);
    const namesByPort = Object.fromEntries(Array.from(groups, group => [group.latest.get('LLDP')?.PortId, group.title]));
    assert.equal(groups.length, 2);
    assert.deepEqual(namesByPort, { 'Gi1/0/24': 'XXXCORE-1', 'Gi1/0/25': 'XXXCORE-2' });

    const conflictingMac = { ...ubiquiti, Name: link.Name, SourceMac: '02:aa:bb:cc:dd:ee' };
    assert.equal(model.discoveryInventory([link, conflictingMac], []).groups.length, 2);
    const ambiguous = { ...otherName, SourceMac: lldp.Details.ChassisId, Protocol: 'MNDP' };
    const discovery = [lldp, ubiquiti, ambiguous];
    assert.equal(model.discoveryInventory(discovery, []).groups[0].title, 'XXXCORE');
    assert.equal(model.discoveryLinkNeighbors({ discovery })[0].device, 'XXXCORE');
});

test('joins DHCP clients and leases using client IDs without adopting the relay or offered address', () => {
    const duid = '00030001021122334400';
    const client = { ...ubiquiti, Protocol:'DHCPV4', Summary:'DHCPDISCOVER', Source:'0.0.0.0',
        IdentityMac:ubiquiti.SourceMac, SourceMacOrigin:'Frame', Details:{ ClientIdentifier:'FF00000001' + duid } };
    const clientV6 = { InterfaceName:'Ethernet', Protocol:'DHCPV6', Summary:'Solicit', Name:ubiquiti.Name,
        Source:'fe80::10', Time:ubiquiti.Time, Details:{ ClientDuid:duid } };
    const ack = { ...client, Summary:'DHCPACK', Source:'192.0.2.200', SourceMac:'02:aa:bb:cc:dd:ee',
        ClaimId:'v4-lease', IdentityAddresses:'192.0.2.42' };
    const reply = { ...clientV6, Summary:'Reply', ClaimId:'v6-lease', Source:'fe80::200', IdentityAddresses:'2001:db8::42' };
    const relay = { ...ubiquiti, Name:'relay', Source:ack.Source, SourceMac:ack.SourceMac };
    const { groups } = model.discoveryInventory([lldp,client,clientV6,ack,reply,relay], []);
    assert.equal(groups.length, 2);
    const host = groups.find(group => group.protocols.has('LLDP'));
    assert.deepEqual([...host.protocols].sort(), ['DHCPV4','DHCPV6','LLDP']);
    assert.deepEqual([...host.addresses], ['fe80::10']);
    assert.deepEqual([...host.leaseAddresses].sort(), ['192.0.2.42','2001:db8::42']);
    assert.equal(host.claim, false);
    assert.equal(host.macs.has(relay.SourceMac), false);
    const different = { ...client, IdentityMac:'02:00:00:00:00:77', SourceMac:'02:00:00:00:00:77' };
    assert.equal(model.discoveryInventory([client,different], []).groups.length, 2);
    const otherVlan = { ...clientV6, Details:{ ...clientV6.Details, VlanTags:'7' } };
    assert.equal(model.discoveryInventory([clientV6,otherVlan], []).groups.length, 2);
});

test('joins hardware serials across MACs in the same manufacturer namespace', () => {
    const link = { ...lldp, Details:{ ...lldp.Details, Manufacturer:'Acme', SerialNumber:'AB-123' } };
    const camera = { ...ubiquiti, Protocol:'GVCP', SourceMac:'02:00:00:00:00:42',
        Details:{ Manufacturer:'acme', SerialNumber:'AB-123' } };
    let { groups } = model.discoveryInventory([camera,link], []);
    assert.equal(groups.length, 1);
    assert.ok(groups[0].macs.has(camera.SourceMac));
    assert.ok(groups[0].macs.has(link.Details.ChassisId));
    assert.ok(groups[0].protocols.has('LLDP'));
    assert.equal(groups[0].title, 'XXXCORE-1');
    assert.equal(model.discoveryLinkNeighbors({ discovery:[link,camera] })[0].device, 'XXXCORE-1');
    const otherMaker = { ...camera, Details:{ ...camera.Details, Manufacturer:'Other' } };
    assert.equal(model.discoveryInventory([link,otherMaker], []).groups.length, 2);
    const otherSerial = { ...camera, SourceMac:link.Details.ChassisId, Details:{ ...camera.Details, SerialNumber:'AB-456' } };
    ({ groups } = model.discoveryInventory([link,otherSerial], []));
    assert.equal(groups.length, 2);
    assert.equal(new Set(Array.from(groups, group => group.id)).size, 2);
    assert.equal(model.discoveryLinkNeighbors({ discovery:[link,otherSerial] })[0].device, 'XXXCORE');
});

test('uses the advertised camera endpoint when a discovery reply has a different packet source', () => {
    const host = ubiquiti;
    const relay = { ...host, Name:'relay', Source:'192.0.2.200', SourceMac:'02:aa:bb:cc:dd:ee' };
    const camera = { ...relay, Protocol:'GVCP', Name:'camera', SourceMacOrigin:'Frame', MacVendor:'Relay vendor',
        IdentityMac:host.SourceMac, IdentityAddresses:host.Source };
    const { groups } = model.discoveryInventory([host,relay,camera], []);
    assert.equal(groups.length, 2);
    const cameraGroup = groups.find(group => group.protocols.has('GVCP'));
    assert.equal(cameraGroup.mac, host.SourceMac);
    assert.deepEqual([...cameraGroup.addresses], [host.Source]);
    assert.equal(cameraGroup.macs.get(host.SourceMac).vendor, undefined);
});

test('uses fresh VLAN-scoped management addresses and provisional hostnames', () => {
    const link = { ...lldp, Details:{ ...lldp.Details, ManagementAddresses:ubiquiti.Source, VlanTags:'24' } };
    const name = { ...ubiquiti, SourceMac:null, SourceMacOrigin:null, Details:{ VlanTags:'24' } };
    const findLink = rows => model.discoveryInventory(rows, []).groups.find(group => group.protocols.has('LLDP'));
    assert.equal(findLink([link,name]).title, 'XXXCORE-1');
    assert.equal(model.discoveryLinkNeighbors({ discovery:[link,name] })[0].device, 'XXXCORE-1');
    for (const wrongScope of ['', '25']) {
        const otherVlan = { ...name, Details:{ VlanTags:wrongScope } };
        assert.equal(findLink([link,otherVlan]).title, 'XXXCORE');
        assert.equal(model.discoveryLinkNeighbors({ discovery:[link,otherVlan] })[0].device, 'XXXCORE');
    }
    const ambiguous = { ...name, Details:{ VlanScopeAmbiguous:'true', VlanTags:'24' } };
    assert.equal(findLink([link,ambiguous]).title, 'XXXCORE');
    const oldOwner = { ...name, SourceMac:'02:00:00:00:00:78', SourceMacOrigin:'Advertisement', Time:timeAt(-3600) };
    assert.equal(findLink([link,oldOwner,name]).title, 'XXXCORE-1');
    assert.equal(findLink([link,{ ...oldOwner, Time:timeAt(-1) },name]).title, 'XXXCORE');
    const renamed = { ...name, Source:'192.0.2.11', Name:link.Name };
    assert.equal(model.discoveryInventory([link,renamed], []).groups.length, 1);
    assert.equal(model.discoveryInventory([link,{ ...renamed, SourceMac:oldOwner.SourceMac,
        SourceMacOrigin:'Advertisement' }], []).groups.length, 2);
});

test('groups scoped protocol entities and relates the observed host without adopting a relay', () => {
    const host = ubiquiti;
    const relay = { ...host, Name:'relay', Source:'192.0.2.200', SourceMac:'02:aa:bb:cc:dd:ee' };
    const bacnet = { Protocol:'BACNET', InterfaceName:'Ethernet', Time:host.Time, Summary:'I-Am', Source:host.Source,
        Name:'BACnet device 42', Details:{ DeviceInstance:'42' } };
    const forwarded = { ...bacnet, ClaimId:'forwarded-device', Source:relay.Source, IdentityAddresses:host.Source };
    const ospf = { ...bacnet, Protocol:'OSPF', Summary:'Hello', Details:{ RouterId:'192.0.2.90', Version:'2', AreaId:'0.0.0.0' } };
    const gateway = { ...bacnet, Protocol:'VRRP', Summary:'Advertisement', Name:'VRRP group 42',
        ClaimId:'virtual-gateway-42', IdentityAddresses:'192.0.2.42', Details:{} };
    const rows = [host,relay,bacnet,forwarded,ospf,gateway,{ ...gateway, Source:relay.Source }];
    const { groups } = model.discoveryInventory(rows, []);
    assert.equal(groups.length, 5);
    const entity = protocol => groups.find(group => group.protocols.has(protocol));
    assert.deepEqual([...entity('BACNET').addresses], [host.Source]);
    assert.deepEqual([...entity('BACNET').relatedHosts].map(group => group.title), [host.Name]);
    assert.deepEqual([...entity('OSPF').relatedHosts].map(group => group.title), [host.Name]);
    assert.deepEqual([...entity('VRRP').addresses], ['192.0.2.42']);
    assert.deepEqual([...entity('VRRP').relatedHosts].map(group => group.title).sort(), [host.Name,relay.Name].sort());
    const remote = { ...forwarded, IdentityAddresses:null, Details:{ DeviceInstance:'42', BacnetSource:'15/0a' } };
    assert.equal(model.discoveryInventory([bacnet,remote], []).groups.length, 2);
    const otherArea = { ...ospf, Details:{ ...ospf.Details, AreaId:'0.0.0.1' } };
    assert.equal(model.discoveryInventory([ospf,otherArea], []).groups.length, 2);
});

test('updates local host link details from the discovery stream on another tool tab', async () => {
    const { window } = new JSDOM(asset('index.html'), {
        url: 'http://127.0.0.1/#scan', runScripts: 'outside-only'
    });
    try {
        let events;
        const adapters = ['Ethernet', 'USB Ethernet'].map(InterfaceName => ({
            InterfaceName, Status: 'Up', Type: 'Ethernet', Addresses: []
        }));
        window.fetch = async path => {
            if (path === '/tools.json') return { ok: true, json: async () => JSON.parse(asset('tools.json')) };
            if (path === '/discovery-signatures.json') return { ok: true, json: async () => ({ schemaVersion: 1 }) };
            if (path === '/host-info') return { ok: true, json: async () => ({
                Hostname: 'test-host', Primary: { InterfaceName: 'Ethernet', IPAddress: '192.0.2.5' },
                Interfaces: adapters, Routes: [], Dns: {}, Dhcp: [], System: { Disks: [] }
            }) };
            throw new Error('Unexpected request to ' + path);
        };
        window.EventSource = class { constructor() { events = this; } };
        window.eval(['discovery.js', 'host-info.js', 'app.js'].map(asset).join('\n'));
        await delay(0);
        assert.ok(events?.onmessage, window.document.querySelector('#problem').textContent);

        const find = id => window.document.getElementById(id);
        const send = discovery => events.onmessage({ data: JSON.stringify({
            monitors: [], dnsTabs: [], runs: [{ tool: 'discovery', slot: 'discovery', status: 'Stopped', discovery }]
        }) });
        const time = new Date().toISOString();
        const primary = { ...lldp, Time: time };
        const nameSighting = { ...ubiquiti, Time: time };
        const other = { ...primary, InterfaceName: 'USB Ethernet', Protocol: 'CDP', Name: 'lab-switch', PortId: 'Gi0/1' };
        const local = { ...primary, SourceMac: '02:00:00:00:00:01', IsLocal: true, Name: 'test-host', PortId: 'Ethernet' };
        send([primary, nameSighting, other, local, { ...primary, InterfaceName: 'Unknown adapter' }]);
        assert.equal(find('host-link').hidden, false);
        assert.equal(find('host-link-device').textContent, 'XXXCORE-1');
        assert.match(find('host-link-port').textContent, /Gi1\/0\/24/);
        const details = () => [...find('host-links').querySelectorAll('tbody tr')]
            .map(row => [...row.cells].map(cell => cell.textContent));
        assert.deepEqual(details(), [
            ['Ethernet', 'XXXCORE-1', 'Gi1/0/24', 'LLDP'],
            ['USB Ethernet', 'lab-switch', 'Gi0/1', 'CDP']
        ]);

        const switched = new Promise(resolve => window.addEventListener('hashchange', resolve, { once: true }));
        window.location.hash = '#discovery';
        await switched;
        const card = [...window.document.querySelectorAll('.discovery-device')]
            .find(card => card.querySelector('summary strong').textContent === 'XXXCORE-1');
        assert.ok(card, 'The inventory uses the full name from the matched MAC');
        assert.match(card.querySelector('.discovery-link-ports').textContent, /Gi1\/0\/24/);

        send([primary, other, { ...primary, Summary: 'Shutdown', TtlSeconds: 0 }]);
        assert.equal(find('host-link-device').textContent, 'USB Ethernet · lab-switch');
        assert.equal(details().length, 1);
        send([]);
        assert.equal(find('host-link').hidden, true);
        assert.equal(find('host-links').hidden, true);

        send([{ ...primary, Time: new Date().toISOString(), TtlSeconds: 1 }]);
        assert.equal(find('host-link').hidden, false);
        await delay(1100);
        assert.equal(find('host-link').hidden, true);
        assert.equal(find('host-links').hidden, true);
    } finally {
        window.close();
    }
});
