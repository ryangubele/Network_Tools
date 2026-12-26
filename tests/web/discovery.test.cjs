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

const deviceMac = '02:7d:9e:24:b0:61';
const deviceV4 = '203.0.113.36';
const deviceV6 = 'fe80::128:af0e:9b63:a201';
const dualStackSightings = [
    { Protocol:'NDP', Source:deviceV6, SourceMacOrigin:'Frame', Summary:'Neighbor solicitation',
        Time:timeAt(-300), HistorySource:'ndp-v6' },
    { Protocol:'WSD', Source:deviceV4, SourceMac:deviceMac.toUpperCase().replaceAll(':','-'), SourceMacOrigin:'Frame', SourceMacOnLink:true,
        Summary:'Probe', Time:timeAt(-2), HistorySource:'wsd-v4' },
    { Protocol:'MDNS', Source:deviceV4, SourceMacOrigin:'NeighborCache', Summary:'Query: PTR',
        Time:timeAt(-1), HistorySource:'mdns-v4' },
    { Protocol:'WSD', Source:deviceV6, SourceMacOrigin:'NeighborCache', Summary:'Probe',
        Time:timeAt(0), HistorySource:'wsd-v6' }
].map(row => ({ InterfaceName:'Ethernet', SourceMac:deviceMac, ...row }));
const replySummary = { MDNS:'Response', WSD:'ProbeMatch' };
const dualStackReplies = dualStackSightings.map(row => ({ ...row, Summary:replySummary[row.Protocol] ?? row.Summary }));

test('combines quiet NDP and active IPv4 and IPv6 traffic by source MAC', () => {
    const queries = dualStackSightings.slice(1);
    const queryOnly = model.discoveryInventory(queries, [], {}, 60, now).groups;
    for (const rows of [dualStackReplies, dualStackSightings, [...dualStackSightings].reverse()]) {
        const { groups } = model.discoveryInventory(rows, rows, {}, 60, now);
        assert.equal(groups.length, 1);
        const [group] = groups;
        assert.equal(group.id, queryOnly[0].id);
        assert.equal(group.mac, deviceMac);
        assert.deepEqual([...group.macs.keys()], [deviceMac]);
        assert.deepEqual([...group.addresses], [deviceV4, deviceV6]);
        assert.deepEqual([...group.protocols].sort(), ['MDNS', 'NDP', 'WSD']);
        assert.deepEqual([...group.historySources].sort(), ['mdns-v4', 'ndp-v6', 'wsd-v4', 'wsd-v6']);
        assert.deepEqual([...group.history], rows);
        assert.equal(group.first, timeAt(-300));
        assert.equal(group.last, timeAt(0));
        assert.ok(group.expires > now);
    }
    assert.equal(queryOnly.length, 1);
});

test('keeps forwarding traffic, claims, and observations on another adapter separate from the MAC owner', () => {
    const [host, query] = dualStackSightings;
    const lookup = { ...query, Summary:'ProbeMatch' };
    const forwarded = { ...lookup, Source:'198.51.100.4', SourceMacOnLink:false };
    const ambiguous = { ...lookup, Source:'203.0.113.129', Details:{ VlanScopeAmbiguous:'true' } };
    const proxy = { ...host, Summary:'Neighbor advertisement', ClaimId:'proxy',
        IdentityMac:deviceMac, IdentityAddresses:'fe80::42', HistorySource:'proxy' };
    const otherAdapter = { ...query, InterfaceName:'USB Ethernet' };
    const rows = [host, lookup, forwarded, ambiguous, proxy, otherAdapter];
    const { groups } = model.discoveryInventory(rows, rows, {}, 60, now);
    assert.equal(groups.length, 5);
    const owner = groups.find(group => group.addresses.includes(deviceV6));
    assert.deepEqual([...owner.addresses], [deviceV4, deviceV6]);
    assert.deepEqual([...owner.history], [host, lookup]);
    assert.ok(groups.some(group => group.claim && group.addresses.includes('fe80::42')));
});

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
    const query = { ...camera, Protocol:'LLMNR', Summary:'Query: A', SourceMacOrigin:'NeighborCache', Details:{} };
    const withQuery = model.discoveryInventory([link,camera,query], [query]).groups;
    assert.equal(withQuery.length, 1);
    assert.deepEqual([...withQuery[0].history], [query]);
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

test('updates local host links and exports the grouped inventory from the discovery stream', async () => {
    const { window } = new JSDOM(asset('index.html'), {
        url: 'http://127.0.0.1/#scan', runScripts: 'outside-only'
    });
    try {
        let events;
        const adapters = ['Ethernet', 'USB Ethernet'].map(InterfaceName => ({
            InterfaceName, Status: 'Up', Type: 'Ethernet', Addresses: []
        }));
        window.fetch = async path => {
            if (path === '/tools.json?startup=1') return { ok: true, json: async () => JSON.parse(asset('tools.json')) };
            if (path === '/discovery-signatures.json') return { ok: true, json: async () => ({ schemaVersion: 1 }) };
            if (path === '/host-info?wait=1') return { ok: true, json: async () => ({
                Hostname: 'test-host', Primary: { InterfaceName: 'Ethernet', IPAddress: '192.0.2.5' },
                Interfaces: adapters, Routes: [], Dns: {}, Dhcp: [], System: { Disks: [] }
            }) };
            throw new Error('Unexpected request to ' + path);
        };
        window.EventSource = class { constructor() { events = this; } };
        window.eval(['discovery.js', 'host-info.js', 'app.js'].map(asset).join('\n'));
        await delay(0);
        assert.ok(events?.onmessage, window.document.querySelector('#problem').textContent);
        events.onopen();
        await delay(0);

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

        send(dualStackReplies);
        const search = window.document.querySelector('.discovery-filter input');
        search.value = deviceMac;
        search.dispatchEvent(new window.Event('input'));
        const [device, ...duplicates] = window.document.querySelectorAll('.discovery-device:not([hidden])');
        assert.ok(device);
        assert.equal(duplicates.length, 0);
        assert.equal(device.hasAttribute('data-quiet'), false);
        assert.ok(device.querySelector('summary').textContent.includes(deviceV4));
        assert.ok(device.querySelector('summary').textContent.includes(deviceV6));

        let csv, filename;
        window.Blob = class { constructor(parts) { csv = parts.join(''); } };
        window.URL.createObjectURL = () => 'blob:inventory';
        window.URL.revokeObjectURL = () => {};
        window.HTMLAnchorElement.prototype.click = function () { filename = this.download; };
        window.document.querySelector('.discovery-export button').click();
        assert.match(filename, /^discovery-inventory-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}Z\.csv$/);
        const [, row, end] = csv.split('\r\n');
        assert.ok(row.includes(`"${deviceV4}, ${deviceV6}","${deviceMac}"`));
        assert.ok(row.includes('"MDNS, NDP, WSD"'));
        assert.equal(end, '');
    } finally {
        window.close();
    }
});

test('reconciles ARP replies, ARP probes, and DHCPv4 ACKs without Option 61 into their confirmed host while keeping proxy claims separate', () => {
    const hostMac = '00:00:5e:00:53:01';
    const hostIp = '192.0.2.10';
    const arpRequest = {
        InterfaceName: 'Ethernet', Protocol: 'ARP', Source: hostIp,
        SourceMac: hostMac.toUpperCase(), SourceMacOrigin: 'Frame', SourceMacOnLink: true,
        IdentityMac: hostMac.toUpperCase(), MacVendor: 'Example Registry',
        Summary: 'Request', Time: timeAt(-10), HistorySource: 'arp-req',
        Details: { SenderHardwareAddress: hostMac.toUpperCase(), SenderProtocolAddress: hostIp, TargetProtocolAddress: '192.0.2.1' }
    };
    const arpReply = {
        InterfaceName: 'Ethernet', Protocol: 'ARP', Source: hostIp,
        SourceMac: hostMac.replaceAll(':', '-'), SourceMacOrigin: 'Frame', SourceMacOnLink: true,
        ClaimId: 'arp-reply-1', IdentityMac: hostMac.replaceAll(':', '-'), IdentityAddresses: hostIp,
        Summary: 'Reply', Time: timeAt(-56), HistorySource: 'arp-rep',
        Details: { SenderHardwareAddress: hostMac.toUpperCase(), SenderProtocolAddress: hostIp, TargetProtocolAddress: '192.0.2.1' }
    };
    const arpProbe = {
        InterfaceName: 'Ethernet', Protocol: 'ARP', Source: '0.0.0.0',
        SourceMac: hostMac, SourceMacOrigin: 'Frame', SourceMacOnLink: true,
        ClaimId: 'arp-probe-1', IdentityMac: hostMac, IdentityAddresses: null,
        Summary: 'Address probe', Time: timeAt(-70), HistorySource: 'arp-probe',
        Details: { SenderHardwareAddress: hostMac.toUpperCase(), SenderProtocolAddress: '0.0.0.0', TargetProtocolAddress: '192.0.2.77' }
    };
    const dhcpAckNoOpt61 = {
        InterfaceName: 'Ethernet', Protocol: 'DHCPV4', Source: '192.0.2.1',
        SourceMac: '02:00:00:00:00:01', SourceMacOrigin: 'Frame',
        ClaimId: 'dhcp-ack-1', IdentityMac: hostMac, IdentityAddresses: hostIp,
        Summary: 'DHCPACK', Time: timeAt(-30), HistorySource: 'dhcp-ack', Details: {}
    };
    const proxyArpReply = {
        InterfaceName: 'Ethernet', Protocol: 'ARP', Source: '192.0.2.99',
        SourceMac: hostMac, SourceMacOrigin: 'Frame', SourceMacOnLink: true,
        ClaimId: 'arp-proxy-1', IdentityMac: hostMac, IdentityAddresses: '192.0.2.99',
        MacVendor: 'Example Registry', Summary: 'Reply', Time: timeAt(-5), HistorySource: 'arp-proxy',
        Details: { SenderHardwareAddress: hostMac.toUpperCase(), SenderProtocolAddress: '192.0.2.99', TargetProtocolAddress: '192.0.2.1' }
    };
    const otherVlanReply = {
        ...arpReply, ClaimId: 'arp-reply-vlan20', HistorySource: 'arp-rep-v20',
        Details: { ...arpReply.Details, VlanTags: '20' }
    };

    for (const rows of [[arpRequest, arpReply], [arpReply, arpRequest]]) {
        const { groups } = model.discoveryInventory(rows, rows, {}, 60, now);
        assert.equal(groups.length, 1);
        assert.equal(groups[0].mac, hostMac);
        assert.equal(groups[0].macVendor, 'Example Registry');
        assert.equal(groups[0].claim, false);
        assert.deepEqual([...groups[0].addresses], [hostIp]);
        assert.deepEqual([...groups[0].historySources].sort(), ['arp-rep', 'arp-req']);
        assert.equal(groups[0].first, timeAt(-56));
        assert.equal(groups[0].last, timeAt(-10));
    }

    // ARP reply + mDNS (without any ARP request) still merges into one host.
    const mdns = {
        InterfaceName: 'Ethernet', Protocol: 'MDNS', Source: hostIp,
        SourceMac: hostMac, SourceMacOrigin: 'NeighborCache',
        Summary: 'Response', Time: timeAt(-8), HistorySource: 'mdns-1'
    };
    const mdnsWithReply = model.discoveryInventory([arpReply, mdns], [arpReply, mdns], {}, 60, now).groups;
    assert.equal(mdnsWithReply.length, 1);
    assert.deepEqual([...mdnsWithReply[0].protocols].sort(), ['ARP', 'MDNS']);

    // ARP probe merges into its physical MAC owner without adding the tentative target IP,
    // DHCPv4 ACK without Option 61 merges into the host owning (MAC, IP),
    // while proxy ARP for an unowned IP and a different-VLAN reply stay separate.
    const combined = [arpRequest, arpReply, arpProbe, dhcpAckNoOpt61, proxyArpReply, otherVlanReply];
    const { groups } = model.discoveryInventory(combined, combined, {}, 60, now);
    assert.equal(groups.length, 3);
    const owner = groups.find(group => !group.claim);
    assert.deepEqual([...owner.addresses], [hostIp]);
    assert.deepEqual([...owner.protocols].sort(), ['ARP', 'DHCPV4']);
    assert.deepEqual([...owner.historySources].sort(), ['arp-probe', 'arp-rep', 'arp-req', 'dhcp-ack']);
    const proxy = groups.find(group => group.claim && group.addresses.includes('192.0.2.99'));
    assert.ok(proxy);
    assert.equal(proxy.macVendor, 'Example Registry');
    const vlanReply = groups.find(group => group.historySources.has('arp-rep-v20'));
    assert.notEqual(vlanReply, owner);
    assert.equal(vlanReply.claim, true);
    assert.deepEqual([...vlanReply.historySources], ['arp-rep-v20']);
});

test('unifies query-only, quiet IP-only, and transitively bridged sightings regardless of arrival order', () => {
    const mac = '00:00:5e:00:53:02';
    const ip = '198.51.100.20';

    // Query-only host: one sighting with MAC, one IP-only.
    const queryWithMac = {
        InterfaceName: 'Ethernet', Protocol: 'MDNS', Source: ip,
        SourceMac: mac, SourceMacOrigin: 'NeighborCache',
        Summary: 'Query: PTR', Time: timeAt(-5), HistorySource: 'q-mac'
    };
    const queryIpOnly = {
        InterfaceName: 'Ethernet', Protocol: 'SSDP', Source: ip,
        Summary: 'M-SEARCH', Time: timeAt(-2), HistorySource: 'q-ip'
    };
    for (const rows of [[queryWithMac, queryIpOnly], [queryIpOnly, queryWithMac]]) {
        const { groups } = model.discoveryInventory(rows, rows, {}, 60, now);
        assert.equal(groups.length, 1);
        assert.equal(groups[0].mac, mac);
        assert.deepEqual([...groups[0].addresses], [ip]);
        assert.deepEqual([...groups[0].historySources].sort(), ['q-ip', 'q-mac']);
    }

    // Quiet/expired IP-only sighting joins live host with the same IP, and two quiet IP-only sightings join each other.
    const quietIp1 = {
        InterfaceName: 'Ethernet', Protocol: 'SSDP', Source: '203.0.113.30',
        Summary: 'NOTIFY', Time: timeAt(-400), HistorySource: 'quiet-1'
    };
    const quietIp2 = {
        InterfaceName: 'Ethernet', Protocol: 'MDNS', Source: '203.0.113.30',
        Summary: 'Response', Time: timeAt(-350), HistorySource: 'quiet-2'
    };
    const liveOwner = {
        InterfaceName: 'Ethernet', Protocol: 'ARP', Source: '203.0.113.30',
        SourceMac: '00:00:5e:00:53:03', SourceMacOrigin: 'Frame', IdentityMac: '00:00:5e:00:53:03',
        Summary: 'Request', Time: timeAt(-4), HistorySource: 'live-1'
    };
    assert.equal(model.discoveryInventory([quietIp1, quietIp2], [], {}, 60, now).groups.length, 1);
    const mergedQuiet = model.discoveryInventory([quietIp1, liveOwner], [quietIp1, liveOwner], {}, 60, now).groups;
    assert.equal(mergedQuiet.length, 1);
    assert.equal(mergedQuiet[0].mac, '00:00:5e:00:53:03');
    assert.deepEqual([...mergedQuiet[0].historySources].sort(), ['live-1', 'quiet-1']);

    // Ambiguous quiet IP-only sighting with two distinct MAC owners does not merge into either.
    const otherOwner = { ...liveOwner, SourceMac: '00:00:5e:00:53:04', IdentityMac: '00:00:5e:00:53:04', HistorySource: 'live-2' };
    for (const evidence of [[quietIp1, liveOwner, otherOwner], []]) {
        const ambiguous = model.discoveryInventory(evidence, [quietIp1, liveOwner, otherOwner], {}, 60, now).groups;
        assert.equal(ambiguous.length, 3);
        const groupWith = source => ambiguous.find(group => group.historySources.has(source));
        assert.deepEqual([...groupWith('quiet-1').historySources], ['quiet-1']);
        assert.equal(groupWith('quiet-1').mac, '');
        assert.deepEqual([...groupWith('live-1').historySources], ['live-1']);
        assert.deepEqual([...groupWith('live-2').historySources], ['live-2']);
    }

    // Transitive bridging: IP-only + MAC-only + MAC+IP in all 6 arrival orders.
    const ipOnly = {
        InterfaceName: 'Ethernet', Protocol: 'SSDP', Source: '198.51.100.40',
        Summary: 'NOTIFY', Time: timeAt(-9), HistorySource: 't-ip'
    };
    const macOnly = {
        InterfaceName: 'Ethernet', Protocol: 'DHCPV4', Source: '0.0.0.0',
        SourceMac: '00:00:5e:00:53:05', SourceMacOrigin: 'Frame', IdentityMac: '00:00:5e:00:53:05',
        Summary: 'DHCPDISCOVER', Time: timeAt(-6), HistorySource: 't-mac'
    };
    const bridge = {
        InterfaceName: 'Ethernet', Protocol: 'ARP', Source: '198.51.100.40',
        SourceMac: '00:00:5e:00:53:05', SourceMacOrigin: 'Frame', IdentityMac: '00:00:5e:00:53:05',
        Summary: 'Request', Time: timeAt(-3), HistorySource: 't-bridge'
    };
    const permutations = [
        [ipOnly, macOnly, bridge], [ipOnly, bridge, macOnly],
        [macOnly, ipOnly, bridge], [macOnly, bridge, ipOnly],
        [bridge, ipOnly, macOnly], [bridge, macOnly, ipOnly]
    ];
    for (const rows of permutations) {
        const { groups } = model.discoveryInventory(rows, rows, {}, 60, now);
        assert.equal(groups.length, 1);
        assert.equal(groups[0].mac, '00:00:5e:00:53:05');
        assert.deepEqual([...groups[0].addresses], ['198.51.100.40']);
        assert.deepEqual([...groups[0].protocols].sort(), ['ARP', 'DHCPV4', 'SSDP']);
    }
});

test('keeps quiet IP-only sightings apart from owners on another interface or VLAN', () => {
    const quiet = {
        InterfaceName: 'Ethernet', Protocol: 'SSDP', Source: '203.0.113.30',
        Summary: 'NOTIFY', Time: timeAt(-400), HistorySource: 'quiet-1'
    };
    const owner = {
        InterfaceName: 'Ethernet', Protocol: 'ARP', Source: '203.0.113.30',
        SourceMac: '00:00:5e:00:53:03', SourceMacOrigin: 'Frame', IdentityMac: '00:00:5e:00:53:03',
        Summary: 'Request', Time: timeAt(-4), HistorySource: 'live-1'
    };
    const separate = [
        ['quiet sighting on another interface', { ...quiet, InterfaceName: 'USB Ethernet' }, owner],
        ['owner on another interface', quiet, { ...owner, InterfaceName: 'USB Ethernet' }],
        ['quiet sighting on another VLAN', { ...quiet, Details: { VlanTags: '20' } }, owner],
        ['owner on another VLAN', quiet, { ...owner, Details: { VlanTags: '20' } }]
    ];
    for (const [label, quietRow, ownerRow] of separate) {
        for (const evidence of [[quietRow, ownerRow], []]) {
            const { groups } = model.discoveryInventory(evidence, [quietRow, ownerRow], {}, 60, now);
            assert.equal(groups.length, 2, label);
            const quietGroup = groups.find(group => group.historySources.has('quiet-1'));
            const ownerGroup = groups.find(group => group.historySources.has('live-1'));
            assert.deepEqual([...quietGroup.historySources], ['quiet-1'], label);
            assert.deepEqual([...ownerGroup.historySources], ['live-1'], label);
            assert.equal(ownerGroup.mac, '00:00:5e:00:53:03', label);
        }
    }

    // The same interface and VLAN still joins, so the separations above are scope-driven.
    const joined = model.discoveryInventory([quiet, { ...owner, Details: { VlanTags: '' } }], [quiet, owner], {}, 60, now).groups;
    assert.equal(joined.length, 1);
    assert.deepEqual([...joined[0].historySources].sort(), ['live-1', 'quiet-1']);
});

test('joins NDP neighbor advertisement claims to their owner and keeps claims on another interface or VLAN separate', () => {
    const hostMac = '00:00:5e:00:53:01';
    const ndpOwner = {
        InterfaceName: 'Ethernet', Protocol: 'NDP', Source: '2001:db8::10',
        SourceMac: hostMac.toUpperCase(), SourceMacOrigin: 'Frame', IdentityMac: hostMac.toUpperCase(),
        Summary: 'Neighbor solicitation', Time: timeAt(-9), HistorySource: 'ndp-ns'
    };
    const ndpClaim = {
        InterfaceName: 'Ethernet', Protocol: 'NDP', Source: '2001:db8::10',
        SourceMac: hostMac.toUpperCase(), SourceMacOrigin: 'Frame',
        ClaimId: 'ndp-na-1', IdentityMac: hostMac.toUpperCase(), IdentityAddresses: '2001:db8::10',
        Summary: 'Neighbor advertisement', Time: timeAt(-8), HistorySource: 'ndp-na'
    };
    for (const rows of [[ndpOwner, ndpClaim], [ndpClaim, ndpOwner]]) {
        const { groups } = model.discoveryInventory(rows, rows, {}, 60, now);
        assert.equal(groups.length, 1);
        assert.equal(groups[0].claim, false);
        assert.equal(groups[0].mac, hostMac);
        assert.deepEqual([...groups[0].addresses], ['2001:db8::10']);
        assert.deepEqual([...groups[0].historySources].sort(), ['ndp-na', 'ndp-ns']);
    }

    const arpOwner = {
        InterfaceName: 'Ethernet', Protocol: 'ARP', Source: '192.0.2.10',
        SourceMac: hostMac, SourceMacOrigin: 'Frame', SourceMacOnLink: true, IdentityMac: hostMac,
        Summary: 'Request', Time: timeAt(-10), HistorySource: 'arp-req'
    };
    const arpReply = {
        InterfaceName: 'Ethernet', Protocol: 'ARP', Source: '192.0.2.10',
        SourceMac: hostMac, SourceMacOrigin: 'Frame', SourceMacOnLink: true,
        ClaimId: 'arp-reply-1', IdentityMac: hostMac, IdentityAddresses: '192.0.2.10',
        Summary: 'Reply', Time: timeAt(-6), HistorySource: 'arp-rep'
    };
    const separate = [
        ['ARP reply on another interface', arpOwner, { ...arpReply, InterfaceName: 'USB Ethernet' }],
        ['ARP reply on another VLAN', arpOwner, { ...arpReply, Details: { VlanTags: '20' } }],
        ['NDP neighbor advertisement claim on another interface', ndpOwner, { ...ndpClaim, InterfaceName: 'USB Ethernet' }],
        ['NDP neighbor advertisement claim on another VLAN', ndpOwner, { ...ndpClaim, Details: { VlanTags: '20' } }]
    ];
    for (const [label, ownerRow, claimRow] of separate) {
        const claimSource = claimRow.HistorySource;
        const { groups } = model.discoveryInventory([ownerRow, claimRow], [ownerRow, claimRow], {}, 60, now);
        assert.equal(groups.length, 2, label);
        const ownerGroup = groups.find(group => !group.claim);
        const claimGroup = groups.find(group => group.claim);
        assert.ok(ownerGroup && claimGroup, label);
        assert.deepEqual([...ownerGroup.historySources], [ownerRow.HistorySource], label);
        assert.deepEqual([...claimGroup.historySources], [claimSource], label);
    }
});

test('keeps virtual gateway entries separate from a host that owns the same MAC and IP', () => {
    const hostMac = '00:00:5e:00:53:01';
    const hostIp = '192.0.2.10';
    const owner = {
        InterfaceName: 'Ethernet', Protocol: 'ARP', Source: hostIp,
        SourceMac: hostMac, SourceMacOrigin: 'Frame', SourceMacOnLink: true, IdentityMac: hostMac,
        Summary: 'Request', Time: timeAt(-10), HistorySource: 'arp-req'
    };
    const reply = {
        ...owner, ClaimId: 'arp-reply-1', IdentityAddresses: hostIp,
        Summary: 'Reply', Time: timeAt(-6), HistorySource: 'arp-rep'
    };
    for (const protocol of ['VRRP', 'HSRP', 'GLBP', 'CARP']) {
        const source = protocol.toLowerCase();
        // Advertised identity MAC equal to the host MAC, and the virtual MAC a gateway normally advertises.
        for (const identityMac of [hostMac, '00:00:5e:00:01:2a']) {
            const gateway = {
                InterfaceName: 'Ethernet', Protocol: protocol, Source: hostIp,
                SourceMac: hostMac, SourceMacOrigin: 'Frame',
                ClaimId: source + '-42', IdentityMac: identityMac, IdentityAddresses: hostIp,
                Summary: 'Advertisement', Name: protocol + ' group 42', Time: timeAt(-5), HistorySource: source, Details: {}
            };
            for (const rows of [[owner, gateway], [owner, reply, gateway], [gateway, reply, owner]]) {
                const label = protocol + ' ' + identityMac;
                const { groups } = model.discoveryInventory(rows, rows, {}, 60, now);
                assert.equal(groups.length, 2, label);
                const gatewayGroup = groups.find(group => group.historySources.has(source));
                const hostGroup = groups.find(group => group.historySources.has('arp-req'));
                assert.deepEqual([...gatewayGroup.historySources], [source], label);
                assert.equal(gatewayGroup.claim, true, label);
                assert.equal(hostGroup.claim, false, label);
                assert.deepEqual([...hostGroup.historySources].sort(),
                    rows.includes(reply) ? ['arp-rep', 'arp-req'] : ['arp-req'], label);
            }
        }
    }
});
