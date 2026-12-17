'use strict';

function discoveryIp(value) {
    const address = String(value ?? '').trim().toLowerCase().split('%')[0];
    if (address.includes(':')) {
        try {
            const normalized = new URL('http://[' + address + ']/').hostname.slice(1,-1);
            return normalized === '::' || normalized.startsWith('ff') ? '' : normalized;
        } catch { return ''; }
    }
    if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(address)) return '';
    const octets = address.split('.').map(Number);
    return octets[0] === 0 || octets[0] >= 224 || octets.some(value => value > 255) ? '' : octets.join('.');
}

function discoveryMac(value) {
    const text = String(value ?? '').trim().toLowerCase();
    if (!/^(?:[0-9a-f]{12}|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})$/.test(text)) return '';
    const mac = text.replace(/[:-]/g,'');
    return mac !== '000000000000' && !(parseInt(mac.slice(0,2),16) & 1)
        ? mac.match(/../g).join(':') : '';
}

function discoveryIpv6Words(address) {
    const [left,right] = address.split('::');
    const words = left ? left.split(':') : [];
    if (right !== undefined) {
        const tail = right ? right.split(':') : [];
        words.push(...Array(8 - words.length - tail.length).fill('0'),...tail);
    }
    return words.map(word => word.padStart(4,'0'));
}

function discoveryEui64(address) {
    if (!address.includes(':')) return '';
    const id = discoveryIpv6Words(address).slice(4).join('');
    return id.slice(6,10) === 'fffe' ? id : '';
}

function discoveryIpOrder(address) {
    if (!address) return '2';
    if (address.includes(':')) return '1' + discoveryIpv6Words(address).join('');
    return '0' + address.split('.').map(octet => octet.padStart(3,'0')).join('');
}

const discoveryNameOrder = new Intl.Collator(undefined,{sensitivity:'base',numeric:true});
const discoverySorts = {
    name:(a,b) => Number(b.identified) - Number(a.identified) || discoveryNameOrder.compare(a.title,b.title),
    ip:(a,b) => a.ipOrder.localeCompare(b.ipOrder),
    heard:(a,b) => Date.parse(b.last) - Date.parse(a.last)
};

const discoveryDnsCache = new WeakMap();
const discoveryServiceType = /(?:^|\.)(_[a-z0-9-]+\._(?:tcp|udp)\.local\.)$/i;
const discoveryIppType = /^_ipps?\._tcp\.local\.$/;
const discoveryNasType = /^urn:schemas-upnp-org:device:nas:\d+$/i;
const discoveryPresenceType = '_nearbypresence._tcp.local.';
const discoveryQuickShareType = '_fc9f5ed42c8a._tcp.local.';
const discoveryLinkProtocols = ['LLDP','CDP'];
const discoveryVendorProtocols = ['MNDP','UBNT'];
const discoveryGatewayProtocols = ['VRRP','HSRP','GLBP','CARP'];
const discoveryHostProtocols = ['LLDP','CDP','MNDP','UBNT','MDNS','DHCPV4','DHCPV6','LLTD'];

function discoveryVlan(row) {
    return String(row.Details?.VlanTags ?? '').replace(/\s/g,'');
}

function discoveryChassisMac(row) {
    const subtype = row.Details?.ChassisIdSubtype;
    return row.Protocol === 'LLDP' && !row.IsLocal && (subtype == null || Number(subtype) === 4)
        ? discoveryMac(row.Details?.ChassisId) : '';
}
function dnsDiscoveryText(value) {
    return value.replace(/(?:\\[0-9]{3})+|\\(.)/g,(escaped,literal) => {
        if (literal !== undefined) return literal;
        const bytes = Uint8Array.from(escaped.slice(1).split('\\'),Number);
        return typeof TextDecoder === 'function' ? new TextDecoder().decode(bytes) : String.fromCharCode(...bytes);
    }).replace(/[\u0000-\u001f\u007f]/g,' ');
}

function meshcopHex(value, size) {
    const characters = value.match(/\\[0-9]{3}|\\.|./g) ?? [];
    if (characters.length !== size) return '';
    const bytes = characters.map(character => character.length === 4 ? Number(character.slice(1)) : character.at(-1).charCodeAt(0));
    if (bytes.some(byte => byte > 255)) return '';
    return bytes.map(byte => byte.toString(16).padStart(2,'0')).join('');
}

function discoveryDnsFacts(row) {
    if (discoveryDnsCache.has(row)) return discoveryDnsCache.get(row);
    const facts = {services:new Map(),queries:new Set(),addresses:[],lifetimes:new Map()};
    for (const line of row.Details?.Records ?? []) {
        const question = /^Question \S+ (\S+)$/.exec(line);
        if (question) {
            const type = discoveryServiceType.exec(question[1])?.[1].toLowerCase();
            if (type && type !== '_dns-sd._udp.local.') facts.queries.add(type);
            continue;
        }
        const record = /^(\S+) (\S+) (.*) \(TTL (\d+)s\)$/.exec(line);
        if (!record) continue;
        const [,owner,kind,data,ttl] = record;
        if (kind !== 'NSEC' && owner.toLowerCase() !== '_services._dns-sd._udp.local.') {
            facts.lifetimes.set(JSON.stringify([owner.toLowerCase(),kind,data]),Number(ttl));
        }
        if (kind === 'A' || kind === 'AAAA') {
            const address = discoveryIp(data);
            if (address) facts.addresses.push({owner,address});
            continue;
        }
        if (!['PTR','SRV','TXT'].includes(kind)) continue;
        const instanceOwner = kind === 'PTR' ? data : owner;
        const type = discoveryServiceType.exec(instanceOwner)?.[1].toLowerCase();
        if (!type || type === '_dns-sd._udp.local.' || instanceOwner.toLowerCase() === type) continue;
        const key = instanceOwner.toLowerCase();
        const instanceLabel = instanceOwner.slice(0,-type.length-1);
        if (!instanceLabel || instanceLabel.includes('.')) continue;
        const instance = dnsDiscoveryText(instanceLabel);
        if (!facts.services.has(key)) facts.services.set(key,{type,instance,fields:new Map()});
        const service = facts.services.get(key);
        if (kind === 'SRV') {
            const target = /^\d+ \d+ (\d+) (\S+)$/.exec(data);
            if (target) {
                service.port = target[1];
                service.host = target[2].replace(/\.$/,'');
            }
        } else if (kind === 'TXT') {
            for (const chunk of data.matchAll(/"((?:[^"\\]|\\.)*)"/g)) {
                const equals = chunk[1].indexOf('=');
                if (equals <= 0) continue;
                const field = chunk[1].slice(0,equals).toLowerCase();
                const raw = chunk[1].slice(equals+1);
                const binaryWidth = service.type === '_meshcop._udp.local.' ? ({xp:8,sb:4})[field] : 0;
                service.fields.set(field,binaryWidth ? meshcopHex(raw,binaryWidth) : dnsDiscoveryText(raw));
            }
        }
    }
    discoveryDnsCache.set(row,facts);
    return facts;
}

function discoveryMacIdentity(row, source, chassisBySource) {
    const identityMac = discoveryMac(row.IdentityMac);
    const mac = row.ClaimId ? identityMac : identityMac || discoveryMac(row.SourceMac || row.Source);
    const scope = row.InterfaceName ?? '';
    const key = (type,value) => scope + '\0' + type + ':' + value;
    const onLinkMac = source && row.IdentityAddresses == null && row.Details?.VlanScopeAmbiguous !== 'true' &&
        (row.SourceMacOrigin === 'NeighborCache' || (row.SourceMacOrigin === 'Frame' &&
            (row.SourceMacOnLink === true || row.Protocol === 'ARP' || row.Protocol === 'NDP' || /^fe[89ab][0-9a-f]:/.test(source))));
    const sourceIdentity = identityMac || discoveryMac(row.Source) || (onLinkMac || row.IsLocal || row.SourceMacOrigin === 'Advertisement' ||
        (!row.SourceMacOrigin && (discoveryLinkProtocols.includes(row.Protocol) || discoveryVendorProtocols.includes(row.Protocol))) ? mac : '');
    const chassis = discoveryChassisMac(row);
    const hardMac = row.ClaimId ? '' : chassis || (sourceIdentity && !row.IsLocal
        ? chassisBySource.get(key('mac',sourceIdentity)) || sourceIdentity : sourceIdentity);
    const macKey = hardMac ? key('mac',hardMac) : '';
    return {mac,chassis,sourceIdentity,hardMac,macKey,key};
}

function discoveryIsQuery(row) {
    return /^(Query\b|M-SEARCH\b|Probe$|Resolve$)/i.test(row.Summary ?? '') && row.Protocol !== 'UDLD';
}

function discoveryAdvertisedName(row) {
    const name = ['SSDP','WSD'].includes(row.Protocol) ? '' : String(row.Name ?? '').trim();
    return discoveryMac(name) || discoveryIp(name) ? '' : name;
}

function discoveryProtocolIds(row, key, networkKey) {
    const details = row.Details ?? {};
    const client = String(details.ClientIdentifier ?? '').toUpperCase();
    const duid = String(details.ClientDuid ?? '').toUpperCase();
    const clientKeys = [];
    if (row.Protocol === 'DHCPV4' && /^(?:[0-9A-F]{2}){2,255}$/.test(client)) {
        clientKeys.push(networkKey('dhcp','v4/' + client));
        if (/^FF[0-9A-F]{8}(?:[0-9A-F]{2}){3,130}$/.test(client)) clientKeys.push(networkKey('dhcp','duid/' + client.slice(10)));
    }
    if (row.Protocol === 'DHCPV6' && /^(?:[0-9A-F]{2}){3,130}$/.test(duid)) clientKeys.push(networkKey('dhcp','duid/' + duid));

    const textVendor = String(details.Manufacturer ?? '').trim().toLowerCase();
    const vendor = row.Protocol === 'ENIP' && /^\d{1,5}$/.test(details.VendorId ?? '') ? 'cip/' + Number(details.VendorId)
        : ['LLDP','GVCP'].includes(row.Protocol) && textVendor ? 'name/' + textVendor : '';
    const serial = String(details.SerialNumber ?? '').trim();
    const serialKey = vendor && serial && !/^(?:0+|f{8}|unknown|n\/?a|none|unspecified|default)$/i.test(serial)
        ? key('serial',JSON.stringify([vendor,serial])) : '';

    const routerId = discoveryIp(details.RouterId);
    if (row.Protocol === 'OSPF' && routerId) {
        return {entity:networkKey('entity',['ospf',details.Version,details.AreaId,details.InstanceId,routerId])};
    }
    if (row.Protocol === 'BACNET' && /^\d{1,7}$/.test(details.DeviceInstance ?? '')) {
        const network = String(details.BacnetSource ?? '').split('/')[0];
        return {entity:networkKey('entity',['bacnet',network,Number(details.DeviceInstance)])};
    }
    if (discoveryGatewayProtocols.includes(row.Protocol) && row.ClaimId) {
        return {entity:networkKey('entity',[row.Protocol,row.ClaimId])};
    }
    return {clientKeys,serialKey};
}

function discoveryIdentity(row, chassisBySource, now, fallback, confirmedEndpoints = null) {
    const details = row.Details ?? {};
    const source = discoveryIp(row.Source);
    const claim = row.ClaimId;
    const frameMac = !claim && row.SourceMacOrigin === 'Frame' ? discoveryMac(row.SourceMac) : '';
    const query = discoveryIsQuery(row);
    const dns = row.Protocol === 'MDNS' ? discoveryDnsFacts(row) : null;
    const identity = discoveryMacIdentity(row,source,chassisBySource);
    const {macKey,key} = identity;
    const networkKey = (type,value) => key(type,JSON.stringify([discoveryVlan(row),value]));
    const {entity,clientKeys = [],serialKey} = discoveryProtocolIds(row,key,networkKey);
    const expires = Date.parse(row.Time) + discoveryHoldTime({row},fallback) * 1000;
    const live = expires > now && details.VlanScopeAmbiguous !== 'true';
    const addresses = new Set((claim || row.IdentityAddresses != null)
        ? String(row.IdentityAddresses ?? '').split(',').map(discoveryIp).filter(Boolean)
        : source ? [source] : []);
    const frameEndpoints = new Map();
    let name = query ? '' : discoveryAdvertisedName(row);
    if (row.Protocol === 'OSPF' && details.RouterId) name = 'OSPF router ' + details.RouterId;

    if (!query && !claim) {
        for (const key of ['ManagementAddresses','Addresses','IPv4Address','IPv6Address','IPv4Addresses']) {
            for (const value of String(details[key] ?? '').split(',')) {
                const address = discoveryIp(value);
                if (address) addresses.add(address);
            }
        }
        if (dns) {
            if (frameMac) {
                for (const [instance,service] of dns.services) {
                    if (!service.host || !Number(service.port)) continue;
                    const owner = service.host.toLowerCase() + '.';
                    frameEndpoints.set(networkKey('frame-service',[frameMac,owner,instance,service.port]), owner);
                }
            }
            const owners = new Set(dns.addresses.filter(record => source && record.address === source).map(record => record.owner.toLowerCase()));
            if (!owners.size && source.startsWith('fe80:')) {
                const id = discoveryEui64(source);
                const embeddedMac = id && (parseInt(id.slice(0,2),16) ^ 2).toString(16).padStart(2,'0')
                    + id.slice(2,6) + id.slice(10);
                if (id && (!frameMac || frameMac.replaceAll(':','') === embeddedMac)) {
                    for (const record of dns.addresses) {
                        if (discoveryEui64(record.address) === id) owners.add(record.owner.toLowerCase());
                    }
                }
            }
            if (!owners.size && confirmedEndpoints) {
                for (const [endpoint,owner] of frameEndpoints) {
                    if (confirmedEndpoints.has(endpoint)) owners.add(owner);
                }
            }
            if (owners.size === 1) {
                const owner = owners.values().next().value;
                const displayOwner = dns.addresses.find(record => record.owner.toLowerCase() === owner)?.owner ?? owner;
                name = dnsDiscoveryText(displayOwner.replace(/\.$/,''));
                for (const record of dns.addresses) {
                    if (record.owner.toLowerCase() === owner) addresses.add(record.address);
                }
            }
        }
    }
    const uuid = !query && /^(?:urn:)?uuid:([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})(?=::|$)/i
        .exec(String(details.USN ?? (row.Protocol === 'WSD' ? row.Name : '') ?? ''))?.[1].toLowerCase();
    const deviceIds = new Set();
    const endpoints = new Set();
    if (!query && dns && name) {
        for (const [instance,service] of dns.services) {
            if (service.host?.toLowerCase() !== name.toLowerCase()) continue;
            endpoints.add(networkKey('service',[service.host.toLowerCase(),instance]));
            if (service.type === '_airplay._tcp.local.') {
                const deviceId = discoveryMac(service.fields.get('deviceid'));
                if (deviceId) deviceIds.add(key('airplay',deviceId));
            }
            if (service.type === '_googlecast._tcp.local.') {
                const deviceId = service.fields.get('id')?.toLowerCase() ?? '';
                if (/^(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/.test(deviceId)) {
                    deviceIds.add(key('cast',deviceId.replaceAll('-','')));
                }
            }
        }
    }
    if (serialKey) deviceIds.add(serialKey);
    const management = new Set(discoveryLinkProtocols.includes(row.Protocol)
        ? String(details.ManagementAddresses ?? details.Addresses ?? '').split(',').map(discoveryIp).filter(Boolean) : []);
    const allIpKeys = !claim && !entity && details.VlanScopeAmbiguous !== 'true'
        ? Array.from(addresses,value => networkKey('ip',value)) : [];
    const ipKeys = live ? allIpKeys : [];
    const claimIpKeys = claim && !entity && details.VlanScopeAmbiguous !== 'true'
        ? Array.from(addresses,value => networkKey('ip',value)) : [];
    const hostname = live && !claim && !entity && discoveryHostProtocols.includes(row.Protocol) && /^[\w.-]+$/.test(name)
        ? [networkKey('hostname',name.toLowerCase().replace(/\.$/,''))] : [];
    const hasHardIdentity = Boolean(macKey || uuid || deviceIds.size || clientKeys.length);
    const keys = entity ? [entity] : claim ? [key('claim',claim),...clientKeys] :
        [macKey, uuid && key('uuid',uuid), ...deviceIds,...clientKeys,...endpoints,...ipKeys,...hostname].filter(Boolean);
    const subjectAddress = row.Protocol === 'BACNET' && claim
        ? discoveryIp(row.IdentityAddresses) : source;
    const observedHostKey = live && entity && subjectAddress && (!claim || row.Protocol === 'BACNET' || !addresses.has(subjectAddress))
        ? networkKey('ip',subjectAddress) : '';
    return {...identity,row,keys,deviceIds,addresses,name,query,dns,source,frameEndpoints,claim,
        entity,clientKeys,serialKey,ipKeys,allIpKeys,claimIpKeys,hasHardIdentity,management,networkKey,observedHostKey};
}

function discoveryLinkChassis(rows) {
    const chassisBySource = new Map();
    for (const row of rows) {
        if (row.Protocol !== 'LLDP' || row.IsLocal || row.ClaimId) continue;
        const source = discoveryMac(row.SourceMac || row.Source);
        const chassis = discoveryChassisMac(row);
        if (!source || !chassis) continue;
        const key = (row.InterfaceName ?? '') + '\0mac:' + source;
        chassisBySource.set(key,chassisBySource.has(key) && chassisBySource.get(key) !== chassis ? '' : chassis);
    }
    return chassisBySource;
}

function discoveryIdConflict(ids, services = false) {
    const values = new Map();
    for (const key of ids) {
        const remainder = key.slice(key.indexOf('\0') + 1);
        const colon = remainder.indexOf(':');
        const kind = remainder.slice(0,colon);
        if (kind !== 'serial' && !(services && ['airplay','cast'].includes(kind))) continue;
        const value = remainder.slice(colon + 1);
        const namespace = kind === 'serial' ? JSON.parse(value)[0] : kind;
        if (values.has(namespace) && values.get(namespace) !== value) return true;
        values.set(namespace,value);
    }
    return false;
}

function discoveryNameIndex(observations) {
    const byIdentity = new Map(), byAddress = new Map();
    for (const observation of observations) {
        const {row,macKey,serialKey,name,query,entity,ipKeys,deviceIds} = observation;
        if (query || entity) continue;
        const normalized = name.toLowerCase().replace(/\.$/,'');
        for (const key of [macKey,serialKey]) {
            if (!key) continue;
            if (!byIdentity.has(key)) byIdentity.set(key,{names:new Map(),ids:new Set()});
            const entry = byIdentity.get(key);
            for (const id of deviceIds) entry.ids.add(id);
            if (name) entry.names.set(normalized,name);
        }
        for (const key of ipKeys) {
            if (!byAddress.has(key)) byAddress.set(key,{names:new Map(),macs:new Set(),ids:new Set()});
            const entry = byAddress.get(key);
            if (macKey) entry.macs.add(macKey);
            for (const id of deviceIds) entry.ids.add(id);
            if (name && discoveryHostProtocols.includes(row.Protocol)) entry.names.set(normalized,name);
        }
    }
    return {byIdentity,byAddress};
}

function discoveryResolveLinkName(name, names, fallback = name) {
    if (!names?.size) return fallback;
    if (!name) return names.size === 1 ? names.values().next().value : fallback;
    const prefix = name.toLowerCase().replace(/\.$/,'') + '-';
    const fuller = [...names].filter(([candidate]) => candidate.startsWith(prefix));
    if (!fuller.length) return fallback;
    return fuller.length === 1 ? fuller[0][1] : name;
}

function discoveryPortName(observation, index, fallback = observation.name) {
    const {macKey,serialKey,name,management,networkKey,ipKeys} = observation;
    const identities = new Map();
    for (const key of [macKey,serialKey]) {
        const entry = index.byIdentity.get(key);
        if (!entry || discoveryIdConflict(entry.ids)) continue;
        for (const [normalized,candidate] of entry.names) identities.set(normalized,candidate);
    }
    const identified = discoveryResolveLinkName(name,identities,null);
    if (identified !== null) return identified;
    const names = new Map();
    for (const address of management) {
        const key = networkKey('ip',address);
        if (!ipKeys.includes(key)) continue;
        const entry = index.byAddress.get(key);
        if (!entry || entry.macs.size > 1 || discoveryIdConflict(entry.ids,true)) continue;
        for (const [normalized,candidate] of entry.names) names.set(normalized,candidate);
    }
    return discoveryResolveLinkName(name,names,fallback);
}

function discoveryHoldTime(observation, fallback) {
    const {row} = observation;
    if (/^(?:NOTIFY\s+ssdp:byebye|Bye|Shutdown)$/i.test(row.Summary ?? '')) return 0;
    if (row.TtlSeconds != null) return Number(row.TtlSeconds);
    const cache = /(?:^|,)\s*max-age\s*=\s*(\d+)/i.exec(row.Details?.['CACHE-CONTROL'] ?? '');
    if (cache) return Number(cache[1]);
    return fallback;
}

function discoveryLinkNeighbors(run) {
    const evidence = run?.discovery ?? run?.rows ?? [];
    const latest = new Map();
    for (const row of evidence) {
        if (!discoveryLinkProtocols.includes(row.Protocol) || row.IsLocal || row.ClaimId) continue;
        const time = Date.parse(row.Time);
        if (!Number.isFinite(time)) continue;
        const key = JSON.stringify([row.InterfaceName,discoveryVlan(row),row.Protocol,row.SourceMac || row.Source || row.Name]);
        if (!latest.has(key) || time >= latest.get(key).time) latest.set(key,{row,time});
    }
    if (!latest.size) return [];
    const fallback = Math.max(180, 3 * (run?.settings?.ProbeIntervalSeconds ?? 60));
    const observations = discoveryObservations(evidence,Date.now(),fallback);
    const nameIndex = discoveryNameIndex(observations.values());
    return [...latest.values()].filter(({row}) => row.PortId).map(({row,time}) => {
        const name = discoveryPortName(observations.get(row),nameIndex);
        return {adapter:row.InterfaceName, protocol:row.Protocol, port:row.PortId,
            device:name || row.Name || row.Details?.ChassisId || row.SourceMac || row.Source,
            time, expires:time + discoveryHoldTime({row},fallback) * 1000};
    });
}

function classifyDiscoveryDevice(group, rules) {
    const equals = (value,test) => {
        const fact = String(value ?? '').trim().toLowerCase();
        const expected = test.value.toLowerCase();
        return test.match === 'prefix' ? fact.startsWith(expected) : fact === expected;
    };
    for (const rule of rules) {
        const serviceConditions = rule.all.filter(test => /^(?:airplay|cast)/.test(test.field));
        const generalConditions = rule.all.filter(test => !serviceConditions.includes(test));
        if (!generalConditions.every(test => [...(group.facts.get(test.field) ?? [])].some(value => equals(value,test)))) continue;
        if (!serviceConditions.length || [...group.services.values()].some(service => serviceConditions.every(test => {
            const fields = {
                airplayManufacturer:service.type === '_airplay._tcp.local.' && service.fields.get('manufacturer'),
                airplayModel:service.type === '_airplay._tcp.local.' && service.fields.get('model'),
                castModel:service.type === '_googlecast._tcp.local.' && service.fields.get('md')
            };
            return equals(fields[test.field],test);
        }))) return rule;
    }
    return null;
}

function discoveryObservations(allRows, now, fallback) {
    const byRow = new Map();
    const confirmedEndpoints = new Set();
    const chassisBySource = discoveryLinkChassis(allRows);
    for (const row of allRows) {
        const observation = discoveryIdentity(row,chassisBySource,now,fallback);
        byRow.set(row,observation);
        for (const [endpoint,owner] of observation.frameEndpoints) {
            if (dnsDiscoveryText(owner.slice(0,-1)).toLowerCase() === observation.name.toLowerCase()) confirmedEndpoints.add(endpoint);
        }
    }
    for (const [row,observation] of byRow) {
        if (!observation.name && observation.frameEndpoints.size) {
            byRow.set(row,discoveryIdentity(row,chassisBySource,now,fallback,confirmedEndpoints));
        }
    }
    return byRow;
}

function discoveryInventory(evidence, rows, catalog = {}, probeInterval = 60, now = Date.now()) {
    const fallback = Math.max(180, 3 * probeInterval);
    const byRow = discoveryObservations(new Set([...evidence,...rows]),now,fallback);
    const observations = evidence.map(row => byRow.get(row));
    const allObservations = [...byRow.values()];
    const anchors = new Map();
    const groups = [];
    const nodes = [];

    function root(group) {
        while (group.parent !== group) {
            group.parent = group.parent.parent;
            group = group.parent;
        }
        return group;
    }

    function mergeGroups(joined, deviceIds) {
        const first = joined[0];
        first.mac ||= joined.find(entry => entry.mac)?.mac ?? '';
        first.macsOwned = new Set(joined.flatMap(entry => [...entry.macsOwned]));
        first.clientMacs = new Set(joined.flatMap(entry => [...entry.clientMacs]));
        first.deviceIds = deviceIds;
        first.ipKeysOwned = new Set(joined.flatMap(entry => [...entry.ipKeysOwned]));
        first.entity = first.entity || joined.some(entry => entry.entity);
        first.claimOnly = first.claimOnly && joined.every(entry => entry.claimOnly);
        first.hasHardIdentity = first.hasHardIdentity || joined.some(entry => entry.hasHardIdentity);
        first.observations = joined.flatMap(entry => entry.observations);
        first.fallbackId ||= joined.find(entry => entry.fallbackId)?.fallbackId;
        for (const group of joined.slice(1)) group.parent = first;
        return first;
    }

    // Stage 1: Put every observation (including queries and quiet sightings) into one union-find.
    // Link stable identifiers before addresses, and keep conflicting identities apart.
    for (const observation of allObservations) {
        const isEntity = Boolean(observation.entity);
        const isClaimOnly = Boolean(observation.claim && !observation.entity);
        const clientMac = observation.clientKeys.length && observation.row.Protocol === 'DHCPV4' ? observation.mac : '';
        const macsOwned = new Set();
        if (!isEntity && !isClaimOnly) {
            if (observation.hardMac) macsOwned.add(observation.key('mac',observation.hardMac));
            if (observation.sourceIdentity) macsOwned.add(observation.key('mac',observation.sourceIdentity));
        }
        const fallbackId = observation.macKey || observation.networkKey('source',observation.source || observation.mac || 'unknown');
        const group = {
            mac:isEntity ? '' : observation.hardMac,
            macsOwned,
            clientMacs:new Set(clientMac ? [clientMac] : []),
            deviceIds:new Set(observation.deviceIds),
            ipKeysOwned:new Set(observation.allIpKeys),
            entity:isEntity,
            claimOnly:isClaimOnly,
            hasHardIdentity:observation.hasHardIdentity,
            observations:[observation],
            fallbackId
        };
        group.parent = group;
        observation.group = group;
        nodes.push(group);
        for (const key of observation.keys) {
            if (!anchors.has(key)) anchors.set(key,[]);
            anchors.get(key).push(group);
        }
    }

    for (const type of ['claim','entity','mac','serial','dhcp','uuid','airplay','cast','service','ip','hostname']) {
        for (const [key,entries] of anchors) {
            if (!key.slice(key.indexOf('\0') + 1).startsWith(type + ':') || entries.length < 2) continue;
            const joined = [...new Set(entries.map(root))];
            if (joined.length < 2) continue;
            const macs = new Set(joined.flatMap(entry => [entry.mac,...(type === 'dhcp' ? entry.clientMacs : [])]).filter(Boolean));
            const deviceIds = new Set(joined.flatMap(entry => [...entry.deviceIds]));
            const conflictingIds = discoveryIdConflict(deviceIds,['service','ip','hostname'].includes(type));
            if ((macs.size > 1 && type !== 'serial') || conflictingIds) {
                anchors.delete(key);
                continue;
            }
            mergeGroups(joined,deviceIds);
        }
    }

    // Stage 2: Reconcile quiet IP-only host observations that share an unambiguous IP owner
    // (or share the same IP with other MAC-less quiet observations), plus unkeyed fallback sources.
    const byOwnedIp = new Map();
    const byFallback = new Map();
    for (const group of new Set(nodes.map(root))) {
        if (group.entity || group.claimOnly) continue;
        if (group.ipKeysOwned.size) {
            for (const ipKey of group.ipKeysOwned) {
                if (!byOwnedIp.has(ipKey)) byOwnedIp.set(ipKey,new Set());
                byOwnedIp.get(ipKey).add(group);
            }
        } else if (!group.hasHardIdentity && group.fallbackId) {
            if (!byFallback.has(group.fallbackId)) byFallback.set(group.fallbackId,new Set());
            byFallback.get(group.fallbackId).add(group);
        }
    }
    for (const entries of byOwnedIp.values()) {
        const joined = [...new Set([...entries].map(root))];
        if (joined.length < 2) continue;
        const identified = joined.filter(entry => entry.hasHardIdentity);
        const unidentified = joined.filter(entry => !entry.hasHardIdentity);
        if (!unidentified.length) continue;
        if (identified.length === 1) {
            const target = identified[0];
            for (const candidate of unidentified) {
                const pair = [root(target),root(candidate)];
                if (pair[0] === pair[1]) continue;
                const deviceIds = new Set([...pair[0].deviceIds,...pair[1].deviceIds]);
                if (!discoveryIdConflict(deviceIds,true)) mergeGroups(pair,deviceIds);
            }
        } else if (identified.length === 0 && unidentified.length >= 2) {
            const unique = [...new Set(unidentified.map(root))];
            if (unique.length >= 2) {
                const deviceIds = new Set(unique.flatMap(entry => [...entry.deviceIds]));
                if (!discoveryIdConflict(deviceIds,true)) mergeGroups(unique,deviceIds);
            }
        }
    }
    for (const entries of byFallback.values()) {
        const unique = [...new Set([...entries].map(root))];
        if (unique.length < 2) continue;
        const deviceIds = new Set(unique.flatMap(entry => [...entry.deviceIds]));
        if (!discoveryIdConflict(deviceIds,true)) mergeGroups(unique,deviceIds);
    }

    // Stage 3: Reconcile non-entity claims (such as ARP replies, ARP probes/NDP DAD, or
    // DHCPv4 ACKs without Option 61) into the unique host that already owns the claimed
    // MAC and IP(s). Proxy claims for unowned IPs stay separate.
    const hostsByMacKey = new Map();
    for (const group of new Set(nodes.map(root))) {
        if (group.entity || group.claimOnly) continue;
        for (const macKey of group.macsOwned) {
            if (!hostsByMacKey.has(macKey)) hostsByMacKey.set(macKey,new Set());
            hostsByMacKey.get(macKey).add(group);
        }
    }
    for (const claimGroup of new Set(nodes.map(root))) {
        if (!claimGroup.claimOnly || claimGroup.entity) continue;
        const current = root(claimGroup);
        if (!current.claimOnly) continue;
        const claimMacKeys = new Set(current.observations
            .map(observation => observation.mac ? observation.key('mac',observation.mac) : '')
            .filter(Boolean));
        if (claimMacKeys.size !== 1) continue;
        const claimMacKey = claimMacKeys.values().next().value;
        const claimIpKeys = new Set(current.observations.flatMap(observation => observation.claimIpKeys));
        const hasGatewayProtocol = current.observations.some(observation => discoveryGatewayProtocols.includes(observation.row.Protocol));
        const isOwnProbe = claimIpKeys.size === 0 && current.observations.every(observation =>
            (observation.row.Protocol === 'ARP' || observation.row.Protocol === 'NDP') &&
            observation.mac && observation.mac === discoveryMac(observation.row.SourceMac));
        if (hasGatewayProtocol || (claimIpKeys.size === 0 && !isOwnProbe)) continue;
        const candidates = [...new Set([...(hostsByMacKey.get(claimMacKey) ?? [])].map(root))].filter(host => {
            if (host.entity || host.claimOnly) return false;
            if (claimIpKeys.size > 0 && ![...claimIpKeys].every(ipKey => host.ipKeysOwned.has(ipKey))) return false;
            return !discoveryIdConflict(new Set([...host.deviceIds,...current.deviceIds]),true);
        });
        if (candidates.length === 1) {
            mergeGroups([candidates[0],current],new Set([...candidates[0].deviceIds,...current.deviceIds]));
        }
    }

    function attach(observation) {
        return root(observation.group);
    }

    function add(group,observation) {
        if (!group.keys) {
            Object.assign(group,{keys:new Set(),addresses:new Set(),protocols:new Set(),
                latest:new Map(),heard:new Map(),mdnsLifetimes:new Map(),history:[],names:new Map(),services:new Map(),queries:new Set(),
                historySources:new Set(),facts:new Map(),macs:new Map(),first:'',last:''});
            groups.push(group);
        }
        const {row,keys,addresses,name,query,dns} = observation;
        if (row.HistorySource) group.historySources.add(row.HistorySource);
        if (observation.chassis && observation.chassis !== observation.mac && !group.macs.has(observation.chassis)) {
            group.macs.set(observation.chassis,{origin:'Advertisement',rank:2,time:row.Time});
        }
        if (observation.mac) {
            const isPacketMac = observation.mac === discoveryMac(row.SourceMac || row.Source);
            const advertised = observation.claim || (row.IdentityMac && !isPacketMac);
            const origin = advertised ? 'Advertisement' : row.SourceMacOrigin ||
                (observation.hardMac ? 'Advertisement' : 'NeighborCache');
            const current = group.macs.get(observation.mac);
            const rank = ({Frame:4,LocalAdapter:3,Advertisement:2,NeighborCache:1})[origin] ?? 0;
            if (!current || rank > current.rank || (rank === current.rank && row.Time >= current.time)) {
                group.macs.set(observation.mac,{origin,rank,time:row.Time,vendor:(isPacketMac ? row.MacVendor : null) ?? current?.vendor});
            }
        }
        for (const key of keys) group.keys.add(key);
        if (observation.sourceIdentity && observation.hardMac && observation.sourceIdentity !== observation.hardMac) {
            (group.macAliases ??= new Set()).add(observation.key('mac',observation.sourceIdentity));
        }
        if (row.IsLocal && !observation.claim) group.isLocal = true;
        group.claim = (group.claim ?? true) && Boolean(observation.claim);
        const destination = observation.claim && observation.clientKeys.length
            ? (group.leaseAddresses ??= new Set()) : group.addresses;
        for (const address of addresses) destination.add(address);
        group.protocols.add(row.Protocol);
        if (!group.first || row.Time < group.first) group.first = row.Time;
        if (!group.last || row.Time > group.last) group.last = row.Time;
        if (!query && dns?.lifetimes.size) {
            const time = Date.parse(row.Time);
            for (const [record,ttl] of dns.lifetimes) {
                const previous = group.mdnsLifetimes.get(record);
                if (!previous || time >= previous.time) {
                    group.mdnsLifetimes.set(record,{time,expires:time + (ttl ? Math.max(ttl,fallback) : 1) * 1000});
                }
            }
        } else {
            const hearing = group.heard.get(row.Protocol);
            if (!hearing || row.Time >= hearing.row.Time) group.heard.set(row.Protocol,observation);
        }
        if (dns) for (const type of dns.queries) group.queries.add(type);
        if (!query) {
            const known = group.latest.get(row.Protocol);
            if (!known || row.Time >= known.Time) group.latest.set(row.Protocol,row);
            if (name && (!group.names.has(row.Protocol) || row.Time >= group.names.get(row.Protocol).time)) {
                group.names.set(row.Protocol,{name,time:row.Time});
            }
            const addFact = (field,value) => {
                if (!value) return;
                if (!group.facts.has(field)) group.facts.set(field,new Set());
                group.facts.get(field).add(value);
            };
            const hostname = name.split('.')[0];
            addFact('hostname',hostname);
            if (hostname.length > 12 && discoveryMac(hostname.slice(-12))) {
                addFact('hostnameMacPrefix',hostname.slice(0,-12));
            }
            addFact('mndpPlatform',row.Protocol === 'MNDP' && row.Details?.Platform);
            if (row.Protocol === 'WSD' && row.Details?.NetworkRole === 'Computer') group.computerDiscovery = true;
            if (row.Protocol === 'WSD') {
                group.printDevice ||= row.Details?.PrintDevice === 'true';
                group.scanDevice ||= row.Details?.ScanDevice === 'true';
            }
            if (row.Protocol === 'SSDP') {
                addFact('ssdpType',row.Details?.NT);
                addFact('ssdpType',row.Details?.ST);
                if (discoveryNasType.test(row.Details?.DeviceType ?? row.Details?.NT ?? row.Details?.ST ?? '')) {
                    group.nas = true;
                    if (row.Details?.Manufacturer || row.Details?.ModelName) {
                        group.nasName = [row.Details.Manufacturer,row.Details.ModelName].filter(Boolean).join(' ');
                    }
                }
            }
            if (dns) for (const [id,advertised] of dns.services) {
                addFact('mdnsService',advertised.type);
                const previous = group.services.get(id);
                const newer = !previous || row.Time >= previous.time;
                const fields = new Map(newer ? [...(previous?.fields ?? []),...advertised.fields]
                    : [...advertised.fields,...previous.fields]);
                group.services.set(id,{
                    ...advertised, fields,
                    host:newer ? advertised.host ?? previous?.host : previous.host ?? advertised.host,
                    port:newer ? advertised.port ?? previous?.port : previous.port ?? advertised.port,
                    time:newer ? row.Time : previous.time
                });
            }
        }
    }

    for (const observation of observations) {
        const group = attach(observation);
        if (group) add(group,observation);
    }

    for (const row of rows) {
        const observation = byRow.get(row);
        const group = attach(observation);
        add(group,observation);
        group.history.push(row);
    }

    const nameIndex = discoveryNameIndex(byRow.values());
    for (const group of groups) {
        const keys = [...group.keys].filter(key => anchors.has(key)).sort((a,b) => {
            const rank = key => {
                const type = key.slice(key.indexOf('\0') + 1).split(':')[0];
                return ({entity:0,mac:0,serial:1,dhcp:2,uuid:2,airplay:2,cast:2,service:3,ip:4,hostname:5})[type] ?? 6;
            };
            return rank(a) - rank(b) || a.localeCompare(b);
        });
        group.id = keys[0] ?? group.fallbackId ?? JSON.stringify([...group.keys,...group.historySources,group.first]);
        for (const alias of group.macAliases ?? []) group.keys.add(alias);
        group.mac ||= [...group.macs].sort((a,b) => b[1].rank-a[1].rank || b[1].time.localeCompare(a[1].time))[0]?.[0] ?? '';
        group.macVendor = group.macs.get(group.mac)?.vendor;
        group.addresses = [...group.addresses].sort((a,b) => discoveryIpOrder(a).localeCompare(discoveryIpOrder(b)));
        group.ipOrder = discoveryIpOrder(group.addresses[0]);
        group.title = ['MNDP','LLDP','CDP','UBNT','MDNS','DHCPV4','DHCPV6','LLTD','OSPF']
            .map(protocol => group.names.get(protocol)?.name).find(Boolean)
            || [...group.names.values()][0]?.name || '';
        const link = discoveryLinkProtocols.map(protocol => byRow.get(group.latest.get(protocol))).find(Boolean);
        if (link) group.title = discoveryPortName(link,nameIndex,group.title);
        const printServices = [...group.services.values()].filter(service => discoveryIppType.test(service.type));
        group.printDevice ||= printServices.length > 0;
        group.scanDevice ||= printServices.some(service => discoveryIppFeature(service,'scan'));
        group.faxDevice = printServices.some(service => discoveryIppFeature(service,'fax'));
        const printModels = new Set(printServices.map(service => service.fields.get('ty')).filter(Boolean));
        const friendlyName = [...group.services.values()].map(service => {
            if (service.type === '_airplay._tcp.local.') return service.instance;
            if (service.type === '_googlecast._tcp.local.') return service.fields.get('fn');
            return '';
        }).find(Boolean) || (printModels.size === 1 ? printModels.values().next().value : '');
        group.signature = classifyDiscoveryDevice(group,catalog.rules ?? []);
        group.role = group.nas ? 'NAS' : group.printDevice
            ? (group.scanDevice || group.faxDevice ? 'Multifunction printer' : 'Printer')
            : group.scanDevice ? 'Scanner' : '';
        group.identified = Boolean(group.title || friendlyName || group.signature || group.role);
        group.host = group.title;
        const specificName = friendlyName || group.host || group.nasName || group.role;
        group.title = specificName && specificName.toLowerCase() !== group.signature?.label.toLowerCase()
            ? specificName : group.signature?.label || group.addresses[0] || group.mac ||
                (group.claim ? [...group.protocols][0] + ' advertisement' : 'Unknown source');
        group.expires = Math.max(0,...[...group.heard.values()]
            .map(observation => Date.parse(observation.row.Time) + discoveryHoldTime(observation,fallback) * 1000));
        for (const {expires} of group.mdnsLifetimes.values()) group.expires = Math.max(group.expires,expires);
    }
    for (const observation of observations) {
        if (!observation.observedHostKey) continue;
        const hosts = new Set((anchors.get(observation.observedHostKey) ?? []).map(root));
        if (hosts.size !== 1) continue;
        const host = hosts.values().next().value;
        if (host.mac || host.deviceIds.size) (attach(observation).relatedHosts ??= new Set()).add(host);
    }
    groups.sort((a,b) => a.first.localeCompare(b.first) || a.id.localeCompare(b.id));
    return {groups};
}

function discoveryMatches(terms,values) {
    if (!terms.length) return true;
    const haystack = values.filter(value => value != null).join(' ').toLowerCase();
    return terms.every(term => haystack.includes(term));
}

function discoveryEventSearch(row) {
    return [row.Protocol,row.Name,row.Source,row.SourceMac,row.FrameSourceMac,row.MacVendor,row.PortId,row.Summary,JSON.stringify(row.Details ?? {})];
}

function discoveryCopyButton(label, value = '') {
    const button = createCopyButton(label,() => button.copyValue);
    button.classList.add('discovery-copy');
    setDiscoveryCopy(button,label,value);
    return button;
}

function setDiscoveryCopy(button,label,value) {
    button.copyValue = value;
    button.hidden = !value;
    if (button.title !== 'Copy ' + label) labelCopyButton(button,label);
}

function discoveryCopyValue(label,value,display = value) {
    const item = el('span',undefined,'discovery-copy-value');
    item.append(el('span',display),discoveryCopyButton(label,String(value)));
    return item;
}

function setDiscoveryCopyList(container,values) {
    const signature = JSON.stringify(values);
    if (container.valueSignature === signature) return;
    container.replaceChildren(...values.map(([label,value,display]) =>
        label ? discoveryCopyValue(label,value,display) : el('span',value)));
    container.valueSignature = signature;
}

function discoveryTime(node, value) {
    if (!value) return;
    const date = new Date(value);
    node.dateTime = value;
    node.title = date.toLocaleString();
    setText(node,date.toLocaleTimeString());
}

function discoveryFields(row) {
    const fields = el('dl',undefined,'discovery-fields');
    const origin = ({Frame:'Ethernet frame',LocalAdapter:'Local adapter',Advertisement:'Advertisement',NeighborCache:'Neighbor cache'})[row.SourceMacOrigin];
    const items = {'Observed source':row.Source,'Port':row.PortId,'Hold time':row.TtlSeconds == null ? null : row.TtlSeconds + ' s',
        'Source MAC':row.SourceMac,'MAC source':origin,'Frame source MAC':row.FrameSourceMac,'MAC registration':row.MacVendor,...row.Details};
    for (const [label,value] of Object.entries(items)) {
        if (value == null || value === '') continue;
        const term = el('dt',label.replace(/([a-z])([A-Z])/g,'$1 $2'));
        const data = el('dd');
        if (Array.isArray(value)) {
            if (value.length) term.append(discoveryCopyButton(label.toLowerCase(),value.join('\n')));
            const list = el('ul');
            for (const line of value) list.append(el('li',line));
            data.append(list);
        } else if (['Observed source','Port','Source MAC','Frame source MAC','DestinationMac','ManagementAddresses',
            'VirtualAddresses','VirtualMac','AdvertisedAddress','AdvertisedIPv4','AdvertisedIPv6','LOCATION','XAddrs'].includes(label)) {
            data.append(discoveryCopyValue(label.toLowerCase(),value));
        } else data.textContent = value;
        fields.append(term,data);
    }
    return fields;
}

function syncDiscoveryNodes(parent, cache, entries, update) {
    const used = new Set();
    let cursor = parent.firstChild;
    for (const [key,value] of entries) {
        if (used.has(key)) continue;
        used.add(key);
        const node = update(cache.get(key),value);
        cache.set(key,node);
        if (node !== cursor) parent.insertBefore(node,cursor);
        cursor = node.nextSibling;
    }
    while (cursor) {
        const next = cursor.nextSibling;
        cursor.remove();
        cursor = next;
    }
    for (const key of cache.keys()) if (!used.has(key)) cache.delete(key);
}

function discoveryEvents(container, cache, rows) {
    const top = container.getBoundingClientRect().top;
    const anchor = container.scrollTop > 0 && Array.from(container.children).find(node => node.getBoundingClientRect().bottom > top);
    const offset = anchor ? anchor.getBoundingClientRect().top - top : 0;
    const entries = rows.map(row => [
        row.PacketNumber ?? [row.Time,row.Protocol,row.Source,row.Summary].join('\0'),row
    ]);
    syncDiscoveryNodes(container,cache,entries,(node,row) => {
        if (node) return node;
        const event = el('details',undefined,'discovery-event');
        const summary = el('summary');
        const time = el('time');
        discoveryTime(time,row.Time);
        const source = el('span',undefined,'discovery-source');
        if (row.Source) source.append(discoveryCopyValue('packet source',row.Source));
        summary.append(time,el('strong',row.Protocol),source,
            el('span',row.Summary || row.Name || '', 'discovery-event-summary'));
        event.append(summary);
        event.addEventListener('toggle',() => {
            if (event.open && !event.querySelector('dl')) event.append(discoveryFields(row));
        });
        return event;
    });
    if (anchor?.parentNode === container) container.scrollTop += anchor.getBoundingClientRect().top - top - offset;
}

async function loadDiscoverySightings(view, before = null) {
    if (view.loading || !view.board || !view.group.historySources.size) return;
    const query = new URLSearchParams({board:view.board});
    if (before) query.set('before',before);
    for (const source of [...view.group.historySources].slice(-48)) query.append('source',source);
    view.loading = true;
    view.older.disabled = view.newest.disabled = true;
    setText(view.historyStatus,'Loading sightings…');
    try {
        const response = await fetch('/tools/discovery/sightings?' + query, {cache:'no-store'});
        if (!response.ok) throw Error('Could not load sightings.');
        const page = await response.json();
        const rows = page.rows;
        view.next = page.next;
        view.hasHistory = true;
        view.events.scrollTop = 0;
        discoveryEvents(view.events,view.historyNodes,rows);
        setText(view.historyStatus,rows.length ? '' : 'No retained sightings for this device.');
    } catch {
        setText(view.historyStatus,'Could not load sightings. Select Newest to try again.');
    } finally {
        view.loading = view.newest.disabled = false;
        view.older.disabled = !view.next;
    }
}

function createDiscoveryDevice() {
    const card = el('details',undefined,'discovery-device');
    const summary = el('summary');
    const identity = el('span',undefined,'discovery-identity');
    const title = el('strong');
    const name = el('span',undefined,'discovery-copy-value');
    const nameCopy = discoveryCopyButton('device name');
    name.append(title,nameCopy);
    const description = el('span',undefined,'discovery-description');
    const addresses = el('span',undefined,'discovery-addresses discovery-copy-list');
    identity.append(name,description,addresses);
    const protocols = el('span',undefined,'discovery-protocols');
    const linkPorts = el('span',undefined,'discovery-link-ports discovery-copy-list');
    const network = el('span',undefined,'discovery-summary-network');
    network.append(protocols,linkPorts);
    const last = el('time');
    const heard = el('span',undefined,'discovery-last');
    const state = el('small','Last heard');
    heard.append(state,last);
    summary.append(identity,network,heard);

    const body = el('div',undefined,'discovery-device-body');
    const services = el('div',undefined,'discovery-services');
    const neighbors = el('div',undefined,'discovery-services');
    const requests = el('p',undefined,'discovery-requests');
    const computer = el('p','Responds to Windows Network discovery','discovery-requests');
    const fullAddresses = el('div',undefined,'discovery-addresses discovery-copy-list');
    const vendor = el('p',undefined,'discovery-requests');
    const raw = el('details',undefined,'discovery-raw');
    const facts = el('div');
    raw.append(el('summary','Raw protocol details'),facts);
    const history = el('details',undefined,'discovery-history');
    const historyLabel = el('summary','Sightings');
    const events = el('div',undefined,'discovery-events');
    const historyStatus = el('p',undefined,'field-note');
    historyStatus.setAttribute('role','status');
    const historyActions = el('div',undefined,'discovery-history-actions');
    const newest = el('button','Newest');
    const older = el('button','Older');
    newest.type = older.type = 'button';
    older.disabled = true;
    historyActions.append(newest,older);
    history.append(historyLabel,events,historyStatus,historyActions);
    body.append(fullAddresses,vendor,neighbors,services,computer,requests,history,raw);
    card.append(summary,body);

    const view = {title,nameCopy,description,addresses,fullAddresses,vendor,protocols,linkPorts,last,state,neighbors,services,computer,requests,raw,facts,history,historyLabel,events,
        details:new Map(),historyNodes:new Map(),historyActions,historyStatus,newest,older};
    card.discovery = view;
    card.addEventListener('toggle',() => { if (card.open) updateDiscoveryDeviceDetails(view); });
    history.addEventListener('toggle',() => {
        if (history.open && view.board && !view.hasHistory) loadDiscoverySightings(view);
        else if (history.open && !view.board) updateDiscoveryDeviceDetails(view);
    });
    newest.onclick = () => loadDiscoverySightings(view);
    older.onclick = () => { if (view.next) loadDiscoverySightings(view,view.next); };
    return card;
}

function discoveryServiceLabel(type, catalog) {
    return catalog.services?.find(service => service.type === type)?.label ?? type.replace(/\.local\.$/,'');
}

function discoveryIppFeature(service, field) {
    return /^(?:t|true)$/i.test(service.fields.get(field) ?? '');
}

function discoveryNearbyBytes(value) {
    if (!value || value.length > 253 || !/^[\w-]+={0,2}$/.test(value)) return null;
    try { return Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')),byte => byte.charCodeAt(0)); }
    catch { return null; }
}

function discoveryPresenceAttributes(value) {
    const bytes = discoveryNearbyBytes(value);
    if (!bytes?.length) return [];
    const attributes = [['Advertisement size',bytes.length + ' bytes',bytes.length]];
    if (bytes[0] !== 0x20) return attributes;
    attributes.unshift(['Advertisement version','1']);
    const sections = {public:0,encrypted:0};
    let offset = 1;
    while (offset < bytes.length) {
        const format = bytes[offset];
        const headerSize = [1,19,33][format];
        if (!headerSize || offset + headerSize >= bytes.length) return attributes;
        const length = bytes[offset + headerSize];
        offset += headerSize + 1 + length;
        if (offset > bytes.length || (format !== 0 && length < 16)) return attributes;
        sections[format === 0 ? 'public' : 'encrypted']++;
    }
    if (sections.public) attributes.push(['Public sections',String(sections.public)]);
    if (sections.encrypted) attributes.push(['Encrypted sections',String(sections.encrypted)]);
    return attributes;
}

function discoveryQuickShareAttributes(value) {
    const bytes = discoveryNearbyBytes(value);
    if (!bytes || bytes.length < 17) return [];
    const version = bytes[0] >>> 5;
    if (version > 1) return [];
    const hasName = !(bytes[0] & 0x10);
    let name;
    if (hasName) {
        const length = bytes[17];
        if (!length || 18 + length > bytes.length) return [];
        try { name = new TextDecoder('utf-8',{fatal:true}).decode(bytes.subarray(18,18 + length)); }
        catch { return []; }
        if (/[\u0000-\u001f\u007f]/.test(name)) return [];
    }
    const type = ['Unknown','Phone','Tablet','Laptop','Car','Foldable','XR device'][(bytes[0] >>> 1) & 7];
    return [['Device type',type],['Device name',name],['Visibility',hasName ? 'Name advertised' : 'Name hidden']];
}

function discoveryServiceAttributes(service) {
    const get = field => service.fields.get(field);
    const port = service.port && (/^_matter[cd]?\./.test(service.type) ? service.port :
        service.type.split('.')[1].slice(1).toUpperCase() + ' ' + service.port);
    if (service.type === discoveryPresenceType) {
        return [...discoveryPresenceAttributes(get('bp')),['Port',port,service.port]];
    }
    if (service.type === discoveryQuickShareType) {
        const address = discoveryIp(get('ipv4'));
        return [...discoveryQuickShareAttributes(get('n')),['Advertised IPv4',address.includes(':') ? '' : address],['Port',port,service.port]];
    }
    if (discoveryIppType.test(service.type)) {
        const model = get('usb_mdl') ?? get('ty');
        const functions = ['Print',...(discoveryIppFeature(service,'scan') ? ['Scan'] : []),
            ...(discoveryIppFeature(service,'fax') ? ['Fax'] : [])];
        return [['Manufacturer',get('usb_mfg')],['Model',model],['Functions',functions.join(', ')],
            ['Queue',get('rp')],['Port',port,service.port]];
    }
    if (service.type === '_meshcop._udp.local.') {
        const bitmap = get('sb') ? parseInt(get('sb'),16) : null;
        return [
            ['Network',get('nn')],['Thread version',get('tv')],['Extended PAN ID',get('xp')],
            ['Interface state',bitmap === null ? null : ['Uninitialized','Initialized','Active'][(bitmap >>> 3) & 3]],
            ['Thread role',bitmap === null ? null : ['Detached or disabled','Child','Router','Leader'][(bitmap >>> 9) & 3]],
            ['Manufacturer',get('vn')],['Model',get('mn')],['Port',port,service.port]
        ];
    }
    if (/^_matter[cd]?\./.test(service.type)) {
        const operational = /^([a-f0-9]{16})-([a-f0-9]{16})$/i.exec(service.instance);
        const vendorProduct = /^(\d{1,5})(?:\+(\d{1,5}))?$/.exec(get('vp') ?? '');
        return [
            ['Fabric ID',operational?.[1]],['Node ID',operational?.[2]],
            ['Vendor ID',vendorProduct?.[1]],['Product ID',vendorProduct?.[2]],['Device type ID',get('dt')],
            ['Discriminator',get('d')],['Commissioning mode',({'0':'Closed','1':'Basic','2':'Enhanced'})[get('cm')] ?? get('cm')],
            ['Advertised port',port,service.port]
        ];
    }
    return [
        ['Manufacturer',get('manufacturer')],['Model',get('model') ?? get('md')],
        ['Serial number',get('serialnumber')],['Device ID',get('deviceid')],
        ['Firmware',get('fv')],['Port',port,service.port]
    ];
}

function discoveryServiceDetails(service, catalog) {
    const item = el('div',undefined,'discovery-service');
    const title = el('strong',discoveryServiceLabel(service.type,catalog));
    const heading = el('div',undefined,'discovery-copy-value');
    heading.append(title,discoveryCopyButton('service type',service.type));
    item.append(heading);
    const name = service.fields.get('fn') ?? service.fields.get('dn') ?? service.instance;
    if (name && service.type !== discoveryPresenceType && service.type !== discoveryQuickShareType &&
        !/^(?:[a-f0-9]{12,}|[a-f0-9]{16}-[a-f0-9]{16}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i.test(name)) {
        item.append(discoveryCopyValue('service name',name));
    }
    const fields = discoveryDetailList(discoveryServiceAttributes(service));
    if (fields.firstChild) item.append(fields);
    return item;
}

function discoveryDetailList(attributes) {
    const fields = el('dl',undefined,'discovery-fields');
    for (const [label,value,clipboardValue] of attributes) {
        if (value == null || value === '') continue;
        const data = el('dd');
        data.append(discoveryCopyValue(label.toLowerCase(),clipboardValue ?? value,value));
        fields.append(el('dt',label),data);
    }
    return fields;
}

function discoveryNeighborDetails(row) {
    const details = row.Details ?? {};
    const item = el('div',undefined,'discovery-service');
    if (row.Protocol === 'OSPF') {
        item.append(el('strong','OSPFv' + details.Version + ' Hello'),discoveryDetailList([
            ['Router ID',details.RouterId],['Area ID',details.AreaId],['Instance ID',details.InstanceId],
            ['Interface ID',details.InterfaceId],['Network mask',details.NetworkMask],
            ['Hello interval (s)',details.HelloIntervalSeconds],['Dead interval (s)',details.DeadIntervalSeconds],
            ['Designated router',details.DesignatedRouter],['Backup router',details.BackupDesignatedRouter],
            ['Neighbors',details.NeighborRouterIds ?? details.NeighborCount]
        ]));
        return item;
    }
    const fields = discoveryDetailList([
        ['Port ID',row.PortId],['Port description',details.PortDescription],
        ['Native VLAN',details.NativeVlan],['Port VLAN',details.PortVlanId],['Frame VLAN tags',details.VlanTags],
        ['Platform',details.Platform],['System description',details.SystemDescription],
        ['Software version',details.SoftwareVersion],['Chassis ID',details.ChassisId],
        ['Manufacturer',details.Manufacturer],['Model',details.Model],['Serial number',details.SerialNumber],
        ['Hardware revision',details.HardwareRevision],['Firmware revision',details.FirmwareRevision],
        ['Software revision',details.SoftwareRevision],['Asset ID',details.AssetId],
        ['Management addresses',details.ManagementAddresses ?? details.Addresses],
        ['Hold time',row.TtlSeconds == null ? null : row.TtlSeconds + ' s',row.TtlSeconds]
    ]);
    item.append(el('strong',row.Protocol + (row.IsLocal ? ' local advertisement' : ' neighbor')),fields);
    return item;
}

function updateDiscoveryDeviceDetails(view) {
    const group = view.group;
    if (!group) return;
    const catalog = view.catalog ?? {};
    const advertised = [...group.services.values()];
    const hasPresenceDetails = advertised.some(service => service.type === discoveryPresenceType && (service.port || service.fields.has('bp')));
    const services = advertised.filter(service => service.type !== discoveryPresenceType ||
        !hasPresenceDetails || service.port || service.fields.has('bp'))
        .sort((a,b) => a.type.localeCompare(b.type) || a.instance.localeCompare(b.instance));
    const serviceState = JSON.stringify(services.map(service => [service.type,service.instance,service.host,service.port,[...service.fields]]));
    if (view.servicesSignature !== serviceState || view.renderedCatalog !== catalog) {
        view.services.replaceChildren(...services.map(service => discoveryServiceDetails(service,catalog)));
        view.servicesSignature = serviceState;
        view.renderedCatalog = catalog;
    }
    const neighbors = [...discoveryLinkProtocols,'OSPF'].map(protocol => group.latest.get(protocol)).filter(Boolean);
    const neighborState = JSON.stringify(neighbors.map(row => [row.Protocol,row.PortId,row.TtlSeconds,row.Details]));
    if (view.neighborState !== neighborState) {
        view.neighbors.replaceChildren(...neighbors.map(discoveryNeighborDetails));
        view.neighborState = neighborState;
    }
    view.requests.hidden = !group.queries.size;
    view.computer.hidden = !group.computerDiscovery;
    setText(view.requests,group.queries.size ? 'Looked for ' +
        [...group.queries].sort().map(type => discoveryServiceLabel(type,catalog)).join(', ') : '');
    const addresses = [
        ...(group.host ? [['hostname',group.host]] : []),
        ...group.addresses.map(address => [group.claim ? 'Advertised IP address' : 'IP address',address]),
        ...Array.from(group.macs.keys(),mac => [group.claim ? 'Advertised MAC address' : 'MAC address',mac]),
        ...Array.from(group.leaseAddresses ?? [],address => ['DHCP advertised address',address,'DHCP advertised address · ' + address]),
        ...Array.from(group.relatedHosts ?? [],host => ['Observed host',host.title,'Observed host · ' + host.title])
    ];
    view.fullAddresses.hidden = !addresses.length;
    setDiscoveryCopyList(view.fullAddresses,addresses);
    view.vendor.hidden = !group.macVendor;
    setText(view.vendor,group.macVendor ? 'MAC registration · ' + group.macVendor : '');
    const entries = [...group.latest].sort(([a],[b]) => a.localeCompare(b));
    syncDiscoveryNodes(view.facts,view.details,entries,(node,row) => {
        if (!node) {
            node = el('details',undefined,'discovery-fact');
            node.append(el('summary',row.Protocol));
        }
        const fields = () => {
            const current = node.detailsRow;
            const signature = JSON.stringify([current.Source,current.SourceMac,current.SourceMacOrigin,
                current.FrameSourceMac,current.MacVendor,current.PortId,current.TtlSeconds,current.Details]);
            if (signature === node.fieldsSignature) return;
            const values = discoveryFields(current);
            if (node.lastElementChild.tagName === 'DL') node.lastElementChild.replaceWith(values);
            else node.append(values);
            node.fieldsSignature = signature;
        };
        node.detailsRow = row;
        node.ontoggle = () => { if (node.open) fields(); };
        if (node.open) fields();
        return node;
    });
    const count = group.history.length;
    view.historyActions.hidden = !view.board;
    view.history.hidden = view.board ? !group.historySources.size : !count;
    setText(view.historyLabel,view.board ? 'Sightings' : 'Recent sightings (' + count.toLocaleString() + ')');
    if (!view.board && view.history.open) discoveryEvents(view.events,view.historyNodes,group.history.slice(-100).reverse());
}

function createDiscoveryView() {
    const panel = el('section',undefined,'discovery-results');
    const toolbar = el('div',undefined,'filterbar discovery-toolbar');
    const label = el('label','Filter devices and traffic','discovery-filter');
    const search = el('input');
    search.type = 'search';
    search.placeholder = 'Name, IP, MAC, or protocol';
    label.append(search);
    const sort = el('select');
    for (const [caption,key] of [['First seen','first'],['Name (A–Z)','name'],['IP address','ip'],['Last heard (newest)','heard']]) {
        sort.append(new Option(caption,key));
    }
    const sortLabel = el('label','Sort by');
    sortLabel.append(sort);
    const exportGroup = el('div',undefined,'discovery-export');
    const exportButton = el('button','Download CSV');
    exportButton.type = 'button';
    const exportKind = el('select');
    exportKind.setAttribute('aria-label','CSV contents');
    exportKind.append(new Option('Inventory','inventory'),new Option('Packets','packets'));
    exportGroup.append(exportButton,exportKind);
    toolbar.append(label,sortLabel,exportGroup);
    const devices = el('div',undefined,'discovery-devices');
    const empty = el('div',undefined,'empty');
    panel.append(toolbar,devices,empty);
    const view = {panel,search,sort,exportButton,exportKind,devices,empty,
        cards:new Map(),order:new Map(),nextOrder:0,model:null,run:null,catalog:{},nextCatalog:0};
    search.oninput = () => renderDiscoveryView(view);
    sort.onchange = () => renderDiscoveryView(view);
    exportKind.onchange = () => renderDiscoveryView(view);
    exportButton.onclick = () => {
        if (exportKind.value === 'packets') {
            const link = el('a');
            link.href = '/tools/discovery/packets.csv';
            link.download = 'discovery-packets.csv';
            link.click();
        } else {
            const now = Date.now();
            const rows = view.visible.map(group => ({
                Name:group.title, Hostname:group.host, Addresses:group.addresses.join(', '),
                MacAddresses:[...group.macs.keys()].join(', '), MacVendor:group.macVendor,
                Identification:group.signature?.label ?? group.nasName, Role:group.role || group.signature?.kind,
                LocalHost:group.isLocal ? 'Yes' : '',
                Protocols:[...group.protocols].sort().join(', '),
                Services:[...new Set([...group.services.values()].map(service => discoveryServiceLabel(service.type,view.catalog)))].join(', '),
                FirstHeard:group.first, LastHeard:group.last, Status:group.expires <= now ? 'Quiet' : 'Recent'
            }));
            downloadTable(['Name','Hostname','Addresses','MacAddresses','MacVendor','Identification','Role','LocalHost','Protocols','Services',
                'FirstHeard','LastHeard','Status'],rows,'discovery-inventory');
        }
    };
    return view;
}

function updateDiscoveryView(view, run) {
    if (typeof fetch === 'function' && Date.now() >= view.nextCatalog) {
        view.nextCatalog = Date.now() + 300000;
        fetch('/discovery-signatures.json').then(response => {
            if (!response.ok) throw Error('Discovery signatures could not be loaded.');
            return response.json();
        }).then(catalog => {
            if (catalog.schemaVersion !== 1) return;
            view.catalog = catalog;
            view.model = null;
            if (view.panel.isConnected) updateDiscoveryView(view,view.run);
        }).catch(() => {});
    }
    const board = run?.boardId ?? run?.id;
    if (view.board !== board) {
        view.devices.replaceChildren();
        view.cards.clear();
        view.order.clear();
        view.nextOrder = 0;
        view.board = board;
    }
    if (view.run !== run || !view.model) {
        view.run = run;
        const rows = run?.rows ?? [];
        view.model = discoveryInventory(run?.discovery ?? rows,rows,view.catalog,run?.settings?.ProbeIntervalSeconds ?? 60);
    }
    renderDiscoveryView(view);
}

function renderDiscoveryView(view) {
    const {groups} = view.model;
    const terms = view.search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    const visible = groups.filter(group => discoveryMatches(terms,[group.title,group.host,...group.macs.keys(),group.macVendor,group.role,group.nasName,
        group.signature?.label,group.signature?.kind,group.isLocal ? 'Local host' : '',
        ...group.addresses,...group.protocols,...Array.from(group.names.values(),item => item.name),
        ...Array.from(group.queries,type => discoveryServiceLabel(type,view.catalog)),
        ...Array.from(group.services.values()).flatMap(service => [discoveryServiceLabel(service.type,view.catalog),
            service.instance,...service.fields.values()]),
        ...Array.from(group.latest.values()).flatMap(discoveryEventSearch)]));
    const used = new Set();
    const priorCards = new Set([...view.cards.values()].filter(card => card.discovery));
    const currentIds = new Set(groups.map(group => group.id));
    for (const group of groups) {
        if (view.cards.has(group.id)) continue;
        const prior = [...priorCards].find(card => !used.has(card) && !currentIds.has(card.discovery.group?.id)
            && group.keys.has(card.discovery.group?.id));
        if (prior) {
            const id = prior.discovery.group.id;
            view.order.set(group.id,view.order.get(id));
            view.cards.delete(id);
            view.cards.set(group.id,prior);
            used.add(prior);
        }
    }
    // Keep filtered cards mounted so their disclosure, focus, and scroll positions survive live updates.
    const visibleSet = new Set(visible);
    for (const group of groups) if (!view.order.has(group.id)) view.order.set(group.id,view.nextOrder++);
    for (const id of view.order.keys()) if (!currentIds.has(id)) view.order.delete(id);
    const compare = discoverySorts[view.sort.value];
    const ordered = [...groups].sort((a,b) => compare?.(a,b) || view.order.get(a.id) - view.order.get(b.id));
    view.visible = ordered.filter(group => visibleSet.has(group));
    syncDiscoveryNodes(view.devices,view.cards,ordered.map(group => [group.id,group]),(card,group) => {
        card ??= createDiscoveryDevice();
        const device = card.discovery;
        device.group = group;
        device.board = view.run?.packetCount == null ? null : view.board;
        device.catalog = view.catalog;
        card.hidden = !visibleSet.has(group);
        setText(device.title,group.title);
        setDiscoveryCopy(device.nameCopy,'device name',group.host || group.title);
        const serviceRequests = !group.identified && group.queries.size ? 'Looked for ' +
            [...group.queries].slice(0,3).map(type => discoveryServiceLabel(type,view.catalog)).join(', ') : '';
        const description = [group.isLocal ? 'Local host' : '',
            group.signature?.label,group.signature?.kind,group.nasName,group.role,group.host,
            group.computerDiscovery ? 'Windows Network discovery' : '',serviceRequests]
            .filter(value => value && value !== group.title);
        device.description.hidden = !description.length;
        setText(device.description,description.join(' · '));
        const addresses = group.addresses.slice(0,2).filter(value => value !== group.title).map(value => ['IP address',value]);
        if (group.mac && group.mac !== group.title) addresses.push(['MAC address',group.mac]);
        if (group.addresses.length > 2) addresses.push(['','+' + (group.addresses.length - 2) + ' addresses']);
        setDiscoveryCopyList(device.addresses,addresses);
        const capabilities = [...new Set([...group.services.values()].map(service =>
            discoveryServiceLabel(service.type,view.catalog)))];
        const protocols = [...group.protocols].sort().map(protocol =>
            ({MDNS:'mDNS',MNDP:'MNDP',WSD:'WS-Discovery',UBNT:'Ubiquiti'})[protocol] ?? protocol);
        setText(device.protocols,[...capabilities.slice(0,2),...protocols].join(' · '));
        const linkPorts = [...new Set(discoveryLinkProtocols.map(protocol => group.latest.get(protocol)?.PortId).filter(Boolean))];
        device.linkPorts.hidden = !linkPorts.length;
        setDiscoveryCopyList(device.linkPorts,linkPorts.length ? [['','Port'],...linkPorts.map(port => ['port ID',port])] : []);
        discoveryTime(device.last,group.last);
        if (card.open && !card.hidden) updateDiscoveryDeviceDetails(device);
        return card;
    });
    setText(byId('updated'),(terms.length ? visible.length + ' of ' : '') +
        groups.length.toLocaleString() + (groups.length === 1 ? ' device' : ' devices'));
    view.exportButton.disabled = view.exportKind.value === 'packets' ? !(view.run?.packetCount ?? view.run?.rows?.length) : !view.visible.length;
    view.empty.hidden = visible.length > 0;
    setText(view.empty,terms.length ? 'No devices match the filter.' :
        running(view.run) ? 'Listening for discovery traffic…' : view.run ? 'No discovery traffic received.' : emptyMessages.discovery);
    updateDiscoveryClock(view);
}

function updateDiscoveryClock(view, now = Date.now()) {
    for (const card of view.cards.values()) {
        if (!card.discovery) continue;
        const quiet = card.discovery.group.expires <= now;
        card.toggleAttribute('data-quiet',quiet);
        setText(card.discovery.state,quiet ? 'Quiet · last heard' : 'Last heard');
    }
}
