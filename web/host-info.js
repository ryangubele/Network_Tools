'use strict';
(() => {
    const find = id => document.getElementById(id);
    const open = find('host-open');
    const headerCopy = find('host-copy-ip');
    const dialog = find('host-dialog');
    const refresh = find('host-refresh');
    const status = find('host-status');
    let snapshot, inFlight;

    function node(tag, value, className) {
        const element = document.createElement(tag);
        if (value != null) element.textContent = value;
        if (className) element.className = className;
        return element;
    }

    function display(value) {
        if (value == null || value === '') return 'Unavailable';
        if (typeof value === 'number') return value.toLocaleString();
        return String(value);
    }

    function bytes(value) {
        if (value == null) return null;
        const unit = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
        let index = 0;
        while (value >= 1024 && index < unit.length - 1) { value /= 1024; index++; }
        return value.toLocaleString(undefined, { maximumFractionDigits: 1 }) + ' ' + unit[index];
    }

    function localTime(value) {
        return value ? new Date(value).toLocaleString() : null;
    }

    async function copy(value, announce) {
        announce.textContent = '';
        try {
            await navigator.clipboard.writeText(value);
            announce.textContent = 'Copied ' + value;
        } catch {
            announce.textContent = 'Clipboard unavailable. Select the value to copy it.';
        }
    }

    function copyValue(value, label, text = value) {
        if (!value) return node('span', display(value));
        const item = node('span', undefined, 'host-value');
        const button = node('button', 'Copy');
        button.type = 'button';
        button.setAttribute('aria-label', 'Copy ' + label + ' ' + value);
        button.addEventListener('click', () => copy(value, status));
        item.append(node('code', text), button);
        return item;
    }

    function list(entries) {
        const group = node('dl', undefined, 'host-properties');
        for (const [label, value] of entries) {
            const details = node('dd');
            if (value instanceof Node) details.append(value);
            else details.textContent = display(value);
            group.append(node('dt', label), details);
        }
        return group;
    }

    function values(items, label) {
        if (!items?.length) return items ? 'None' : null;
        const group = node('div', undefined, 'host-values');
        for (const item of items) group.append(copyValue(item, label));
        return group;
    }

    function table(section, columns, rows, empty) {
        if (!rows.length) { section.append(node('p', empty)); return; }
        const scroll = node('div', undefined, 'host-table');
        scroll.tabIndex = 0;
        scroll.setAttribute('role', 'region');
        scroll.setAttribute('aria-label', section.firstChild.textContent);
        const grid = node('table'), head = grid.createTHead().insertRow();
        for (const label of columns) {
            const th = node('th', label);
            th.scope = 'col';
            head.append(th);
        }
        const body = grid.createTBody();
        for (const fields of rows) {
            const row = body.insertRow();
            for (const value of fields) {
                const cell = row.insertCell();
                if (value instanceof Node) cell.append(value);
                else cell.textContent = display(value);
            }
        }
        scroll.append(grid);
        section.append(scroll);
    }

    function render(data) {
        const { Hostname, CapturedAt, Primary, Interfaces, Routes, Dns, Dhcp, System } = data;
        find('host-name').textContent = Hostname;
        find('host-name').title = Hostname;
        const summary = Primary ?
            [Primary.IPAddress, Primary.InterfaceName || Primary.MACAddress].filter(Boolean).join(' · ') :
            'No active address';
        find('host-address').textContent = summary;
        find('host-address').title = summary;
        headerCopy.hidden = !Primary?.IPAddress;
        if (!headerCopy.hidden) headerCopy.setAttribute('aria-label', 'Copy host IP ' + Primary.IPAddress);
        find('host-title').textContent = Hostname;
        find('host-captured').textContent = 'Updated ' + localTime(CapturedAt);
        const details = document.createDocumentFragment();
        function section(title) {
            const element = node('section', undefined, 'host-section');
            element.append(node('h3', title));
            details.append(element);
            return element;
        }

        const adapters = section('Interfaces');
        if (!Interfaces.length) adapters.append(node('p', 'No interfaces available.'));
        for (const item of Interfaces) {
            const group = node('details', undefined, 'host-interface');
            group.open = item.Status === 'Up' && item.Type !== 'Loopback' && item.Addresses.length > 0;
            const help = node('span', [item.Type, item.Status].join(' · '), 'host-interface-state');
            const heading = node('summary', item.InterfaceName);
            heading.append(help);
            group.append(heading);
            const addresses = node('div', undefined, 'host-values');
            for (const address of item.Addresses) {
                addresses.append(copyValue(address.IPAddress, 'IP address', address.IPAddress + '/' + address.PrefixLength));
            }
            group.append(list([
                ['IP addresses', item.Addresses.length ? addresses : 'None'],
                ['MAC address', copyValue(item.MACAddress, 'MAC address')],
                ['Receive errors', item.ReceiveErrors], ['Transmit errors', item.TransmitErrors],
                ['Receive discards', item.ReceiveDiscards], ['Transmit discards', item.TransmitDiscards],
                ['DNS servers', values(item.DnsServers, 'DNS server')],
                ['DNS domains', item.DnsSearchDomains?.join(', ') || (item.DnsSearchDomains ? 'None' : null)]
            ]));
            adapters.append(group);
        }

        table(section('Routes'), ['Destination', 'Next hop', 'Interface', 'Effective metric', 'Table', 'Type'],
            Routes.map(route => [
                route.Destination, route.NextHop ? copyValue(route.NextHop, 'next hop') : '—',
                route.InterfaceName ?? route.InterfaceIndex, route.EffectiveMetric, route.Table, route.Type
            ]), 'No routes available.');

        section('DNS').append(list([
            ['Resolver source', Dns.Source], ['System resolvers', values(Dns.Servers, 'DNS server')],
            ['Search domains', Dns.SearchDomains?.join(', ') || (Dns.SearchDomains ? 'None' : null)]
        ]));

        table(section('DHCP'), ['Interface', 'Family', 'Enabled', 'Address', 'Server', 'Lease obtained', 'Lease expires', 'Duration (s)', 'Source'],
            Dhcp.map(lease => [
                lease.InterfaceName, lease.AddressFamily, lease.Enabled ? 'Yes' : 'No',
                copyValue(lease.IPAddress, 'leased IP address'), copyValue(lease.Server, 'DHCP server'),
                localTime(lease.LeaseObtained), localTime(lease.LeaseExpires), lease.LeaseSeconds, lease.Source
            ]), 'No DHCP lease or configuration data available.');

        const system = section('System');
        system.append(list([
            ['Operating system', System.OS], ['CPU', System.CpuModel], ['Logical processors', System.LogicalProcessors],
            ['Total memory', bytes(System.MemoryTotalBytes)], ['Available memory', bytes(System.MemoryAvailableBytes)]
        ]));
        table(system, ['Disk', 'File system', 'Capacity', 'Available'],
            System.Disks.map(disk => [disk.Mount, disk.FileSystem, bytes(disk.TotalBytes), bytes(disk.AvailableBytes)]),
            'No local disk data available.');
        find('host-details').replaceChildren(details);
    }

    async function load(force) {
        const abort = new AbortController();
        const timeout = setTimeout(() => abort.abort(), 20000);
        let path = force ? '/host-info?refresh=1' : '/host-info';
        try {
            while (!abort.signal.aborted) {
                const response = await fetch(path, {
                    headers: { 'X-Network-Tools': '1' }, signal: abort.signal
                });
                if (response.status !== 202) {
                    if (!response.ok) throw new Error('Host information unavailable');
                    return await response.json();
                }
                path = '/host-info';
                await new Promise(resolve => setTimeout(resolve, 400));
            }
            throw new Error('Host information timed out');
        } finally {
            clearTimeout(timeout);
        }
    }

    function update(force = false) {
        if (inFlight) return;
        status.textContent = snapshot ? 'Checking for updated host information…' : 'Loading host information…';
        refresh.setAttribute('aria-disabled', 'true');
        inFlight = load(force).then(data => {
            if (!snapshot || data.CapturedAt !== snapshot.CapturedAt) render(data);
            snapshot = data;
            status.textContent = '';
        }).catch(() => {
            if (!snapshot) find('host-address').textContent = 'Details unavailable';
            status.textContent = 'Could not load host information. Try Refresh.';
        }).finally(() => {
            refresh.removeAttribute('aria-disabled');
            inFlight = null;
        });
    }

    open.addEventListener('click', () => {
        dialog.showModal();
        update();
    });
    headerCopy.addEventListener('click', () => {
        if (snapshot?.Primary?.IPAddress) copy(snapshot.Primary.IPAddress, find('host-copy-status'));
    });
    refresh.addEventListener('click', () => update(true));
    update();
})();
