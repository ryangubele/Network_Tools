'use strict';
const copyTimers = new WeakMap();

function flashCopyFeedback(element) {
    clearTimeout(copyTimers.get(element));
    element.setAttribute('data-copy-feedback','');
    copyTimers.set(element,setTimeout(() => {
        element.removeAttribute('data-copy-feedback');
        copyTimers.delete(element);
    },1300));
}

function hideCopyNotices() {
    for (const notice of document.querySelectorAll('.copy-notice[data-copy-feedback]')) {
        notice.removeAttribute('data-copy-feedback');
    }
}

async function copyToClipboard(button, value, notice = document.getElementById('copy-status')) {
    let message = 'Copied!';
    try {
        await navigator.clipboard.writeText(String(value));
        flashCopyFeedback(button);
    } catch {
        button.removeAttribute('data-copy-feedback');
        message = 'Clipboard unavailable';
    }
    showCopyNotice(button,message,notice);
}

function showCopyNotice(button,message,notice = document.getElementById('copy-status')) {
    if (!button.isConnected) return;
    hideCopyNotices();
    notice.textContent = message;
    if (button.matches('.copy-command-link[data-copy-feedback]')) return;
    const anchor = button.getBoundingClientRect();
    const {clientWidth,clientHeight} = document.documentElement;
    const right = anchor.right + 5;
    const left = right + notice.offsetWidth <= clientWidth - 4 ? right : anchor.left - notice.offsetWidth - 5;
    const top = anchor.top + (anchor.height - notice.offsetHeight) / 2;
    notice.style.left = Math.max(4,left) + 'px';
    notice.style.top = Math.max(4,Math.min(top,clientHeight - notice.offsetHeight - 4)) + 'px';
    flashCopyFeedback(notice);
}

function labelCopyButton(button, label) {
    button.title = 'Copy ' + label;
    button.setAttribute('aria-label',button.title);
}

function createCopyButton(label, readValue, notice) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'copy-button';
    labelCopyButton(button,label);
    button.onclick = event => {
        event.preventDefault();
        event.stopPropagation();
        const value = readValue();
        if (value != null && value !== '') copyToClipboard(button,value,notice);
    };
    return button;
}

function createCopyValue(value, label, text = value, notice, tag = 'span') {
    const item = document.createElement('span');
    const content = document.createElement(tag);
    content.textContent = text;
    item.className = 'copy-value';
    item.append(content);
    if (value != null && value !== '') {
        const description = String(value);
        const name = description.length <= 64 && !/\s{2}|[\r\n]/.test(description) ? label + ' ' + description : label;
        item.append(createCopyButton(name,() => value,notice));
    }
    return item;
}

window.addEventListener('scroll',hideCopyNotices,true);
window.addEventListener('resize',hideCopyNotices);

const {updateLinks:updateHostLinks, load:loadHostSummary} = (() => {
    const find = id => document.getElementById(id);
    const open = find('host-open');
    const nameCopy = find('host-copy-name');
    const addressCopy = find('host-copy-ip');
    const headerStatus = find('host-copy-status');
    const dialogStatus = find('host-dialog-copy-status');
    const dialog = find('host-dialog');
    const refresh = find('host-refresh');
    const status = find('host-status');
    const linkSummary = find('host-link');
    const linkDetails = find('host-links');
    let snapshot, inFlight;
    let links = [], linkTimer, renderedLinks;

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

    function copyValue(value, label, text = value) {
        return createCopyValue(value,label,value == null || value === '' ? display(value) : text,dialogStatus,'code');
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
        scroll.setAttribute('aria-label', section.firstElementChild.textContent);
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

    function renderLinks() {
        clearTimeout(linkTimer);
        const now = Date.now();
        const adapters = new Set(snapshot?.Interfaces.filter(item => item.Status === 'Up').map(item => item.InterfaceName));
        const primary = snapshot?.Primary?.InterfaceName;
        const recent = links.filter(link => link.expires > now && adapters.has(link.adapter))
            .sort((a,b) => Number(b.adapter === primary) - Number(a.adapter === primary) ||
                Number(b.protocol === 'LLDP') - Number(a.protocol === 'LLDP') || b.time - a.time);
        if (recent.length) {
            linkTimer = setTimeout(renderLinks, Math.min(...recent.map(link => link.expires)) - now);
        }
        const fields = recent.map(({adapter,device,port,protocol}) => [adapter,device,port,protocol]);
        const signature = JSON.stringify([primary,fields]);
        if (signature === renderedLinks) return;
        renderedLinks = signature;
        linkSummary.hidden = !fields.length;
        linkDetails.hidden = !fields.length;
        if (fields.length) {
            const [adapter,device,port,protocol] = fields[0];
            find('host-link-device').textContent = [adapter !== primary && adapter,device || 'Port'].filter(Boolean).join(' · ');
            find('host-link-port').textContent = ' · ' + port;
            linkSummary.title = [device,port,adapter,protocol].filter(Boolean).join(' · ');
        }
        linkDetails.replaceChildren(linkDetails.firstElementChild);
        if (!fields.length) return;
        table(linkDetails, ['Interface', 'Device', 'Port', 'Protocol'], fields.map(([adapter,device,port,protocol]) => [
            adapter, copyValue(device, 'neighbor name'), copyValue(port, 'port ID'), protocol
        ]));
    }

    function updateLinks(run) {
        links = discoveryLinkNeighbors(run);
        renderLinks();
    }

    function render(data) {
        const { Hostname, CapturedAt, Primary, Interfaces, Routes, Dns, Dhcp, System } = data;
        find('host-name').textContent = Hostname;
        find('host-name').title = Hostname;
        nameCopy.hidden = !Hostname;
        if (Hostname) labelCopyButton(nameCopy,'hostname ' + Hostname);
        const address = Primary?.IPAddress;
        const adapter = Primary?.InterfaceName || Primary?.MACAddress;
        find('host-network').hidden = false;
        find('host-address').textContent = address || 'No active address';
        find('host-address').title = find('host-address').textContent;
        const adapterLabel = find('host-interface');
        adapterLabel.textContent = adapter ? ' · ' + adapter : '';
        adapterLabel.title = adapter || '';
        adapterLabel.hidden = !adapter;
        addressCopy.hidden = !address;
        if (address) labelCopyButton(addressCopy,'host IP ' + address);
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
                route.InterfaceName ?? route.InterfaceIndex?.toString(), route.EffectiveMetric, route.Table, route.Type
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
            ['Operating system', System.OSName || System.OS],
            ...(System.OSName && System.OSName !== System.OS ? [['OS build', System.OS]] : []),
            ['Network Tools', System.NetworkToolsVersion], ['PowerShell', System.PowerShellVersion], ['.NET', System.DotNetVersion],
            ['CPU', System.CpuModel], ['Logical processors', System.LogicalProcessors],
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
        try {
            const response = await fetch(force ? '/host-info?wait=1&refresh=1' : '/host-info?wait=1', {
                headers: { 'X-Network-Tools': '1' }, signal: abort.signal
            });
            if (!response.ok) throw new Error('Host information unavailable');
            return await response.json();
        } finally {
            clearTimeout(timeout);
        }
    }

    function update(force = false) {
        if (inFlight) return;
        status.textContent = snapshot ? 'Checking for updated host information…' : 'Loading host information…';
        refresh.setAttribute('aria-disabled', 'true');
        inFlight = load(force).then(data => {
            const changed = !snapshot || data.CapturedAt !== snapshot.CapturedAt;
            if (changed) render(data);
            snapshot = data;
            if (changed) renderLinks();
            status.textContent = '';
        }).catch(() => {
            if (!snapshot) {
                find('host-network').hidden = false;
                find('host-address').textContent = 'Details unavailable';
            }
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
    nameCopy.addEventListener('click', () => {
        if (snapshot?.Hostname) copyToClipboard(nameCopy,snapshot.Hostname,headerStatus);
    });
    addressCopy.addEventListener('click', () => {
        if (snapshot?.Primary?.IPAddress) copyToClipboard(addressCopy,snapshot.Primary.IPAddress,headerStatus);
    });
    refresh.addEventListener('click', () => update(true));
    dialog.addEventListener('close', hideCopyNotices);
    return {updateLinks,load:update};
})();
