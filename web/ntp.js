'use strict';
// NTP client and server results, and the NTP server form's time-source fields.

const ntpTime = new Intl.DateTimeFormat(undefined,{timeStyle:'medium'});
const ntpSourceFields = {
    System:['Stratum','ReferenceId'],
    Upstream:['Upstream','UpstreamPollSeconds'],
    Custom:['Stratum','ReferenceId','StartTime','ClockOffsetSeconds','Frozen','ClockRatePpm']
};

function setupNtpServerForm(form) {
    const source = form.elements.TimeSource;
    const update = () => {
        const shown = new Set(ntpSourceFields[source.value] || ntpSourceFields.System);
        for (const key of new Set(Object.values(ntpSourceFields).flat())) {
            const wrapper = form.elements.namedItem(key)?.closest('.field, .check');
            if (wrapper) wrapper.hidden = !shown.has(key);
        }
        const custom = source.value === 'Custom';
        const start = form.elements.StartTime, offset = form.elements.ClockOffsetSeconds;
        if (custom) {
            offset.disabled = Boolean(start.value.trim());
            offset.title = offset.disabled ? 'The start time sets the clock directly. Clear it to use an offset.' : '';
        } else offset.disabled = false;
    };
    form.addEventListener('input',update);
    form.addEventListener('change',update);
    update();
}

function ntpDuration(ms) {
    if (ms == null) return '—';
    const magnitude = Math.abs(ms);
    if (magnitude < 1) return (ms * 1000).toLocaleString(undefined,{maximumFractionDigits:1}) + ' µs';
    if (magnitude < 1000) return ms.toLocaleString(undefined,{maximumFractionDigits:3}) + ' ms';
    if (magnitude < 120000) return (ms / 1000).toLocaleString(undefined,{maximumFractionDigits:3}) + ' s';
    if (magnitude < 7200000) return (ms / 60000).toLocaleString(undefined,{maximumFractionDigits:1}) + ' min';
    if (magnitude < 172800000) return (ms / 3600000).toLocaleString(undefined,{maximumFractionDigits:1}) + ' h';
    return (ms / 86400000).toLocaleString(undefined,{maximumFractionDigits:1}) + ' days';
}

function ntpList(items,className,heading) {
    const list = el('ul',undefined,className);
    if (heading) list.setAttribute('aria-label',heading);
    for (const item of items) list.append(el('li',item));
    return list;
}

function ntpPacketTable(title,packet) {
    const wrapper = el('div',undefined,'ntp-packet');
    wrapper.append(el('h4',title + ' · ' + packet.Length + ' bytes'));
    const scroller = el('div',undefined,'scroll');
    const grid = el('table'), header = grid.createTHead().insertRow();
    for (const name of ['Field','Value','Raw','Note']) header.append(el('th',name));
    const body = grid.createTBody();
    for (const field of packet.Fields || []) {
        const row = body.insertRow();
        row.insertCell().textContent = field.Name;
        row.insertCell().append(createCopyValue(field.Value,field.Name));
        row.insertCell().textContent = field.Raw || '';
        row.insertCell().textContent = field.Note || '';
    }
    scroller.append(grid);
    wrapper.append(scroller);
    const hex = el('p',undefined,'dhcp-meta');
    hex.append('Hex ',createCopyValue(packet.Hex,title + ' bytes'));
    wrapper.append(hex);
    return wrapper;
}

function ntpEntryBody(entry,item) {
    if (item.Error) entry.append(el('p',item.Error,'ntp-error'));
    if (item.Faults?.length) entry.append(el('p','Faults applied: ' + item.Faults.join(' · '),'ntp-faults'));
    if (item.Warnings?.length) entry.append(ntpList(item.Warnings,'ntp-warnings','What a client would notice'));
    if (item.Notes?.length) entry.append(ntpList(item.Notes,'ntp-notes','Notes'));
    if (item.Request) entry.append(ntpPacketTable('Request',item.Request));
    if (item.Reply) entry.append(ntpPacketTable('Reply',item.Reply));
}

function ntpExpanded(box) {
    return new Map(Array.from(box.querySelectorAll('details[data-ntp]'), item => [item.dataset.ntp,item.open]));
}

function ntpClientReadings(run,box) {
    const section = el('section',undefined,'dhcp-packets ntp-results');
    const expanded = ntpExpanded(box);
    const usable = run.rows.filter(row => row.Usable);
    if (run.rows.length > 1 && usable.length) {
        const offsets = usable.map(row => row.OffsetMs);
        section.append(tiles([
            ['Usable servers',usable.length + ' of ' + run.rows.length],
            ['Offset range',ntpDuration(Math.min(...offsets)) + ' to ' + ntpDuration(Math.max(...offsets))]
        ]));
    }
    for (const [index,row] of run.rows.entries()) {
        const entry = el('details',undefined,'dhcp-packet');
        entry.dataset.ntp = run.id + ':' + index;
        entry.open = expanded.get(entry.dataset.ntp) ?? !row.Usable;
        const summary = el('summary');
        const state = el('span',row.Status,'result-state');
        state.dataset.tone = row.Usable ? 'positive' : 'error';
        summary.append(el('strong',row.Server),state);
        if (row.Address) summary.append(createCopyValue(row.Address,'server address'));
        if (row.Responded) {
            summary.append(el('span','Offset ' + ntpDuration(row.OffsetMs) + ' · Delay ' + ntpDuration(row.DelayMs) +
                (row.Stratum != null ? ' · Stratum ' + row.Stratum : '') + (row.ReferenceId ? ' · ' + row.ReferenceId : '')));
        }
        entry.append(summary);
        if (row.ServerTime) entry.append(el('p','Server time ' + new Date(row.ServerTime).toISOString() + (row.ReplyFrom ? ' · from ' + row.ReplyFrom : ''),'dhcp-meta'));
        ntpEntryBody(entry,row);
        section.append(entry);
    }
    return section;
}

function ntpClientAddress(client) {
    if (!client) return '';
    const v6 = client.match(/^\[(.+)\]:\d+$/);
    return v6 ? v6[1] : client.replace(/:\d+$/,'');
}

function ntpServerReadings(run,box) {
    const nodes = [];
    const listening = run.listening;
    if (listening) {
        const status = el('section',undefined,'ntp-status');
        const line = el('p');
        line.append('Listening on ',createCopyValue(listening.Endpoint,'listening address'),' · ' + listening.Summary.replace(/^Listening on \S+ over UDP\. /,''));
        status.append(line);
        if (listening.Notes?.length) status.append(el('p',listening.Notes.join(' '),'ntp-faults'));
        if (listening.Faults?.length) status.append(el('p','Faults: ' + listening.Faults.join(' · '),'ntp-faults'));
        if (listening.Warnings?.length) status.append(ntpList(listening.Warnings,'ntp-warnings','Configuration warnings'));
        nodes.push(status);
    }
    const clients = new Map();
    for (const row of run.rows) {
        if (!row.Client || row.Event === 'Listening') continue;
        const address = ntpClientAddress(row.Client);
        const entry = clients.get(address) || {Client:address,Requests:0,Faulted:0};
        entry.Requests++;
        if (row.Faulted) entry.Faulted++;
        entry.LastSeen = ntpTime.format(new Date(row.Time));
        entry.LastEvent = row.Event;
        if (row.ClientClock) entry.ClientClock = row.ClientClock;
        clients.set(address,entry);
    }
    if (clients.size) {
        nodes.push(el('h3','Clients (' + clients.size + ')','subheading'));
        nodes.push(table(['Client','Requests','Faulted','LastSeen','LastEvent','ClientClock'],[...clients.values()],'ntp-clients'));
    }
    const events = run.rows;
    if (events.length) {
        const section = el('section',undefined,'dhcp-packets');
        const expanded = ntpExpanded(box);
        for (const [index,row] of events.entries()) {
            const entry = el('details',undefined,'dhcp-packet');
            entry.dataset.ntp = run.id + ':' + (run.omitted + index);
            entry.open = expanded.get(entry.dataset.ntp) ?? false;
            const summary = el('summary');
            summary.append(el('span',ntpTime.format(new Date(row.Time))),el('strong',row.Event));
            if (row.Client) summary.append(createCopyValue(row.Client,'client address'));
            summary.append(el('span',row.Summary + (row.Warnings?.length && row.Event !== 'Upstream failed' ? ' · ' + countLabel(row.Warnings.length,'warning') : '')));
            entry.append(summary);
            if (row.ClientClock) entry.append(el('p','Client clock ' + row.ClientClock + ', from its transmit timestamp.','dhcp-meta'));
            ntpEntryBody(entry,row);
            for (const result of row.Upstream || []) {
                entry.append(el('p',result.Server + ' · ' + result.Status + (result.Responded ? ' · offset ' + ntpDuration(result.OffsetMs) +
                    ' · delay ' + ntpDuration(result.DelayMs) + ' · stratum ' + result.Stratum : '') + (result.Error ? ' · ' + result.Error : ''),'dhcp-meta'));
            }
            section.prepend(entry);
        }
        nodes.push(el('h3','Packets and events','subheading'),section);
    }
    const fragment = document.createDocumentFragment();
    fragment.append(...nodes);
    return fragment;
}

function ntpReadings(id,run,box) {
    return id === 'ntp' ? ntpClientReadings(run,box) : ntpServerReadings(run,box);
}
