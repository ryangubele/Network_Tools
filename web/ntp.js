'use strict';
// NTP client, server, control query, and broadcast listener results, and the NTP form field toggles.

const ntpTime = new Intl.DateTimeFormat(undefined,{timeStyle:'medium'});
const ntpSourceFields = {
    System:['Stratum','ReferenceId'],
    Upstream:['Upstream','UpstreamPollSeconds'],
    Custom:['Stratum','ReferenceId','StartTime','ClockOffsetSeconds','Frozen','ClockRatePpm']
};

function ntpToggle(form,keys,shown) {
    for (const key of keys) {
        const wrapper = form.elements.namedItem(key)?.closest('.field, .check');
        if (wrapper) wrapper.hidden = !shown;
    }
}

function setupNtpClientForm(form) {
    const update = () => {
        const nts = form.elements.Nts.checked;
        if (!nts) form.elements.FetchIssuers.checked = false;
        ntpToggle(form,['NtsPort','CertificateFingerprint','SkipCertificateCheck','FetchIssuers'],nts);
        ntpToggle(form,['Key','KeyId'],!nts);
        form.elements.Count.placeholder = form.elements.Sntp.checked ? '1' : 'Until stopped';
        form.elements.IntervalSeconds.placeholder = form.elements.Sntp.checked ? '16' : 'Automatic';
    };
    form.addEventListener('input',update);
    form.addEventListener('change',update);
    update();
    setupNtpDhcp(form);
}

// Shows which servers an empty server list will query, and refreshes that when the form opens or the network changes.
function setupNtpDhcp(form) {
    const {Server,UseDhcp} = form.elements;
    const note = el('p',undefined,'field-note');
    note.id = Server.id + '-dhcp';
    note.setAttribute('role','status');
    describe(Server,note.id);
    Server.closest('.field').after(note);
    const again = el('button','Check again','inline-link');
    again.type = 'button';
    // stale: the network changed during a check, so its answer may describe the old one.
    let found = null, checking = false, stale = false;
    const hasServer = () => readListField(Server.value).length > 0;
    const wanted = () => !hasServer() && UseDhcp.checked;
    const render = () => {
        const typed = hasServer();
        UseDhcp.disabled = typed;
        UseDhcp.closest('.check').classList.toggle('unavailable',typed);
        const advice = 'Enter a server, or local for the servers this computer’s time service uses.';
        if (typed) note.replaceChildren();
        else if (!UseDhcp.checked) note.textContent = advice;
        else if (checking || !found) note.textContent = 'Checking DHCP for NTP servers…';
        else if (found.servers.length) {
            note.textContent = 'Will query ' + found.servers.map(item => item.Server + ' (' + item.Source + ')').join(', ') + '.';
        } else note.replaceChildren(found.problem + ' ' + advice + ' ',again);
        note.hidden = !note.hasChildNodes();
        if (form.isConnected) controls();
    };
    form.refreshNtpDhcp = async networkChanged => {
        if (!online || !wanted()) { found = null; render(); return; }
        if (checking) { stale ||= Boolean(networkChanged); return; }
        checking = true;
        render();
        do {
            stale = false;
            try {
                const response = await fetch('/ntp/dhcp-servers',{headers:{'X-Network-Tools':'1'},cache:'no-store'});
                if (!response.ok) throw Error();
                found = await response.json();
            } catch { found = {servers:[],problem:'Could not check DHCP for NTP servers.'}; }
        } while (stale && online && wanted());
        if (stale || !wanted()) found = null;
        checking = false;
        render();
    };
    // The command looks the servers up again when it starts, so it can run while a check is still going.
    form.ntpServerMissing = () => !hasServer() && (!UseDhcp.checked || !checking && found?.servers.length === 0);
    again.onclick = () => form.refreshNtpDhcp();
    const changed = () => { if (wanted() && !found && !checking) form.refreshNtpDhcp(); else render(); };
    form.addEventListener('input',changed);
    form.addEventListener('change',changed);
    render();
}

function setupNtpServerForm(form) {
    const source = form.elements.TimeSource;
    const update = () => {
        const shown = new Set(ntpSourceFields[source.value] || ntpSourceFields.System);
        for (const key of new Set(Object.values(ntpSourceFields).flat())) {
            const wrapper = form.elements.namedItem(key)?.closest('.field, .check');
            if (wrapper) wrapper.hidden = !shown.has(key);
        }
        ntpToggle(form,['NtsPort','Certificate','CertificateKey','CertificatePassword'],form.elements.Nts.checked);
        ntpToggle(form,['BroadcastIntervalSeconds','BroadcastTtl','BroadcastKeyId','BroadcastFault'],Boolean(form.elements.Broadcast.value.trim()));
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
    if (ms === 0) return '0';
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
    const scroller = el('div',undefined,'wide-table');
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

function ntpKeExchange(item) {
    const nts = item.Nts;
    const wrapper = el('div',undefined,'ntp-packet');
    wrapper.append(el('h4','NTS key exchange'));
    const lines = [];
    if (nts?.Tls) lines.push(nts.Tls + (nts.Alpn ? ', ' + nts.Alpn : ', no ALPN'));
    if (nts?.CertificateSubject) lines.push('Certificate ' + nts.CertificateSubject + (nts.CertificateExpires ? ', expires ' + new Date(nts.CertificateExpires).toISOString().slice(0,10) : ''));
    if (nts?.NtpServer || nts?.NtpPort) lines.push('NTP at ' + (nts.NtpServer || 'the same host') + (nts.NtpPort ? ' port ' + nts.NtpPort : ''));
    for (const line of lines) wrapper.append(el('p',line,'dhcp-meta'));
    if (nts?.CertificateFingerprint) {
        const fingerprint = el('p','SHA-256 ','dhcp-meta');
        fingerprint.append(createCopyValue(nts.CertificateFingerprint,'certificate fingerprint'));
        wrapper.append(fingerprint);
    }
    if (nts?.PresentedCertificates?.length) wrapper.append(el('p','Presented certificates','dhcp-meta'),ntpList(nts.PresentedCertificates,'ntp-notes'));
    if (nts?.MissingIssuer) wrapper.append(el('p','Missing issuer: ' + nts.MissingIssuer,'dhcp-meta'));
    if (nts?.CaIssuerUris?.length) wrapper.append(el('p','Issuer locations','dhcp-meta'),ntpList(nts.CaIssuerUris,'ntp-notes'));
    if (nts?.OfflineChainStatus) wrapper.append(el('p','Presented/local chain: ' + nts.OfflineChainStatus,'dhcp-meta'));
    if (nts?.FetchedChainStatus) wrapper.append(el('p','With issuer downloads enabled: ' + nts.FetchedChainStatus,'dhcp-meta'));
    const request = nts?.Request || item.KeRequest, response = nts?.Response || item.KeResponse;
    if (request?.length) wrapper.append(el('p','Request records','dhcp-meta'),ntpList(request,'ntp-notes'));
    if (response?.length) wrapper.append(el('p','Response records','dhcp-meta'),ntpList(response,'ntp-notes'));
    if (nts?.Notes?.length) wrapper.append(ntpList(nts.Notes,'ntp-notes'));
    return wrapper;
}

function ntpEntryBody(entry,item) {
    if (item.Error) entry.append(el('p',item.Error,'ntp-error'));
    if (item.Authentication && item.Authentication !== 'None') entry.append(el('p','Authentication: ' + item.Authentication,'dhcp-meta'));
    if (item.Faults?.length) entry.append(el('p','Faults applied: ' + item.Faults.join(' · '),'ntp-faults'));
    if (item.Warnings?.length) entry.append(ntpList(item.Warnings,'ntp-warnings','What a client would notice'));
    if (item.Notes?.length) entry.append(ntpList(item.Notes,'ntp-notes','Notes'));
    if (item.Request) entry.append(ntpPacketTable('Request',item.Request));
    if (item.Reply) entry.append(ntpPacketTable('Reply',item.Reply));
    if (item.Nts || item.KeRequest?.length || item.KeResponse?.length) entry.append(ntpKeExchange(item));
}

function ntpExpanded(box) {
    return new Map(Array.from(box.querySelectorAll('details[data-ntp]'), item => [item.dataset.ntp,item.open]));
}

// Dark-surface categorical palette, validated against the web UI surface #19212a. Colors follow the server, in first-seen order.
const ntpSeriesColors = ['#3987e5','#d95926','#199e70','#c98500','#d55181','#0ca30c','#9085e9','#e66767'];
const ntpLabels = {
    Replies:'Replies', LossPct:'Loss (%)', OffsetMin:'Min offset', OffsetAvg:'Mean offset', OffsetMax:'Max offset',
    DelayAvg:'Mean delay', Jitter:'Jitter', LastStatus:'Last status', Requests:'Requests', Faulted:'Faulted', LastSeen:'Last seen',
    LastEvent:'Last event', ClientClock:'Client clock', Packets:'Packets', LastOffset:'Last offset', Authentication:'Authentication',
    AssociationId:'Association', Selection:'Selection', srcadr:'Address', stratum:'Stratum', refid:'Reference', reach:'Reach',
    offset:'Offset (ms)', delay:'Delay (ms)', jitter:'Jitter (ms)', Value:'Value'
};
let ntpLabelsAdded = false;
function ntpAddLabels() {
    if (!ntpLabelsAdded && typeof labels === 'object') { Object.assign(labels,ntpLabels); ntpLabelsAdded = true; }
}

function ntpSvg(tag,attributes) {
    const node = document.createElementNS('http://www.w3.org/2000/svg',tag);
    for (const [name,value] of Object.entries(attributes || {})) node.setAttribute(name,value);
    return node;
}

function ntpNiceStep(span) {
    const raw = span / 4, power = Math.pow(10,Math.floor(Math.log10(raw)));
    const scaled = raw / power;
    return (scaled <= 1 ? 1 : scaled <= 2 ? 2 : scaled <= 5 ? 5 : 10) * power;
}

// A line chart of one measure over time, one line per server, with a crosshair tooltip.
function ntpChart(title,series) {
    const points = series.flatMap(line => line.points);
    if (points.length < 2) return null;
    const width = 640, height = 190, left = 72, right = 16, top = 10, bottom = 26;
    let tMin = Math.min(...points.map(point => point.time)), tMax = Math.max(...points.map(point => point.time));
    if (tMax === tMin) tMax = tMin + 1000;
    let vMin = Math.min(...points.map(point => point.value)), vMax = Math.max(...points.map(point => point.value));
    if (vMax === vMin) { const pad = Math.max(Math.abs(vMax) * 0.1,0.1); vMin -= pad; vMax += pad; }
    const step = ntpNiceStep(vMax - vMin);
    vMin = Math.floor(vMin / step) * step;
    vMax = Math.ceil(vMax / step) * step;
    const x = time => left + (time - tMin) / (tMax - tMin) * (width - left - right);
    const y = value => top + (vMax - value) / (vMax - vMin) * (height - top - bottom);
    const figure = el('figure',undefined,'ntp-chart');
    figure.append(el('figcaption',title));
    if (series.length > 1) {
        const legend = el('div',undefined,'ntp-legend');
        for (const line of series) {
            const item = el('span');
            const swatch = el('i');
            swatch.style.background = line.color;
            item.append(swatch,line.name);
            legend.append(item);
        }
        figure.append(legend);
    }
    const svg = ntpSvg('svg',{viewBox:'0 0 ' + width + ' ' + height,role:'img','aria-label':title + ' over time for ' + series.map(line => line.name).join(', ')});
    for (let value = vMin; value <= vMax + step / 2; value += step) {
        svg.append(ntpSvg('line',{x1:left,x2:width - right,y1:y(value),y2:y(value),class:'ntp-grid'}));
        const label = ntpSvg('text',{x:left - 8,y:y(value) + 4,'text-anchor':'end',class:'ntp-axis'});
        label.textContent = ntpDuration(value);
        svg.append(label);
    }
    for (const [index,time] of [tMin,(tMin + tMax) / 2,tMax].entries()) {
        const label = ntpSvg('text',{x:x(time),y:height - 6,'text-anchor':['start','middle','end'][index],class:'ntp-axis'});
        label.textContent = ntpTime.format(new Date(time));
        svg.append(label);
    }
    for (const line of series) {
        if (!line.points.length) continue;
        svg.append(ntpSvg('polyline',{points:line.points.map(point => x(point.time) + ',' + y(point.value)).join(' '),fill:'none',stroke:line.color,
            'stroke-width':2,'stroke-linejoin':'round','stroke-linecap':'round'}));
        if (line.points.length <= 40) {
            for (const point of line.points) svg.append(ntpSvg('circle',{cx:x(point.time),cy:y(point.value),r:4,fill:line.color,class:'ntp-marker'}));
        }
    }
    const cursor = ntpSvg('line',{y1:top,y2:height - bottom,class:'ntp-cursor',visibility:'hidden'});
    const overlay = ntpSvg('rect',{x:left,y:top,width:width - left - right,height:height - top - bottom,fill:'transparent'});
    svg.append(cursor,overlay);
    const tip = el('div',undefined,'ntp-tip');
    tip.hidden = true;
    const times = [...new Set(points.map(point => point.time))].sort((a,b) => a - b);
    overlay.addEventListener('pointermove',event => {
        const box = svg.getBoundingClientRect();
        const time = tMin + ((event.clientX - box.left) / box.width * width - left) / (width - left - right) * (tMax - tMin);
        const nearest = times.reduce((best,candidate) => Math.abs(candidate - time) < Math.abs(best - time) ? candidate : best,times[0]);
        cursor.setAttribute('x1',x(nearest));
        cursor.setAttribute('x2',x(nearest));
        cursor.setAttribute('visibility','visible');
        tip.replaceChildren(el('strong',ntpTime.format(new Date(nearest))));
        for (const line of series) {
            const point = line.points.find(candidate => candidate.time === nearest);
            const row = el('span');
            const swatch = el('i');
            swatch.style.background = line.color;
            row.append(swatch,line.name + ' ' + (point ? ntpDuration(point.value) : '—'));
            tip.append(row);
        }
        tip.hidden = false;
        const share = (x(nearest) / width);
        tip.style.left = share > 0.6 ? '' : 'calc(' + (share * 100) + '% + 12px)';
        tip.style.right = share > 0.6 ? 'calc(' + ((1 - share) * 100) + '% + 12px)' : '';
    });
    overlay.addEventListener('pointerleave',() => { cursor.setAttribute('visibility','hidden'); tip.hidden = true; });
    const plot = el('div',undefined,'ntp-plot');
    plot.append(svg,tip);
    figure.append(plot);
    return figure;
}

function ntpMonitorSummary(run) {
    ntpAddLabels();
    const servers = [...new Set(run.rows.map(row => row.Server))];
    const stats = servers.map(server => {
        const rows = run.rows.filter(row => row.Server === server);
        const usable = rows.filter(row => row.Usable && row.OffsetMs != null);
        const offsets = usable.map(row => row.OffsetMs);
        let jitter = null;
        if (offsets.length > 1) {
            let sum = 0;
            for (let i = 1; i < offsets.length; i++) sum += (offsets[i] - offsets[i - 1]) ** 2;
            jitter = Math.sqrt(sum / (offsets.length - 1));
        }
        const replies = rows.filter(row => row.Responded).length;
        const average = values => values.length ? values.reduce((a,b) => a + b,0) / values.length : null;
        return {
            Server:server, Replies:replies + ' of ' + rows.length, LossPct:Math.round((1 - replies / rows.length) * 1000) / 10,
            OffsetMin:offsets.length ? ntpDuration(Math.min(...offsets)) : '—', OffsetAvg:ntpDuration(average(offsets)),
            OffsetMax:offsets.length ? ntpDuration(Math.max(...offsets)) : '—', DelayAvg:ntpDuration(average(usable.map(row => row.DelayMs))),
            Jitter:ntpDuration(jitter), LastStatus:rows[rows.length - 1].Status
        };
    });
    const nodes = [table(['Server','Replies','LossPct','OffsetMin','OffsetAvg','OffsetMax','DelayAvg','Jitter','LastStatus'],stats,'ntp-monitor')];
    const charted = servers.slice(0,ntpSeriesColors.length);
    const line = (server,index,key) => ({name:server,color:ntpSeriesColors[index],
        points:run.rows.filter(row => row.Server === server && row.Usable && row[key] != null).map(row => ({time:new Date(row.Time).getTime(),value:row[key]}))});
    for (const [title,key] of [['Offset','OffsetMs'],['Round-trip delay','DelayMs']]) {
        const chart = ntpChart(title,charted.map((server,index) => line(server,index,key)));
        if (chart) nodes.push(chart);
    }
    if (servers.length > charted.length) nodes.push(el('p','The charts show the first ' + charted.length + ' of ' + servers.length + ' servers. The table lists all of them.','details'));
    return nodes;
}

function ntpClientReadings(run,box) {
    if (run.rows.some(row => row.ResultKind)) return ntpAssociationReadings(run,box);
    const section = el('section',undefined,'dhcp-packets ntp-results');
    const expanded = ntpExpanded(box);
    const lastRound = Math.max(...run.rows.map(row => row.Round || 1));
    if (lastRound > 1) {
        section.append(...ntpMonitorSummary(run),el('h3','Round ' + lastRound,'subheading'));
        run = {...run, rows:run.rows.filter(row => (row.Round || 1) === lastRound)};
    }
    const usable = run.rows.filter(row => row.Usable);
    if (lastRound === 1 && run.rows.length > 1 && usable.length) {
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
        if (row.Source) summary.append(el('span','From ' + row.Source));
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

function ntpAssociationReadings(run,box) {
    ntpAddLabels();
    const section = el('section',undefined,'dhcp-packets ntp-results');
    const expanded = ntpExpanded(box);
    const reports = run.rows.filter(row => row.ResultKind === 'Association');
    const samples = run.rows.filter(row => row.ResultKind === 'Sample');
    const latest = reports[reports.length - 1];
    if (latest?.System) {
        const system = latest.System;
        section.append(tiles([
            ['System offset',ntpDuration(system.OffsetMs)],
            ['System jitter',ntpDuration(system.JitterMs)],
            ['Root distance',ntpDuration(system.RootDistanceMs)],
            ['System peer',system.Peer],
            ['Agreement',system.CrossChecked ? system.Survivors + ' of ' + system.Associations + ' combined' : 'Not cross-checked']
        ]));
        if (system.ClockAction) section.append(el('p',
            'Simulated clock · ' + system.ClockAction + ' · Correction ' + ntpDuration(system.SimulatedCorrectionMs),'dhcp-meta'));
    } else section.append(el('p',latest?.SystemStatus || 'Collecting NTP samples','dhcp-meta'));

    const offsets = new Map(reports.filter(row => row.System).map(row =>
        [row.Round,{time:new Date(row.Time).getTime(),value:row.System.OffsetMs}]));
    const chart = ntpChart('Combined offset',[{name:'System offset',color:ntpSeriesColors[0],points:[...offsets.values()]}]);
    if (chart) section.append(chart);

    const current = new Map(reports.filter(row => row.Round === latest?.Round).map(row => [row.Server,row]));
    const recentSamples = new Map(samples.map(row => [row.Server,row]));
    const servers = [...new Set([...current.keys(),...recentSamples.keys()])];
    for (const server of servers) {
        const row = current.get(server);
        const sample = recentSamples.get(server);
        const entry = el('details',undefined,'dhcp-packet');
        entry.dataset.ntp = run.id + ':' + server;
        entry.open = expanded.get(entry.dataset.ntp) ?? false;
        const summary = el('summary');
        const state = el('span',row?.Selection || sample?.Status,'result-state');
        if (row?.Selection === 'system peer' || row?.Selection === 'candidate') state.dataset.tone = 'positive';
        summary.append(el('strong',server),state);
        if (sample && row) summary.append(el('span',sample.Status + ' · ' + ntpTime.format(new Date(sample.Time))));
        if (row?.Source || sample?.Source) summary.append(el('span','From ' + (row?.Source || sample.Source)));
        if (row?.OffsetMs != null) {
            summary.append(el('span','Offset ' + ntpDuration(row.OffsetMs) + ' · Delay ' + ntpDuration(row.DelayMs) +
                ' · Jitter ' + ntpDuration(row.JitterMs)));
        }
        if (row?.Reach) summary.append(el('span','Reach ' + row.Reach + ' · Poll ' + row.PollIntervalSeconds + ' s'));
        entry.append(summary);
        if (row?.SelectionReason) entry.append(el('p',row.SelectionReason,'dhcp-meta'));
        if (sample && row && new Date(sample.Time) > new Date(row.Time)) {
            entry.append(el('p','Latest sample ' + sample.Status + ' · Offset ' + ntpDuration(sample.OffsetMs),'dhcp-meta'));
        }
        const history = row?.Samples?.length ? row.Samples :
            samples.filter(item => item.Server === server).slice(-8);
        if (history.length) entry.append(table(['Time','Status','OffsetMs','DelayMs'],history.map(item => ({
            Time:ntpTime.format(new Date(item.Time)), Status:item.Status,
            OffsetMs:ntpDuration(item.OffsetMs), DelayMs:ntpDuration(item.DelayMs)
        })),'ntp-monitor'));
        ntpEntryBody(entry,sample || row);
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
        if (listening.NtsEndpoint) {
            const nts = el('p');
            nts.append('NTS key exchange on ',createCopyValue(listening.NtsEndpoint,'NTS key exchange address'),' · fingerprint ',
                createCopyValue(listening.CertificateFingerprint,'certificate fingerprint'));
            if (listening.CertificatePem) nts.append(' · ',createCopyValue(listening.CertificatePem,'PEM certificate','Copy PEM certificate'));
            status.append(nts);
        }
        const notes = (listening.Notes || []).filter(note => !note.startsWith('NTS certificate SHA-256'));
        if (notes.length) status.append(ntpList(notes,'ntp-notes'));
        if (listening.Faults?.length) status.append(el('p','Faults: ' + listening.Faults.join(' · '),'ntp-faults'));
        if (listening.Warnings?.length) status.append(ntpList(listening.Warnings,'ntp-warnings','Configuration warnings'));
        nodes.push(status);
    }
    const clients = new Map();
    for (const row of run.rows) {
        if (!row.Client || ['Listening','Broadcast','Dropped'].includes(row.Event) && !row.Request) continue;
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
                entry.append(el('p',result.Server + ' · ' + (result.Selection || result.Status) + (result.Responded ? ' · offset ' + ntpDuration(result.OffsetMs) +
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

function ntpControlReadings(run) {
    ntpAddLabels();
    const result = run.rows[run.rows.length - 1];
    const nodes = [];
    const status = el('section',undefined,'ntp-status');
    const line = el('p');
    const state = el('span',result.Status,'result-state');
    state.dataset.tone = result.Error ? 'error' : 'positive';
    line.append(state,' ',createCopyValue(result.Address + ':' + result.Port,'server address'));
    if (result.Authentication && result.Authentication !== 'None') line.append(' · ' + result.Authentication);
    status.append(line);
    if (result.SystemStatus) status.append(el('p','System status: ' + result.SystemStatus,'dhcp-meta'));
    if (result.Error) status.append(el('p',result.Error,'ntp-error'));
    if (result.Warnings?.length) status.append(ntpList(result.Warnings,'ntp-warnings','Warnings'));
    nodes.push(status);
    if (result.Peers?.length) {
        nodes.push(el('h3','Associations (' + result.Peers.length + ')','subheading'));
        const rows = result.Peers.map(peer => ({AssociationId:peer.AssociationId, Selection:peer.Error ? 'Error: ' + peer.Error : peer.Selection,
            ...Object.fromEntries(['srcadr','stratum','refid','reach','offset','delay','jitter'].map(key => [key,peer.Variables?.[key] ?? null]))}));
        nodes.push(table(['AssociationId','Selection','srcadr','stratum','refid','reach','offset','delay','jitter'],rows,'ntp-associations'));
    }
    if (result.System) {
        nodes.push(el('h3','System variables','subheading'));
        nodes.push(table(['Name','Value'],Object.entries(result.System).map(([name,value]) => ({Name:name,Value:value})),'ntp-system-variables'));
    }
    for (const peer of result.Peers || []) {
        if (!peer.Variables) continue;
        const entry = el('details',undefined,'dhcp-packet');
        const summary = el('summary');
        summary.append(el('strong','Association ' + peer.AssociationId),el('span',peer.Status));
        entry.append(summary,table(['Name','Value'],Object.entries(peer.Variables).map(([name,value]) => ({Name:name,Value:value})),null));
        nodes.push(entry);
    }
    if (result.Exchanges?.length) nodes.push(el('h3','Exchanges','subheading'),ntpList(result.Exchanges,'ntp-notes'));
    const fragment = document.createDocumentFragment();
    fragment.append(...nodes);
    return fragment;
}

function ntpListenerReadings(run,box) {
    ntpAddLabels();
    const nodes = [];
    const listening = run.rows.find(row => !row.Source);
    if (listening) {
        const status = el('section',undefined,'ntp-status');
        status.append(el('p',listening.Summary + (listening.Authentication && listening.Authentication !== 'None' ? ' ' + listening.Authentication + '.' : '')));
        nodes.push(status);
    }
    const packets = run.rows.filter(row => row.Source);
    const sources = new Map();
    for (const row of packets) {
        const entry = sources.get(row.Source) || {Source:row.Source,Packets:0};
        entry.Packets++;
        entry.LastSeen = ntpTime.format(new Date(row.Time));
        entry.Summary = row.Summary;
        entry.LastOffset = ntpDuration(row.OffsetMs);
        entry.Authentication = row.Authentication;
        sources.set(row.Source,entry);
    }
    if (sources.size) {
        nodes.push(el('h3','Senders (' + sources.size + ')','subheading'));
        nodes.push(table(['Source','Packets','LastSeen','Summary','LastOffset','Authentication'],[...sources.values()],'ntp-senders'));
        nodes.push(el('p','Offsets are the sender\'s time minus this computer\'s receive time, without a correction for network delay.','details'));
        const section = el('section',undefined,'dhcp-packets');
        const expanded = ntpExpanded(box);
        for (const [index,row] of packets.entries()) {
            const entry = el('details',undefined,'dhcp-packet');
            entry.dataset.ntp = run.id + ':' + (run.omitted + index);
            entry.open = expanded.get(entry.dataset.ntp) ?? false;
            const summary = el('summary');
            summary.append(el('span',ntpTime.format(new Date(row.Time))),createCopyValue(row.Source,'sender address'),
                el('span',row.Summary + ' · offset ' + ntpDuration(row.OffsetMs) + (row.Warnings?.length ? ' · ' + countLabel(row.Warnings.length,'warning') : '')));
            entry.append(summary);
            if (row.Authentication && row.Authentication !== 'None') entry.append(el('p','Authentication: ' + row.Authentication,'dhcp-meta'));
            if (row.Warnings?.length) entry.append(ntpList(row.Warnings,'ntp-warnings','What a client would notice'));
            if (row.Packet) entry.append(ntpPacketTable('Packet',row.Packet));
            section.prepend(entry);
        }
        nodes.push(el('h3','Packets','subheading'),section);
    }
    const fragment = document.createDocumentFragment();
    fragment.append(...nodes);
    return fragment;
}

function ntpReadings(id,run,box) {
    if (id === 'ntp') return ntpClientReadings(run,box);
    if (id === 'ntpcontrol') return ntpControlReadings(run);
    if (id === 'ntplistener') return ntpListenerReadings(run,box);
    return ntpServerReadings(run,box);
}
