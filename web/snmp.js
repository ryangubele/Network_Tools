'use strict';

// Each tab already owns a form. Release its tree when the form is discarded.
const snmpViews = new WeakMap();

function createSnmpView() {
    const panel = el('section',undefined,'snmp-browser');
    const bar = el('div',undefined,'filterbar');
    const search = el('input');
    search.type = 'search';
    search.placeholder = 'Filter name, OID or value';
    search.setAttribute('aria-label','Filter loaded OIDs');
    const types = el('select');
    types.setAttribute('aria-label','SNMP data type');
    types.append(new Option('All types',''));
    const compact = el('input');
    compact.type = 'checkbox';
    const paths = el('label');
    paths.append(compact,' Compact paths');
    const info = el('div',undefined,'details');
    info.setAttribute('role','status');
    const tools = el('details',undefined,'snmp-mibs');
    const update = el('button','Update MIBs');
    const upload = el('input');
    upload.type = 'file';
    upload.setAttribute('aria-label','Add a text MIB');
    const hint = el('p','Update IANA and common Net-SNMP modules, or add a text MIB up to 2 MiB for this user. Adding the same module again replaces your copy.');
    const vendors = el('input');
    vendors.type = 'checkbox';
    const optIn = el('label',undefined,'check');
    optIn.append(vendors,'Include LibreNMS vendor MIBs');
    const help = createLicenseHelp('LibreNMS download and licensing help',
        'This downloads the full LibreNMS project archive. The 4,700+ vendor MIB files total about 400 MiB uncompressed.',
        'License terms vary by file. You are responsible for reviewing and complying with each vendor’s licensing terms.',
        'LibreNMS licensing information','https://docs.librenms.org/General/Credits/');
    const row = el('div',undefined,'license-row');
    row.append(optIn,help);
    tools.addEventListener('toggle',() => { if (!tools.open) help.open = false; });
    tools.append(el('summary','MIBs'),hint,row,update,upload);
    bar.append(search,types,paths);
    const scroll = el('div',undefined,'scroll');
    const table = el('table');
    const head = table.createTHead().insertRow();
    for (const label of ['Object','Type','Value','Read','Refresh','Auto']) head.append(el('th',label));
    const body = table.createTBody();
    scroll.append(table);
    panel.append(bar,tools,info,scroll);
    const view = {panel,run:null};
    const entries = new Map();

    async function act(kind,oid = view.run?.browser?.Rows[0]?.Oid,text,includeVendors) {
        const id = view.run?.id;
        try {
            const slot = view.run.slot;
            const path = slot === 'snmp' ? 'snmp' : 'snmp/' + slot;
            const response = await fetch('/tools/' + path + '/browse',toolRequest('snmp',{id,kind,oid,text,vendors:includeVendors}));
            if (!response.ok) throw Error(await response.text() || 'Could not queue this action. Check the active session.');
        } catch (error) {
            if (view.run?.id === id) info.textContent = error.message;
        }
    }
    update.onclick = () => {
        info.textContent = 'Updating MIBs…';
        act('update',undefined,undefined,vendors.checked);
        vendors.checked = false;
    };
    upload.onchange = async () => {
        const file = upload.files[0], id = view.run?.id;
        upload.value = '';
        if (!file) return;
        if (file.size > 2 * 1024 * 1024) {
            info.textContent = 'Choose a text MIB up to 2 MiB.';
            return;
        }
        try {
            const text = await file.text();
            if (view.run?.id === id) await act('import',undefined,text);
        } catch (error) { info.textContent = error.message; }
    };
    compact.onchange = () => act('compact');
    search.oninput = types.onchange = draw;

    function createRow(oid) {
        const tr = el('tr');
        const [object,type,value,time,refresh,watch] = Array.from({length:6},() => tr.insertCell());
        const toggle = el('button',undefined,'snmp-toggle');
        const name = el('span');
        const more = el('button','More…','snmp-more');
        const reload = el('button','↻','snmp-refresh');
        reload.title = 'Refresh ' + oid;
        reload.setAttribute('aria-label',reload.title);
        const auto = el('input');
        auto.type = 'checkbox';
        auto.setAttribute('aria-label','Auto refresh ' + oid);
        const reading = el('code');
        const entry = {tr,object,type,time,toggle,name,more,reload,auto,reading,data:null};
        entry.symbolic = createCopyButton('symbolic OID',() => entry.path);
        const numeric = createCopyButton('numeric OID ' + oid,() => oid);
        const copy = createCopyButton('value for ' + oid,() => entry.data.Value);
        toggle.onclick = () => act(entry.data.Open ? 'close' : 'open',oid);
        reload.onclick = () => act('refresh',oid);
        more.onclick = () => act('more',oid);
        auto.onchange = () => act('watch',oid);
        object.append(toggle,name,entry.symbolic,numeric,more);
        const pair = el('span',undefined,'copy-value');
        pair.append(reading,copy);
        value.append(pair);
        entry.pair = pair;
        refresh.append(reload);
        watch.append(auto);
        return entry;
    }

    function draw() {
        const frame = view.run?.browser;
        const live = view.run?.status === 'Running';
        const rows = frame?.Rows || [];
        compact.checked = frame?.Compact ?? true;
        compact.disabled = update.disabled = upload.disabled = !live || !frame;
        update.disabled ||= Boolean(frame?.Updating);
        vendors.disabled = update.disabled;
        const filter = search.value.trim().toLowerCase();
        const keep = new Set();
        for (let i = rows.length - 1; i >= 0; i--) {
            const row = rows[i];
            if (keep.has(row.Oid) || ((!types.value || row.Type === types.value) &&
                [row.Label,row.Oid,row.Type,row.Value].join(' ').toLowerCase().includes(filter))) {
                keep.add(row.Oid);
                keep.add(row.Parent);
            }
        }
        const seen = new Set();
        let cursor = body.firstChild;
        for (const row of rows) {
            if (!keep.has(row.Oid) && row.Depth !== 0) continue;
            const oid = row.Oid;
            seen.add(oid);
            if (!entries.has(oid)) entries.set(oid,createRow(oid));
            const item = entries.get(oid);
            item.data = row;
            // Rows arrive parent-first, with any compacted arcs already in Label.
            const path = row.Parent ? entries.get(row.Parent).path + '.' + row.Label : row.Label;
            if (item.path !== path) {
                item.path = path;
                labelCopyButton(item.symbolic,'symbolic OID ' + path);
            }
            if (item.tr !== cursor) body.insertBefore(item.tr,cursor);
            cursor = item.tr.nextSibling;
            item.object.style.paddingLeft = 12 + Math.min(12,row.Depth) * 15 + 'px';
            item.toggle.hidden = Boolean(row.Type);
            item.name.hidden = !row.Type;
            item.toggle.setAttribute('aria-expanded',String(row.Open));
            setText(item.toggle,(row.Open ? '▾ ' : '▸ ') + row.Label);
            setText(item.name,row.Label);
            item.more.hidden = !row.Open || !row.More;
            setText(item.type,row.Type);
            item.pair.hidden = !row.Type;
            setText(item.reading,row.Value);
            setText(item.time,row.Time);
            item.auto.checked = row.Watch;
            item.toggle.disabled = item.auto.disabled = item.reload.disabled = item.more.disabled = !live;
        }
        for (const [oid,item] of entries) {
            if (!seen.has(oid)) { item.tr.remove(); entries.delete(oid); }
        }
        scroll.hidden = !rows.length;
        const status = !frame ? (live ? 'Loading labels…' : 'Select Browse to start at iso.org.dod.internet (1.3.6.1).') :
            (live && frame.Busy ? 'Reading…' : (seen.size - 1) + ' objects') +
            ' · ' + frame.Watches + ' on auto refresh every ' + frame.Interval + 's';
        setText(info,[status,frame?.Message].filter(Boolean).join(' · '));
    }
    view.show = run => {
        if (view.run?.id !== run?.id) {
            vendors.checked = false;
            search.value = '';
            types.length = 1;
            scroll.scrollTop = 0;
        }
        view.run = run;
        const known = new Set(Array.from(types.options,o => o.value));
        for (const row of run?.browser?.Rows || []) {
            if (row.Type && !known.has(row.Type)) {
                known.add(row.Type);
                types.append(new Option(row.Type,row.Type));
            }
        }
        draw();
    };
    return view;
}

function renderSnmpBrowser(box,run,form) {
    if (!snmpViews.has(form)) snmpViews.set(form,createSnmpView());
    const snmpView = snmpViews.get(form);
    if (box.firstChild !== snmpView.panel) box.replaceChildren(snmpView.panel);
    snmpView.show(run);
}
