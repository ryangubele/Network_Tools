'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { JSDOM } = require('jsdom');

const readAsset = name => readFileSync(join(__dirname,'../../web',name),'utf8');
const flush = () => new Promise(resolve => setImmediate(resolve));

const firstReading = '2026-01-01T12:00:00Z';
const nextReading = '2026-01-01T12:00:01Z';

function testDns({find, update, window}) {
    const name = 'example.test';
    const question = (type, data, time) => ({
        Request:type, Name:name, Type:type, Comparison:'Single source',
        Responses:[{
            Resolver:'System', Status:'NOERROR', ReceivedAt:time,
            Answer:[{Name:name, Type:type, Data:data, Ttl:60}],
            Trace:[], Checks:[], Authority:[], Additional:[]
        }]
    });
    const deliver = (time, address) => update({
        Time:time, Name:name, RefreshAt:'2026-01-01T12:01:00Z',
        Queries:[question('A',address,time),question('AAAA','2001:db8::10',time)]
    });
    const aQuestion = () => find('details.dns-question[data-dns-key="A example.test"]');
    const result = () => aQuestion().querySelector('.dns-records tbody td:last-child').textContent;

    deliver(firstReading,'192.0.2.10');
    assert.equal(aQuestion().open,false,'A question starts closed when there are multiple questions');
    assert.equal(result(),'192.0.2.10');
    aQuestion().querySelector('summary').click();
    assert.equal(aQuestion().open,true,'Clicking the summary opens the A question');

    deliver(nextReading,'192.0.2.20');
    assert.equal(aQuestion().open,true,'The A question stays open after refresh');
    assert.equal(result(),'192.0.2.20','The refreshed A record is displayed');
    assert.ok(!find('#results').textContent.includes('192.0.2.10'),'The previous A record disappears');

    // An SOA arrives as structured fields and is shown as labeled values, with the raw record kept beside them.
    const soa = 'ns1.example.test. john\\.doe.example.test. 4294967295 7200 900 1209600 300';
    const soaRecord = {Name:name, Type:'SOA', Class:'IN', Data:soa, Ttl:45, Soa:{
        PrimaryNameServer:'ns1.example.test.', Mailbox:'john\\.doe.example.test.', Contact:'john.doe@example.test',
        Serial:4294967295, Refresh:7200, Retry:900, Expire:1209600, Minimum:300
    }};
    const wire = 'fZCFAwABAAAAAQAB';
    const nxdomain = Object.assign({Request:'A', Name:name, Type:'A', Comparison:'Single source'},{Responses:[{
        Resolver:'System', Server:'192.0.2.1', Transport:'UDP', Status:'NXDOMAIN', Flags:'qr rd ra', ReceivedAt:nextReading,
        Answer:[], Trace:[], Checks:[], Authority:[soaRecord], Additional:[], WireBase64:wire
    }]});
    update({Time:nextReading, Name:name, RefreshAt:'2026-01-01T12:01:00Z', Queries:[nxdomain]});
    const authority = find('details.dns-extra');
    assert.match(authority.querySelector('summary').textContent,/^Authority \(1\)$/);
    const soaFields = () => Object.fromEntries(Array.from(find('.dns-soa').children).reduce((pairs,node,index,all) =>
        node.tagName === 'DT' ? [...pairs,[node.firstChild.textContent,all[index + 1].textContent]] : pairs,[]));
    const fields = soaFields();
    assert.deepEqual(Object.keys(fields),['Primary name server (MNAME)','Contact (RNAME)','Serial','Refresh','Retry','Expire','Minimum (negative TTL)']);
    assert.match(fields['Primary name server (MNAME)'],/^ns1\.example\.test\./);
    assert.match(fields['Contact (RNAME)'],/^john\.doe@example\.test/,'The contact is shown as an email address');
    assert.ok(!fields['Contact (RNAME)'].includes('Raw'),'The contact has no per-field raw sub-line');
    assert.equal(find('.dns-soa-box').querySelectorAll('.dns-record-note').length,0,'No raw text is repeated under the fields');
    const rawRecord = find('details.dns-soa-raw');
    assert.equal(rawRecord.open,false,'The raw SOA record starts folded');
    assert.equal(rawRecord.querySelector('summary').textContent,'Raw SOA record');
    assert.equal(find('.dns-soa').tagName,'DL','The fields are a label/value list');
    assert.equal(find('.dns-soa').querySelectorAll('dt').length,7);
    assert.equal(find('.dns-soa').querySelectorAll('dd').length,7);
    for (const term of find('.dns-soa').querySelectorAll('dt')) {
        assert.equal(term.children.length,2,'Each label is followed by its help bubble');
        assert.ok(term.children[0].classList.contains('dns-soa-label') && term.children[1].classList.contains('help-bubble'));
    }
    const primary = find('.dns-soa dd');
    assert.match(primary.querySelector('.dns-soa-note').textContent,/^Primary only/,'The primary name server is marked as only the primary');
    assert.ok(primary.querySelector('.dns-soa-value wbr'),'A long name can break after a dot');
    assert.equal(primary.querySelector('.dns-soa-value').textContent,'ns1.example.test.','Break hints do not change the shown name');
    assert.equal(find('.dns-soa-box').closest('tr').className,'dns-soa-detail','The fields sit in their own row under the record');
    assert.equal(find('.dns-soa-box').closest('td').colSpan,4,'The fields span the whole table');
    assert.equal(find('.dns-soa-box').closest('tr').previousElementSibling.className,'dns-soa-row','The record row comes right before its fields');
    assert.match(fields.Serial,/^4294967295/,'A serial above 2^31 is shown whole');
    assert.match(fields.Refresh,/^7,200 s · 2 hours/);
    assert.match(fields.Retry,/^900 s · 15 minutes/);
    assert.match(fields.Expire,/^1,209,600 s · 14 days/);
    assert.match(fields['Minimum (negative TTL)'],/^300 s · 5 minutes/);
    assert.equal(find('.dns-soa-raw code').textContent,soa,'The raw SOA text is kept for copying');
    assert.equal(find('.dns-soa-box').closest('tr').previousElementSibling.cells[2].textContent,'SOA','The record row still names the SOA type');
    assert.equal(find('.dns-soa dt .help-trigger').textContent,'?','Each field has a help bubble');

    // The raw view is built only when opened and lists the header and every section as dig prints it.
    const raw = () => find('details.dns-raw');
    assert.equal(raw().open,false,'The raw view starts closed');
    assert.equal(raw().querySelector('pre'),null,'A closed raw view builds nothing');
    const open = details => { details.querySelector('summary').click(); details.dispatchEvent(new window.Event('toggle')); };
    open(raw());
    const text = raw().querySelector('pre').textContent;
    assert.match(text,/;; ->>HEADER<<- status: NXDOMAIN, flags: qr rd ra; ANSWER: 0, AUTHORITY: 1, ADDITIONAL: 0/);
    assert.ok(text.includes(';; AUTHORITY SECTION:\nexample.test\t45\tIN\tSOA\t' + soa),'The SOA appears in presentation format');
    assert.ok(!text.includes('ANSWER SECTION'),'Empty sections are left out');
    assert.equal(raw().querySelector('.dns-raw-wire pre'),null,'The hex dump is not built until it is opened');
    open(raw().querySelector('.dns-raw-wire'));
    assert.ok(raw().querySelector('.dns-raw-wire pre').textContent.startsWith('0000  7d 90 85 03 00 01 00 00 00 01 00 01'),'The hex dump shows the reply bytes');
    update({Time:nextReading, Name:name, RefreshAt:'2026-01-01T12:01:00Z', Queries:[nxdomain]});
    assert.equal(raw().open,true,'The raw view stays open after refresh');
    assert.ok(raw().querySelector('.dns-raw-wire pre'),'The hex dump stays open after refresh');

    // Every NS record is listed in its own row, and the SOA fields come only from the SOA record.
    const ns = host => ({Name:name, Type:'NS', Class:'IN', Data:host, Ttl:300});
    update({Time:nextReading, Name:name, RefreshAt:'2026-01-01T12:01:00Z', Queries:[{
        Request:'NS', Name:name, Type:'NS', Comparison:'Single source',
        Responses:[{Resolver:'System', Status:'NOERROR', ReceivedAt:nextReading, Trace:[], Checks:[], Authority:[], Additional:[],
            Answer:[ns('ns1.example.test.'),ns('ns2.example.test.'),ns('ns3.example.test.'),soaRecord]}]
    }]});
    const rows = Array.from(find('.dns-records tbody').rows).filter(row => !row.classList.contains('dns-soa-detail')).map(row => [row.cells[2].textContent,row.cells[3].textContent]);
    assert.deepEqual(rows.filter(([type]) => type === 'NS').map(([,data]) => data.replace(/\s*$/,'')),
        ['ns1.example.test.','ns2.example.test.','ns3.example.test.'],'All three NS records are listed');
    assert.equal(rows.filter(([type]) => type === 'SOA').length,1);
    assert.match(soaFields()['Primary name server (MNAME)'],/^ns1\.example\.test\./);
    assert.match(soaFields()['Contact (RNAME)'],/^john\.doe@example\.test/);

    testDnsRecordCases({find, update, window});
}

// Renders every reply in tests/fixtures/dns-wire-cases.json, which Pester also feeds through the parser and the
// command, so the page is checked against what the module really reports.
function testDnsRecordCases({find, update, window}) {
    const {cases} = JSON.parse(readFileSync(join(__dirname,'../fixtures/dns-wire-cases.json'),'utf8'));
    const sections = [['answer','Answer'],['authority','Authority'],['additional','Additional']];
    const open = details => { details.querySelector('summary').click(); details.dispatchEvent(new window.Event('toggle')); };
    const tableFor = (name,label) => name === 'answer' ? find('.dns-source > table.dns-records') :
        Array.from(window.document.querySelectorAll('details.dns-extra')).find(d => d.querySelector('summary').textContent.startsWith(label))
            ?.querySelector('table.dns-records');

    for (const testCase of cases) {
        const label = testCase.name + ': ';
        const expected = Object.fromEntries(sections.map(([name]) => [name,testCase.expect[name] || []]));
        update({Time:nextReading, Name:testCase.question.name, RefreshAt:'2026-01-01T12:01:00Z', Queries:[{
            Request:testCase.question.type, Name:testCase.question.name, Type:testCase.question.type, Comparison:'Single source',
            Responses:[{
                Resolver:'System', Server:'192.0.2.1', Transport:'UDP', Status:testCase.status, ReceivedAt:nextReading,
                Flags:['qr',...testCase.flags].join(' '), Trace:[], Checks:[],
                Answer:expected.answer, Authority:expected.authority, Additional:expected.additional
            }]
        }]});

        for (const [name,sectionLabel] of sections) {
            const records = expected[name];
            const table = tableFor(name,sectionLabel);
            const shown = name === 'answer' ? records.filter(r => r.Type !== 'TXT') : records;
            if (!shown.length) {
                assert.equal(table ?? null,null,label + 'No ' + name + ' table is drawn for an empty ' + name + ' section');
                continue;
            }
            assert.ok(table,label + 'The ' + name + ' records are drawn');
            const mailOnly = shown.every(r => r.Type === 'MX');
            const allRows = Array.from(table.tBodies[0].rows);
            const rows = allRows.filter(row => !row.classList.contains('dns-soa-detail'));
            assert.equal(allRows.length - rows.length,shown.filter(r => r.Soa).length,label + 'Each SOA record is followed by a row with its fields');
            assert.equal(rows.length,shown.length,label + 'Every ' + name + ' record has its own row');
            const key = row => mailOnly ? [row.cells[0].textContent,'MX',row.cells[2].textContent,row.cells[3].textContent] :
                [row.cells[0].textContent,row.cells[2].textContent,row.classList.contains('dns-soa-row') ? 'SOA fields' : row.cells[3].textContent];
            const want = shown.map(r => mailOnly ? [r.Name,'MX',String(r.Preference),r.Exchange] :
                [r.Name,r.Type,r.Soa ? 'SOA fields' : (r.Exchange || r.Data) + (r.Preference != null ? 'Priority ' + r.Preference : '')]);
            assert.deepEqual(rows.map(key).sort(),want.sort(),label + 'The ' + name + ' rows show each record\'s own type and data');
            const ns = rows.filter(row => row.cells[2].textContent === 'NS').map(row => row.cells[3].textContent);
            assert.deepEqual(ns.sort(),shown.filter(r => r.Type === 'NS').map(r => r.Data).sort(),label + 'Every NS record in the ' + name + ' section is listed');
        }

        // The NS rows across every section (the table sorts its rows) are exactly the NS records of the reply. The SOA's names never turn into NS rows.
        if (testCase.expect.nameServers) {
            const nsRows = sections.flatMap(([name,sectionLabel]) => {
                const table = tableFor(name,sectionLabel);
                return table ? Array.from(table.tBodies[0].rows).filter(row => row.cells[2] && row.cells[2].textContent === 'NS').map(row => row.cells[3].textContent) : [];
            });
            assert.deepEqual(nsRows.slice().sort(),testCase.expect.nameServers.slice().sort(),label + 'The NS rows are exactly the NS records of the reply');
            const mailboxes = sections.flatMap(([name]) => expected[name].filter(r => r.Type === 'SOA').map(r => r.Soa.Mailbox));
            assert.ok(!nsRows.some(name => mailboxes.includes(name)),label + 'The SOA contact never shows up as a name server');
        }

        // SOA fields come only from the SOA record, whatever else shares the reply.
        const soaRecords = sections.flatMap(([name]) => expected[name].filter(r => r.Type === 'SOA'));
        const soaBoxes = Array.from(window.document.querySelectorAll('.dns-soa-box'));
        assert.equal(soaBoxes.length,soaRecords.length,label + 'Each SOA record gets one set of labeled fields');
        soaRecords.forEach((record,index) => {
            const fields = Object.fromEntries(Array.from(soaBoxes[index].querySelectorAll('dt')).map(term => [term.firstChild.textContent,term.nextElementSibling.textContent]));
            const soa = record.Soa;
            assert.ok(fields['Primary name server (MNAME)'].startsWith(soa.PrimaryNameServer),label + 'MNAME is the SOA primary name server');
            assert.ok(fields['Contact (RNAME)'].startsWith(soa.Contact),label + 'The contact is the SOA mailbox as an address');
            assert.ok(!fields['Contact (RNAME)'].includes('Raw'),label + 'The contact has no per-field raw sub-line');
            assert.equal(soaBoxes[index].querySelector('details.dns-soa-raw').open,false,label + 'The raw SOA record starts folded');
            assert.ok(fields.Serial.startsWith(String(soa.Serial)),label + 'The serial is shown whole');
            for (const [field,value] of [['Refresh',soa.Refresh],['Retry',soa.Retry],['Expire',soa.Expire],['Minimum (negative TTL)',soa.Minimum]]) {
                assert.ok(fields[field].startsWith(value.toLocaleString() + ' s · '),label + field + ' is shown in seconds and as a duration');
            }
            assert.equal(soaBoxes[index].querySelector('.dns-soa-raw code').textContent,record.Data,label + 'The raw SOA text is kept');
        });

        // TXT answers are grouped, so each record's presentation text shows in the TXT panel instead of the table.
        const texts = expected.answer.filter(r => r.Type === 'TXT').map(r => r.Data);
        if (texts.length) {
            const shownTexts = Array.from(window.document.querySelectorAll('.dns-txt-data')).map(node => node.textContent);
            assert.deepEqual(shownTexts.sort(),texts.slice().sort(),label + 'Every TXT record is shown with its strings quoted and escaped');
        }

        // The raw view lists the header and every record in wire order, as dig prints them.
        const raw = find('details.dns-raw');
        assert.equal(raw.open,false,label + 'The raw view starts closed');
        open(raw);
        const text = raw.querySelector('pre').textContent;
        const status = ({NODATA:'NOERROR (no data)',REFERRAL:'NOERROR (referral)'})[testCase.status] || testCase.status;
        assert.ok(text.includes('status: ' + status + ', flags: qr ' + testCase.flags.join(' ') + '; ANSWER: ' + expected.answer.length +
            ', AUTHORITY: ' + expected.authority.length + ', ADDITIONAL: ' + expected.additional.length),label + 'The raw header has the status, flags and counts');
        let cursor = 0;
        for (const [name,sectionLabel] of sections) {
            if (!expected[name].length) {
                assert.ok(!text.includes(';; ' + sectionLabel.toUpperCase() + ' SECTION:'),label + 'An empty section is left out of the raw view');
                continue;
            }
            const lines = expected[name].map(r => [r.Name,r.Ttl,r.Class,r.Type,r.Data].join('\t'));
            const block = ';; ' + sectionLabel.toUpperCase() + ' SECTION:\n' + lines.join('\n');
            const at = text.indexOf(block,cursor);
            assert.ok(at >= 0,label + 'The raw ' + name + ' section lists its records in wire order');
            cursor = at + block.length;
        }
        assert.equal(raw.querySelector('.dns-raw-wire'),null,label + 'Without wire bytes there is no hex section');
    }
}

function testMonitor({find, update, window}) {
    const port = (index, name, inbound, outbound, operStatus = 1) => ({
        Index:index, Name:name, InBps:inbound, OutBps:outbound, OperStatus:operStatus
    });
    const down = port(9,'spare',90000000,1000000,2);
    const deliver = (time, rows) => update({Time:time, Device:'Test switch', PollMs:25, Rows:rows});
    const rows = () => Array.from(find('.monitor-results tbody').rows);
    const values = () => rows().map(row => [0,1,4,5].map(column => row.cells[column].textContent));
    const upOnly = () => find('.monitor-results input[type="checkbox"]');
    const sort = () => find('.monitor-results select');

    deliver(firstReading,[
        down,port(7,'office',1000000,9000000),port(4,'lab',4000000,8000000),port(2,'uplink',2000000,6000000)
    ]);
    assert.deepEqual(rows().map(row => row.cells[0].textContent),['2','4','7','9']);
    upOnly().click();
    sort().value = 'InBps';
    sort().dispatchEvent(new window.Event('change'));
    assert.deepEqual(values(),[
        ['4','lab','4 Mbps','8 Mbps'],
        ['2','uplink','2 Mbps','6 Mbps'],
        ['7','office','1 Mbps','9 Mbps']
    ]);
    const [removed,uplink,office] = rows();

    deliver(nextReading,[port(2,'uplink',3000000,7000000),down,port(7,'office',8000000,5000000)]);
    assert.equal(upOnly().checked,true,'The Up interfaces only filter stays selected');
    assert.equal(sort().value,'InBps','The inbound sort stays selected');
    assert.deepEqual(values(),[
        ['7','office','8 Mbps','5 Mbps'],
        ['2','uplink','3 Mbps','7 Mbps']
    ],'The new values follow their interfaces, with the removed and down ports absent');
    assert.ok(!removed.isConnected,'The removed interface row is detached');
    assert.ok(rows()[0] === office && rows()[1] === uplink,'Rows follow interface indexes when they change order');
}

function testBandwidth({find, update}) {
    const row = (name, kind, status) => ({Peer:name, Kind:kind, Status:status, InBps:2000000, OutBps:1000000});
    const up = row('192.0.2.20','Peer','Up');
    const lost = row('192.0.2.30','Peer','Lost');
    const total = row('Total','Total','Up');
    const deliver = (time, elapsed, rows) => update({
        Time:time, Elapsed:elapsed, Mode:'TCP', Listen:'0.0.0.0:5001', Rows:rows
    });
    const headings = () => Array.from(find('.live-bandwidth').querySelectorAll('article h3'), heading => heading.textContent);
    const upCount = () => find('.live-bandwidth .reading-meta span:last-child').textContent;

    deliver(firstReading,1,[up,total]);
    assert.deepEqual(headings(),[up.Peer],'A single peer is displayed without a redundant Total');
    assert.match(upCount(),/^1\/1 up\b/);

    deliver(nextReading,2,[up,lost,total]);
    assert.deepEqual(headings(),['Total',up.Peer,lost.Peer],'Total appears first with two peers');
    assert.match(upCount(),/^1\/2 up\b/,'Only live peers count as up, excluding Total');
}

async function testDhcp({find, update, startDhcp}) {
    const slot = await startDhcp();
    const packet = (message, time, value, hex) => ({
        Time:time, Direction:'Received', Message:message, Address:'192.0.2.20',
        Options:[{Code:51, Name:'IP Address Lease Time', Value:value, Hex:hex}]
    });
    const offer = packet('DHCPOFFER',firstReading,'3661 s','00 00 0E 4D');
    const ack = packet('DHCPACK',nextReading,'7200 s','00 00 1C 20');
    const entry = message => Array.from(find('.dhcp-packets').querySelectorAll('details'))
        .find(details => details.querySelector('summary strong').textContent === message);
    const summary = message => entry(message).querySelector('summary');

    update([offer],slot);
    assert.equal(entry('DHCPOFFER').open,true,'The offer starts expanded');
    const lease = entry('DHCPOFFER').querySelector('tbody tr');
    assert.deepEqual(Array.from(lease.cells,cell => cell.textContent),['51','IP Address Lease Time','3661 s']);
    assert.match(summary('DHCPOFFER').textContent,/Offered lease 1 hour, 1 minute, 1 second/);
    summary('DHCPOFFER').click();
    assert.equal(entry('DHCPOFFER').open,false,'Clicking the offer summary collapses it');

    update([offer,ack],slot);
    assert.match(summary('DHCPACK').textContent,/Lease 2 hours/);
    assert.equal(entry('DHCPOFFER').open,false,'The collapsed offer stays closed when an acknowledgement arrives');
}

async function testSyslog({find, update, window}) {
    const form = find('#settings');
    const rate = form.elements.MessagesPerSecond;
    assert.equal(rate.value,'100');
    rate.value = '2';
    rate.dispatchEvent(new window.Event('input'));
    assert.match(form.textContent,/120 messages per rolling minute/);
    const bar = find('.syslog-rate');
    assert.equal(bar.closest('[hidden]'),null,'Both meters are visible before Start');
    assert.equal(bar.max,120);
    update({id:'current',rows:[],logCapacity:128*1048576,settings:{MessagesPerSecond:2}});
    assert.equal(bar.closest('[hidden]'),null,'The rate bar stays visible while waiting for the listener');
    assert.equal(bar.max,120);
    const text = '<img src=x onerror=alert(1)>';
    const run = {id:'current',rows:[{Message:text,Hostname:text,Format:'Raw'}],logCapacity:128*1048576,logBytes:64*1048576,
        unsaved:8,listening:{Endpoint:'127.0.0.1:514',Limit:120},rate:{Used:102}};
    update(run);
    assert.equal(find('.syslog-rate'),bar);
    assert.equal(find('.syslog-buffer > .syslog-endpoint:first-child').textContent,'UDP 127.0.0.1:514');
    assert.doesNotMatch(find('#results').textContent,/UDP 127\.0\.0\.1:514/);
    assert.equal(bar.value,102);
    assert.equal(bar.max,120);
    assert.equal(bar.dataset.level,'yellow');
    assert.match(find('.syslog-buffer').textContent,/Rate limit · 85\.0%/);
    assert.doesNotMatch(find('#results').textContent,/per rolling minute|8 unsaved/);
    find('[aria-label="Help for Unsaved buffer"]').click();
    const bubble = find('.syslog-buffer [role="tooltip"]:not([hidden])');
    assert.match(bubble.textContent,/8 unsaved messages/);
    run.unsaved = 9;
    update(run);
    assert.equal(bubble.hidden,false);
    assert.match(bubble.textContent,/9 unsaved messages/);
    find('[aria-label="Help for Rate limit"]').click();
    const rateHelp = find('.syslog-buffer [role="tooltip"]:not([hidden])');
    for (const [used,level] of [[114,'yellow'],[116,'red'],[120,'red'],[101,'green'],[0,'green']]) {
        run.rate.Used = used;
        update(run);
        assert.equal(bar.dataset.level,level);
        assert.equal(rateHelp.hidden,false);
        assert.ok(rateHelp.textContent.includes(used + ' of 120 messages'));
    }
    assert.equal(find('.syslog-log').querySelector('img'),null);
    assert.equal(find('.syslog-log td:nth-child(4)').textContent,text);
    const messages = () => [...find('.syslog-log tbody').rows].map(row => row.cells[3].textContent);
    const rows = [
        {ReceivedUtc:'2026-01-01T00:00:01Z',Hostname:'lab',Severity:'Warning',Priority:12,Message:'Port 10 down'},
        {ReceivedUtc:'2026-01-01T00:00:02Z',Hostname:'lab',Severity:'Critical',Priority:18,Message:'Port 2 down'},
        {ReceivedUtc:'2026-01-01T00:00:03Z',Hostname:'other',Severity:'Alert',Priority:9,Message:'Port 5 up'}
    ];
    update({...run,rows});
    const headers = find('.syslog-log thead').rows[0].cells;
    assert.equal(headers[0].getAttribute('aria-sort'),'descending');
    assert.deepEqual(messages(),['Port 5 up','Port 2 down','Port 10 down']);
    headers[2].querySelector('button').click();
    assert.deepEqual(messages(),['Port 5 up','Port 2 down','Port 10 down']);
    headers[2].querySelector('button').click();
    assert.deepEqual(messages(),['Port 10 down','Port 2 down','Port 5 up']);
    headers[3].querySelector('button').click();
    assert.equal(headers[2].hasAttribute('aria-sort'),false);
    assert.equal(headers[3].getAttribute('aria-sort'),'ascending');
    assert.deepEqual(messages(),['Port 2 down','Port 5 up','Port 10 down']);
    const search = find('.syslog-log input[type=search]');
    const filter = value => {
        search.value = value;
        search.dispatchEvent(new window.Event('input'));
    };
    search.focus();
    filter('LAB down');
    assert.deepEqual(messages(),['Port 2 down','Port 10 down']);
    update({...run,rows:[...rows,{Hostname:'Lab',Message:'Port 4 down'}]});
    assert.equal(window.document.activeElement,search);
    assert.deepEqual(messages(),['Port 2 down','Port 4 down','Port 10 down']);
    filter('<img');
    assert.deepEqual(messages(),[]);
    assert.match(find('#results').textContent,/No messages match/);
    update(run);
    assert.deepEqual(messages(),[text]);
    assert.equal(find('.syslog-log').querySelector('img'),null);
    filter('');
    assert.equal(form.elements.clearLog.disabled,false);
    assert.match(find('.syslog-buffer').textContent,/50\.0%/);
    find('.syslog-buffer input').click();
    assert.match(find('.syslog-buffer').textContent,/64\.0 MiB of 128\.0 MiB/);
    assert.match(find('.syslog-buffer').textContent,/Rate limit · 0 of 120/);
    assert.doesNotMatch(find('#results').textContent,/Large log in memory/);
    run.logBytes = 112 * 1048576;
    update(run);
    assert.match(find('#results').textContent,/Large log in memory/);
    find('.syslog-log .scroll').scrollLeft = 230;
    run.evicted = 12;
    run.rate = {Used:120,Dropped:3};
    update(run);
    assert.match(find('#results').textContent,/12 messages evicted/);
    assert.equal(find('.syslog-log .scroll').scrollLeft,230);
    assert.equal(bar.dataset.level,'red');
    update({...run,status:'Stopped'});
    assert.equal(find('.syslog-endpoint').textContent,'Last bound · UDP 127.0.0.1:514');
    update({...run,id:'restart',listening:null,settings:{MessagesPerSecond:2},rate:null});
    assert.equal(find('.syslog-endpoint').textContent,'');
    assert.equal(find('.syslog-rate'),bar);
    assert.equal(bar.closest('[hidden]'),null);
    assert.equal(bar.max,120);
    assert.equal(bar.value,0);
    update({...run,status:'Stopped'});
    assert.equal(find('#results').querySelector('.syslog-rate'),null);
    assert.match(find('#results').textContent,/3 dropped this run/);
    const download = find('.syslog-log-actions button.syslog-download');
    assert.equal(download.disabled,false);
    let downloaded;
    window.HTMLAnchorElement.prototype.click = function() { downloaded = [this.getAttribute('href'),this.download]; };
    download.click();
    assert.deepEqual(downloaded,['/syslog.log','syslog.log']);
    const dialog = find('#path-chooser');
    dialog.showModal = () => { dialog.open = true; };
    dialog.close = () => { dialog.open = false; };
    let submitted;
    window.fetch = async (url,options) => {
        if (url.startsWith('/tftp/paths?')) return {ok:true,json:async () => ({
            path:'/tmp',entries:[{name:'old.log',directory:false},{name:'data.txt',directory:false}],nextOffset:2
        })};
        if (url.startsWith('/tftp/destination?')) {
            const query = new URL(url,'http://localhost').searchParams;
            assert.equal(query.get('path'),'/tmp');
            return {ok:true,json:async () => ({exists:['old.log','later.log'].includes(query.get('file'))})};
        }
        assert.equal(url,'/tools/syslog/save');
        submitted = JSON.parse(options.body);
        return {ok:true};
    };
    const save = [...form.querySelectorAll('button')].find(button => button.textContent === 'Save log');
    save.click();
    await flush();
    assert.ok(dialog.open);
    assert.match(find('#path-filename').value,/^syslog-.*Z\.log$/);
    assert.equal(find('#path-select').textContent,'Save log');
    assert.equal(find('#path-items li:last-child button').disabled,true);
    find('#path-items button').click();
    await flush();
    assert.equal(find('#path-select').textContent,'Append log');
    const filename = find('#path-filename');
    filename.value = 'later.log';
    filename.dispatchEvent(new window.Event('input'));
    await flush();
    assert.equal(find('#path-select').textContent,'Append log');
    find('#path-select').click();
    await flush();
    assert.deepEqual(submitted,{id:'current',directory:'/tmp',file:'later.log',append:true});
    update({...run,recording:{active:true,path:'/tmp/later.log',saved:1},logBytes:0});
    assert.equal(save.disabled,true);
    assert.match(form.textContent,/Recording to \/tmp\/later.log/);
    assert.equal(download.disabled,true);
}

const rendererTests = {dns:testDns, monitor:testMonitor, bandwidth:testBandwidth, dhcp:testDhcp, syslog:testSyslog};

function testPostQuantum({find, deliver, variant}) {
    const audit = (key, signature, status, extra = {}) => ({Key:key, Signature:signature, Status:status,
        SignatureStatus:status, Reasons:[], Timeline:{Classical:'Acceptable now; deprecated after 2030; disallowed after 2035',
            Unacceptable:'Unacceptable now', PostQuantum:'Quantum-resistant'}[status], ...extra});
    const classical = 'Certificate chain: classical only (deprecated after 2030, disallowed after 2035)';
    const section = () => find('.tls-results > section.tls-pq');
    const verdicts = () => Array.from(section().querySelectorAll('.tls-pq-verdict'),line =>
        [line.querySelector('span').textContent,line.querySelector('.tls-badge').textContent,line.querySelector('.tls-badge').dataset.tone]);
    if (variant === 'file') {
        const weak = {Name:'Weak leaf',Fingerprint:'AA',Source:'File',
            PostQuantum:audit('RSA 1024 bits','sha1RSA','Unacceptable',{Reasons:['RSA key under 2048 bits (1024)','SHA-1 signature']})};
        const summary = 'Certificate chain: already unacceptable (RSA key under 2048 bits (1024), SHA-1 signature on Weak leaf)';
        deliver({File:{Name:'weak.pem',Format:'PEM',Certificates:[weak]},
            PostQuantum:{Summary:[summary],KeyExchange:null,Chain:{Status:'Unacceptable',Summary:summary}}});
        assert.equal(find('.tls-results').lastElementChild,section(),'A file report ends with the readiness section');
        assert.deepEqual(verdicts(),[['Certificate chain','already unacceptable (RSA key under 2048 bits (1024), SHA-1 signature on Weak leaf)','Error']]);
        assert.equal(section().querySelector('.tls-pq-groups'),null,'A file has no key exchange groups');
        const chain = section().querySelector('.tls-pq-chain');
        assert.ok(chain.open,'Unacceptable algorithms open the certificate list');
        assert.equal(chain.querySelector('dd').dataset.tone,'Error');
        assert.match(chain.querySelector('dd').textContent,/Key RSA 1024 bits\nSignature sha1RSA\nUnacceptable now · RSA key under 2048 bits \(1024\) · SHA-1 signature/);
        return;
    }
    const leaf = {Name:'pq.test',Role:'Leaf',Fingerprint:'AA',Source:'Presented',PresentedPosition:[1],PathPosition:1,
        PostQuantum:audit('ECDSA P-256','sha256ECDSA','Classical')};
    const issuer = {Name:'Fixture issuer',Role:'Intermediate',Fingerprint:'BB',Source:'Presented',PresentedPosition:[2],PathPosition:2,
        PostQuantum:audit('RSA 2048 bits','sha256RSA','Classical')};
    const root = {Name:'Fixture root',Role:'Root',Fingerprint:'CC',Source:'Local root',PathPosition:3,
        PostQuantum:audit('RSA 4096 bits','sha1RSA','Classical',{SignatureStatus:'Not relied on (self-signed)'})};
    const extra = {Name:'Unrelated extra',Role:'Extra certificate',Fingerprint:'DD',Source:'Presented',PresentedPosition:[3],
        PostQuantum:audit('RSA 1024 bits','sha1RSA','Unacceptable')};
    const blocked = variant === 'blocked';
    const advice = 'A 1444-byte ClientHello carrying an X25519MLKEM768 key share ended with: Connection reset.';
    const keyExchange = blocked
        ? {Status:'LargeHelloBlocked',Summary:'Hybrid PQ key exchange: supported, but a browser-sized ClientHello got no reply',
            PreferredGroup:null,Advice:[advice],Groups:[{Group:'X25519MLKEM768',Code:'0x11EC',Result:'Supported',Obsolete:false}]}
        : {Status:'Preferred',Summary:'Hybrid PQ key exchange: supported, preferred',PreferredGroup:'X25519MLKEM768',Advice:[],
            Groups:[{Group:'X25519MLKEM768',Code:'0x11EC',Result:'Supported',Obsolete:false},
                {Group:'SecP256r1MLKEM768',Code:'0x11EB',Result:'Not supported',Obsolete:false,Detail:'handshake_failure alert'},
                {Group:'X25519Kyber768Draft00',Code:'0x6399',Result:'Supported',Obsolete:true}]};
    deliver({ComputerName:'pq.test',Port:443,Local:{Endpoint:'pq.test:443',Leaf:leaf,PresentedCount:3,
        Certificates:[leaf,issuer,extra,root],Findings:[]},
        PostQuantum:{Summary:[keyExchange.Summary,classical],KeyExchange:keyExchange,Chain:{Status:'Classical',Summary:classical}}});

    assert.ok(section(),'Expected a post-quantum readiness section');
    assert.ok(find('.tls-results > .tls-views').nextElementSibling === section(),'The readiness section follows the handshake summaries');
    assert.equal(section().querySelector('h3').textContent,'Post-quantum readiness');
    assert.equal(section().querySelector('.tls-findings'),null,'Readiness is reported as plain text, not as findings');
    const help = section().querySelector('.help-bubble');
    assert.equal(help.querySelector('.help-trigger').getAttribute('aria-label'),'Help for Post-quantum readiness');
    assert.match(help.querySelector('.help-text').textContent,/NIST IR 8547/);
    assert.match(help.querySelector('.help-text').textContent,/Public certificate authorities do not issue post-quantum certificates yet/);
    assert.match(help.querySelector('.help-text').textContent,/not something the server operator can change/);
    assert.equal(section().querySelector('.license-help'),null,'Readiness help uses the shared help bubble');
    const chain = section().querySelector('.tls-pq-chain');
    assert.equal(chain.open,false,'A classical chain keeps the certificate list closed');
    assert.deepEqual(Array.from(chain.querySelectorAll('dt'),term => term.textContent),
        ['Leaf · pq.test','Intermediate · Fixture issuer','Root · Fixture root'],'The list follows the trust path and skips extra certificates');
    assert.match(chain.querySelectorAll('dd')[2].textContent,/Signature sha1RSA \(self-signed, not relied on\)/);
    if (blocked) {
        assert.deepEqual(verdicts()[0],['Hybrid PQ key exchange','supported, but a browser-sized ClientHello got no reply','Warning']);
        assert.equal(section().querySelector('.tls-pq-advice').textContent,advice);
        return;
    }
    assert.deepEqual(verdicts(),[
        ['Hybrid PQ key exchange','supported, preferred','Good'],
        ['Certificate chain','classical only (deprecated after 2030, disallowed after 2035)','Neutral']
    ]);
    assert.equal(section().querySelector('.tls-pq-advice'),null);
    const groups = section().querySelector('.tls-pq-groups');
    assert.deepEqual(Array.from(groups.querySelectorAll('dt'),term => term.textContent),
        ['X25519MLKEM768 (0x11EC)','SecP256r1MLKEM768 (0x11EB)','X25519Kyber768Draft00 (0x6399)','Chosen when offered with X25519']);
    assert.deepEqual(Array.from(groups.querySelectorAll('dd'),value => value.textContent),
        ['Supported','Not supported · handshake_failure alert','Supported, obsolete draft','X25519MLKEM768']);
}

async function exerciseUi(fixture, catalogSnapshot) {
    const isRendererTest = fixture === '--renderer';
    const renderer = isRendererTest ? process.argv[3] : undefined;
    if (isRendererTest) assert.ok(Object.hasOwn(rendererTests,renderer),'Unknown renderer test: ' + renderer);
    const initialTool = renderer || (catalogSnapshot ? 'dhcpserver' : fixture === 'startup-capabilities' ? 'tftpclient' : 'bandwidth');
    const {window} = new JSDOM(readAsset('index.html'),{
        url:'http://127.0.0.1/#' + initialTool,
        runScripts:'outside-only'
    });
    try {
        const catalog = JSON.parse(readAsset('tools.json'));
        catalog.syslogLogCapacity = 128 * 1048576;
        catalog.fields.ListenAddress.suggestions = [{value:'192.0.2.8',label:'Test adapter'}];
        catalog.udpBind = {available:true,firstUnprivilegedPort:1024,canElevate:true};
        catalog.dhcpAccess = {available:true,windows:true,xdp:{available:true}};
        catalog.dhcpServerAccess = {available:true};
        catalog.discoveryAccess = {windows:true,raw:true,pktmon:true,npcap:{},automaticAdapter:'Fallback adapter'};
        catalog.fields.InterfaceName.options = ['Fallback adapter','XDP adapter'];
        let finishCapabilities;
        let capabilityRequests = 0;
        const capabilities = new Promise(resolve => { finishCapabilities = resolve; });
        if (fixture === 'startup-capabilities') {
            catalog.dhcpTabLimit = 2;
            catalog.dhcpAccess = {available:false,windows:true,canElevate:true};
            if (catalogSnapshot) {
                catalog.capabilitiesRefreshAfter = Date.now() +
                    {warm:30000,queue:150,expiring:150,'expiring-shutdown':150,'expiring-reconnect':150,
                        'queue-shutdown':-1,stale:-1}[catalogSnapshot];
                if (catalogSnapshot === 'queue' || catalogSnapshot === 'queue-shutdown')
                    catalog.dhcpAccess.xdp = {available:false,canInstall:true,reason:'XDP is not installed.'};
                catalog.tools.find(tool => tool.id === 'dhcpserver').overrides.InterfaceName.options = ['Test adapter'];
            } else {
                catalog.capabilitiesPending = true;
                catalog.fields.InterfaceName.options = [];
            }
            catalog.tools.find(tool => tool.id === 'bandwidth').overrides.UseNpcap.disabled = true;
            const startup = window.document.createElement('script');
            startup.id = 'startup-catalog';
            startup.type = 'application/json';
            startup.textContent = JSON.stringify(catalog);
            window.document.head.append(startup);
        }

        const linux = fixture === 'linux-elevation';
        const launches = [];
        if (linux) {
            catalog.dhcpAccess = {available:false,windows:false,canElevate:true};
            catalog.dhcpServerAccess = {available:false,canElevate:true};
            catalog.discoveryAccess = {windows:false,raw:false,canElevate:true,npcap:{},captureProtocols:['ARP','LLDP','CDP']};
            catalog.tools.find(t => t.id === 'dhcpserver').overrides.InterfaceName.options = ['Test adapter'];
        }
        let events, dhcpSlot, copied, clipboardAvailable = true;
        const prefillAcks = [];
        let closedDhcpSlot, finishDhcpClose;
        const dhcpClose = new Promise(resolve => { finishDhcpClose = resolve; });
        Object.defineProperty(window.navigator,'clipboard',{
            value:{writeText:async value => {
                if (!clipboardAvailable) throw Error('Clipboard denied');
                copied = value;
            }}
        });
        const truncationError = 'Certificate 2 of the bundle starts but has no matching END CERTIFICATE line. ' +
            'The file may have been cut off or copied only partly. Re-export or recopy the full certificate chain.';
        window.TextEncoder = TextEncoder;
        const snmpActions = [];
        const secondSlot = 'b'.repeat(32);
        const tabRequests = [];
        window.fetch = async (path,options) => {
            if (path.startsWith('/tools/snmp/')) {
                tabRequests.push(path);
                if (path === '/tools/snmp/add') return {ok:true,json:async () => ({slot:secondSlot})};
                snmpActions.push(JSON.parse(options.body));
                return {ok:true};
            }
            if (path === '/tools.json?startup=1' && fixture !== 'startup-capabilities') return {ok:true,json:async () => catalog};
            if (path === '/shutdown') return {ok:true};
            if (path === '/tools/discovery-sender/install-xdp')
                return {ok:true,headers:{get:() => 'application/json'},json:async () => ({message:'XDP installed.'})};
            if (path === '/tools.json?details=1') {
                capabilityRequests++;
                return {ok:true,json:() => capabilities};
            }
            if (fixture === 'startup-capabilities') {
                const close = /^\/tools\/dhcpserver\/([^/]+)\/close$/.exec(path);
                if (close) {
                    closedDhcpSlot = close[1];
                    return dhcpClose;
                }
                if (path.startsWith('/agent/prefill/')) {
                    prefillAcks.push({ticket:path.split('/').at(-1),tab:JSON.parse(options.body).tab});
                    return {ok:true};
                }
            }
            if (path === '/host-info?wait=1') {
                if (fixture !== 'result-numbers') return {ok:false,status:503};
                return {ok:true,json:async () => ({
                    Hostname:'Fixture host', CapturedAt:'2026-01-01T00:00:00Z', Interfaces:[],
                    Routes:[{Destination:'192.0.2.0/24',InterfaceIndex:13579,EffectiveMetric:24680}],
                    Dns:{}, Dhcp:[], System:{Disks:[]}
                })};
            }
            if (path === '/certificate-tools/convert') return {ok:false,status:400,text:async () => truncationError};
            if (linux && path === '/tools/validate') return {ok:true,json:async () => ({ok:true})};
            if (linux && path.endsWith('/elevate')) {
                launches.push({path,headers:options.headers,args:JSON.parse(options.body)});
                return {ok:true};
            }
            const start = /^\/tools\/dhcp\/([^/]+)\/start$/.exec(path);
            if (start) {
                dhcpSlot = start[1];
                return {ok:true};
            }
            if (path.startsWith('/tools/discovery-sender/capabilities?')) {
                if (linux) return {ok:true,json:async () => ({adapters:['Test adapter'],automaticAdapter:'Test adapter',canElevate:true,
                    ethernetReason:'Needs CAP_NET_RAW',udpReason:''})};
                const usable = path.includes('XDP+adapter');
                return {ok:true,json:async () => ({
                    adapters:['Fallback adapter','XDP adapter'],automaticAdapter:'Fallback adapter',
                    adapterReason:'',udpReason:'',ethernetReason:usable ? '' : 'XDP unavailable.',
                    npcapAvailable:true,xdp:{usable}
                })};
            }
            throw Error('Unexpected request to ' + path);
        };
        window.EventSource = class {
            constructor() { events = this; }
            close() {}
        };
        window.eval(['host-info.js','discovery.js','snmp.js','certificate-tools.js','certificate-requests.js','app.js'].map(readAsset).join('\n'));
        await flush();
        const find = selector => window.document.querySelector(selector);
        assert.ok(events?.onopen,'The web app did not initialize: ' + find('#problem').textContent);
        if (catalogSnapshot) {
            const hasAdapter = name => Array.from(find('#settings').elements.InterfaceName.options).some(option => option.value === name);
            assert.equal(hasAdapter('Test adapter'),true);
            assert.equal(capabilityRequests,0);
            events.onopen();
            await flush();
            assert.equal(capabilityRequests,['stale','queue-shutdown'].includes(catalogSnapshot) ? 1 : 0);
            if (catalogSnapshot === 'expiring-reconnect') {
                events.onerror?.();
                await new Promise(resolve => setTimeout(resolve,400));
                assert.equal(capabilityRequests,1,'A snapshot that expired during a reconnect was not refreshed.');
            }
            if (catalogSnapshot === 'queue-shutdown') {
                window.history.replaceState(null,'','#dhcp');
                window.dispatchEvent(new window.Event('hashchange'));
                await flush();
                find('#dhcp-access-hint a').onclick(new window.Event('click',{cancelable:true}));
                await flush(); await flush();
                window.confirm = () => true;
                await find('#shutdown').onclick();
                finishCapabilities({adapters:['New adapter'],serverAdapters:['New adapter'],
                    automaticAdapter:'New adapter',npcap:{available:true},listenAddresses:[],xdp:{available:true}});
                await new Promise(resolve => setTimeout(resolve,50));
                assert.equal(capabilityRequests,1,'A queued capability refresh started after the server was shut down.');
            }
            if (catalogSnapshot === 'expiring-shutdown') {
                window.confirm = () => true;
                await find('#shutdown').onclick();
                await new Promise(resolve => setTimeout(resolve,400));
                assert.equal(capabilityRequests,0,'The snapshot refresh ran after the server was shut down.');
            }
            if (catalogSnapshot === 'queue') {
                // Installing XDP starts a fresh refresh; the snapshot expiry must share it, not start another.
                const navigateTo = async id => {
                    window.history.replaceState(null,'','#' + id);
                    window.dispatchEvent(new window.Event('hashchange'));
                    await flush();
                };
                await navigateTo('dhcp');
                const install = find('#dhcp-access-hint a');
                assert.equal(install?.textContent,'Install XDP');
                install.onclick(new window.Event('click',{cancelable:true}));
                await flush(); await flush();
                assert.equal(capabilityRequests,1);
                await new Promise(resolve => setTimeout(resolve,400));
                assert.equal(capabilityRequests,1,'The snapshot expiry started a second capability request.');
                finishCapabilities({adapters:['New adapter'],serverAdapters:['New adapter'],
                    automaticAdapter:'New adapter',npcap:{available:true},listenAddresses:[],xdp:{available:true,installed:true}});
                await new Promise(resolve => setTimeout(resolve,50));
                assert.equal(capabilityRequests,1);
            }
            if (catalogSnapshot === 'expiring') {
                await new Promise(resolve => setTimeout(resolve,400));
                assert.equal(capabilityRequests,1,'An open page did not refresh its expired capability snapshot.');
            }
            if (catalogSnapshot === 'stale') {
                assert.equal(hasAdapter('Test adapter'),true);
                finishCapabilities({adapters:['New adapter'],serverAdapters:['New adapter'],
                    automaticAdapter:'New adapter',npcap:{available:true},listenAddresses:[],xdp:{available:true}});
                await flush();
                assert.equal(hasAdapter('New adapter'),true);
            }
            return;
        }
        if (fixture === 'startup-capabilities') {
            assert.ok(find('#nav a[href="#bandwidth"]'));
            assert.ok(find('#settings').elements.TftpRemoteFile);
            assert.equal(capabilityRequests,0);
        }
        events.onopen();

        const navigate = async id => {
            window.history.replaceState(null,'','#' + id);
            window.dispatchEvent(new window.Event('hashchange'));
            await flush();
        };
        if (fixture === 'startup-capabilities') {
            assert.ok(find('#settings').elements.TftpRemoteFile);
            await navigate('bandwidth');
            const form = find('#settings');
            assert.equal(capabilityRequests,1);
            assert.equal(form.elements.UseNpcap.disabled,true);
            form.elements.Peer.value = '192.0.2.1';

            await navigate('dhcpserver');
            const prefill = (ticket,dhcpSlotsAvailable = 0) => events.onmessage({data:JSON.stringify({
                monitors:[],dnsTabs:[],runs:[],dhcpSlotsAvailable,
                agent:{prefills:[{ticket,tool:'dhcpserver',values:{InterfaceName:'Test adapter'}}]}
            })});
            prefill('older-ticket');
            prefill('current-ticket');
            const closedForm = find('#settings');
            find('#tool-tabs .tab-close').click();
            await flush();
            assert.ok(closedDhcpSlot);
            assert.equal(find('#settings'),closedForm);
            assert.deepEqual(prefillAcks,[]);

            await navigate('dhcp');
            const access = find('#dhcp-access-hint');
            assert.equal(find('#dhcp-access').hidden,false);
            assert.equal(access.querySelector('a'),null);
            finishCapabilities({adapters:['Test adapter'],serverAdapters:['Test adapter'],
                automaticAdapter:'Test adapter',npcap:{available:true},listenAddresses:[],
                xdp:{available:false,canInstall:true,reason:'XDP is not installed.'}});
            await flush();
            assert.match(access.textContent,/XDP is not installed/);
            assert.equal(access.querySelector('a').textContent,'Install XDP');
            assert.deepEqual(prefillAcks,[]);
            prefill('current-ticket',1);
            await flush();
            assert.deepEqual(prefillAcks,[]);
            assert.equal(closedForm.dataset.agentTicket,undefined);

            finishDhcpClose({ok:true});
            await flush();
            assert.equal(prefillAcks.length,1);
            assert.equal(prefillAcks[0].ticket,'current-ticket');
            assert.notEqual(prefillAcks[0].tab,closedDhcpSlot);
            assert.equal(closedForm.dataset.agentTicket,undefined);

            await navigate('dhcpserver');
            const replacement = find('#settings');
            assert.notEqual(replacement,closedForm);
            assert.equal(replacement.elements.InterfaceName.value,'Test adapter');
            assert.equal(find('#tool-tabs').querySelectorAll('.tab-close').length,1);
            assert.equal(replacement.dataset.agentTicket,'current-ticket');

            await navigate('bandwidth');
            assert.equal(find('#settings'),form);
            assert.equal(form.elements.Peer.value,'192.0.2.1');
            assert.equal(form.elements.UseNpcap.disabled,false);
            return;
        }

        if (renderer) {
            const payload = {dns:'dns', monitor:'monitor', bandwidth:'live', dhcp:'rows'}[renderer];
            const update = (reading, slot = renderer) => events.onmessage({data:JSON.stringify({
                monitors:renderer === 'monitor' ? [slot] : [],
                dnsTabs:renderer === 'dns' ? [slot] : [],
                runs:[{tool:renderer, slot, status:'Running', omitted:0, ...(payload ? {[payload]:reading} : reading)}]
            })});
            const startDhcp = async () => {
                find('#settings button[type="submit"]').click();
                await flush();
                assert.ok(dhcpSlot,'The DHCP form did not start a client: ' + find('#problem').textContent);
                return dhcpSlot;
            };
            await rendererTests[renderer]({find, update, startDhcp, window});
            return;
        }

        if (linux) {
            for (const id of ['dhcp','dhcpserver','discovery','discovery-sender']) {
                await navigate(id);
                const form = find('#settings');
                const elevate = form.elements.LinuxElevate;
                const start = form.querySelector('.actions button');
                const picker = form.querySelector('.protocol-picker');
                if (picker) {
                    assert.equal(start.disabled,false,'Automatic still offers UDP');
                    assert.equal(elevate.hidden,false);
                    picker.querySelector('input[value=""]').click();
                    picker.querySelector('input[value="MNDP"]').click();
                    assert.equal(elevate.hidden,true);
                    assert.equal(start.disabled,false);
                    picker.querySelector('input[value="MNDP"]').click();
                    if (id === 'discovery') {
                        const ptp = picker.querySelector('input[value="PTP"]');
                        ptp.click();
                        assert.equal(elevate.hidden,false,'PTP can use Ethernet capture');
                        assert.equal(start.disabled,false,'PTP can also use UDP');
                        ptp.click();
                    }
                    picker.querySelector(id === 'discovery' ? 'input[value="OSPF"]' : 'input[value="LLDP"]').click();
                } else {
                    assert.equal(find('#dhcp-access').hidden,true);
                    if (id === 'dhcpserver') {
                        form.elements.InterfaceName.value = 'Test adapter';
                        form.elements.PoolStart.value = '192.0.2.100';
                        form.elements.PoolEnd.value = '192.0.2.110';
                        form.elements.PoolEnd.dispatchEvent(new window.Event('input',{bubbles:true}));
                        assert.equal(elevate.disabled,true,'Wait for address validation');
                        for (let i = 0; elevate.disabled && i < 40; i++) await new Promise(resolve => setTimeout(resolve,25));
                    }
                }
                assert.equal(start.disabled,true,id);
                assert.equal(elevate.hidden,false,id);
                assert.equal(elevate.disabled,false,id);
                elevate.click();
                await flush();
                const launch = launches.pop();
                assert.ok(launch,id + ' did not start: ' + find('#problem').textContent);
                if (picker) {
                    assert.equal(launch.path,'/tools/' + id + '/elevate');
                    assert.deepEqual(launch.args.Protocol,[id === 'discovery' ? 'OSPF' : 'LLDP']);
                } else {
                    assert.match(launch.path,new RegExp('^/tools/' + id + '/[a-f0-9]{32}/elevate$'));
                    assert.match(launch.headers['X-Network-Tools-Owner'],/^[a-f0-9]{32}$/);
                    if (id === 'dhcpserver') assert.equal(launch.args.PoolEnd,'192.0.2.110');
                    const slot = launch.path.split('/')[3];
                    const update = elevatedBind => events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[
                        {id:slot,tool:id,slot,status:'Running',rows:[],elevatedBind}
                    ]})});
                    update(true);
                    assert.equal(find('#state').textContent,'Waiting for approval');
                    assert.equal(elevate.hidden,true);
                    update(false);
                    assert.equal(find('#state').textContent,'Running');
                }
            }
            // NTP server shares the UDP-bind approval path with TFTP and SNMP.
            await navigate('ntpserver');
            events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],ntpServers:['ntpserver'],runs:[]})});
            const ntp = find('#settings');
            catalog.udpBind.available = false;
            ntp.elements.ListenAddress.value = '127.0.0.2';
            ntp.elements.Port.value = '123';
            ntp.elements.Port.dispatchEvent(new window.Event('input'));
            assert.equal(ntp.elements.LinuxElevate.hidden,false,'ntpserver offers approval for a protected port');
            assert.equal(find('#state').textContent,'Locked');
            ntp.requestSubmit(ntp.elements.LinuxElevate);
            await flush();
            const ntpLaunch = launches.pop();
            assert.ok(ntpLaunch,'ntpserver did not start: ' + find('#problem').textContent);
            assert.match(ntpLaunch.path,/^\/tools\/ntpserver(\/[a-f0-9]{32})?\/elevate$/);
            await navigate('syslog');
            const syslog = find('#settings');
            const port = syslog.elements.Port;
            assert.equal(port.value,'514');
            for (const value of ['0','1024','5514','514','']) {
                port.value = value;
                port.dispatchEvent(new window.Event('input'));
                assert.equal(syslog.elements.LinuxElevate.hidden,Number(value || 514) >= 1024 || value === '0');
            }
            syslog.requestSubmit(syslog.elements.LinuxElevate);
            await flush();
            assert.equal(launches.pop().path,'/tools/syslog/elevate');
            events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[
                {id:'restart',tool:'syslog',slot:'syslog',status:'Running',rows:[{Message:'previous'}],elevatedBind:true}
            ]})});
            assert.equal(find('#state').textContent,'Waiting for approval');
            catalog.udpBind.available = true;
            return;
        }
        if (fixture === 'result-numbers') {
            const cells = (selector, columns) => {
                const row = find(selector);
                return columns.map(index => row.cells[index].textContent);
            };
            const renderRow = async (id, row, columns) => {
                await navigate(id);
                events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[
                    {id:'a'.repeat(32),slot:id,tool:id,status:'Completed',omitted:0,rows:[row]}
                ]})});
                return cells('#results tbody tr',columns);
            };
            assert.deepEqual({
                tcp:await renderRow('tcp',{Port:13579,Reachable:true,LatencyMs:1234.5},[0,2]),
                stimulus:await renderRow('stimulus',{LocalPort:13579,Port:24680,Count:12345},[1,3,4]),
                sockets:await renderRow('sockets',{LocalPort:13579,RemotePort:24680,ProcessId:12345},[3,5,7]),
                interfaces:await renderRow('interfaces',{Index:13579,SpeedMbps:10000},[0,4]),
                route:cells('#host-details tbody tr',[2,3])
            },{
                tcp:['13579',(1234.5).toLocaleString()],
                stimulus:['13579','24680',(12345).toLocaleString()],
                sockets:['13579','24680','12345'],
                interfaces:['13579',(10000).toLocaleString()],
                route:['13579',(24680).toLocaleString()]
            });
            return;
        }
        const tlsCase = fixture;
        if (tlsCase?.startsWith('post-quantum')) {
            await navigate('tls');
            const deliver = report => events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[
                {id:'c'.repeat(32),slot:'tls',tool:'tls',status:'Completed',tls:report}
            ]})});
            testPostQuantum({find,deliver,variant:tlsCase.slice('post-quantum-'.length)});
            return;
        }
        if (['external','leaf','bundles'].includes(tlsCase)) {
            await navigate('tls');
            if (tlsCase === 'csr') {
                const inspector = find('#settings');
                inspector.elements.TlsSource.value = 'Pasted text';
                inspector.elements.TlsSource.dispatchEvent(new window.Event('change',{bubbles:true}));
                assert.ok(inspector.elements.CertificateText.required && inspector.elements.CertificateData.disabled);
                const request = {Subject:'CN=test.example',KeyAlgorithm:'ECDSA',KeySize:256,Curve:'P-256',
                    SignatureAlgorithm:'ECDSA with SHA256',SignatureValid:true,Pem:'-----BEGIN CERTIFICATE REQUEST-----',
                    Extensions:[{Name:'Subject Alternative Name',Oid:'2.5.29.17',Critical:true,Value:'dns: test.example'}]};
                events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[{
                    id:'a'.repeat(32),slot:'tls',tool:'tls',status:'Completed',tls:{File:{Name:'Pasted text',Format:'PEM (PKCS#10)',Request:request}}
                }]})});
                const report = find('.tls-results');
                assert.match(report.textContent,/Self-signature verified/);
                assert.match(report.textContent,/CN=test\.example/);
                assert.match(report.textContent,/ECDSA.*256 bits.*P-256/);
                assert.match(report.textContent,/Subject Alternative Name.*Critical.*dns: test\.example/);
                assert.match(report.querySelector('pre').textContent,/BEGIN CERTIFICATE REQUEST/);
                return;
            }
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
        // A reloaded client gets the listener settings without the community or OID draft.
        const serverEvent = (status,settings) => events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[
            {id:'b'.repeat(32),tool:'snmpserver',slot:'snmpserver',status,rows:[],files:[],settings}
        ]})});
        const remote = {Mode:'Custom',AllowWrite:true,AllowFaults:true,Version:'1/2c',ListenAddress:'192.0.2.8',Port:1161};
        serverEvent('Running',remote);
        for (const tool of catalog.tools) {
            await navigate(tool.id);
            assert.equal(find('#tool-hint, .tool-hint'),null,tool.id);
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
        assert.ok(source.getAttribute('aria-describedby').split(' ').includes(converterStatus.id));
        assert.equal(converterStatus.previousElementSibling.querySelector('input').id,'certificate-chain');
        find('#certificate-show-csr').click();
        assert.equal(find('#certificate-csr').hidden,false);
        assert.equal(find('#certificate-converter').hidden,true);

        await navigate('tls');
        const inspectorForm = find('#settings');
        const external = inspectorForm.elements.External;
        const externalOption = external.closest('.switch-option');
        const trigger = externalOption.querySelector('.help-trigger');
        const note = window.document.getElementById(trigger.getAttribute('aria-describedby'));
        assert.equal(trigger.type,'button');
        assert.equal(trigger.closest('label'),null);
        assert.equal(trigger.getAttribute('aria-label'),'Help for Compare with an external handshake');
        assert.equal(external.getAttribute('aria-describedby'),note.id);
        assert.equal(note.getAttribute('role'),'tooltip');
        assert.match(note.textContent,/Domainee/);
        assert.equal(externalOption.querySelector('.field-hint'),null);
        assert.equal(note.hidden,true);
        const bubble = trigger.parentElement;
        bubble.dispatchEvent(new window.Event('pointerenter'));
        assert.equal(note.hidden,true);
        trigger.focus();
        assert.equal(note.hidden,true);
        trigger.click();
        assert.equal(note.hidden,false);
        trigger.dispatchEvent(new window.KeyboardEvent('keydown',{key:'Escape',bubbles:true}));
        assert.equal(note.hidden,true);
        assert.equal(window.document.activeElement,trigger);
        Object.defineProperties(window.document.documentElement,{
            clientWidth:{value:320},
            clientHeight:{value:500}
        });
        Object.defineProperties(note,{offsetWidth:{value:205},offsetHeight:{value:90}});
        trigger.getBoundingClientRect = () => ({left:289,top:457,bottom:481});
        trigger.click();
        assert.equal(note.hidden,false);
        assert.equal(trigger.getAttribute('aria-expanded'),'true');
        assert.equal(note.style.left,'107px');
        assert.equal(note.style.top,'367px');
        trigger.click();
        assert.equal(note.hidden,true);
        assert.equal(external.checked,false);
        trigger.click();
        inspectorForm.dispatchEvent(new window.Event('pointerdown',{bubbles:true}));
        assert.equal(note.hidden,true);
        trigger.click();
        inspectorForm.elements.TlsSource.value = 'Local file';
        inspectorForm.elements.TlsSource.dispatchEvent(new window.Event('change',{bubbles:true}));
        const fileInput = inspectorForm.elements.CertificateData;
        assert.equal(externalOption.hidden,true);
        assert.equal(note.hidden,true);
        assert.match(fileInput.closest('.field').querySelector('.help-text').textContent,/2 MiB/);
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
        assert.match(find('.zone-bar .help-text').textContent,/\$ORIGIN.*SOA/);
        await navigate('bandwidth');
        const bandwidth = find('#settings');
        const bandwidthOption = bandwidth.querySelector('.npcap-option');
        const bandwidthHelp = bandwidthOption.querySelector('details');
        bandwidthHelp.open = true;
        bandwidth.elements.Interop.value = 'iperf3';
        bandwidth.elements.Interop.dispatchEvent(new window.Event('change',{bubbles:true}));
        assert.ok(bandwidthOption.hidden);
        assert.equal(bandwidthHelp.open,false);
        assert.match(bandwidth.elements.InteropArgs.closest('.field').querySelector('.help-text').textContent,/Add -R/);
        bandwidth.elements.Interop.value = 'btest';
        bandwidth.elements.Interop.dispatchEvent(new window.Event('change',{bubbles:true}));
        assert.match(bandwidth.elements.InteropArgs.closest('.field').querySelector('.help-text').textContent,/Use -t to transmit/);

        const publishDhcpCapacity = dhcpSlotsAvailable => events.onmessage({data:JSON.stringify({
            monitors:['monitor'],dnsTabs:['dns'],runs:[],dhcpSlotsAvailable
        })});
        for (const id of ['dhcp','dhcpserver']) {
            await navigate(id);
            const capacity = find('#settings [data-dhcp-capacity]');
            assert.equal(capacity.hidden,true,id);
            publishDhcpCapacity(0);
            assert.equal(capacity.hidden,false,id);
            assert.match(capacity.textContent,/Close a DHCP tab/);
            assert.equal(find('#settings .actions button[type=submit]').disabled,true,id);
            publishDhcpCapacity(1);
            assert.equal(capacity.hidden,true,id);
        }

        for (const id of ['dhcp','discovery','discovery-sender']) {
            await navigate(id);
            const form = find('#settings');
            const options = form.querySelectorAll('.npcap-option');
            assert.equal(options.length,1,id);
            assert.equal(form.querySelectorAll('.license-help').length,1,id);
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

        await navigate('snmp');
        const snmpForm = find('#settings');
        snmpForm.elements.Version.value = '3';
        snmpForm.elements.Version.dispatchEvent(new window.Event('change',{bubbles:true}));
        assert.equal(snmpForm.elements.Community.disabled,true);
        assert.equal(snmpForm.elements.UserName.required,true);
        assert.equal(snmpForm.elements.UserName.closest('details').open,true);
        snmpForm.elements.Version.value = '2c';
        snmpForm.elements.Version.dispatchEvent(new window.Event('change',{bubbles:true}));
        assert.equal(snmpForm.elements.Community.disabled,false);
        assert.equal(snmpForm.elements.AuthPassword.disabled,true);
        const oid = '1.3.6.1.2.1.1.5.0';
        const snapshot = {id:'session',slot:'snmp',tool:'snmp',status:'Running',browser:{Compact:true,Interval:5,Watches:0,Rows:[
            {Oid:'1.3.6.1',Depth:0,Label:'iso.org.dod.internet',Open:true},
            {Oid:'1.3.6.1.2.1.1',Depth:1,Parent:'1.3.6.1',Label:'mgmt.mib-2.system',Open:true},
            {Oid:oid,Depth:2,Parent:'1.3.6.1.2.1.1',Label:'sysName.0',Type:'OctetString',Value:'<router>'},
            {Oid:'1.3.6.1.2.1.1.3.0',Depth:2,Parent:'1.3.6.1.2.1.1',Label:'sysUpTime.0',Type:'TimeTicks',Value:'123'}
        ]}};
        events.onmessage({data:JSON.stringify({monitors:['monitor'],dnsTabs:['dns'],runs:[snapshot]})});
        const symbolicOid = 'iso.org.dod.internet.mgmt.mib-2.system.sysName.0';
        const object = find('.snmp-browser tbody').rows[2].cells[0];
        assert.ok(!object.textContent.includes(oid));
        const [symbolic,numeric] = object.querySelectorAll('.copy-button');
        assert.equal(symbolic.title,'Copy symbolic OID ' + symbolicOid);
        assert.equal(numeric.title,'Copy numeric OID ' + oid);
        symbolic.click();
        await flush();
        assert.equal(copied,symbolicOid);
        numeric.click();
        await flush();
        assert.equal(copied,oid);
        find('[aria-label="Copy value for ' + oid + '"]').click();
        await flush();
        assert.equal(copied,'<router>');
        assert.equal(find('.snmp-browser router'),null);
        const type = find('.snmp-browser select');
        type.value = 'TimeTicks';
        type.dispatchEvent(new window.Event('change'));
        assert.equal(find('.snmp-browser tbody').rows.length,3);
        assert.ok(!find('.snmp-browser tbody').textContent.includes('sysName'));
        const vendors = find('.snmp-mibs input[type=checkbox]');
        assert.equal(vendors.checked,false);
        assert.equal(vendors.labels[0].textContent.trim(),'Include LibreNMS vendor MIBs');
        const vendorHelp = find('.snmp-mibs .license-help');
        const vendorSummary = vendorHelp.querySelector('summary');
        assert.equal(vendorHelp.open,false);
        vendorSummary.click();
        assert.equal(vendorHelp.open,true);
        assert.match(vendorHelp.textContent,/4,700\+.*400 MiB/);
        assert.match(vendorHelp.textContent,/responsible for reviewing and complying/);
        vendorSummary.dispatchEvent(new window.KeyboardEvent('keydown',{key:'Escape',bubbles:true}));
        assert.equal(vendorHelp.open,false);
        assert.equal(vendors.checked,false);
        find('.snmp-mibs button').click();
        assert.equal(snmpActions.at(-1).vendors,false);
        vendors.click();
        find('.snmp-mibs button').click();
        assert.equal(snmpActions.at(-1).vendors,true);
        assert.equal(vendors.checked,false);
        find('.snmp-browser tbody .snmp-refresh').click();
        assert.deepEqual(snmpActions.at(-1),{id:'session',kind:'refresh',oid:'1.3.6.1'});
        find('.snmp-browser tbody input[type=checkbox]').click();
        assert.deepEqual(snmpActions.at(-1),{id:'session',kind:'watch',oid:'1.3.6.1'});
        const showPins = (value,ReadError) => events.onmessage({data:JSON.stringify({
            monitors:['monitor'],snmpTabs:['snmp'],dnsTabs:['dns'],runs:[{...snapshot,browser:{
                ...snapshot.browser,Rows:[{...snapshot.browser.Rows[0],Open:false}],Watches:2,
                Pins:[{...snapshot.browser.Rows[2],Path:symbolicOid,Value:value,ReadError,Time:'12:00:01'},
                    {Oid:'1.3.6.1.4',Label:'private',Path:'iso.org.dod.internet.private'}]
            }}]
        })});
        showPins('router-a','Read timed out');
        const pins = find('.snmp-pins');
        const pinTime = pins.querySelector('time');
        assert.equal(pinTime.title,'Read timed out');
        assert.equal(pinTime.textContent,'⚠ 12:00:01');
        assert.equal(pins.hidden,false);
        assert.equal(pins.querySelectorAll('li').length,2);
        assert.ok(pins.textContent.includes('sysName.0'));
        assert.ok(pins.textContent.includes('router-a'));
        assert.equal(find('.snmp-browser tbody').rows.length,1);
        assert.equal(find('.snmp-browser').lastElementChild,find('.snmp-mibs'));
        const pin = pins.querySelector('li');
        assert.equal(pin.lastElementChild,pin.querySelector('input[type=checkbox]'));
        const [pinSymbolic,pinNumeric,pinValue] = pin.querySelectorAll('.copy-button');
        assert.equal(pinSymbolic.title,'Copy symbolic OID ' + symbolicOid);
        assert.equal(pinNumeric.title,'Copy numeric OID ' + oid);
        const beforeCopy = snmpActions.length;
        pinSymbolic.click();
        await flush();
        assert.equal(copied,symbolicOid);
        pinNumeric.click();
        await flush();
        assert.equal(copied,oid);
        assert.equal(snmpActions.length,beforeCopy);
        assert.equal(pins.querySelector('li:last-child .copy-button').title,'Copy symbolic OID iso.org.dod.internet.private');
        showPins('router-b');
        pinValue.click();
        await flush();
        assert.equal(copied,'router-b');
        assert.equal(pinTime.title,'');
        assert.equal(pinTime.textContent,'12:00:01');
        assert.equal(pinTime.hasAttribute('aria-label'),false);
        assert.ok(pins.textContent.includes('router-b'));
        pins.querySelector('input').click();
        assert.deepEqual(snmpActions.at(-1),{id:'session',kind:'unwatch',oid});
        pins.querySelector('button').click();
        assert.deepEqual(snmpActions.at(-1),{id:'session',kind:'clear-watches',oid:'1.3.6.1'});
        find('#tool-tabs .tab-add').click();
        await flush();
        assert.equal(tabRequests.at(-1),'/tools/snmp/add');
        const second = {...snapshot,id:'second',slot:secondSlot,settings:{ComputerName:'router2'}};
        const emitTabs = (snmpTabs,runs) => events.onmessage({data:JSON.stringify({
            monitors:['monitor'],dnsTabs:['dns'],snmpTabs,runs
        })});
        emitTabs(['snmp',secondSlot],[second]);
        assert.equal(find('.snmp-pins').hidden,true);
        assert.equal(find('.snmp-browser select').value,'');
        assert.equal(find('#tool-tabs [aria-pressed="true"]').textContent,'router2');
        find('.snmp-browser tbody .snmp-refresh').click();
        assert.equal(tabRequests.at(-1),'/tools/snmp/' + secondSlot + '/browse');
        assert.equal(snmpActions.at(-1).id,'second');
        find('#tool-tabs .tool-tab button').click();
        assert.equal(find('.snmp-pins').hidden,false);
        assert.equal(find('.snmp-browser select').value,'TimeTicks');
        find('[aria-label="Close router2"]').click();
        await flush();
        assert.equal(tabRequests.at(-1),'/tools/snmp/' + secondSlot + '/close');
        emitTabs(['snmp'],[]);
        assert.equal(find('.snmp-browser select').value,'TimeTicks');
        await navigate('monitor');
        assert.equal(find('input[name=Community]').closest('.field').querySelector('.copy-button'),null);
        await navigate('snmpserver');
        const snmp = find('#settings');
        const originalFetch = window.fetch;
        const integerWarning = 'Integer needs a whole number from -2147483648 to 2147483647.';
        const faults = snmp.elements.AllowFaults, start = snmp.querySelector('.actions > button');
        const validations = [], confirmations = [], cancelled = [];
        let busy = 0, pending, submitted, disconnected = false, route = '/tools/snmpserver/start';
        window.fetch = async (path,options) => {
            if (path === '/tools/validate') {
                const editor = options.headers['X-Network-Tools-Validation'];
                if (options.method === 'DELETE') {
                    cancelled.push(editor);
                    return {ok:true};
                }
                const request = JSON.parse(options.body);
                validations.push(request);
                if (disconnected) return {ok:false,status:409};
                if (busy > 0) {
                    busy--;
                    return {ok:false,status:429};
                }
                if (pending) {
                    pending.editor = editor;
                    pending.signal = options.signal;
                    return new Promise(resolve => { pending.resolve = resolve; });
                }
                const payload = JSON.parse(request.value);
                const records = request.kind === 'snmp-record' ? [payload] : payload;
                const seen = new Set();
                const issues = records.flatMap(({Oid,Type,Value,Hex},i) => {
                    if (Oid === 'invalid') return [{record:i+1,field:'Oid',message:'Invalid OID.'}];
                    const oid = Oid.replace(/^\./,'').split('.').map(Number).join('.');
                    if (seen.has(oid)) return [{record:i+1,field:'Oid',message:'Duplicate OID ' + oid + '.'}];
                    seen.add(oid);
                    if (Hex === 'xz') return [{record:i+1,field:'Hex',message:'Enter pairs of hex digits in Hex, and remove Value.'}];
                    if (Type === 'Integer' && Value === 'lab-switch') {
                        return [{record:i+1,field:'Value',message:integerWarning,advisory:true}];
                    }
                    return [];
                });
                if (request.kind === 'snmp-records') {
                    assert.match(options.headers['X-Network-Tools-Validation'],/^[0-9a-f]{32}$/);
                }
                const blocking = issues.find(issue => !issue.advisory);
                const shown = issues.slice(0,50);
                if (blocking && !shown.includes(blocking)) shown[49] = blocking;
                return {ok:true,json:async () => ({
                    ok:!issues.length,issues:shown,total:issues.length,blocking:Boolean(blocking)
                })};
            }
            if (path.startsWith('/agent/prefill/')) {
                confirmations.push({path,...JSON.parse(options.body)});
                return {ok:true};
            }
            assert.equal(path,route);
            submitted = JSON.parse(options.body);
            return {ok:true};
        };
        assert.equal(snmp.elements.ListenAddress.value,remote.ListenAddress);
        assert.ok(snmp.elements.AllowWrite.checked && snmp.elements.AllowWrite.disabled);
        assert.ok(faults.checked && faults.disabled);
        assert.equal(find('.snmp-value-warning').hidden,false);
        serverEvent('Stopped',remote);
        snmp.requestSubmit();
        await flush();
        assert.deepEqual(submitted,{ListenAddress:'127.0.0.1',Mode:'Host',Version:'1/2c'});
        assert.equal(snmp.elements.Port.placeholder,'161');
        const chooser = find('.snmp-address select');
        assert.match(chooser.textContent,/192\.0\.2\.8.*Test adapter/);
        chooser.value = '192.0.2.8';
        chooser.dispatchEvent(new window.Event('change'));
        assert.equal(snmp.elements.ListenAddress.value,'192.0.2.8');
        snmp.elements.ListenAddress.value = '127.0.0.2';
        catalog.udpBind.available = false;
        const portInput = () => snmp.elements.Port.dispatchEvent(new window.Event('input'));
        portInput();
        assert.equal(find('#state').textContent,'Locked');
        assert.equal(snmp.elements.LinuxElevate.hidden,false);
        route = '/tools/snmpserver/elevate';
        snmp.requestSubmit(snmp.elements.LinuxElevate);
        await flush();
        assert.equal(submitted.ListenAddress,'127.0.0.2');
        route = '/tools/snmpserver/start';
        snmp.elements.Port.value = '0';
        portInput();
        assert.equal(snmp.elements.LinuxElevate.hidden,true);
        assert.equal(find('#state').textContent,'Stopped');
        catalog.udpBind.available = true;
        snmp.elements.Port.value = '';
        portInput();
        snmp.elements.ListenAddress.value = '127.0.0.1';
        assert.equal(snmp.elements.Mode.value,'Host');
        const host = find('.output #snmp-tab-Host'), custom = find('.output #snmp-tab-Custom');
        assert.equal(host.getAttribute('aria-selected'),'true');
        snmp.requestSubmit();
        await flush();
        assert.deepEqual(submitted,{ListenAddress:'127.0.0.1',Mode:'Host',Version:'1/2c'});
        assert.equal(snmp.elements.AllowWrite.disabled,true);
        assert.equal(snmp.elements.UserName.disabled,true);
        assert.equal(find('.snmp-editor').hidden,true);
        custom.click();
        assert.equal(custom.getAttribute('aria-selected'),'true');
        assert.equal(find('.snmp-editor').hidden,false);
        const record = find('.snmp-record');
        const recordType = record.querySelector('select');
        const recordValue = record.querySelector('textarea');
        const warningFor = input => find('#' + input.getAttribute('aria-describedby').split(' ').at(-1));
        const waitForValidation = () => new Promise(resolve => window.setTimeout(resolve,180));
        const warnings = snmp.snmpSource.querySelectorAll('.snmp-value-warning');
        assert.equal(warnings.length,1);
        const [warning] = warnings;
        assert.equal(warning.lastElementChild.textContent,
            'Faults mode is on. Invalid values are served as entered so you can test how clients handle them.');
        assert.equal(warning.parentElement.parentElement,find('#snmp-panel-Custom'));
        assert.equal(warning.firstElementChild.getAttribute('aria-hidden'),'true');
        assert.equal(warning.hidden,true);
        assert.equal(faults.checked,false);
        assert.equal(faults.closest('label').textContent,'Serve invalid values (test faults)');
        recordType.value = 'Integer';
        recordType.dispatchEvent(new window.Event('change'));
        await waitForValidation();
        assert.equal(validations.at(-1).kind,'snmp-records');
        assert.deepEqual(JSON.parse(validations.at(-1).value),[{
            Oid:'1.3.6.1.2.1.1.5.0',Type:'Integer',Value:'lab-switch'
        }]);
        assert.equal(recordValue.getAttribute('aria-invalid'),'true');
        assert.equal(warningFor(recordValue).textContent,integerWarning);
        assert.equal(warningFor(recordValue).hidden,false);
        assert.ok(warningFor(recordValue).querySelector('.input-validation-error'));
        assert.equal(start.disabled,true);
        submitted = undefined;
        snmp.requestSubmit();
        await flush();
        assert.equal(submitted,undefined);
        faults.click();
        assert.equal(warning.hidden,false);
        assert.equal(start.disabled,false);
        assert.equal(recordValue.hasAttribute('aria-invalid'),false);
        assert.equal(warningFor(recordValue).textContent,integerWarning);
        assert.ok(warningFor(recordValue).querySelector('.snmp-validation-advisory'));
        snmp.requestSubmit();
        await flush();
        assert.equal(submitted.AllowFaults,true);
        assert.equal(JSON.parse(submitted.OidJson)[0].Value,'lab-switch');
        faults.click();
        assert.equal(warning.hidden,true);
        assert.equal(recordValue.getAttribute('aria-invalid'),'true');
        assert.equal(start.disabled,true);
        faults.click();
        find('.snmp-actions button').click();
        const added = find('.snmp-record:last-child');
        const addedValue = added.querySelector('textarea');
        added.querySelector('input').value = '1.3.6.1.2.1.1.3.0';
        added.querySelector('select').value = 'Integer';
        addedValue.value = 'lab-switch';
        addedValue.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(warningFor(addedValue).hidden,false);
        recordValue.value = '42';
        recordValue.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(recordValue.hasAttribute('aria-invalid'),false);
        assert.equal(warningFor(recordValue).hidden,true);
        addedValue.value = '43';
        addedValue.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(start.disabled,false);
        if (fixture !== 'snmp-prefill') {
            const settled = validations.length;
            disconnected = true;
            events.onerror();
            disconnected = false;
            events.onopen();
            await waitForValidation();
            assert.equal(validations.length,settled,'A reconnect re-validated unchanged valid records');
            assert.equal(start.disabled,false,'A reconnect disabled Start for unchanged valid records');
            disconnected = true;
            events.onerror();
            const attempt = validations.length;
            addedValue.value = '44';
            addedValue.dispatchEvent(new window.Event('input'));
            await waitForValidation();
            assert.equal(validations.length,attempt,'An offline row edit must not submit a validation');
            assert.equal(start.disabled,true);
            disconnected = false;
            events.onopen();
            assert.equal(start.disabled,true);
            await waitForValidation();
            assert.equal(validations.length,attempt + 1);
            assert.equal(validations.at(-1).value,snmp.readSnmpRecords());
            assert.equal(start.disabled,false,'The edited row validates after reconnect without a second edit');
            addedValue.value = '43';
        }
        const addedOid = added.querySelector('input');
        addedOid.value = '.1.03.6.1.2.1.1.05.0';
        addedOid.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(warningFor(record.querySelector('input')).hidden,true);
        assert.equal(warningFor(addedOid).textContent,'Duplicate OID 1.3.6.1.2.1.1.5.0.');
        assert.equal(start.disabled,true);
        addedOid.value = 'invalid';
        added.querySelector('input').dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.ok(warningFor(added.querySelector('input')).querySelector('.input-validation-error'));
        assert.equal(start.disabled,true);
        added.querySelector('input').value = '1.3.6.1.2.1.1.3.0';
        assert.deepEqual(JSON.parse(snmp.readSnmpRecords())[1],{Oid:'1.3.6.1.2.1.1.3.0',Type:'Integer',Value:'43'});
        find('.snmp-actions button:nth-child(2)').click();
        assert.equal(snmp.elements.OidJson.hidden,false);
        assert.equal(JSON.parse(snmp.elements.OidJson.value).length,2);
        snmp.elements.OidJson.value = '[{"Oid":"1.3.2","Type":"Integer","Value":"lab-switch"}]';
        snmp.elements.OidJson.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(snmp.elements.OidJson.hasAttribute('aria-invalid'),false);
        assert.equal(warningFor(snmp.elements.OidJson).textContent,'Record 1 (Value) · ' + integerWarning);
        assert.equal(start.disabled,false);
        faults.click();
        assert.equal(warning.hidden,true);
        assert.equal(snmp.elements.OidJson.getAttribute('aria-invalid'),'true');
        assert.equal(start.disabled,true);
        faults.click();
        snmp.elements.OidJson.value = '[{"Oid":"1.3.2","Type":"OctetString","Hex":"xz"}]';
        snmp.elements.OidJson.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(warningFor(snmp.elements.OidJson).hidden,false);
        assert.equal(start.disabled,true);
        snmp.elements.OidJson.value = JSON.stringify([
            ...Array.from({length:50},(_,i) => ({Oid:'1.3.' + i,Type:'Integer',Value:'lab-switch'})),
            {Oid:'invalid',Type:'Integer',Value:0}
        ]);
        snmp.elements.OidJson.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.equal(warningFor(snmp.elements.OidJson).lastElementChild.textContent,'Showing 50 of 51 issues.');
        assert.equal(warningFor(snmp.elements.OidJson).querySelector('.input-validation-error').textContent,
            'Record 51 (Oid) · Invalid OID.');
        assert.equal(snmp.elements.OidJson.getAttribute('aria-invalid'),'true');
        assert.equal(start.disabled,true);
        snmp.elements.OidJson.value = '[{"Oid":"1.3.2","Type":"Counter64","Value":18446744073709551615}]';
        snmp.elements.OidJson.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        assert.deepEqual(validations.at(-1),{kind:'snmp-records',value:snmp.elements.OidJson.value});
        assert.equal(snmp.elements.OidJson.hasAttribute('aria-invalid'),false);
        assert.equal(warningFor(snmp.elements.OidJson).hidden,true);
        assert.equal(start.disabled,false);
        faults.click();
        assert.equal(warning.hidden,true);
        assert.equal(start.disabled,false);
        snmp.requestSubmit();
        await flush();
        assert.equal(submitted.OidJson,snmp.elements.OidJson.value);
        if (fixture !== 'snmp-prefill') {
            pending = {};
            snmp.elements.OidJson.value = '[{"Oid":"1.3.2","Type":"Integer","Value":"45"}]';
            snmp.elements.OidJson.dispatchEvent(new window.Event('input'));
            await waitForValidation();
            const interrupted = pending;
            const attempt = validations.length;
            pending = null;
            events.onerror();
            assert.equal(interrupted.signal.aborted,true);
            interrupted.resolve({ok:false,status:409});
            events.onopen();
            assert.equal(start.disabled,true);
            await waitForValidation();
            assert.equal(validations.length,attempt + 1);
            assert.equal(validations.at(-1).value,snmp.elements.OidJson.value);
            assert.equal(start.disabled,false,'An interrupted JSON validation recovers after reconnect');
            snmp.requestSubmit();
            await flush();
            if (fixture === 'snmp-reconnect') return;
        }
        const changeField = (field,value) => {
            field.value = value;
            field.dispatchEvent(new window.Event('change'));
        };
        snmp.elements.AllowWrite.click();
        snmp.elements.Community.value = 'unused-community';
        changeField(snmp.elements.Version,'3');
        assert.equal(snmp.elements.Community.disabled,true);
        assert.equal(snmp.elements.UserName.required,true);
        assert.equal(snmp.elements.PrivPassword.required,true);
        snmp.elements.UserName.value = 'lab';
        snmp.elements.AuthPassword.value = 'test-auth-pass';
        snmp.elements.PrivPassword.value = 'test-priv-pass';
        snmp.requestSubmit();
        await flush();
        assert.equal(submitted.AllowWrite,true);
        assert.equal(submitted.Version,'3');
        assert.equal(submitted.Community,undefined);
        assert.equal(submitted.AuthProtocol,'SHA256');
        assert.equal(submitted.PrivProtocol,'AES');
        changeField(snmp.elements.AuthProtocol,'');
        serverEvent('Running',{Mode:'Custom',AllowWrite:true,Version:'3',ListenAddress:'127.0.0.1',Port:161});
        assert.ok(host.disabled && custom.disabled && snmp.elements.AllowWrite.disabled);
        assert.equal(snmp.elements.ListenAddress.disabled,true);
        host.click();
        assert.equal(snmp.elements.Mode.value,'Custom');
        await navigate('subnetcalc');
        assert.equal(find('.snmp-source'),null);
        await navigate('snmpserver');
        assert.equal(snmp.elements.AllowWrite.checked,true);
        assert.ok(custom.disabled);
        serverEvent('Stopping');
        assert.ok(custom.disabled);
        serverEvent('Stopped');
        assert.equal(custom.disabled,false);
        assert.equal(snmp.elements.ListenAddress.disabled,false);
        assert.equal(snmp.elements.OidJson.value,submitted.OidJson);
        assert.equal(snmp.elements.Port.value,'');
        host.click();
        assert.equal(warning.hidden,true);
        snmp.requestSubmit();
        await flush();
        assert.deepEqual(submitted,{ListenAddress:'127.0.0.1',Version:'3',UserName:'lab',Mode:'Host'});

        custom.click();
        window.confirm = () => true;
        find('.snmp-actions button:nth-child(2)').click();
        assert.equal(snmp.elements.OidJson.hidden,true);
        const emitPrefill = (ticket,values) => events.onmessage({data:JSON.stringify({
            monitors:[],dnsTabs:[],runs:[],agent:{prefills:[{tool:'snmpserver',ticket,values}]}
        })});
        const prefilled = '[{"Oid":"1.3.2","Type":"Integer","Value":"lab-switch"}]';
        emitPrefill('records',{Mode:'Custom',OidJson:prefilled});
        assert.equal(snmp.elements.OidJson.hidden,false);
        assert.equal(snmp.readSnmpRecords(),prefilled);
        assert.equal(start.disabled,true);
        await waitForValidation();
        assert.deepEqual(confirmations.at(-1),{path:'/agent/prefill/records',tab:'snmpserver',hidden:['Mode']});
        delete snmp.dataset.agentHold;
        serverEvent('Stopped');
        assert.equal(start.disabled,true);
        assert.equal(snmp.elements.OidJson.getAttribute('aria-invalid'),'true');
        submitted = undefined;
        snmp.requestSubmit();
        await flush();
        assert.equal(submitted,undefined);

        await navigate('subnetcalc');
        assert.equal(snmp.isConnected,false);
        const liveHost = {...remote,Mode:'Host',AllowWrite:false,AllowFaults:false,ListenAddress:'127.0.0.2',Port:2161};
        serverEvent('Running',liveHost);
        emitPrefill('faults',{
            ListenAddress:'192.0.2.8',Port:1161,Version:'1/2c',Community:'prefill-fixture',
            AllowWrite:true,AllowFaults:true,OidJson:prefilled
        });
        await flush();
        assert.equal(find('#settings'),snmp);
        assert.equal(find('.snmp-editor').hidden,true);
        assert.equal(start.disabled,true);
        assert.equal(host.getAttribute('aria-selected'),'true','The running Host listener stays selected');
        assert.equal(custom.disabled,true);
        assert.equal(warning.hidden,true,'A deferred prefill must not show the faults warning on the running listener');
        assert.equal(faults.checked,false);
        assert.equal(snmp.elements.ListenAddress.value,liveHost.ListenAddress);
        assert.equal(snmp.elements.Port.value,String(liveHost.Port));
        assert.equal(confirmations.some(({path}) => path === '/agent/prefill/faults'),false,
            'The ticket stays pending while the server runs');
        busy = 1;
        const attempts = validations.length;
        serverEvent('Stopped');
        assert.equal(snmp.elements.Mode.value,'Custom');
        assert.equal(faults.checked,true);
        assert.equal(snmp.elements.OidJson.hidden,false);
        assert.equal(warning.hidden,false);
        assert.equal(start.disabled,true);
        await flush();
        assert.deepEqual(confirmations.at(-1),{path:'/agent/prefill/faults',tab:'snmpserver',hidden:[]});
        assert.equal(snmp.dataset.agentTicket,'faults');
        delete snmp.dataset.agentHold;
        await waitForValidation();
        assert.equal(start.disabled,true);
        await waitForValidation();
        assert.deepEqual(validations.slice(attempts),Array.from({length:2},() => ({kind:'snmp-records',value:prefilled})));
        assert.equal(start.disabled,false);
        snmp.requestSubmit();
        await flush();
        assert.deepEqual(submitted,{
            ListenAddress:'192.0.2.8',Port:1161,Version:'1/2c',Community:'prefill-fixture',
            Mode:'Custom',AllowWrite:true,AllowFaults:true,OidJson:prefilled
        });
        pending = {};
        snmp.elements.OidJson.value = prefilled.replace('lab-switch','44');
        snmp.elements.OidJson.dispatchEvent(new window.Event('input'));
        await waitForValidation();
        const abandoned = pending;
        pending = null;
        await navigate('subnetcalc');
        assert.equal(abandoned.signal.aborted,true);
        assert.ok(cancelled.includes(abandoned.editor));
        abandoned.resolve({ok:true,json:async () => ({ok:true})});
        await navigate('snmpserver');
        await waitForValidation();
        assert.equal(start.disabled,false);
        host.click();
        assert.equal(warning.hidden,true);
        window.fetch = originalFetch;

        await navigate('subnetcalc');
        const subnet = find('#settings');
        assert.deepEqual(Array.from(subnet.querySelectorAll('input:not([type=checkbox])'),input => input.name),['SubnetAddress']);
        const subnetHelp = subnet.querySelector('.help-text');
        assert.equal(subnetHelp.hidden,true);
        assert.match(subnetHelp.textContent,/192\.168\.1\.1\/24.*192\.168\.1\.1\/255\.255\.255\.0/);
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

const fixture = process.argv[2];
exerciseUi(fixture).then(async () => {
    if (fixture === 'startup-capabilities') {
        await exerciseUi(fixture,'warm');
        await exerciseUi(fixture,'expiring');
        await exerciseUi(fixture,'expiring-shutdown');
        await exerciseUi(fixture,'queue');
        await exerciseUi(fixture,'expiring-reconnect');
        await exerciseUi(fixture,'queue-shutdown');
        await exerciseUi(fixture,'stale');
    }
}).catch(error => {
    console.error(error);
    process.exitCode = 1;
});
