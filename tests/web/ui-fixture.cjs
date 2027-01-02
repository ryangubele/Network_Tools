'use strict';

const assert = require('node:assert/strict');
const { readFileSync, writeFileSync } = require('node:fs');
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

function testBandwidth({find, update, events}) {
    const row = (name, kind, status) => ({Peer:name, Kind:kind, Status:status, InBps:2000000, OutBps:1000000});
    const up = row('192.0.2.20','Peer','Up');
    const lost = row('192.0.2.30','Peer','Lost');
    const total = row('Total','Total','Up');
    const deliver = (time, elapsed, rows) => update({
        Time:time, Elapsed:elapsed, Mode:'TCP', Listen:'0.0.0.0:5001', Rows:rows
    });
    const headings = () => Array.from(find('.live-bandwidth').querySelectorAll('article h3'), heading => heading.textContent);
    const upCount = () => find('.live-bandwidth .reading-meta span:last-child').textContent;

    const finished = row(up.Peer,'Peer','Finished');
    deliver(firstReading,1,[finished,lost,total]);
    assert.match(upCount(),/^0\/1 up · 1 finished\b/,'Finished peers leave the live count');
    deliver(firstReading,1,[finished,total]);
    assert.match(upCount(),/^1 finished\b/,'A finished peer does not look like a failed connection');
    assert.match(find('.live-bandwidth article .flow-heading').textContent,/Finished/);
    assert.match(find('.live-bandwidth article .flow-rates').textContent,/2 Mbps.*1 Mbps/);

    deliver(firstReading,1,[finished,row(lost.Peer,'Peer','Finished'),row('Total','Total','Finished')]);
    assert.match(find('.live-bandwidth article .flow-heading').textContent,/Total.*Finished/);
    assert.match(find('.live-bandwidth article .flow-rates').textContent,/2 Mbps.*1 Mbps/);

    deliver(firstReading,1,[up,total]);
    assert.deepEqual(headings(),[up.Peer],'A single peer is displayed without a redundant Total');
    assert.match(upCount(),/^1\/1 up\b/);

    deliver(nextReading,2,[up,lost,total]);
    assert.deepEqual(headings(),['Total',up.Peer,lost.Peer],'Total appears first with two peers');
    assert.match(upCount(),/^1\/2 up\b/,'Only live peers count as up, excluding Total');

    const live = {
        Time:nextReading, Elapsed:2, Mode:'TCP', Listen:'0.0.0.0:5001',
        Rows:[{...up,TcpStatus:'TCP in waiting',StreamState:'adapting'},total],
        Events:[up.Peer + ' control up']
    };
    const tcpStatus = () => find('.flow .flow-event')?.textContent;
    const publish = (status, fields = {}, reset = false) => events.onmessage({data:JSON.stringify({
        reset,monitors:[],dnsTabs:[],runs:[{
            tool:'bandwidth',slot:'bandwidth',status,rows:[],omitted:0,live,...fields
        }]
    })});
    update(live);
    assert.equal(tcpStatus(),'TCP in waiting');
    publish('Stopping');
    assert.equal(tcpStatus(),'TCP in waiting');

    const time = new Date(live.Time).toLocaleTimeString();
    const assertFinished = status => {
        assert.equal(tcpStatus(),undefined,status + ' should not show the live TCP status');
        assert.equal(find('.live-bandwidth .reading-meta span:first-child').textContent,
            `Last reading ${time} · ${live.Mode} · ${live.Listen}`);
        assert.equal(find('#state').textContent,status);
    };
    const summary = {rows:[{Peer:up.Peer,Seconds:2,InAvgBps:2000000,OutAvgBps:1000000}]};
    for (const reset of [false,true]) {
        publish('Completed',summary,reset);
        assertFinished('Completed');
        assert.equal(find('#results .subheading').textContent,'Run summary');
        assert.match(find('.flow-metrics').textContent,/adapting/);
        assert.equal(find('.live-bandwidth > .flow-event').textContent,live.Events[0]);
    }

    live.Rows[0].TcpStatus = 'TCP out retrying. Connection refused';
    publish('Stopped');
    assertFinished('Stopped');

    live.Rows[0].TcpStatus = 'TCP in waiting, out retrying. Connection refused';
    publish('Failed',{message:'The test failed.'});
    assertFinished('Failed');
    assert.equal(find('#problem').textContent,'The test failed.');

    const warnings = ['192.0.2.40','192.0.2.50'].map(address =>
        `Never connected to ${address} port 5301. Check that the test is running there, that both peers have the right address and port, and that a firewall isn't blocking the port.`);
    events.onmessage({data:JSON.stringify({
        monitors:[],dnsTabs:[],runs:[{tool:'bandwidth',slot:'bandwidth',status:'Completed',rows:[],omitted:0,message:warnings[1],warnings}]
    })});
    assert.equal(find('#problem').textContent,warnings.join('\n'));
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
    assert.equal(downloaded[0],'/syslog.log');
    assert.match(downloaded[1],/^syslog-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}Z\.log$/);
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
            return {ok:true,json:async () => ({exists:['old.log','later.log'].includes(query.get('file')),
                blocked:query.get('file') === 'blocked.log' ? 'This folder is not for saved files.' : null})};
        }
        assert.equal(url,'/tools/syslog/save');
        submitted = JSON.parse(options.body);
        return {ok:true};
    };
    const save = [...form.querySelectorAll('button')].find(button => button.textContent === 'Save log');
    save.click();
    await flush();
    assert.ok(dialog.open);
    assert.match(find('#path-filename').value,/^syslog-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}Z\.log$/);
    assert.equal(find('#path-select').textContent,'Save log');
    assert.equal(find('#path-items li:last-child button').disabled,true);
    find('#path-items button').click();
    await flush();
    assert.equal(find('#path-select').textContent,'Append log');
    const filename = find('#path-filename');
    filename.value = 'blocked.log';
    filename.dispatchEvent(new window.Event('input'));
    await flush();
    assert.equal(find('#path-select').disabled,true);
    assert.match(dialog.textContent,/This folder is not for saved files\./);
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

// Lay out three sources with long names, IPv6, parallel responders and loss, then
// check the geometry that keeps lines, markers and text apart.
function testTraceGraphLayout(window, destination) {
    const {traceComparisonGraph,traceSourceStyle,trimSilentHops,createTraceHopTable} = window.traceLayout;
    const node = (hop,address,count = 9,reached = false) => ({hop,address:address || 'No reply',sent:10,count,
        missing:!address,reached,values:address ? [1234.56,2345.67,9876.54] : [],
        stats:address ? '1,234.56 / 2,345.67 / 9,876.54' : ''});
    const router = '2001:db8:1111:2222:3333:4444:5555:6666';
    const paths = [
        {name:'branch-office-monitoring-host-east-01',address:router,columns:[
            [node(1,router),node(1,null,1)],[node(2,'192.0.2.1',5),node(2,'192.0.2.2',5)],
            [node(3,'192.0.2.3',4),node(3,'192.0.2.4',4),node(3,null,2)],[node(4,null,10)],[node(5,destination,10,true)]]},
        {name:'branch-office-monitoring-host-east-02',address:'192.0.2.9',columns:[
            [node(1,'198.51.100.1',10)],[node(2,destination,9,true),node(2,null,1)]]},
        {name:'branch-office-monitoring-host-west-02',address:'192.0.2.10',columns:[
            [node(1,'198.51.100.7',10)],[node(2,'198.51.100.8',10)],[node(3,destination,10,true)]]}
    ].map((path,index) => ({...path,state:'Running',...traceSourceStyle(index)}));
    const svg = traceComparisonGraph(paths,false);
    assert.equal(new Set(paths.map(path => path.glyph)).size,3);
    const number = (node,name) => Number(node.getAttribute(name));
    const boxes = [];
    for (const label of svg.querySelectorAll('text')) {
        const x = number(label,'x');
        let y = number(label,'y');
        const spans = [...label.querySelectorAll('tspan[dy]')];
        const lines = spans.length ? spans.map(span => [span.textContent,Number(span.getAttribute('dy'))]) :
            [[[...label.childNodes].filter(node => node.nodeName !== 'title').map(node => node.textContent).join(''),0]];
        for (const [text,dy] of lines) {
            y += dy;
            const half = text.length * 3.3;
            if (text) boxes.push({text,left:x-half,right:x+half,top:y-9,bottom:y+2});
        }
    }
    assert.ok(boxes.every(box => box.left >= 0 && box.right <= number(svg,'width') && box.top >= 0 && box.bottom <= number(svg,'height')));
    for (const [i,a] of boxes.entries()) for (const b of boxes.slice(i+1)) {
        assert.ok(a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top,
            `Labels overlap: ${a.text}, ${b.text}`);
    }
    for (const edge of svg.querySelectorAll('path[stroke]')) {
        let x, y;
        const points = [];
        for (const [,command,values] of edge.getAttribute('d').matchAll(/([MHC])([^MHC]*)/g)) {
            const next = values.trim().split(/\s+/).map(Number);
            const [fromX,fromY] = [x,y];
            if (command === 'M') [x,y] = next;
            else if (command === 'H') x = next[0];
            else [x,y] = next.slice(-2);
            for (let t = 0; command !== 'M' && t <= 1; t += 0.02) {
                const curve = (a,b,c,d) => a*(1-t)**3 + 3*b*t*(1-t)**2 + 3*c*t*t*(1-t) + d*t**3;
                points.push(command === 'H' ? [fromX + (x-fromX)*t,y] :
                    [curve(fromX,next[0],next[2],x),curve(fromY,next[1],next[3],y)]);
            }
        }
        const crossed = boxes.find(box => points.some(([px,py]) =>
            px > box.left && px < box.right && py > box.top && py < box.bottom));
        assert.ok(!crossed,'A path crosses ' + crossed?.text);
    }
    const text = boxes.map(box => box.text);
    assert.ok(text.some(t => t.endsWith('east-01')) && text.some(t => t.endsWith('east-02')) && text.some(t => t.endsWith('west-02')),
        'Shortened names keep their distinguishing ends');
    const address = [...svg.querySelectorAll('text')].find(label => label.textContent === paths[0].address);
    assert.equal(address.querySelectorAll('tspan').length,2,'A long IPv6 address is shown in full on two lines');
    assert.equal(svg.querySelectorAll('.trace-silent').length,1);
    assert.equal(svg.querySelectorAll('.trace-loss').length,2);
    const columns = [[node(1,'192.0.2.1',10)],[node(2,null,10)],[node(3,null,10)]];
    const silent = trimSilentHops(columns);
    const table = createTraceHopTable('UDP');
    table.update([{...paths[0],columns,silent}],false,'Latest results');
    assert.deepEqual([...table.element.querySelectorAll('tbody tr')].map(row => [row.cells[0].textContent,row.cells[3].textContent]),
        [['1','100%'],['2–3','100% unanswered']],'Silent UDP hops left out of the graph remain in the table');
}

async function testTraceroute({find, update, window, catalog, clipboard, agentUpdate, events}) {
    const downloads = new Map();
    window.Blob = Blob;
    let blob;
    window.URL.createObjectURL = value => { blob = value; return 'blob:test'; };
    window.URL.revokeObjectURL = () => {};
    window.HTMLAnchorElement.prototype.click = function () {
        const name = this.download.replace(/-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}Z(?=\.)/,'');
        assert.notEqual(name,this.download);
        downloads.set(name,blob);
    };
    const access = find('#settings select[name="UdpCapture"]');
    assert.equal(access.value,'PacketMonitor');
    assert.equal(access.selectedOptions[0].textContent,'Packet Monitor');
    const field = access.closest('.field');
    assert.ok(field.querySelector('#trace-elevate'));
    const help = field.querySelector('.license-help');
    const terms = help.querySelector('a');
    assert.equal(help.querySelector('summary').getAttribute('aria-label'),'Npcap licensing help');
    assert.deepEqual([...help.querySelectorAll('p')].map(p => p.textContent),[
        'Choose how Windows captures UDP probe replies.',
        'Npcap may require a paid license. Review the terms for your use.'
    ]);
    assert.equal(terms.textContent,'Npcap licensing terms');
    assert.equal(terms.href,'https://npcap.com/guide/#npcap-license');
    assert.equal(terms.target,'_blank');
    assert.ok(!find('#trace-modes').querySelector('#trace-elevate'));
    access.value = 'Npcap';
    catalog.discoveryAccess.npcap = {available:true};
    access.dispatchEvent(new window.Event('change',{bubbles:true}));
    assert.ok(!field.querySelector('#trace-elevate'));
    assert.doesNotMatch(field.textContent,/Npcap available/);
    catalog.discoveryAccess.npcap = {available:false,requiresElevation:true};
    access.dispatchEvent(new window.Event('change',{bubbles:true}));
    assert.ok(field.querySelector('#trace-elevate'));
    access.value = 'PacketMonitor';
    const probe = find('#settings select[name="Probe"]');
    help.querySelector('summary').click();
    assert.equal(help.open,true);
    probe.value = 'ICMP';
    probe.dispatchEvent(new window.Event('change',{bubbles:true}));
    assert.equal(access.closest('.field').hidden,true);
    assert.equal(help.open,false);
    probe.value = 'Auto';
    probe.dispatchEvent(new window.Event('change',{bubbles:true}));
    assert.equal(access.closest('.field').hidden,false);
    const originalFetch = window.fetch;
    let approval;
    window.fetch = async (path,options) => {
        approval = {path,options};
        return {ok:true,json:async () => ({State:'Active'})};
    };
    assert.equal(find('#trace-elevate').type,'button','Enter in the form must use ordinary Start');
    assert.equal(await access.form.startTraceAccess(),true);
    assert.equal(approval.path,'/network/access/start');
    assert.equal(approval.options.headers['X-Network-Tools'],'1');
    assert.equal(find('#release-network-access').hidden,false);
    access.form.setTraceAccess('Inactive');
    window.fetch = originalFetch;
    const destination = '203.0.113.42';
    const gap = {Hop:1, DestinationReplies:0, Destination:destination, Responders:[], Sent:2, Received:0, LossPercent:100};
    const final = {Hop:2, DestinationReplies:2, Destination:destination, DestinationReached:true, Responders:[{Address:destination,Received:2}],
        FirstProbeUTC:'2026-12-22T19:42:01.123Z', LastProbeUTC:'2026-12-22T19:42:02.456Z',
        Sent:2, Received:2, LossPercent:0, LastMs:4, MinMs:2, AvgMs:3, MaxMs:4, StdDevMs:1};
    update([final, gap]);
    const rawCounts = find('#trace-raw-counts');
    assert.equal(rawCounts.checked,false);
    assert.match(find('.trace-path').textContent,/100% unanswered/);
    assert.match(find('.trace-path').textContent,/100% replies/);
    assert.match(find('.trace-summary').textContent,/Reached at hop 2/);
    assert.match(find('.trace-path').textContent,/No reply/);
    assert.match(find('.trace-path').textContent,/2 \/ 3 \/ 4/);
    assert.doesNotMatch(find('.trace-path').textContent,/Min \/ Avg/);
    assert.match(find('.trace-path text title').textContent,/milliseconds/);
    assert.ok(find('.trace-path svg line.trace-gap'));
    assert.equal(find('.trace-path svg').querySelectorAll('line.trace-gap').length,2,'Show a gap through a fully silent hop');
    const table = find('.trace-results table');
    assert.equal(table.tBodies[0].rows.length, 2);
    assert.equal(table.tBodies[0].rows[0].cells[4].textContent, '100%');
    assert.equal(table.tBodies[0].rows[1].cells[1].textContent, '203.0.113.42 (2)');
    assert.equal(find('#settings input[name="Count"]').value,'');
    assert.equal(find('#settings select[name="Probe"]').value,'Auto');
    assert.equal(find('#settings input[name="ResolveDns"]').checked,true);
    update([final,gap,{...final,Hop:1,Protocol:'UDP',CaptureMethod:'Packet Monitor',
        Responders:[{...final.Responders[0],HostName:'router.example.org'}]}]);
    assert.match(find('[data-protocol="UDP"] tbody').textContent,/203\.0\.113\.42 router\.example\.org/);
    assert.match(find('[data-protocol="UDP"] .trace-summary').textContent,/Packet Monitor/);
    find('#results .downloads button').click();
    const csv = await downloads.get('traceroute.csv').text();
    assert.match(csv,/"Destination","Protocol","CaptureMethod","Hop"/);
    assert.match(csv,/"UDP","Packet Monitor","1"/);
    assert.match(csv,/"HostNames"/);
    assert.match(csv,/203\.0\.113\.42 router\.example\.org/);
    assert.match(csv,/"FirstProbeUTC","LastProbeUTC"/);
    assert.match(csv,/"2026-12-22T19:42:01.123Z","2026-12-22T19:42:02.456Z"/);
    assert.equal(csv.trim().split('\r\n').length,4);
    find('#results .downloads button:last-child').click();
    const svg = new window.DOMParser().parseFromString(await downloads.get('traceroute.svg').text(),'image/svg+xml');
    assert.equal(svg.querySelectorAll('svg svg').length,2);
    assert.match(svg.documentElement.textContent,/router\.example\.org/);
    assert.ok(svg.querySelector('style'));
    const format = find('#results .trace-graph-format');
    assert.equal(format.value,'svg');
    const copyGraph = format.nextElementSibling;
    copyGraph.click();
    await flush();
    assert.equal(clipboard(),await downloads.get('traceroute.svg').text());
    assert.equal(find('#copy-status').textContent,'SVG source copied');
    let image;
    window.ClipboardItem = class {
        static supports(type) { return type === 'image/svg+xml'; }
        constructor(data) { this.data = data; }
    };
    window.navigator.clipboard.write = async ([item]) => { image = await Object.values(item.data)[0]; };
    copyGraph.click();
    await flush();
    assert.equal(image.type,'image/svg+xml');
    assert.equal(await image.text(),clipboard());
    format.value = 'png';
    window.Image = class { async decode() {} };
    window.HTMLCanvasElement.prototype.getContext = () => ({drawImage() {}});
    window.HTMLCanvasElement.prototype.toBlob = (callback,type) => callback(new Blob(['png fixture'],{type}));
    copyGraph.click();
    await flush();
    assert.equal(image.type,'image/png');
    find('#results .downloads button:last-child').click();
    await flush();
    assert.equal(downloads.get('traceroute.png').type,'image/png');
    format.value = 'svg';
    assert.match(svg.documentElement.textContent,/UDP · 203\.0\.113\.42/);
    assert.equal(find('[data-protocol="ICMP"] tbody').rows.length,2);
    assert.equal(find('[data-protocol="UDP"] tbody').rows.length,1);
    const icmpScroll = find('[data-protocol="ICMP"] .scroll');
    const udpScroll = find('[data-protocol="UDP"] .scroll');
    const udpGraph = find('[data-protocol="UDP"] .trace-path');
    icmpScroll.scrollTop = 19;
    udpScroll.scrollTop = 222;
    udpScroll.scrollLeft = 13;
    udpGraph.scrollLeft = 450;
    const udpRows = Array.from({length:30},(_,i) => ({...(i < 5 ? final : gap),Hop:i+1,Protocol:'UDP',DestinationReached:false}));
    update([{...final,Hop:6},...udpRows]);
    assert.equal(find('[data-protocol="ICMP"] .scroll').scrollTop,19);
    assert.equal(find('[data-protocol="UDP"] .scroll').scrollTop,222);
    assert.equal(find('[data-protocol="UDP"] .scroll').scrollLeft,13);
    assert.equal(find('[data-protocol="UDP"] .trace-path').scrollLeft,450);
    assert.equal(find('[data-protocol="UDP"] tbody').rows.length,5);
    assert.match(find('[data-protocol="UDP"] .trace-summary').textContent,/No UDP replies at hops 6–30/);
    assert.match(find('[data-protocol="ICMP"] .trace-summary').textContent,/Reached at hop 6/);
    find('#results .downloads button').click();
    assert.equal((await downloads.get('traceroute.csv').text()).trim().split('\r\n').length,32);
    udpRows[7] = {...final,Hop:8,Protocol:'UDP'};
    update([final,...udpRows]);
    assert.equal(find('[data-protocol="UDP"] tbody').rows.length,8);
    assert.match(find('[data-protocol="UDP"] .trace-path').textContent,/No reply/);
    // One missed destination probe followed by a higher TTL reply must not draw a route through the destination.
    const sixth = {...final,Hop:6,Sent:40,Received:39,DestinationReplies:39,LossPercent:2.5,Responders:[{Address:destination,Received:39}]};
    const seventh = {...final,Hop:7,Sent:1,Received:1,DestinationReplies:1,Responders:[{Address:destination,Received:1}]};
    update([sixth,seventh]);
    const icmp = find('[data-protocol="ICMP"]');
    assert.match(icmp.querySelector('.trace-summary').textContent,/hop 6 \(39×\), hop 7 \(1×\)/);
    assert.match(icmp.querySelector('.trace-note').textContent,/timeout/);
    const chart = icmp.querySelector('svg');
    const branches = [...chart.querySelectorAll('g')];
    assert.equal(branches.length,3);
    assert.match(branches[0].textContent,/97\.5% replies/);
    assert.match(branches[1].textContent,/2\.5% unanswered/);
    rawCounts.click();
    assert.match(branches[0].textContent,/Destination · 6.*39\/40 replies/);
    assert.match(branches[1].textContent,/Hop 6No reply1\/40 unanswered/);
    assert.match(branches[2].textContent,/Destination · 7.*1\/1 replies/);
    assert.notEqual(branches[0].getAttribute('transform'),branches[1].getAttribute('transform'));
    assert.equal(branches[1].getAttribute('transform'),branches[2].getAttribute('transform'));
    assert.ok(chart.querySelector('path.trace-gap'));
    assert.equal(icmp.querySelector('tbody').rows[0].cells[4].textContent,'2.5%');
    find('#results .downloads button:last-child').click();
    const splitSvg = new window.DOMParser().parseFromString(await downloads.get('traceroute.svg').text(),'image/svg+xml');
    assert.ok(splitSvg.querySelector('svg svg path.trace-gap'));
    assert.match(splitSvg.documentElement.textContent,/1\/40 unanswered/);
    assert.equal(splitSvg.querySelector('path.trace-gap').closest('svg').querySelectorAll('line.trace-edge').length,1,
        'No line from the timeout beside a destination reply');
    // A real intermediate router at the same TTL continues on its own lane.
    const workerRows = [{...sixth,Received:40,DestinationReplies:10,Responders:[
        {Address:destination,Received:10},{Address:'192.0.2.6',Received:30}
    ]},{...seventh,Sent:30,Received:30,DestinationReplies:30,Responders:[{Address:destination,Received:30}]}];
    update(workerRows);
    assert.match(icmp.querySelector('.trace-summary').textContent,/hop 6 \(10×\), hop 7 \(30×\)/);
    assert.doesNotMatch(icmp.querySelector('.trace-note').textContent,/timeout/);
    assert.match(icmp.querySelector('svg').textContent,/Hop 6192\.0\.2\.630\/40 replies/);
    assert.equal(icmp.querySelector('tbody').rows[0].cells[1].childElementCount,2);
    assert.equal(icmp.querySelectorAll('svg line.trace-edge').length,2);
    const calls = [];
    let lastWatch;
    let lastSnapshot;
    const pushTrace = (view,activity,watch=lastWatch) => events.onmessage({data:JSON.stringify({
        traceOnly:true,runs:[],trace:{watch,view,activity}
    })});
    const localKey = '0'.repeat(63) + '1';
    const peerKey = '123456789abcdef0'.repeat(4);
    const wordRequests = [];
    const phrases = ['jump stunt cogwheel matador gotten','deceit eatery flinch starving reverb'];
    let failWords = false;
    let expectedKey, always = false;
    let pendingRequests = [];
    let comparisonRequest;
    let remainingPeer;
    let secondLink;
    let secondLinkReads = 0;
    let firstHopLoss = false, sharedEndpoint = false;
    let archived = false;
    const localRows = [gap,final].map(row => ({...row,CaptureId:'test-local'}));
    let saveRequest;
    const helpCatalog = Promise.withResolvers();
    const chooser = find('#path-chooser');
    chooser.showModal = () => { chooser.open = true; };
    chooser.close = () => { chooser.open = false; };
    const remote = [{Hop:1,Round:1,Sequence:1,Address:'192.0.2.2',Ms:3,Time:1000,Reached:true}];
    const local = [{...remote[0],Address:'192.0.2.1'}];
    remote.push({...remote[0],Round:2,Sequence:2,Address:null,Reached:false,Ms:null,Time:2000});
    window.fetch = async (url,options) => {
        if (url === '/help/catalog') return {ok:true,json:() => helpCatalog.promise};
        if (url === '/tools/validate') {
            const {kind,value} = JSON.parse(options.body);
            assert.equal(kind,value === '::1' ? 'address' : value === 'example.org' ? 'host' : 'peer-host');
            return {ok:true,json:async () => value === 'bad..host' ? {ok:false,message:'Invalid hostname.'} : {ok:true}};
        }
        if (url.startsWith('/tftp/paths?')) return {ok:true,json:async () => ({
            path:'/tmp', entries:[{name:'trace.csv',path:'/tmp/trace.csv',directory:false}]
        })};
        if (url.startsWith('/tftp/destination?')) return {ok:true,json:async () => ({
            path:'/tmp',exists:new URL(url,'http://localhost').searchParams.get('file') === 'trace.csv'
        })};
        if (url === '/agent/prefill/trace-ticket') return {ok:true};
        assert.equal(url,'/trace/peers');
        if (options.headers['X-Network-Tools-Ticket']) {
            assert.equal(options.headers['X-Network-Tools-Ticket'],'trace-ticket');
            assert.equal(JSON.parse(options.body).action,'compare');
        }
        const payload = JSON.parse(options.body);
        const {action,trace} = payload;
        if (payload.watch) lastWatch = payload.watch;
        if (action === 'leave') return {ok:true,json:async () => ({})};
        if (action === 'words') {
            wordRequests.push(payload.key);
            const words = failWords ? null : phrases[[localKey,peerKey].indexOf(payload.key)];
            return {ok:true,json:async () => ({key:payload.key,words})};
        }
        if (action === 'save') saveRequest = payload;
        if (action === 'save' && trace === 'test-local') {
            const tab = {id:trace,target:destination,state:'Completed',canClose:true,rows:localRows,
                recording:{path:'/tmp/solo.csv',active:true}};
            return {ok:true,json:async () => ({view:{peers:[],locals:[tab],storage:{used:0,capacity:67108864}}})};
        }
        if (action === 'verify') assert.equal(payload.key,peerKey);
        if (action === 'always' || action === 'revoke') {
            assert.equal(payload.key,peerKey);
            always = action === 'always';
        }
        calls.push(action);
        if (action === 'view' && trace === 'test-local') {
            return {ok:true,json:async () => ({view:{peers:[],locals:[{id:trace,target:destination,state:'Completed',canClose:true,rows:localRows}]}})};
        }
        if (action === 'local') {
            assert.deepEqual(payload.peers,[]);
            assert.equal(payload.target,trace === 'test-local' ? destination : 'example.org');
            const tab = {id:'test-local',target:destination,state:'Completed',canClose:true,rows:localRows};
            if (trace === tab.id) {
                const next = {...tab,id:'restarted',state:'Running',canClose:false};
                return {ok:true,json:async () => ({selected:next.id,view:{peers:[],locals:[tab,next]}})};
            }
            return {ok:true,json:async () => ({selected:tab.id,view:{peers:[],locals:[tab]}})};
        }
        if (action === 'close' || action === 'closeLocal') {
            assert.equal(trace,action === 'close' ? 'second' : 'test-local');
            return {ok:true,json:async () => ({view:{peers:[],locals:[],storage:{used:0,capacity:67108864}}})};
        }
        const path = address => [
            {...local[0],Address:'192.0.2.254',Reached:false},
            {...local[0],Hop:2,Sequence:2,Address:address,Reached:false},
            {...local[0],Hop:3,Sequence:3,Address:destination}
        ];
        const peer = {id:'A',name:'London',address:'192.0.2.1',endpoint:'192.0.2.1:13581',dialEndpoint:'192.0.2.1:13581',pairEndpoint:'192.0.2.1:13581',local:'192.0.2.2',waitingOn:'192.0.2.2:13581',ready:true,direct:true,key:peerKey,expected:expectedKey,
            traces:[{id:'link',streamId:'link-A',open:true,local,remote},{id:'request',streamId:'request-A',incoming:true,state:'Completed',localState:'Completed',
                target:destination,local:path('198.51.100.1'),remote:path('198.51.100.2'),open:action === 'open'}]};
        peer.verified = expectedKey === peerKey;
        peer.always = always;
        const peers = [peer];
        peer.traces.push(...pendingRequests);
        if (secondLink) {
            const detail = payload.trace === 'link';
            if (payload.selectedPeer === 'B') secondLinkReads++;
            peers.push({...peer,id:'B',name:'Seattle',address:'192.0.2.3',endpoint:'[192.0.2.3]:incoming',dialEndpoint:null,pairEndpoint:'192.0.2.3:13582',
                key:'A'.repeat(64),ready:secondLink === 'Connected',status:secondLink,
                traces:[{id:'link',open:true,localState:'Completed',state:'Completed',
                    local:detail ? [{...local[0],Address:'192.0.2.3'}] : null,
                    remote:detail ? [{...remote[0],Address:'192.0.2.99'}] : null}]});
        }
        if (firstHopLoss) {
            const {local,remote} = peer.traces[1];
            local[0].Address = '10.205.231.1';
            remote[0].Address = '192.168.122.1';
            for (const side of [local,remote]) {
                side.push({...side[0],Round:2,Sequence:4,Address:null,Ms:null});
            }
            if (firstHopLoss === 'multipath' || firstHopLoss === 'parallel') remote.push({...remote[0],Round:3,Sequence:5,Address:'192.168.122.2'});
            if (firstHopLoss === 'parallel') remote.push({...remote[1],Round:3,Sequence:6,Address:'192.0.2.44'});
        }
        if (action === 'open' || action === 'compare' || firstHopLoss) {
            peers.push({...peer,id:'B',name:'Seattle',address:'192.0.2.3',endpoint:'[192.0.2.3]:incoming',dialEndpoint:null,pairEndpoint:'192.0.2.3:13582',traces:[]});
        }
        if (sharedEndpoint) {
            peer.dialEndpoint = null;
            peers[1].pairEndpoint = peer.pairEndpoint;
        }
        if (action === 'compare') {
            comparisonRequest = payload;
            const comparison = {id:'multi',target:destination,state:'Completed',localState:'Completed',open:true,
                captureId:'shared-run',canClose:true,probe:'Both',rounds:0,hops:17,timeout:650,
                local:path('198.51.100.1'), remote:path('198.51.100.2')};
            comparison.remote.push({...comparison.remote[2],Round:2,Sequence:4,Reached:false,Address:null,Ms:null});
            peer.traces = [comparison];
            const other = path('198.51.100.3');
            other[1] = {...other[1], Address:null, Ms:null};
            other.push(
                {...other[1],Round:2,Sequence:4,Address:'198.51.100.3',Ms:7,Protocol:'UDP',Status:'DestinationHostUnreachable'},
                {...other[1],Round:3,Sequence:5,Address:'198.51.100.3',Ms:11,Protocol:'UDP',Status:'TtlExpired'}
            );
            peers[1].traces = [{...comparison,id:'old',captureId:'older-run',local:null,remote:null},
                {...comparison,id:'second',local:null,remote:other,missing:true,probe:'Both',rounds:0,hops:17,timeout:650}];
            remainingPeer = peers[1];
        }
        if (action === 'disconnect' || trace === 'second') {
            if (trace === 'second') {
                const earlier = path(destination);
                earlier[1].Reached = true;
                earlier[2] = {...earlier[1],Round:2,Sequence:3,Address:null,Ms:null,Reached:false};
                remainingPeer.traces[1].local = earlier;
            }
            if (archived) {
                const item = remainingPeer.traces[1];
                if (saveRequest) item.recording = {path:'/tmp/trace.csv',active:true};
                item.local = [{...local[0],Sequence:3}];
                item.localTotals = [
                    {...local[0],Count:1000,Min:2,Sum:4000,Max:17,LastMs:5,M2:9000},
                    {...local[0],Count:5,Address:null,Reached:false},
                    {Protocol:'UDP',Hop:2,Address:'198.51.100.3',Count:30,Min:3,Sum:180,Max:10,LastMs:8,M2:120,
                        RejectionStatus:'DestinationProhibited',RejectionAddress:'198.51.100.3'}
                ];
            }
            return {ok:true,json:async () => ({selected:trace,view:{peers:[remainingPeer],storage:{used:1048576,capacity:67108864}}})};
        }
        const locals = action === 'compare' ? [{id:'shared-run',target:destination,state:'Completed'}] : [];
        lastSnapshot = {verifiedKeys:expectedKey === peerKey ? [peerKey] : [],displayName:'Test host',key:localKey,peers,locals,savedKeys:always ? [peerKey] : []};
        return {ok:true,json:async () => ({selected:action === 'compare' ? 'multi' : trace,view:lastSnapshot})};
    };
    const suggestions = catalog.fields.ListenAddress.suggestions;
    suggestions.push({value:'127.0.0.1',label:'Loopback'},{value:'fe80::2%5',label:'Test adapter'},
        {value:'169.254.0.1',label:'Other adapter'});
    window.refreshTrace();
    await flush();
    const listenIP = find('#trace-listen-ip'), picker = find('#trace-listen select');
    assert.equal(listenIP.value,'192.0.2.8');
    assert.match(picker.textContent,/192\.0\.2\.8.*Test adapter/);
    assert.ok(![...picker.options].some(o => ['0.0.0.0','::'].includes(o.value)));
    suggestions.push({value:'2001:db8::2',label:'Second adapter'});
    window.refreshTrace();
    await flush();
    assert.equal(listenIP.value,'');
    assert.ok(find('#trace-listen button').disabled);
    picker.value = '::1';
    picker.dispatchEvent(new window.Event('change'));
    await new Promise(resolve => setTimeout(resolve,200));
    assert.equal(listenIP.value,'::1');
    assert.equal(find('#trace-listen button').disabled,false);
    suggestions.pop();
    window.refreshTrace();
    await flush();
    assert.equal(listenIP.value,'::1');
    assert.equal(find('#tool-workspace').hidden,false);
    assert.equal(find('#trace-solo,#trace-shared,#trace-compare'),null);
    assert.ok(!find('#trace-recipients input').checked);
    assert.ok(!find('#trace-tabs .trace-close'));
    assert.doesNotMatch(find('#trace-contacts').textContent,/Always accept/);
    assert.equal(find('#trace-connect button').textContent,'Add peer');
    assert.equal(find('#trace-name input').value,'Test host');
    assert.match(find('#trace-contacts').textContent,/Listening for this peer on 192\.0\.2\.2:13581/);
    // The server installs the first watch, then the overlapping request fails.
    // A new view must restore the subscription even if the first response arrives last.
    const peerFetch = window.fetch, delayed = Promise.withResolvers();
    let attempts = 0;
    window.fetch = async (url,options) => {
        if (url === '/trace/peers' && JSON.parse(options.body).action === 'view') {
            attempts++;
            if (attempts === 1) {
                const response = await peerFetch(url,options);
                await delayed.promise;
                return response;
            }
            if (attempts === 2) throw new TypeError('lost request');
        }
        return peerFetch(url,options);
    };
    window.refreshTrace();
    window.refreshTrace();
    await flush();
    delayed.resolve();
    await flush();
    assert.equal(attempts,3);
    window.fetch = peerFetch;
    pushTrace({...lastSnapshot,revision:1,peers:[{...lastSnapshot.peers[0],name:'Recovered'}]},{});
    assert.match(find('#trace-contacts').textContent,/Recovered/);
    const pending = {id:'pending1',state:'Pending',incoming:true,target:'192.0.2.80',probe:'Both',hops:20,timeout:500};
    pendingRequests = [pending];
    window.refreshTrace();
    await flush();
    const acceptFirst = find('#trace-requests button');
    acceptFirst.focus();
    pendingRequests.unshift({...pending,id:'pending2',target:'192.0.2.81'});
    window.refreshTrace();
    await flush();
    assert.equal(find('#trace-requests button'),acceptFirst);
    assert.equal(window.document.activeElement,acceptFirst);
    assert.match(find('#trace-requests').textContent,/192\.0\.2\.80.*London.*Unverified peer.*Both.*192\.0\.2\.81/);
    pendingRequests = [];
    window.refreshTrace();
    await flush();
    assert.equal(find('#trace-requests').children.length,0);
    const peerAddress = find('#trace-connect input[name="address"]');
    peerAddress.value = 'bad..host';
    peerAddress.dispatchEvent(new window.Event('input'));
    await new Promise(resolve => setTimeout(resolve,200));
    assert.equal(peerAddress.getAttribute('aria-invalid'),'true');
    assert.ok(find('#trace-connect button').disabled);
    peerAddress.value = 'peer.example.org';
    peerAddress.dispatchEvent(new window.Event('input'));
    await new Promise(resolve => setTimeout(resolve,200));
    find('#trace-connect button').click();
    await flush();
    assert.equal(calls.at(-1),'pair');
    assert.ok(find('#trace-comparison svg[aria-label="Bidirectional paths between peers"]'));
    const rename = value => {
        find('#trace-contacts .trace-rename').click();
        const edit = find('#trace-contacts .trace-nickname');
        const field = edit.querySelector('input');
        assert.equal(field.placeholder,'London');
        field.value = value;
        edit.querySelector('button').click();
    };
    const beforeRename = calls.length;
    rename('West lab');
    assert.equal(calls.length,beforeRename,'Renaming is private to this browser');
    assert.equal(window.localStorage.getItem('network-tools.traceroute.peer.' + peerKey),'West lab');
    for (const selector of ['#trace-contacts strong','#trace-recipients label','#trace-comparison svg']) {
        assert.match(find(selector).textContent,/West lab/);
    }
    assert.match(find('#trace-tab-link').title,/West lab/);
    assert.equal(find('#trace-tab-link small').textContent,'1/1 connected');
    window.refreshTrace();
    await flush();
    assert.match(find('#trace-comparison svg').textContent,/West lab/);
    rename('');
    assert.equal(window.localStorage.getItem('network-tools.traceroute.peer.' + peerKey),null);
    assert.match(find('#trace-comparison svg').textContent,/London/);
    // A destination and a timeout at the same TTL both end their branches.
    const linkGraph = () => find('#trace-comparison svg');
    assert.equal(linkGraph().querySelectorAll('path[stroke]').length,4);
    assert.doesNotMatch(linkGraph().textContent,/Hop 2|Reply after timeout/);
    assert.match(linkGraph().textContent,/1\/2 unanswered/);
    rawCounts.click();
    assert.match(linkGraph().textContent,/50% unanswered/);
    assert.match(linkGraph().textContent,/50% replies/);
    remote.push({...remote[0],Round:2,Sequence:3,Hop:2,Time:3000});
    remote[0].Reached = false;
    window.refreshTrace();
    await flush();
    const noReply = [...linkGraph().querySelectorAll('text')].find(t => t.textContent === 'No reply');
    const timeout = noReply.previousElementSibling;
    const outgoing = [...linkGraph().querySelectorAll('path[stroke]')];
    assert.match(linkGraph().textContent,/Hop 2/);
    assert.equal(outgoing.length,5,'Only the responding intermediate hop continues');
    assert.ok(!outgoing.some(edge => edge.getAttribute('d').startsWith(
        'M' + timeout.getAttribute('cx') + ' ' + timeout.getAttribute('cy') + ' ')));
    // Rolling history can change which responder appears first without changing the route.
    const router = remote[0];
    remote[2].Address = destination;
    const otherRouter = {...router,Round:3,Sequence:4,Address:'192.0.2.10'};
    remote.push(otherRouter);
    for (let i = 0; i < 2; i++) {
        window.refreshTrace();
        await flush();
        const names = [...linkGraph().querySelectorAll('text.trace-data')].map(t => t.textContent);
        assert.deepEqual(names.filter(t => ['192.0.2.2','192.0.2.10','No reply'].includes(t)),
            ['192.0.2.2','192.0.2.10','No reply']);
        if (!i) {
            remote.shift();
            remote.push({...router,Round:4,Sequence:5});
        }
    }
    const contact = find('#trace-contacts .trace-contact');
    const peerHelp = contact.querySelector('.help-trigger');
    peerHelp.click();
    const note = contact.querySelector('.help-text');
    assert.equal(note.hidden,false);
    assert.match(note.textContent,/Peer link.*both directions.*Auto-accept.*until you disconnect/);
    assert.match(note.textContent,/Turning it off stops auto-accepted traces/);
    const graph = find('#trace-comparison [data-protocol="ICMP"]');
    const historyBox = find('#trace-comparison .trace-history');
    const peerFormat = find('#trace-comparison .trace-graph-format');
    peerFormat.value = 'png';
    historyBox.open = true;
    const historyScroll = historyBox.querySelector('.scroll');
    const hopBox = find('#trace-comparison .trace-hops');
    assert.equal(hopBox.open,false,'The graph stays primary until the table is requested');
    hopBox.open = true;
    const hopScroll = hopBox.querySelector('.scroll');
    const hopCopy = hopBox.querySelector('tbody .copy-button');
    const detached = [];
    const observer = new window.MutationObserver(changes => {
        for (const change of changes) detached.push(...change.removedNodes);
    });
    observer.observe(find('#trace-comparison'),{childList:true,subtree:true});
    for (const offset of [240,90]) {
        graph.scrollLeft = offset;
        historyScroll.scrollLeft = offset;
        hopScroll.scrollLeft = offset;
        local[0].Ms = offset;
        window.refreshTrace();
        await flush();
        assert.match(graph.textContent,new RegExp(offset + ' / ' + offset));
        assert.equal(find('#trace-comparison [data-protocol="ICMP"]'),graph);
        assert.equal(find('#trace-comparison .trace-history .scroll'),historyScroll);
        assert.equal(find('#trace-comparison .trace-graph-format'),peerFormat);
        assert.equal(peerFormat.value,'png');
        assert.equal(graph.scrollLeft,offset);
        assert.equal(historyScroll.scrollLeft,offset);
        assert.equal(hopScroll.scrollLeft,offset);
        assert.ok(hopBox.isConnected && hopBox.open);
        assert.ok(hopCopy.isConnected);
        assert.equal(hopCopy.closest('tr').cells[5].textContent,String(offset));
        assert.ok(historyBox.open && note.isConnected && !note.hidden);
    }
    observer.disconnect();
    const historyCell = historyScroll.querySelector('tbody tr td:nth-child(6)');
    const selection = window.getSelection();
    selection.selectAllChildren(historyCell);
    const delta = structuredClone(lastSnapshot);
    delta.revision = 1;
    const link = delta.peers[0].traces[0];
    link.local = [];
    link.remote = [{...router,Round:5,Sequence:6,Address:'192.0.2.33'}];
    link.remoteNames = {'192.0.2.33':'edge.example.org'};
    const oldLength = historyScroll.querySelector('tbody').rows.length;
    pushTrace(delta,{running:true,waiting:0});
    assert.equal(historyScroll.querySelector('tbody').rows.length,oldLength+1);
    assert.equal(selection.toString(),historyCell.textContent);
    assert.equal(historyScroll.scrollLeft,90);
    assert.match(graph.textContent,/192\.0\.2\.33/);
    assert.match(graph.textContent,/edge\.example\.org/);
    assert.match(hopBox.textContent,/edge\.example\.org/);
    selection.removeAllRanges();
    peerFormat.value = 'svg';
    assert.ok(!detached.includes(graph) && !detached.includes(historyBox) && !detached.includes(historyScroll));
    peerHelp.click();
    hopCopy.focus();
    local[0].Ms = 3;
    window.refreshTrace();
    await flush();
    assert.equal(window.document.activeElement,hopCopy,'A refresh keeps focus inside the table');
    assert.deepEqual(wordRequests,[]);
    contact.querySelector('summary').click();
    assert.match(contact.querySelector('.trace-words').textContent,/Computing/);
    await new Promise(resolve => setTimeout(resolve,10));
    assert.deepEqual(wordRequests,[localKey,peerKey]);
    assert.deepEqual([...contact.querySelectorAll('.trace-words')].map(node => node.textContent),phrases);
    assert.equal(contact.querySelector('details details').open,false);
    const copies = contact.querySelectorAll('details .copy-button');
    assert.equal(copies.length,4);
    for (const [index,value] of [...phrases,localKey,peerKey].entries()) {
        copies[index].click();
        await flush();
        assert.equal(clipboard(),value);
    }
    contact.querySelector('details button:not(.copy-button)').click();
    await flush();
    assert.equal(calls.at(-1),'verify');
    // The full fingerprint remains authoritative when a key changes.
    expectedKey = peerKey.slice(0,-1) + '1';
    window.refreshTrace();
    await flush();
    assert.equal(find('#trace-contacts summary').textContent,'Key changed');
    assert.ok(find('#trace-contacts details details').open);
    assert.match(find('#trace-contacts details details').textContent,/Expected/);
    find('#trace-contacts details details .field-caption:last-of-type .copy-button').click();
    await flush();
    assert.equal(clipboard(),expectedKey);
    expectedKey = peerKey;
    window.refreshTrace();
    await flush();
    [...find('#trace-contacts').querySelectorAll('button')].find(b => b.textContent.startsWith('Always accept')).click();
    await flush();
    assert.match(find('#trace-contacts').textContent,/Disable saved auto-accept/);
    assert.equal(find('#trace-saved').hidden,false);
    find('#trace-saved summary').click();
    await new Promise(resolve => setTimeout(resolve,10));
    assert.equal(find('#trace-saved .trace-words').textContent,phrases[1]);
    let confirmation;
    window.confirm = message => { confirmation = message; return false; };
    [...find('#trace-saved').querySelectorAll('button')].find(b => b.textContent === 'Forget verified key').click();
    assert.match(confirmation,/disconnect all its sessions.*stops sharing/);
    assert.notEqual(calls.at(-1),'forget');
    find('#trace-saved button').click();
    await flush();
    assert.equal(find('#trace-saved').hidden,false,'Revoking auto-accept keeps the verified key');
    assert.doesNotMatch(find('#trace-saved').textContent,/Revoke auto-accept/);
    assert.match(find('#trace-saved').textContent,/Forget verified key/);
    failWords = true;
    expectedKey = undefined;
    secondLink = 'Connected';
    window.refreshTrace();
    await flush();
    assert.ok(find('#trace-contacts details details').open);
    assert.equal(find('#trace-contacts .trace-contact').querySelector('.trace-words'),null);
    assert.match(find('#trace-contacts .trace-hint').textContent,/full fingerprints/);
    failWords = false;
    const linkTab = () => find('#trace-tab-link small').textContent;
    assert.equal(linkTab(),'2/2 connected');
    assert.equal(find('#trace-tabs').querySelectorAll('[role=tab]').length,2,'One comparison and one peer links tab');
    const sections = find('#trace-comparison').querySelectorAll('.trace-panel');
    assert.equal(sections.length,2);
    assert.match(sections[0].textContent,/Local ↔ London/);
    assert.match(sections[1].textContent,/Local ↔ Seattle/);
    assert.match(sections[1].querySelector('svg').textContent,/192\.0\.2\.99/);
    assert.doesNotMatch(sections[0].textContent,/Seattle|192\.0\.2\.99/);
    sections[1].querySelector('.downloads button:last-child').click();
    const linkExport = await downloads.get('traceroute-peers.svg').text();
    assert.match(linkExport,/Seattle/);
    assert.doesNotMatch(linkExport,/London/);
    window.refreshTrace();
    await flush();
    assert.equal(secondLinkReads,0,'All peer links arrive in one selection');
    secondLink = 'Disconnected';
    window.refreshTrace();
    await flush();
    assert.equal(linkTab(),'1/2 connected');
    assert.match(sections[1].textContent,/Disconnected/);
    assert.equal(find('#trace-comparison .trace-panel'),sections[0]);
    secondLink = null;
    window.refreshTrace();
    await flush();
    assert.equal(linkTab(),'1/1 connected');
    assert.equal(sections[1].isConnected,false);
    assert.ok(find('#trace-tabs').compareDocumentPosition(find('#trace-comparison')) & window.Node.DOCUMENT_POSITION_FOLLOWING);
    assert.match(find('#trace-tabs [aria-selected=true]').textContent,/Peer link/);
    find('#trace-tabs button').click();
    await flush();
    assert.equal(calls.at(-1),'open');
    assert.match(find('#trace-tabs [aria-selected=true]').textContent,/203\.0\.113\.42/);
    assert.match(find('#trace-comparison').textContent,/203\.0\.113\.42/);
    assert.match(find('#trace-comparison svg').textContent,/Same first-hop IP/);
    assert.match(find('#trace-comparison').textContent,/first different reply at hop 2/);
    assert.equal(find('#trace-comparison svg').querySelectorAll('.trace-marker').length,6);
    firstHopLoss = true;
    window.refreshTrace();
    await flush();
    assert.doesNotMatch(find('#trace-comparison').textContent,/first different reply/);
    assert.equal(find('#trace-comparison svg').querySelectorAll('path[stroke-dasharray="4 4"]').length,2,
        'With one responder per hop, only the two timeout branches are dashed');
    firstHopLoss = 'multipath';
    window.refreshTrace();
    await flush();
    assert.doesNotMatch(find('#trace-comparison').textContent,/first different reply/);
    assert.equal(find('#trace-comparison svg').querySelectorAll('path[stroke-dasharray="4 4"]').length,2,
        'An isolated fork and merge have solid responder branches');
    firstHopLoss = 'parallel';
    window.refreshTrace();
    await flush();
    assert.equal(find('#trace-comparison svg').querySelectorAll('path[stroke-dasharray="4 4"]').length,3,
        'Consecutive forks have one dashed connection between the two sets of responders');
    firstHopLoss = false;
    const first = () => find('#trace-recipients input[value="A"]');
    const second = () => find('#trace-recipients input[value="B"]');
    assert.ok(!first().checked);
    assert.ok(!second().checked,'A newly connected peer must not join a selection automatically');
    const copy = find('#tool-copy-command'), copyReason = find('#tool-copy-reason');
    first().click();
    assert.ok(!copy.disabled && copyReason.hidden);
    copy.click();
    await flush();
    first().click();
    helpCatalog.resolve(JSON.parse(readAsset('help-catalog.json')));
    await flush();
    assert.match(clipboard(),/-Peer @\('192\.0\.2\.1:13581'\)/,'Keep the selection at click time while the catalog loads');
    assert.ok(!copy.disabled && copyReason.hidden);
    second().click();
    assert.ok(!copy.disabled && !copyReason.hidden);
    assert.match(copyReason.textContent,/same port/);
    copy.click();
    await flush();
    assert.match(clipboard(),/-Peer @\('192\.0\.2\.3:13582'\)/);
    second().click();
    assert.ok(!copy.disabled && copyReason.hidden);
    copy.click();
    await flush();
    const localCommand = clipboard();
    assert.match(localCommand,/^Invoke-NetworkTraceroute\b/,find('#problem').textContent);
    assert.match(localCommand,/-ResolveDns\b/);
    assert.doesNotMatch(localCommand,/-Peer\b/);
    const ticket = 'trace-ticket';
    agentUpdate({prefills:[{ticket,tool:'traceroute',values:{Peers:['A']}}]});
    await flush();
    assert.ok(first().checked && !second().checked);
    assert.equal(find('#settings').dataset.agentTicket,ticket);
    assert.ok(find('#settings .actions button[type="submit"]').disabled);
    delete find('#settings').dataset.agentHold;
    second().click();
    assert.ok(!copy.disabled && !copyReason.hidden);
    copy.click();
    await flush();
    assert.match(clipboard(),/-Peer @\('192\.0\.2\.1:13581', '192\.0\.2\.3:13582'\)/);
    assert.match(clipboard(),/-DisplayName 'Test host'/);
    assert.match(clipboard(),/-ResolveDns\b/);
    assert.doesNotMatch(clipboard(),/PeerFingerprint|incoming|London|Seattle/);
    sharedEndpoint = firstHopLoss = true;
    window.refreshTrace();
    await flush();
    assert.ok(!copy.disabled && !copyReason.hidden);
    assert.match(copyReason.textContent,/Correct their addresses before replaying/);
    copy.click();
    await flush();
    assert.match(clipboard(),/-Peer @\('192\.0\.2\.1:13581', '192\.0\.2\.1:13581'\)/);
    sharedEndpoint = firstHopLoss = false;
    const target = find('#settings input[name="Destination"]');
    const startTrace = find('#settings .actions button[type="submit"]');
    target.value = 'example.org';
    target.dispatchEvent(new window.Event('input',{bubbles:true}));
    assert.ok(startTrace.disabled);
    await new Promise(resolve => setTimeout(resolve,200));
    assert.ok(!startTrace.disabled,'Start trace becomes available after destination validation');
    startTrace.click();
    await flush();
    assert.deepEqual(comparisonRequest.peers,['A','B']);
    assert.equal(find('#settings').dataset.agentTicket,undefined);
    assert.equal(comparisonRequest.rounds,0);
    assert.equal(comparisonRequest.probe,'Auto');
    assert.equal(comparisonRequest.target,'example.org');
    assert.equal(find('#trace-tabs').querySelectorAll('[role=tab]').length,2);
    assert.match(find('#trace-tabs [aria-selected=true]').textContent,/2 peers/);
    assert.match(find('#trace-comparison svg').textContent,/Seattle/);
    const labels = [...find('#trace-comparison svg').querySelectorAll('text')].map(t => t.textContent);
    assert.deepEqual(labels.filter(t => t.startsWith('Hop ')),['Hop 1','Hop 2']);
    assert.equal(labels.filter(t => t === 'Destination').length,1);
    assert.ok(labels.includes('hop 3 · 50% replies'),'An isolated loss retains the shared destination and its reply rate');
    const hopTable = protocol => [...find('#trace-comparison').querySelectorAll('.trace-hops')]
        .find(item => item.querySelector('summary').textContent.startsWith(protocol));
    const hopRows = protocol => [...hopTable(protocol).querySelectorAll('tbody tr')].map(row =>
        [...row.cells].map(cell => cell.textContent));
    assert.deepEqual(hopRows('ICMP'),[
        ['1','● Local','192.0.2.254','100%','3','3','3','3','0','—'],
        ['1','■ London','192.0.2.254','100%','3','3','3','3','0','—'],
        ['1','◆ Seattle','192.0.2.254','100%','3','3','3','3','0','—'],
        ['2','● Local','198.51.100.1','100%','3','3','3','3','0','—'],
        ['2','■ London','198.51.100.2','100%','3','3','3','3','0','—'],
        ['2','◆ Seattle','No reply','100% unanswered','—','—','—','—','—','—'],
        ['3','● Local',destination + 'Destination','100%','3','3','3','3','0','—'],
        ['3','■ London',destination + 'Destination','50%','3','3','3','3','0','—'],
        ['3','■ London','No reply','50% unanswered','—','—','—','—','—','—'],
        ['3','◆ Seattle',destination + 'Destination','100%','3','3','3','3','0','—']
    ]);
    assert.deepEqual(hopRows('UDP'),[['2','◆ Seattle','198.51.100.3','100%','11','7','9','11','2',
        'DestinationHostUnreachable by 198.51.100.3']],
        'Each protocol has its own table');
    const hopRegion = hopTable('ICMP').querySelector('.scroll');
    assert.equal(hopRegion.getAttribute('role'),'region');
    assert.equal(hopRegion.tabIndex,0);
    assert.ok([...hopRegion.querySelectorAll('thead th')].every(cell => cell.scope === 'col'));
    assert.ok([...hopRegion.querySelectorAll('tbody th')].every(cell => cell.scope === 'row'));
    hopRegion.querySelector('.copy-button').click();
    await flush();
    assert.equal(clipboard(),'192.0.2.254');
    rawCounts.click();
    assert.equal(hopRows('ICMP')[8][3],'1/2 unanswered');
    assert.match(find('#trace-comparison svg').textContent,/■ Londonhop 3 · 1\/2 replies/);
    assert.ok(labels.includes('London'));
    assert.match(find('#trace-comparison [data-protocol="UDP"] svg').textContent,/198\.51\.100\.3/);
    assert.doesNotMatch(find('#trace-comparison [data-protocol="ICMP"] svg').textContent,/198\.51\.100\.3/);
    assert.match(find('#trace-comparison .trace-hint').textContent,/missing or expired/);
    assert.equal(find('#trace-comparison .trace-history tbody').rows.length,12);
    const timeline = find('#trace-comparison input[type=range]');
    timeline.value = '1';
    timeline.dispatchEvent(new window.Event('input'));
    assert.match(timeline.parentElement.textContent,/Through round 1/);
    timeline.dispatchEvent(new window.Event('change'));
    timeline.parentElement.querySelector('button').click();
    assert.equal(timeline.value,timeline.max);
    timeline.value = '1';
    timeline.dispatchEvent(new window.Event('change'));
    assert.equal(find('#trace-comparison .trace-history tbody').rows.length,9);
    const sourceKeys = find('#trace-comparison .downloads input[type=checkbox]');
    assert.equal(sourceKeys.labels[0].textContent.trim(),'Include source keys');
    assert.equal(sourceKeys.checked,true);
    assert.match(hopTable('ICMP').querySelector('caption').textContent,/through round 1/);
    assert.equal(hopRows('ICMP').length,9,'Replay updates the table');
    assert.ok(hopTable('UDP').hidden);
    find('#trace-comparison .downloads button').click();
    await flush();
    assert.equal(chooser.open,true);
    assert.match(find('#path-filename').value,/^traceroute-peers-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}Z\.csv$/);
    assert.equal(find('#path-select').textContent,'Save CSV');
    find('#path-cancel').click();
    assert.equal(saveRequest,undefined);
    find('#trace-comparison .downloads button:last-child').click();
    const comparison = await downloads.get('traceroute-peers.svg').text();
    assert.match(comparison,/through round 1/);
    assert.doesNotMatch(comparison,/198\.51\.100\.3/);
    assert.doesNotMatch(find('#trace-comparison svg').textContent,/198\.51\.100\.3/);
    assert.doesNotMatch(find('#trace-comparison').textContent,/Seattle · Completed · first different/);
    assert.equal(find('#trace-comparison svg').querySelectorAll('.trace-marker').length,8);
    assert.equal(find('#trace-comparison svg').querySelectorAll('path[stroke-dasharray="4 4"]').length,2,
        'A completely silent intermediate hop connects both ways with dashed lines');
    find('#trace-contacts .trace-contact .trace-actions button:last-child').click();
    await flush();
    assert.deepEqual(calls.slice(-2),['disconnect','view']);
    assert.match(find('#trace-comparison svg').textContent,/192\.0\.2\.3/);
    assert.equal(find('#trace-comparison .trace-history tbody').rows.length,5);
    const aligned = find('#trace-comparison svg');
    assert.doesNotMatch(aligned.textContent,/Reply after timeout/);
    const alignedText = [...aligned.querySelectorAll('text')].map(t => t.textContent);
    assert.equal(alignedText.filter(t => t === destination).length,1);
    assert.equal(alignedText.filter(t => t === 'Destination').length,1);
    assert.ok(alignedText.includes('● Local') && alignedText.includes('hop 2 · 1/1 replies'));
    assert.ok(alignedText.includes('◆ Seattle') && alignedText.includes('hop 3 · 1/1 replies'));
    assert.ok(aligned.querySelector('path[stroke-dasharray="none"][d*=" H"]'),
        'The shorter path crosses empty space without implying a missing router');
    find('#trace-comparison .downloads button:last-child').click();
    const exported = await downloads.get('traceroute-peers.svg').text();
    assert.match(exported,/hop 2 · 1\/1 replies/);
    assert.match(exported,/hop 3 · 1\/1 replies/);
    assert.match(exported,/Latency: minimum \/ average \/ maximum/);
    assert.match(exported,/◆<\/tspan> Seattle · 192\.0\.2\.3</);
    timeline.value = timeline.max;
    timeline.dispatchEvent(new window.Event('change'));
    assert.equal(find('#trace-comparison .trace-history tbody').rows.length,8);
    const replay = find('#trace-comparison svg');
    assert.doesNotMatch(replay.textContent,/Reply after timeout/);
    assert.equal([...replay.querySelectorAll('text')].filter(t => t.textContent === destination).length,1,
        'A missed destination reply must not split the shared destination');
    assert.match(replay.textContent,/● Localhop 2 · 1\/2/);
    assert.match(replay.textContent,/◆ Seattlehop 3 · 1\/1/);
    rawCounts.click();
    assert.match(replay.textContent,/● Localhop 2 · 50%/);
    find('#trace-comparison .downloads button:last-child').click();
    assert.match(await downloads.get('traceroute-peers.svg').text(),/50%/);
    archived = true;
    window.refreshTrace();
    await flush();
    const meter = find('#trace-modes progress');
    assert.equal(meter.value / meter.max,1/64);
    assert.equal(meter.getAttribute('aria-label'),'Sample buffer');
    assert.match(meter.parentElement.textContent,/Sample buffer · 1\.6%/);
    assert.match(meter.parentElement.querySelector('.help-text').textContent,
        /unsaved probes across all traces.*oldest samples are dropped.*Save CSV writes samples to disk and frees buffer space/);
    rawCounts.click();
    assert.match(meter.parentElement.textContent,/Sample buffer · 1 \/ 64 MiB/);
    assert.match(find('#trace-comparison svg').textContent,/1000\/1005/);
    assert.match(find('#trace-comparison svg').textContent,/2 \/ 4 \/ 17/);
    assert.deepEqual(hopRows('ICMP').filter(row => row[1] === '● Local').map(row => row.slice(2)),[
        ['192.0.2.1Destination','1000/1005','5','2','4','17','3','—'],
        ['No reply','5/1005 unanswered','—','—','—','—','—','—']
    ],'The table keeps totals for probes that are no longer retained');
    assert.deepEqual(hopRows('UDP').find(row => row[1] === '● Local'),
        ['2','● Local','198.51.100.3','30/30','8','3','6','10','2','DestinationProhibited by 198.51.100.3']);
    const selectedSourceKeys = find('#trace-comparison .downloads input[type=checkbox]');
    assert.equal(selectedSourceKeys.checked,true);
    selectedSourceKeys.click();
    window.refreshTrace();
    await flush();
    assert.equal(find('#trace-comparison .downloads input[type=checkbox]'),selectedSourceKeys);
    assert.equal(selectedSourceKeys.checked,false);
    find('#trace-comparison .downloads button').click();
    await flush();
    find('#path-items button').click();
    await flush();
    assert.equal(find('#path-select').textContent,'Append CSV');
    find('#path-select').click();
    await flush();
    assert.equal(saveRequest.trace,'second');
    assert.equal(saveRequest.selectedPeer,'B');
    assert.equal(saveRequest.file,'trace.csv');
    assert.equal(saveRequest.directory,'/tmp');
    assert.ok(saveRequest.append);
    assert.equal(saveRequest.omitSourceKey,true);
    assert.ok(find('#trace-comparison .downloads button').disabled);
    assert.match(find('#trace-comparison').textContent,/Recording to \/tmp\/trace.csv/);
    const restart = find('#trace-current button');
    assert.equal(restart.textContent,'Restart trace');
    restart.click();
    await flush();
    assert.deepEqual(comparisonRequest.peers,['B']);
    assert.equal(comparisonRequest.target,destination);
    assert.equal(comparisonRequest.probe,'Both');
    assert.equal(comparisonRequest.rounds,0);
    assert.equal(comparisonRequest.hops,17);
    assert.equal(comparisonRequest.timeout,650);
    find('#trace-tabs [aria-selected=true] + .trace-close').click();
    await flush();
    assert.equal(calls.at(-1),'close');
    assert.ok(find('#trace-tabs').hidden,find('#trace-tabs').textContent + find('#trace-error').textContent);
    assert.ok(find('#trace-recipients').hidden);
    startTrace.click();
    await flush();
    assert.match(find('#trace-tabs [aria-selected=true]').textContent,/Local/);
    assert.match(find('#trace-local table').textContent,/203\.0\.113\.42/);
    const soloSave = find('#trace-local .downloads button:nth-child(2)');
    assert.equal(soloSave.textContent,'Save CSV');
    soloSave.click();
    await flush();
    const filename = find('#path-filename');
    filename.value = 'solo.csv';
    filename.dispatchEvent(new window.Event('input'));
    await flush();
    find('#path-select').click();
    await flush();
    assert.equal(saveRequest.file,'solo.csv');
    assert.equal(saveRequest.trace,'test-local');
    assert.equal(saveRequest.selectedPeer,'');
    assert.equal(saveRequest.append,false);
    assert.equal(saveRequest.omitSourceKey,undefined);
    assert.ok(soloSave.disabled);
    assert.equal(meter.value,0);
    assert.match(meter.parentElement.textContent,/Sample buffer · 0 \/ 64 MiB/);
    assert.match(find('#trace-local .trace-recording-status').textContent,/Recording to \/tmp\/solo.csv/);
    const beforeStream = calls.length;
    const nav = find('#nav a[href="#traceroute"]');
    const incoming = {id:'C',key:peerKey,endpoint:'192.0.2.3',status:'Awaiting approval',traces:[]};
    const live = {id:'test-local',target:destination,state:'Running',rows:[
        ...Array.from({length:29},(_,i) => ({...gap,Hop:i+1})),
        {...final,Hop:30,LastMs:47}
    ]};
    pushTrace({revision:1,key:localKey,peers:[incoming],locals:[live]},{running:true,waiting:1});
    assert.ok(nav.hasAttribute('data-running'));
    assert.equal(nav.dataset.waiting,'1');
    assert.match(find('#trace-requests').textContent,/Review pairing/);
    assert.match(find('#trace-local table').textContent,/47/);
    assert.match(find('#trace-tabs [aria-selected=true]').textContent,/Running/);
    await flush();
    assert.ok(find('#trace-local .scroll').classList.contains('compact'));
    assert.equal(find('#trace-local .show-rows').textContent,'Show all rows');
    pushTrace({revision:2,peers:[],locals:[{...live,state:'Stopped',canClose:true}]},{running:false,waiting:0});
    assert.equal(nav.dataset.waiting,undefined);
    assert.match(find('#trace-tabs [aria-selected=true]').textContent,/Stopped/);
    await flush();
    assert.equal(find('#trace-local .scroll').classList.contains('compact'),false);
    assert.equal(find('#trace-local .show-rows'),null);
    await new Promise(resolve => setTimeout(resolve,2300));
    assert.equal(calls.length,beforeStream,'Events and idle time must not poll the workspace');
    events.onmessage({data:JSON.stringify({reset:true,monitors:[],dnsTabs:[],runs:[
        {tool:'traceroute',slot:'traceroute',status:'Running',omitted:0,rows:workerRows}
    ]})});
    await flush();
    assert.deepEqual(calls.slice(beforeStream),['view']);
    assert.match(find('#trace-tabs [aria-selected=true]').textContent,/Completed/);
    target.value = destination;
    find('#trace-current button').click();
    await flush();
    assert.equal(find('#trace-tabs').querySelectorAll('[role=tab]').length,1);
    assert.match(find('#trace-tabs [aria-selected=true]').textContent,/Running/);
    const previousRuns = find('#trace-modes select');
    assert.equal(previousRuns.hidden,false);
    previousRuns.value = 'test-local';
    previousRuns.dispatchEvent(new window.Event('change'));
    await flush();
    find('#trace-tabs .trace-close').click();
    await flush();
    assert.equal(calls.at(-1),'closeLocal');
    rawCounts.click();
    assert.ok(meter.isConnected && !meter.parentElement.hidden);
    assert.equal(find('#tool-workspace').hidden,false);
    assert.match(icmp.querySelector('svg').textContent,/75% replies/);
    testTraceGraphLayout(window,destination);
    const snapshots = [];
    const previousFetch = window.fetch;
    window.fetch = async (path,options) => {
        if (!path.startsWith('/agent/trace-graph/')) return previousFetch(path,options);
        assert.equal(options.headers['X-Network-Tools'],'1');
        snapshots.push(options.body);
        return {ok:true};
    };
    const trace = {endpoint:destination,kind:'comparison',sources:['Local','Test peer'].map(name => ({
        name,status:'Running',rows:[{Protocol:'ICMP',Hop:1,Sent:700,Received:699,
            Responders:[{Address:destination,Reached:true,Received:699,Min:1,Sum:1398,Max:3}]}]
    }))};
    const jobs = ['svg','png'].map(format => ({id:format,format,trace}));
    agentUpdate({graphs:jobs});
    agentUpdate({graphs:jobs});
    await flush();
    assert.deepEqual(snapshots.map(blob => blob.type),['image/svg+xml','image/png']);
    assert.match(await snapshots[0].text(),/Test peer/);
    assert.match(await snapshots[0].text(),/1 \/ 2 \/ 3/);
    assert.ok(icmp.isConnected,'Agent snapshots leave the worker display intact');
    assert.doesNotMatch(find('#results .downloads').textContent,/Save CSV/);
    window.fetch = previousFetch;
    window.history.replaceState(null,'','#subnetcalc');
    window.dispatchEvent(new window.Event('hashchange'));
    await flush();
    assert.equal(find('#trace-modes').hidden,true);
    pushTrace(undefined,{running:true,waiting:2});
    assert.equal(nav.dataset.waiting,'2');
    assert.match(nav.getAttribute('aria-label'),/running, pending peer requests: 2/);
}

const rendererTests = {dns:testDns, monitor:testMonitor, bandwidth:testBandwidth, dhcp:testDhcp, syslog:testSyslog, traceroute:testTraceroute};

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

async function exerciseUi(fixture, catalogSnapshot, whoisEditBeforeReset = false) {
    const isRendererTest = fixture === '--renderer';
    const renderer = isRendererTest ? process.argv[3] : undefined;
    if (isRendererTest) assert.ok(Object.hasOwn(rendererTests,renderer),'Unknown renderer test: ' + renderer);
    const initialTool = renderer || (fixture === 'whois' ? 'whois' : catalogSnapshot ? 'dhcpserver' : fixture === 'startup-capabilities' ? 'tftpclient' : 'bandwidth');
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
        if (renderer === 'traceroute') Object.assign(catalog.discoveryAccess,{raw:false,canElevate:true});
        catalog.fields.InterfaceName.options = ['Fallback adapter','XDP adapter'];
        let finishCapabilities;
        let capabilityRequests = 0;
        const capabilities = new Promise(resolve => { finishCapabilities = resolve; });
        if (fixture === 'startup-capabilities') {
            catalog.dhcpTabLimit = 2;
            catalog.dhcpAccess = {available:false,windows:true,canElevate:true};
            if (catalogSnapshot) {
                catalog.capabilitiesRefreshAfter = Date.now() +
                    {warm:30000,queue:1500,expiring:1500,'expiring-shutdown':1500,'expiring-reconnect':1500,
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

        const linux = fixture?.startsWith('linux-');
        const windowsWifi = fixture === 'windows-sender-wifi-approval';
        const windowsSender = windowsWifi || ['windows-sender-approval','windows-sender-adapter-approval'].includes(fixture);
        const dhcpNpcapStart = fixture === 'windows-dhcp-npcap-start';
        const npcapRefreshTool = {'windows-dhcp-npcap-refresh':'dhcp','windows-bandwidth-npcap-refresh':'bandwidth'}[fixture];
        const bandwidthInterop = fixture === 'windows-bandwidth-npcap-interop-refresh';
        const bandwidthOptIn = fixture === 'windows-bandwidth-npcap-opt-in-refresh';
        const npcapRefresh = npcapRefreshTool || bandwidthInterop || bandwidthOptIn;
        const launches = [];
        const approvals = [];
        const approvalFailures = [];
        let finishApproval;
        if (linux) {
            catalog.dhcpAccess = {available:false,windows:false,canElevate:true};
            catalog.dhcpServerAccess = {available:false,canElevate:true};
            catalog.discoveryAccess = {windows:false,raw:false,canElevate:true,npcap:{},captureProtocols:['ARP','LLDP','CDP']};
            catalog.tools.find(t => t.id === 'dhcpserver').overrides.InterfaceName.options = ['Test adapter'];
        }
        if (fixture === 'linux-discovery-family-approval') {
            catalog.capabilitiesPending = true;
            Object.assign(catalog.udpBind,{available:false,firstUnprivilegedPort:2000});
            catalog.discoveryAccess.udpPorts = {HSRP:[1985,2029],UBNT:[10001]};
        }
        if (windowsSender) catalog.dhcpAccess = {windows:true,available:false,canElevate:true};
        if (dhcpNpcapStart || npcapRefresh) {
            Object.assign(catalog.dhcpAccess,{available:false,canElevate:true,automaticAdapter:'XDP adapter'});
            const npcap = dhcpNpcapStart ? {available:true} : {
                available:false,requiresElevation:true,reason:'Npcap requires administrator network access.'
            };
            catalog.discoveryAccess.npcap = npcap;
            for (const field of [catalog.fields.UseNpcap,catalog.tools.find(t => t.id === 'bandwidth').overrides.UseNpcap]) {
                Object.assign(field,{disabled:!npcap.available,disabledReason:npcap.reason});
            }
            if (npcapRefresh) catalog.capabilitiesRefreshAfter = Date.now() - 1;
        }
        if (fixture === 'more-options') {
            const windows = process.argv[3] === 'windows';
            const npcap = {available:false,reason:'Npcap is not installed.'};
            catalog.dhcpAccess = {available:true,windows,xdp:{available:false,reason:'XDP is not installed.'}};
            catalog.discoveryAccess = {windows,raw:true,pktmon:windows,npcap};
            for (const field of [catalog.fields.UseNpcap,catalog.tools.find(t => t.id === 'bandwidth').overrides.UseNpcap]) {
                Object.assign(field,{disabled:true,disabledReason:npcap.reason});
            }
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
        const ntpLookups = [], ntpStarts = [];
        window.fetch = async (path,options) => {
            if (path.startsWith('/tools/snmp/')) {
                tabRequests.push(path);
                if (path === '/tools/snmp/add') return {ok:true,json:async () => ({slot:secondSlot})};
                snmpActions.push(JSON.parse(options.body));
                return {ok:true};
            }
            if (path === '/tools.json?startup=1' && fixture !== 'startup-capabilities') return {ok:true,json:async () => catalog};
            if (path === '/shutdown') return {ok:true};
            if (fixture === 'whois' && path === '/help/catalog') return {ok:true,json:async () => JSON.parse(readAsset('help-catalog.json'))};
            if (fixture === 'whois' && path === '/tools/validate') {
                const validation = JSON.parse(options.body);
                launches.push(validation);
                if (validation.kind === 'whois-endpoint') {
                    const {server,protocol,port} = JSON.parse(validation.value);
                    if (server === 'https://rdap.example:8043/' && (protocol === 'Whois' || port === '43')) {
                        return {ok:true,json:async () => ({ok:false,message:'Fixture endpoint conflict'})};
                    }
                }
                return {ok:true,json:async () => ({ok:true})};
            }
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
                    Dns:{}, Dhcp:[], System:{OSName:'Windows 11 Pro',OS:'Microsoft Windows 10.0.26300',
                        NetworkToolsVersion:'1.5.0',PowerShellVersion:'7.6.0',DotNetVersion:'10.0.1',Disks:[]}
                })};
            }
            if (fixture === 'ntp-dhcp') {
                if (path === '/tools/validate') {
                    const {kind,value} = JSON.parse(options.body);
                    assert.equal(kind,'ntp-servers');
                    return {ok:true,json:async () => value === '10.1' ?
                        {ok:false,message:'Enter four decimal octets.'} : {ok:true}};
                }
                if (path === '/ntp/dhcp-servers') {
                    assert.equal(options.headers['X-Network-Tools'],'1');
                    const reply = Promise.withResolvers();
                    ntpLookups.push(found => reply.resolve(found ? {ok:true,json:async () => found} : {ok:false,status:503}));
                    return reply.promise;
                }
                if (path === '/tools/ntp/start') {
                    ntpStarts.push(JSON.parse(options.body));
                    return {ok:true};
                }
            }
            if (path === '/certificate-tools/convert') return {ok:false,status:400,text:async () => truncationError};
            if (path === '/ntp/dhcp-servers') return {ok:true,json:async () => ({
                servers:[{Server:'192.0.2.123',Source:'DHCP on Test adapter'}],problem:null
            })};
            if (path === '/tools/ntp/start') {
                launches.push({path,args:JSON.parse(options.body)});
                return {ok:true};
            }
            if (linux && path === '/tools/validate') {
                const {kind,value} = JSON.parse(options.body);
                if (kind === 'ntp-server-fault') return {ok:true,json:async () => ({
                    ok:true, sourcePort:{'SOURCEPORT\t812 # reply port':812,'sourceport 1024':1024,'sourceport other':0}[value]
                })};
                return {ok:true,json:async () => value === '127.1' ?
                    {ok:false,message:'Enter four decimal octets.'} : {ok:true}};
            }
            if ((linux || windowsSender) && path === '/network/access/start') {
                approvals.push(options.headers['X-Network-Tools-Grant-Tool']);
                if (approvalFailures.length) {
                    const failure = approvalFailures.shift();
                    return new Promise(resolve => { finishApproval = () => resolve({ok:false,status:409,text:async () => failure}); });
                }
                return {ok:true,json:async () => ({State:'Active'})};
            }
            if (linux && path === '/trace/peers') {
                const args = JSON.parse(options.body);
                if (args.action === 'local') launches.push({path,args});
                return {ok:true,json:async () => ({})};
            }
            if ((linux || windowsSender) && /^\/tools\/(dhcp(?:server)?|discovery(?:-sender)?|ntpserver|syslog)(?:\/[a-f0-9]{32})?\/start$/.test(path)) {
                launches.push({path,headers:options.headers,args:JSON.parse(options.body)});
                return {ok:true};
            }
            if (bandwidthInterop && path === '/tools/bandwidth/start') {
                launches.push({path,args:JSON.parse(options.body)});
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
                if (windowsSender) return {ok:true,json:async () => ({
                    windows:true,adapters:['Test adapter'],automaticAdapter:'Test adapter',adapterReason:'',udpReason:'',
                    ethernetReason:'XDP cannot open the selected adapter.',npcapAvailable:false,npcapRequiresElevation:true,
                    npcapReason:'This Npcap installation requires administrator network access.',
                    xdpEligible:!windowsWifi,xdp:{usable:fixture === 'windows-sender-adapter-approval',canElevate:windowsWifi}
                })};
                const usable = path.includes('XDP+adapter');
                return {ok:true,json:async () => ({
                    adapters:['Fallback adapter','XDP adapter'],automaticAdapter:'Fallback adapter',
                    adapterReason:'',udpReason:'',ethernetReason:usable ? '' : 'XDP unavailable.',
                    npcapAvailable:true,xdpEligible:true,xdp:{usable}
                })};
            }
            throw Error('Unexpected request to ' + path);
        };
        window.EventSource = class {
            constructor() { events = this; }
            close() {}
        };
        window.eval(['host-info.js','discovery.js','snmp.js','certificate-tools.js','certificate-requests.js','traceroute.js','trace-peers.js','ntp.js','help.js','app.js'].map(readAsset).join('\n') +
            '\nwindow.refreshTrace = () => setTraceWorkspace(true);\nwindow.traceLayout = {traceComparisonGraph,traceSourceStyle,trimSilentHops,createTraceHopTable};\nwindow.timestampedName = timestampedName;\nwindow.downloadTable = downloadTable;');
        await flush();
        const find = selector => window.document.querySelector(selector);
        assert.ok(events?.onopen,'The web app did not initialize: ' + find('#problem').textContent);
        if (fixture === 'whois') {
            events.onopen();
            const form = find('#settings');
            const protocolHelp = catalog.tools.find(tool => tool.id === 'whois').overrides.Protocol.help;
            assert.match(protocolHelp,/RDAP for an HTTP\(S\) URL.*cleartext WHOIS for a bare hostname/);
            const input = form.elements.Target;
            assert.match(find('#results').textContent,/Enter a domain, IP address, network prefix, or ASN/);
            if (whoisEditBeforeReset) {
                input.value = 'draft.example';
                input.dispatchEvent(new window.Event('input',{bubbles:true}));
            }
            const deliverReset = () => events.onmessage({data:JSON.stringify({reset:true,monitors:[],dnsTabs:[],runs:[{
                id:'whois-restored',tool:'whois',slot:'whois',status:'Completed',omitted:0,
                settings:{Target:'saved.example',Protocol:'Rdap',Server:'https://restored.example/rdap/',Port:8443,TimeoutSeconds:17},
                rows:[{Target:'saved.example',TargetType:'Domain',Protocol:'Rdap',LookupStatus:'Found'}]
            }]})});
            deliverReset();
            const target = whoisEditBeforeReset ? 'draft.example' : 'saved.example';
            assert.equal(input.value,target);
            assert.equal(form.elements.Protocol.value,'Rdap');
            assert.equal(form.elements.Server.value,'https://restored.example/rdap/');
            assert.equal(form.elements.Port.value,'8443');
            assert.equal(form.elements.TimeoutSeconds.value,'17');
            find('#tool-copy-command').click();
            await flush();
            assert.equal(copied,`Invoke-WhoisQuery -Target '${target}' -Protocol 'Rdap' -Server 'https://restored.example/rdap/' -Port 8443 -TimeoutSeconds 17`);
            input.value = 'changed.example';
            input.dispatchEvent(new window.Event('input',{bubbles:true}));
            deliverReset();
            assert.equal(input.value,'changed.example');
            if (whoisEditBeforeReset) return;
            input.value = 'example.com';
            input.dispatchEvent(new window.Event('input',{bubbles:true}));
            await new Promise(resolve => setTimeout(resolve,400));
            assert.ok(launches.some(validation => validation.kind === 'whois-target' && validation.value === 'example.com'));
            const edit = async (field,value,event = 'input') => {
                form.elements[field].value = value;
                form.elements[field].dispatchEvent(new window.Event(event,{bubbles:true}));
                await new Promise(resolve => setTimeout(resolve,200));
            };
            await edit('Port','');
            await edit('Server','https://rdap.example:8043/');
            assert.equal(form.elements.Server.getAttribute('aria-invalid'),null);
            await edit('Protocol','Whois','change');
            assert.deepEqual(JSON.parse(launches.at(-1).value),{server:'https://rdap.example:8043/',protocol:'Whois',port:''});
            assert.equal(form.elements.Server.getAttribute('aria-invalid'),'true');
            await edit('Protocol','Rdap','change');
            await edit('Port','43');
            assert.deepEqual(JSON.parse(launches.at(-1).value),{server:'https://rdap.example:8043/',protocol:'Rdap',port:'43'});
            assert.equal(form.elements.Server.getAttribute('aria-invalid'),'true');
            await edit('Port','8043');
            assert.equal(form.elements.Server.getAttribute('aria-invalid'),null);
            const raw = '{"objectClassName":"domain","ldhName":"example.com","notice":"<img src=x>"}';
            const deliver = () => events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[{
                id:'whois-test',tool:'whois',slot:'whois',status:'Completed',omitted:0,settings:{Target:'example.com'},
                rows:[{Target:'example.com',TargetType:'Domain',Protocol:'Rdap',LookupStatus:'Found',Registrar:'<img src=x>',
                    ReferralChain:['https://rdap.example/domain/example.com'],Raw:raw}]
            }]})});
            deliver();
            assert.match(find('.whois-result').textContent,/Registration found/);
            assert.match(find('.whois-result').textContent,/Referral chain/);
            assert.equal(find('.whois-result img'),null);
            const fold = find('.whois-raw');
            assert.equal(fold.open,false);
            assert.equal(fold.querySelector('pre'),null);
            fold.open = true;
            fold.dispatchEvent(new window.Event('toggle'));
            assert.equal(fold.querySelector('pre').textContent,raw);
            assert.equal(fold.querySelector('img'),null);
            find('.whois-raw .copy-value button').click();
            await flush();
            assert.equal(copied,raw);
            find('.whois-result [aria-label="Copy result"]').click();
            await flush();
            assert.match(copied,/Referral chain: https:\/\/rdap\.example\/domain\/example\.com/);
            find('#tool-copy-command').click();
            await flush();
            assert.match(copied,/Invoke-WhoisQuery -Target 'example\.com'/);
            deliver();
            assert.equal(find('.whois-raw').open,true);
            return;
        }
        if (catalogSnapshot) {
            const hasAdapter = name => Array.from(find('#settings').elements.InterfaceName.options).some(option => option.value === name);
            assert.equal(hasAdapter('Test adapter'),true);
            assert.equal(capabilityRequests,0);
            events.onopen();
            await flush();
            assert.equal(capabilityRequests,['stale','queue-shutdown'].includes(catalogSnapshot) ? 1 : 0);
            if (catalogSnapshot === 'expiring-reconnect') {
                events.onerror?.();
                await new Promise(resolve => setTimeout(resolve,1800));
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
                await new Promise(resolve => setTimeout(resolve,1800));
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
                await new Promise(resolve => setTimeout(resolve,1800));
                assert.equal(capabilityRequests,1,'The snapshot expiry started a second capability request.');
                finishCapabilities({adapters:['New adapter'],serverAdapters:['New adapter'],
                    automaticAdapter:'New adapter',npcap:{available:true},listenAddresses:[],xdp:{available:true,installed:true}});
                await new Promise(resolve => setTimeout(resolve,50));
                assert.equal(capabilityRequests,1);
            }
            if (catalogSnapshot === 'expiring') {
                await new Promise(resolve => setTimeout(resolve,1800));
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
            const payload = {dns:'dns', monitor:'monitor', bandwidth:'live', dhcp:'rows', traceroute:'rows'}[renderer];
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
            const agentUpdate = agent => events.onmessage({data:JSON.stringify({
                monitors:[],dnsTabs:[],runs:[],agent:{recent:[],prefills:[],...agent}
            })});
            await rendererTests[renderer]({find, update, startDhcp, window, catalog, clipboard:() => copied, agentUpdate, events});
            return;
        }

        const publishAccess = (networkAccess = 'Inactive',extra = {}) => events.onmessage({data:JSON.stringify({
            networkAccess,monitors:[],dnsTabs:[],runs:[],...extra
        })});
        if (dhcpNpcapStart) {
            await navigate('dhcp');
            publishAccess();
            const form = find('#settings');
            const {UseEthernet,UseNpcap} = form.elements;
            const start = form.querySelector('button[type="submit"]');
            assert.equal(start.disabled,true);
            assert.equal(UseNpcap.disabled,false);
            UseNpcap.click();
            assert.equal(start.disabled,false,'Selecting available Npcap enables Start immediately');
            UseEthernet.click();
            assert.equal(UseNpcap.checked,false);
            assert.equal(start.disabled,true,'Switching away from Npcap requires approval again');
            UseNpcap.click();
            assert.equal(UseEthernet.checked,false);
            assert.equal(start.disabled,false);
            UseNpcap.click();
            assert.equal(start.disabled,true,'Clearing Npcap disables Start immediately');
            return;
        }
        const refreshNpcapCapabilities = async () => {
            await flush();
            assert.equal(capabilityRequests,1);
            finishCapabilities({adapters:['XDP adapter'],serverAdapters:[],automaticAdapter:'XDP adapter',
                npcap:catalog.discoveryAccess.npcap,listenAddresses:[],xdp:{available:true}});
            await flush();
        };
        if (bandwidthInterop || bandwidthOptIn) {
            publishAccess(bandwidthInterop ? 'Active' : 'Inactive');
            const form = find('#settings');
            const {UseNpcap,Interop,InteropArgs} = form.elements;
            const option = UseNpcap.closest('.npcap-option');
            assert.equal(UseNpcap.disabled,false);
            UseNpcap.click();
            assert.equal(UseNpcap.checked,true);
            const selectMode = mode => {
                Interop.value = mode;
                Interop.dispatchEvent(new window.Event('change',{bubbles:true}));
            };
            if (bandwidthOptIn) {
                const access = form.querySelector('[data-windows-elevation]');
                for (const protocol of ['iperf3','btest']) {
                    selectMode(protocol);
                    assert.equal(access.hidden,true,protocol + ' hides the network access action immediately');
                    selectMode('');
                    assert.equal(access.hidden,false,'Native mode restores the network access action immediately');
                }
            }
            const mode = process.argv[3];
            if (bandwidthInterop) selectMode(mode);
            await refreshNpcapCapabilities();
            assert.equal(UseNpcap.checked,true,bandwidthInterop ?
                'A refresh retains the native Npcap selection in interop mode' :
                'A refresh retains an enabled Npcap selection before approval');
            assert.equal(option.hidden,bandwidthInterop);
            assert.equal(UseNpcap.disabled,bandwidthInterop);
            if (bandwidthInterop) {
                InteropArgs.value = '-s';
                form.querySelector('button[type="submit"]').click();
                await flush();
                assert.deepEqual(launches.map(({args}) => [args.Interop,Object.hasOwn(args,'UseNpcap')]),
                    [[mode,false]],'The interop start omits the retained native option');
                selectMode('');
                assert.equal(UseNpcap.disabled,false);
                assert.equal(UseNpcap.checked,true,'Returning to native mode shows the retained selection');
                selectMode(mode);
                publishAccess('Releasing');
                selectMode('');
                assert.equal(UseNpcap.checked,false,'Release clears a grant-dependent selection even while it is hidden');
            } else {
                assert.equal(form.querySelector('[data-windows-elevation]').hidden,false);
            }
            return;
        }
        if (npcapRefreshTool) {
            publishAccess('Active');
            await navigate(npcapRefreshTool === 'dhcp' ? 'bandwidth' : 'dhcp');
            const optedOut = find('#settings').elements.UseNpcap;
            optedOut.click();
            optedOut.click();
            assert.equal(optedOut.checked,false);
            await navigate(npcapRefreshTool);
            const form = find('#settings');
            const {UseNpcap,Interop} = form.elements;
            const start = form.querySelector('button[type="submit"]');
            assert.equal(UseNpcap.disabled,false);
            UseNpcap.click();
            assert.equal(UseNpcap.checked,true);
            await refreshNpcapCapabilities();
            assert.equal(UseNpcap.checked,true,'A refresh keeps Npcap selected with an active grant');
            assert.equal(UseNpcap.disabled,false);
            assert.equal(optedOut.checked,false,'A refresh respects the explicit opt-out on the other form');
            assert.equal(form.querySelector('.npcap-reason').textContent,'');

            if (Interop) {
                Interop.value = 'iperf3';
                Interop.dispatchEvent(new window.Event('change',{bubbles:true}));
                assert.equal(UseNpcap.disabled,true);
                assert.equal(UseNpcap.closest('.npcap-option').hidden,true);
                Interop.value = '';
                Interop.dispatchEvent(new window.Event('change',{bubbles:true}));
                assert.equal(UseNpcap.checked,true);
            }
            publishAccess('Inactive');
            assert.equal(UseNpcap.checked,false,'Release clears the grant-dependent selection');
            assert.equal(UseNpcap.disabled,!Interop,'Bandwidth can still opt in before requesting approval');
            if (!Interop) assert.equal(start.disabled,true);
            assert.match(form.querySelector('.npcap-reason').textContent,/requires administrator network access/);
            publishAccess('Active');
            assert.equal(UseNpcap.disabled,false);
            assert.equal(UseNpcap.checked,false,'Renewed access leaves Npcap unselected');
            return;
        }
        if (fixture === 'linux-ntp-fault-approval') {
            catalog.udpBind.available = false;
            await navigate('ntpserver');
            publishAccess('Inactive',{ntpServers:['ntpserver']});
            const form = find('#settings');
            const {Port,Fault,LinuxElevate:elevate} = form.elements;
            Port.value = '8123';
            Port.dispatchEvent(new window.Event('input',{bubbles:true}));
            for (const value of ['sourceport other','sourceport 1024','# sourceport 812','SOURCEPORT\t812 # reply port']) {
                Fault.value = value;
                Fault.dispatchEvent(new window.Event('input',{bubbles:true}));
                await new Promise(resolve => setTimeout(resolve,180));
                assert.equal(elevate.hidden,!value.startsWith('SOURCEPORT'),value);
            }
            assert.equal(form.querySelector('button[type="submit"]').disabled,true);
            assert.equal(elevate.disabled,false);
            elevate.click();
            await flush();
            assert.deepEqual(approvals,['ntpserver']);
            assert.equal(launches.length,1);
            assert.equal(launches[0].args.Fault,'SOURCEPORT\t812 # reply port');
            return;
        }
        if (fixture === 'linux-nts-port-approval') {
            catalog.udpBind.available = false;
            await navigate('ntpserver');
            publishAccess('Inactive',{ntpServers:['ntpserver']});
            const form = find('#settings');
            const {Port,Nts,NtsPort,LinuxElevate:elevate} = form.elements;
            const start = form.querySelector('button[type="submit"]');
            const input = (field,value) => {
                field.value = value;
                field.dispatchEvent(new window.Event('input',{bubbles:true}));
            };
            input(Port,'8123');
            Nts.click();
            assert.equal(elevate.hidden,true,'Default NTS port can use ordinary access');
            input(NtsPort,'443');
            assert.equal(elevate.hidden,false,'Editing the enabled NTS port offers approval immediately');
            assert.equal(start.disabled,true);
            Nts.click();
            assert.equal(elevate.hidden,true,'Disabling NTS restores ordinary Start immediately');
            Nts.click();
            assert.equal(elevate.hidden,false,'Re-enabling NTS applies the existing protected port');
            for (let i = 0; elevate.disabled && i < 40; i++) await new Promise(resolve => setTimeout(resolve,25));
            assert.equal(elevate.disabled,false);
            elevate.click();
            await flush();
            assert.deepEqual(approvals,['ntpserver']);
            assert.equal(launches.length,1);
            assert.equal(launches[0].args.Port,8123);
            assert.equal(launches[0].args.NtsPort,443);
            return;
        }
        if (fixture === 'linux-sender-port-approval') {
            Object.assign(catalog.udpBind,{available:false,firstUnprivilegedPort:6000});
            catalog.discoveryAccess.udpPorts = {NBNS:[137],MNDP:[5678],UBNT:[10001]};
            await navigate('discovery-sender');
            const form = find('#settings');
            const start = form.querySelector('button[type="submit"]');
            const elevate = form.elements.LinuxElevate;
            const pick = value => form.querySelector('.protocol-picker input[value="' + value + '"]').click();
            assert.equal(start.disabled,false,'Automatic can use the unprotected UBNT port');
            pick('');
            pick('MNDP');
            assert.equal(start.disabled,true,'MNDP needs approval at this threshold');
            assert.equal(elevate.hidden,false);
            pick('UBNT');
            assert.equal(start.disabled,false,'UBNT can run with ordinary access');
            assert.equal(elevate.hidden,false);
            pick('MNDP');
            assert.equal(elevate.hidden,true,'UBNT alone needs no approval at this threshold');
            catalog.udpBind.firstUnprivilegedPort = 12000;
            publishAccess();
            assert.equal(start.disabled,true,'UBNT needs approval at the higher threshold');
            assert.equal(elevate.hidden,false);
            pick('');
            assert.equal(start.disabled,true,'Automatic also needs approval when all available send paths are protected');
            pick('');
            pick('UBNT');
            Object.assign(catalog.discoveryAccess,{raw:true,canElevate:false});
            publishAccess();
            assert.equal(start.disabled,true,'Direct packet access does not grant protected UDP binds');
            assert.equal(elevate.hidden,false);
            elevate.click();
            await flush();
            assert.deepEqual(approvals,['discovery-sender']);
            assert.deepEqual(launches.map(({args}) => args.Protocol),[['UBNT']]);
            return;
        }
        if (fixture === 'linux-discovery-family-approval') {
            await navigate('discovery');
            const form = find('#settings');
            const {InterfaceName,LinuxElevate:elevate} = form.elements;
            const start = form.querySelector('button[type="submit"]');
            const pick = value => form.querySelector('.protocol-picker input[value="' + value + '"]').click();
            const selectAdapter = value => {
                InterfaceName.value = value;
                InterfaceName.dispatchEvent(new window.Event('change',{bubbles:true}));
            };
            pick('');
            pick('HSRP');
            const pendingDisabled = start.disabled;
            finishCapabilities({
                adapters:['IPv4','Dual stack','IPv6'],serverAdapters:[],automaticAdapter:'IPv4',xdp:{},npcap:{},
                listenAddresses:[],listenerUdpPortsByAdapter:{
                    IPv4:{HSRP:[1985],UBNT:[10001]},'Dual stack':{HSRP:[1985,2029],UBNT:[10001]},IPv6:{HSRP:[2029]}
                }
            });
            await flush();
            assert.equal(start.disabled,true,'Automatic selects IPv4, so HSRP needs approval');
            assert.equal(elevate.hidden,false);
            assert.equal(pendingDisabled,true,'Wait for adapter details before offering Start for a possibly protected port');
            selectAdapter('Dual stack');
            assert.equal(start.disabled,false,'Dual stack can use ordinary HSRP on IPv6');
            assert.equal(elevate.hidden,false);
            selectAdapter('IPv6');
            assert.equal(start.disabled,false,'IPv6 alone can use ordinary HSRP');
            assert.equal(elevate.hidden,true);
            catalog.udpBind.firstUnprivilegedPort = 2100;
            pick('UBNT');
            assert.equal(start.disabled,true,'IPv4-only UBNT does not make Start available on IPv6');
            assert.equal(elevate.hidden,false);
            selectAdapter('IPv4');
            assert.equal(start.disabled,false,'UBNT makes ordinary Start available on IPv4');
            pick('UBNT');
            assert.equal(start.disabled,true);
            elevate.click();
            await flush();
            assert.deepEqual(approvals,['discovery']);
            assert.deepEqual(launches.map(({args}) => [args.InterfaceName,args.Protocol]),[['IPv4',['HSRP']]]);
            return;
        }
        if (fixture === 'linux-discovery-port-approval') {
            catalog.udpBind.available = false;
            catalog.discoveryAccess.udpPorts = {NBNS:[137],SLP:[427],PTP:[320],MNDP:[5678]};
            const automatic = catalog.fields.InterfaceName.options[0];
            catalog.discoveryAccess.automaticAdapter = automatic;
            catalog.discoveryAccess.listenerUdpPortsByAdapter = {[automatic]:catalog.discoveryAccess.udpPorts};
            await navigate('discovery');
            const form = find('#settings');
            const start = form.querySelector('button[type="submit"]');
            const elevate = form.elements.LinuxElevate;
            const pick = value => form.querySelector('.protocol-picker input[value="' + value + '"]').click();
            assert.equal(start.disabled,false,'Automatic can still use ordinary UDP');
            pick('');
            for (const protocol of ['NBNS','SLP','PTP']) {
                pick(protocol);
                assert.equal(start.disabled,true,protocol + ' needs approval when its port and packet access are restricted');
                assert.equal(elevate.hidden,false);
                pick('MNDP');
                assert.equal(start.disabled,false,'The mixed selection can still use MNDP');
                assert.equal(elevate.hidden,false);
                pick('MNDP');
                pick(protocol);
            }
            pick('NBNS');
            elevate.click();
            await flush();
            assert.deepEqual(approvals,['discovery']);
            assert.deepEqual(launches.map(({args}) => args.Protocol),[['NBNS']]);
            return;
        }
        if (fixture === 'linux-sender-release-status') {
            await navigate('discovery-sender');
            const sendEarly = find('#discovery-send-early');
            const update = (state,sender) => publishAccess(state,{runs:[{
                tool:'discovery-sender',slot:'discovery-sender',id:'sender-fixture',status:'Running',sender
            }]});
            const scheduled = {Protocol:'LLDP',NextSend:'2025-12-30T12:00:00Z',AwaitingProbe:false,Summary:'Advertisement sent'};
            const waiting = {Protocol:'UBNT',NextSend:null,AwaitingProbe:true,Summary:'Waiting for probe'};
            const stopped = {...scheduled,NextSend:null,AwaitingProbe:false,Summary:'Stopped. Fixture release.'};
            update('Active',{LLDP:scheduled,UBNT:waiting});
            assert.equal(sendEarly.hidden,false);
            assert.match(find('#results').textContent,/On probe/);
            update('Inactive',{LLDP:stopped,UBNT:waiting});
            assert.equal(sendEarly.hidden,true,'A waiting probe does not keep Send early available');
            assert.match(find('#results').textContent,/Stopped\. Fixture release/);
            assert.match(find('#results').textContent,/On probe/);
            const ordinary = {...scheduled,Protocol:'MNDP'};
            update('Inactive',{LLDP:stopped,MNDP:ordinary,UBNT:waiting});
            assert.equal(sendEarly.hidden,false,'An ordinary announcement can still be sent early');
            return;
        }
        if (fixture === 'linux-approval-errors') {
            catalog.udpBind.available = false;
            await navigate('syslog');
            const {ListenAddress,LinuxElevate:elevate} = find('#settings').elements;
            ListenAddress.value = '127.0.0.1';
            ListenAddress.dispatchEvent(new window.Event('input',{bubbles:true}));
            for (let i = 0; elevate.disabled && i < 40; i++) await new Promise(resolve => setTimeout(resolve,25));
            assert.equal(elevate.disabled,false);
            for (const failure of ['Network access was declined.','The protected port worker did not start.']) {
                approvalFailures.push(failure);
                elevate.click();
                assert.match(find('[data-elevation-notice]').textContent,/Waiting for network access approval/);
                publishAccess();
                const waiting = find('[data-elevation-notice]').textContent;
                finishApproval();
                await flush();
                publishAccess();
                assert.ok(find('[data-elevation-notice]').textContent.includes(failure));
                assert.match(waiting,/Waiting for network access approval/);
                assert.equal(elevate.disabled,false);
                assert.equal(launches.length,0);
            }
            elevate.click();
            await flush();
            assert.deepEqual(approvals,['syslog','syslog','syslog']);
            assert.equal(launches.length,1);
            assert.doesNotMatch(find('[data-elevation-notice]').textContent,/declined|worker did not start/);
            return;
        }
        if (windowsSender) {
            await navigate('discovery-sender');
            const form = find('#settings');
            const {UseNpcap,LinuxElevate:elevate} = form.elements;
            const start = form.querySelector('button[type="submit"]');
            const pick = value => form.querySelector('.protocol-picker input[value="' + value + '"]');
            assert.equal(form.querySelector('.npcap-option').hidden,false);
            assert.equal(UseNpcap.disabled,false);
            assert.equal(start.disabled,false,'Automatic can use UDP without opting in to Npcap');
            assert.equal(elevate.hidden,true);
            if (windowsWifi) {
                assert.equal(find('#discovery-sender-access a[href="#discovery-sender"]'),null);
                publishAccess('Active');
                await flush();
                assert.equal(pick('LLDP').disabled,true,'An active grant does not make XDP usable on Wi-Fi');
                assert.equal(pick('CDP').disabled,true);
                UseNpcap.click();
                pick('').click();
                pick('LLDP').click();
                assert.equal(pick('LLDP').disabled,false);
                start.click();
                await flush();
                assert.deepEqual(approvals,[]);
                assert.deepEqual(launches.map(({args}) => [args.Protocol,args.UseNpcap]),[[['LLDP'],true]]);
                return;
            }
            UseNpcap.click();
            pick('').click();
            pick('MNDP').click();
            assert.equal(start.disabled,false,'An explicit UDP-only run needs no Npcap approval');
            assert.equal(elevate.hidden,true);
            pick('LLDP').click();
            assert.equal(start.disabled,true,'Administrator-only Npcap requires approval alongside ordinary MNDP');
            assert.equal(elevate.hidden,false);
            assert.equal(elevate.disabled,false);
            elevate.click();
            await flush();
            assert.deepEqual(approvals,['discovery-sender']);
            assert.equal(launches.length,1);
            assert.deepEqual(launches[0].args.Protocol,['LLDP','MNDP']);
            assert.equal(launches[0].args.UseNpcap,true);
            assert.equal(elevate.hidden,true);
            assert.equal(UseNpcap.checked,true);
            return;
        }
        if (fixture === 'linux-elevation') {
            const accessState = networkAccess => events.onmessage({data:JSON.stringify({networkAccess,monitors:[],dnsTabs:[],runs:[]})});
            for (const id of ['dhcp','dhcpserver','discovery','discovery-sender']) {
                accessState('Inactive');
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
                    assert.equal(launch.path,'/tools/' + id + '/start');
                    assert.deepEqual(launch.args.Protocol,[id === 'discovery' ? 'OSPF' : 'LLDP']);
                } else {
                    assert.match(launch.path,new RegExp('^/tools/' + id + '/[a-f0-9]{32}/start$'));
                    assert.match(launch.headers['X-Network-Tools-Owner'],/^[a-f0-9]{32}$/);
                    if (id === 'dhcpserver') assert.equal(launch.args.PoolEnd,'192.0.2.110');
                    const slot = launch.path.split('/')[3];
                    events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[
                        {id:slot,tool:id,slot,status:'Running',rows:[]}
                    ]})});
                    assert.equal(elevate.hidden,true);
                    assert.equal(find('#state').textContent,'Running');
                }
                assert.equal(approvals.pop(),id);
            }
            accessState('Inactive');
            catalog.linuxIcmp = true;
            await navigate('traceroute');
            const trace = find('#settings');
            assert.ok(trace.elements.UdpCapture.closest('.field').hidden);
            assert.equal(trace.elements.LinuxElevate.hidden,true);
            catalog.linuxIcmp = false;
            trace.elements.Probe.dispatchEvent(new window.Event('change',{bubbles:true}));
            assert.equal(trace.elements.LinuxElevate.hidden,false);
            assert.equal(trace.querySelector('.actions button').disabled,true,'Enter a destination before starting');
            trace.elements.Destination.value = '127.0.0.1';
            trace.elements.Destination.dispatchEvent(new window.Event('input',{bubbles:true}));
            for (let i = 0; trace.elements.LinuxElevate.disabled && i < 40; i++) await new Promise(resolve => setTimeout(resolve,25));
            assert.equal(trace.querySelector('.actions button').disabled,false);
            trace.elements.Probe.value = 'UDP';
            trace.elements.Probe.dispatchEvent(new window.Event('change',{bubbles:true}));
            assert.equal(trace.elements.LinuxElevate.hidden,true);
            trace.elements.Probe.value = 'ICMP';
            trace.elements.Probe.dispatchEvent(new window.Event('change',{bubbles:true}));
            trace.elements.LinuxElevate.click();
            await flush();
            const approved = launches.pop();
            assert.equal(approved.path,'/trace/peers');
            assert.equal(approved.args.probe,'ICMP');
            assert.ok(!Object.hasOwn(approved.args,'UdpCapture'));
            assert.equal(approvals.pop(),'traceroute');
            // NTP server shares the UDP-bind approval path with TFTP and SNMP.
            accessState('Inactive');
            await navigate('ntpserver');
            events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],ntpServers:['ntpserver'],runs:[]})});
            const ntp = find('#settings');
            catalog.udpBind.available = false;
            ntp.elements.ListenAddress.value = '127.0.0.2';
            ntp.elements.Port.value = '123';
            ntp.elements.ListenAddress.dispatchEvent(new window.Event('input',{bubbles:true}));
            assert.equal(ntp.elements.LinuxElevate.hidden,false,'ntpserver offers approval for a protected port');
            assert.equal(find('#state').textContent,'Locked');
            await new Promise(resolve => setTimeout(resolve,200));
            ntp.elements.LinuxElevate.click();
            await flush();
            const ntpLaunch = launches.pop();
            assert.ok(ntpLaunch,'ntpserver did not start: ' + find('#problem').textContent);
            assert.match(ntpLaunch.path,/^\/tools\/ntpserver(\/[a-f0-9]{32})?\/start$/);
            assert.equal(approvals.pop(),'ntpserver');
            accessState('Inactive');
            await navigate('syslog');
            const syslog = find('#settings');
            const port = syslog.elements.Port;
            const listen = syslog.elements.ListenAddress;
            listen.value = '127.1';
            listen.dispatchEvent(new window.Event('input',{bubbles:true}));
            await new Promise(resolve => setTimeout(resolve,200));
            assert.equal(listen.getAttribute('aria-invalid'),'true');
            assert.equal(syslog.elements.LinuxElevate.disabled,true);
            listen.value = '127.0.0.1';
            listen.dispatchEvent(new window.Event('input',{bubbles:true}));
            await new Promise(resolve => setTimeout(resolve,200));
            assert.equal(listen.getAttribute('aria-invalid'),null);
            assert.equal(port.value,'514');
            for (const value of ['0','1024','5514','514','']) {
                port.value = value;
                port.dispatchEvent(new window.Event('input'));
                assert.equal(syslog.elements.LinuxElevate.hidden,Number(value || 514) >= 1024 || value === '0');
            }
            syslog.elements.LinuxElevate.click();
            await flush();
            assert.equal(launches.pop().path,'/tools/syslog/start');
            assert.equal(approvals.pop(),'syslog');
            assert.equal(find('#release-network-access').hidden,false);
            catalog.udpBind.available = true;
            return;
        }
        if (fixture === 'ntp-dhcp') {
            const update = (networkRevision,runs = []) => events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs,networkRevision})});
            const input = (field,value) => {
                if (typeof value === 'boolean') field.checked = value; else field.value = value;
                field.dispatchEvent(new window.Event('input',{bubbles:true}));
            };
            const found = (...addresses) => ({servers:addresses.map(Server => ({Server,Source:'DHCP on eth0'})),problem:null});
            const missing = {servers:[],problem:"DHCP didn't supply an NTP server."};
            update(0);
            assert.equal(ntpLookups.length,0,'Other tools do not ask DHCP');
            await navigate('ntp');
            const form = find('#settings');
            const {Server,UseDhcp} = form.elements;
            const note = find('#' + Server.id + '-dhcp');
            const start = form.querySelector('button.primary');
            assert.equal(UseDhcp.checked,true);
            assert.ok(Server.getAttribute('aria-describedby').split(' ').includes(note.id));
            assert.equal(ntpLookups.length,1);
            assert.equal(note.textContent,'Checking DHCP for NTP servers…');
            assert.equal(start.disabled,false,'A query can start before the check finishes');
            ntpLookups[0]({servers:[{Server:'192.0.2.3',Source:'DHCP on eth0'},{Server:'198.51.100.3',Source:'DHCP on eth1'}],problem:null});
            await flush();
            assert.equal(note.textContent,'Will query 192.0.2.3 (DHCP on eth0), 198.51.100.3 (DHCP on eth1).');
            assert.equal(start.disabled,false);

            input(Server,'192.0.2.50');
            assert.equal(note.hidden,true);
            assert.equal(UseDhcp.disabled,true);
            update(1);
            await flush();
            assert.equal(ntpLookups.length,1,'A typed server needs no DHCP check');
            input(Server,'');
            assert.equal(UseDhcp.disabled,false);
            assert.equal(note.hidden,false);
            assert.equal(ntpLookups.length,2,'The answer from before the network change is not reused');
            ntpLookups[1](missing);
            await flush();
            assert.match(note.textContent,/^DHCP didn't supply an NTP server\. Enter a server, or local/);
            assert.equal(start.disabled,true);
            form.dispatchEvent(new window.Event('submit',{cancelable:true}));
            await flush();
            assert.equal(ntpStarts.length,0);

            note.querySelector('button').click();
            assert.equal(ntpLookups.length,3);
            update(2);
            await flush();
            assert.equal(ntpLookups.length,3,'Only one check runs at a time');
            ntpLookups[2](found('192.0.2.4'));
            await flush();
            assert.equal(ntpLookups.length,4,'A network change during a check starts another');
            assert.equal(note.textContent,'Checking DHCP for NTP servers…');
            ntpLookups[3](found('192.0.2.5'));
            await flush();
            assert.equal(note.textContent,'Will query 192.0.2.5 (DHCP on eth0).');
            update(2);
            await flush();
            assert.equal(ntpLookups.length,4);

            input(UseDhcp,false);
            assert.match(note.textContent,/^Enter a server, or local/);
            assert.equal(start.disabled,true);
            input(Server,', ,');
            assert.equal(UseDhcp.disabled,false,'List separators are not a server');
            assert.equal(start.disabled,true,'List separators do not override DHCP opt-out');
            update(3);
            await flush();
            assert.equal(ntpLookups.length,4,'Turning DHCP off stops the checks');
            input(Server,'10.1');
            assert.equal(start.disabled,true,'Wait for the NTP server address check');
            await new Promise(resolve => setTimeout(resolve,200));
            assert.equal(Server.getAttribute('aria-invalid'),'true');
            assert.equal(start.disabled,true,'An invalid NTP server address blocks the query');
            input(Server,'local');
            await new Promise(resolve => setTimeout(resolve,200));
            assert.equal(start.disabled,false);
            input(Server,'');
            input(UseDhcp,true);
            assert.equal(ntpLookups.length,5);
            ntpLookups[4](null);
            await flush();
            assert.match(note.textContent,/^Could not check DHCP for NTP servers\./);
            note.querySelector('button').click();
            ntpLookups[5](found('192.0.2.6'));
            await flush();
            assert.equal(form.elements.Count.value,'');
            assert.equal(form.elements.Count.placeholder,'Until stopped');
            input(form.elements.Sntp,true);
            assert.equal(form.elements.Count.placeholder,'1');
            assert.equal(form.elements.IntervalSeconds.placeholder,'16');
            form.dispatchEvent(new window.Event('submit',{cancelable:true}));
            await flush();
            assert.equal(ntpStarts.length,1);
            assert.equal(ntpStarts[0].UseDhcp,true);
            assert.equal(ntpStarts[0].Sntp,true);
            assert.equal(ntpStarts[0].Count,undefined);

            update(4);
            await flush();
            assert.equal(ntpLookups.length,7);
            update(5);
            input(UseDhcp,false);
            ntpLookups[6](found('192.0.2.7'));
            await flush();
            assert.equal(ntpLookups.length,7,'A queued network refresh respects DHCP opt-out');

            update(3,[{id:'a'.repeat(32),slot:'ntp',tool:'ntp',status:'Completed',omitted:0,
                rows:[{Server:'192.0.2.6',Source:'DHCP on eth0',Status:'No reply',Round:1,Findings:[]}]}]);
            await flush();
            assert.match(find('main').textContent,/From DHCP on eth0/);

            const sample = {ResultKind:'Sample',Server:'192.0.2.6',Source:'DHCP on eth0',Status:'OK',
                Round:1,Time:firstReading,OffsetMs:1.25,DelayMs:3,Usable:true};
            const baseRun = {id:'b'.repeat(32),slot:'ntp',tool:'ntp',status:'Running',omitted:0};
            update(3,[{...baseRun,rows:[sample]}]);
            await flush();
            assert.match(find('main').textContent,/Collecting NTP samples/);
            const report = {...sample,ResultKind:'Association',Selection:'system peer',SelectionReason:'Preferred surviving association',
                Reach:'017',PollIntervalSeconds:64,JitterMs:0.2,Samples:[sample],System:{
                    Peer:sample.Server,OffsetMs:1.25,JitterMs:0.2,RootDistanceMs:2,Survivors:1,Associations:1,CrossChecked:false
                }};
            update(3,[{...baseRun,rows:[sample,report]}]);
            await flush();
            const result = find('main');
            assert.match(result.textContent,/System offset.*1.25 ms/);
            assert.match(result.textContent,/Not cross-checked/);
            assert.match(result.textContent,/system peer/);
            assert.match(result.textContent,/Reach 017 · Poll 64 s/);
            assert.match(find('details[data-ntp] tbody').textContent,/1.25 ms/);
            return;
        }
        if (fixture === 'more-options') {
            const platform = process.argv[3];
            await navigate('dhcp');
            const {UseEthernet,UseNpcap} = find('#settings').elements;
            assert.ok(UseEthernet.disabled && UseNpcap.disabled);
            assert.equal(UseNpcap.closest('details').hidden,platform === 'linux');
            if (platform === 'windows') {
                assert.equal(UseNpcap.closest('[hidden]'),null,'A disabled option stays visible with its reason');
                assert.match(UseNpcap.closest('details').textContent,/XDP is not installed.*Npcap is not installed/);
            }

            await navigate('tls');
            const {TlsSource,TimeoutMs,ExpiryWarningDays,CheckRevocation,SkipRevocationCheck} = find('#settings').elements;
            for (const source of ['Local file','Server','Pasted text']) {
                TlsSource.value = source;
                TlsSource.dispatchEvent(new window.Event('change',{bubbles:true}));
                await flush();
                const server = source === 'Server';
                assert.equal(TimeoutMs.closest('details').hidden,false,source);
                assert.equal(ExpiryWarningDays.closest('.field').hidden,false,source + ' expiry warning');
                assert.equal(TimeoutMs.closest('.field').hidden,!server,source + ' timeout');
                assert.equal(CheckRevocation.closest('.switch-option').hidden,server,source + ' opt-in');
                assert.equal(SkipRevocationCheck.closest('.switch-option').hidden,!server,source + ' opt-out');
            }
            return;
        }
        if (fixture === 'snmp-version') {
            const id = process.argv[3];
            const requests = [];
            const fetch = window.fetch;
            window.fetch = async (path,options) => {
                if (path === '/help/catalog') return {ok:true,json:async () => JSON.parse(readAsset('help-catalog.json'))};
                if (path === '/tools/validate') return {ok:true,json:async () => ({ok:true})};
                if (path === '/tools/' + id + '/start') {
                    requests.push(JSON.parse(options.body));
                    return {ok:true};
                }
                return fetch(path,options);
            };
            events.onmessage({data:JSON.stringify({monitors:['monitor'],snmpTabs:['snmp'],dnsTabs:[],runs:[]})});
            await navigate(id);
            const form = find('#settings'), {Version,Community,ComputerName,UserName} = form.elements;
            const login = {UserName:'fixture-user',AuthProtocol:'SHA256',AuthPassword:'fixture-auth',
                PrivProtocol:'AES',PrivPassword:'fixture-privacy',Context:'fixture-context'};
            const assertFields = v3 => {
                for (const name of Object.keys(login)) {
                    const field = form.elements.namedItem(name);
                    assert.equal(field.closest('.field').hidden,!v3,id + ': visibility of ' + name);
                    assert.equal(field.disabled,!v3,id + ': availability of ' + name);
                }
                assert.equal(UserName.required,v3);
                assert.equal(Community.closest('.field').hidden,v3);
                assert.equal(Community.disabled,v3);
            };
            const selectVersion = version => {
                Version.value = version;
                Version.dispatchEvent(new window.Event('change',{bubbles:true}));
            };
            const start = async () => {
                const before = requests.length;
                form.requestSubmit();
                await flush();
                assert.equal(requests.length,before + 1,'A start request should reach the tool endpoint');
                return requests.at(-1);
            };
            const copy = async selector => {
                const button = find(selector);
                assert.equal(button.closest('[hidden]'),null);
                await button.onclick();
                assert.ok(copied?.includes(catalog.tools.find(tool => tool.id === id).command),find('#problem').textContent);
                return copied;
            };
            assert.equal(Version.value,'2c');
            assertFields(false);
            ComputerName.value = '192.0.2.5';
            ComputerName.dispatchEvent(new window.Event('input',{bubbles:true}));
            for (let i = 0; ComputerName.dataset.networkValidation === 'pending' && i < 40; i++) {
                await new Promise(resolve => setTimeout(resolve,25));
            }
            assert.equal(ComputerName.dataset.networkValidation,undefined);
            Community.value = 'fixture-community';
            selectVersion('3');
            assertFields(true);
            assert.ok(UserName.closest('details').open);
            for (const [name,value] of Object.entries(login)) form.elements.namedItem(name).value = value;
            UserName.dispatchEvent(new window.Event('input',{bubbles:true}));
            const v3 = await start();
            assert.equal(v3.Version,'3');
            assert.ok(!Object.hasOwn(v3,'Community'));
            for (const [name,value] of Object.entries(login)) assert.equal(v3[name],value);
            assert.doesNotMatch(await copy('#tool-copy-secrets [data-copy-part="all"]'),/fixture-community/);
            assert.match(copied,/fixture-privacy/);

            selectVersion('2c');
            assertFields(false);
            const v2c = await start();
            assert.equal(v2c.Version,'2c');
            assert.equal(v2c.Community,'fixture-community');
            for (const name of Object.keys(login)) assert.ok(!Object.hasOwn(v2c,name),name);
            const command = await copy('#tool-copy-command');
            assert.match(command,/fixture-community/);
            assert.doesNotMatch(command,/-UserName|-AuthProtocol|-AuthPassword|-PrivProtocol|-PrivPassword|-Context|fixture-(?:user|auth|privacy|context)/);
            selectVersion('1');
            assertFields(false);
            selectVersion('3');
            assert.equal(UserName.value,'fixture-user');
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
                route:cells('#host-details tbody tr',[2,3]),
                versions:['Operating system','OS build','Network Tools','PowerShell','.NET'].map(label => [...window.document.querySelectorAll('#host-details dt')]
                    .find(term => term.textContent === label)?.nextElementSibling.textContent)
            },{
                tcp:['13579',(1234.5).toLocaleString()],
                stimulus:['13579','24680',(12345).toLocaleString()],
                sockets:['13579','24680','12345'],
                interfaces:['13579',(10000).toLocaleString()],
                route:['13579',(24680).toLocaleString()],
                versions:['Windows 11 Pro','Microsoft Windows 10.0.26300','1.5.0','7.6.0','10.0.1']
            });
            return;
        }
        if (fixture === 'all-rows') {
            const show = (tool,status,count) => events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[
                {id:'a'.repeat(32),slot:tool,tool,status,omitted:0,
                    rows:Array.from({length:count},(_,i) => ({Port:i + 1,LocalPort:i + 1,Reachable:true}))}
            ]})});
            const list = () => find('#results .scroll');
            const toggle = () => find('#results .show-rows');
            const compact = () => list().classList.contains('compact');
            for (const tool of ['tcp','sockets']) {
                await navigate(tool);
                show(tool,'Running',10);
                assert.equal(compact() || Boolean(toggle()),false,tool + ' shows a short live table in full');
                show(tool,'Running',60);
                assert.ok(compact(),tool + ' keeps a longer live table compact');
                assert.equal(toggle().textContent,'Show all rows');
                show(tool,'Completed',100);
                assert.equal(compact() || Boolean(toggle()),false,tool + ' opens a finished table');
                show(tool,'Completed',101);
                assert.ok(compact(),tool + ' keeps a finished table of over 100 rows compact');

                toggle().click();
                toggle().focus();
                assert.equal(compact(),false);
                assert.equal(toggle().textContent,'Show fewer rows');
                show(tool,'Completed',151);
                assert.equal(compact(),false,tool + ' stays open when its rows change');
                assert.equal(window.document.activeElement,toggle(),tool + ' keeps focus on the button');
                window.document.documentElement.scrollTop = 900;
                await navigate('subnetcalc');
                assert.equal(window.document.documentElement.scrollTop,0,'A tool opens at the top');
                assert.equal(find('.show-rows'),null);
                await navigate(tool);
                assert.equal(compact(),false,tool + ' stays open after another tool is shown');
                assert.equal(window.document.documentElement.scrollTop,900,tool + ' returns to its scroll position');
                toggle().click();
                assert.ok(compact());
            }
            // Filtering changes the rows without a new event from the server.
            const search = find('#results input[type=search]');
            search.value = '149';
            search.dispatchEvent(new window.Event('input'));
            await flush();
            assert.equal(find('#results tbody').rows.length,1);
            assert.equal(compact() || Boolean(toggle()),false,'A filtered table has nothing more to show');
            return;
        }
        if (fixture === 'csv-cells') {
            const [input,output] = process.argv.slice(3);
            const rows = JSON.parse(readFileSync(input,'utf8'));
            let blob;
            window.Blob = Blob;
            window.URL.createObjectURL = value => { blob = value; return 'blob:test'; };
            window.URL.revokeObjectURL = () => {};
            window.HTMLAnchorElement.prototype.click = () => {};
            window.downloadTable(['Name','Details'],rows,'csv-cells');
            writeFileSync(output,Buffer.from(await blob.arrayBuffer()));
            return;
        }
        if (fixture === 'downloads') {
            const run = (tool,fields) => events.onmessage({data:JSON.stringify({monitors:[],dnsTabs:[],runs:[
                {id:'a'.repeat(32),slot:tool,tool,status:'Completed',omitted:0,rows:[],...fields}
            ]})});
            const stamp = /-(\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3})Z(?=\.|$)/;
            const saved = [];
            let blob;
            const unstamped = name => {
                const time = stamp.exec(name)?.[1].replace(/T(\d\d)-(\d\d)-(\d\d)-/,'T$1:$2:$3.') + 'Z';
                assert.ok(Math.abs(Date.parse(time) - Date.now()) < 60000,'Expected the current UTC time in ' + name);
                return name.replace(stamp,'');
            };
            window.Blob = Blob;
            window.URL.createObjectURL = value => { blob = value; return 'blob:test'; };
            window.URL.revokeObjectURL = () => {};
            window.HTMLAnchorElement.prototype.click = function() {
                saved.push([unstamped(this.download),this.getAttribute('href')]);
            };
            const press = text => Array.from(window.document.querySelectorAll('main button')).find(item => item.textContent === text).click();

            for (const [name,extension] of [['certificate.der.b64','.der.b64'],['certificate.DER.B64','.DER.B64'],
                ['report-example.org.html','.html'],['report.der.html','.html'],['certificate-request','']]) {
                const stamped = window.timestampedName(name);
                assert.equal(unstamped(stamped),name);
                assert.ok(stamped.endsWith('Z' + extension),stamped);
            }

            await navigate('dnsserver');
            find('#settings').elements.ZoneText.value = '; fixture zone';
            press('Download zone');
            assert.deepEqual(saved.pop(),['dns-server.zone','blob:test']);
            assert.equal(await blob.text(),'; fixture zone');

            await navigate('snmpserver');
            press('Download');
            assert.deepEqual(saved.pop(),['snmp-server.json','blob:test']);
            assert.ok(Array.isArray(JSON.parse(await blob.text())));

            await navigate('sockets');
            run('sockets',{rows:[{LocalPort:13579}]});
            press('Download table CSV');
            assert.deepEqual(saved.pop(),['sockets.csv','blob:test']);

            await navigate('discovery');
            run('discovery',{packetCount:1});
            const kind = find('.discovery-export select');
            kind.value = 'packets';
            kind.dispatchEvent(new window.Event('change'));
            find('.discovery-export button').click();
            assert.deepEqual(saved.pop(),['discovery-packets.csv','/tools/discovery/packets.csv']);

            await navigate('tls');
            run('tls',{tls:{File:{Name:'Pasted text',Format:'PEM (PKCS#10)',Request:{Subject:'CN=test.example',Pem:'fixture request'}}}});
            press('Download PEM');
            assert.deepEqual(saved.pop(),['request.csr','blob:test']);
            assert.equal(await blob.text(),'fixture request');

            await navigate('bandwidth');
            const recording = '/recordings/' + 'a'.repeat(32);
            run('bandwidth',{plot:recording + '/plot.svg?v=1',files:['samples.csv']});
            const links = Array.from(window.document.querySelectorAll('#results .downloads a[download]'));
            assert.deepEqual(links.map(item => [unstamped(item.download),item.getAttribute('href')]),
                [['plot.svg',recording + '/plot.svg?v=1'],['samples.csv',recording + '/samples.csv']]);
            const before = links[0].download;
            await new Promise(resolve => setTimeout(resolve,5));
            links[0].addEventListener('click',event => event.preventDefault());
            links[0].dispatchEvent(new window.MouseEvent('click',{cancelable:true}));
            assert.notEqual(links[0].download,before,'Each click needs its own name');
            assert.equal(unstamped(links[0].download),'plot.svg');

            // The converter recognizes its own private key downloads when they are chosen as input.
            await navigate('certificate-tools');
            const source = find('#certificate-source');
            let picked = '';
            Object.defineProperty(source,'files',{get:() => [new window.File(['fixture'],picked)]});
            for (const [name,type] of [['private-key.der','key'],[window.timestampedName('private-key.der'),'key'],
                ['private-key-issuer.der','certificates']]) {
                picked = name;
                find('#certificate-input').value = 'certificates';
                source.dispatchEvent(new window.Event('change'));
                assert.equal(find('#certificate-input').value,type,picked);
            }

            // Save as suggests a plain name, since it can replace an existing file.
            picked = 'bundle.cer';
            const originalFetch = window.fetch;
            window.fetch = async (path,options) => path !== '/certificate-tools/convert' ? originalFetch(path,options) :
                {ok:true,headers:{get:() => 'attachment; filename="certificate.der.b64"'},blob:async () => new Blob(['converted'])};
            let suggested, written;
            window.showSaveFilePicker = async options => {
                suggested = options.suggestedName;
                return {createWritable:async () => ({write:async data => { written = data; },close:async () => {},abort:async () => {}})};
            };
            const convert = async submitter => {
                find('#certificate-input').value = 'certificates';
                find('#certificate-input').dispatchEvent(new window.Event('change'));
                const format = find('#certificate-format');
                format.value = 'base64';
                format.dispatchEvent(new window.Event('change'));
                await find('#certificate-converter').onsubmit({preventDefault() {},submitter});
            };
            await convert(find('#certificate-download'));
            assert.deepEqual(saved.pop(),['certificate.der.b64','blob:test'],find('#certificate-status').textContent);
            assert.equal(await blob.text(),'converted');
            await convert(find('#certificate-save'));
            assert.equal(suggested,'certificate.der.b64',find('#certificate-status').textContent);
            assert.equal(await written.text(),'converted');
            assert.equal(saved.length,0);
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
        if (['external','leaf','bundles','csr'].includes(tlsCase)) {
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
            const leaf = {Name:'Loopback leaf',ExpiryWarning:'15.7 days before expiry (a third of its lifetime)',Fingerprint:'AA',Role:'Leaf',Source:'Trust path',PathPosition:1};
            const issuer = {Name:'Local issuer',Fingerprint:'BB',Source:'Trust path',PathPosition:2};
            const external = {Name:'External leaf',Endpoint:'tls-fixture.test:443',Certificates:[
                {Name:'External leaf',Fingerprint:'CC'}, {Name:'External issuer',Fingerprint:'DD'}
            ]};
            const local = {Leaf:leaf,PresentedCount:null,Certificates:[leaf,issuer]};
            if (tlsCase === 'bundles') {
                local.PresentedCount = 2;
                Object.assign(leaf,{Source:'Presented',PresentedPosition:[1]});
                issuer.Source = 'Missing from handshake';
                local.Certificates.push({Name:'Extra peer certificate',Fingerprint:'EE',Source:'Presented',PresentedPosition:[2],
                    ValidityStatus:'Expired',Issues:[{Validity:true,Severity:'Warning',Message:'Expired unused certificate'}]});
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
                for (const view of [find('.tls-view'),peer]) assert.match(view.textContent,/Expiry warning15\.7 days before expiry \(a third of its lifetime\)/);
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
                assert.equal(find('.tls-cert[data-detail$="-EE"] .tls-badge[data-tone="Warning"]').textContent,'Expired');
                const actions = find('.tls-report-actions');
                const download = actions.querySelector('a');
                assert.equal(download.getAttribute('href'),'/tools/tls/report/' + 'a'.repeat(32) + '/text');
                const format = actions.querySelector('select');
                format.value = 'json';
                actions.querySelector('input[type="checkbox"]').checked = true;
                format.dispatchEvent(new window.Event('change',{bubbles:true}));
                const href = '/tools/tls/report/' + 'a'.repeat(32) + '/json?details=1';
                assert.equal(download.getAttribute('href'),href);
                window.fetch = async path => {
                    assert.equal(path,href);
                    return {ok:true,text:async () => '{"Result":"1 warning"}'};
                };
                actions.querySelector('button').click();
                await flush();
                assert.equal(copied,'{"Result":"1 warning"}');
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

        await navigate('ntp');
        const ntpClient = find('#settings');
        const fetchIssuers = ntpClient.elements.FetchIssuers;
        assert.ok(fetchIssuers,'NTS issuer opt-in is available in the web form');
        ntpClient.elements.Nts.checked = false;
        ntpClient.elements.Nts.dispatchEvent(new window.Event('change',{bubbles:true}));
        assert.equal(fetchIssuers.closest('.field, .check').hidden,true);
        ntpClient.elements.Nts.click();
        assert.equal(fetchIssuers.closest('.field, .check').hidden,false);
        fetchIssuers.click();
        assert.equal(fetchIssuers.checked,true);
        ntpClient.elements.Nts.click();
        assert.equal(fetchIssuers.checked,false,'A hidden issuer option cannot accompany a plain NTP request');
        ntpClient.elements.Nts.click();
        fetchIssuers.click();
        ntpClient.requestSubmit();
        await flush();
        assert.equal(launches.pop().args.FetchIssuers,true,'The explicit first NTS query may fetch issuers');
        assert.equal(fetchIssuers.checked,false,'Successful submission clears the issuer opt-in');
        find('#tool-copy-command').click();
        await flush();
        assert.doesNotMatch(copied,/-FetchIssuers\b/,'Copy as command defaults to offline validation for the next query');
        ntpClient.requestSubmit();
        await flush();
        assert.notEqual(launches.pop().args.FetchIssuers,true,'The next NTS query stays offline without a new opt-in');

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
        for (const source of ['Local file','Pasted text','Server']) {
            inspectorForm.elements.TlsSource.value = source;
            inspectorForm.elements.TlsSource.dispatchEvent(new window.Event('change',{bubbles:true}));
            const shown = name => !inspectorForm.elements[name].disabled && !inspectorForm.elements[name].closest('[hidden]');
            assert.equal(shown('ExpiryWarningDays'),true,source);
            for (const name of ['ServerName','FetchIssuers','TimeoutMs','SkipKeyExchangeProbe']) assert.equal(shown(name),source === 'Server',source + ' ' + name);
        }
        inspectorForm.elements.TlsSource.value = 'Local file';
        inspectorForm.elements.TlsSource.dispatchEvent(new window.Event('change',{bubbles:true}));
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
        const dnsServerForm = find('#settings').elements;
        const queryLimit = dnsServerForm.ClientQueriesPerSecond;
        assert.equal(queryLimit.value,'100');
        assert.match(queryLimit.closest('.field').querySelector('.help-text').textContent,/REFUSED.*Use 0 for no limit/);
        for (const mode of ['Forward','Recursive','Authoritative']) {
            dnsServerForm.Mode.value = mode;
            dnsServerForm.Mode.dispatchEvent(new window.Event('change',{bubbles:true}));
            assert.equal(queryLimit.disabled || Boolean(queryLimit.closest('[hidden]')),false,mode);
            assert.equal(dnsServerForm.Forwarder.disabled,mode !== 'Forward',mode);
        }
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
                if (request.kind === 'address') return {ok:true,json:async () => ({ok:true})};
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
            if (path === '/network/access/start') {
                assert.equal(options.headers['X-Network-Tools-Grant-Tool'],'snmpserver');
                return {ok:true,json:async () => ({State:'Active'})};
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
        await new Promise(resolve => setTimeout(resolve,200));
        snmp.requestSubmit();
        await flush();
        assert.deepEqual(submitted,{ListenAddress:'127.0.0.1',Mode:'Host',Version:'1/2c'});
        assert.equal(snmp.elements.Port.placeholder,'161');
        const chooser = find('#settings .listen-address select');
        assert.match(chooser.textContent,/192\.0\.2\.8.*Test adapter/);
        chooser.value = '192.0.2.8';
        chooser.dispatchEvent(new window.Event('change'));
        assert.equal(snmp.elements.ListenAddress.value,'192.0.2.8');
        snmp.elements.ListenAddress.value = '127.0.0.2';
        snmp.elements.ListenAddress.dispatchEvent(new window.Event('input',{bubbles:true}));
        catalog.udpBind.available = false;
        const portInput = () => snmp.elements.Port.dispatchEvent(new window.Event('input'));
        portInput();
        assert.equal(find('#state').textContent,'Locked');
        assert.equal(snmp.elements.LinuxElevate.hidden,false);
        route = '/tools/snmpserver/start';
        await new Promise(resolve => setTimeout(resolve,200));
        snmp.elements.LinuxElevate.click();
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
        snmp.elements.ListenAddress.dispatchEvent(new window.Event('input',{bubbles:true}));
        assert.equal(snmp.elements.Mode.value,'Host');
        const host = find('.output #snmp-tab-Host'), custom = find('.output #snmp-tab-Custom');
        assert.equal(host.getAttribute('aria-selected'),'true');
        await new Promise(resolve => setTimeout(resolve,200));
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
        await waitForValidation();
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
        const retry = pending = {};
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
        let enabledEarly = false;
        const startWatch = new window.MutationObserver(() => { enabledEarly ||= !start.disabled; });
        startWatch.observe(start,{attributes:true,attributeFilter:['disabled']});
        // Hold the retry's response so Start is checked before it can finish, however slow the machine is.
        for (let i = 0; !retry.resolve && i < 200; i++) await new Promise(resolve => setTimeout(resolve,25));
        pending = null;
        assert.ok(retry.resolve,'A busy validation is retried');
        assert.deepEqual(validations.slice(attempts),Array.from({length:2},() => ({kind:'snmp-records',value:prefilled})));
        assert.equal(start.disabled,true);
        assert.equal(enabledEarly,false,'Start stays disabled between a busy validation and its retry');
        startWatch.disconnect();
        retry.resolve({ok:true,json:async () => ({ok:true})});
        await flush();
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
    if (fixture === 'whois') await exerciseUi(fixture,undefined,true);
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
