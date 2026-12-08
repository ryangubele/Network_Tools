'use strict';

const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { JSDOM } = require('jsdom');

const assets = join(__dirname, '../../web');
const readAsset = name => readFileSync(join(assets, name), 'utf8');
const flush = () => new Promise(resolve => setImmediate(resolve));

async function exerciseScan() {
    const { window } = new JSDOM(readAsset('index.html'), {
        url: 'http://127.0.0.1/#scan',
        runScripts: 'outside-only'
    });
    try {
        const catalog = JSON.parse(readAsset('tools.json'));
        const requests = [];
        const stopRequests = [];
        const clipboard = [];
        Object.defineProperty(window.navigator,'clipboard',{
            value: { writeText: async value => { clipboard.push(value); } }
        });
        let events;
        window.fetch = async (path, options) => {
            if (path === '/tools.json') return { ok: true, json: async () => catalog };
            if (path === '/host-info') return { ok: false, status: 503 };
            if (path === '/tools/scan/stop') {
                stopRequests.push(options.method);
                return { ok: true };
            }
            if (path !== '/tools/scan/start') throw new Error('Unexpected request to ' + path);
            requests.push({ method: options.method, args: JSON.parse(options.body) });
            return { ok: true };
        };
        window.EventSource = class {
            constructor() {
                events = this;
            }
        };

        window.eval(readAsset('host-info.js') + '\n' + readAsset('app.js'));
        await flush();
        const document = window.document;
        if (!events?.onopen) {
            throw new Error('The scan form did not initialize: ' + document.querySelector('#problem').textContent);
        }
        events.onopen();

        const form = document.querySelector('#settings');
        const { ResolveDns, ResolveMacVendor, Target, TimeoutMs } = form.elements;
        const defaults = { dns: ResolveDns.checked, vendor: ResolveMacVendor.checked, timeout: TimeoutMs.value };
        Target.value = '192.0.2.0/24';
        const submit = async () => {
            form.querySelector('button[type="submit"]').click();
            await flush();
        };

        await submit();
        ResolveDns.click();
        await submit();
        ResolveDns.click();
        ResolveMacVendor.click();
        await submit();
        ResolveDns.click();
        await submit();

        TimeoutMs.value = '750';
        await submit();
        TimeoutMs.value = '';
        await submit();

        const rows = [
            { IPAddress: '192.0.2.10', Hostname: 'alpha', LatencyMs: 10, MACAddress: '00:11:22:33:44:55', MACVendor: 'Zulu' },
            { IPAddress: '192.0.2.11', Hostname: '', LatencyMs: 2, MACVendor: null },
            { IPAddress: '192.0.2.2', Hostname: 'ALPHA', LatencyMs: 100, MACVendor: 'Acme' },
            { IPAddress: '192.0.10.1', Hostname: 'zulu', LatencyMs: 3, MACVendor: 'Beta' },
            { IPAddress: '192.0.2.1', Hostname: null, LatencyMs: 20, MACVendor: 'Unknown' },
            { IPAddress: '192.0.2.3', Hostname: 'bravo', LatencyMs: 11, MACVendor: 'Delta' }
        ];
        const scanEvent = (status, results = rows, scanLimits) => {
            events.onmessage({
                data: JSON.stringify({
                    monitors: [],
                    dnsTabs: [],
                    runs: [{ tool: 'scan', slot: 'scan', status, rows: results, omitted: 0, scanLimits }]
                })
            });
        };
        const copyButtons = () => [...document.querySelectorAll('#results button.host-copy')];
        scanEvent('Running');
        const runningButtons = copyButtons().length;
        scanEvent('Completed');
        const completedButtons = copyButtons().length;
        const addressButton = copyButtons().find(button => button.title === 'Copy ip address 192.0.2.10');
        addressButton.click();
        await flush();
        const notice = document.querySelector('#results .host-copy-notice').textContent;
        scanEvent('Completed');
        const keptButton = addressButton === copyButtons()[0];

        const snapshot = () => ({
            addresses: [...document.querySelectorAll('#results tbody tr')].map(row => row.cells[0].textContent),
            sort: [...document.querySelectorAll('#results th[aria-sort]')].map(cell => cell.getAttribute('aria-sort'))
        });
        const sortBy = label => {
            const button = [...document.querySelectorAll('#results th button')].find(item => item.textContent === label);
            if (!button) throw new Error('Missing sort button for ' + label);
            button.click();
            const ascending = snapshot();
            button.click();
            return { ascending, descending: snapshot() };
        };

        const results = {
            defaults,
            requests,
            arrival: snapshot(),
            ip: sortBy('IP address'),
            latency: sortBy('Latency (ms)'),
            hostname: sortBy('Hostname'),
            vendor: sortBy('Vendor')
        };
        const sortedAddress = document.querySelector('#results tbody .host-copy').title;
        scanEvent('Running');
        results.copy = {
            runningButtons, completedButtons, clipboard: [...clipboard], notice, keptButton, sortedAddress,
            restartedButtons: copyButtons().length
        };

        const stopScan = async rows => {
            scanEvent('Running',rows);
            [...form.querySelectorAll('button')].find(button => button.textContent === 'Stop').click();
            await flush();
            scanEvent('Stopping',rows);
            const stoppingButtons = copyButtons().length;
            scanEvent('Stopped',rows);
            return stoppingButtons;
        };
        const partialRows = [rows[0], { IPAddress: rows[1].IPAddress, LatencyMs: rows[1].LatencyMs }];
        const stoppingButtons = await stopScan(partialRows);
        const stoppedValues = copyButtons();
        stoppedValues.find(button => button.title === 'Copy ip address 192.0.2.11').click();
        await flush();
        results.stopped = { requests: [...stopRequests], stoppingButtons, buttons: stoppedValues.length, copied: clipboard.at(-1) };

        await stopScan([]);
        results.emptyStop = {
            requests: stopRequests.slice(1),
            rows: snapshot().addresses,
            buttons: copyButtons().length,
            empty: document.querySelector('#results .empty').textContent,
            problem: document.querySelector('#problem').textContent,
            canRunAgain: !form.querySelector('button[type="submit"]').disabled
        };
        const notes = document.querySelector('#scan-limits');
        const setTarget = value => {
            Target.value = value;
            Target.dispatchEvent(new window.Event('input', { bubbles: true }));
        };
        scanEvent('Completed',[],{ prefixCapped: true, totalCapped: true });
        const explicit = notes.textContent;
        setTarget('');
        const both = notes.textContent;
        scanEvent('Completed',[],{ prefixCapped: true, totalCapped: false });
        const prefixOnly = notes.textContent;
        scanEvent('Completed',[],{ prefixCapped: false, totalCapped: true });
        const totalOnly = notes.textContent;
        scanEvent('Running',[]);
        results.limits = {
            explicit, both, prefixOnly, totalOnly, none: notes.textContent,
            headerHidden: document.querySelector('#tool-hint').hidden,
            underTarget: notes.parentElement === Target.closest('label')
        };
        return results;
    } finally {
        window.close();
    }
}

exerciseScan().then(result => {
    process.stdout.write(JSON.stringify(result));
}).catch(error => {
    process.stderr.write(error.stack + '\n');
    process.exitCode = 1;
});
