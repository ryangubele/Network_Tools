'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {runBrowserChecks} = require('./browser-checks.cjs');
const asset = name => fs.readFileSync(path.join(__dirname,'../../web',name),'utf8');

const page = asset('index.html').replace(/<script\b[^>]*>[\s\S]*?<\/script>/g,'').replace(/<link\b[^>]*>/g,'')
    .replace('</head>','<style>' + asset('app.css') + asset('host-info.css') + '</style></head>');
const setup = (html,width) => {
    const frame = document.createElement('iframe');
    frame.width = width;
    frame.height = 480;
    document.body.append(frame);
    const doc = frame.contentDocument;
    doc.open();
    doc.write(html);
    doc.close();
    const {defaultView:win} = doc;
    const find = selector => doc.querySelector(selector);
    find('#title').textContent = 'Tall tool result';
    find('#results').style.height = '3500px';
    for (let i = 0; i < 80; i++) {
        const link = doc.createElement('a');
        link.href = '#tool-' + i;
        link.textContent = 'Tool ' + i;
        find('#nav').append(link);
    }
    return {win,doc,find};
};
async function check(html, scripts, catalog, help) {
    function assert(condition,message) { if (!condition) throw Error(message); }
    {
        const {win,doc,find} = await setup(html.replace('@media print','@media all'),700);
        const results = find('#results'), root = doc.documentElement;
        results.style.height = '';
        results.innerHTML = '<div class="scroll compact"><table><thead><tr><th><button>Name</button></th><th>Value</th></tr></thead><tbody>' +
            ('<tr><td>port</td><td>' + 'x'.repeat(300) + '</td></tr>').repeat(60) + '</tbody></table></div><button class="show-rows">Show all rows</button>';
        const display = selector => win.getComputedStyle(find(selector)).display;
        for (const selector of ['aside','.header-status','.settings','.show-rows']) assert(display(selector) === 'none',selector + ' is printed');
        const list = find('.scroll'), box = list.getBoundingClientRect();
        assert(find('table').getBoundingClientRect().bottom <= box.bottom + 1 && box.height > 480,'A printed table is cut off');
        assert(root.scrollHeight + 1 >= box.bottom,'The printed page is shorter than its table: ' + root.scrollHeight + ' < ' + box.bottom);
        assert(root.scrollWidth === root.clientWidth,'A printed table is wider than the page');
        assert(win.getComputedStyle(root).backgroundColor === 'rgb(255, 255, 255)','The printed page is not white');
        // Chrome doesn't repeat headings on each page when they hold a button box.
        assert(display('th button') === 'contents','Sortable headings keep their button box');
        find('.workspace').classList.add('dns-server-workspace');
        assert(display('.settings') !== 'none','The DNS server prints without its form');

        results.innerHTML = '<div class="snmp-browser"><section class="snmp-pins"><ul><li>' +
            '<span class="copy-value"><code>Pinned object</code></span><span class="copy-value"><code>' +
            'v'.repeat(300) + '</code></span></li></ul></section><table><tbody><tr><td>' +
            '<button class="snmp-toggle">SNMP branch</button></td></tr></tbody></table></div>';
        const label = doc.createRange();
        label.selectNodeContents(find('.snmp-toggle'));
        assert(label.getBoundingClientRect().width > 0,'A printed SNMP branch label is hidden');
        const reading = find('.snmp-pins .copy-value:nth-child(2) code');
        assert(reading.clientHeight > 20 && reading.scrollWidth <= reading.clientWidth + 1,'A printed pinned SNMP value is cut off');
    }
    for (const width of [1100,320]) {
        const {win,doc,find} = await setup(html,width);
        const root = doc.documentElement, header = find('header'), nav = find('#nav'), toggle = find('#nav-toggle');
        const buttons = ['#help-open','#agent-connect','#shutdown'].map(find);
        const bounds = () => buttons.map(button => button.getBoundingClientRect());
        root.style.setProperty('--header-height',header.getBoundingClientRect().height + 'px');
        assert(root.scrollWidth === root.clientWidth,'Width ' + width + ' has page overflow');
        // Full-page screenshots and printing use the height of the page.
        assert(root.scrollHeight >= find('#results').getBoundingClientRect().bottom,'The page is shorter than its results');
        const visible = () => bounds().every(rect => rect.width > 0 && rect.top >= 0 && rect.bottom <= win.innerHeight);
        assert(visible(),'Sidebar control is out of view');
        win.scrollTo(0,1000);
        assert(win.scrollY === 1000,'The page did not scroll');
        assert(visible(),'Scrolling moved a sidebar control out of view');
        // A pinned header would cover rows in a full-page screenshot taken after scrolling.
        assert(header.getBoundingClientRect().bottom <= 0,'The header stayed over the results');
        if (width === 320) {
            assert(win.getComputedStyle(nav).display === 'none','Phone menu should start collapsed');
            toggle.setAttribute('aria-expanded','true');
        }
        assert(nav.scrollHeight > nav.clientHeight,'Long tool menu must scroll inside the sidebar');
        const offset = win.scrollY;
        nav.scrollTop = 300;
        assert(nav.scrollTop === 300 && win.scrollY === offset,'Scrolling the menu moved the page');
        for (const rect of bounds()) assert(rect.bottom <= win.innerHeight,'Expanded menu pushed a control out of view');

        win.EventSource = class {};
        win.fetch = async url => {
            if (url === '/tools.json?startup=1') return {ok:true,json:async () => catalog};
            if (url === '/help/catalog') return {ok:true,json:async () => help};
            throw Error('Unexpected request ' + url);
        };
        win.eval(scripts + '\nwindow.exportGraph = traceGraphExport; window.renderPng = traceGraphPng;');
        await new Promise(resolve => win.setTimeout(resolve,0));
        find('#help-open').click();
        await new Promise(resolve => win.setTimeout(resolve,0));
        find('#help-view').value = 'commands';
        find('#help-view').dispatchEvent(new win.Event('change'));
        const search = find('#help-search');
        search.value = 'Get-TlsCertificate';
        search.dispatchEvent(new win.Event('input'));
        const topic = find('#help-topic');
        const fields = [...topic.querySelectorAll('.help-fields .field:not([hidden])')];
        const input = field => field.querySelector('input,select,textarea').getBoundingClientRect();
        const a = input(fields[0]), b = input(fields[1]);
        assert(a.height === b.height && a.height === 36,'Help controls have different heights');
        if (width === 320) {
            assert(a.left === b.left && a.top < b.top,'Phone builder should be one column');
        } else {
            assert(a.left < b.left && a.top === b.top,'Desktop fields are not aligned across a row');
        }
        const bubble = fields[0].querySelector('.help-trigger');
        bubble.focus();
        bubble.click();
        assert(bubble.getAttribute('aria-expanded') === 'true','Click did not open parameter help');
        bubble.dispatchEvent(new win.KeyboardEvent('keydown',{key:'Escape',bubbles:true}));
        assert(bubble.getAttribute('aria-expanded') === 'false','Escape did not close parameter help');
        const preview = find('.help-command-output');
        topic.scrollTop = Math.max(0,preview.offsetTop - topic.offsetTop + 60);
        assert(topic.scrollTop > 0,'Help topic must scroll');
        const top = topic.getBoundingClientRect().top;
        assert(Math.abs(preview.getBoundingClientRect().top - top) < 8,'Command preview did not stick in the topic');
        assert(topic.scrollWidth === topic.clientWidth,'Help topic has horizontal overflow at ' + width + 'px');
        assert(root.scrollWidth === root.clientWidth,'Help has page overflow at ' + width + 'px');
        if (width === 1100) {
            const container = doc.createElement('div');
            container.innerHTML = '<div class="trace-path" data-protocol="ICMP"><svg width="1200" height="100">' +
                '<rect x="1100" width="100" height="100" fill="red"/></svg></div>';
            const png = await win.renderPng(win.exportGraph(container,'Test'));
            assert(png.type === 'image/png','PNG encoding failed');
            const bitmap = await win.createImageBitmap(png);
            // The 2x image contains a 50 px title and latency legend above the 100 px graph.
            assert(bitmap.width === 2400 && bitmap.height === 300,'Full graph dimensions were lost');
            const canvas = doc.createElement('canvas');
            const ctx = canvas.getContext('2d');
            ctx.drawImage(bitmap,-2300,-160);
            assert(ctx.getImageData(0,0,1,1).data.join() === '255,0,0,255','Off-screen graph was clipped');
            bitmap.close();
        }
    }
}
const scripts = ['host-info.js','discovery.js','snmp.js','traceroute.js','certificate-tools.js','certificate-requests.js','help.js','app.js'].map(asset).join('\n');
const args = [page,scripts,JSON.parse(asset('tools.json')),JSON.parse(asset('help-catalog.json'))]
    .map(value => JSON.stringify(value).replace(/</g,'\\u003c'));
runBrowserChecks('const setup = ' + setup + ';\n(' + check + ')(' + args.join(',') + ')')
    .catch(error => { console.error(error); process.exitCode = 1; });
