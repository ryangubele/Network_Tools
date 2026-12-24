'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const {pathToFileURL} = require('node:url');
const browser = process.env.NETWORK_TOOLS_TEST_BROWSER;
assert.ok(browser,'Set NETWORK_TOOLS_TEST_BROWSER to a Chromium or Edge executable.');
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
    for (const width of [1100,320]) {
        const {win,doc,find} = await setup(html,width);
        const main = find('main'), nav = find('#nav'), toggle = find('#nav-toggle');
        const buttons = ['#help-open','#agent-connect','#shutdown'].map(find);
        const bounds = () => buttons.map(button => button.getBoundingClientRect());
        assert(doc.documentElement.scrollWidth === win.innerWidth,'Width ' + width + ' has page overflow');
        assert(main.scrollHeight > main.clientHeight,'Long results must scroll inside main');
        const before = bounds();
        main.scrollTop = 1000;
        assert(main.scrollTop === 1000 && win.scrollY === 0,'Workspace scroll should leave the page at the top');
        assert(bounds().every((rect,index) => rect.top === before[index].top),'Workspace scroll moved the sidebar controls');
        for (const rect of bounds()) {
            assert(rect.width > 0 && rect.top >= 0 && rect.bottom <= win.innerHeight,'Sidebar control is out of view');
        }
        if (width === 320) {
            assert(win.getComputedStyle(nav).display === 'none','Phone menu should start collapsed');
            toggle.setAttribute('aria-expanded','true');
        }
        assert(nav.scrollHeight > nav.clientHeight,'Long tool menu must scroll inside the sidebar');
        nav.scrollTop = 300;
        assert(nav.scrollTop === 300 && main.scrollTop === 1000,'Scrolling menus changed the workspace offset');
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
        assert(doc.documentElement.scrollWidth === win.innerWidth,'Help has page overflow at ' + width + 'px');
        if (width === 1100) {
            // Keep virtual time from jumping to the dump deadline during native image encoding.
            const tick = setInterval(() => {},1);
            document.body.dataset.result = 'Waiting for PNG';
            const container = doc.createElement('div');
            container.innerHTML = '<div class="trace-path" data-protocol="ICMP"><svg width="1200" height="100">' +
                '<rect x="1100" width="100" height="100" fill="red"/></svg></div>';
            const png = await win.renderPng(win.exportGraph(container,'Test'));
            assert(png.type === 'image/png','PNG encoding failed');
            const bitmap = await win.createImageBitmap(png);
            clearInterval(tick);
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
const temp = fs.mkdtempSync(path.join(os.tmpdir(),'network-tools-scroll-'));
try {
    const file = path.join(temp,'scroll.html');
    const safeHtml = JSON.stringify(page).replace(/</g,'\\u003c');
    const scripts = ['host-info.js','discovery.js','snmp.js','traceroute.js','certificate-tools.js','certificate-requests.js','help.js','app.js'].map(asset).join('\n');
    const args = [safeHtml,...[scripts,JSON.parse(asset('tools.json')),JSON.parse(asset('help-catalog.json'))]
        .map(value => JSON.stringify(value).replace(/</g,'\\u003c'))];
    const script = 'const setup = ' + setup + ';\n(' + check + ')(' + args.join(',') +
        ').then(() => { document.body.dataset.result = "passed"; }, error => { document.body.dataset.result = error.message; });';
    fs.writeFileSync(file,'<!doctype html><html lang="en"><body><script>' + script + '</script></body></html>');
    const run = spawnSync(browser,[
        '--headless=new','--disable-background-networking','--no-first-run','--no-default-browser-check','--no-sandbox',
        '--disable-gpu','--virtual-time-budget=30000','--timeout=10000','--user-data-dir=' + path.join(temp,'profile'),'--dump-dom',pathToFileURL(file).href
    ],{encoding:'utf8',timeout:25000,maxBuffer:2 * 1024 * 1024});
    if (run.error) throw run.error;
    assert.equal(run.status,0,run.stderr);
    const result = /data-result="([^"]*)"/.exec(run.stdout)?.[1];
    assert.equal(result,'passed',result || run.stderr || 'The browser returned no layout test result.');
} finally {
    fs.rmSync(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
}
