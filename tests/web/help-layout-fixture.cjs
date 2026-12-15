'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const {execFile} = require('node:child_process');
const {promisify} = require('node:util');

const browser = process.env.NETWORK_TOOLS_TEST_BROWSER;
assert.ok(browser,'Set NETWORK_TOOLS_TEST_BROWSER to a Chromium or Edge executable.');
const root = path.join(__dirname,'../..');
const name = 'tools/invoke-networkscan';
const catalog = fs.readFileSync(path.join(root,'web/help-catalog.json'),'utf8');
const doc = JSON.stringify({
    markdown:fs.readFileSync(path.join(root,'docs/tools/invoke-networkscan.md'),'utf8'),
    documents:JSON.parse(catalog).documents
});

async function check() {
    const failures = [];
    const assert = (condition,message) => { if (!condition) failures.push(message); };
    const until = async find => {
        for (let i = 0; i < 200; i++) {
            const found = find();
            if (found) return found;
            await new Promise(resolve => setTimeout(resolve,10));
        }
        throw Error('Timed out waiting for the document');
    };
    const unit = /\d+[ \t\r\n]+(?:(?:ms|s|sec|min|h|KB|KiB|MB|MiB|GB|GiB|bits?|bytes?|Mbps|Gbps|pps)\b|%)/;
    for (const width of [1280,320]) {
        for (const panel of [false,true]) {
            const label = (panel ? 'Panel' : 'Standalone') + ' at ' + width + 'px';
            const frame = document.createElement('iframe');
            frame.width = width;
            frame.height = 600;
            frame.src = panel ? '/' : '/help.html?doc=tools%2Finvoke-networkscan';
            await new Promise(resolve => {
                frame.onload = resolve;
                document.body.append(frame);
            });
            const doc = frame.contentDocument, find = selector => doc.querySelector(selector);
            if (panel) {
                await until(() => find('#nav a'));
                find('#help-open').click();
                const view = await until(() => find('#help-controls:not([hidden]) #help-view'));
                view.value = 'commands';
                view.dispatchEvent(new frame.contentWindow.Event('change'));
                find('#help-list [data-topic="Invoke-NetworkScan"]').click();
                find('#help-topic details').open = true;
            }
            const article = await until(() => find(panel ? '#help-topic article:has(table)' : '#help-document:has(table)'));
            const tokens = [...article.querySelectorAll('th,td')].filter(cell => /^\S+$/.test(cell.textContent.trim()));
            assert(tokens.length > 0,label + ' has no single-token cells');
            for (const cell of tokens) {
                const range = doc.createRange();
                range.selectNodeContents(cell);
                const rects = [...range.getClientRects()].filter(rect => rect.width > 0);
                assert(rects.length && rects.every(rect => rect.top < rects[0].bottom && rect.bottom > rects[0].top),
                    label + ' wraps ' + cell.textContent);
            }
            const pairs = [...article.querySelectorAll('p + p')];
            assert(pairs.length > 0,label + ' has no consecutive paragraphs');
            assert(pairs.every(p => p.getBoundingClientRect().top > p.previousElementSibling.getBoundingClientRect().bottom),
                label + ' has consecutive paragraphs with no spacing');
            const walker = doc.createTreeWalker(article,4);
            let matches = 0;
            while (walker.nextNode()) {
                const text = walker.currentNode;
                if (text.parentElement.closest('code')) continue;
                if (/\d\u00a0ms\b/.test(text.data)) matches++;
                if (unit.test(text.data)) failures.push(label + ' has a breakable number and unit: ' + unit.exec(text.data)[0]);
            }
            assert(matches >= 2,label + ' is missing nonbreaking number and unit pairs');
            if (width === 320) {
                const wrapper = article.querySelector('.help-doc-table');
                assert(wrapper.scrollWidth > wrapper.clientWidth,label + ' does not contain the wide table in a scroller');
            }
            const page = doc.documentElement;
            assert(page.scrollWidth <= page.clientWidth,label + ' has page overflow');
            if (panel) {
                const topic = find('#help-topic');
                assert(topic.scrollWidth <= topic.clientWidth,label + ' has topic overflow');

                find('#help-list [data-topic="Invoke-SnmpServer"]').click();
                const secret = find('#help-parameter-AuthPassword');
                secret.value = 'variable';
                secret.dispatchEvent(new frame.contentWindow.Event('change'));
                const actions = topic.querySelector('.command-copy-actions');
                const buttons = [...actions.children].map(button => button.getBoundingClientRect());
                assert(!actions.hidden && buttons.every(button => button.width > 0 && button.top === buttons[0].top),
                    label + ' does not keep the three copy actions on one line');
                assert(topic.scrollWidth <= topic.clientWidth,label + ' has topic overflow with the copy actions');
            }
            frame.remove();
        }
    }
    if (failures.length) throw Error(failures.join(' / '));
}

async function run() {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(),'network-tools-help-layout-'));
    const server = http.createServer((request,response) => {
        const url = new URL(request.url,'http://127.0.0.1');
        if (url.pathname === '/fixture') {
            response.setHeader('Content-Type','text/html; charset=utf-8');
            return response.end('<!doctype html><html><body><script>(' + check + ')().then(' +
                '() => { document.body.dataset.result = "passed"; }, ' +
                'error => { document.body.dataset.result = error.message; });</script>');
        }
        const data = url.pathname === '/help/catalog' ? catalog :
            url.pathname === '/help/document' && url.searchParams.get('doc') === name ? doc : null;
        if (data) {
            response.setHeader('Content-Type','application/json; charset=utf-8');
            return response.end(data);
        }
        const asset = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
        const types = {'.html':'text/html','.css':'text/css','.js':'text/javascript','.json':'application/json'};
        const type = types[path.extname(asset)];
        const file = path.join(root,'web',asset);
        if (!type || !/^[\w.-]+$/.test(asset) || !fs.existsSync(file)) {
            response.writeHead(404);
            return response.end();
        }
        response.setHeader('Content-Type',type + '; charset=utf-8');
        response.end(fs.readFileSync(file));
    });
    try {
        await new Promise((resolve,reject) => server.listen(0,'127.0.0.1',resolve).once('error',reject));
        const {stdout} = await promisify(execFile)(browser,[
            '--headless=new','--disable-background-networking','--no-first-run','--no-default-browser-check','--no-sandbox',
            '--disable-gpu','--virtual-time-budget=5000','--timeout=10000','--user-data-dir=' + path.join(temp,'profile'),
            '--dump-dom','http://127.0.0.1:' + server.address().port + '/fixture'
        ],{timeout:25000,maxBuffer:2 * 1024 * 1024});
        const result = /data-result="([^"]*)"/.exec(stdout)?.[1];
        if (result !== 'passed') throw Error(result || 'The browser returned no layout test result.');
    } finally {
        server.close();
        fs.rmSync(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
    }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
