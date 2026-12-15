'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { setTimeout: sleep } = require('node:timers/promises');
const { JSDOM } = require('jsdom');

const base = process.argv[2];
const read = name => readFileSync(join(__dirname,'../../web',name),'utf8');

async function waitFor(condition, description) {
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
        if (condition()) return;
        await sleep(25);
    }
    throw Error('Timed out waiting for ' + description);
}

async function exerciseCsrForm() {
    const {window} = new JSDOM(read('index.html'), {url:base + '/#certificate-tools',runScripts:'outside-only'});
    try {
        window.Blob = Blob;
        window.TextDecoder = TextDecoder;
        window.TextEncoder = TextEncoder;
        window.AbortController = AbortController;
        const posts = [];
        const downloads = [];
        let nextDownload;
        let eventStream;
        let holdImport;
        window.URL.createObjectURL = data => {
            nextDownload = data;
            return 'blob:' + base + '/test';
        };
        window.URL.revokeObjectURL = () => {};
        window.HTMLAnchorElement.prototype.click = function() {
            downloads.push({name:this.download, data:nextDownload});
        };
        window.EventSource = class { constructor() { eventStream = this; } };
        window.fetch = async (path, options = {}) => {
            if (path === '/host-info?wait=1') return {ok:false};
            if (path !== '/certificate-tools/convert') return fetch(base + path,options);
            const headers = new Headers(options.headers);
            headers.set('Origin',base);
            const operation = headers.get('X-Certificate-Operation');
            posts.push({operation, headers, body:options.body});
            const hold = operation === 'csr-import' ? holdImport : null;
            if (hold) {
                holdImport = null;
                const response = await fetch(base + path,{...options, headers, signal:undefined});
                hold.arrived = true;
                await hold.release;
                return response;
            }
            return fetch(base + path,{...options,headers});
        };
        window.eval(['host-info.js','discovery.js','certificate-tools.js','certificate-requests.js','app.js'].map(read).join('\n'));
        await waitFor(() => eventStream?.onopen,'the dashboard');
        eventStream.onopen();

        const get = id => window.document.getElementById(id);
        const details = syntax => get('csr-' + syntax);
        const editor = syntax => details(syntax).querySelector('textarea');
        const save = syntax => details(syntax).querySelector('[data-save]');
        const values = name => [...get('csr-' + name).querySelectorAll('[data-csr-value]')].map(input => input.value);
        const generate = get('csr-download');
        const change = (control, value) => {
            control.value = value;
            control.dispatchEvent(new window.Event('input',{bubbles:true}));
        };
        const load = (syntax,data) => {
            const input = details(syntax).querySelector('input[type=file]');
            const file = new File([data],syntax === 'openssl' ? 'request.cnf' : 'request.cfg');
            Object.defineProperty(input,'files',{value:[file], configurable:true});
            input.dispatchEvent(new window.Event('change'));
        };
        const last = async () => {
            const {name,data} = downloads.at(-1);
            return [name,await data.text()];
        };
        get('certificate-show-csr').click();
        assert.ok(!details('openssl').open && !details('certtool').open);
        assert.ok(generate.disabled);

        change(get('csr-subject').querySelector('[data-csr-value]'),'from-form.example.test');
        get('csr-add-san').click();
        change(get('csr-san').querySelector('[data-csr-value]'),'alternate.example.test');
        get('csr-add-san').click();
        const secondSan = get('csr-san').lastChild;
        change(secondSan.querySelector('select'),'ip');
        const ipSan = secondSan.querySelector('[data-csr-value]');
        change(ipSan,'192.000.2.008');
        const ipError = secondSan.querySelector('.input-validation-error');
        await waitFor(() => ipError?.textContent.includes('Did you mean 192.0.2.8?'),'the inline IP SAN correction');
        assert.ok(generate.disabled);
        change(ipSan,'192.0.2.8');
        get('csr-new').value = get('csr-confirm').value = 'fixture-only-password';
        await waitFor(() => !generate.disabled,'the valid form');
        generate.click();
        await waitFor(() => downloads.length === 1,'the CSR and key ZIP');
        assert.equal(downloads[0].name,'csr-and-key.zip');
        assert.equal(Buffer.from(await downloads[0].data.arrayBuffer()).subarray(0,2).toString(),'PK');
        const signed = posts.find(post => post.operation === 'csr');
        assert.equal(signed.headers.get('X-Csr-Template'),'form');
        const request = Buffer.from(await signed.body.arrayBuffer());
        const state = JSON.parse(request.subarray(20,20 + request.readInt32LE(0)).toString());
        assert.deepEqual(state.subject,[{name:'CN',value:'from-form.example.test'}]);
        assert.deepEqual(state.san,[{name:'dns',value:'alternate.example.test'},{name:'ip',value:'192.0.2.8'}]);
        assert.ok(!JSON.stringify(state).includes('fixture-only-password'));
        assert.equal(get('csr-new').value,'');

        for (const syntax of ['openssl','certtool']) {
            details(syntax).open = true;
            assert.match(editor(syntax).value,/from-form\.example\.test/);
            assert.match(editor(syntax).value,/192\.0\.2\.8/);
            save(syntax).click();
            const [name,text] = await last();
            assert.equal(name,syntax === 'openssl' ? 'request.cnf' : 'request.cfg');
            assert.match(text,/alternate\.example\.test/);
            assert.doesNotMatch(text,/fixture-only-password|PRIVATE KEY/);
        }

        const advanced = `[req]
prompt = no
distinguished_name = subject
default_md = sha384
default_bits = 3072
req_extensions = extensions
[subject]
O = "First group"
1.O = "Second group"
[extensions]
subjectAltName = critical, DNS:from-config.example.test
keyUsage = critical, encipherOnly, keyAgreement
subjectKeyIdentifier = hash`;
        load('openssl',advanced);
        assert.ok(generate.disabled && save('certtool').disabled);
        await waitFor(() => values('subject')[0] === 'First group','the OpenSSL file import');
        assert.deepEqual(values('subject'),['First group','Second group']);
        assert.deepEqual(values('san'),['from-config.example.test']);
        assert.equal(get('csr-digest').value,'sha384');
        assert.equal(get('csr-bits').value,'3072');
        assert.ok(get('csr-san-critical').checked);
        assert.ok(!save('openssl').disabled && save('certtool').disabled);
        assert.match(details('certtool').textContent,/encipherOnly/);
        assert.match(details('certtool').textContent,/subject key identifier/);

        const simple = 'cn = "from-certtool.example.test"\n';
        load('certtool',simple);
        await waitFor(() => values('subject')[0] === 'from-certtool.example.test','the certtool file import');
        assert.deepEqual(values('san'),[]);
        assert.equal(get('csr-digest').value,'sha256');
        assert.equal(get('csr-bits').value,'2048');
        assert.equal(get('csr-ski').value,'');
        assert.ok(!get('csr-san-critical').checked);
        assert.match(editor('openssl').value,/from-certtool\.example\.test/);
        assert.ok(!save('certtool').disabled);
        change(editor('certtool'),simple + 'dns_name = "edited-certtool.example.test"\n');
        await waitFor(() => values('san')[0] === 'edited-certtool.example.test','the edited certtool template');
        assert.match(editor('openssl').value,/edited-certtool\.example\.test/);

        const malformed = '[req]\ndistinguished_name = missing';
        change(editor('openssl'),malformed);
        assert.ok(generate.disabled && save('openssl').disabled && save('certtool').disabled);
        const signingRequests = posts.filter(post => post.operation === 'csr').length;
        generate.form.dispatchEvent(new window.Event('submit',{cancelable:true}));
        assert.equal(posts.filter(post => post.operation === 'csr').length,signingRequests);
        await waitFor(() => /missing a required or referenced section/.test(details('openssl').textContent),'a config error');
        assert.equal(editor('openssl').value,malformed);
        assert.deepEqual(values('subject'),['from-certtool.example.test']);
        assert.ok(generate.disabled && save('openssl').disabled);
        details('openssl').querySelector('[data-discard]').click();
        assert.match(editor('openssl').value,/from-certtool\.example\.test/);
        assert.ok(!generate.disabled && !save('openssl').disabled);

        const openssl = subject => '[req]\nprompt = no\ndistinguished_name = subject\n[subject]\nCN = ' + subject + '\n';
        let release;
        const delayed = holdImport = {release:new Promise(resolve => { release = resolve; }),arrived:false};
        change(editor('openssl'),openssl('older.example.test'));
        await waitFor(() => delayed.arrived,'the delayed older edit');
        change(editor('openssl'),openssl('newer.example.test'));
        await waitFor(() => values('subject')[0] === 'newer.example.test','the latest edit');
        release();
        await sleep(80);
        assert.deepEqual(values('subject'),['newer.example.test']);
        assert.match(editor('certtool').value,/newer\.example\.test/);

        change(get('csr-subject').querySelector('[data-csr-value]'),'form-revision.example.test');
        assert.ok(generate.disabled && save('openssl').disabled);
        await waitFor(() => !generate.disabled,'updated settings');
        assert.match(editor('openssl').value,/form-revision\.example\.test/);
        assert.match(editor('certtool').value,/form-revision\.example\.test/);
        save('certtool').click();
        assert.match((await last())[1],/form-revision\.example\.test/);
    } finally {
        window.close();
    }
}

exerciseCsrForm().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
