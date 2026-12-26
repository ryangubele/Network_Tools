'use strict';

const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { setTimeout: sleep } = require('node:timers/promises');
const { JSDOM } = require('jsdom');

const base = process.argv[2];
const [certificatePath, endpoint] = process.argv.slice(3);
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
        let abortedProfileLoad = false;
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
            if (operation === 'csr-profiles' && !abortedProfileLoad) {
                return new Promise((resolve,reject) => options.signal.addEventListener('abort',() => {
                    abortedProfileLoad = true;
                    reject(options.signal.reason);
                },{once:true}));
            }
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
        const requestCertificateFile = window.eval(['host-info.js','discovery.js','certificate-tools.js','certificate-requests.js','app.js'].map(read).join('\n') + '\n;requestCertificateFile');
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
        const showCsr = get('certificate-show-csr');
        const showConvert = get('certificate-show-convert');
        const profile = get('csr-profile');
        showCsr.click();
        await waitFor(() => posts.some(post => post.operation === 'csr-profiles'),'the first template request');
        showConvert.click();
        assert.ok(abortedProfileLoad);
        showCsr.click();
        await waitFor(() => profile.options.length === 6,'the retried template list');
        showConvert.click();
        showCsr.click();
        assert.equal(profile.options.length,6);
        assert.equal(posts.filter(post => post.operation === 'csr-profiles').length,2);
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
        assert.match(downloads[0].name,/^csr-and-key-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}Z\.zip$/);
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
            assert.match(name,/^request-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}Z\.c[nf][fg]$/);
            assert.ok(name.endsWith(syntax === 'openssl' ? '.cnf' : '.cfg'));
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

        profile.value = 'tls-server-client';
        await profile.onchange();
        await waitFor(() => !generate.disabled,'the applied TLS template');
        assert.deepEqual(values('purpose'),['serverAuth','clientAuth']);
        assert.equal(get('csr-ca').value,'false');
        assert.ok(get('csr-key-usage').querySelector('[value="keyEncipherment"]').checked);
        assert.match(editor('openssl').value,/DNS:form-revision\.example\.test|DNS\.1 = "?form-revision\.example\.test/);
        const mode = get('csr-key-mode');
        const signingKey = get('csr-key');
        const usage = name => get('csr-key-usage').querySelector('[value="' + name + '"]');
        usage('keyAgreement').click();
        // An explicit CA:FALSE extension cannot be expressed in a certtool config.
        change(get('csr-ca'),'');
        mode.value = 'ec256';
        mode.onchange();
        assert.ok(!usage('keyEncipherment').checked && usage('keyAgreement').checked);
        mode.value = 'rsa';
        mode.onchange();
        assert.ok(usage('keyEncipherment').checked);
        mode.value = 'existing';
        mode.onchange();

        async function readUsages(operation, data, syntax) {
            const headers = {'X-Certificate-Operation':operation,'X-Certificate-Output':'json'};
            if (syntax) headers['X-Csr-Template'] = syntax;
            const result = await requestCertificateFile([data,undefined,undefined],['',''],headers);
            return JSON.parse(await result.data.text()).settings.keyUsage;
        }
        for (const type of ['ec','rsa']) {
            const rsa = type === 'rsa';
            const {privateKey} = generateKeyPairSync(type,rsa ? {modulusLength:2048} : {namedCurve:'prime256v1'});
            const options = {type:'pkcs8',format:'der'};
            if (rsa) Object.assign(options,{cipher:'aes-256-cbc',passphrase:'fixture-key-password'});
            const file = new File([privateKey.export(options)],type + '.der');
            Object.defineProperty(signingKey,'files',{value:[file],configurable:true});
            signingKey.onchange();
            if (rsa) change(get('csr-old'),options.passphrase);
            await waitFor(() => !generate.disabled && !save('openssl').disabled && !save('certtool').disabled,
                'the prepared configs for the existing ' + type + ' key');

            const expected = rsa ? ['digitalSignature','keyEncipherment','keyAgreement'] : ['digitalSignature','keyAgreement'];
            assert.equal(usage('keyEncipherment').checked,rsa);
            assert.ok(usage('keyAgreement').checked);
            for (const syntax of ['openssl','certtool']) {
                save(syntax).click();
                assert.deepEqual(await readUsages('csr-import',downloads.at(-1).data,syntax),expected);
            }
            const count = downloads.length;
            await generate.form.onsubmit(new window.Event('submit',{cancelable:true}));
            assert.equal(downloads.length,count + 1,generate.form.querySelector('.csr-status').textContent);
            assert.deepEqual(await readUsages('csr-source',downloads.at(-1).data),expected);
        }

        // An explicit uncheck during the existing-key lookup sticks, and an ECDSA key never restores the flag.
        const usageCritical = get('csr-usage-critical');
        mode.value = 'rsa';
        mode.onchange();
        if (usage('keyAgreement').checked) usage('keyAgreement').click();
        if (!usage('digitalSignature').checked) usage('digitalSignature').click();
        if (!usageCritical.checked) usageCritical.click();
        assert.ok(usage('keyEncipherment').checked && usage('digitalSignature').checked && usageCritical.checked);
        const {privateKey:ecKey} = generateKeyPairSync('ec',{namedCurve:'prime256v1'});
        Object.defineProperty(signingKey,'files',{value:[new File([ecKey.export({type:'pkcs8',format:'der'})],'ec.der')],configurable:true});
        mode.value = 'existing';
        mode.onchange();
        signingKey.onchange();
        usageCritical.click();
        assert.ok(!usageCritical.checked);
        await waitFor(() => !generate.disabled && !save('openssl').disabled,'the prepared configs for an existing ECDSA key');
        assert.ok(!usage('keyEncipherment').checked);
        assert.ok(!usageCritical.checked,'the key lookup re-checked an explicitly cleared critical flag');
        save('openssl').click();
        assert.doesNotMatch(await downloads.at(-1).data.text(),/keyUsage\s*=\s*critical/);

        // A critical key usage survives the existing-key lookup when key encipherment is the only usage.
        mode.value = 'rsa';
        mode.onchange();
        for (const name of ['digitalSignature','keyAgreement']) if (usage(name).checked) usage(name).click();
        if (!usageCritical.checked) usageCritical.click();
        assert.ok(usage('keyEncipherment').checked && usageCritical.checked);
        // Switch to an existing key before choosing a file, as a user would.
        Object.defineProperty(signingKey,'files',{value:[],configurable:true});
        mode.value = 'existing';
        mode.onchange();
        assert.ok(!usageCritical.checked && !usage('keyEncipherment').checked);
        const {privateKey:plainRsa} = generateKeyPairSync('rsa',{modulusLength:2048});
        Object.defineProperty(signingKey,'files',{value:[new File([plainRsa.export({type:'pkcs8',format:'der'})],'plain.der')],configurable:true});
        signingKey.onchange();
        await waitFor(() => !generate.disabled && !save('openssl').disabled,'the prepared configs for an existing RSA key');
        assert.ok(usage('keyEncipherment').checked);
        assert.ok(usageCritical.checked,'the critical flag was cleared during the key lookup');
        save('openssl').click();
        assert.match(await downloads.at(-1).data.text(),/keyUsage\s*=\s*critical,\s*keyEncipherment/);
        for (const name of ['digitalSignature','keyAgreement']) usage(name).click();

        usage('keyEncipherment').click();
        mode.value = 'ec256';
        mode.onchange();
        mode.value = 'rsa';
        mode.onchange();
        assert.ok(!usage('keyEncipherment').checked && usage('keyAgreement').checked);

        get('csr-source').open = true;
        const sourceFile = get('csr-source-file');
        Object.defineProperty(sourceFile,'files',{value:[new File([readFileSync(certificatePath)],'old.pem')], configurable:true});
        sourceFile.onchange();
        await get('csr-source-load').onclick();
        await waitFor(() => !generate.disabled,'the certificate prefill');
        assert.deepEqual(values('subject'),['Test Leaf']);
        assert.equal(get('csr-key-mode').value,'rsa');
        assert.ok(get('csr-key-mode').querySelector('[value="existing"]').disabled);

        const kind = get('csr-source-kind');
        kind.value = 'endpoint';
        kind.onchange();
        const address = get('csr-source-endpoint');
        change(address,'127.0.0.1:99999');
        await waitFor(() => /1 to 65535/.test(get('csr-endpoint-error').textContent),'the TLS endpoint parser');
        assert.ok(get('csr-source-load').disabled);
        change(address,endpoint);
        await waitFor(() => !get('csr-source-load').disabled,'the valid loopback endpoint');
        await get('csr-source-load').onclick();
        await waitFor(() => /Form filled/.test(get('csr-source-status').textContent) && !generate.disabled,'the TLS endpoint prefill');
        assert.deepEqual(values('subject'),['Test Leaf']);
        assert.ok(posts.some(post => post.operation === 'csr-source' && decodeURIComponent(post.headers.get('X-Csr-Endpoint')) === endpoint));

        change(get('csr-subject').querySelector('[data-csr-value]'),'edited-renewal.example.test');
        get('csr-new').value = get('csr-confirm').value = 'fixture-only-password';
        change(address,'127.0.0.1:99999');
        await waitFor(() => /1 to 65535/.test(get('csr-endpoint-error').textContent) && !generate.disabled,
            'the editable renewal with an invalid source endpoint');
        assert.ok(get('csr-source-load').disabled);
        assert.ok(generate.form.checkValidity());
        const downloadCount = downloads.length;
        generate.click();
        await waitFor(() => downloads.length === downloadCount + 1,'the renewal request and fresh key');
        const signedRenewal = posts.filter(post => post.operation === 'csr').at(-1);
        assert.equal(signedRenewal.headers.get('X-Csr-Key'),'rsa');
        const renewal = Buffer.from(await signedRenewal.body.arrayBuffer());
        assert.equal(renewal.readInt32LE(4),0);
        assert.equal(JSON.parse(renewal.subarray(20,20 + renewal.readInt32LE(0))).subject[0].value,'edited-renewal.example.test');
    } finally {
        window.close();
    }
}

exerciseCsrForm().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
