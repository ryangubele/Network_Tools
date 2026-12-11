'use strict';

function createCertificateRequestTools(panel) {
    panel.innerHTML = `
        <form autocomplete="off">
            <label class="field">
                <span>Template syntax</span>
                <select id="csr-syntax">
                    <option value="openssl">OpenSSL request config</option>
                    <option value="certtool">GnuTLS certtool template</option>
                </select>
            </label>
            <label class="field">
                <span>Load template file (optional)</span>
                <input type="file" id="csr-load" accept=".cnf,.conf,.cfg,.tmpl,.txt">
            </label>
            <label class="field csr-template">
                <span>Request template</span>
                <textarea id="csr-template" rows="10" spellcheck="false" maxlength="65536" required></textarea>
            </label>
            <div class="csr-template">
                <button type="button" id="csr-example">Insert example</button>
            </div>
            <label class="field">
                <span>Signing key</span>
                <select id="csr-key-mode">
                    <option value="rsa">Generate RSA (2048 bits by default)</option>
                    <option value="ec256">Generate ECDSA P-256</option>
                    <option value="ec384">Generate ECDSA P-384</option>
                    <option value="existing">Use an existing private key</option>
                </select>
            </label>
            <label class="field">
                <span>Private key (PEM or PKCS#8 DER)</span>
                <input type="file" id="csr-key">
            </label>
            <label class="field">
                <span>Private-key passphrase (if encrypted)</span>
                <input type="password" id="csr-old" autocomplete="new-password" maxlength="1024">
            </label>
            <label class="field">
                <span>CSR format</span>
                <select id="csr-format">
                    <option value="pem">PEM (.csr)</option>
                    <option value="der">DER (.der)</option>
                </select>
            </label>
            <label class="field">
                <span>New key encryption</span>
                <select id="csr-protection">
                    <option value="aes256">AES-256</option>
                    <option value="aes128">AES-128</option>
                    <option value="plain">None (unencrypted)</option>
                </select>
            </label>
            <label class="field">
                <span>New key passphrase</span>
                <input type="password" id="csr-new" autocomplete="new-password" maxlength="1024">
            </label>
            <label class="field">
                <span>Confirm key passphrase</span>
                <input type="password" id="csr-confirm" autocomplete="new-password" maxlength="1024">
            </label>
            <p id="csr-plain-note" class="field-note" hidden>Anyone with the ZIP can use the private key.</p>
            <div class="actions"><button type="submit" class="primary" id="csr-download"></button></div>
            <p class="csr-status" role="status"></p>
        </form>`;

    const field = name => panel.querySelector('#csr-' + name);
    const form = panel.querySelector('form');
    const syntax = field('syntax');
    const load = field('load');
    const template = field('template');
    const example = field('example');
    const keyMode = field('key-mode');
    const key = field('key');
    const oldPassword = field('old');
    const format = field('format');
    const protection = field('protection');
    const newPassword = field('new');
    const confirm = field('confirm');
    const download = field('download');
    const status = panel.querySelector('.csr-status');
    const examples = {
        openssl:`[req]
prompt = no
distinguished_name = subject
req_extensions = extensions

[subject]
CN = service.example.test

[extensions]
subjectAltName = @names
extendedKeyUsage = serverAuth

[names]
DNS.1 = service.example.test
IP.1 = 192.0.2.10`,
        certtool:`cn = "service.example.test"
dns_name = "service.example.test"
ip_address = "192.0.2.10"
signing_key
tls_www_server`
    };
    let online = false;
    let request;
    let loading = 0;

    function sync() {
        const existing = keyMode.value === 'existing';
        const encrypted = !existing && protection.value !== 'plain';
        showCertificateField(key, existing, true);
        showCertificateField(oldPassword, existing);
        showCertificateField(protection, !existing);
        showCertificateField(newPassword, encrypted, true);
        showCertificateField(confirm, encrypted, true);
        field('plain-note').hidden = existing || encrypted;
        download.textContent = existing ? 'Download CSR' : 'Download CSR and key as ZIP';
        confirm.setCustomValidity('');
    }
    function lock(locked) {
        for (const control of form.querySelectorAll('input,textarea,select,button')) {
            control.disabled = locked || Boolean(control.closest('label')?.hidden);
        }
        download.disabled = locked || !online;
    }
    function clearPasswords() {
        oldPassword.value = newPassword.value = confirm.value = '';
        confirm.setCustomValidity('');
    }
    function reset() {
        request?.abort();
        request = null;
        loading++;
        form.reset();
        clearPasswords();
        status.textContent = '';
        sync();
        lock(false);
    }
    load.onchange = async () => {
        const file = load.files[0];
        const pending = ++loading;
        load.value = '';
        if (!file) return;
        if (file.size === 0 || file.size > 65536) {
            status.textContent = 'Choose a nonempty template of 64 KiB or less.';
            return;
        }
        try {
            const text = new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
            if (pending !== loading) return;
            if (/^\s*\[\s*req\s*\]/im.test(text)) syntax.value = 'openssl';
            else if (/^\s*(?:cn|organization|dns_name)\s*=/im.test(text)) syntax.value = 'certtool';
            template.value = text;
            status.textContent = '';
        } catch {
            if (pending === loading) status.textContent = 'Could not read the template file.';
        }
    };
    template.oninput = syntax.onchange = () => { loading++; };
    example.onclick = () => {
        if (template.value.trim()) {
            template.focus();
            template.select();
            status.textContent = 'Clear the template to insert the example.';
            return;
        }
        loading++;
        template.value = examples[syntax.value];
        status.textContent = '';
        template.focus();
    };
    keyMode.onchange = () => { clearPasswords(); sync(); };
    protection.onchange = sync;
    key.onchange = () => { oldPassword.value = ''; };
    confirm.oninput = newPassword.oninput = () => confirm.setCustomValidity('');
    form.onsubmit = async event => {
        event.preventDefault();
        if (request || !online || !template.value.trim()) return;
        if (newPassword.value !== confirm.value) {
            confirm.setCustomValidity('The key passphrases do not match.');
            confirm.reportValidity();
            return;
        }
        const config = new Blob([template.value]);
        const selectedKey = key.disabled ? undefined : key.files[0];
        if (config.size > 65536 || (selectedKey && (selectedKey.size === 0 || selectedKey.size > 4 * 1024 * 1024))) {
            status.textContent = 'Choose a template of 64 KiB or less and a nonempty key of 4 MiB or less.';
            return;
        }
        const headers = {'X-Certificate-Operation':'csr', 'X-Certificate-Output':format.value,
            'X-Csr-Template':syntax.value, 'X-Csr-Key':keyMode.value};
        if (!protection.disabled) headers['X-Certificate-Protection'] = protection.value;
        const controller = request = new AbortController();
        loading++;
        lock(true);
        status.textContent = 'Generating request…';
        try {
            const result = requestCertificateFile([config,selectedKey,undefined], [oldPassword.value,newPassword.value],
                headers, controller.signal);
            clearPasswords();
            const {data,filename} = await result;
            if (request !== controller) return;
            downloadCertificateFile(data,filename || 'certificate-request');
            key.value = '';
            status.textContent = 'Download started.';
        } catch (error) {
            if (request === controller) status.textContent = error.message || 'Could not generate the request.';
        } finally {
            if (request === controller) { request = null; lock(false); }
        }
    };
    reset();
    return {
        reset,
        setOnline(connected) {
            online = connected;
            download.disabled = !online || Boolean(request);
        }
    };
}
