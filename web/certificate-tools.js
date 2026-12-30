'use strict';

const certificateOutputs = {
    pem:['PEM certificates', 'certificates.pem'],
    der:['DER certificate', 'certificate.der'],
    base64:['Base64 DER certificate', 'certificate.der.b64'],
    pkcs7:['PKCS#7 certificates (.p7b)', 'certificates.p7b'],
    pfx:['PKCS#12 (.pfx)', 'certificate.pfx'],
    'key-pem':['PKCS#8 private key (PEM)', 'private-key.pem'],
    'key-der':['PKCS#8 private key (DER)', 'private-key.der']
};
const publicCertificateOutputs = ['pem','der','base64','pkcs7'];
const privateKeyOutputs = ['key-pem','key-der'];
const certificateConversions = {
    certificates:{...Object.fromEntries(publicCertificateOutputs.map(format => [format,'convert'])), pfx:'assemble'},
    pfx:{...Object.fromEntries(publicCertificateOutputs.map(format => [format,'certificates'])),
        pfx:'repack', 'key-pem':'extract', 'key-der':'extract'},
    key:{pfx:'assemble', 'key-pem':'rekey', 'key-der':'rekey'}
};

function showCertificateField(input, visible, required = false) {
    input.closest('.field,.check').hidden = !visible;
    input.disabled = !visible;
    input.required = visible && required;
    if (!visible && input.type !== 'select-one') input.value = '';
}

async function requestCertificateFile(files, passwords, headers, signal) {
    const encoder = new TextEncoder();
    const passwordBytes = passwords.map(value => encoder.encode(value));
    const parts = [...files, ...passwordBytes];
    const lengths = new DataView(new ArrayBuffer(4 * parts.length));
    parts.forEach((part, index) => lengths.setInt32(4 * index, part?.size ?? part?.byteLength ?? 0, true));
    const body = new Blob([lengths.buffer, ...parts.filter(Boolean)], {type:'application/octet-stream'});
    passwordBytes.forEach(bytes => bytes.fill(0));
    passwords.fill('');
    const response = await fetch('/certificate-tools/convert', {
        method:'POST', mode:'same-origin', cache:'no-store', signal, body,
        headers:{'X-Network-Tools':'1', ...headers}
    });
    if (!response.ok) {
        const detail = await response.text();
        throw Error(detail || (response.status === 503 ? 'Certificate tools are busy. Try again.' : 'The server rejected the request.'));
    }
    const filename = /filename="([a-z0-9.-]+)"/i.exec(response.headers.get('Content-Disposition') || '')?.[1];
    return { filename, data:await response.blob() };
}

function createCertificateTools(panel) {
    panel.innerHTML = `
        <div class="certificate-mode" role="group" aria-label="Certificate tools">
            <button type="button" id="certificate-show-convert" aria-pressed="true">Convert files</button>
            <button type="button" id="certificate-show-csr" aria-pressed="false">Generate CSR</button>
            <button type="button" id="certificate-show-check" aria-pressed="false">Check password</button>
        </div>
        <form id="certificate-converter" autocomplete="off">
            <button id="certificate-copy-command" class="copy-command-link" type="button"><span>Copy as command</span><span>Copied</span></button>
            <label class="field">
                <span>Input file</span>
                <input type="file" id="certificate-source" aria-describedby="certificate-status" required>
            </label>
            <label class="field">
                <span>Input type</span>
                <select id="certificate-input" required>
                    <option value="">Choose input type</option>
                    <option value="certificates">Certificate or bundle</option>
                    <option value="pfx">PKCS#12 (.pfx, .p12)</option>
                    <option value="key">Private key (PEM or PKCS#8 DER)</option>
                </select>
            </label>
            <label class="field">
                <span>Output format</span>
                <select id="certificate-format" required></select>
            </label>
            <label class="field">
                <span id="certificate-companion-label"></span>
                <input type="file" id="certificate-companion" aria-describedby="certificate-status">
            </label>
            <label class="field"><span>Additional certificates (optional)</span><input type="file" id="certificate-chain" aria-describedby="certificate-status"></label>
            <p id="certificate-status" role="status"></p>
            <label class="field">
                <span id="certificate-old-label"></span>
                <input type="password" id="certificate-old-passphrase" autocomplete="new-password" maxlength="1024">
            </label>
            <label class="field">
                <span>Output encryption</span>
                <select id="certificate-protection"></select>
            </label>
            <label class="field">
                <span>Output passphrase</span>
                <input type="password" id="certificate-new-passphrase" autocomplete="new-password" maxlength="1024">
            </label>
            <label class="field">
                <span>Confirm output passphrase</span>
                <input type="password" id="certificate-confirm" autocomplete="new-password" maxlength="1024">
            </label>
            <p id="certificate-plain-note" class="field-note field-warning" hidden>Anyone with the output file can use the private key.</p>
            <p id="certificate-format-note" class="field-note field-warning" hidden></p>
            <div class="actions">
                <button id="certificate-download" type="submit" class="primary">Download</button>
                <button id="certificate-save" type="submit" hidden>Save as…</button>
            </div>
            <details class="certificate-shortcuts">
                <summary>Task shortcuts</summary>
                <div class="certificate-mode">
                    <button type="button" data-input="certificates" data-output="pfx">Assemble a PFX with a key</button>
                    <button type="button" data-input="pfx" data-output="key-pem">Extract a PFX key</button>
                    <button type="button" data-input="pfx" data-output="pfx">Change a PFX passphrase</button>
                    <button type="button" data-input="key" data-output="key-pem">Change a key passphrase</button>
                </div>
            </details>
        </form>
        <div id="certificate-csr" hidden></div>
        <form id="certificate-check" autocomplete="off" hidden>
            <button id="certificate-check-copy" class="copy-command-link" type="button" value="check-password"><span>Copy as command</span><span>Copied</span></button>
            <label class="field"><span>PFX or private key</span><input id="certificate-check-file" type="file" required></label>
            <label class="field">
                <span>Passphrase</span>
                <input id="certificate-check-password" type="password" autocomplete="new-password" maxlength="1024" aria-describedby="certificate-check-hint">
                <small id="certificate-check-hint">Leave blank to check an empty passphrase.</small>
            </label>
            <button id="certificate-check-submit" type="submit">Check</button>
            <p id="certificate-check-status" role="status"></p>
            <ul id="certificate-check-parts" hidden></ul>
        </form>`;

    const field = name => panel.querySelector('#certificate-' + name);
    const form = field('converter');
    const csrPanel = field('csr');
    const csr = createCertificateRequestTools(csrPanel);
    const tabs = [field('show-convert'),field('show-csr'),field('show-check')];
    const checkForm = field('check');
    const checkFile = field('check-file');
    const checkPassword = field('check-password');
    const checkSubmit = field('check-submit');
    const checkStatus = field('check-status');
    const checkParts = field('check-parts');
    const checkCopy = field('check-copy');
    checkCopy.onclick = () => copyCurrentToolCommand(checkCopy,checkForm,checkStatus);
    const source = field('source');
    const input = field('input');
    const companion = field('companion');
    const chain = field('chain');
    const oldPassword = field('old-passphrase');
    const newPassword = field('new-passphrase');
    const confirm = field('confirm');
    const format = field('format');
    const protection = field('protection');
    const status = field('status');
    addLabelHelp(source,'Choose a file up to 4 MiB. The converter checks the file to suggest an input type.');
    addLabelHelp(chain,'Add issuer certificates to include them in the exported PKCS#12 bundle.');
    describe(format,field('format-note').id);
    const copyCommand = field('copy-command');
    copyCommand.onclick = () => copyCurrentToolCommand(copyCommand,form,status);
    const copyActions = createCommandCopyActions((button,part) => copyCurrentToolCommand(button,form,status,part));
    copyCommand.after(copyActions);
    const refreshCopy = () => showCommandCopyActions(copyCommand,copyActions,
        Object.keys(configuredToolSecrets({id:'certificate-tools'},form)).length > 0);
    form.addEventListener('input',refreshCopy);
    form.addEventListener('change',refreshCopy);
    const download = field('download');
    const save = field('save');
    save.hidden = typeof window.showSaveFilePicker !== 'function';
    let request;
    let checkRequest;
    let online = false;
    let detection = 0;
    let requireCompanion = false;

    function clearCheckResult() {
        checkStatus.textContent = '';
        checkParts.replaceChildren();
        checkParts.hidden = true;
    }
    function resetCheck() {
        checkRequest?.abort();
        checkRequest = null;
        checkPassword.value = checkFile.value = '';
        checkFile.disabled = checkPassword.disabled = false;
        checkSubmit.disabled = !online;
        clearCheckResult();
    }
    checkFile.onchange = () => {
        checkPassword.value = '';
        clearCheckResult();
    };
    checkForm.onsubmit = async event => {
        event.preventDefault();
        const file = checkFile.files[0];
        if (!online || checkRequest || !file) return;
        clearCheckResult();
        if (!file.size || file.size > 4 * 1024 * 1024) {
            checkPassword.value = '';
            checkStatus.textContent = 'Choose a nonempty file of 4 MiB or less.';
            return;
        }
        const controller = checkRequest = new AbortController();
        checkSubmit.disabled = checkFile.disabled = checkPassword.disabled = true;
        checkStatus.textContent = 'Checking passphrase…';
        const pending = requestCertificateFile([file, undefined, undefined], [checkPassword.value, ''],
            {'X-Certificate-Operation':'check-password'}, controller.signal);
        checkPassword.value = '';
        try {
            const {data} = await pending;
            const result = JSON.parse(await data.text());
            if (checkRequest !== controller) return;
            checkStatus.textContent = result.Format ? result.Format + ' — ' + result.Message : result.Message;
            const states = {
                Opened:'Opened', NotOpened:'Could not open', NoPassword:'Opens without a passphrase',
                Unprotected:'Unprotected', Unsupported:'Unsupported', Damaged:'Damaged'
            };
            for (const part of result.Parts) {
                const item = document.createElement('li');
                item.textContent = part.Part + ' — ' + states[part.State] + (part.Details ? ' (' + part.Details + ')' : '');
                checkParts.append(item);
            }
            checkParts.hidden = !result.Parts.length;
        } catch (error) {
            if (checkRequest === controller && error.name !== 'AbortError')
                checkStatus.textContent = error.message || 'The passphrase check failed.';
        } finally {
            if (checkRequest === controller) {
                checkRequest = null;
                checkFile.disabled = checkPassword.disabled = false;
                checkSubmit.disabled = !online;
            }
        }
    };

    function clearPasswords() {
        oldPassword.value = newPassword.value = confirm.value = '';
        confirm.setCustomValidity('');
        refreshCopy();
    }
    function syncProtection() {
        const encrypted = !protection.disabled && protection.value !== 'plain';
        showCertificateField(newPassword, encrypted, true);
        showCertificateField(confirm, encrypted, true);
        confirm.setCustomValidity('');
        field('plain-note').hidden = protection.disabled || protection.value !== 'plain';
        refreshCopy();
    }
    function syncFiles() {
        const assemble = format.value === 'pfx' && input.value !== 'pfx';
        const fromKey = input.value === 'key';
        showCertificateField(companion, assemble, fromKey || requireCompanion);
        field('companion-label').textContent = fromKey ? 'Matching certificate or bundle' :
            requireCompanion ? 'Matching private key' : 'Matching private key (optional)';
        showCertificateField(chain, assemble);
        const keyPassphrase = fromKey || (assemble && companion.files.length > 0);
        field('old-label').textContent = input.value === 'pfx' ? 'PFX passphrase (if set)' : 'Private-key passphrase (if encrypted)';
        showCertificateField(oldPassword, keyPassphrase || input.value === 'pfx');
    }
    function syncOutput() {
        syncFiles();
        const key = privateKeyOutputs.includes(format.value);
        const previous = protection.value;
        const choices = [['aes256','AES-256'],['aes128','AES-128']];
        if (key) choices.push(['plain','None (unencrypted)']);
        protection.replaceChildren(...choices.map(([value,label]) => new Option(label,value)));
        if (choices.some(([value]) => value === previous)) protection.value = previous;
        showCertificateField(protection, key || format.value === 'pfx');
        const note = field('format-note');
        note.hidden = !['der','base64'].includes(format.value);
        note.textContent = note.hidden ? '' : input.value === 'pfx'
            ? 'Exports the certificate paired with the private key, or the only certificate in the PFX.'
            : 'This format requires a single certificate.';
        syncProtection();
    }
    function syncInput(wanted = format.value) {
        const formats = Object.keys(certificateConversions[input.value] || {});
        format.replaceChildren(new Option('Choose output format',''), ...formats.map(value => new Option(certificateOutputs[value][0],value)));
        if (formats.includes(wanted)) format.value = wanted;
        format.disabled = formats.length === 0;
        syncOutput();
    }
    function updateButtons() {
        download.disabled = save.disabled = !online || Boolean(request);
    }
    function lockForm(locked) {
        for (const control of [source,input,format,companion,chain,oldPassword,protection,newPassword,confirm]) {
            control.disabled = locked || control.closest('.field').hidden || (control === format && !input.value);
        }
        form.querySelectorAll('[data-input]').forEach(button => { button.disabled = locked; });
        updateButtons();
        refreshCopy();
    }
    function reset() {
        request?.abort();
        request = null;
        detection++;
        requireCompanion = false;
        clearPasswords();
        source.value = companion.value = chain.value = input.value = '';
        status.textContent = '';
        syncInput('');
        lockForm(false);
    }
    const changeType = value => {
        if (input.value !== value) {
            requireCompanion = false;
            companion.value = chain.value = '';
            input.value = value;
            syncInput('');
        }
    };
    source.onchange = async () => {
        const picked = source.files[0];
        const pending = ++detection;
        clearPasswords();
        status.textContent = '';
        if (!picked) return;
        const name = picked.name.toLowerCase();
        if (/\.(pfx|p12)$/.test(name)) { changeType('pfx'); return; }
        if (/(\.key(?:\.der)?|private-key(?:-\d{4}-\d\d-\d\dt[\d-]+z)?\.der)$/.test(name)) { changeType('key'); return; }
        if (/\.(crt|cer|b64|p7b|p7c|pkcs7)$/.test(name)) { changeType('certificates'); return; }
        if (/\.der$/.test(name) && input.value) return;
        try {
            const bytes = new Uint8Array(await picked.slice(0,4096).arrayBuffer());
            if (pending !== detection) { bytes.fill(0); return; }
            const prefix = new TextDecoder().decode(bytes);
            bytes.fill(0);
            if (/-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/.test(prefix)) changeType('key');
            else if (/-----BEGIN (?:CERTIFICATE|PKCS7)-----/.test(prefix) || /\.der$/.test(name)) changeType('certificates');
        } catch {
            if (pending === detection) status.textContent = 'Could not read the input file. Choose it again.';
        }
    };
    input.onchange = () => {
        detection++;
        requireCompanion = false;
        companion.value = chain.value = '';
        clearPasswords();
        syncInput('');
    };
    format.onchange = () => {
        requireCompanion = false;
        protection.value = 'aes256';
        syncOutput();
    };
    companion.onchange = () => { oldPassword.value = ''; syncFiles(); };
    protection.onchange = syncProtection;
    confirm.oninput = newPassword.oninput = () => confirm.setCustomValidity('');
    form.querySelectorAll('[data-input]').forEach(button => {
        button.onclick = () => {
            detection++;
            if (input.value !== button.dataset.input) source.value = '';
            changeType(button.dataset.input);
            clearPasswords();
            requireCompanion = button.dataset.input === 'certificates';
            syncInput(button.dataset.output);
            if (!protection.disabled) protection.value = 'aes256';
            syncProtection();
            source.focus();
        };
    });
    form.onsubmit = async event => {
        event.preventDefault();
        if (request || !online || !source.files[0]) return;
        const operation = certificateConversions[input.value]?.[format.value];
        if (!operation) return;
        if (newPassword.value !== confirm.value) {
            confirm.setCustomValidity('The output passphrases do not match.');
            confirm.reportValidity();
            return;
        }
        const files = [source.files[0], companion.disabled ? undefined : companion.files[0], chain.disabled ? undefined : chain.files[0]];
        if (operation === 'assemble' && input.value === 'key') [files[0],files[1]] = [files[1],files[0]];
        if (files.some(file => file?.size > 4 * 1024 * 1024 || file?.size === 0)) {
            status.textContent = 'Choose nonempty files of 4 MiB or less.';
            return;
        }
        const controller = request = new AbortController();
        const output = format.value;
        const headers = {'X-Certificate-Operation':operation,'X-Certificate-Output':output};
        if (!protection.disabled) headers['X-Certificate-Protection'] = protection.value;
        const [,defaultName] = certificateOutputs[output];
        const sameKeyEncoding = input.value === 'key' && (output === 'key-pem' && /\.(pem|key)$/i.test(source.files[0].name) ||
            output === 'key-der' && /\.der$/i.test(source.files[0].name));
        const suggestedName = sameKeyEncoding ? source.files[0].name : defaultName;
        lockForm(true);
        try {
            const target = event.submitter === save ? await window.showSaveFilePicker({suggestedName}) : null;
            if (request !== controller) return;
            status.textContent = 'Processing files…';
            const result = requestCertificateFile(files, [oldPassword.value,newPassword.value], headers, controller.signal);
            clearPasswords();
            const {data,filename} = await result;
            if (request !== controller) return;
            if (target) {
                const stream = await target.createWritable();
                let saved = false;
                try {
                    if (controller.signal.aborted) return;
                    await stream.write(data);
                    if (controller.signal.aborted) return;
                    await stream.close();
                    saved = true;
                } finally {
                    if (!saved) await stream.abort().catch(() => {});
                }
            } else downloadBlob(data,filename || defaultName);
            if (request !== controller) return;
            status.textContent = target ? 'File saved.' : 'Download started.';
            if (target) {
                source.value = companion.value = chain.value = '';
                syncFiles();
            }
        } catch (error) {
            if (request === controller && error.name !== 'AbortError') status.textContent = error.message || 'The conversion failed.';
        } finally {
            if (request === controller) {
                request = null;
                lockForm(false);
            }
        }
    };
    function selectMode(mode) {
        if (mode !== 0) reset();
        if (mode !== 1) csr.reset();
        if (mode !== 2) resetCheck();
        form.hidden = mode !== 0;
        csrPanel.hidden = mode !== 1;
        checkForm.hidden = mode !== 2;
        if (mode === 1) csr.open();
        tabs.forEach((tab,index) => tab.setAttribute('aria-pressed',String(index === mode)));
    }
    tabs.forEach((tab,index) => { tab.onclick = () => selectMode(index); });
    window.addEventListener('pagehide', () => { reset(); csr.reset(); resetCheck(); });
    reset();
    resetCheck();
    return {
        setActive(active) {
            panel.hidden = !active;
            if (!active) { reset(); csr.reset(); resetCheck(); }
            else if (!csrPanel.hidden) csr.open();
        },
        setOnline(connected) {
            online = connected;
            checkSubmit.disabled = !connected || Boolean(checkRequest);
            updateButtons();
            csr.setOnline(connected);
        }
    };
}
