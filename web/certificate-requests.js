'use strict';

function createCertificateRequestTools(panel) {
    panel.innerHTML = `
        <form id="csr-form" autocomplete="off">
            <fieldset id="csr-fields">
                <label class="field"><span>Request template</span><select id="csr-profile"><option value="">Custom</option></select></label>
                <details id="csr-source">
                    <summary>Start from existing certificate</summary>
                    <label class="field"><span>Source</span><select id="csr-source-kind"><option value="file">Certificate or CSR file</option><option value="endpoint">TLS endpoint</option></select></label>
                    <label class="field"><span>PEM or DER file</span><input type="file" id="csr-source-file"></label>
                    <label class="field"><span>TLS endpoint</span><input id="csr-source-endpoint" placeholder="example.org:443" maxlength="512"></label>
                    <button type="button" id="csr-source-load">Fill request form</button>
                    <p id="csr-source-status" role="status"></p>
                </details>
                <legend>Request details</legend>
                <h3>Subject</h3>
                <div id="csr-subject"></div>
                <button type="button" id="csr-add-subject">Add subject field</button>
                <datalist id="csr-subject-types"></datalist>
                <h3>Subject alternative names</h3>
                <div id="csr-san"></div>
                <button type="button" id="csr-add-san">Add alternative name</button>
                <details id="csr-extensions">
                    <summary>Request extensions and signing options</summary>
                    <label class="check"><input id="csr-san-critical" type="checkbox"> Mark alternative names critical</label>
                    <fieldset>
                        <legend>Key usage</legend>
                        <div id="csr-key-usage"></div>
                        <label class="check"><input id="csr-usage-critical" type="checkbox"> Mark key usage critical</label>
                    </fieldset>
                    <h3>Extended key usage</h3>
                    <div id="csr-purpose"></div>
                    <button type="button" id="csr-add-purpose">Add key purpose</button>
                    <datalist id="csr-purpose-types"></datalist>
                    <label class="check"><input id="csr-purpose-critical" type="checkbox"> Mark extended key usage critical</label>
                    <label class="field">
                        <span>Basic constraints</span>
                        <select id="csr-ca">
                            <option value="">Omit</option>
                            <option value="false">End entity (CA:FALSE)</option>
                            <option value="true">Certificate authority (CA:TRUE)</option>
                        </select>
                    </label>
                    <label class="field"><span>CA path length (optional)</span><input id="csr-path" type="number" min="0" max="2147483647" step="1"></label>
                    <label class="check"><input id="csr-ca-critical" type="checkbox"> Mark basic constraints critical</label>
                    <h4>Additional extensions</h4>
                    <div id="csr-other-extensions"></div>
                    <button type="button" id="csr-add-extension">Add extension</button>
                    <label class="field">
                        <span>Subject key identifier</span>
                        <select id="csr-ski">
                            <option value="">Omit</option>
                            <option value="false">Public key hash</option>
                            <option value="true">Public key hash (critical)</option>
                        </select>
                    </label>
                    <label class="field">
                        <span>Signing digest</span>
                        <select id="csr-digest"><option value="sha256">SHA-256</option><option value="sha384">SHA-384</option><option value="sha512">SHA-512</option></select>
                    </label>
                    <label class="field">
                        <span>New RSA key size</span>
                        <select id="csr-bits"><option value="2048">2048 bits</option><option value="3072">3072 bits</option><option value="4096">4096 bits</option></select>
                    </label>
                </details>
            </fieldset>
            <fieldset id="csr-download-fields">
                <legend>Signing key and download</legend>
                <label class="field">
                    <span>Signing key</span>
                    <select id="csr-key-mode">
                        <option value="rsa">Generate RSA</option>
                        <option value="ec256">Generate ECDSA P-256</option>
                        <option value="ec384">Generate ECDSA P-384</option>
                        <option value="existing">Use an existing private key</option>
                    </select>
                </label>
                <label class="field"><span>Private key (PEM or PKCS#8 DER)</span><input type="file" id="csr-key"></label>
                <label class="field"><span>Private-key passphrase (if encrypted)</span><input type="password" id="csr-old" autocomplete="new-password" maxlength="1024"></label>
                <label class="field">
                    <span>CSR format</span>
                    <select id="csr-format"><option value="pem">PEM (.csr)</option><option value="der">DER (.der)</option></select>
                </label>
                <label class="field">
                    <span>New key encryption</span>
                    <select id="csr-protection">
                        <option value="aes256">AES-256</option>
                        <option value="aes128">AES-128</option>
                        <option value="plain">None (unencrypted)</option>
                    </select>
                </label>
                <label class="field"><span>New key passphrase</span><input type="password" id="csr-new" autocomplete="new-password" maxlength="1024"></label>
                <label class="field"><span>Confirm key passphrase</span><input type="password" id="csr-confirm" autocomplete="new-password" maxlength="1024"></label>
                <p id="csr-plain-note" class="field-note field-warning" hidden>Anyone with the ZIP can use the private key.</p>
                <div class="actions"><button type="submit" class="primary" id="csr-download"></button></div>
            </fieldset>
            <p class="csr-status" role="status"></p>
        </form>
        <div id="csr-configs"></div>`;

    const field = name => panel.querySelector('#csr-' + name);
    const form = field('form');
    const requestFields = field('fields');
    const keyMode = field('key-mode');
    const key = field('key');
    const oldPassword = field('old');
    const format = field('format');
    const protection = field('protection');
    const newPassword = field('new');
    const confirm = field('confirm');
    const download = field('download');
    addLabelHelp(field('ca'),'Use End entity for a server or client certificate. Choose Certificate authority for a request to issue certificates.');
    addLabelHelp(field('path'),'Limits the number of subordinate certificate authority levels in a chain. Use 0 to disallow subordinate authorities.');
    addLabelHelp(keyMode,'Generate a key to download it with the CSR as a ZIP. Choose an existing key to download only the CSR.');
    const status = panel.querySelector('.csr-status');
    const subjectTypes = {
        CN:'Common name', O:'Organization', OU:'Organizational unit', C:'Country', ST:'State or province', L:'Locality',
        emailAddress:'Email address', street:'Street', postalCode:'Postal code', serialNumber:'Serial number',
        givenName:'Given name', surname:'Surname', DC:'Domain component', UID:'User ID', organizationIdentifier:'Organization identifier'
    };
    const purposeTypes = {
        serverAuth:'TLS server', clientAuth:'TLS client', codeSigning:'Code signing', emailProtection:'Email protection',
        timeStamping:'Time stamping', OCSPSigning:'OCSP signing', anyExtendedKeyUsage:'Any extended key usage'
    };
    const keyUsages = {
        digitalSignature:'Digital signature', nonRepudiation:'Content commitment', keyEncipherment:'Key encipherment',
        dataEncipherment:'Data encipherment', keyAgreement:'Key agreement', keyCertSign:'Certificate signing',
        cRLSign:'CRL signing', encipherOnly:'Encipher only', decipherOnly:'Decipher only'
    };
    const sanTypes = { dns:'DNS name', ip:'IP address', email:'Email address', uri:'URI', other:'Other name (base64 DER)' };
    const profile = field('profile');
    const source = field('source');
    const sourceKind = field('source-kind');
    const sourceFile = field('source-file');
    const sourceEndpoint = field('source-endpoint');
    const sourceLoad = field('source-load');
    const sourceStatus = field('source-status');
    for (const [id, choices] of [['subject-types',subjectTypes],['purpose-types',purposeTypes]])
        field(id).append(...Object.entries(choices).map(([value,label]) => {
            const option = new Option(label,value);
            option.label = label;
            return option;
        }));
    for (const [value,label] of Object.entries(keyUsages)) {
        const item = document.createElement('label');
        item.className = 'check';
        const checkbox = document.createElement('input');
        checkbox.type = 'checkbox';
        checkbox.value = value;
        item.append(checkbox,label);
        field('key-usage').append(item);
    }

    let online = false;
    let signing;
    let validation;
    let scheduled;
    let revision = 0;
    let pending = false;
    let reading = false;
    let draft = null;
    let prepared = null;
    let sanRowNumber = 0;
    let starter;
    let loadingProfiles;
    let newKeyRequired = false;
    let selectedProfile = '';
    const rsaEnciphermentProfiles = new Set();
    const keyEncipherment = field('key-usage').querySelector('[value="keyEncipherment"]');
    let keyEnciphermentEdited = false;
    let existingKeyEncipherment;
    let restoreUsageCritical;
    const awaitingKeyFile = {};
    let sourceEndpointCheck;

    function addRow(kind, entry = {}, focus = false) {
        const row = document.createElement('div');
        row.className = kind === 'purpose' ? 'csr-row csr-purpose-row' : 'csr-row';
        if (entry.rdn != null) row.dataset.rdn = entry.rdn;
        if (entry.encoded) row.dataset.encoded = '';
        if (kind !== 'purpose') {
            const type = document.createElement(kind === 'san' ? 'select' : 'input');
            type.dataset.csrType = '';
            type.setAttribute('aria-label',kind === 'san' ? 'Alternative name type' : 'Subject field name or OID');
            if (kind === 'san') {
                type.append(...Object.entries(sanTypes).map(([value,label]) => new Option(label,value)));
                type.value = entry.name || 'dns';
            } else {
                type.setAttribute('list','csr-subject-types');
                type.value = entry.name || 'CN';
            }
            row.append(type);
        }
        const value = document.createElement('input');
        value.dataset.csrValue = '';
        value.setAttribute('aria-label',entry.encoded ? 'Subject value (base64 DER)' :
            {subject:'Subject value',san:'Alternative name value',purpose:'Key purpose name or OID'}[kind]);
        value.placeholder = {subject:'Subject value',san:'Alternative name',purpose:'Key purpose or OID'}[kind];
        if (kind === 'purpose') value.setAttribute('list','csr-purpose-types');
        value.value = entry.value ?? '';
        const remove = document.createElement('button');
        remove.type = 'button';
        remove.textContent = 'Remove';
        remove.onclick = () => {
            row.remove();
            updateForm();
            field('add-' + kind).focus();
        };
        row.append(value,remove);
        field(kind).append(row);
        if (kind === 'san') {
            const type = row.querySelector('[data-csr-type]');
            const check = bindNetworkInputValidation(value,row,'csr-san-error-' + ++sanRowNumber,
                () => type.value === 'email' ? '' : 'san-' + type.value,updateControls);
            row.addEventListener('input',() => check());
            row.addEventListener('change',() => check());
            check(Boolean(entry.value));
        }
        if (focus) value.focus();
    }

    function getRows(kind) {
        return [...field(kind).children].map(row => ({
            name:row.querySelector('[data-csr-type]')?.value.trim() ?? '',
            value:row.querySelector('[data-csr-value]').value,
            rdn:row.dataset.rdn == null ? null : Number(row.dataset.rdn), encoded:'encoded' in row.dataset
        })).filter(entry => entry.value.trim() || !entry.name && kind !== 'purpose');
    }
    function addExtension(entry = {}) {
        const row = el('div',undefined,'csr-row');
        const oid = el('input'), der = el('input'), critical = el('input');
        for (const [input,label,value] of [[oid,'Extension OID',entry.oid],[der,'Extension value (base64 DER)',entry.der]]) {
            input.placeholder = label;
            input.setAttribute('aria-label',label);
            input.value = value ?? '';
        }
        critical.type = 'checkbox';
        critical.checked = Boolean(entry.critical);
        const label = el('label',undefined,'check');
        label.append(critical,'Critical');
        const remove = el('button','Remove');
        remove.type = 'button';
        remove.onclick = () => { row.remove(); updateForm(); field('add-extension').focus(); };
        row.append(oid,der,label,remove);
        field('other-extensions').append(row);
    }
    function nullableFlag(control) {
        return control.value === '' ? null : control.value === 'true';
    }
    function readForm() {
        const ca = nullableFlag(field('ca'));
        const path = field('path');
        if (!path.validity.valid) throw Error('Enter a nonnegative whole number for the CA path length.');
        return {
            subject:getRows('subject'), san:getRows('san'), sanCritical:field('san-critical').checked,
            keyUsage:[...field('key-usage').querySelectorAll(':checked')].map(input => input.value),
            keyUsageCritical:field('usage-critical').checked,
            extendedKeyUsage:getRows('purpose').map(entry => entry.value), extendedKeyUsageCritical:field('purpose-critical').checked,
            ca, pathLength:ca === true && path.value !== '' ? Number(path.value) : null,
            basicConstraintsCritical:field('ca-critical').checked, ski:nullableFlag(field('ski')),
            digest:field('digest').value, rsaBits:Number(field('bits').value), profile:selectedProfile, newKeyRequired,
            otherExtensions:[...field('other-extensions').children].map(row => {
                const [oid,der,critical] = row.querySelectorAll('input');
                return {oid:oid.value, der:der.value, critical:critical.checked};
            }).filter(entry => entry.oid.trim() || entry.der.trim())
        };
    }
    function fillForm(settings) {
        const subject = settings.subject ?? [];
        const san = settings.san ?? [];
        const usages = settings.keyUsage ?? [];
        const purposes = settings.extendedKeyUsage ?? [];
        for (const kind of ['subject','san','purpose']) field(kind).replaceChildren();
        (subject.length ? subject : [{}]).forEach(entry => addRow('subject',entry));
        san.forEach(entry => addRow('san',entry));
        purposes.forEach(value => addRow('purpose',{value}));
        field('other-extensions').replaceChildren();
        (settings.otherExtensions ?? []).forEach(addExtension);
        field('san-critical').checked = Boolean(settings.sanCritical);
        field('key-usage').querySelectorAll('input').forEach(input => { input.checked = usages.includes(input.value); });
        field('usage-critical').checked = Boolean(settings.keyUsageCritical);
        field('purpose-critical').checked = Boolean(settings.extendedKeyUsageCritical);
        field('ca').value = String(settings.ca ?? '');
        field('path').value = settings.pathLength ?? '';
        field('ca-critical').checked = Boolean(settings.basicConstraintsCritical);
        field('ski').value = String(settings.ski ?? '');
        field('digest').value = settings.digest ?? 'sha256';
        field('bits').value = String(settings.rsaBits ?? 2048);
        if (settings.otherExtensions?.length) field('extensions').open = true;
        syncConstraints();
    }
    function syncConstraints() {
        showCertificateField(field('path'),field('ca').value === 'true');
        showCertificateField(field('ca-critical'),field('ca').value !== '');
        field('san-critical').disabled = getRows('san').length === 0;
        field('usage-critical').disabled = !field('key-usage').querySelector(':checked');
        field('purpose-critical').disabled = getRows('purpose').length === 0;
        for (const name of ['san-critical','usage-critical','purpose-critical','ca-critical'])
            if (field(name).disabled) field(name).checked = false;
    }
    function syncKeyOptions() {
        const existing = keyMode.value === 'existing';
        const encrypted = !existing && protection.value !== 'plain';
        showCertificateField(key,existing,true);
        showCertificateField(oldPassword,existing);
        showCertificateField(protection,!existing);
        showCertificateField(newPassword,encrypted,true);
        showCertificateField(confirm,encrypted,true);
        field('plain-note').hidden = existing || encrypted;
        download.textContent = existing ? 'Download CSR' : 'Download CSR and key as ZIP';
        confirm.setCustomValidity('');
    }
    function clearPasswords() {
        oldPassword.value = newPassword.value = confirm.value = '';
        confirm.setCustomValidity('');
    }

    function makeEditor(syntax, title, filename) {
        const details = document.createElement('details');
        details.innerHTML = `
            <summary>${title}</summary>
            <label class="field"><span>Load config file</span><input type="file" accept=".cnf,.conf,.cfg,.tmpl,.txt"></label>
            <textarea rows="10" spellcheck="false" aria-label="${title}" maxlength="65536"></textarea>
            <div class="csr-config-actions">
                <button type="button" data-save>Save config</button>
                <button type="button" data-discard hidden>Restore from form</button>
            </div>
            <p class="field-note" role="status"></p>`;
        details.id = 'csr-' + syntax;
        field('configs').append(details);
        const editor = {
            syntax, filename, details, text:details.querySelector('textarea'), file:details.querySelector('input'),
            save:details.querySelector('[data-save]'), discard:details.querySelector('[data-discard]'),
            status:details.querySelector('[role=status]')
        };
        editor.text.oninput = () => startValidation(editor);
        editor.file.onchange = () => loadConfigFile(editor);
        editor.save.onclick = () => {
            if (!canSubmit() || !prepared[syntax].text) return;
            downloadBlob(new Blob([prepared[syntax].text],{type:'text/plain;charset=utf-8'}),filename);
        };
        editor.discard.onclick = () => {
            cancelValidation();
            draft = null;
            renderBuffers();
            status.textContent = '';
            if (!prepared || usesKeyEnciphermentDefault()) updateForm();
            updateControls();
        };
        return editor;
    }
    const editors = [makeEditor('openssl','OpenSSL config','request.cnf'),makeEditor('certtool','GnuTLS certtool config','request.cfg')];

    function canSubmit() {
        return online && !signing && !starter && !pending && !draft && Boolean(prepared) && !networkInputBlocked(requestFields.querySelector('#csr-san'));
    }
    function updateControls() {
        requestFields.disabled = Boolean(draft || signing);
        field('download-fields').disabled = Boolean(signing || starter);
        profile.disabled = !online || Boolean(starter) || loadingProfiles != null;
        sourceLoad.disabled = !online || Boolean(starter) || (sourceKind.value === 'endpoint' ?
            !sourceEndpoint.value.trim() || networkInputBlocked(source) : !sourceFile.files[0]);
        download.disabled = !canSubmit();
        for (const editor of editors) {
            editor.file.disabled = editor.text.disabled = Boolean(signing || starter || draft && draft !== editor);
            editor.save.disabled = !canSubmit() || !prepared?.[editor.syntax].text;
            editor.discard.hidden = draft !== editor;
        }
    }
    function renderBuffers(keepText) {
        for (const editor of editors) {
            const buffer = prepared?.[editor.syntax];
            if (editor !== keepText) editor.text.value = buffer?.text ?? '';
            editor.status.textContent = buffer?.error ?? '';
        }
    }
    function cancelValidation() {
        revision++;
        clearTimeout(scheduled);
        scheduled = null;
        validation?.abort();
        validation = null;
        pending = false;
        reading = false;
    }
    function startValidation(editor = null) {
        if (signing || (draft && draft !== editor)) return;
        cancelValidation();
        draft = editor;
        pending = true;
        if (editor) editor.status.textContent = 'Checking config…';
        else {
            prepared = null;
            renderBuffers();
            status.textContent = 'Checking form…';
        }
        updateControls();
        if (!online) return;
        const token = revision;
        scheduled = setTimeout(() => validate(token,editor),200);
    }
    async function validate(token, editor) {
        scheduled = null;
        const target = editor?.status ?? status;
        const controller = validation = new AbortController();
        try {
            const lookupKey = !editor && usesKeyEnciphermentDefault() && keyMode.value === 'existing' &&
                existingKeyEncipherment === undefined ? key.files[0] : undefined;
            const text = editor ? editor.text.value : JSON.stringify({...readForm(),useRsaKeyUsageDefault:Boolean(lookupKey)});
            const data = new Blob([text]);
            if (!text.trim()) throw Error('Enter a config or restore the values from the form.');
            if (data.size > 65536) throw Error('Keep the request settings within 64 KiB.');
            const headers = {'X-Certificate-Operation':editor ? 'csr-import' : 'csr-prepare',
                'X-Certificate-Output':'json','X-Network-Tools-Owner':clientOwner};
            if (editor) headers['X-Csr-Template'] = editor.syntax;
            if (lookupKey) {
                if (!lookupKey.size || lookupKey.size > 4 * 1024 * 1024)
                    throw Error('Choose a nonempty key of 4 MiB or less.');
                headers['X-Csr-Key'] = 'existing';
            }
            const result = await requestCertificateFile([data,lookupKey,undefined],[lookupKey ? oldPassword.value : '',''],headers,controller.signal);
            const checked = JSON.parse(await result.data.text());
            if (token !== revision) return;
            prepared = checked;
            draft = null;
            if (editor) {
                selectedProfile = profile.value = '';
                fillForm(prepared.settings);
            } else if (lookupKey) {
                existingKeyEncipherment = keyEncipherment.checked = prepared.settings.keyUsage.includes('keyEncipherment');
                syncConstraints();
                const critical = field('usage-critical');
                const restore = restoreUsageCritical === lookupKey && keyEncipherment.checked &&
                    !critical.disabled && !critical.checked;
                restoreUsageCritical = undefined;
                if (restore) {
                    // The lookup ran with no usages selected, so re-check with the restored critical flag.
                    critical.checked = true;
                    startValidation();
                    return;
                }
            }
            renderBuffers(editor);
            if (editor && !prepared[editor.syntax].error) editor.status.textContent = 'Form updated.';
            status.textContent = '';
        } catch (error) {
            if (token === revision) {
                if (!editor) restoreUsageCritical = undefined;
                target.textContent = error.message || 'Could not validate the request settings.';
                if (editor) status.textContent = 'Correct or restore the config before generating.';
            }
        } finally {
            if (token === revision) {
                pending = false;
                validation = null;
                updateControls();
            }
        }
    }
    function usesKeyEnciphermentDefault() {
        return !keyEnciphermentEdited && rsaEnciphermentProfiles.has(selectedProfile);
    }

    function updateForm() {
        if (draft) return;
        if (keyMode.value !== 'existing') restoreUsageCritical = undefined;
        if (usesKeyEnciphermentDefault()) {
            const next = keyMode.value === 'rsa' || (keyMode.value === 'existing' && existingKeyEncipherment === true);
            // Removing key encipherment while an existing key is looked up can leave no usages, which clears
            // the critical flag. Remember it for this key file and restore it if the key turns out to be RSA.
            const onlyUsage = !Array.from(field('key-usage').querySelectorAll(':checked')).some(box => box !== keyEncipherment);
            if (!next && keyEncipherment.checked && onlyUsage && field('usage-critical').checked &&
                keyMode.value === 'existing' && existingKeyEncipherment === undefined)
                restoreUsageCritical = key.files[0] ?? awaitingKeyFile;
            keyEncipherment.checked = next;
        }
        syncConstraints();
        startValidation();
    }
    async function loadConfigFile(editor) {
        const file = editor.file.files[0];
        editor.file.value = '';
        if (!file || signing || (draft && draft !== editor)) return;
        cancelValidation();
        const token = revision;
        draft = editor;
        pending = true;
        reading = true;
        editor.status.textContent = 'Reading config…';
        updateControls();
        try {
            if (file.size === 0 || file.size > 65536) throw Error('Choose a nonempty config of 64 KiB or less.');
            const text = new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
            if (token !== revision) return;
            editor.text.value = text;
            startValidation(editor);
        } catch (error) {
            if (token !== revision) return;
            pending = false;
            reading = false;
            editor.status.textContent = error instanceof TypeError ? 'Could not read this as UTF-8. Choose another file.' : error.message;
            status.textContent = 'Correct or restore the config before generating.';
            updateControls();
        }
    }

    function showSource() {
        const endpoint = sourceKind.value === 'endpoint';
        showCertificateField(sourceFile,!endpoint);
        showCertificateField(sourceEndpoint,endpoint);
        sourceEndpointCheck();
        updateControls();
    }
    sourceEndpointCheck = bindNetworkInputValidation(sourceEndpoint,source,'csr-endpoint-error',
        () => 'tls-endpoint',updateControls,{nativeValidity:false});
    sourceKind.onchange = () => { sourceStatus.textContent = ''; showSource(); };
    sourceFile.onchange = updateControls;
    sourceEndpoint.oninput = () => { sourceEndpointCheck(); updateControls(); };

    async function applyStarter(operation, data, headers, apply, target, fallback) {
        const controller = starter = new AbortController();
        target.textContent = '';
        updateControls();
        try {
            const result = await requestCertificateFile([data,undefined,undefined],['',''],
                {'X-Certificate-Operation':operation,'X-Certificate-Output':'json',...headers},controller.signal);
            const values = JSON.parse(await result.data.text());
            if (starter !== controller) return;
            apply(values);
            updateForm();
        } catch (error) {
            if (starter === controller) target.textContent = error.message || fallback;
        } finally {
            if (starter === controller) { starter = null; updateControls(); }
        }
    }
    sourceLoad.onclick = () => {
        const endpoint = sourceKind.value === 'endpoint';
        const file = sourceFile.files[0];
        if (!endpoint && (!file?.size || file.size > 2 * 1024 * 1024)) {
            sourceStatus.textContent = 'Choose a nonempty PEM or DER file up to 2 MiB.';
            return;
        }
        const headers = endpoint ? {'X-Csr-Endpoint':encodeURIComponent(sourceEndpoint.value.trim())} : {};
        return applyStarter('csr-source',endpoint ? new Blob(['{}']) : file,headers,values => {
            selectedProfile = profile.value = '';
            existingKeyEncipherment = undefined;
            newKeyRequired = true;
            keyMode.querySelector('[value="existing"]').disabled = true;
            keyMode.value = values.keyMode;
            key.value = sourceFile.value = '';
            clearPasswords();
            syncKeyOptions();
            fillForm(values.settings);
            sourceStatus.textContent = ['Form filled. A new private key will be generated.', ...values.messages].join(' ');
        },sourceStatus,'Could not read the source. Check the format or TLS address and try again.');
    };
    const profileFields = ['profile','keyUsage','keyUsageCritical','extendedKeyUsage','extendedKeyUsageCritical','ca','pathLength','basicConstraintsCritical'];
    profile.onchange = async () => {
        const id = profile.value;
        if (!id) { selectedProfile = ''; updateForm(); return; }
        await applyStarter('csr-profile',new Blob(['{}']),{'X-Csr-Template':id,'X-Csr-Key':keyMode.value},values => {
            const settings = readForm();
            for (const name of profileFields) settings[name] = values.settings[name];
            selectedProfile = id;
            keyEnciphermentEdited = false;
            fillForm(settings);
            field('extensions').open = true;
        },status,'Could not load the request template. Try again.');
        profile.value = selectedProfile;
    };
    async function loadProfiles() {
        if (profile.options.length > 1 || loadingProfiles) return;
        const controller = loadingProfiles = new AbortController();
        updateControls();
        try {
            const result = await requestCertificateFile([new Blob(['{}']),undefined,undefined],['',''],
                {'X-Certificate-Operation':'csr-profiles','X-Certificate-Output':'json'},controller.signal);
            const profiles = JSON.parse(await result.data.text());
            if (loadingProfiles === controller && Array.isArray(profiles)) {
                for (const item of profiles) if (item.rsaEncipherment) rsaEnciphermentProfiles.add(item.id);
                profile.append(...profiles.map(item => new Option(item.label,item.id)));
            }
        } catch (error) {
            if (loadingProfiles === controller) profile.title = error.message;
        } finally {
            if (loadingProfiles === controller) { loadingProfiles = null; updateControls(); }
        }
    }

    requestFields.oninput = event => {
        if (event.target === keyEncipherment) keyEnciphermentEdited = true;
        if (event.target === field('usage-critical') || field('key-usage').contains(event.target)) restoreUsageCritical = undefined;
        if (!source.contains(event.target) && event.target !== profile) updateForm();
    };
    for (const kind of ['subject','san','purpose'])
        field('add-' + kind).onclick = () => addRow(kind,{},true);
    field('add-extension').onclick = () => addExtension();
    function updateExistingKey() {
        existingKeyEncipherment = undefined;
        if (usesKeyEnciphermentDefault()) updateForm();
    }
    keyMode.onchange = () => {
        if (keyMode.value !== 'existing') restoreUsageCritical = undefined;
        clearPasswords();
        syncKeyOptions();
        updateExistingKey();
    };
    protection.onchange = syncKeyOptions;
    key.onchange = () => {
        oldPassword.value = '';
        // A flag cleared before any key was chosen, or by a lookup that hasn't finished, follows the new key.
        if (restoreUsageCritical !== undefined) restoreUsageCritical = key.files[0] ?? awaitingKeyFile;
        updateExistingKey();
    };
    oldPassword.oninput = updateExistingKey;
    confirm.oninput = newPassword.oninput = () => confirm.setCustomValidity('');
    form.onsubmit = async event => {
        event.preventDefault();
        if (!canSubmit()) return;
        if (newPassword.value !== confirm.value) {
            confirm.setCustomValidity('The key passphrases do not match.');
            confirm.reportValidity();
            return;
        }
        const selectedKey = key.disabled ? undefined : key.files[0];
        if (selectedKey && (selectedKey.size === 0 || selectedKey.size > 4 * 1024 * 1024)) {
            status.textContent = 'Choose a nonempty key of 4 MiB or less.';
            return;
        }
        const data = new Blob([JSON.stringify(prepared.settings)]);
        const headers = {'X-Certificate-Operation':'csr','X-Certificate-Output':format.value,
            'X-Csr-Template':'form','X-Csr-Key':keyMode.value};
        if (!protection.disabled) headers['X-Certificate-Protection'] = protection.value;
        const controller = signing = new AbortController();
        updateControls();
        status.textContent = 'Generating request…';
        try {
            const result = requestCertificateFile([data,selectedKey,undefined],[oldPassword.value,newPassword.value],headers,controller.signal);
            clearPasswords();
            const {data:output,filename} = await result;
            if (signing !== controller) return;
            downloadBlob(output,filename || 'certificate-request');
            key.value = '';
            status.textContent = 'Download started.';
        } catch (error) {
            if (signing === controller) status.textContent = error.message || 'Could not generate the request.';
        } finally {
            if (signing === controller) { signing = null; updateControls(); }
        }
    };
    function reset() {
        signing?.abort();
        signing = null;
        starter?.abort();
        loadingProfiles?.abort();
        starter = loadingProfiles = null;
        selectedProfile = '';
        newKeyRequired = false;
        keyEnciphermentEdited = false;
        existingKeyEncipherment = undefined;
        cancelValidation();
        draft = prepared = null;
        form.reset();
        keyMode.querySelector('[value="existing"]').disabled = false;
        source.open = false;
        sourceStatus.textContent = '';
        showSource();
        fillForm({});
        clearPasswords();
        for (const editor of editors) {
            editor.details.open = false;
            editor.file.value = '';
        }
        status.textContent = '';
        syncKeyOptions();
        renderBuffers();
        updateControls();
    }
    reset();
    return {
        reset,
        open() { if (online) loadProfiles(); },
        setOnline(connected) {
            if (online === connected) return;
            online = connected;
            if (online && !panel.closest('[hidden]')) loadProfiles();
            if (online && pending && !scheduled && !validation && !reading) startValidation(draft);
            updateControls();
        }
    };
}
