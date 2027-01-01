'use strict';

const quotePowerShell = value => "'" + String(value).replace(/['‘’‚‛]/g,'$&$&') + "'";

const isCommandSecret = parameter => parameter.name !== 'Community' &&
    ['secret','credential'].includes(parameter.kind);
const snmpSecretLabels = {AuthPassword:'SNMP authentication password',PrivPassword:'SNMP privacy password'};

function secretAssignment(command,parameter,{password,username,label},masked) {
    const {name,kind} = parameter;
    label ??= snmpSecretLabels[name] || name.replace(/([a-z])([A-Z])/g,'$1 $2');
    const variable = '$NetworkTools' + (Object.hasOwn(snmpSecretLabels,name) ? 'Snmp' : command.name.replace('-','')) + name;
    const secure = password && 'ConvertTo-SecureString ' +
        quotePowerShell(masked ? '••••••' : password) + ' -AsPlainText -Force';
    let value;
    if (kind === 'credential') {
        value = secure ? '[pscredential]::new(' + quotePowerShell(username) + ', (' + secure + '))' :
            'Get-Credential' + (username ? ' -UserName ' + quotePowerShell(username) + ' -Message ' + quotePowerShell(label) : '');
    } else value = secure || 'Read-Host ' + quotePowerShell(label) + ' -AsSecureString';
    return {variable,setter:variable + ' = ' + value};
}

function powershellCommand(command,values,{expressions = {},secrets = {},wrap = line => line} = {}) {
    const parts = [command.name], setters = [], maskedSetters = [];
    for (const parameter of command.parameters) {
        const name = parameter.name;
        if (Object.hasOwn(secrets,name)) {
            const secret = secrets[name];
            const {variable,setter} = secretAssignment(command,parameter,secret,false);
            parts.push('-' + name,variable);
            setters.push(setter);
            maskedSetters.push(secretAssignment(command,parameter,secret,true).setter);
            continue;
        }
        if (Object.hasOwn(expressions,name)) {
            parts.push('-' + name,expressions[name]);
            continue;
        }
        if (!Object.hasOwn(values,name)) continue;
        const value = values[name], flag = '-' + name;
        if (parameter.switch) {
            parts.push(value ? flag : flag + ':$false');
            continue;
        }
        const literal = item => {
            if (parameter.kind === 'boolean') return item ? '$true' : '$false';
            if (parameter.kind === 'number' && /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(String(item))) return String(item);
            if (parameter.kind === 'variable') return '(Get-Variable -ValueOnly -Name ' + quotePowerShell(item) + ')';
            return quotePowerShell(item);
        };
        const argument = parameter.array ? '@(' + [].concat(value).map(literal).join(', ') + ')' : literal(value);
        parts.push(parameter.kind === 'boolean' && !parameter.array ? flag + ':' + argument : flag);
        if (parameter.kind !== 'boolean' || parameter.array) parts.push(argument);
    }
    const line = wrap(parts.join(' '));
    return {
        command:line,
        variables:setters.join('\n'),
        all:[...setters,line].join('\n'),
        preview:[...maskedSetters,line].join('\n')
    };
}

function createToolkitHelp() {
    const dialog = byId('help-dialog'), status = byId('help-status'), search = byId('help-search');
    const view = byId('help-view'), body = byId('help-body'), list = byId('help-list'), topic = byId('help-topic');
    const clipboard = byId('help-copy-status');
    const documentLoads = new Map();
    let catalogLoad, selected;
    function load() {
        catalogLoad ??= fetch('/help/catalog').then(response => {
            if (!response.ok) throw Error('Could not load the Help catalog.');
            return response.json();
        }).catch(error => { catalogLoad = null; throw error; });
        return catalogLoad;
    }
    function appendText(container,tag,value) {
        if (value) container.append(el(tag,value));
    }
    function docDetails(data,name,container,section) {
        if (!name || !data.documents.includes(name)) return;
        const details = el('details');
        const summary = el('summary','Documentation');
        const link = el('a','Open in a new tab');
        link.href = '/help.html?doc=' + encodeURIComponent(name) + (section ? '#' + section : '');
        link.target = '_blank';
        link.rel = 'noopener';
        const article = el('article');
        details.append(summary,link,article);
        let loaded = false;
        details.addEventListener('toggle',async () => {
            if (!details.open || loaded) return;
            article.textContent = 'Loading documentation…';
            if (!documentLoads.has(name)) documentLoads.set(name,(async () => {
                if (typeof renderHelpMarkdown !== 'function') await loadHelpScript('/help-markdown.js');
                return fetchHelpDocument(name);
            })().catch(error => { documentLoads.delete(name); throw error; }));
            try {
                const {markdown,documents} = await documentLoads.get(name);
                if (!loaded) article.replaceChildren(renderHelpMarkdown(markdown,{
                    name,documents,section,headingOffset:3,openLinksInNewTab:true
                }));
                loaded = true;
            } catch {
                article.textContent = 'Documentation could not be loaded. Close and reopen this section to try again.';
            }
        });
        container.append(details);
    }

    function builder(data,command) {
        const webTool = data.tools.find(item => item.command === command.name);
        const fields = el('div',undefined,'help-fields');
        const advanced = el('details');
        advanced.append(el('summary','Advanced parameters'));
        const advancedFields = el('div',undefined,'help-fields');
        advanced.append(advancedFields);
        const form = el('form');
        form.addEventListener('submit',event => event.preventDefault());
        const set = el('select');
        for (const name of command.sets) set.add(new Option(name,name));
        if (command.defaultSet) set.value = command.defaultSet;
        if (command.sets.length > 1) {
            const label = el('label','Parameter set ');
            label.append(set);
            form.append(label);
        }
        const outputLabel = el('label','PowerShell command');
        const preview = el('textarea');
        preview.id = 'help-preview';
        preview.readOnly = true;
        preview.rows = 3;
        outputLabel.htmlFor = preview.id;
        const copy = createCopyButton('PowerShell command',() => preview.value,clipboard);
        let draft;
        const actions = createCommandCopyActions((button,part) => copyToClipboard(button,draft[part],clipboard));
        const output = el('div',undefined,'help-command-output');
        output.append(outputLabel,copy,actions,preview);
        const controls = [];
        function update() {
            const values = {}, secrets = {};
            let incompleteCredential = false;
            for (const {parameter,input,row,password,username} of controls) {
                if (password) {
                    password.hidden = !input.value;
                    if (username) username.hidden = password.hidden;
                    if (!row.hidden && input.value) {
                        secrets[parameter.name] = {password:password.value,username:username?.value};
                        incompleteCredential ||= Boolean(username && !username.value.trim() && password.value);
                    }
                    continue;
                }
                if (row.hidden || input.value === '') continue;
                const {name,kind,array} = parameter;
                if (kind === 'boolean') values[name] = input.value === 'true';
                else if (array) values[name] = input.value.split('\n').filter(value => value !== '');
                else values[name] = input.value;
            }
            draft = powershellCommand(command,values,{secrets});
            preview.value = draft.preview;
            showCommandCopyActions(copy,actions,Boolean(draft.variables));
            const disabled = networkInputBlocked(form) || incompleteCredential;
            for (const button of [copy,...actions.children]) button.disabled = disabled;
        }
        const kindFor = parameter => {
            const kinds = networkInputKinds[webTool?.id];
            if (!kinds) return '';
            return [parameter.name,...parameter.aliases].map(name => kinds[name]).find(Boolean) ||
                (webTool.id === 'tftpclient' && parameter.name === 'Server' ? kinds.TftpHost : '');
        };
        for (const parameter of command.parameters) {
            const id = 'help-parameter-' + parameter.name;
            const row = el('div',undefined,'field');
            const label = el('label','-' + parameter.name);
            label.htmlFor = id;
            const secret = isCommandSecret(parameter);
            let input, password, username;
            if (secret || parameter.kind === 'boolean' || parameter.choices.length && !parameter.array) {
                input = el('select');
                input.add(new Option('Use default or omit',''));
                if (parameter.kind === 'boolean') {
                    input.add(new Option('True','true'));
                    input.add(new Option('False','false'));
                }
                else if (secret) input.add(new Option('Use a PowerShell variable','variable'));
                else for (const choice of parameter.choices) input.add(new Option(choice,choice));
            } else {
                input = el(parameter.array || parameter.multiline ? 'textarea' : 'input');
                if (input.tagName === 'TEXTAREA') input.rows = 2;
                if (parameter.array) input.placeholder = 'One value per line';
                if (parameter.kind === 'variable') input.placeholder = 'PowerShell variable name';
            }
            input.id = id;
            const caption = el('span',undefined,'field-caption');
            const bubble = createHelpBubble(label.textContent,'',input);
            const metadata = bubble.querySelector('.help-text');
            caption.append(label,bubble);
            row.append(caption,input);
            if (secret) {
                if (parameter.kind === 'credential') {
                    username = el('input');
                    username.setAttribute('aria-label',parameter.name + ' username');
                    username.placeholder = 'Username';
                    username.addEventListener('input',update);
                    row.append(username);
                }
                password = el('input');
                password.type = 'password';
                password.autocomplete = 'off';
                password.setAttribute('aria-label',parameter.name + ' password');
                password.placeholder = 'Leave blank to prompt in PowerShell';
                password.addEventListener('input',update);
                row.append(password);
            }
            const kind = kindFor(parameter);
            const validate = kind ? bindNetworkInputValidation(input,row,id + '-validation',() => kind,update) : () => {};
            controls.push({parameter,input,row,metadata,validate,password,username});
            input.addEventListener('input',() => { validate(); update(); });
            input.addEventListener('change',() => { validate(); update(); });
            (parameter.advanced ? advancedFields : fields).append(row);
        }
        function selectSet() {
            for (const {parameter,row,metadata,validate} of controls) {
                row.hidden = !parameter.sets.includes(set.value);
                const summary = [
                    parameter.type, parameter.required.includes(set.value) && 'Required',
                    parameter.default && 'Default ' + parameter.default,
                    parameter.aliases.length && 'Aliases ' + parameter.aliases.join(', '),
                    parameter.validation.filter(Boolean).join(' ')
                ].filter(Boolean).join(' · ');
                metadata.textContent = [parameter.description,summary].filter(Boolean).join('\n\n');
                validate();
            }
            advanced.hidden = [...advancedFields.children].every(row => row.hidden);
            update();
        }
        set.onchange = selectSet;
        form.append(fields,advanced);
        selectSet();
        return {form,output};
    }

    function show(data,item) {
        selected = item;
        for (const button of list.querySelectorAll('button')) {
            if (button.dataset.topic === (item.id || item.name)) button.setAttribute('aria-current','true');
            else button.removeAttribute('aria-current');
        }
        topic.replaceChildren(el('h3',item.name));
        topic.scrollTop = 0;
        appendText(topic,'p',item.synopsis);
        if (view.value === 'tools') {
            const command = data.commands.find(entry => entry.name === item.command);
            for (const [heading,entries] of [['Options',item.options],['Requirements',item.requirements]]) {
                if (!entries?.length) continue;
                const bullets = el('ul');
                for (const entry of entries) bullets.append(el('li',entry));
                topic.append(el('h4',heading),bullets);
            }
            if (command) {
                const line = el('p','PowerShell command ');
                const link = el('a',command.name);
                link.href = '#help-topic';
                link.onclick = event => {
                    event.preventDefault();
                    view.value = 'commands';
                    search.value = '';
                    render(data,command.name);
                    topic.focus();
                };
                line.append(link);
                topic.append(line);
            }
            docDetails(data,item.document,topic,item.section);
        } else {
            const {form,output} = builder(data,item);
            topic.append(output);
            appendHelpDescription(topic,item.description);
            if (item.aliases.length) appendText(topic,'p','Aliases ' + item.aliases.join(', '));
            docDetails(data,item.document,topic);
            if (item.examples.length) {
                const examples = el('details');
                examples.append(el('summary','Examples'));
                for (const example of item.examples) appendText(examples,'pre',example);
                topic.append(examples);
            }
            topic.append(el('h4','Build a command'));
            topic.append(form);
        }
    }

    function render(data,preferred) {
        const terms = search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
        const items = data[view.value].filter(item => {
            const text = [item.name,item.group,item.command,item.synopsis,item.description,...(item.aliases || []),
                ...(item.parameters || []).map(parameter => parameter.name)].join(' ').toLowerCase();
            return terms.every(term => text.includes(term));
        });
        list.replaceChildren();
        list.scrollTop = 0;
        for (const group of new Set(items.map(item => item.group))) {
            const entries = el('ul');
            for (const item of items.filter(entry => entry.group === group)) {
                const row = el('li'), button = el('button',item.name);
                button.type = 'button';
                button.dataset.topic = item.id || item.name;
                button.onclick = () => { show(data,item); topic.focus(); };
                row.append(button);
                entries.append(row);
            }
            list.append(el('h3',group),entries);
        }
        status.textContent = items.length ? countLabel(items.length,'topic') : 'No topics found.';
        const item = items.find(entry => (entry.id || entry.name) === preferred) || items[0];
        if (item) {
            if (item === selected) list.querySelectorAll('button').forEach(button => {
                if (button.dataset.topic === (item.id || item.name)) button.setAttribute('aria-current','true');
            });
            else show(data,item);
        } else {
            topic.replaceChildren();
            selected = null;
        }
    }

    return {
        async open(id) {
            const data = await load();
            if (!dialog.open) return;
            view.value = 'tools';
            search.value = '';
            byId('help-controls').hidden = body.hidden = false;
            search.oninput = () => render(data,selected?.id || selected?.name);
            view.onchange = () => render(data);
            render(data,id);
            search.focus();
        },
        async toolCommand(tool,form,action,traceArgs) {
            const {commands,tools} = await load();
            const name = tool.id === 'certificate-tools' && action === 'check-password'
                ? 'Test-CertificatePassword' : tools.find(entry => entry.id === tool.id)?.command;
            return commandFromTool(commands.find(item => item.name === name),tool,form,action,traceArgs);
        }
    };
}

function appendHelpDescription(container,description) {
    let paragraph = [], list;
    const flush = () => {
        if (paragraph.length) container.append(el('p',paragraph.join(' ')));
        paragraph = [];
    };
    for (const line of description.split('\n')) {
        const item = /^\s*(?:[-*]|\d+[.)])\s+(.+)/.exec(line);
        if (item) {
            flush();
            const tag = /^\s*\d/.test(line) ? 'ol' : 'ul';
            if (list?.localName !== tag) {
                list = el(tag);
                container.append(list);
            }
            list.append(el('li',item[1]));
        } else if (!line.trim()) {
            flush();
            list = undefined;
        } else if (list && /^\s{2,}\S/.test(line)) {
            list.lastElementChild.append(' ' + line.trim());
        } else {
            list = undefined;
            paragraph.push(line.trim());
        }
    }
    flush();
}

function commandFromTool(command,tool,form,action,traceArgs) {
    if (!command) throw Error('This tool has no PowerShell command.');
    const checkingPassword = tool.id === 'certificate-tools' && action === 'check-password';
    const expressions = {}, values = {}, secrets = checkingPassword ? {} : configuredToolSecrets(tool,form);
    const pathPrompt = name => '(Read-Host ' + quotePowerShell(name) + ')';
    const formField = key => form.elements.namedItem(key);
    let args;
    if (checkingPassword) {
        expressions.LiteralPath = pathPrompt('Path to the PFX or private key');
        args = {};
    } else if (tool.id === 'certificate-tools') {
        const field = name => form.querySelector('#certificate-' + name);
        const format = field('format').value;
        if (!format) throw Error('Choose a certificate output format.');
        const output = certificateOutputs[format][1];
        const protection = field('protection');
        const source = field('source').files[0], companion = field('companion').files[0];
        const chain = field('chain').files[0];
        const assembleFromKey = field('input').value === 'key' && format === 'pfx';
        const certificate = assembleFromKey ? companion : source;
        const key = assembleFromKey ? source : companion;
        expressions.LiteralPath = pathPrompt(certificate ? 'Path to ' + certificate.name : 'Input certificate or key path');
        expressions.OutputPath = pathPrompt('Output path (for example ' + output + ')');
        if (!field('companion').disabled && (key || assembleFromKey)) {
            expressions.PrivateKeyPath = pathPrompt(key ? 'Path to ' + key.name : 'Private key path');
        }
        if (!field('chain').disabled && chain) expressions.ChainPath = pathPrompt('Path to ' + chain.name);
        args = {Format:format.replace('-','')};
        if (!protection.disabled) {
            if (protection.value === 'plain') args.Unencrypted = true;
            else args.Encryption = protection.value;
        }
    } else if (tool.id === 'tls' && formField('TlsSource').value === 'Local file') {
        const file = formField('CertificateData').files[0];
        expressions.LiteralPath = pathPrompt(file ? 'Path to ' + file.name : 'Local certificate path');
        args = {};
        if (formField('ExpiryWarningDays').value) args.ExpiryWarningDays = formField('ExpiryWarningDays').value;
        if (formField('CheckRevocation').checked) args.CheckRevocation = true;
    } else if (tool.id === 'tftpclient') {
        const remote = formField('TftpRemoteFile').value;
        const source = formField('TftpUpload');
        const file = source.files?.[0];
        const upload = action === 'put';
        args = {Action:action,Mode:formField('TftpMode').value};
        if (formField('TftpHost').value.trim()) args.Server = formField('TftpHost').value.trim();
        if (formField('Port').value) args.Port = formField('Port').value;
        if (upload) {
            if (file) expressions.Source = pathPrompt('Path to ' + file.name);
            else args.Source = source.value;
            if (remote) args.Destination = remote;
        } else {
            if (remote) args.Source = remote;
            if (formField('TftpFolder').value) args.Destination = formField('TftpFolder').value;
            if (formField('TftpOverwrite')?.checked) args.Force = true;
        }
    } else if (traceArgs) {
        args = traceArgs;
    } else {
        const draft = readToolForm(tool,form);
        if (draft.emptyPicker) throw Error('Select a protocol or choose Automatic.');
        args = draft.args;
        if (tool.id === 'tls' && args.CertificateText) args.InputText = args.CertificateText;
    }
    if (tool.id === 'tls' && Object.hasOwn(args,'ExpiryWarningDays')) {
        const days = Number(args.ExpiryWarningDays);
        if (!Number.isInteger(days) || days < 0 || days > 365) {
            throw Error('Enter an expiry warning in whole days, from 0 to 365.');
        }
    }
    for (const parameter of command.parameters) {
        const name = [parameter.name,...parameter.aliases].find(key => Object.hasOwn(args,key));
        if (name && !isCommandSecret(parameter)) values[parameter.name] = args[name];
    }
    if (tool.id === 'bandwidth') {
        if (args.SaveRecordings) values.Csv = true;
        else values.NoPlot = true;
    }
    if (tool.id === 'discovery-sender' && catalog.discoveryAccess?.windows) values.AutomaticXdp = true;
    if (tool.id === 'dnsserver' && args.ZoneText) {
        expressions.ZoneFile = '$zone.FullName';
        const wrap = line =>
            "& { $zone = New-TemporaryFile -ErrorAction Stop; try { Set-Content -LiteralPath $zone.FullName -Encoding utf8NoBOM -ErrorAction Stop -Value " +
            quotePowerShell(args.ZoneText) + '; ' + line + ' } finally { Remove-Item -LiteralPath $zone.FullName } }';
        return powershellCommand(command,values,{expressions,secrets,wrap});
    }
    return powershellCommand(command,values,{expressions,secrets});
}
