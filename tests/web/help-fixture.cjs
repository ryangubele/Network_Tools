'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {JSDOM} = require('jsdom');
const asset = name => fs.readFileSync(path.join(__dirname,'../../web',name),'utf8');
const flush = () => new Promise(resolve => setImmediate(resolve));

async function run() {
    const help = JSON.parse(fs.readFileSync(0,'utf8'));
    const catalog = JSON.parse(asset('tools.json'));
    const {window} = new JSDOM(asset('index.html'),{url:'http://127.0.0.1/#tcp',runScripts:'outside-only'});
    const find = selector => window.document.querySelector(selector);
    const copyLabel = button => [...button.children].find(label => window.getComputedStyle(label).display !== 'none').textContent;
    try {
        const styles = window.document.createElement('style');
        styles.textContent = asset('app.css');
        window.document.head.append(styles);
        let loads = 0, clipboard, validation, documentLoads = 0, tlsRequest;
        const dialog = find('#help-dialog');
        dialog.showModal = () => { dialog.open = true; };
        dialog.close = () => {
            dialog.open = false;
            dialog.dispatchEvent(new window.Event('close'));
        };
        Object.defineProperty(window.navigator,'clipboard',{value:{writeText:async value => { clipboard = value; }}});
        window.EventSource = class {};
        window.fetch = async (url,options) => {
            if (url === '/tools.json?startup=1') return {ok:true,json:async () => catalog};
            if (url === '/tools/tls/start') {
                tlsRequest = JSON.parse(options.body);
                return {ok:true};
            }
            if (url === '/help/catalog') { loads++; return {ok:true,json:async () => help}; }
            if (url === '/tools/validate') {
                validation = JSON.parse(options.body);
                return {ok:true,json:async () => ({ok:false,message:'Invalid test host'})};
            }
            if (url === '/help/document?doc=web-ui') {
                documentLoads++;
                const markdown = fs.readFileSync(path.join(__dirname,'../../docs/web-ui.md'),'utf8');
                return {ok:true,json:async () => ({markdown,documents:help.documents})};
            }
            throw Error('Unexpected request ' + url);
        };
        window.eval(['host-info.js','discovery.js','snmp.js','certificate-tools.js','certificate-requests.js','help-markdown.js','help.js','app.js'].map(asset).join('\n') +
            '\nwindow.renderHelpMarkdown = renderHelpMarkdown;');
        await flush();
        assert.equal(loads,0,'Help must not fetch anything on startup');
        assert.equal(dialog.open,false);
        const opener = find('#help-open');
        opener.focus();
        opener.click();
        await flush();
        assert.equal(dialog.open,true);
        assert.equal(window.document.activeElement,find('#help-search'));
        assert.equal(loads,1);
        assert.equal(find('#help-topic h3').textContent,'TCP ports');
        assert.match(find('#help-topic').textContent,/Test-TcpPort/);
        assert.equal(documentLoads,0);
        const doc = find('#help-topic details');
        doc.open = true;
        await new Promise(resolve => setTimeout(resolve,15));
        assert.equal(documentLoads,1);
        assert.match(find('#help-topic article').textContent,/hostname or IP address/);
        assert.equal(find('#help-topic article a').target,'_blank');
        assert.equal(find('#help-topic article a').rel,'noopener');
        assert.equal(find('#help-topic details a').getAttribute('href'),'/help.html?doc=web-ui#tcp-ports');
        const webDocs = fs.readFileSync(path.join(__dirname,'../../docs/web-ui.md'),'utf8');
        for (const tool of help.tools) {
            const excerpt = window.renderHelpMarkdown(webDocs,{name:'web-ui',documents:help.documents,section:tool.section});
            assert.ok(excerpt.childElementCount,tool.id + ' is missing its web documentation');
            assert.doesNotMatch(excerpt.textContent,/q\/Esc|narrow terminals|cycle view/i);
            const button = [...window.document.querySelectorAll('#help-list button')].find(item => item.dataset.topic === tool.id);
            button.click();
            assert.doesNotMatch(find('#help-topic').textContent,/q\/Esc|narrow terminals|cycle view/i);
            assert.ok(find('#help-topic ul li'));
        }
        find('#help-list [data-topic="monitor"]').click();
        find('#help-topic details').open = true;
        await new Promise(resolve => setTimeout(resolve,15));
        assert.match(find('#help-topic article').textContent,/Log scale/);
        assert.doesNotMatch(find('#help-topic article').textContent,/q\/Esc|narrow terminals|cycle view/i);
        find('#help-topic > p a').click();
        assert.equal(find('#help-topic h3').textContent,'Invoke-BandwidthMonitor');
        assert.ok(find('#help-topic ul li').textContent.includes('q/Esc'));
        assert.ok(window.document.querySelectorAll('#help-topic > p').length > 4);
        const search = find('#help-search'), mode = find('#help-view');
        const set = (field,value,event = 'input') => {
            field.value = value;
            field.dispatchEvent(new window.Event(event,{bubbles:true}));
        };
        set(mode,'commands','change');
        set(search,'Invoke-BWTest');
        assert.equal(find('#help-topic h3').textContent,'Invoke-BandwidthTest');
        assert.equal(window.document.querySelectorAll('#help-list button').length,1);
        set(search,'no-such-command');
        assert.equal(find('#help-status').textContent,'No topics found.');
        set(search,'Get-TlsCertificate');
        set(find('#help-topic select'),'File','change');
        const pathValue = "C:\\path with spaces\\O'Brien ‘curly’ $home;$(Get-Date).cer";
        set(find('#help-parameter-LiteralPath'),pathValue);
        const quoted = find('#help-preview').value;
        assert.equal(find('#help-parameter-LiteralPath').tagName,'INPUT');
        const output = find('#help-topic .help-command-output');
        assert.equal(find('#help-topic h3').nextElementSibling.nextElementSibling,output);
        assert.ok(output.compareDocumentPosition(find('#help-topic form')) & window.Node.DOCUMENT_POSITION_FOLLOWING);
        assert.equal(output.querySelector('.copy-button').getAttribute('aria-label'),'Copy PowerShell command');
        const field = find('#help-parameter-LiteralPath').closest('.field');
        const bubble = field.querySelector('.help-trigger');
        assert.equal(bubble.getAttribute('aria-expanded'),'false');
        bubble.click();
        assert.equal(bubble.getAttribute('aria-expanded'),'true');
        assert.match(field.querySelector('.help-text').textContent,/String/);
        bubble.click();
        assert.equal(quoted,"Get-TlsCertificate -LiteralPath 'C:\\path with spaces\\O''Brien ‘‘curly’’ $home;$(Get-Date).cer'");
        find('#help-topic .help-command-output button').click();
        await flush();
        assert.equal(clipboard,quoted);
        assert.equal(find('#help-copy-status').textContent,'Copied!');

        const copyActions = async (selector,variables,command) => {
            const actions = find(selector);
            assert.equal(actions.hidden,false);
            assert.deepEqual([...actions.children].map(copyLabel),['Copy all','Copy variables','Copy command']);
            const expected = {all:variables + '\n' + command,variables,command};
            for (const button of actions.children) {
                clipboard = undefined;
                button.click();
                await flush();
                assert.equal(clipboard,expected[button.dataset.copyPart]);
                assert.equal(copyLabel(button),'Copied');
            }
        };
        const authAssignment = "$NetworkToolsSnmpAuthPassword = ConvertTo-SecureString 'p@ss''word' -AsPlainText -Force";
        const privAssignment = "$NetworkToolsSnmpPrivPassword = Read-Host 'SNMP privacy password' -AsSecureString";
        const snmpVariables = authAssignment + '\n' + privAssignment;
        const snmpCommand = "Invoke-SnmpServer -Mode 'Host' -Version '3' -UserName 'lab' -AuthProtocol 'SHA' " +
            "-AuthPassword $NetworkToolsSnmpAuthPassword -PrivProtocol 'AES' -PrivPassword $NetworkToolsSnmpPrivPassword";
        set(search,'Invoke-SnmpServer');
        set(find('#help-parameter-Community'),"fixture's community");
        assert.equal(find('#help-preview').value,"Invoke-SnmpServer -Community 'fixture''s community'");
        assert.equal(find('.help-command-output .command-copy-actions').hidden,true);
        set(find('#help-parameter-Community'),'');
        for (const [name,value] of Object.entries({Mode:'Host',Version:'3',UserName:'lab',AuthProtocol:'SHA',PrivProtocol:'AES',
            AuthPassword:'variable',PrivPassword:'variable'})) set(find('#help-parameter-' + name),value);
        const auth = find('#help-parameter-AuthPassword').nextElementSibling;
        assert.equal(auth.type,'password');
        set(auth,"p@ss'word");
        const preview = find('#help-preview').value;
        assert.equal(preview,authAssignment.replace("p@ss''word",'••••••') + '\n' + privAssignment + '\n' + snmpCommand);
        assert.doesNotMatch(preview,/p@ss/);
        await copyActions('.help-command-output .command-copy-actions',snmpVariables,snmpCommand);

        set(search,'Invoke-BandwidthTest');
        set(find('#help-topic select'),'Interop','change');
        set(find('#help-parameter-Interop'),'btest');
        const credential = find('#help-parameter-InteropCredential');
        set(credential,'variable');
        const credentialVariable = '$NetworkToolsInvokeBandwidthTestInteropCredential';
        const credentialCommand = "Invoke-BandwidthTest -Interop 'btest' -InteropCredential " + credentialVariable;
        assert.equal(find('#help-preview').value,credentialVariable + ' = Get-Credential\n' + credentialCommand);
        set(credential.nextElementSibling,"lab'user");
        set(credential.nextElementSibling.nextElementSibling,"p@ss'word");
        const credentialSetter = credentialVariable +
            " = [pscredential]::new('lab''user', (ConvertTo-SecureString 'p@ss''word' -AsPlainText -Force))";
        assert.equal(find('#help-preview').value,credentialSetter.replace("p@ss''word",'••••••') + '\n' + credentialCommand);
        await copyActions('.help-command-output .command-copy-actions',credentialSetter,credentialCommand);

        set(search,'Invoke-NetworkTraceroute');
        set(find('#help-topic select'),'Peer','change');
        assert.equal(find('#help-parameter-Peer').tagName,'TEXTAREA');
        set(find('#help-parameter-Peer'),'office.example.org\n[2001:db8::2]:13582');
        const pins = ['A'.repeat(64),'B'.repeat(64)];
        set(find('#help-parameter-PeerFingerprint'),pins.join('\n'));
        assert.equal(find('#help-preview').value,
            "Invoke-NetworkTraceroute -Peer @('office.example.org', '[2001:db8::2]:13582') -PeerFingerprint @('" +
            pins.join("', '") + "')");

        set(search,'Test-TcpPort');
        assert.equal(find('#help-parameter-Port').tagName,'TEXTAREA');
        set(find('#help-parameter-Port'),'80\n443');
        set(find('#help-parameter-Quiet'),'false');
        const arrayCommand = find('#help-preview').value;
        assert.equal(arrayCommand,'Test-TcpPort -Port @(80, 443) -Quiet:$false');
        set(find('#help-parameter-ComputerName'),'bad test host');
        await new Promise(resolve => setTimeout(resolve,180));
        assert.deepEqual(validation,{kind:'host',value:'bad test host'});
        assert.equal(find('#help-parameter-ComputerName').getAttribute('aria-invalid'),'true');
        assert.equal(find('#help-topic .help-command-output button').disabled,true);
        dialog.close();
        await new Promise(resolve => setTimeout(resolve,15));
        assert.equal(window.document.activeElement,opener);
        opener.click();
        await flush();
        assert.equal(loads,1,'Reopening Help reuses the catalog');
        dialog.close();
        set(find('#settings [name="ComputerName"]'),'localhost');
        set(find('#settings [name="Port"]'),'80,443');
        const toolCopy = find('#tool-copy-command');
        const copyStatus = find('#copy-status[role="status"]');
        assert.equal(toolCopy.hidden,false);
        assert.equal(find('#tool-copy-secrets').hidden,true);
        assert.equal(find('#tool-copy-upload').hidden,true);
        assert.equal(copyLabel(toolCopy),'Copy as command');
        toolCopy.click();
        await flush();
        assert.equal(clipboard,"Test-TcpPort -ComputerName 'localhost' -Port @(80, 443)");
        assert.equal(copyLabel(toolCopy),'Copied');
        assert.equal(copyStatus.textContent,'Copied!');

        const openTool = async id => {
            window.location.hash = '#' + id;
            await new Promise(resolve => setTimeout(resolve,15));
            return find('#settings').elements;
        };
        const copyTool = async (button = toolCopy) => {
            clipboard = undefined;
            button.click();
            await flush();
            assert.ok(clipboard,'Expected a copied command');
            return clipboard;
        };
        for (const id of ['snmp','snmpserver']) {
            const snmp = await openTool(id);
            set(snmp.Community,"fixture's community");
            assert.equal(find('#tool-copy-secrets').hidden,true);
            assert.match(await copyTool(),/-Community 'fixture''s community'/);
        }
        const snmp = find('#settings').elements;
        set(snmp.Version,'3','change');
        set(snmp.UserName,'lab');
        set(snmp.AuthProtocol,'SHA','change');
        set(snmp.AuthPassword,"p@ss'word");
        set(snmp.PrivProtocol,'AES','change');
        assert.equal(toolCopy.hidden,true);
        await copyActions('#tool-copy-secrets',snmpVariables,snmpCommand + " -ListenAddress '127.0.0.1'");

        const dnsServer = await openTool('dnsserver');
        assert.match(await copyTool(),/^Invoke-DnsServer .*-ClientQueriesPerSecond 100(?: |$)/);
        set(dnsServer.ClientQueriesPerSecond,'0');
        assert.match(await copyTool(),/-ClientQueriesPerSecond 0(?: |$)/);

        const bandwidth = await openTool('bandwidth');
        assert.equal(bandwidth.SaveRecordings.checked,false);
        assert.match(await copyTool(),/ -NoPlot(?: |$)/);
        assert.doesNotMatch(clipboard,/ -Csv(?: |$)/);
        bandwidth.SaveRecordings.checked = true;
        assert.match(await copyTool(),/ -Csv(?: |$)/);
        assert.doesNotMatch(clipboard,/ -NoPlot(?: |$)/);

        set(bandwidth.Interop,'btest','change');
        set(bandwidth.InteropUsername,"lab'user");
        set(bandwidth.InteropPassword,"p@ss'word");
        const interopCommand = await copyTool(find('#tool-copy-secrets [data-copy-part="command"]'));
        assert.match(interopCommand,/-Interop 'btest' -InteropCredential \$NetworkToolsInvokeBandwidthTestInteropCredential/);
        assert.equal(await copyTool(find('#tool-copy-secrets [data-copy-part="variables"]')),credentialSetter);
        set(bandwidth.InteropPassword,'');
        assert.equal(await copyTool(find('#tool-copy-secrets [data-copy-part="variables"]')),credentialVariable +
            " = Get-Credential -UserName 'lab''user' -Message 'MikroTik btest credentials'");

        const tls = await openTool('tls');
        set(tls.TlsSource,'Local file','change');
        Object.defineProperty(tls.CertificateData,'files',{value:[new window.File(['fixture'],'sample.pfx')]});
        tls.CertificateData.dispatchEvent(new window.Event('change',{bubbles:true}));
        set(tls.Password,'fixture-passphrase');
        set(tls.ExpiryWarningDays,'0');
        tls.CheckRevocation.checked = true;
        assert.equal(find('#tool-copy-secrets').hidden,false);
        find('#settings').dispatchEvent(new window.Event('submit',{cancelable:true}));
        await flush();
        assert.equal(tlsRequest.Password,'fixture-passphrase');
        assert.equal(tlsRequest.ExpiryWarningDays,0);
        assert.equal(tlsRequest.CheckRevocation,true);
        assert.equal(tls.Password.value,'');
        assert.equal(find('#tool-copy-secrets').hidden,true,'Submitting a TLS file hides Copy variables after clearing the password');
        assert.equal(toolCopy.hidden,false);
        const tlsCommand = await copyTool();
        assert.doesNotMatch(tlsCommand,/-Password|fixture-passphrase/);
        assert.match(tlsCommand,/-ExpiryWarningDays 0/);
        assert.match(await copyTool(),/-CheckRevocation\b/);
        tls.CheckRevocation.checked = false;
        set(tls.TlsSource,'Pasted text','change');
        set(tls.CertificateText,'-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----');
        assert.match(await copyTool(),/^Get-TlsCertificate -InputText '-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----' -ExpiryWarningDays 0$/);
        set(tls.ExpiryWarningDays,'0.5');
        clipboard = undefined;
        toolCopy.click();
        await flush();
        assert.equal(clipboard,undefined);
        assert.match(find('#problem').textContent,/whole days, from 0 to 365/);

        const tftp = await openTool('tftpclient');
        const uploadCopy = find('#tool-copy-upload');
        set(tftp.TftpHost,'localhost');
        set(tftp.TftpRemoteFile,'images/router.bin');
        set(tftp.TftpFolder,'./downloads');
        assert.equal(uploadCopy.hidden,true);
        assert.match(await copyTool(),/ -Action 'get'.* -Source 'images\/router\.bin' -Destination '\.\/downloads'/);
        if (tftp.TftpUpload.type === 'file') {
            Object.defineProperty(tftp.TftpUpload,'files',{configurable:true,value:[new window.File(['fixture'],'router.bin')]});
            tftp.TftpUpload.dispatchEvent(new window.Event('change',{bubbles:true}));
        } else set(tftp.TftpUpload,'./firmware/router.bin','change');
        assert.equal(tftp.TftpRemoteFile.value,'images/router.bin');
        assert.equal(uploadCopy.hidden,false);
        assert.equal(toolCopy.firstElementChild.textContent,'Copy download command');
        assert.equal(copyLabel(uploadCopy),'Copy upload command');
        assert.match(await copyTool(),/ -Action 'get'.* -Source 'images\/router\.bin' -Destination '\.\/downloads'/);
        assert.match(await copyTool(uploadCopy),/ -Action 'put'.* -Source (?:'\.\/firmware\/router\.bin'|\(Read-Host 'Path to router\.bin'\)) -Destination 'images\/router\.bin'/);
        set(tftp.TftpFolder,'');
        assert.equal(uploadCopy.hidden,true);
        assert.match(await copyTool(),/ -Action 'put'/);
        assert.equal(catalog.fields.TftpRemoteFile.help,
            'Use a path relative to the server’s share. Choosing a file to upload fills in its name unless you’ve entered your own path.');
        const bandwidthGuide = window.renderHelpMarkdown(webDocs,{name:'web-ui',documents:help.documents,section:'bandwidth-test'});
        assert.doesNotMatch(bandwidthGuide.textContent,/-OutputPath/);
        assert.ok(bandwidthGuide.querySelector('a[href="/help.html?doc=tools%2Finvoke-bandwidthtest"]'));

        window.location.hash = '#certificate-tools';
        await new Promise(resolve => setTimeout(resolve,15));
        const source = find('#certificate-source');
        Object.defineProperty(source,'files',{value:[new window.File(['fixture'],'sample.pfx')]});
        set(find('#certificate-input'),'pfx','change');
        set(find('#certificate-format'),'pem','change');
        set(find('#certificate-old-passphrase'),'fixture-passphrase');
        const certificateCopy = find('#certificate-converter > button.copy-command-link[type="button"]:first-child');
        assert.equal(certificateCopy.hidden,true);
        const certificateVariable = '$NetworkToolsConvertCertificateInputPassword';
        await copyActions('#certificate-converter .command-copy-actions',
            certificateVariable + " = ConvertTo-SecureString 'fixture-passphrase' -AsPlainText -Force",
            "Convert-Certificate -LiteralPath (Read-Host 'Path to sample.pfx') -OutputPath (Read-Host 'Output path (for example certificates.pem)') -Format 'pem' -InputPassword " + certificateVariable);
        set(find('#certificate-old-passphrase'),'');
        assert.equal(certificateCopy.hidden,false);
        assert.equal(find('#certificate-converter .command-copy-actions').hidden,true);
        await copyTool(certificateCopy);
        assert.doesNotMatch(clipboard,/-InputPassword/);
        find('#certificate-show-check').click();
        set(find('#certificate-check-password'),'fixture-check-secret');
        await copyTool(find('#certificate-check-copy'));
        assert.equal(clipboard,"Test-CertificatePassword -LiteralPath (Read-Host 'Path to the PFX or private key')");
        find('#certificate-show-convert').click();
        assert.equal(find('#certificate-check-password').value,'');
        const malicious = '<img src=x onerror=alert(1)>\n\n' +
            '[JavaScript](javascript:alert(1)) [Other host](//example.com) ' +
            '[Escaped](javascript&#58;alert(1)) [Good](https://example.com/) ' +
            '[Relative](../web-ui.md#bandwidth-monitor)\n\n' +
            '## Heading\n\n*emphasis* **strong** `50 ms`\n\nSecond line\ncontinues in 50 ms.\n\n1. Ordered\n2. Next\n   - Nested\n\n' +
            '| Header | Other |\n| --- | --- |\n| One | Two |\n\n```html\n<script>bad()</script>\n```';
        const options = {name:'tools/test-tcpport',documents:help.documents};
        const rendered = window.renderHelpMarkdown(malicious,options);
        assert.equal(rendered.querySelector('img,script'),null);
        assert.match(rendered.textContent,/<img src=x onerror=alert\(1\)>/);
        assert.deepEqual([...rendered.querySelectorAll('a')].map(link => link.getAttribute('href')),
            ['https://example.com/','/help.html?doc=web-ui#bandwidth-monitor']);
        assert.equal(rendered.querySelector('h2').id,'heading');
        assert.equal(rendered.querySelector('em').textContent,'emphasis');
        assert.equal(rendered.querySelector('strong').textContent,'strong');
        assert.equal(rendered.querySelector('p code').textContent,'50 ms');
        assert.equal(rendered.querySelector('h2 + p + p').textContent,'Second line continues in 50\u00a0ms.');
        assert.equal(rendered.querySelector('ol ul li').textContent,'Nested');
        assert.equal(rendered.querySelector('table tbody td').textContent,'One');
        assert.equal(rendered.querySelector('pre code').textContent,'<script>bad()</script>');
        const units = window.renderHelpMarkdown(
            '50 ms\\_budget, 5 %PATH%, 50 msÉ, 50 ms2, 5 %, 2 KiB! 4 ms\\], 50 **ms**.\n\n' +
            '[50 ms](https://example.com/50%20ms)\n\n' +
            '\u0060\u0060\u0060text\n50 ms and 5 %\n\u0060\u0060\u0060',options);
        assert.equal(units.querySelector('p').textContent,
            '50 ms_budget, 5 %PATH%, 50 msÉ, 50 ms2, 5\u00a0%, 2\u00a0KiB! 4\u00a0ms], 50 ms.');
        assert.equal(units.querySelector('a').textContent,'50\u00a0ms');
        assert.equal(units.querySelector('a').getAttribute('href'),'https://example.com/50%20ms');
        assert.equal(units.querySelector('pre code').textContent,'50 ms and 5 %');
        const standalone = new JSDOM(asset('help.html'),{url:'http://127.0.0.1/help.html?doc=web-ui',runScripts:'outside-only'}).window;
        try {
            standalone.fetch = async url => {
                assert.equal(url,'/help/document?doc=web-ui');
                return {ok:true,json:async () => ({markdown:malicious,documents:help.documents})};
            };
            standalone.eval(asset('help-markdown.js') + '\n' + asset('help-document.js'));
            await flush();
            const article = standalone.document.querySelector('article');
            assert.equal(article.querySelector('img,script'),null);
            assert.equal(article.querySelector('h2').textContent,'Heading');
        } finally {
            standalone.close();
        }
        await new Promise(resolve => setTimeout(resolve,1350));
        assert.equal(copyLabel(toolCopy),'Copy as command');
        assert.equal(copyLabel(certificateCopy),'Copy as command');
        // Escape the quotes, because PowerShell may read this output in a legacy console code page.
        const json = JSON.stringify({quoted,pathValue,arrayCommand});
        process.stdout.write(json.replace(/[^\x00-\x7f]/g,c => '\\u' + c.charCodeAt(0).toString(16).padStart(4,'0')));
    } finally {
        window.close();
    }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
