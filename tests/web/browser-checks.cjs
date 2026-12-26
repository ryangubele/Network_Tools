'use strict';
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawn,spawnSync} = require('node:child_process');

function stopBrowser(child) {
    child.removeAllListeners();
    child.on('error',() => {});
    // Stop the processes that the browser started too. Windows can take minutes to finish ending them, so don't wait for that.
    if (child.pid) {
        if (process.platform !== 'win32') {
            try { process.kill(-child.pid,'SIGKILL'); } catch {}
        } else if (child.exitCode === null && child.signalCode === null) {
            spawnSync('taskkill',['/PID',String(child.pid),'/T','/F'],{windowsHide:true,stdio:'ignore',timeout:3000});
        }
    }
    child.stderr?.destroy();
    child.unref();
}

// Runs a script expression in a headless browser and throws unless its promise succeeds. The page sends its result
// to this server, so the checks never depend on when the browser exits. `respond` answers the page's other requests.
exports.runBrowserChecks = async (expression,respond,{timeout = 60000} = {}) => {
    const browser = process.env.NETWORK_TOOLS_TEST_BROWSER;
    assert.ok(browser,'Set NETWORK_TOOLS_TEST_BROWSER to a Chromium or Edge executable.');
    const page = '<!doctype html><html lang="en"><body><script>' + expression +
        '.then(() => ({passed:true}), error => ({passed:false,message:error?.message || String(error)}))' +
        '.then(result => fetch("/fixture/result",{method:"POST",body:JSON.stringify(result)}));</script></body></html>';
    let report, abort;
    const reported = new Promise((resolve,reject) => { report = resolve; abort = reject; });
    reported.catch(() => {});
    const answer = async (request,response) => {
        if (request.url === '/fixture') {
            response.setHeader('Content-Type','text/html; charset=utf-8');
            return response.end(page);
        }
        if (request.url === '/fixture/result' && request.method === 'POST') {
            let text = '';
            request.setEncoding('utf8');
            for await (const chunk of request) text += chunk;
            response.end();
            return report(JSON.parse(text));
        }
        if (respond) return respond(request,response);
        response.writeHead(404);
        response.end();
    };
    const server = http.createServer((request,response) => { answer(request,response).catch(abort); });
    const temp = fs.mkdtempSync(path.join(os.tmpdir(),'network-tools-browser-'));
    let child, timer;
    try {
        await new Promise((resolve,reject) => server.listen(0,'127.0.0.1',resolve).once('error',reject));
        child = spawn(browser,[
            '--headless=new','--disable-background-networking','--no-first-run','--no-default-browser-check','--no-sandbox',
            '--disable-gpu','--user-data-dir=' + path.join(temp,'profile'),
            'http://127.0.0.1:' + server.address().port + '/fixture'
        ],{stdio:['ignore','ignore','pipe'],detached:process.platform !== 'win32',windowsHide:true});
        let errors = '';
        child.stderr.setEncoding('utf8').on('data',text => { errors = (errors + text).slice(-4000); });
        const failed = new Promise((_,reject) => {
            const fail = reason => reject(Error(reason + (errors ? '\n' + errors : '')));
            child.once('error',reject);
            child.once('exit',(code,signal) => fail('The browser exited without a result (' + (signal || code) + ').'));
            timer = setTimeout(() => fail('The browser sent no result within ' + timeout / 1000 + ' seconds.'),timeout);
        });
        const result = await Promise.race([reported,failed]);
        if (result.passed !== true) throw Error(result.message);
    } finally {
        clearTimeout(timer);
        if (child) stopBrowser(child);
        server.close();
        server.closeAllConnections();
        // Windows can keep a stopped browser's files locked. A leftover temporary folder isn't a failed check.
        // PowerShell 7.0 fails a test when node writes to stderr, so this goes to stdout.
        try { fs.rmSync(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100}); }
        catch (error) { console.log('Could not remove ' + temp + ': ' + error.message); }
    }
};
