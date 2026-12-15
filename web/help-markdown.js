'use strict';

async function fetchHelpDocument(name) {
    const response = await fetch('/help/document?doc=' + encodeURIComponent(name));
    if (!response.ok) throw Error('Documentation could not be loaded.');
    return response.json();
}

function renderHelpMarkdown(markdown,{name,documents,section,headingOffset = 0,openLinksInNewTab = false}) {
    const result = document.createDocumentFragment();
    const headingLevels = new Map(), headingIds = new Set();
    const create = (tag,text) => {
        const element = document.createElement(tag);
        if (text !== undefined) element.textContent = text;
        return element;
    };
    function resolveLink(target) {
        // Resolve only HTTP(S) URLs and relative links to documents the server serves.
        if (/^https?:\/\//i.test(target)) {
            try { return new URL(target).href; } catch { return ''; }
        }
        if (/^[a-z][a-z\d+.-]*:|^\/\/|[\\\u0000-\u0020]/i.test(target)) return '';
        const base = new URL('/docs/' + name + '.md',location.origin);
        try {
            const resolved = new URL(target,base);
            if (resolved.origin !== base.origin || !resolved.pathname.startsWith('/docs/') || !resolved.pathname.endsWith('.md')) return '';
            const doc = decodeURIComponent(resolved.pathname.slice(6,-3));
            if (documents.includes(doc)) return '/help.html?doc=' + encodeURIComponent(doc) + resolved.hash;
        } catch {}
        return '';
    }
    function inline(node,text,allowLinks = true) {
        // Apply this only to prose fragments, since code must preserve its whitespace.
        const appendProse = value => node.append(value.replace(
            /(\d)[ \t]+(?=(?:ns|µs|us|ms|msecs?|s|secs?|seconds?|mins?|minutes?|h|hrs?|hours?|[KMGT]i?B|bits?|bytes?|[kMGT]?bps|pps|packets?|%)(?!_)(?:$|[\s\p{P}]))/giu,'$1\u00a0'));
        const tokens = /\\([\\*_|`\[\]])|`(`*)(.+?)`\2(?!`)|\[([^\]]+)\]\(([^)\s]+(?:\([^()\s]*\)[^)\s]*)*)\)|\*\*(\S(?:.*?\S)?)\*\*|__(\S(?:.*?\S)?)__|\*(\S(?:[^*]*?\S)?)\*|(?<!\w)_(\S(?:[^_]*?\S)?)_(?!\w)/g;
        let offset = 0, prose = '';
        for (const match of text.matchAll(tokens)) {
            prose += text.slice(offset,match.index);
            offset = match.index + match[0].length;
            if (match[1]) {
                prose += match[1];
                continue;
            }
            appendProse(prose);
            prose = '';
            if (match[3]) node.append(create('code',match[3]));
            else if (match[4]) {
                const href = allowLinks && resolveLink(match[5]);
                if (href) {
                    const link = create('a');
                    link.href = href;
                    if (openLinksInNewTab) {
                        link.target = '_blank';
                        link.rel = 'noopener';
                    }
                    inline(link,match[4],false);
                    node.append(link);
                } else inline(node,match[4],false);
            } else {
                const strong = match[6] || match[7];
                const emphasis = create(strong ? 'strong' : 'em');
                inline(emphasis,strong || match[8] || match[9],allowLinks);
                node.append(emphasis);
            }
        }
        appendProse(prose + text.slice(offset));
    }
    const lines = markdown.split(/\r?\n/);
    const cells = line => line.trim().replace(/^\||(?<!\\)\|$/g,'').split(/(?<!\\)\|/);
    const separator = line => line && cells(line).every(cell => /^\s*:?-{3,}:?\s*$/.test(cell));
    const listItem = /^(\s*)([-+*]|\d+[.)])\s+(.+)/;
    let paragraph = [], lists = [];
    const flush = () => {
        if (!paragraph.length) return;
        const p = create('p');
        inline(p,paragraph.join(' '));
        result.append(p);
        paragraph = [];
    };
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const fence = /^ {0,3}(`{3,}|~{3,})/.exec(line);
        const heading = /^ {0,3}(#{1,6})\s+(.+?)\s*#*\s*$/.exec(line);
        const item = listItem.exec(line);
        if (fence) {
            flush();
            lists = [];
            const end = new RegExp('^ {0,3}' + fence[1][0] + '{' + fence[1].length + ',}\\s*$');
            const code = [];
            while (++i < lines.length && !end.test(lines[i])) code.push(lines[i]);
            const pre = create('pre');
            pre.append(create('code',code.join('\n')));
            result.append(pre);
        } else if (heading) {
            flush();
            lists = [];
            const level = heading[1].length;
            const node = create('h' + Math.min(6,level + headingOffset));
            inline(node,heading[2]);
            const slug = node.textContent.trim().toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu,'').replace(/\s/g,'-');
            let id = slug, suffix = 1;
            while (headingIds.has(id)) id = slug + '-' + suffix++;
            headingIds.add(id);
            headingLevels.set(node,{level,id});
            node.id = headingOffset ? 'help-doc-' + id : id;
            result.append(node);
        } else if (line.includes('|') && separator(lines[i + 1]) && cells(line).length === cells(lines[i + 1]).length) {
            flush();
            lists = [];
            const table = create('table'), head = table.createTHead(), body = table.createTBody();
            const addRow = (group,text,tag) => {
                const row = group.insertRow();
                for (const value of cells(text)) {
                    const cell = create(tag);
                    if (tag === 'th') cell.scope = 'col';
                    inline(cell,value.trim());
                    row.append(cell);
                }
            };
            addRow(head,line,'th');
            i++;
            while (lines[i + 1]?.includes('|') && lines[i + 1].trim()) addRow(body,lines[++i],'td');
            const scroll = create('div');
            scroll.className = 'help-doc-table';
            scroll.tabIndex = 0;
            scroll.setAttribute('role','region');
            scroll.setAttribute('aria-label','Documentation table');
            scroll.append(table);
            result.append(scroll);
        } else if (item) {
            flush();
            const indent = item[1].length;
            const ordered = /^\d/.test(item[2]);
            const tag = ordered ? 'ol' : 'ul';
            while (lists.length && lists.at(-1).indent > indent) lists.pop();
            if (lists.at(-1)?.indent === indent && lists.at(-1).node.localName !== tag) lists.pop();
            if (lists.at(-1)?.indent !== indent) {
                const node = create(tag);
                if (ordered) node.start = parseInt(item[2],10);
                (lists.at(-1)?.node.lastElementChild || result).append(node);
                lists.push({indent,node});
            }
            const li = create('li');
            inline(li,item[3]);
            lists.at(-1).node.append(li);
        } else if (!line.trim()) {
            flush();
            if (!listItem.test(lines[i + 1] ?? '')) lists = [];
        } else if (lists.length && /^\s{2,}\S/.test(line)) {
            const item = lists.at(-1).node.lastElementChild;
            item.append(' ');
            inline(item,line.trim());
        } else {
            lists = [];
            paragraph.push(line.trim());
        }
    }
    flush();
    if (!section) return result;

    const nodes = Array.from(result.children);
    const start = nodes.findIndex(node => headingLevels.get(node)?.id === section);
    if (start === -1) throw Error('Documentation section could not be found.');
    const level = headingLevels.get(nodes[start]).level;
    const end = nodes.findIndex((node,index) => index > start && headingLevels.get(node)?.level <= level);
    const excerpt = document.createDocumentFragment();
    excerpt.append(...nodes.slice(start + 1,end === -1 ? nodes.length : end));
    return excerpt;
}
