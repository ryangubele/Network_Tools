'use strict';

(async () => {
    const status = document.getElementById('help-document-status');
    const article = document.getElementById('help-document');
    const name = new URLSearchParams(location.search).get('doc');
    try {
        const {markdown,documents} = await fetchHelpDocument(name);
        article.append(renderHelpMarkdown(markdown,{name,documents}));
        const heading = article.querySelector('h1');
        if (heading) document.title = heading.textContent + ' | Network Tools';
        status.textContent = '';
        if (location.hash) document.getElementById(decodeURIComponent(location.hash.slice(1)))?.scrollIntoView();
    } catch {
        status.textContent = 'Documentation could not be loaded.';
    }
})();
