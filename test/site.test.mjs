// Checks for the website in docs/ (served by GitHub Pages): links, page security and the FAQ data.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const DOCS = path.join(ROOT, 'docs');
const PAGES = readdirSync(DOCS).filter((f) => f.endsWith('.html'));
const read = (file) => readFileSync(path.join(DOCS, file), 'utf8');

/** Every value of an attribute in a page, such as all href values. */
const attributes = (html, name) => [...html.matchAll(new RegExp(`\\s${name}="([^"]*)"`, 'g'))].map((m) => m[1]);
const decode = (text) => text.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'");
const plain = (html) => decode(html.replace(/<[^>]+>/g, '')).replace(/\s+/g, ' ').trim();

test('the website has its pages', () => {
  for (const page of ['index.html', 'privacy.html', '404.html']) assert.ok(PAGES.includes(page), page);
  assert.ok(existsSync(path.join(DOCS, '.nojekyll')), 'GitHub Pages must serve the files as they are');
});

test('every link and file reference on the website resolves', () => {
  for (const page of PAGES) {
    const html = read(page);
    const ids = new Set(attributes(html, 'id'));
    for (const ref of [...attributes(html, 'href'), ...attributes(html, 'src')]) {
      assert.notEqual(ref, '', `${page}: an empty link points back at the page itself`);
      if (ref.startsWith('#')) {
        assert.ok(ids.has(ref.slice(1)), `${page}: nothing has the id ${ref}`);
        continue;
      }
      if (/^[a-z]+:/i.test(ref)) {
        assert.match(ref, /^https:\/\//, `${page}: ${ref} should use https`);
        continue;
      }
      // The 404 page is served for any missing address, so it links from the site root.
      const local = page === '404.html' ? ref.replace(/^\/pass-vault\//, '') : ref;
      assert.ok(!local.startsWith('/'), `${page}: ${ref} only works from the site root`);
      const filePart = local.split('#')[0];
      const file = path.join(DOCS, filePart === '' || filePart.endsWith('/') ? path.join(filePart, 'index.html') : filePart);
      assert.ok(file.startsWith(DOCS + path.sep) && existsSync(file), `${page}: ${ref} does not exist`);
    }
  }
});

test('every page runs only its own files', () => {
  for (const page of PAGES) {
    const html = read(page);
    const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html)?.[1];
    assert.ok(csp, `${page}: no Content Security Policy`);
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /script-src 'self'(;|$)/);
    assert.match(csp, /style-src 'self'(;|$)/);
    assert.match(csp, /form-action 'none'/);
    // The policy would block these, so the page must not depend on them.
    assert.doesNotMatch(html, /\sstyle="/, `${page}: inline style attribute`);
    assert.doesNotMatch(html, /\son[a-z]+="/, `${page}: inline event handler`);
    for (const [, attrs, body] of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
      if (/type="application\/ld\+json"/.test(attrs)) continue; // data, never run
      assert.match(attrs, /\ssrc="/, `${page}: inline script`);
      assert.equal(body.trim(), '', `${page}: script with both src and a body`);
    }
  }
});

test('images describe themselves and reserve their space', () => {
  for (const page of PAGES) {
    for (const [tag] of read(page).matchAll(/<img\b[^>]*>/g)) {
      assert.match(tag, /\salt="[^"]+"/, `${page}: ${tag} has no alt text`);
      assert.match(tag, /\swidth="\d+"/, `${page}: ${tag} has no width`);
      assert.match(tag, /\sheight="\d+"/, `${page}: ${tag} has no height`);
    }
  }
});

test('the FAQ data for search engines matches the questions on the page', () => {
  const html = read('index.html');
  const json = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/.exec(html)?.[1];
  assert.ok(json, 'no FAQ data');
  const data = JSON.parse(json);
  assert.equal(data['@type'], 'FAQPage');
  const fromData = data.mainEntity.map((q) => [q.name, q.acceptedAnswer.text]);
  const fromPage = [...html.matchAll(/<details class="faq-item">\s*<summary[^>]*>([\s\S]*?)<\/summary>([\s\S]*?)<\/details>/g)]
    .map(([, question, answer]) => [plain(question), plain(answer)]);
  assert.ok(fromPage.length >= 6, 'the FAQ has at least six questions');
  assert.deepEqual(fromData, fromPage);
});

test('the not found page is not indexed and every page has a title and description', () => {
  assert.match(read('404.html'), /<meta name="robots" content="noindex">/);
  for (const page of PAGES) {
    const html = read(page);
    assert.match(html, /<title>[^<]+<\/title>/, `${page}: no title`);
    assert.match(html, /<meta name="description" content="[^"]+">/, `${page}: no description`);
    assert.match(html, /<html lang="en">/, `${page}: no language`);
  }
});
