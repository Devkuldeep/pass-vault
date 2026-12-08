// Pass Vault website: mobile menu, scroll reveals, current section in the navigation,
// the word by word tagline, the copy button. No dependencies, no tracking.

const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)');
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

/* ---------------------------------------------------------------- menu */

function setupMenu() {
  const toggle = $('.menu-toggle');
  const menu = $('#menu');
  if (!toggle || !menu) return;

  const setOpen = (open, { restoreFocus = true } = {}) => {
    toggle.setAttribute('aria-expanded', String(open));
    toggle.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    menu.classList.toggle('is-open', open);
    menu.inert = !open;
    document.documentElement.classList.toggle('menu-open', open);
    if (open) $('a', menu)?.focus({ preventScroll: true });
    else if (restoreFocus) toggle.focus({ preventScroll: true });
  };

  toggle.addEventListener('click', () => setOpen(toggle.getAttribute('aria-expanded') !== 'true'));
  menu.addEventListener('click', (event) => {
    if (event.target.closest('a')) setOpen(false, { restoreFocus: false });
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && toggle.getAttribute('aria-expanded') === 'true') setOpen(false);
  });
  // Close it when the window grows past the mobile layout.
  matchMedia('(min-width: 880px)').addEventListener('change', (event) => {
    if (event.matches) setOpen(false, { restoreFocus: false });
  });
}

/* ------------------------------------------------------------- reveals */

function setupReveals() {
  if (!('IntersectionObserver' in window)) return;
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        entry.target.classList.add('reveal-in');
        entry.target.classList.remove('reveal-pending');
        observer.unobserve(entry.target); // reveal once, never replay
      }
    },
    { rootMargin: '0px 0px -10% 0px', threshold: 0.1 },
  );
  for (const item of $$('[data-reveal]')) {
    // Anything already on screen stays as it is, so the first screen never flickers.
    if (item.getBoundingClientRect().top < innerHeight * 0.9) continue;
    item.classList.add('reveal-pending');
    observer.observe(item);
  }
}

/* ------------------------------------------------- current section in the nav */

function setupCurrentSection() {
  const links = $$('.nav-links a[href^="#"]');
  const sections = links.map((link) => document.getElementById(link.hash.slice(1))).filter(Boolean);
  if (!sections.length || !('IntersectionObserver' in window)) return;
  const visible = new Set();
  const update = () => {
    const current = sections.find((section) => visible.has(section));
    for (const link of links) {
      if (current && link.hash === `#${current.id}`) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    }
  };
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) visible.add(entry.target);
        else visible.delete(entry.target);
      }
      update();
    },
    { rootMargin: '-40% 0px -55% 0px' },
  );
  for (const section of sections) observer.observe(section);
}

/* ------------------------------------------------------------- tagline */

// Each word lights up in reading order as the text crosses a line 70% down the screen.
// One scroll listener, throttled to one update per animation frame.
function setupTagline() {
  const block = $('[data-words]');
  if (!block) return;
  const words = [];
  for (const node of [...block.childNodes]) {
    if (node.nodeType !== Node.TEXT_NODE) continue;
    const fragment = document.createDocumentFragment();
    for (const part of node.textContent.split(/(\s+)/)) {
      if (!part) continue;
      if (/^\s+$/.test(part)) {
        fragment.append(part);
      } else {
        const span = document.createElement('span');
        span.className = 'word';
        span.textContent = part;
        words.push(span);
        fragment.append(span);
      }
    }
    node.replaceWith(fragment);
  }

  let lit = 0;
  let queued = false;
  let done = false;
  const update = () => {
    queued = false;
    if (done) return;
    if (reduceMotion.matches) {
      for (const word of words) word.classList.add('is-on');
      done = true;
      return;
    }
    const box = block.getBoundingClientRect();
    const trigger = innerHeight * 0.7;
    const progress = Math.min(1, Math.max(0, (trigger - box.top) / Math.max(box.height, 1)));
    const target = Math.round(progress * words.length);
    // Words only ever light up, so scrolling back does not replay the effect.
    while (lit < target) words[lit++].classList.add('is-on');
    done = lit === words.length;
  };
  const onScroll = () => {
    if (queued || done) return;
    queued = true;
    requestAnimationFrame(update);
  };
  addEventListener('scroll', onScroll, { passive: true });
  addEventListener('resize', onScroll, { passive: true });
  update();
}

/* ---------------------------------------------------------------- copy */

function setupCopy() {
  for (const button of $$('[data-copy]')) {
    const label = $('span', button);
    const use = $('use', button);
    let timer = null;
    button.addEventListener('click', async () => {
      const source = $(button.dataset.copy);
      if (!source) return;
      try {
        await navigator.clipboard.writeText(source.textContent.trim());
        label.textContent = 'Copied';
        use.setAttribute('href', '#i-check');
        button.classList.add('is-done');
      } catch {
        label.textContent = 'Select the text to copy';
      }
      clearTimeout(timer);
      timer = setTimeout(() => {
        label.textContent = 'Copy';
        use.setAttribute('href', '#i-copy');
        button.classList.toggle('is-done', false);
      }, 2000);
    });
  }
}

setupMenu();
setupReveals();
setupCurrentSection();
setupTagline();
setupCopy();
