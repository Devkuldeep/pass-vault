// Decides which saved logins belong to the page in the active tab. Pure functions, no
// browser APIs, so the rules can be unit tested.

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

const stripWww = (host) => host.replace(/^www\./, '');

/** Parse a tab or entry address. Returns null for anything that is not http or https. */
export function pageInfo(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) return null;
  return {
    origin: parsed.origin, // scheme, host and port, as the page reports location.origin
    hostname, // exactly what the page reports as location.hostname
    host: stripWww(hostname),
    port: parsed.port,
    secure: parsed.protocol === 'https:',
    local: LOCAL_HOSTS.has(hostname),
  };
}

/**
 * How a login saved for `entryUrl` relates to `page`:
 *   'exact'     the same host ("www." is ignored), offered for filling
 *   'subdomain' the page is on a subdomain of the saved host. Offered, but the popup names
 *               the saved host and asks for a second click, because many sites hand out
 *               subdomains to other people (user pages, blogs, shops).
 *   false       never offered
 * Rules:
 *   - The host must be the saved host or one of its subdomains.
 *   - The port must be the same.
 *   - A login saved for an https address is never offered on a plain http page.
 * Similar looking hosts (examp1e.com, example.com.evil.net) never match.
 */
export function matchKind(entryUrl, page) {
  const saved = pageInfo(entryUrl);
  if (!saved || !page) return false;
  if (saved.port !== page.port) return false;
  if (!page.secure && saved.secure && !page.local) return false;
  if (saved.host === page.host) return 'exact';
  // Subdomains only make sense for real domain names, not for IP addresses or single labels.
  if (!saved.host.includes('.') || IPV4.test(saved.host) || saved.host.startsWith('[')) return false;
  return page.host.endsWith(`.${saved.host}`) ? 'subdomain' : false;
}

/** True when a login may be offered on the page at all (exact or subdomain match). */
export function entryMatchesPage(entryUrl, page) {
  return matchKind(entryUrl, page) !== false;
}

const collator = new Intl.Collator(undefined, { sensitivity: 'base', numeric: true });
const byTitle = (a, b) => collator.compare(a.title, b.title) || collator.compare(a.username, b.username);

/** Keep only well formed logins from decrypted vault data. */
export function usableEntries(data) {
  const entries = Array.isArray(data?.entries) ? data.entries : [];
  return entries
    .filter((entry) => entry && typeof entry === 'object' && typeof entry.id === 'string')
    .map((entry) => ({
      id: entry.id,
      title: String(entry.title ?? ''),
      username: String(entry.username ?? ''),
      password: String(entry.password ?? ''),
      url: String(entry.url ?? ''),
    }));
}

/**
 * Split logins into exact matches for the current page, matches saved for a parent domain,
 * and the rest. Each list is sorted by name.
 */
export function splitEntries(entries, page) {
  const matches = [];
  const parents = [];
  const others = [];
  for (const entry of entries) {
    const kind = matchKind(entry.url, page);
    (kind === 'exact' ? matches : kind === 'subdomain' ? parents : others).push(entry);
  }
  for (const list of [matches, parents, others]) list.sort(byTitle);
  return { matches, parents, others };
}

/** Every word of the query must appear in the name, username or host. */
export function searchEntries(entries, query) {
  const terms = String(query).toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return entries;
  return entries.filter((entry) => {
    const haystack = `${entry.title}\n${entry.username}\n${pageInfo(entry.url)?.host ?? ''}`.toLowerCase();
    return terms.every((term) => haystack.includes(term));
  });
}
