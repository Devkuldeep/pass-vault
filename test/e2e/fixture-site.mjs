// A small website with sign in forms, standing in for the sites a user logs in to.
import http from 'node:http';

const page = (body) => `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Fixture</title></head><body>${body}
<script>
  window.__events = [];
  window.__model = {};
  // Like a framework: the page only learns about a value through input events.
  document.addEventListener('input', (e) => { window.__model[e.target.id] = e.target.value; window.__events.push('input:' + e.target.id); });
  document.addEventListener('change', (e) => window.__events.push('change:' + e.target.id));
</script></body></html>`;

const PAGES = {
  '/login': page(`
    <input id="q" type="search" name="q" placeholder="Search the site">
    <form id="signin">
      <input type="hidden" name="csrf" value="token">
      <input id="hidden-user" type="text" name="username" style="display:none">
      <input id="email" type="email" name="email" autocomplete="username">
      <input id="pw" type="password" name="password" autocomplete="current-password">
      <input id="locked" type="password" name="old" disabled>
      <button>Sign in</button>
    </form>
    <form id="signup"><input id="new-user" type="text" name="handle"><input id="new-pw" type="password" autocomplete="new-password"></form>`),
  '/step': page(`<form><input id="user" type="text" name="login_username" autocomplete="username"><button>Next</button></form>`),
  '/none': page(`<p>No form here.</p><input id="q" type="search" name="q">`),
  '/framed': page(`<p>The form is inside a frame.</p><iframe id="frame" src="/login" width="400" height="200"></iframe>`),
};

export async function startFixtureSite() {
  const server = http.createServer((req, res) => {
    const body = PAGES[new URL(req.url, 'http://x').pathname];
    res.writeHead(body ? 200 : 404, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(body ?? 'not found');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return {
    port,
    origin: `http://127.0.0.1:${port}`,
    stop: () => new Promise((resolve) => { server.closeAllConnections(); server.close(resolve); }),
  };
}
