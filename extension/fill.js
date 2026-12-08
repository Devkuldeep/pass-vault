// The function below is injected into the active tab with scripting.executeScript, so it
// must be fully self contained: no imports and no references to anything outside its body.

/**
 * Fill a login form in the top frame of the page.
 * @param {{ username: string, password: string, origin: string }} login
 *   origin: scheme, host and port of the page the popup matched the login against. If the
 *   tab has moved to any other origin since then, nothing is filled.
 * @returns {{ ok: boolean, reason?: 'moved'|'no-fields', username?: boolean, password?: boolean }}
 */
export function fillLogin(login) {
  if (location.origin !== login.origin) return { ok: false, reason: 'moved' };

  const usable = (el) => {
    if (el.disabled || el.readOnly) return false;
    const box = el.getBoundingClientRect();
    if (box.width < 2 || box.height < 2) return false;
    // Fields placed off screen are a common way to collect values the user cannot see.
    const doc = document.documentElement;
    if (box.right < 0 || box.bottom < -doc.scrollHeight || box.left > Math.max(doc.scrollWidth, innerWidth)) return false;
    for (let node = el; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      if (style.visibility === 'hidden' || style.display === 'none' || Number(style.opacity) < 0.1) return false;
    }
    return true;
  };
  const inputs = [...document.querySelectorAll('input')].filter(usable);
  const isPassword = (el) => el.type === 'password';
  const isText = (el) => ['text', 'email', 'tel', 'url', 'search'].includes(el.type);
  const hint = (el) => `${el.autocomplete} ${el.name} ${el.id}`.toLowerCase();

  // Prefer a sign in field over a "choose a new password" field.
  const passwordField = inputs.find((el) => isPassword(el) && !hint(el).includes('new-password')) ?? inputs.find(isPassword) ?? null;

  let usernameField = null;
  if (passwordField) {
    // The closest text field before the password field, inside the same form when there is one.
    const scope = passwordField.form ? inputs.filter((el) => el.form === passwordField.form) : inputs;
    const before = scope.slice(0, scope.indexOf(passwordField)).filter(isText);
    usernameField = before.reverse().find((el) => /user|email|login|account/.test(hint(el))) ?? before[0] ?? null;
  } else {
    // Sign in pages that ask for the username first and the password on the next step.
    // Only a field that declares itself a username, so a newsletter box is never filled.
    usernameField = inputs.find((el) => isText(el) && /^(username|email)$/.test(el.autocomplete)) ?? null;
  }

  // Frameworks such as React track the value through the native setter and input events.
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  const put = (el, value) => {
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };

  const filledUsername = Boolean(usernameField && login.username);
  const filledPassword = Boolean(passwordField && login.password);
  if (filledUsername) put(usernameField, login.username);
  if (filledPassword) put(passwordField, login.password);
  if (!filledUsername && !filledPassword) return { ok: false, reason: 'no-fields' };
  return { ok: true, username: filledUsername, password: filledPassword };
}
