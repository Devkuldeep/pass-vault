// The function below is injected into the active tab with scripting.executeScript, so it
// must be fully self contained: no imports and no references to anything outside its body.

/**
 * Fill a login form in the top frame of the page.
 * @param {{ username: string, password: string, hostname: string }} login
 *   hostname: the host the popup showed to the user. If the tab has moved to another
 *   host since then, nothing is filled.
 * @returns {{ ok: boolean, reason?: 'moved'|'no-fields', username?: boolean, password?: boolean }}
 */
export function fillLogin(login) {
  if (location.hostname.toLowerCase() !== login.hostname) return { ok: false, reason: 'moved' };

  const usable = (el) => {
    if (el.disabled || el.readOnly) return false;
    const box = el.getBoundingClientRect();
    if (box.width < 2 || box.height < 2) return false;
    const style = getComputedStyle(el);
    return style.visibility !== 'hidden' && style.display !== 'none';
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
    usernameField = inputs.find((el) => isText(el) && /username|email|login/.test(hint(el))) ?? inputs.find((el) => el.type === 'email') ?? null;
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
