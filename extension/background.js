// Forgets the unlocked key when its time is up, even if the popup is never opened again.
const api = globalThis.browser ?? globalThis.chrome;

api.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'pass-vault-lock') api.storage.session.remove('session');
});
