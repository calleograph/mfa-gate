// Ключи безопасности: USB, Windows Hello, Touch ID. Сервер присылает вызов, браузер — подписанный ключом ответ.
const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const text = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const list = (items) => (items || []).map((x) => ({ ...x, id: bytes(x.id) }));

export const keysSupported = () => Boolean(window.PublicKeyCredential && navigator.credentials);

// человеку понятнее, что делать дальше, чем название исключения браузера
function explain(err) {
  if (err.name === 'InvalidStateError') return new Error('Этот ключ уже подключён.');
  if (err.name === 'NotAllowedError' || err.name === 'AbortError') return new Error('Ключ не ответил: время вышло или запрос закрыли. Попробуйте ещё раз.');
  if (err.name === 'SecurityError') return new Error('Браузер не разрешает ключи на этом адресе. Откройте кабинет по HTTPS и по имени, а не по IP-адресу.');
  if (err.name === 'OperationError') return new Error('Браузер ещё ждёт ответа на прошлый запрос ключа. Закройте его окно и повторите.');
  return err;
}

export async function createKey({ ticket, options: o }) {
  let c;
  try { c = await navigator.credentials.create({ publicKey: { ...o, challenge: bytes(o.challenge), user: { ...o.user, id: bytes(o.user.id) }, excludeCredentials: list(o.excludeCredentials) } }); } catch (err) { throw explain(err); }
  return { ticket, response: { id: c.id, rawId: text(c.rawId), type: c.type, clientExtensionResults: {}, response: { clientDataJSON: text(c.response.clientDataJSON), attestationObject: text(c.response.attestationObject) } } };
}

export async function useKey({ ticket, options: o }) {
  let c;
  try { c = await navigator.credentials.get({ publicKey: { ...o, challenge: bytes(o.challenge), allowCredentials: list(o.allowCredentials) } }); } catch (err) { throw explain(err); }
  const r = c.response;
  return { ticket, response: { id: c.id, rawId: text(c.rawId), type: c.type, clientExtensionResults: {}, response: { clientDataJSON: text(r.clientDataJSON), authenticatorData: text(r.authenticatorData), signature: text(r.signature), userHandle: r.userHandle ? text(r.userHandle) : null } } };
}
