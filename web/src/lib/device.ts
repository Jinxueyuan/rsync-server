const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
function randomUlid() {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  let out = ''
  for (let i = 0; i < 26; i++) {
    out += CROCKFORD[bytes[i % 16] & 31]
  }
  return out
}

// One stable device identity per browser, so re-login does not pile up a new
// "device" session every time.
export function stableDeviceId(): string {
  const KEY = 'rsync-device-id'
  try {
    const existing = window.localStorage.getItem(KEY)
    if (existing && /^dev_[0-9A-HJKMNP-TV-Z]{26}$/.test(existing)) return existing
    const fresh = 'dev_' + randomUlid()
    window.localStorage.setItem(KEY, fresh)
    return fresh
  } catch {
    return 'dev_' + randomUlid()
  }
}
