/**
 * DungeonVaultCrypto — מחלקת הצפנה עצמאית עבור אתר "מגילת המבוך"
 * מבוססת על Web Crypto API של הדפדפן:
 * - גיבוב סיסמה: PBKDF2 עם SHA-256 (100,000 איטרציות) ו-Salt אקראי
 * - הצפנת נתונים נכנסים: AES-GCM 256-bit עם IV אקראי לכל רשומה
 *
 * שימוש ב-GitHub / Render:
 * העלה קובץ זה ליד index.html והוסף בתוך <head> או לפני סקריפט האפליקציה:
 * <script src="vault_crypto.js"></script>
 */
class DungeonVaultCrypto {
  constructor(options = {}) {
    this.encoder = new TextEncoder();
    this.decoder = new TextDecoder();
    this.iterations = options.iterations || 100000;
    this.storageKey = options.storageKey || 'dnd_vault_auth_v1';
    this.inboxKey = options.inboxKey || 'dnd_encrypted_inbox_v1';
    this.activeKey = null;
    this.saltHex = null;
    this.userEmail = null;
  }

  toBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  fromBase64(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  toHex(bytes) {
    return Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  fromHex(hex) {
    const matches = hex.match(/.{1,2}/g) || [];
    return new Uint8Array(matches.map((byte) => parseInt(byte, 16)));
  }

  generateSalt(length = 16) {
    return window.crypto.getRandomValues(new Uint8Array(length));
  }

  async deriveKey(password, saltBytes) {
    const baseKey = await window.crypto.subtle.importKey(
      'raw',
      this.encoder.encode(password),
      { name: 'PBKDF2' },
      false,
      ['deriveKey', 'deriveBits']
    );
    return window.crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations: this.iterations,
        hash: 'SHA-256'
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async hashPassword(password, saltBytes) {
    const baseKey = await window.crypto.subtle.importKey(
      'raw',
      this.encoder.encode(password),
      { name: 'PBKDF2' },
      false,
      ['deriveBits']
    );
    const bits = await window.crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations: this.iterations,
        hash: 'SHA-256'
      },
      baseKey,
      256
    );
    return this.toBase64(bits);
  }

  async unlockOrCreate(email, password) {
    const saltBytes = this.generateSalt();
    this.saltHex = this.toHex(saltBytes);
    this.userEmail = email;
    const passwordHash = await this.hashPassword(password, saltBytes);
    this.activeKey = await this.deriveKey(password, saltBytes);

    const record = {
      email,
      salt: this.saltHex,
      passwordHash,
      algo: `PBKDF2-SHA256-${this.iterations}`,
      createdAt: new Date().toISOString()
    };

    try {
      localStorage.setItem(this.storageKey, JSON.stringify(record));
    } catch (e) {
      // ignore storage quota / privacy mode errors
    }

    return record;
  }

  async encryptData(data) {
    if (!this.activeKey) {
      throw new Error('Vault is locked. Sign in and set a password first.');
    }
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const plaintext = typeof data === 'string' ? data : JSON.stringify(data);
    const encrypted = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      this.activeKey,
      this.encoder.encode(plaintext)
    );
    return {
      alg: 'AES-GCM-256',
      iv: this.toBase64(iv),
      ciphertext: this.toBase64(encrypted)
    };
  }

  async decryptData(payload) {
    if (!this.activeKey) {
      throw new Error('Vault is locked. Sign in and set a password first.');
    }
    const iv = new Uint8Array(this.fromBase64(payload.iv));
    const cipherBuf = this.fromBase64(payload.ciphertext);
    const decrypted = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      this.activeKey,
      cipherBuf
    );
    return this.decoder.decode(decrypted);
  }

  async storeEncryptedIncoming(entry) {
    const encrypted = await this.encryptData(entry);
    try {
      const existing = JSON.parse(localStorage.getItem(this.inboxKey) || '[]');
      existing.push(encrypted);
      localStorage.setItem(this.inboxKey, JSON.stringify(existing.slice(-50)));
    } catch (e) {
      // ignore storage errors
    }
    return encrypted;
  }

  lock() {
    this.activeKey = null;
    this.userEmail = null;
  }

  isUnlocked() {
    return !!this.activeKey;
  }
}

if (typeof window !== 'undefined') {
  window.DungeonVaultCrypto = DungeonVaultCrypto;
}
