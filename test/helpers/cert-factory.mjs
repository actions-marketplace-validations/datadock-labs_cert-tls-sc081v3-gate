import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLen(buf.length), buf]);
}

function derSeq(...items) {
  return derTag(0x30, items);
}

function derSet(...items) {
  return derTag(0x31, items);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i += 1) {
    let v = parts[i];
    if (v === 0) {
      out.push(0);
      continue;
    }
    const enc = [];
    while (v > 0) {
      enc.unshift(v & 0x7f);
      v >>>= 7;
    }
    for (let j = 0; j < enc.length - 1; j += 1) enc[j] |= 0x80;
    out.push(...enc);
  }
  return derTag(0x06, Buffer.from(out));
}

function derInteger(buf) {
  let b = Buffer.isBuffer(buf) ? buf : Buffer.from([buf]);
  let start = 0;
  while (start < b.length - 1 && b[start] === 0) start += 1;
  b = b.subarray(start);
  if (b.length === 0) b = Buffer.from([0]);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return derTag(0x02, b);
}

function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0]), buf]));
}

function derOctetString(buf) {
  return derTag(0x04, buf);
}

function derUtf8String(str) {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derNull() {
  return Buffer.from([0x05, 0x00]);
}

function derTime(date) {
  const y = date.getUTCFullYear();
  const pad = (n) => String(n).padStart(2, '0');
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  if (y >= 1950 && y <= 2049) {
    return derTag(0x17, Buffer.from(`${String(y).slice(-2)}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
  }
  return derTag(0x18, Buffer.from(`${y}${mm}${dd}${hh}${mi}${ss}Z`, 'ascii'));
}

function derName(cn) {
  return derSeq(derSet(derSeq(derOid('2.5.4.3'), derUtf8String(cn))));
}

function derSanExtension(dnsNames) {
  const names = dnsNames.map((name) => derTag(0x82, Buffer.from(name, 'ascii')));
  return derSeq(derOid('2.5.29.17'), derOctetString(derSeq(...names)));
}

function algIdFor(keyType, sigAlg) {
  if (keyType.startsWith('rsa')) {
    if (sigAlg === 'sha1') return { oid: '1.2.840.113549.1.1.5', hash: 'sha1', needsNull: true };
    if (sigAlg === 'md5') return { oid: '1.2.840.113549.1.1.4', hash: 'md5', needsNull: true };
    return { oid: '1.2.840.113549.1.1.11', hash: 'sha256', needsNull: true };
  }
  if (sigAlg === 'sha1') return { oid: '1.2.840.10045.4.1', hash: 'sha1', needsNull: false };
  return { oid: '1.2.840.10045.4.3.2', hash: 'sha256', needsNull: false };
}

const cachedKeys = new Map();
function getCachedKeyPair(keyType) {
  if (!cachedKeys.has(keyType)) {
    if (keyType === 'rsa-1024') {
      cachedKeys.set(keyType, crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }));
    } else if (keyType === 'rsa-2048') {
      cachedKeys.set(keyType, crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }));
    } else if (keyType === 'ec-p224') {
      cachedKeys.set(keyType, crypto.generateKeyPairSync('ec', { namedCurve: 'secp224r1' }));
    } else {
      cachedKeys.set(keyType, crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }));
    }
  }
  return cachedKeys.get(keyType);
}

export function createTestCertificate({
  keyType = 'ec-p256',
  sigAlg = 'sha256',
  subjectCn = 'app.example.com',
  issuerCn = 'DataDock Test CA',
  notBefore = new Date('2026-12-01T00:00:00Z'),
  notAfter = new Date('2027-01-15T00:00:00Z'),
  sanDns = ['app.example.com'],
  serial = 1,
} = {}) {
  const { publicKey, privateKey } = getCachedKeyPair(keyType);
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const alg = algIdFor(keyType, sigAlg);
  const sigAlgSeq = alg.needsNull
    ? derSeq(derOid(alg.oid), derNull())
    : derSeq(derOid(alg.oid));

  const serialBuf = Buffer.alloc(4);
  serialBuf.writeUInt32BE(serial >>> 0, 0);
  const tbsItems = [
    derTag(0xa0, derInteger(2)),
    derInteger(serialBuf),
    sigAlgSeq,
    derName(issuerCn),
    derSeq(derTime(notBefore), derTime(notAfter)),
    derName(subjectCn),
    spkiDer,
  ];

  if (Array.isArray(sanDns) && sanDns.length > 0) {
    tbsItems.push(derTag(0xa3, derSeq(derSanExtension(sanDns))));
  }

  const tbsCert = derSeq(...tbsItems);
  const signature = crypto.sign(alg.hash, tbsCert, privateKey);
  const certDer = derSeq(tbsCert, sigAlgSeq, derBitString(signature));

  const b64 = certDer.toString('base64').match(/.{1,64}/g).join('\n');
  const begin = '-----' + 'BEGIN CERTIFICATE-----';
  const end = '-----' + 'END CERTIFICATE-----';
  const pem = `${begin}\n${b64}\n${end}\n`;

  return { pem, der: certDer, x509: new crypto.X509Certificate(pem) };
}

export function syntheticPrivateKeyText(label = 'PRIVATE', body = 'MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wFAKEKEYBODY==') {
  const begin = '-----' + 'BEGIN ' + `${label}` + ' KEY-----';
  const end = '-----' + 'END ' + `${label}` + ' KEY-----';
  return `${begin}\n${body}\n${end}\n`;
}

export function makeTempDir(prefix = 'datadock-tls-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function writeFiles(rootDir, files) {
  for (const [relPath, content] of Object.entries(files)) {
    const abs = path.join(rootDir, relPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    if (Buffer.isBuffer(content)) {
      fs.writeFileSync(abs, content);
    } else {
      fs.writeFileSync(abs, content, 'utf8');
    }
  }
}
