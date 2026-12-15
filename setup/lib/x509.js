// Self-signed X.509 v3 certificates built with Node's own crypto: no OpenSSL needed (Windows-friendly).
// RSA 2048 key, SHA-256 signature, basicConstraints CA:false, keyUsage digitalSignature (+ optional DNS SAN).
// Used only for test certificates: client-assertion keys, the automation app, the mock IdPs.
import { createHash, generateKeyPairSync, randomBytes, sign, X509Certificate } from 'node:crypto';

const len = (n) => {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};
const seq = (...p) => tlv(0x30, ...p);
const set = (...p) => tlv(0x31, ...p);
const oid = (s) => {
  const [a, b, ...rest] = s.split('.').map(Number);
  const out = [40 * a + b];
  for (const n of rest) {
    const chunk = [n & 0x7f];
    for (let v = n >> 7; v > 0; v >>= 7) chunk.unshift((v & 0x7f) | 0x80);
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
};
const int = (buf) => tlv(0x02, buf[0] & 0x80 ? Buffer.concat([Buffer.from([0]), buf]) : buf);
const utf8 = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
const time = (d) => {
  const p = (n) => String(n).padStart(2, '0');
  const y = d.getUTCFullYear();
  const body = `${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return y < 2050 ? tlv(0x17, Buffer.from(String(y).slice(2) + body)) : tlv(0x18, Buffer.from(y + body));
};
const name = (cn) => seq(set(seq(oid('2.5.4.3'), utf8(cn))));
const sha256WithRSA = seq(oid('1.2.840.113549.1.1.11'), Buffer.from([0x05, 0x00]));

export function selfSignedCert(cn, { days = 90, dnsNames = [], usage = 'sign' } = {}) {
  if (!cn || cn.length > 64) throw new Error('Certificate CN must be 1-64 characters');
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const serial = randomBytes(16);
  serial[0] &= 0x7f;
  const now = new Date(Date.now() - 5 * 60_000); // tolerate small clock differences
  const end = new Date(now.getTime() + days * 864e5);
  const exts = [
    seq(oid('2.5.29.19'), tlv(0x04, seq())), // basicConstraints: CA false
    // keyUsage (critical): digitalSignature for signing certs; keyEncipherment + dataEncipherment for encryption certs
    seq(oid('2.5.29.15'), tlv(0x01, Buffer.from([0xff])), tlv(0x04, tlv(0x03, Buffer.from(usage === 'encrypt' ? [0x04, 0x30] : [0x07, 0x80])))),
  ];
  if (dnsNames.length) exts.push(seq(oid('2.5.29.17'), tlv(0x04, seq(...dnsNames.map((d) => tlv(0x82, Buffer.from(d)))))));
  const tbs = seq(
    tlv(0xa0, int(Buffer.from([2]))), // v3
    int(serial),
    sha256WithRSA,
    name(cn),
    seq(time(now), time(end)),
    name(cn),
    publicKey.export({ type: 'spki', format: 'der' }),
    tlv(0xa3, seq(...exts)),
  );
  const signature = sign('sha256', tbs, privateKey);
  const der = seq(tbs, sha256WithRSA, tlv(0x03, Buffer.concat([Buffer.from([0]), signature])));
  const x509 = new X509Certificate(der); // parses, so the encoding is valid
  if (!x509.verify(publicKey)) throw new Error('self-signed certificate failed its own signature check');
  return {
    keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    certPem: x509.toString(),
    certDerB64: der.toString('base64'),
    thumbprint: createHash('sha1').update(der).digest('hex').toUpperCase(),
    notAfter: end.toISOString(),
  };
}
