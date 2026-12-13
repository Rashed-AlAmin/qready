const crypto = require('crypto');
// const h = crypto.createHash('md5');
/* crypto.generateKeyPairSync('rsa', {}) */
const url = 'https://example.com/path';
const h = crypto.createHash('sha256').update(url).digest('hex');
const c = crypto.createCipheriv('aes-256-gcm', Buffer.alloc(32), Buffer.alloc(12));
const universal = 'parsable persist';
