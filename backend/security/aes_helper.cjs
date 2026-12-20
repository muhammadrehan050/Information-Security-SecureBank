'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');

try {
    const input = JSON.parse(
        fs.readFileSync(0, 'utf8')
    );

    const key = Buffer.from(input.key, 'hex');
    const context = Buffer.from(input.context, 'utf8');

    if (key.length !== 32) {
        throw new Error('Invalid AES key');
    }

    if (input.action === 'encrypt') {
        const iv = crypto.randomBytes(12);

        const cipher = crypto.createCipheriv(
            'aes-256-gcm', key, iv
        );

        cipher.setAAD(context);

        const encrypted = Buffer.concat([
            cipher.update(
                JSON.stringify(input.value), 'utf8'
            ),
            cipher.final()
        ]);

        const result = [
            iv.toString('hex'),
            encrypted.toString('hex'),
            cipher.getAuthTag().toString('hex')
        ].join(':');

        process.stdout.write(JSON.stringify({
            success: true,
            result
        }));

    } else if (input.action === 'decrypt') {
        const [iv, ciphertext, tag] =
            input.value.split(':');

        const decipher = crypto.createDecipheriv(
            'aes-256-gcm',
            key,
            Buffer.from(iv, 'hex')
        );

        decipher.setAAD(context);
        decipher.setAuthTag(Buffer.from(tag, 'hex'));

        const decrypted = Buffer.concat([
            decipher.update(
                Buffer.from(ciphertext, 'hex')
            ),
            decipher.final()
        ]);

        process.stdout.write(JSON.stringify({
            success: true,
            result: JSON.parse(decrypted.toString('utf8'))
        }));

    } else {
        throw new Error('Invalid operation');
    }

} catch {
    process.stdout.write(JSON.stringify({
        success: false,
        error: 'Cryptographic operation failed'
    }));

    process.exitCode = 1;
}
