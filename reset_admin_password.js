
'use strict';

const db = require('./server/db');
const { hashPassword, readInput } =
    require('./server/utils/security');

async function main() {
    const admin = db.prepare(
        'SELECT admin_id FROM admins WHERE username = ?'
    ).get('admin');

    if (!admin) {
        throw new Error('Admin account not found.');
    }

    const password = await readInput(
        'Enter new admin password (minimum 12 characters): ',
        true
    );

    const confirm = await readInput(
        'Confirm new password: ',
        true
    );

    if (password.length < 12 || password.length > 200) {
        throw new Error('Password must be 12-200 characters.');
    }

    if (password !== confirm) {
        throw new Error('Passwords do not match.');
    }

    db.prepare(
        'UPDATE admins SET password_hash = ? WHERE username = ?'
    ).run(hashPassword(password), 'admin');

    console.log('\nAdmin password reset successfully!');
}

main()
    .catch(error => {
        console.error('\nReset failed:', error.message);
        process.exitCode = 1;
    })
    .finally(() => db.close());
