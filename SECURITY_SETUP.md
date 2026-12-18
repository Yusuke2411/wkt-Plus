# Security configuration

The browser-side shared password and unsigned login cookie have been removed.

Set deployment environment variables:
- \`WKT_PASSWORD_HASH\`: output from \`node scripts/hash-password.js\` (password length 14–1024).
- \`WKT_SESSION_SECRET\`: random secret of at least 32 bytes; generate with \`openssl rand -hex 32\`.

Generate a password hash without putting the password in shell history:

\`\`\`sh
read -s -p "New password: " WKT_PASS
printf '\\n'
printf '%s' "$WKT_PASS" | node scripts/hash-password.js
unset WKT_PASS
\`\`\`

Copy the printed hash to deployment environment as \`WKT_PASSWORD_HASH\`. Never commit either secret.
Sessions use signed HttpOnly SameSite=Lax cookies and expire after eight hours. Guest login is removed.

The HTML fetch tool resolves hostnames, rejects private/reserved IP addresses, pins the chosen public IP, disables redirects, limits response size, and applies a sandbox Content Security Policy to fetched HTML.
