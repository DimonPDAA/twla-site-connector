# Releasing Site Connector

The release layout and WordPress update hooks follow Flow ALTCHA at commit 4e2e125a9048a28ec8265f0afe7b1e7b60dd121e (GPL-2.0-or-later). Its storage credentials and updater implementation are not bundled. This implementation uses a static HTTPS origin.

1. Change the plugin version and requirements, review the allowlist and run the tests. Use a clean checkout and check the diff for private data. The preview builder never signs.
2. Keep the signing seed outside Git, the web server and CI. Run tools/sign-release.ps1 vX.Y.Z on the signing workstation using PowerShell 7. The local key is protected by Windows DPAPI CurrentUser. For a separate trusted signer feed a base64 32-byte seed over stdin to php tools/build-release.php vX.Y.Z. Do not put keys in arguments, environment logs or artifacts. Archive a protected recovery copy separately before changing Windows profiles.
3. Verify dist/X.Y.Z with php tools/verify-release.php dist/X.Y.Z. Install the final ZIP on an isolated site. Test the update from an earlier header version, a changed signature and a corrupted archive. Publish only the matching commit and tag. CI validates the source and produces an unsigned preview for review. Deployment and signing are manual.
4. Upload site-connector.zip to the immutable site-connector/X.Y.Z/ object first. Never overwrite an existing version. Verify HTTPS status and SHA-256 then replace site-connector/latest.json atomically with Cache-Control no-store. Keep all prior versions. Verify the public bytes match the signed release.
5. To pause distribution remove the manifest from public serving or restore the previous signed manifest. A fresh manifest is required before download. Existing installations reject downgrades. For recovery verify a known earlier ZIP independently, back up the plugin folder, and replace just that folder via the hosting file manager. Do not restore a site database for a plugin rollback.
6. Rotate by publishing a transition version signed by the old key containing the new public key, and plan an independently verified manual upgrade for sites missing that transition. If the old key is compromised, stop distribution and reinstall from independently verified media.

The signed payload is compact UTF-8 JSON with unescaped slashes. Fields in order are slug, version, url, requires, requires_php and sha256. Each value is a string. The signature is detached Ed25519 encoded as standard base64.

## Disposable WordPress smoke test

Use an isolated WordPress container at /var/www/html with a fresh MariaDB database and no external network. Mount the checkout read-only at /preview. For example, inside the disposable container run:

    DISPOSABLE_WORDPRESS_TEST=yes php /preview/tests/wordpress-install.php /preview/dist/0.9.3

For the optional Wordfence integration test, verify official Wordfence ZIPs against WordPress.org checksums and place them at dist/wordfence.X.Y.Z.zip. In separate fresh isolated containers run the same install command with --wordfence 9.2.0 and --wordfence 9.2.1, then run tests/wordpress-wordfence.php twice, first without arguments and then with --required. Keep DISPOSABLE_WORDPRESS_TEST=yes for both. The test enables mandatory administrator 2FA in this temporary database only.

This installs WordPress in the empty database, activates the signed ZIP and scans the installation. It then simulates a previous version header and intercepts HTTP responses to test the real WordPress plugin upgrader. Never point this test at a live installation.
