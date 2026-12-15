#pragma once
#include <QByteArray>
#include <QList>
#include <QString>

#include <functional>

// An extra OpenPGP layer around chosen SSH private keys, done by GnuPG (gpg,
// Gpg4win / Kleopatra on Windows). The PGP secret key never enters ShellWarden:
// it stays in GnuPG (its own passphrase) or on a YubiKey / smart card (PIN and
// touch), and gpg-agent asks for it in its own window (pinentry). So someone
// with the vault and the master password still cannot use such a key.
//
// Everything goes through stdin/stdout of gpg: no temporary files, nothing on
// the command line but options and a fingerprint, no network.
namespace pgp {

struct KeyInfo
{
    QString fingerprint;   // primary key, 40 (v4) or 64 (v5) hex characters
    QString keyId;         // last 16 characters
    QString userId;        // first user ID, e.g. "Name <mail>"
    QString algorithm;     // "ed25519", "rsa4096", …
    qint64 created = 0;    // seconds since 1970
    qint64 expires = 0;    // 0 = never
    bool canEncrypt = false;   // has a valid encryption (sub)key
    bool hasSecret = false;    // the secret part is here (or on a card known here)
    QString cardSerial;        // the secret encryption key is on this smart card / YubiKey
};

// gpg found on this computer: Gpg4win / GnuPG install folders first (Windows),
// then PATH. Empty when there is none.
QString gpgProgram();
// For tests and the Settings page; "" = find it again.
void setGpgProgram(const QString &path);
// "gpg (GnuPG) 2.4.4" or "" (and *error) when it cannot run.
QString gpgVersion(QString *error = nullptr);

// Keys in the GnuPG keyring that can encrypt (expired, revoked and disabled
// keys are left out).
QList<KeyInfo> listKeys(QString *error);

// Encrypts to that key (ASCII armor). Needs only the public key: no pinentry.
bool encrypt(const QByteArray &plain, const QString &fingerprint, QByteArray *armored, QString *error);

// Decrypts. gpg-agent asks for the PGP passphrase / card PIN in its own
// window, so this can take as long as the user needs (timeoutMs). Blocks: call
// it from a worker thread. cancelled() is checked a few times a second.
bool decrypt(const QByteArray &armored, QByteArray *plain, QString *error,
             const std::function<bool()> &cancelled = {}, int timeoutMs = 3 * 60 * 1000);

// "-----BEGIN PGP MESSAGE-----" at the start.
bool isMessage(const QByteArray &text);

// What a gpg run reported on --status-fd, as a message for people (tests).
QString describeFailure(const QByteArray &status, const QByteArray &stderrText);

} // namespace pgp
