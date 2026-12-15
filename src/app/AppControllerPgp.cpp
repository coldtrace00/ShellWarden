// Part of AppController: the extra PGP layer for chosen keys (GnuPG), and the
// key operations that have to wait for GnuPG in the background.
#include "AppController.h"
#include "AppControllerPrivate.h"
#include "core/ActivityLog.h"
#include "core/BackgroundThreads.h"
#include "core/KeyTools.h"
#include "core/Pgp.h"
#include "core/Protected.h"
#include "core/SecureBytes.h"

#include <QDateTime>
#include <QJsonArray>
#include <QMetaObject>

#include <sodium.h>

namespace {
const QString kPgpFingerprint = QStringLiteral("pgpFingerprint");
const QString kPgpUser = QStringLiteral("pgpUser");

bool looksLikePrivateKey(const QByteArray &text)
{
    const QByteArray t = text.trimmed();
    return t.startsWith("-----BEGIN") && t.contains("PRIVATE KEY-----");
}
} // namespace

QVariantMap AppController::pgpInfo() const
{
    QString err;
    const QString version = pgp::gpgVersion(&err);
    return {
        {QStringLiteral("available"), !version.isEmpty()},
        {QStringLiteral("program"), pgp::gpgProgram()},
        {QStringLiteral("version"), version},
        {QStringLiteral("error"), err},
    };
}

QVariantMap AppController::pgpKeys() const
{
    QString err;
    const QList<pgp::KeyInfo> keys = pgp::listKeys(&err);
    QVariantList list;
    for (const pgp::KeyInfo &k : keys) {
        list << QVariantMap{
            {QStringLiteral("fingerprint"), k.fingerprint},
            {QStringLiteral("keyId"), k.keyId},
            {QStringLiteral("userId"), k.userId},
            {QStringLiteral("algorithm"), k.algorithm},
            {QStringLiteral("created"), k.created},
            {QStringLiteral("expires"), k.expires},
            {QStringLiteral("hasSecret"), k.hasSecret},
            {QStringLiteral("card"), k.cardSerial},
        };
    }
    return {{QStringLiteral("keys"), list}, {QStringLiteral("error"), err}};
}

QString AppController::openKeyFields(const QJsonObject &k, const QString &master, QByteArray *keyText, QString *savedPass) const
{
    QString text = k.value(QStringLiteral("privateKey")).toString();
    QString pass = k.value(QStringLiteral("passphrase")).toString();
    if (isSealed(k)) {
        auto *sk = static_cast<unsigned char *>(sodium_malloc(protect::kSecretLen));
        if (!sk)
            return tr("Not enough secure memory.");
        bool ok = deriveProtectSecret(master, sk);
        const QJsonObject sealed = k.value(QStringLiteral("sealed")).toObject();
        for (const QString &f : {QStringLiteral("privateKey"), QStringLiteral("passphrase")}) {
            if (!ok || !sealed.contains(f))
                continue;
            QByteArray plain;
            ok = protect::open(sealed.value(f).toString().toLatin1(), protectPublicKey(), sk, &plain);
            (f == QLatin1String("privateKey") ? text : pass) = QString::fromUtf8(plain);
            secure::wipe(plain);
        }
        sodium_free(sk);
        if (!ok) {
            secure::wipe(text);
            secure::wipe(pass);
            return tr("Wrong master password.");
        }
    }
    *keyText = text.toUtf8();
    secure::wipe(text);
    if (savedPass)
        *savedPass = pass;
    secure::wipe(pass);
    return {};
}

QString AppController::keySnapshot(const QJsonObject &k)
{
    return k.value(QStringLiteral("privateKey")).toString() + QLatin1Char('|')
           + k.value(QStringLiteral("sealed")).toObject().value(QStringLiteral("privateKey")).toString();
}

QString AppController::replaceKeyText(const QString &id, const QString &snapshot, const QByteArray &text,
                                      const std::function<void(QJsonObject &)> &edit)
{
    QJsonArray keys = section(kKeys);
    for (int i = 0; i < keys.size(); ++i) {
        QJsonObject o = keys.at(i).toObject();
        if (o.value(QStringLiteral("id")).toString() != id)
            continue;
        if (keySnapshot(o) != snapshot)
            return tr("The key was changed meanwhile; nothing was saved. Try again.");
        const bool isProtected = isSealed(o, QStringLiteral("privateKey"));
        o.insert(QStringLiteral("privateKey"), QString::fromUtf8(text));
        QJsonObject sealed = o.value(QStringLiteral("sealed")).toObject();
        sealed.remove(QStringLiteral("privateKey"));
        o.insert(QStringLiteral("sealed"), sealed);
        if (edit)
            edit(o);
        sealed = o.value(QStringLiteral("sealed")).toObject();
        if (sealed.isEmpty())
            o.remove(QStringLiteral("sealed"));
        if (isProtected && !sealObject(o, {QStringLiteral("privateKey"), QStringLiteral("passphrase")}))
            return tr("Could not protect the key with the master password; nothing was changed.");
        const QJsonArray before = section(kKeys);
        keys.replace(i, o);
        setSection(kKeys, keys);
        if (!persist()) {
            setSection(kKeys, before);
            return tr("Could not save the vault.");
        }
        return {};
    }
    return tr("Key not found.");
}

void AppController::runKeyJob(const QString &op, const QString &id, QByteArray input,
                              KeyWork work, std::function<QString(QByteArray &)> finish)
{
    m_keyJobRunning = true;
    auto cancel = std::make_shared<std::atomic<bool>>(false);
    m_keyJobCancel = cancel;
    emit keyJobChanged();
    auto data = std::make_shared<QByteArray>(std::move(input));
    secure::wipe(input);
    const bool started = bgthreads::start([this, data, cancel, work, finish, op, id] {
        const std::function<bool()> cancelled = [cancel] { return cancel->load() || bgthreads::stopping(); };
        const QString err = work(*data, cancelled);
        QMetaObject::invokeMethod(this, [this, data, err, finish, op, id] {
            QString e = err;
            if (e.isEmpty())
                e = finish(*data);
            secure::wipe(*data);
            m_keyJobRunning = false;
            m_keyJobCancel.reset();
            emit keyJobChanged();
            emit keyJobDone(op, id, e);
        }, Qt::QueuedConnection);
    });
    if (!started) {
        secure::wipe(*data);
        m_keyJobRunning = false;
        m_keyJobCancel.reset();
        emit keyJobChanged();
        emit keyJobDone(op, id, tr("The program is closing."));
    }
}

void AppController::cancelKeyJob()
{
    if (m_keyJobCancel)
        m_keyJobCancel->store(true);
}

QString AppController::pgpProtectKey(const QString &id, const QString &fingerprint, const QString &masterPassword)
{
    if (m_keyJobRunning)
        return tr("Another key operation is still running.");
    const QJsonObject k = findIn(kKeys, id);
    if (k.isEmpty())
        return tr("Key not found.");
    if (k.value(QStringLiteral("privateKey")).toString().isEmpty() && !isSealed(k, QStringLiteral("privateKey")))
        return tr("Only the public key of \"%1\" is stored, so there is no private key to protect.")
            .arg(k.value(QStringLiteral("name")).toString());
    if (!k.value(kPgpFingerprint).toString().isEmpty())
        return tr("This key is already encrypted with PGP. Remove that layer first to choose another PGP key.");
    QString userId;
    QString listErr;
    bool found = false;
    for (const pgp::KeyInfo &pk : pgp::listKeys(&listErr)) {
        if (pk.fingerprint.compare(fingerprint, Qt::CaseInsensitive) == 0) {
            userId = pk.userId;
            found = true;
            if (!pk.hasSecret)
                return tr("Only the public part of this PGP key is on this computer: ShellWarden could encrypt to it, "
                          "but you could not decrypt it here. Choose a key whose secret part is in GnuPG or on your YubiKey.");
        }
    }
    if (!found)
        return listErr.isEmpty() ? tr("This PGP key is not in GnuPG (or cannot encrypt).") : listErr;

    QByteArray text;
    const QString err = openKeyFields(k, masterPassword, &text, nullptr);
    if (!err.isEmpty())
        return err;
    if (pgp::isMessage(text) || !looksLikePrivateKey(text)) {
        secure::wipe(text);
        return tr("The stored private key is not in a format that can be encrypted.");
    }
    const QString snap = keySnapshot(k);
    const QString name = k.value(QStringLiteral("name")).toString();
    const QString fpr = fingerprint.toUpper();
    runKeyJob(QStringLiteral("pgp-add"), id, text,
        [fpr](QByteArray &io, const std::function<bool()> &cancelled) -> QString {
            QByteArray armored;
            QString e;
            if (!pgp::encrypt(io, fpr, &armored, &e))
                return e;
            // decrypt it once, now: the key is only replaced when this works
            QByteArray back;
            if (!pgp::decrypt(armored, &back, &e, cancelled))
                return tr("The test decryption did not work, so the key was left as it was: %1").arg(e);
            const bool same = back == io;
            secure::wipe(back);
            if (!same)
                return tr("The test decryption returned something else; the key was left as it was.");
            secure::wipe(io);
            io = armored;
            return {};
        },
        [this, id, snap, fpr, userId, name](QByteArray &armored) -> QString {
            const QString e = replaceKeyText(id, snap, armored, [&](QJsonObject &o) {
                o.insert(kPgpFingerprint, fpr);
                o.insert(kPgpUser, userId);
            });
            if (e.isEmpty())
                logEvent(ActivityLog::Security, QStringLiteral("key"), tr("Key encrypted with PGP"),
                         tr("PGP key %1 (%2)").arg(userId, fpr.right(16)), name);
            return e;
        });
    return {};
}

QString AppController::pgpUnprotectKey(const QString &id, const QString &masterPassword)
{
    if (m_keyJobRunning)
        return tr("Another key operation is still running.");
    const QJsonObject k = findIn(kKeys, id);
    if (k.isEmpty())
        return tr("Key not found.");
    QByteArray text;
    const QString err = openKeyFields(k, masterPassword, &text, nullptr);
    if (!err.isEmpty())
        return err;
    if (!pgp::isMessage(text)) {
        secure::wipe(text);
        return tr("This key is not encrypted with PGP.");
    }
    const QString snap = keySnapshot(k);
    const QString name = k.value(QStringLiteral("name")).toString();
    runKeyJob(QStringLiteral("pgp-remove"), id, text,
        [](QByteArray &io, const std::function<bool()> &cancelled) -> QString {
            QByteArray plain;
            QString e;
            if (!pgp::decrypt(io, &plain, &e, cancelled))
                return e;
            if (!looksLikePrivateKey(plain)) {
                secure::wipe(plain);
                return tr("PGP: the decrypted text is not a private key.");
            }
            secure::wipe(io);
            io = plain;
            secure::wipe(plain);
            return {};
        },
        [this, id, snap, name](QByteArray &plain) -> QString {
            const QString e = replaceKeyText(id, snap, plain, [](QJsonObject &o) {
                o.remove(kPgpFingerprint);
                o.remove(kPgpUser);
            });
            if (e.isEmpty())
                logEvent(ActivityLog::Security, QStringLiteral("key"), tr("PGP layer removed from the key"), {}, name);
            return e;
        });
    return {};
}

QString AppController::finishPassphraseChange(const QString &id, const QString &snapshot, QByteArray &plainKey,
                                              QString oldPass, const QString &newPassphrase, bool saveNew,
                                              bool wasEncrypted, const QString &pgpFingerprint)
{
    QByteArray newText;
    QString err;
    const bool hadOld = !oldPass.isEmpty();
    const auto rc = keytools::changePassphrase(plainKey, oldPass, newPassphrase, &newText, &err);
    secure::wipe(oldPass);
    if (rc != keytools::PassphraseChange::Ok)
        return (rc == keytools::PassphraseChange::WrongPassphrase && !hadOld)
                   ? tr("Enter the current passphrase of the key.") : err;
    secure::ByteGuard newGuard(newText);
    QByteArray stored = newText;
    secure::ByteGuard storedGuard(stored);
    if (!pgpFingerprint.isEmpty()) {   // the PGP layer stays: encrypt the new text to the same PGP key
        QByteArray armored;
        if (!pgp::encrypt(newText, pgpFingerprint, &armored, &err))
            return tr("PGP: %1 Nothing was changed.").arg(err);
        secure::wipe(stored);
        stored = armored;
    }
    const bool nowEncrypted = !newPassphrase.isEmpty();
    const QJsonObject k = findIn(kKeys, id);
    err = replaceKeyText(id, snapshot, stored, [&](QJsonObject &o) {
        o.insert(QStringLiteral("encrypted"), nowEncrypted);
        o.insert(QStringLiteral("passphrase"), (nowEncrypted && saveNew) ? newPassphrase : QString());
        QJsonObject sealed = o.value(QStringLiteral("sealed")).toObject();
        sealed.remove(QStringLiteral("passphrase"));
        o.insert(QStringLiteral("sealed"), sealed);
    });
    if (!err.isEmpty())
        return err;
    const QString what = !nowEncrypted ? tr("Key passphrase removed")
                         : wasEncrypted ? tr("Key passphrase changed") : tr("Key passphrase added");
    logEvent(ActivityLog::Security, QStringLiteral("key"), what, k.value(QStringLiteral("fingerprint")).toString(),
             k.value(QStringLiteral("name")).toString());
    return {};
}
