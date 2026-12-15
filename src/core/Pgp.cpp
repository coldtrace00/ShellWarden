#include "core/Pgp.h"
#include "core/SafeText.h"
#include "core/SecureBytes.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QHash>
#include <QMutex>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>

namespace pgp {
namespace {

QString tr(const char *s, const char *c = nullptr, int n = -1) { return QCoreApplication::translate("Pgp", s, c, n); }

QMutex g_mutex;
QString g_program;
bool g_programSet = false;

QString findGpg()
{
#ifdef _WIN32
    // Gpg4win / GnuPG for Windows first: the gpg that Kleopatra and its
    // gpg-agent (and so the YubiKey) use. Git for Windows also ships a gpg
    // with a keyring of its own, which is rarely the one the user means.
    QStringList dirs;
    for (const char *var : {"ProgramFiles(x86)", "ProgramFiles", "ProgramW6432"}) {
        const QString base = qEnvironmentVariable(var);
        if (!base.isEmpty())
            dirs << base + QStringLiteral("/GnuPG/bin") << base + QStringLiteral("/Gpg4win/bin");
    }
    for (const QString &d : std::as_const(dirs)) {
        const QString exe = QDir::cleanPath(d + QStringLiteral("/gpg.exe"));
        if (QFileInfo(exe).isExecutable())
            return QDir::toNativeSeparators(exe);
    }
#endif
    QString exe = QStandardPaths::findExecutable(QStringLiteral("gpg"));
    if (exe.isEmpty())
        exe = QStandardPaths::findExecutable(QStringLiteral("gpg2"));
    return exe;
}

struct Run
{
    int exitCode = -1;
    bool started = false;
    bool timedOut = false;
    bool cancelled = false;
    QByteArray out;
    QByteArray err;      // stderr, with the [GNUPG:] status lines (--status-fd 2)
};

Run runGpg(const QStringList &args, const QByteArray &input, int timeoutMs,
           const std::function<bool()> &cancelled = {})
{
    Run r;
    const QString program = gpgProgram();
    if (program.isEmpty())
        return r;
    QProcess p;
    p.setProgram(program);
    // --batch: gpg itself never prompts on a terminal; gpg-agent still asks for
    // a passphrase or PIN in its own window (pinentry).
    p.setArguments(QStringList{QStringLiteral("--batch"), QStringLiteral("--no-tty"),
                               QStringLiteral("--status-fd"), QStringLiteral("2")} + args);
    p.start(QIODevice::ReadWrite);
    if (!p.waitForStarted(10000))
        return r;
    r.started = true;
    if (!input.isEmpty())
        p.write(input);
    p.closeWriteChannel();
    QElapsedTimer t;
    t.start();
    while (!p.waitForFinished(250)) {
        if (p.state() == QProcess::NotRunning)
            break;
        if (cancelled && cancelled()) { r.cancelled = true; break; }
        if (t.elapsed() > timeoutMs) { r.timedOut = true; break; }
    }
    if (r.cancelled || r.timedOut) {
        p.kill();                      // gpg-agent closes its window when gpg is gone
        p.waitForFinished(3000);
        return r;
    }
    r.out = p.readAllStandardOutput();
    r.err = p.readAllStandardError();
    r.exitCode = p.exitStatus() == QProcess::NormalExit ? p.exitCode() : -1;
    return r;
}

QList<QByteArray> statusLines(const QByteArray &err)
{
    QList<QByteArray> out;
    for (const QByteArray &line : err.split('\n'))
        if (line.startsWith("[GNUPG:] "))
            out << line.mid(9).trimmed();
    return out;
}

bool hasStatus(const QList<QByteArray> &st, const char *keyword)
{
    for (const QByteArray &s : st)
        if (s == keyword || s.startsWith(QByteArray(keyword) + ' '))
            return true;
    return false;
}

QString notFound()
{
    return tr("GnuPG (gpg) was not found. Install Gpg4win (Windows) or gnupg (Linux) and restart ShellWarden.");
}

QString algoName(const QList<QByteArray> &f)
{
    const QByteArray curve = f.value(16);
    if (!curve.isEmpty())
        return QString::fromLatin1(curve);
    const int algo = f.value(3).toInt();
    const QString bits = QString::fromLatin1(f.value(2));
    if (algo == 1 || algo == 2 || algo == 3)
        return QStringLiteral("rsa") + bits;
    if (algo == 17)
        return QStringLiteral("dsa") + bits;
    return QStringLiteral("algo %1").arg(algo);
}

} // namespace

QString gpgProgram()
{
    QMutexLocker lock(&g_mutex);
    if (!g_programSet) {
        g_program = findGpg();
        g_programSet = true;
    }
    return g_program;
}

void setGpgProgram(const QString &path)
{
    QMutexLocker lock(&g_mutex);
    g_program = path.isEmpty() ? findGpg() : path;
    g_programSet = true;
}

QString gpgVersion(QString *error)
{
    if (gpgProgram().isEmpty()) {
        if (error) *error = notFound();
        return {};
    }
    const Run r = runGpg({QStringLiteral("--version")}, {}, 15000);
    if (!r.started || r.exitCode != 0) {
        if (error) *error = tr("GnuPG does not run: %1").arg(gpgProgram());
        return {};
    }
    return QString::fromUtf8(r.out.left(r.out.indexOf('\n'))).trimmed();
}

QList<KeyInfo> listKeys(QString *error)
{
    QList<KeyInfo> keys;
    if (gpgProgram().isEmpty()) {
        if (error) *error = notFound();
        return keys;
    }
    const QStringList common{QStringLiteral("--with-colons"), QStringLiteral("--fixed-list-mode")};
    const Run pub = runGpg(common + QStringList{QStringLiteral("--list-keys")}, {}, 20000);
    if (!pub.started || pub.exitCode != 0) {
        // an empty keyring is exit code 0 with no output; anything else is a problem
        if (error) *error = tr("GnuPG could not list its keys: %1").arg(safetext::snippet(pub.err));
        return keys;
    }
    const Run sec = runGpg(common + QStringList{QStringLiteral("--list-secret-keys")}, {}, 20000);

    // secret keys: primary fingerprint -> card serial ("" = in the keyring)
    QHash<QString, QString> secretOf;
    {
        QString primary;
        bool inPrimary = false, encSub = false;
        QString subSerial;
        for (const QByteArray &line : sec.out.split('\n')) {
            const QList<QByteArray> f = line.trimmed().split(':');
            const QByteArray type = f.value(0);
            if (type == "sec") { primary.clear(); inPrimary = true; encSub = false; }
            if (type == "sec" || type == "ssb") {
                const QByteArray serial = f.value(14);
                encSub = f.value(11).contains('e') && serial != "#";   // "#": only a stub, the secret is elsewhere
                subSerial = (serial == "+" || serial == "#") ? QString() : QString::fromLatin1(serial);
                continue;
            }
            if (type == "fpr") {
                const QString fpr = QString::fromLatin1(f.value(9));
                if (inPrimary) { primary = fpr; inPrimary = false; }
                if (encSub && !primary.isEmpty() && !secretOf.contains(primary))
                    secretOf.insert(primary, subSerial);
                encSub = false;
            }
        }
    }

    KeyInfo cur;
    bool inPrimary = false;
    auto flush = [&] {
        if (!cur.fingerprint.isEmpty() && cur.canEncrypt) {
            if (secretOf.contains(cur.fingerprint)) {
                cur.hasSecret = true;
                cur.cardSerial = secretOf.value(cur.fingerprint);
            }
            keys << cur;
        }
        cur = KeyInfo();
    };
    for (const QByteArray &line : pub.out.split('\n')) {
        const QList<QByteArray> f = line.trimmed().split(':');
        const QByteArray type = f.value(0);
        if (type == "pub") {
            flush();
            const QByteArray validity = f.value(1);
            const QByteArray caps = f.value(11);
            cur.canEncrypt = caps.contains('E') && !caps.contains('D')
                             && validity != "e" && validity != "r" && validity != "i" && validity != "d";
            cur.keyId = QString::fromLatin1(f.value(4));
            cur.created = f.value(5).toLongLong();
            cur.expires = f.value(6).toLongLong();
            cur.algorithm = algoName(f);
            inPrimary = true;
        } else if (type == "fpr" && inPrimary) {
            cur.fingerprint = QString::fromLatin1(f.value(9));
            inPrimary = false;
        } else if (type == "uid" && cur.userId.isEmpty() && f.value(1) != "r") {
            // user IDs come with \x3a style escapes for ':'
            QByteArray uid = f.value(9);
            uid.replace("\\x3a", ":");
            uid.replace("\\x5c", "\\");
            cur.userId = safetext::snippet(QString::fromUtf8(uid), 120);
        }
    }
    flush();
    return keys;
}

bool encrypt(const QByteArray &plain, const QString &fingerprint, QByteArray *armored, QString *error)
{
    static const QRegularExpression hex(QStringLiteral("^[0-9A-Fa-f]{16,64}$"));
    if (!hex.match(fingerprint).hasMatch()) {
        if (error) *error = tr("Not a PGP key fingerprint.");
        return false;
    }
    if (gpgProgram().isEmpty()) {
        if (error) *error = notFound();
        return false;
    }
    const Run r = runGpg({QStringLiteral("--yes"), QStringLiteral("--armor"),
                          QStringLiteral("--trust-model"), QStringLiteral("always"),   // the user picked this exact key
                          QStringLiteral("--auto-key-locate"), QStringLiteral("local"),
                          QStringLiteral("--no-encrypt-to"), QStringLiteral("--compress-algo"), QStringLiteral("none"),
                          QStringLiteral("--recipient"), fingerprint, QStringLiteral("--encrypt")},
                         plain, 30000);
    const QList<QByteArray> st = statusLines(r.err);
    if (!r.started) {
        if (error) *error = notFound();
        return false;
    }
    if (r.exitCode != 0 || !hasStatus(st, "END_ENCRYPTION") || !isMessage(r.out)) {
        if (error) {
            if (r.timedOut)
                *error = tr("GnuPG did not answer.");
            else if (hasStatus(st, "INV_RECP") || hasStatus(st, "KEYEXPIRED"))
                *error = tr("This PGP key cannot encrypt (expired, revoked or without an encryption subkey).");
            else
                *error = describeFailure(r.err, r.err);
        }
        return false;
    }
    *armored = r.out;
    return true;
}

bool decrypt(const QByteArray &armored, QByteArray *plain, QString *error,
             const std::function<bool()> &cancelled, int timeoutMs)
{
    if (!isMessage(armored)) {
        if (error) *error = tr("This is not a PGP message.");
        return false;
    }
    if (gpgProgram().isEmpty()) {
        if (error) *error = notFound();
        return false;
    }
    Run r = runGpg({QStringLiteral("--quiet"), QStringLiteral("--no-auto-key-retrieve"), QStringLiteral("--decrypt")},
                   armored, timeoutMs, cancelled);
    secure::ByteGuard outGuard(r.out);
    if (!r.started) {
        if (error) *error = notFound();
        return false;
    }
    if (r.cancelled) {
        if (error) *error = tr("Cancelled.");
        return false;
    }
    if (r.timedOut) {
        if (error) *error = tr("No answer from GnuPG in %n minute(s): the PGP passphrase / PIN window was not answered.",
                               nullptr, std::max(1, timeoutMs / 60000));
        return false;
    }
    const QList<QByteArray> st = statusLines(r.err);
    if (r.exitCode != 0 || !hasStatus(st, "DECRYPTION_OKAY") || hasStatus(st, "DECRYPTION_FAILED")) {
        if (error) *error = describeFailure(r.err, r.err);
        return false;
    }
    *plain = r.out;
    // key files are text with \n; a gpg that wrote \r\n (Windows) must not change them
    QByteArray head = plain->left(64).trimmed();
    if (head.startsWith("-----BEGIN") || head.startsWith("PuTTY-User-Key-File"))
        plain->replace("\r\n", "\n");
    secure::wipe(head);
    return true;
}

bool isMessage(const QByteArray &text)
{
    int i = 0;
    while (i < text.size() && (text.at(i) == ' ' || text.at(i) == '\n' || text.at(i) == '\r' || text.at(i) == '\t'))
        ++i;
    return text.mid(i, 27) == "-----BEGIN PGP MESSAGE-----";
}

QString describeFailure(const QByteArray &status, const QByteArray &stderrText)
{
    const QList<QByteArray> st = statusLines(status);
    // ERROR / FAILURE <where> <gpg-error code>: low 16 bits are the code
    QList<int> codes;
    for (const QByteArray &s : st) {
        const QList<QByteArray> w = s.split(' ');
        if ((w.value(0) == "ERROR" || w.value(0) == "FAILURE") && w.size() >= 3)
            codes << int(w.value(2).toLongLong() & 0xffff);
    }
    QByteArray scFailure;
    QByteArray cardCtrl;
    for (const QByteArray &s : st) {
        if (s.startsWith("SC_OP_FAILURE"))
            scFailure = s.mid(13).trimmed();
        if (s.startsWith("CARDCTRL "))
            cardCtrl = s.mid(9).split(' ').value(0);
    }
    const auto has = [&](int c) { return codes.contains(c); };
    if (has(99) || has(198) || scFailure == "1")
        return tr("The PGP passphrase / PIN window was cancelled.");
    if (has(130))
        return tr("The PIN of the card is blocked (too many wrong tries). Unblock it with the admin PIN / PUK (Kleopatra or gpg --card-edit).");
    if (hasStatus(st, "BAD_PASSPHRASE") || has(11) || has(87) || scFailure == "2")
        return tr("Wrong PGP passphrase or card PIN.");
    if (cardCtrl == "4" || cardCtrl == "5" || has(112) || has(110) || has(108))
        return tr("Plug in the YubiKey / smart card that holds the PGP key and try again.");
    if (has(85) || has(86))
        return tr("GnuPG cannot show its passphrase window (pinentry). Install Gpg4win (Windows) or pinentry-qt / pinentry-gnome3 (Linux).");
    if (has(77))
        return tr("gpg-agent does not run.");
    if (has(62))
        return tr("The PGP passphrase / PIN window timed out.");
    if (hasStatus(st, "NO_SECKEY") || has(17))
        return tr("The PGP secret key for this is not on this computer (or its YubiKey / smart card is not plugged in).");
    // nothing we know: the first line of gpg's own message
    QString text;
    for (const QByteArray &line : stderrText.split('\n'))
        if (!line.startsWith("[GNUPG:]") && !line.trimmed().isEmpty()) { text = QString::fromUtf8(line); break; }
    return text.isEmpty() ? tr("GnuPG failed.") : tr("GnuPG: %1").arg(safetext::snippet(text));
}

} // namespace pgp
