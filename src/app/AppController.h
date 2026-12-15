#pragma once
#include <atomic>
#include <functional>
#include <memory>

#include "ProxyChecker.h"
#include "SessionListModel.h"
#include "UpdateChecker.h"
#include "SystemLockWatcher.h"
#include "TorManager.h"
#include "CloudflaredManager.h"
#include "BatchRunner.h"
#include <functional>
#include "VaultListModel.h"
#include "core/ActivityLog.h"
#include "core/Vault.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <QSet>
#include <QSettings>
#include <QHash>
#include <QThreadPool>
#include <QTimer>
#include <QTranslator>
#include <QUrl>
#include <QVariantList>
#include <QVariantMap>

class TerminalSession;
class QQmlEngine;

// The single object QML talks to ("App"). Owns the vault, the list models,
// open sessions, the kill switch, the activity log and the updater.
class AppController : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString appName READ appName CONSTANT)
    Q_PROPERTY(bool vaultExists READ vaultExists NOTIFY vaultStateChanged)
    Q_PROPERTY(bool vaultUnlocked READ vaultUnlocked NOTIFY vaultStateChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(QObject *hosts READ hosts CONSTANT)
    Q_PROPERTY(QObject *keys READ keys CONSTANT)
    Q_PROPERTY(QObject *proxies READ proxies CONSTANT)
    Q_PROPERTY(QObject *snippets READ snippets CONSTANT)
    Q_PROPERTY(QObject *sessions READ sessions CONSTANT)
    Q_PROPERTY(QObject *log READ log CONSTANT)
    Q_PROPERTY(QObject *updater READ updater CONSTANT)
    Q_PROPERTY(QVariantMap settings READ settings NOTIFY settingsChanged)
    Q_PROPERTY(QVariantMap directIp READ directIp NOTIFY directIpChanged)
    // host id -> {state: online|offline|skip, ms, note}; see probeHosts()
    Q_PROPERTY(QVariantMap hostStatus READ hostStatus NOTIFY hostStatusChanged)
    Q_PROPERTY(QVariantList knownHosts READ knownHosts NOTIFY knownHostsChanged)
    Q_PROPERTY(QString knownHostsPath READ knownHostsPath CONSTANT)
    Q_PROPERTY(QString version READ version CONSTANT)
    Q_PROPERTY(QString language READ language NOTIFY languageChanged)
    Q_PROPERTY(QVariantList languages READ languages CONSTANT)
    Q_PROPERTY(QVariantList terminalThemes READ terminalThemes NOTIFY terminalThemesChanged)
    Q_PROPERTY(QStringList monospaceFonts READ monospaceFonts CONSTANT)
    Q_PROPERTY(QString defaultFont READ defaultFont CONSTANT)
    Q_PROPERTY(QString dataDir READ dataDir CONSTANT)
    // A key operation that waits for GnuPG (PGP passphrase / YubiKey) runs in the
    // background; keyJobDone(op, id, error) reports the end.
    Q_PROPERTY(bool keyJobRunning READ keyJobRunning NOTIFY keyJobChanged)
    Q_PROPERTY(QString vaultPath READ vaultPath CONSTANT)
    Q_PROPERTY(bool portable READ portable CONSTANT)
    Q_PROPERTY(bool serialAvailable READ serialAvailable CONSTANT)
    Q_PROPERTY(bool firewallSupported READ firewallSupported CONSTANT)
    Q_PROPERTY(bool firewallActive READ firewallActive NOTIFY firewallChanged)
    Q_PROPERTY(QString platform READ platform CONSTANT)

public:
    explicit AppController(QObject *parent = nullptr);
    ~AppController() override;

    QString appName() const;
    bool vaultExists() const { return m_vault.exists(); }
    bool vaultUnlocked() const { return m_vault.isUnlocked(); }
    bool busy() const { return m_busy; }
    QObject *hosts() { return &m_hosts; }
    QObject *keys() { return &m_keys; }
    QObject *proxies() { return &m_proxies; }
    QObject *snippets() { return &m_snippets; }
    QObject *sessions() { return &m_sessions; }
    QObject *log() { return &m_log; }
    QObject *updater() { return &m_updater; }
    QVariantMap settings() const;
    QVariantMap directIp() const { return m_directIp; }
    QVariantMap hostStatus() const { return m_hostStatus; }
    QVariantList knownHosts() const { return m_knownHosts; }
    QString knownHostsPath() const { return m_knownHostsPath; }
    QString version() const;
    QString language() const { return m_language; }
    QVariantList languages() const;
    QVariantList terminalThemes() const;
    QStringList monospaceFonts() const;
    QString defaultFont() const;
    QString dataDir() const;
    QString vaultPath() const;
    bool portable() const;
    bool serialAvailable() const;
    bool firewallSupported() const;
    bool firewallActive() const { return m_firewallActive; }
    QString platform() const;

    // Must be called once the QML engine exists, so it can be retranslated.
    void setEngine(QQmlEngine *engine) { m_engine = engine; }
    // "" = follow the system language.
    void applyLanguage(const QString &code);

    // Vault
    Q_INVOKABLE void createVault(const QString &password, const QString &confirm);
    Q_INVOKABLE void unlockVault(const QString &password);
    Q_INVOKABLE void lockVault();
    Q_INVOKABLE QString changeMasterPassword(const QString &oldPw, const QString &newPw, const QString &confirm);
    // After a successful change: {reencrypted: n, stale: [file names]} — the
    // backups now under the new password, and those the old password did not
    // open (made with an even older one, or damaged).
    Q_INVOKABLE QVariantMap passwordChangeReport() const { return m_pwReport; }
    // Deletes these backup files (names from passwordChangeReport().stale).
    Q_INVOKABLE QString deleteBackups(const QStringList &names);
    Q_INVOKABLE QString backupVault(const QUrl &target);
    Q_INVOKABLE QString restoreVault(const QUrl &source, const QString &password);
    // Forgotten master password: the old vault is moved (not deleted) to the
    // backups folder and the app goes back to "create a new vault".
    Q_INVOKABLE QString startOver();
    Q_INVOKABLE void openDataFolder();
    Q_INVOKABLE QVariantList backups() const;

    // Passwords
    Q_INVOKABLE QString generatePassword(int length = 24, bool symbols = true) const;
    Q_INVOKABLE QVariantMap evaluatePassword(const QString &password) const;

    Q_INVOKABLE QString answerChallenge(const QString &hostId, const QString &masterPassword);
    Q_INVOKABLE void cancelChallenge(const QString &hostId);

    // SSH agent of this computer: {available, name, keys (count, when withKeys), error}
    Q_INVOKABLE QVariantMap agentStatus(bool withKeys = false) const;

    // Hosts
    Q_INVOKABLE QVariantMap host(const QString &id) const;   // full record incl. saved password
    Q_INVOKABLE QString saveHost(const QVariantMap &host);    // returns error or ""
    Q_INVOKABLE void deleteHost(const QString &id);
    Q_INVOKABLE void duplicateHost(const QString &id);
    Q_INVOKABLE QStringList serialPorts() const;
    // Import from ~/.ssh/config ("ssh") or PuTTY saved sessions ("putty").
    Q_INVOKABLE QVariantList importCandidates(const QString &source) const;
    Q_INVOKABLE QString importHosts(const QVariantList &items);   // returns a summary
    Q_INVOKABLE QString sshConfigPath() const;

    // Keys
    Q_INVOKABLE QString generateKey(const QString &name, int type, const QString &comment,
                                    const QString &passphrase, const QString &confirm, bool savePassphrase);
    Q_INVOKABLE QVariantMap importKey(const QString &name, const QString &text,
                                      const QString &passphrase, bool savePassphrase);
    Q_INVOKABLE QString readTextFile(const QUrl &url) const;
    Q_INVOKABLE QString exportPublicKey(const QString &id, const QUrl &url);        // OpenSSH one-line
    Q_INVOKABLE QString exportPublicKeyRfc4716(const QString &id, const QUrl &url); // SSH2 format
    Q_INVOKABLE QString exportPrivateKey(const QString &id, const QUrl &url, const QString &masterPassword = {});
    // a key kept encrypted for a host that asks for the master password
    Q_INVOKABLE bool keyIsProtected(const QString &id) const;
    // turns "ask for the master password" off: its secrets are decrypted again
    Q_INVOKABLE QString unprotectHost(const QString &hostId, const QString &masterPassword);
    Q_INVOKABLE QString setKeyPassphrase(const QString &id, const QString &passphrase, bool save);
    Q_INVOKABLE void forgetKeyPassphrase(const QString &id);
    // Adds, changes or removes the key's own passphrase (the key file is written
    // again; the public key stays the same). `current` may be empty when the key
    // has none or its passphrase is saved in the vault. `masterPassword` is needed
    // only for a key protected by the master password. "" = done.
    Q_INVOKABLE QString changeKeyPassphrase(const QString &id, const QString &current, const QString &newPassphrase,
                                            const QString &confirm, bool saveNew, const QString &masterPassword = {});
    // What the passphrase dialog needs: {encrypted, saved, protected}.
    Q_INVOKABLE QVariantMap keyPassphraseState(const QString &id) const;

    // Extra PGP layer for chosen keys (GnuPG; the PGP secret key stays in GnuPG
    // or on a YubiKey). {available, program, version, error}
    Q_INVOKABLE QVariantMap pgpInfo() const;
    // {keys: [{fingerprint, keyId, userId, algorithm, created, expires, hasSecret, card}], error}
    Q_INVOKABLE QVariantMap pgpKeys() const;
    // Encrypts the key's private part to that PGP key, after a test decryption
    // (GnuPG asks for the PGP passphrase / PIN once). Runs in the background:
    // "" = started (see keyJobDone), otherwise the error.
    Q_INVOKABLE QString pgpProtectKey(const QString &id, const QString &fingerprint, const QString &masterPassword = {});
    // Removes the PGP layer again (GnuPG asks once). Background, like above.
    Q_INVOKABLE QString pgpUnprotectKey(const QString &id, const QString &masterPassword = {});
    Q_INVOKABLE void cancelKeyJob();
    bool keyJobRunning() const { return m_keyJobRunning; }
    Q_INVOKABLE void renameKey(const QString &id, const QString &name);
    Q_INVOKABLE void deleteKey(const QString &id);
    Q_INVOKABLE QString publicKeyLine(const QString &id) const;
    Q_INVOKABLE QUrl suggestedFile(const QString &fileName) const; // ~/.ssh/<name> when it exists
    Q_INVOKABLE QUrl homeFolder() const;

    // Proxies
    Q_INVOKABLE QVariantMap proxy(const QString &id) const;
    Q_INVOKABLE void setProxyEnabled(const QString &id, bool on);
    Q_INVOKABLE int hostsUsingProxy(const QString &id) const;
    Q_INVOKABLE QVariantMap parseShadowsocksLink(const QString &uri) const;   // ss://… -> editor fields
    Q_INVOKABLE QStringList shadowsocksMethods() const;
    Q_INVOKABLE QString saveProxy(const QVariantMap &proxy);
    Q_INVOKABLE void deleteProxy(const QString &id);
    Q_INVOKABLE void checkProxy(const QString &id);
    Q_INVOKABLE void checkProxyDraft(const QVariantMap &draft); // from the editor, before saving
    Q_INVOKABLE void checkDirectIp();

    // Firewall lock (Windows)
    Q_INVOKABLE QString applyFirewall();
    Q_INVOKABLE QString removeFirewall();

    // Snippets
    Q_INVOKABLE QVariantMap snippet(const QString &id) const;
    Q_INVOKABLE QString saveSnippet(const QVariantMap &snippet);
    Q_INVOKABLE void deleteSnippet(const QString &id);
    Q_INVOKABLE void runSnippet(const QString &id, int sessionIndex, bool allSessions);

    // Sessions
    Q_INVOKABLE void openHost(const QString &id);
    // right-click a host: connect once through another route ("direct" or a proxy id) …
    Q_INVOKABLE void openHostVia(const QString &id, const QString &route);
    // … or keep it as the host's route. hostRoute: "direct" or the proxy id
    Q_INVOKABLE QString hostRoute(const QString &id) const;
    Q_INVOKABLE QString setHostRoute(const QString &id, const QString &route);
    Q_INVOKABLE void checkTor(const QString &mode);   // answer comes as torStatusReady (in the background)
    Q_INVOKABLE void torNewIdentity(const QString &proxyId);
    // Run one command on several hosts (no tabs); progress in App.batch
    Q_INVOKABLE QString runOnHosts(const QVariantList &hostIds, const QString &command, const QString &masterPassword = QString());
    Q_INVOKABLE bool hostIsProtected(const QString &hostId) const;
    // batch runs: keys whose passphrase is not saved ([{keyId, name}]), and the ones typed for this run
    Q_INVOKABLE QVariantList batchKeyNeeds(const QVariantList &hostIds, const QVariantList &extraKeyIds = {}) const;
    Q_INVOKABLE QString setBatchPassphrases(const QVariantMap &map);   // "" or an error
    Q_INVOKABLE QString hostNotes(const QString &hostId) const;
    Q_INVOKABLE QString setHostNotes(const QString &hostId, const QString &notes);
    // [{hostId, keyId}]: append each public key to the host's authorized_keys (results in App.batch)
    Q_INVOKABLE QString installKeys(const QVariantList &pairs, const QString &masterPassword, bool useForHost);
    // Replace oldKeyId with newKeyId on the servers, safely in two steps:
    // 1. log in as now and add the new key; 2. log in with ONLY the new key and,
    // when that works, remove the old one. A server where the new key does not
    // work keeps the old key, so nobody is locked out.
    Q_INVOKABLE QString rotateKey(const QString &oldKeyId, const QString &newKeyId, const QVariantList &hostIds,
                                  const QString &masterPassword);
    Q_PROPERTY(QString rotatePhase READ rotatePhase NOTIFY rotateChanged)   // "" | adding | removing | verifying | done
    QString rotatePhase() const { return m_rotatePhase; }
    Q_PROPERTY(QObject *batch READ batchObject CONSTANT)
    QObject *batchObject() { return &m_batch; }
    // Compare a config file between two hosts; both files arrive in App.diffRunner.results
    Q_INVOKABLE QVariantList localShells() const;            // [{id, name, program, args}]
    Q_INVOKABLE void openLocalTerminal(const QString &shellId);   // "" = the one chosen in Settings
    Q_INVOKABLE QString compareFiles(const QString &hostA, const QString &pathA, const QString &hostB, const QString &pathB);
    Q_PROPERTY(QObject *diffRunner READ diffObject CONSTANT)
    QObject *diffObject() { return &m_diff; }
    Q_PROPERTY(QObject *tor READ torObject CONSTANT)
    QObject *torObject() { return &m_tor; }
    Q_INVOKABLE QString countryName(const QString &code) const;   // "UA" → "Україна"
    Q_INVOKABLE int countryFlag(const QString &code) const;       // index in :/assets/flags.png, or -1
    Q_INVOKABLE QString quickConnect(const QString &spec);   // user@host[:port]
    Q_INVOKABLE QString openSerial(const QString &port, int baud);
    Q_INVOKABLE void closeSession(int index);
    Q_INVOKABLE void moveSession(int from, int to);
    Q_INVOKABLE void duplicateSession(int index);

    // Known hosts
    Q_INVOKABLE void refreshKnownHosts();
    Q_INVOKABLE void removeKnownHost(int line);

    // Settings & misc
    Q_INVOKABLE void setSetting(const QString &key, const QVariant &value);
    Q_INVOKABLE void copyText(const QString &text, bool sensitive = false);
    Q_INVOKABLE void setLanguage(const QString &code);
    Q_INVOKABLE void checkForUpdates();
    Q_INVOKABLE void skipUpdate(const QString &version);   // no pop-up for this version
    Q_INVOKABLE void showUpdateDetails();                   // the update window for the last check
    // "Is it up?" for the host cards: TCP + SSH banner, over the host's own route.
    Q_INVOKABLE void probeHosts();

    // Command history per host (encrypted in the vault): newest first.
    Q_INVOKABLE QStringList commandHistory(const QString &hostId) const;
    Q_INVOKABLE void forgetCommand(const QString &hostId, const QString &command);
    Q_INVOKABLE void clearCommandHistory(const QString &hostId);
    QString updateRepo() const;
    Q_INVOKABLE QString formatBytes(qint64 bytes) const;
    Q_INVOKABLE void beep() const;
    // Own terminal themes: colours, background picture, input colour.
    Q_INVOKABLE QString saveCustomTheme(const QVariantMap &theme);
    // your own picture behind a built-in picture theme; "" on success or an error
    Q_INVOKABLE void deleteCustomTheme(const QString &id);
    Q_INVOKABLE QString inputColorCommand(const QString &color) const;   // bash line that colours what you type   // terminal bell "sound" (Windows system sound)

signals:
    // "available": a new version was found at start; "updated": first start after an update
    void updateDialogRequested(const QString &mode);
    void vaultStateChanged();
    void vaultError(const QString &message);
    void busyChanged();
    void settingsChanged();
    void directIpChanged();
    void hostStatusChanged();
    void rotateChanged();
    void knownHostsChanged();
    void proxyDraftChecked(const QVariantMap &result);
    void notify(const QString &message, bool isError);
    void sessionOpened(int index);
    void languageChanged();
    void firewallChanged();
    void terminalThemesChanged();
    void torStatusReady(const QVariantMap &info);
    // Before connecting to a host with "ask the master password": QML shows the dialog.
    void connectChallenge(const QString &hostId, const QString &label);
    void keyJobChanged();
    // op: "pgp-add" | "pgp-remove" | "export" | "passphrase"
    void keyJobDone(const QString &op, const QString &id, const QString &error);

protected:
    bool eventFilter(QObject *obj, QEvent *event) override;

private:
    void dropRemovedThemes();
    QJsonArray section(const QString &name) const;
    void setSection(const QString &name, const QJsonArray &items);
    QJsonObject findIn(const QString &section, const QString &id) const;
    bool upsert(const QString &section, QJsonObject &obj);   // returns persisted
    bool persist();
    void reloadModels();
    void setBusy(bool b);
    void dailyBackup();
    // Re-encrypts every backup the old password opens with the vault's new
    // password, re-sealing protected secrets for the new protect key.
    QVariantMap reencryptBackups(const QString &oldPw);
    QVariantMap m_pwReport;
    TerminalSession *createSession(const QString &hostId, const QString &label, const QString &endpoint,
                                   const QString &kind);
    void startSession(TerminalSession *s, const QJsonObject &host);
    void migrateRemovedFeatures();
    QHash<QString, QString> m_nextRoute;   // hostId -> route for the tab about to open
    ProxyConfig proxyConfig(const QJsonObject &p, const QString &firstHop = QString()) const;
    QVariantMap cloudflaredCheck(const QString &customPath) const;
    using Opened = QHash<QString, QString>;   // "<id>/<field>" → secret, for one connection only
    ConnectParams paramsFor(const QJsonObject &host, const QJsonObject &jumpHost, const Opened &opened = {}) const;

    // ---- protected hosts (see core/Protected.h)
    QString ensureVaultKeys(const QString &password);      // journal + protection key pairs, on open
    bool deriveProtectSecret(const QString &master, unsigned char *secret32) const;   // false = wrong password
    bool sealObject(QJsonObject &o, const QStringList &fields) const;                 // plain → sealed
    bool sealAllProtected();                                // hosts that ask + their keys; true if changed
    Opened openFor(const QStringList &hostIds, const unsigned char *secret32) const;  // host, key, jump host, its key
    Opened openFor(const QStringList &hostIds, const QString &master, QString *error) const;
    static void wipe(Opened &o);
    bool openWithMaster(const QVariantList &hostIds, const QString &master, Opened *opened, QString *error) const;
    QString secretOf(const QJsonObject &o, const QString &field, const Opened &opened) const;
    static bool isSealed(const QJsonObject &o, const QString &field = {});
    bool hostNeedsMaster(const QJsonObject &host) const;
    QByteArray protectPublicKey() const;
    // the key's private text (maybe a PGP message) and saved passphrase, opened
    // with the master password when protected; "" or the error
    QString openKeyFields(const QJsonObject &k, const QString &master, QByteArray *keyText, QString *savedPass) const;
    // what is stored for the private key now (to notice a change while GnuPG ran)
    static QString keySnapshot(const QJsonObject &k);
    // writes a new private text; edit() may change other fields; re-sealed when
    // the key is protected. "" or the error (nothing changed then).
    QString replaceKeyText(const QString &id, const QString &snapshot, const QByteArray &text,
                           const std::function<void(QJsonObject &)> &edit);
    // work() runs on a background thread (it may wait for GnuPG), then finish()
    // on this thread; both get the same bytes, which are wiped afterwards
    using KeyWork = std::function<QString(QByteArray &, const std::function<bool()> &cancelled)>;
    void runKeyJob(const QString &op, const QString &id, QByteArray input,
                   KeyWork work, std::function<QString(QByteArray &)> finish);
    QString finishPassphraseChange(const QString &id, const QString &snapshot, QByteArray &plainKey, QString oldPass,
                                   const QString &newPassphrase, bool saveNew, bool wasEncrypted, const QString &pgpFingerprint);
    bool m_keyJobRunning = false;
    std::shared_ptr<std::atomic<bool>> m_keyJobCancel;
    // protectedOk: the master password was given for this run; opened: the protected secrets it opened
    BatchRunner::Job batchJob(const QString &hostId, bool protectedOk = false, const QHash<QString, QString> &opened = {}) const;
    void onBatchFinished();
    QHash<QString, QString> m_keyAssign;
    QString m_rotatePhase, m_rotateOld, m_rotateNew, m_rotateNewPass;
    QByteArray m_rotateNewKey;   // the new private key, for steps 2 and 3 (it may be protected)
    bool m_rotateUnlocked = false;
    QHash<QString, QString> m_rotateFailed;   // hostId -> why the new key could not be added
    void rotateSecondStep();
    void rotateThirdStep();
    void rotateNewKeyStep(const QString &phase, const QString &script, const QString &failedBefore);
    void rotateFinish();
    QHash<QString, QString> m_batchPass;     // keyId -> passphrase for the next batch run only   // hostId -> keyId to set after a key install
    bool proxyUsable(const QString &id) const;
    QString effectiveProxyId(const QJsonObject &host) const;
    void runProbe();          // every 3 s: is each used proxy alive?
    void runExitIpCheck();    // every 60 s: does it still hide the real IP?
    void killSessionsVia(const QString &proxyId, const QString &reason);
    void storeCheck(const QString &proxyId, const QVariantMap &r);
    void onSecretVerified(const QString &hostId, int kind, const QString &secret);
    void restartAutoLock();
    QVariantList customThemes() const;
    void applyTunnelsLive(const QString &hostId, const QJsonArray &before, const QJsonArray &after);
    void storeCustomThemes(const QVariantList &list);
    bool needsChallenge(const QJsonObject &host) const { return hostNeedsMaster(host); }
    void openHostNow(const QString &id, const QHash<QString, QString> &opened = {});
    void logEvent(int level, const QString &cat, const QString &msg, const QString &detail = {},
                  const QString &host = {});

    QSettings m_settings;
    Vault m_vault;
    QString m_knownHostsPath;
    bool m_busy = false;

    VaultListModel m_hosts;
    VaultListModel m_keys;
    VaultListModel m_proxies;
    VaultListModel m_snippets;
    SessionListModel m_sessions;
    ProxyChecker m_checker;
    ActivityLog m_log;
    UpdateChecker m_updater;
    QString m_updaterState;
    bool m_justUpdated = false;   // first start of this version after an update

    QVariantMap m_directIp;
    QVariantList m_knownHosts;
    QTimer m_probeTimer;
    QThreadPool m_hostProbePool;
    QVariantMap m_hostStatus;
    quint64 m_hostProbeGen = 0;
    qint64 m_lastHostProbe = 0;
    void rememberCommand(const QString &hostId, const QString &command);
    QHash<QString, QStringList> m_history;   // loaded from the vault on unlock
    bool m_historyDirty = false;
    QTimer m_historySave;
    void loadHistory();
    void flushHistory();
    SystemLockWatcher m_systemLock;
    mutable TorManager m_tor;
    CloudflaredManager m_cf;
    BatchRunner m_batch;
    BatchRunner m_diff;
    QTimer m_exitIpTimer;
    QSet<QString> m_probing;
    QTimer m_autoLock;
    QTimer m_clipboardClear;
    QString m_sensitiveClipboard;
    bool m_firewallActive = false;
    QHash<QString, QPointer<TerminalSession>> m_pendingChallenge;   // hostId → session to reconnect (null = new tab)
    QHash<QString, int> m_challengeFails;
    QHash<QString, qint64> m_challengeLockedUntil;

    QQmlEngine *m_engine = nullptr;
    QString m_language;          // effective code: en, uk, ru, fr, es
    QTranslator m_appTranslator;
    QTranslator m_qtTranslator;  // Qt's own strings (file dialogs, …)
};
