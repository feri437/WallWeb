// WallWeb OpenVPN3 JNI glue (spike, phase 3).
//
// One native object per connection. Kotlin owns the VpnService; this glue
// owns an openvpn::ClientAPI::OpenVPNClient subclass and forwards every
// TunBuilder / event / log / socket_protect callback to a Kotlin "host"
// object (see kotlin/OpenVpnEngine.kt for the exact interface).
//
// Threading: nativeConnect() blocks until disconnect and must run on a
// dedicated Kotlin thread. All host callbacks fire on that same thread.
// nativeStop()/nativeStats() may be called from any thread.
//
// TUN fd ownership: host.tunEstablish() returns a detached fd
// (ParcelFileDescriptor.detachFd()); ownership passes to the core, which
// closes it on teardown/reconnect. Kotlin must NOT close it afterwards.
//
// License: this file is WallWeb code (AGPL-3.0). OpenVPN3 core is used
// under MPL-2.0 (dual AGPL-3.0/MPL-2.0 upstream).

#include <jni.h>
#include <android/log.h>

#include <memory>
#include <string>
#include <vector>

#include <client/ovpncli.hpp>

#define LOG_TAG "WallWebOvpn"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

namespace {

JavaVM *g_vm = nullptr;

struct HostMethods {
    jmethodID onEvent = nullptr;        // (String,String,boolean,boolean)V
    jmethodID onLog = nullptr;          // (String)V
    jmethodID tunNew = nullptr;         // ()Z
    jmethodID tunSetRemote = nullptr;   // (String,boolean)Z
    jmethodID tunAddAddress = nullptr;  // (String,int,String,boolean)Z
    jmethodID tunRerouteGw = nullptr;   // (boolean,boolean)Z
    jmethodID tunAddRoute = nullptr;    // (String,int,boolean)Z
    jmethodID tunExcludeRoute = nullptr;// (String,int,boolean)Z
    jmethodID tunSetDns = nullptr;      // ([String)Z
    jmethodID tunSetMtu = nullptr;      // (int)Z
    jmethodID tunSetSession = nullptr;  // (String)Z
    jmethodID tunAllowFamily = nullptr; // (int,boolean)Z
    jmethodID tunEstablish = nullptr;   // ()I
    jmethodID tunTeardown = nullptr;    // (boolean)V
    jmethodID socketProtect = nullptr;  // (int)Z
};

struct EnvScope {
    JNIEnv *env = nullptr;
    bool attached = false;
    EnvScope() {
        if (g_vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK) {
            if (g_vm->AttachCurrentThread(&env, nullptr) == JNI_OK) attached = true;
        }
    }
    ~EnvScope() {
        if (attached) g_vm->DetachCurrentThread();
    }
    explicit operator bool() const { return env != nullptr; }
};

// Clear a pending Java exception (host callback threw) so native code can
// fail the operation cleanly instead of crashing on the next JNI call.
bool clearException(JNIEnv *env) {
    if (env->ExceptionCheck()) {
        env->ExceptionDescribe();
        env->ExceptionClear();
        return true;
    }
    return false;
}

jstring toJString(JNIEnv *env, const std::string &s) {
    return env->NewStringUTF(s.c_str());
}

class WallWebClient : public openvpn::ClientAPI::OpenVPNClient {
  public:
    jobject host = nullptr; // global ref
    HostMethods m;

    ~WallWebClient() override {
        if (host) {
            EnvScope scope;
            if (scope) scope.env->DeleteGlobalRef(host);
        }
    }

    // ---- ClientAPI callbacks ----
    void event(const openvpn::ClientAPI::Event &ev) override {
        EnvScope scope;
        if (!scope || !m.onEvent) return;
        JNIEnv *env = scope.env;
        jstring name = toJString(env, ev.name);
        jstring info = toJString(env, ev.info);
        env->CallVoidMethod(host, m.onEvent, name, info,
                            static_cast<jboolean>(ev.error),
                            static_cast<jboolean>(ev.fatal));
        clearException(env);
        env->DeleteLocalRef(name);
        env->DeleteLocalRef(info);
    }

    void acc_event(const openvpn::ClientAPI::AppCustomControlMessageEvent &) override {}

    void log(const openvpn::ClientAPI::LogInfo &li) override {
        EnvScope scope;
        if (!scope || !m.onLog) return;
        JNIEnv *env = scope.env;
        jstring text = toJString(env, li.text);
        env->CallVoidMethod(host, m.onLog, text);
        clearException(env);
        env->DeleteLocalRef(text);
    }

    bool pause_on_connection_timeout() override { return false; }

    void external_pki_cert_request(openvpn::ClientAPI::ExternalPKICertRequest &req) override {
        req.error = true;
        req.errorText = "external PKI not supported";
    }
    void external_pki_sign_request(openvpn::ClientAPI::ExternalPKISignRequest &req) override {
        req.error = true;
        req.errorText = "external PKI not supported";
    }

    bool socket_protect(openvpn_io::detail::socket_type socket,
                        std::string /*remote*/, bool /*ipv6*/) override {
        EnvScope scope;
        if (!scope || !m.socketProtect) return false;
        JNIEnv *env = scope.env;
        jboolean ok = env->CallBooleanMethod(host, m.socketProtect,
                                             static_cast<jint>(socket));
        if (clearException(env)) return false;
        return ok == JNI_TRUE;
    }

    // ---- TunBuilderBase callbacks -> Kotlin VpnService.Builder ----
    bool tun_builder_new() override { return callBool(m.tunNew); }

    bool tun_builder_set_remote_address(const std::string &address, bool ipv6) override {
        return callBoolStrBool(m.tunSetRemote, address, ipv6);
    }

    bool tun_builder_add_address(const std::string &address, int prefix_length,
                                 const std::string &gateway, bool ipv6,
                                 bool /*net30*/) override {
        EnvScope scope;
        if (!scope || !m.tunAddAddress) return false;
        JNIEnv *env = scope.env;
        jstring a = toJString(env, address);
        jstring g = toJString(env, gateway);
        jboolean ok = env->CallBooleanMethod(host, m.tunAddAddress, a,
                                             static_cast<jint>(prefix_length), g,
                                             static_cast<jboolean>(ipv6));
        bool threw = clearException(env);
        env->DeleteLocalRef(a);
        env->DeleteLocalRef(g);
        return !threw && ok == JNI_TRUE;
    }

    bool tun_builder_reroute_gw(bool ipv4, bool ipv6, unsigned int /*flags*/) override {
        EnvScope scope;
        if (!scope || !m.tunRerouteGw) return false;
        JNIEnv *env = scope.env;
        jboolean ok = env->CallBooleanMethod(host, m.tunRerouteGw,
                                             static_cast<jboolean>(ipv4),
                                             static_cast<jboolean>(ipv6));
        return !clearException(env) && ok == JNI_TRUE;
    }

    bool tun_builder_add_route(const std::string &address, int prefix_length,
                               int /*metric*/, bool ipv6) override {
        return callRoute(m.tunAddRoute, address, prefix_length, ipv6);
    }

    bool tun_builder_exclude_route(const std::string &address, int prefix_length,
                                   int /*metric*/, bool ipv6) override {
        return callRoute(m.tunExcludeRoute, address, prefix_length, ipv6);
    }

    bool tun_builder_set_dns_options(const openvpn::DnsOptions &dns) override {
        std::vector<std::string> servers;
        for (const auto &[priority, server] : dns.servers) {
            (void)priority;
            for (const auto &addr : server.addresses) servers.push_back(addr.address);
        }
        EnvScope scope;
        if (!scope || !m.tunSetDns) return false;
        JNIEnv *env = scope.env;
        jclass stringClass = env->FindClass("java/lang/String");
        jobjectArray arr = env->NewObjectArray(static_cast<jsize>(servers.size()),
                                               stringClass, nullptr);
        for (size_t i = 0; i < servers.size(); ++i) {
            jstring s = toJString(env, servers[i]);
            env->SetObjectArrayElement(arr, static_cast<jsize>(i), s);
            env->DeleteLocalRef(s);
        }
        jboolean ok = env->CallBooleanMethod(host, m.tunSetDns, arr);
        bool threw = clearException(env);
        env->DeleteLocalRef(arr);
        env->DeleteLocalRef(stringClass);
        return !threw && ok == JNI_TRUE;
    }

    bool tun_builder_set_mtu(int mtu) override {
        EnvScope scope;
        if (!scope || !m.tunSetMtu) return false;
        JNIEnv *env = scope.env;
        jboolean ok = env->CallBooleanMethod(host, m.tunSetMtu, static_cast<jint>(mtu));
        return !clearException(env) && ok == JNI_TRUE;
    }

    bool tun_builder_set_session_name(const std::string &name) override {
        EnvScope scope;
        if (!scope || !m.tunSetSession) return false;
        JNIEnv *env = scope.env;
        jstring s = toJString(env, name);
        jboolean ok = env->CallBooleanMethod(host, m.tunSetSession, s);
        bool threw = clearException(env);
        env->DeleteLocalRef(s);
        return !threw && ok == JNI_TRUE;
    }

    bool tun_builder_set_allow_family(int af, bool allow) override {
        EnvScope scope;
        if (!scope || !m.tunAllowFamily) return true; // optional
        JNIEnv *env = scope.env;
        jboolean ok = env->CallBooleanMethod(host, m.tunAllowFamily,
                                             static_cast<jint>(af),
                                             static_cast<jboolean>(allow));
        return !clearException(env) && ok == JNI_TRUE;
    }

    // Optional callbacks we accept-and-ignore (no proxy/WINS on Android).
    bool tun_builder_set_layer(int layer) override { return layer == 3 || layer == 0; }
    bool tun_builder_set_route_metric_default(int) override { return true; }
    bool tun_builder_add_proxy_bypass(const std::string &) override { return true; }
    bool tun_builder_set_proxy_auto_config_url(const std::string &) override { return true; }
    bool tun_builder_set_proxy_http(const std::string &, int) override { return true; }
    bool tun_builder_set_proxy_https(const std::string &, int) override { return true; }
    bool tun_builder_add_wins_server(const std::string &) override { return true; }
    bool tun_builder_set_allow_local_dns(bool) override { return true; }

    int tun_builder_establish() override {
        EnvScope scope;
        if (!scope || !m.tunEstablish) return -1;
        JNIEnv *env = scope.env;
        jint fd = env->CallIntMethod(host, m.tunEstablish);
        if (clearException(env)) return -1;
        LOGI("tun_builder_establish -> fd %d", fd);
        return fd;
    }

    // No TUN persistence across reconnects: every (re)connect rebuilds the
    // Builder in Kotlin. Simpler and matches the Aether path's lifecycle.
    bool tun_builder_persist() override { return false; }
    void tun_builder_establish_lite() override {}

    void tun_builder_teardown(bool disconnect) override {
        EnvScope scope;
        if (!scope || !m.tunTeardown) return;
        JNIEnv *env = scope.env;
        env->CallVoidMethod(host, m.tunTeardown, static_cast<jboolean>(disconnect));
        clearException(env);
    }

  private:
    bool callBool(jmethodID method) {
        EnvScope scope;
        if (!scope || !method) return false;
        JNIEnv *env = scope.env;
        jboolean ok = env->CallBooleanMethod(host, method);
        return !clearException(env) && ok == JNI_TRUE;
    }
    bool callBoolStrBool(jmethodID method, const std::string &s, bool b) {
        EnvScope scope;
        if (!scope || !method) return false;
        JNIEnv *env = scope.env;
        jstring js = toJString(env, s);
        jboolean ok = env->CallBooleanMethod(host, method, js,
                                             static_cast<jboolean>(b));
        bool threw = clearException(env);
        env->DeleteLocalRef(js);
        return !threw && ok == JNI_TRUE;
    }
    bool callRoute(jmethodID method, const std::string &address, int prefix, bool ipv6) {
        EnvScope scope;
        if (!scope || !method) return false;
        JNIEnv *env = scope.env;
        jstring a = toJString(env, address);
        jboolean ok = env->CallBooleanMethod(host, method, a,
                                             static_cast<jint>(prefix),
                                             static_cast<jboolean>(ipv6));
        bool threw = clearException(env);
        env->DeleteLocalRef(a);
        return !threw && ok == JNI_TRUE;
    }
};

std::string fromJString(JNIEnv *env, jstring s) {
    if (!s) return {};
    const char *chars = env->GetStringUTFChars(s, nullptr);
    std::string out(chars ? chars : "");
    if (chars) env->ReleaseStringUTFChars(s, chars);
    return out;
}

bool resolveMethods(JNIEnv *env, jobject host, HostMethods &m) {
    jclass cls = env->GetObjectClass(host);
    auto get = [&](const char *name, const char *sig) {
        jmethodID id = env->GetMethodID(cls, name, sig);
        if (!id) clearException(env);
        return id;
    };
    m.onEvent = get("onEvent", "(Ljava/lang/String;Ljava/lang/String;ZZ)V");
    m.onLog = get("onLog", "(Ljava/lang/String;)V");
    m.tunNew = get("tunNew", "()Z");
    m.tunSetRemote = get("tunSetRemoteAddress", "(Ljava/lang/String;Z)Z");
    m.tunAddAddress = get("tunAddAddress", "(Ljava/lang/String;ILjava/lang/String;Z)Z");
    m.tunRerouteGw = get("tunRerouteGw", "(ZZ)Z");
    m.tunAddRoute = get("tunAddRoute", "(Ljava/lang/String;IZ)Z");
    m.tunExcludeRoute = get("tunExcludeRoute", "(Ljava/lang/String;IZ)Z");
    m.tunSetDns = get("tunSetDns", "([Ljava/lang/String;)Z");
    m.tunSetMtu = get("tunSetMtu", "(I)Z");
    m.tunSetSession = get("tunSetSessionName", "(Ljava/lang/String;)Z");
    m.tunAllowFamily = get("tunAllowFamily", "(IZ)Z");
    m.tunEstablish = get("tunEstablish", "()I");
    m.tunTeardown = get("tunTeardown", "(Z)V");
    m.socketProtect = get("socketProtect", "(I)Z");
    env->DeleteLocalRef(cls);
    return m.onEvent && m.onLog && m.tunNew && m.tunAddAddress && m.tunRerouteGw &&
           m.tunAddRoute && m.tunSetDns && m.tunEstablish && m.socketProtect;
}

WallWebClient *fromHandle(jlong handle) {
    return reinterpret_cast<WallWebClient *>(static_cast<intptr_t>(handle));
}

} // namespace

extern "C" {

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *) {
    g_vm = vm;
    return JNI_VERSION_1_6;
}

// Kotlin: OpenVpnEngine.nativeCreate(host: Host): Long  (0 on failure)
JNIEXPORT jlong JNICALL
Java_app_wallweb_vpn_openvpn_OpenVpnEngine_nativeCreate(JNIEnv *env, jobject, jobject host) {
    auto client = std::make_unique<WallWebClient>();
    if (!resolveMethods(env, host, client->m)) {
        LOGI("nativeCreate: host is missing required methods");
        return 0;
    }
    client->host = env->NewGlobalRef(host);
    return static_cast<jlong>(reinterpret_cast<intptr_t>(client.release()));
}

// Blocking. Returns null on clean disconnect, else "STATUS: message".
// configText = full .ovpn text (inline CA/cert/key). Caller must ensure an
// "auth-user-pass" directive is present when username/password are given
// (VPN Gate configs ship it commented out) — see OpenVpnEngine.kt.
JNIEXPORT jstring JNICALL
Java_app_wallweb_vpn_openvpn_OpenVpnEngine_nativeConnect(
    JNIEnv *env, jobject, jlong handle, jstring configText,
    jstring username, jstring password, jint connTimeoutSec) {
    WallWebClient *client = fromHandle(handle);
    if (!client) return env->NewStringUTF("NO_CLIENT: nativeCreate failed");

    openvpn::ClientAPI::Config config;
    config.content = fromJString(env, configText);
    config.guiVersion = "WallWeb";
    config.connTimeout = connTimeoutSec;          // seconds, 0 = core default
    config.tunPersist = false;                    // rebuild TUN every reconnect
    config.retryOnAuthFailed = false;             // vpn/vpn is fixed; fail fast
    // Creds are always provided explicitly; never let an
    // autologin-looking profile turn into an autologin
    // session (IV_AUTO_SESS + empty user/pass on the wire,
    // which SoftEther answers with AUTH_FAILED).
    config.autologinSessions = false;
    config.enableRouteEmulation = true;           // exclude-route on API < 33
    // VPN Gate (SoftEther) forces AES-128-CBC + SHA1. Without this the core
    // rejects the data channel ("bad cipher for data channel use") and
    // reconnect-loops forever. Verified in cryptoalgs.hpp allow_default_dc_algs.
    config.enableNonPreferredDCAlgorithms = true;
    // Legacy OFF (v0.7.46 AUTH_FAILED audit): non-preferred
    // alone already allows AES-CBC + SHA1 (128-bit block,
    // 20-byte digest pass the legacy filters). Legacy only
    // added DES/BF-CBC/MD5 to the DC allowlist — and since
    // OpenVPN3 ignores data-ciphers, that allowlist IS the
    // IV_CIPHERS advertisement SoftEther heuristically
    // negotiates from. Advertising 64-bit-block ciphers
    // invites the clone to pick one and decrypt-fail.
    config.enableLegacyAlgorithms = false;
    config.compressionMode = "no";                // VPN Gate sends no compression
    config.allowUnusedAddrFamilies = "yes";       // v4-only tunnel on dual-stack phone

    openvpn::ClientAPI::EvalConfig eval = client->eval_config(config);
    if (eval.error) {
        return env->NewStringUTF(("EVAL_CONFIG: " + eval.message).c_str());
    }

    openvpn::ClientAPI::ProvideCreds creds;
    creds.username = fromJString(env, username);
    creds.password = fromJString(env, password);
    openvpn::ClientAPI::Status credStatus = client->provide_creds(creds);
    if (credStatus.error) {
        return env->NewStringUTF(
            (credStatus.status + ": " + credStatus.message).c_str());
    }

    openvpn::ClientAPI::Status status = client->connect(); // blocks
    if (status.error) {
        return env->NewStringUTF((status.status + ": " + status.message).c_str());
    }
    return nullptr;
}

// Any thread. Causes nativeConnect() to return.
JNIEXPORT void JNICALL
Java_app_wallweb_vpn_openvpn_OpenVpnEngine_nativeStop(JNIEnv *, jobject, jlong handle) {
    if (WallWebClient *client = fromHandle(handle)) client->stop();
}

JNIEXPORT void JNICALL
Java_app_wallweb_vpn_openvpn_OpenVpnEngine_nativeReconnect(
    JNIEnv *, jobject, jlong handle, jint seconds) {
    if (WallWebClient *client = fromHandle(handle)) client->reconnect(seconds);
}

// [tunBytesIn, tunBytesOut, transportBytesIn, transportBytesOut, lastPacketMsAgo]
JNIEXPORT jlongArray JNICALL
Java_app_wallweb_vpn_openvpn_OpenVpnEngine_nativeStats(JNIEnv *env, jobject, jlong handle) {
    jlongArray out = env->NewLongArray(5);
    WallWebClient *client = fromHandle(handle);
    if (!client) return out;
    auto tun = client->tun_stats();
    auto tr = client->transport_stats();
    jlong values[5] = {tun.bytesIn, tun.bytesOut, tr.bytesIn, tr.bytesOut,
                       static_cast<jlong>(tr.lastPacketReceived)};
    env->SetLongArrayRegion(out, 0, 5, values);
    return out;
}

// Only after nativeConnect() has returned.
JNIEXPORT void JNICALL
Java_app_wallweb_vpn_openvpn_OpenVpnEngine_nativeDestroy(JNIEnv *, jobject, jlong handle) {
    delete fromHandle(handle);
}

} // extern "C"
