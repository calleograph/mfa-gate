// Мост между ядром OpenVPN 3 и VpnEngine.kt. Ядро зовёт приложение из потока, который вызвал run(), поэтому JNIEnv один на всё подключение.
#include <jni.h>
#include <atomic>
#include <mutex>
#include <string>

#include "ovpncli.cpp"

using namespace openvpn;

namespace {

std::string text(JNIEnv *env, jstring s) {
    if (!s) return {};
    const char *c = env->GetStringUTFChars(s, nullptr);
    std::string out(c ? c : "");
    env->ReleaseStringUTFChars(s, c);
    return out;
}

// NewStringUTF обрывает программу на неверном UTF-8, а сообщение приходит с сервера: строку собирает сам Java
jstring jtext(JNIEnv *env, const std::string &s) {
    jbyteArray bytes = env->NewByteArray(static_cast<jsize>(s.size()));
    env->SetByteArrayRegion(bytes, 0, static_cast<jsize>(s.size()), reinterpret_cast<const jbyte *>(s.data()));
    jclass cls = env->FindClass("java/lang/String");
    jstring charset = env->NewStringUTF("UTF-8");
    auto out = static_cast<jstring>(env->NewObject(cls, env->GetMethodID(cls, "<init>", "([BLjava/lang/String;)V"), bytes, charset));
    env->DeleteLocalRef(bytes);
    env->DeleteLocalRef(charset);
    env->DeleteLocalRef(cls);
    return out;
}

class Client : public ClientAPI::OpenVPNClient {
  public:
    Client(JNIEnv *env, jobject app) : env_(env), app_(app), cls_(env->GetObjectClass(app)) {}

    bool pause_on_connection_timeout() override { return false; }
    void event(const ClientAPI::Event &e) override {
        jstring name = jtext(env_, e.name), info = jtext(env_, e.info);
        env_->CallVoidMethod(app_, id("onEvent", "(Ljava/lang/String;Ljava/lang/String;ZZ)V"), name, info, e.error, e.fatal);
        failed();
        env_->DeleteLocalRef(name);
        env_->DeleteLocalRef(info);
    }
    void acc_event(const ClientAPI::AppCustomControlMessageEvent &) override {}
    void log(const ClientAPI::LogInfo &l) override { call("onLog", l.text); }
    void external_pki_cert_request(ClientAPI::ExternalPKICertRequest &r) override { r.error = true; }
    void external_pki_sign_request(ClientAPI::ExternalPKISignRequest &r) override { r.error = true; }

    bool socket_protect(openvpn_io::detail::socket_type socket, std::string, bool) override {
        bool ok = env_->CallBooleanMethod(app_, id("protectSocket", "(I)Z"), static_cast<jint>(socket));
        return !failed() && ok;
    }

    bool tun_builder_new() override {
        env_->CallVoidMethod(app_, id("tunNew", "()V"));
        return !failed();
    }
    bool tun_builder_set_remote_address(const std::string &, bool) override { return true; }
    bool tun_builder_add_address(const std::string &a, int prefix, const std::string &, bool, bool) override { return net("tunAddress", a, prefix); }
    bool tun_builder_add_route(const std::string &a, int prefix, int, bool) override { return net("tunRoute", a, prefix); }
    bool tun_builder_exclude_route(const std::string &, int, int, bool) override { return true; }   // адрес сервера обходит туннель через protectSocket
    bool tun_builder_reroute_gw(bool ipv4, bool ipv6, unsigned int) override { return (!ipv4 || net("tunRoute", "0.0.0.0", 0)) && (!ipv6 || net("tunRoute", "::", 0)); }
    bool tun_builder_set_dns_options(const DnsOptions &dns) override {
        for (const auto &[priority, server] : dns.servers)
            for (const auto &a : server.addresses)
                if (!call("tunDns", a.address)) return false;
        for (const auto &d : dns.search_domains)
            if (!call("tunDomain", d.domain)) return false;
        return true;
    }
    bool tun_builder_set_mtu(int mtu) override {
        env_->CallVoidMethod(app_, id("tunMtu", "(I)V"), mtu);
        return !failed();
    }
    bool tun_builder_set_session_name(const std::string &) override { return true; }
    int tun_builder_establish() override {
        jint fd = env_->CallIntMethod(app_, id("tunEstablish", "()I"));
        return failed() ? -1 : fd;
    }
    bool tun_builder_persist() override { return false; }

  private:
    jmethodID id(const char *name, const char *signature) { return env_->GetMethodID(cls_, name, signature); }
    bool failed() {
        if (!env_->ExceptionCheck()) return false;
        env_->ExceptionDescribe();
        env_->ExceptionClear();
        return true;
    }
    bool call(const char *name, const std::string &value) {
        jstring s = jtext(env_, value);
        env_->CallVoidMethod(app_, id(name, "(Ljava/lang/String;)V"), s);
        env_->DeleteLocalRef(s);
        return !failed();
    }
    bool net(const char *name, const std::string &address, int prefix) {
        jstring s = jtext(env_, address);
        env_->CallVoidMethod(app_, id(name, "(Ljava/lang/String;I)V"), s, prefix);
        env_->DeleteLocalRef(s);
        return !failed();
    }

    JNIEnv *env_;
    jobject app_;
    jclass cls_;
};

std::mutex lock;             // stop() приходит из другого потока
Client *active = nullptr;

} // namespace

#define JNI(type, name) extern "C" JNIEXPORT type JNICALL Java_io_github_calleograph_mfagate_vpn_VpnEngine_##name

// Подключение целиком; возвращается после отключения. Пустая строка — без ошибки.
JNI(jstring, run)(JNIEnv *env, jobject self, jstring profile, jstring version, jstring login, jstring password, jstring cookie, jstring answer) {
    std::string error;
    try {
        Client client(env, self);
        ClientAPI::Config config;
        config.content = text(env, profile);
        config.guiVersion = text(env, version);
        config.connTimeout = 60;
        config.compressionMode = "no";
        config.disableClientCert = true;   // вход по логину, паролю и второму фактору; сертификат есть только у сервера
        const ClientAPI::EvalConfig eval = client.eval_config(config);
        if (eval.error) return jtext(env, eval.message);
        ClientAPI::ProvideCreds creds;
        creds.username = text(env, login);
        creds.password = text(env, password);
        creds.dynamicChallengeCookie = text(env, cookie);
        creds.response = text(env, answer);
        if (const auto s = client.provide_creds(creds); s.error) return jtext(env, s.message);
        {
            std::lock_guard<std::mutex> g(lock);
            active = &client;
        }
        const ClientAPI::Status s = client.connect();
        {
            std::lock_guard<std::mutex> g(lock);
            active = nullptr;
        }
        if (s.error) error = s.status.empty() ? s.message : s.status;
    } catch (const std::exception &e) {
        std::lock_guard<std::mutex> g(lock);
        active = nullptr;
        error = e.what();
    }
    return jtext(env, error);
}

JNI(void, stop)(JNIEnv *, jobject) {
    std::lock_guard<std::mutex> g(lock);
    if (active) active->stop();
}

// Сеть сменилась (Wi-Fi ↔ мобильная): переподключиться сразу, не дожидаясь тайм-аута
JNI(void, reconnect)(JNIEnv *, jobject) {
    std::lock_guard<std::mutex> g(lock);
    if (active) active->reconnect(0);
}

JNI(jlongArray, traffic)(JNIEnv *env, jobject) {
    std::lock_guard<std::mutex> g(lock);
    jlong v[2] = {0, 0};
    if (active) {
        const auto s = active->transport_stats();
        v[0] = s.bytesIn;
        v[1] = s.bytesOut;
    }
    jlongArray out = env->NewLongArray(2);
    env->SetLongArrayRegion(out, 0, 2, v);
    return out;
}
