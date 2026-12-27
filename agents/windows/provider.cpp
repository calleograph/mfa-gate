// MfaGateProvider.dll — второй фактор MFA Gate при входе в Windows по удалённому рабочему столу (и с консоли, если включено).
//
// Один объект — и поставщик входа, и фильтр, который прячет остальные способы входа, иначе второй фактор обошли бы обычным паролем.
// Сеть, TLS и настройки — в помощнике mfa-gate-login.exe рядом с DLL, разговор с ним — строками (agents/helper/login.go).
// Порядок: пароль проверяет сама Windows (LogonUser), затем второй фактор, затем обычный вход. Без верного пароля запрос на телефон не уходит.
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <winsock2.h>
#include <windows.h>
#include <initguid.h>
#include <ntsecapi.h>
#include <credentialprovider.h>
#include <shlwapi.h>
#include <wincred.h>
#include <wtsapi32.h>
#include <new>
#ifndef CRED_PACK_PROTECTED_CREDENTIALS
#define CRED_PACK_PROTECTED_CREDENTIALS 0x1
#endif

// {6D1F9C52-0B7E-4B39-9D0A-5A3C8E7F4210}
DEFINE_GUID(CLSID_MfaGate, 0x6d1f9c52, 0x0b7e, 0x4b39, 0x9d, 0x0a, 0x5a, 0x3c, 0x8e, 0x7f, 0x42, 0x10);

static HINSTANCE g_dll;
static LONG g_refs;

enum Field { F_IMAGE, F_TITLE, F_TEXT, F_LOGIN, F_PASSWORD, F_CODE, F_SUBMIT, F_PUSH, F_TELEGRAM, F_MAX, F_BACK, F_COUNT };
static const struct { CREDENTIAL_PROVIDER_FIELD_TYPE type; const wchar_t *label; } FIELDS[F_COUNT] = {
    {CPFT_TILE_IMAGE, L"MFA Gate"},
    {CPFT_LARGE_TEXT, L"MFA Gate"},
    {CPFT_SMALL_TEXT, L"Состояние"},
    {CPFT_EDIT_TEXT, L"Имя пользователя"},
    {CPFT_PASSWORD_TEXT, L"Пароль"},
    {CPFT_EDIT_TEXT, L"Код из приложения"},
    {CPFT_SUBMIT_BUTTON, L"Войти"},
    {CPFT_COMMAND_LINK, L"Подтвердить на телефоне"},
    {CPFT_COMMAND_LINK, L"Подтвердить в Telegram"},
    {CPFT_COMMAND_LINK, L"Подтвердить в MAX"},
    {CPFT_COMMAND_LINK, L"Войти другим пользователем"},
};
static const struct { Field field; const wchar_t *method; } METHODS[] = {{F_PUSH, L"push"}, {F_TELEGRAM, L"telegram"}, {F_MAX, L"max"}};

// Строка фиксированной длины: в процессе входа не нужны ни исключения, ни стандартная библиотека.
struct Str {
    wchar_t s[1024];
    Str() { s[0] = 0; }
    ~Str() { wipe(); }
    void set(const wchar_t *v) { lstrcpynW(s, v ? v : L"", ARRAYSIZE(s)); }
    void wipe() { SecureZeroMemory(s, sizeof s); }
    bool empty() const { return !s[0]; }
};

static bool option(const wchar_t *name)
{
    DWORD on = 0, size = sizeof on;
    RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\MFA Gate\\Login", name, RRF_RT_REG_DWORD, nullptr, &on, &size);
    return on != 0;
}

// Запрос прав администратора показывает consent.exe. Остальные окна ввода пароля (удалённый стол, проводник, браузер) не наши.
static bool consent()
{
    wchar_t self[MAX_PATH], uac[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, self, ARRAYSIZE(self));
    if (!n || n == ARRAYSIZE(self) || !GetSystemDirectoryW(uac, ARRAYSIZE(uac)) || !PathAppendW(uac, L"consent.exe"))
        return false;
    return !lstrcmpiW(self, uac);
}

static bool active(CREDENTIAL_PROVIDER_USAGE_SCENARIO us)
{
    if (us == CPUS_CREDUI)
        return consent() && option(L"UAC");
    if (us != CPUS_LOGON && us != CPUS_UNLOCK_WORKSTATION)
        return false;
    if (GetSystemMetrics(SM_REMOTESESSION))
        return true;
    return option(L"Console");
}

// Поставщики Windows для смарт-карт: вход, ввод PIN, выбор считывателя, WinRT.
static const GUID SMARTCARD[] = {
    {0x8fd7e19c, 0x3bf7, 0x489b, {0xa7, 0x2c, 0x84, 0x6a, 0xb3, 0x67, 0x8c, 0x96}},
    {0x94596c7e, 0x3744, 0x41ce, {0x89, 0x3e, 0xbb, 0xf0, 0x91, 0x22, 0xf7, 0x6a}},
    {0x1b283861, 0x754f, 0x4022, {0xad, 0x47, 0xa5, 0xea, 0xaa, 0x61, 0x88, 0x94}},
    {0x1ee7337f, 0x85ac, 0x45e2, {0xa2, 0x3c, 0x37, 0xc7, 0x53, 0x20, 0x97, 0x69}},
};
static bool smartcard(const GUID &id)
{
    for (auto &g : SMARTCARD)
        if (g == id)
            return option(L"Smartcard");
    return false;
}

// ---------------------------------------------------------------------------------------------- разговор с помощником
class Helper {
    HANDLE process = nullptr, in = nullptr, out = nullptr;
    char buf[8192];
    DWORD len = 0;

public:
    ~Helper() { stop(); }
    bool running() const { return process != nullptr; }

    void stop()
    {
        if (process) {
            TerminateProcess(process, 1);
            CloseHandle(process);
        }
        if (in) CloseHandle(in);
        if (out) CloseHandle(out);
        process = in = out = nullptr;
        len = 0;
        SecureZeroMemory(buf, sizeof buf);
    }

    bool start()
    {
        stop();
        wchar_t exe[MAX_PATH], cmd[MAX_PATH + 16];
        GetModuleFileNameW(g_dll, exe, ARRAYSIZE(exe));
        PathRemoveFileSpecW(exe);
        PathAppendW(exe, L"mfa-gate-login.exe");
        wsprintfW(cmd, L"\"%s\" ask", exe);
        SECURITY_ATTRIBUTES sa = {sizeof sa, nullptr, TRUE};
        HANDLE childIn = nullptr, childOut = nullptr;
        if (!CreatePipe(&childIn, &in, &sa, 0) || !CreatePipe(&out, &childOut, &sa, 0)) {
            if (childIn) CloseHandle(childIn);
            stop();
            return false;
        }
        SetHandleInformation(in, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(out, HANDLE_FLAG_INHERIT, 0);
        HANDLE null = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
        STARTUPINFOW si = {};
        si.cb = sizeof si;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = childIn, si.hStdOutput = childOut, si.hStdError = null;
        PROCESS_INFORMATION pi = {};
        BOOL ok = CreateProcessW(exe, cmd, nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
        CloseHandle(childIn), CloseHandle(childOut), CloseHandle(null);
        if (!ok) {
            stop();
            return false;
        }
        CloseHandle(pi.hThread);
        process = pi.hProcess;
        return true;
    }

    bool put(const wchar_t *line)
    {
        char u8[4096];
        if (wcspbrk(line, L"\r\n"))
            return false;
        int n = WideCharToMultiByte(CP_UTF8, 0, line, -1, u8, sizeof u8 - 1, nullptr, nullptr);
        if (n <= 0)
            return false;
        u8[n - 1] = '\n';
        DWORD done = 0;
        BOOL ok = WriteFile(in, u8, n, &done, nullptr) && done == (DWORD)n;
        SecureZeroMemory(u8, sizeof u8);
        return ok;
    }

    // Следующая строка; пока её нет, проверяем, не нажал ли человек «Отмена».
    bool line(Str &text, IQueryContinueWithStatus *ui)
    {
        for (;;) {
            for (DWORD i = 0; i < len; i++) {
                if (buf[i] != '\n')
                    continue;
                int n = MultiByteToWideChar(CP_UTF8, 0, buf, i, text.s, ARRAYSIZE(text.s) - 1);
                text.s[n] = 0;
                memmove(buf, buf + i + 1, len -= i + 1);
                return true;
            }
            DWORD ready = 0;
            if (!PeekNamedPipe(out, nullptr, 0, nullptr, &ready, nullptr) || len == sizeof buf)
                return false;
            if (ready) {
                DWORD got = 0;
                if (!ReadFile(out, buf + len, sizeof buf - len, &got, nullptr) || !got)
                    return false;
                len += got;
            } else if (ui && ui->QueryContinue() != S_OK) {
                return false;
            } else {
                Sleep(100);
            }
        }
    }

    // «OK» считается только вместе с кодом возврата 0.
    bool granted()
    {
        DWORD code = 1;
        return WaitForSingleObject(process, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(process, &code) && code == 0;
    }
};

// ---------------------------------------------------------------------------------------------- учётная запись
// Проверка пароля самой Windows и точное имя: DOMAIN\user для доменной записи, просто user — для местной.
static DWORD verify(const Str &typed, const Str &typedDomain, const Str &password, Str &domain, Str &user, Str &identity)
{
    Str name, dom;
    const wchar_t *slash = wcschr(typed.s, L'\\');
    if (slash) {
        lstrcpynW(dom.s, typed.s, (int)(slash - typed.s) + 1);
        name.set(slash + 1);
    } else {
        name.set(typed.s);
        dom.set(typedDomain.s);
    }
    wchar_t host[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD hostLen = ARRAYSIZE(host);
    GetComputerNameW(host, &hostLen);
    if (!lstrcmpW(dom.s, L"."))
        dom.set(host);
    HANDLE token = nullptr;
    BOOL ok = LogonUserW(name.s, dom.empty() ? nullptr : dom.s, password.s, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &token);
    DWORD error = ok ? 0 : GetLastError();
    BYTE raw[SECURITY_MAX_SID_SIZE + sizeof(TOKEN_USER)];
    DWORD size = sizeof raw, nameLen = ARRAYSIZE(user.s), domLen = ARRAYSIZE(domain.s);
    SID_NAME_USE use;
    BOOL known = FALSE;
    if (ok) {
        known = GetTokenInformation(token, TokenUser, raw, sizeof raw, &size) &&
                LookupAccountSidW(nullptr, ((TOKEN_USER *)raw)->User.Sid, user.s, &nameLen, domain.s, &domLen, &use);
        CloseHandle(token);
    } else if (error == ERROR_PASSWORD_EXPIRED || error == ERROR_PASSWORD_MUST_CHANGE || error == ERROR_LOGON_TYPE_NOT_GRANTED) {
        // эти ответы Windows даёт только при верном пароле: сменить его предложит обычный вход после второго фактора
        Str full;
        full.set(name.s);
        if (!dom.empty())
            wsprintfW(full.s, L"%.250s\\%.500s", dom.s, name.s);
        BYTE sid[SECURITY_MAX_SID_SIZE];
        DWORD sidLen = sizeof sid;
        known = LookupAccountNameW(nullptr, full.s, sid, &sidLen, domain.s, &domLen, &use);
        nameLen = ARRAYSIZE(user.s), domLen = ARRAYSIZE(domain.s);
        known = known && LookupAccountSidW(nullptr, sid, user.s, &nameLen, domain.s, &domLen, &use);
        if (known)
            error = 0;
    }
    if (error)
        return error;
    if (!known)
        return ERROR_NONE_MAPPED;
    if (!lstrcmpiW(domain.s, host))
        identity.set(user.s);
    else
        wsprintfW(identity.s, L"%.250s\\%.500s", domain.s, user.s);
    return 0;
}

// Адрес второй стороны соединения. WTSClientAddress называет сама программа клиента, поэтому он — только запасной и помечен «?».
static void clientAddress(Str &out)
{
    if (!GetSystemMetrics(SM_REMOTESESSION))
        return;
    // WinStationRemoteAddress (29) из [MS-TSTS], в заголовках SDK его нет: семейство — байт 0, адрес IPv4 — с 8-го байта, IPv6 — с 12-го
    typedef BOOLEAN(WINAPI * Query)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
    HMODULE lib = LoadLibraryExW(L"winsta.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    auto query = lib ? (Query)(void *)GetProcAddress(lib, "WinStationQueryInformationW") : nullptr;
    alignas(4) BYTE p[32] = {};
    ULONG got = 0;
    bool known = query && query(nullptr, WTS_CURRENT_SESSION, 29, p, sizeof p, &got);
    if (lib)
        FreeLibrary(lib);
    int family = p[0] | p[1] << 8;
    if (known && family == AF_INET)
        return (void)wsprintfW(out.s, L"%u.%u.%u.%u", p[8], p[9], p[10], p[11]);
    if (known && family == AF_INET6) {
        for (int i = 12; i < 28; i += 2)
            wsprintfW(out.s + lstrlenW(out.s), i > 12 ? L":%x" : L"%x", p[i] << 8 | p[i + 1]);
        return;
    }
    WTS_CLIENT_ADDRESS *a = nullptr;
    DWORD n = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSClientAddress, (LPWSTR *)&a, &n) || !a)
        return;
    if (a->AddressFamily == AF_INET)
        wsprintfW(out.s, L"?%u.%u.%u.%u", a->Address[2], a->Address[3], a->Address[4], a->Address[5]);
    WTSFreeMemory(a);
}

// Экран заблокирован: имя владельца сеанса уже известно, набирать его заново незачем.
static void sessionUser(Str &login, Str &domain)
{
    const struct { WTS_INFO_CLASS what; Str &to; } items[] = {{WTSUserName, login}, {WTSDomainName, domain}};
    for (auto &i : items) {
        wchar_t *text = nullptr;
        DWORD n = 0;
        if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, i.what, &text, &n) && text) {
            i.to.set(text);
            WTSFreeMemory(text);
        }
    }
}

static HRESULT copy(const wchar_t *s, PWSTR *out) { return SHStrDupW(s, out); }

// KERB_INTERACTIVE_UNLOCK_LOGON одним куском памяти, указатели — смещения от начала: так её ждёт winlogon.
static HRESULT serialize(CREDENTIAL_PROVIDER_USAGE_SCENARIO us, const Str &domain, const Str &user, const Str &password, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *out)
{
    HANDLE lsa;
    ULONG package = 0;
    LSA_STRING name;
    name.Buffer = const_cast<char *>("Negotiate"), name.Length = 9, name.MaximumLength = 10;
    if (LsaConnectUntrusted(&lsa))
        return E_FAIL;
    NTSTATUS st = LsaLookupAuthenticationPackage(lsa, &name, &package);
    LsaDeregisterLogonProcess(lsa);
    if (st)
        return E_FAIL;
    wchar_t secret[1024];
    DWORD secretLen = ARRAYSIZE(secret);
    CRED_PROTECTION_TYPE already;
    Str plain;
    plain.set(password.s);
    if (plain.empty() || !CredIsProtectedW(plain.s, &already) || already != CredUnprotected ||
        !CredProtectW(FALSE, plain.s, lstrlenW(plain.s) + 1, secret, &secretLen, nullptr))
        lstrcpynW(secret, plain.s, ARRAYSIZE(secret));
    const wchar_t *parts[] = {domain.s, user.s, secret};
    DWORD size = sizeof(KERB_INTERACTIVE_UNLOCK_LOGON);
    for (auto p : parts)
        size += lstrlenW(p) * sizeof(wchar_t);
    auto *k = (KERB_INTERACTIVE_UNLOCK_LOGON *)CoTaskMemAlloc(size);
    if (!k)
        return E_OUTOFMEMORY;
    ZeroMemory(k, size);
    k->Logon.MessageType = us == CPUS_UNLOCK_WORKSTATION ? KerbWorkstationUnlockLogon : KerbInteractiveLogon;
    UNICODE_STRING *to[] = {&k->Logon.LogonDomainName, &k->Logon.UserName, &k->Logon.Password};
    BYTE *at = (BYTE *)(k + 1);
    for (int i = 0; i < 3; i++) {
        USHORT n = (USHORT)(lstrlenW(parts[i]) * sizeof(wchar_t));
        to[i]->Length = to[i]->MaximumLength = n;
        to[i]->Buffer = (PWSTR)(at - (BYTE *)k);
        CopyMemory(at, parts[i], n);
        at += n;
    }
    SecureZeroMemory(secret, sizeof secret);
    out->clsidCredentialProvider = CLSID_MfaGate;
    out->ulAuthenticationPackage = package;
    out->cbSerialization = size;
    out->rgbSerialization = (BYTE *)k;
    return S_OK;
}

// Окно запроса прав ждёт «ДОМЕН\\имя» и пароль в общем виде CredUI.
static HRESULT pack(const Str &domain, const Str &user, const Str &password, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *out)
{
    HANDLE lsa;
    ULONG package = 0;
    LSA_STRING name;
    name.Buffer = const_cast<char *>("Negotiate"), name.Length = 9, name.MaximumLength = 10;
    if (LsaConnectUntrusted(&lsa))
        return E_FAIL;
    NTSTATUS st = LsaLookupAuthenticationPackage(lsa, &name, &package);
    LsaDeregisterLogonProcess(lsa);
    if (st)
        return E_FAIL;
    Str full, plain;
    wsprintfW(full.s, L"%.250s\\%.500s", domain.s, user.s);
    plain.set(password.s);
    DWORD size = 0;
    CredPackAuthenticationBufferW(0, full.s, plain.s, nullptr, &size);
    auto *data = size ? (BYTE *)CoTaskMemAlloc(size) : nullptr;
    if (!data)
        return E_OUTOFMEMORY;
    if (!CredPackAuthenticationBufferW(0, full.s, plain.s, data, &size)) {
        SecureZeroMemory(data, size);
        CoTaskMemFree(data);
        return E_FAIL;
    }
    out->clsidCredentialProvider = CLSID_MfaGate;
    out->ulAuthenticationPackage = package;
    out->cbSerialization = size;
    out->rgbSerialization = data;
    return S_OK;
}

template <class T> static void release(T *&p)
{
    if (p)
        p->Release();
    p = nullptr;
}

// ---------------------------------------------------------------------------------------------- плитка входа
class Provider;

class Credential : public IConnectableCredentialProviderCredential {
    LONG refs = 1;
    Provider *owner;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO us;
    ICredentialProviderCredentialEvents *events = nullptr;
    Str value[F_COUNT], typedDomain, domain, user, message, answer;
    wchar_t methods[256] = L"";
    bool asking = false, granted = false, ran = false;
    bool credui() const { return us == CPUS_CREDUI; }
    Helper helper;

    bool visible(int f) const
    {
        switch (f) {
        case F_IMAGE: case F_TITLE: case F_SUBMIT: return true;
        case F_TEXT: return !value[F_TEXT].empty();
        case F_LOGIN: case F_PASSWORD: return !asking;
        case F_CODE: return asking && (credui() || StrStrW(methods, L"totp"));
        case F_BACK: return asking;
        }
        for (auto &m : METHODS)
            if (m.field == f)
                return asking && !credui() && StrStrW(methods, m.method);
        return false;
    }
    void put(Field f, const wchar_t *text)
    {
        value[f].set(text);
        if (events)
            events->SetFieldString(this, f, value[f].s);
    }
    void show()
    {
        if (!events)
            return;
        for (int f = 0; f < F_COUNT; f++)
            events->SetFieldState(this, f, visible(f) ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN);
        events->SetFieldSubmitButton(this, F_SUBMIT, asking ? F_CODE : F_PASSWORD);
        events->SetFieldInteractiveState(this, asking ? F_CODE : value[F_LOGIN].empty() ? F_LOGIN : F_PASSWORD, CPFIS_FOCUSED);
    }
    void restart(const wchar_t *text)
    {
        helper.stop();
        asking = granted = false;
        message.set(text);
        put(F_CODE, L"");
        put(F_PASSWORD, L"");
        put(F_TEXT, text);
    }

    // Один шаг до следующего вопроса или решения. Вызывается в потоке LogonUI, где можно показывать ход и ждать.
    void step(IQueryContinueWithStatus *ui)
    {
        ran = true;
        if (!asking) {
            Str identity, address;
            if (value[F_LOGIN].empty())
                return restart(L"Введите имя пользователя и пароль");
            if (ui) ui->SetStatusMessage(L"Проверяем пароль…");
            if (DWORD error = verify(value[F_LOGIN], typedDomain, value[F_PASSWORD], domain, user, identity)) {
                Str text;
                FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, error, 0, text.s, ARRAYSIZE(text.s), nullptr);
                return restart(error == ERROR_LOGON_FAILURE || text.empty() ? L"Неверное имя пользователя или пароль" : text.s);
            }
            clientAddress(address);
            if (!helper.start() || !helper.put(identity.s) || !helper.put(address.s) || !helper.put(value[F_PASSWORD].s))
                return restart(L"Не запускается mfa-gate-login.exe — обратитесь к администратору");
        } else if (!helper.put(answer.empty() ? value[F_CODE].s : answer.s)) {
            return restart(L"Время вышло, войдите ещё раз");
        }
        answer.set(L"");
        if (ui) ui->SetStatusMessage(L"Связываемся с MFA Gate…");
        Str line, info;
        while (helper.line(line, ui)) {
            if (!StrCmpNW(line.s, L"INFO ", 5)) {
                info.set(line.s + 5);
                if (ui) ui->SetStatusMessage(info.s);
            } else if (!StrCmpNW(line.s, L"ASK ", 4)) {
                wchar_t *tab = wcschr(line.s, L'\t');
                if (tab) *tab = 0;
                lstrcpynW(methods, line.s + 4, ARRAYSIZE(methods));
                if (!methods[0]) lstrcpynW(methods, L"totp", ARRAYSIZE(methods));
                asking = true;
                message.set(L"");
                put(F_CODE, L"");
                if (credui()) // в этом окне нет кнопок способов: номер или код вводят в поле
                    return put(F_TEXT, tab ? tab + 1 : L"Введите код из приложения");
                put(F_TEXT, !info.empty() ? info.s : wcscmp(methods, L"totp") ? L"Подтвердите, что это вы: нажмите способ или введите код" : L"Введите код из приложения");
                return;
            } else if (!StrCmpNW(line.s, L"OK ", 3) && helper.granted()) {
                granted = true;
                asking = false;
                return;
            } else {
                return restart(StrCmpNW(line.s, L"DENY ", 5) ? L"Вход отклонён" : line.s + 5);
            }
        }
        restart(L"Вход прерван");
    }

public:
    Credential(Provider *o, CREDENTIAL_PROVIDER_USAGE_SCENARIO s) : owner(o), us(s)
    {
        value[F_TITLE].set(L"MFA Gate");
        if (credui()) // окно замирает, пока ждёт решения: предупреждаем заранее
            value[F_TEXT].set(L"После нажатия «OK» подтвердите запрос на телефоне");
    }
    virtual ~Credential() { release(events); }
    void remote(const wchar_t *login, const wchar_t *dom, const wchar_t *password)
    {
        value[F_LOGIN].set(login);
        typedDomain.set(dom);
        value[F_PASSWORD].set(password);
    }

    IFACEMETHODIMP QueryInterface(REFIID id, void **out) override
    {
        if (id != IID_IUnknown && id != IID_ICredentialProviderCredential && id != IID_IConnectableCredentialProviderCredential)
            return *out = nullptr, E_NOINTERFACE;
        *out = static_cast<IConnectableCredentialProviderCredential *>(this);
        return AddRef(), S_OK;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&refs); }
    IFACEMETHODIMP_(ULONG) Release() override
    {
        LONG n = InterlockedDecrement(&refs);
        if (!n)
            delete this;
        return n;
    }

    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents *e) override
    {
        release(events);
        (events = e)->AddRef();
        return S_OK;
    }
    IFACEMETHODIMP UnAdvise() override { return release(events), S_OK; }
    IFACEMETHODIMP SetSelected(BOOL *autoLogon) override { return *autoLogon = FALSE, S_OK; }
    IFACEMETHODIMP SetDeselected() override
    {
        restart(L"");
        show();
        return S_OK;
    }
    IFACEMETHODIMP GetFieldState(DWORD f, CREDENTIAL_PROVIDER_FIELD_STATE *state, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE *focus) override
    {
        if (f >= F_COUNT)
            return E_INVALIDARG;
        *state = visible(f) ? (f == F_IMAGE ? CPFS_DISPLAY_IN_BOTH : CPFS_DISPLAY_IN_SELECTED_TILE) : CPFS_HIDDEN;
        *focus = (int)f == (asking ? F_CODE : value[F_LOGIN].empty() ? F_LOGIN : F_PASSWORD) ? CPFIS_FOCUSED : CPFIS_NONE;
        return S_OK;
    }
    IFACEMETHODIMP GetStringValue(DWORD f, PWSTR *out) override
    {
        if (f >= F_COUNT)
            return E_INVALIDARG;
        return copy(FIELDS[f].type == CPFT_COMMAND_LINK ? FIELDS[f].label : value[f].s, out);
    }
    IFACEMETHODIMP GetBitmapValue(DWORD f, HBITMAP *out) override
    {
        if (f != F_IMAGE)
            return E_INVALIDARG;
        *out = LoadBitmapW(g_dll, MAKEINTRESOURCEW(1));
        return *out ? S_OK : E_FAIL;
    }
    IFACEMETHODIMP GetSubmitButtonValue(DWORD f, DWORD *next) override { return f == F_SUBMIT ? (*next = asking ? F_CODE : F_PASSWORD, S_OK) : E_INVALIDARG; }
    IFACEMETHODIMP SetStringValue(DWORD f, PCWSTR text) override
    {
        if (f != F_LOGIN && f != F_PASSWORD && f != F_CODE)
            return E_INVALIDARG;
        if (f == F_LOGIN && lstrcmpW(value[f].s, text))
            typedDomain.set(L"");
        value[f].set(text);
        return S_OK;
    }
    IFACEMETHODIMP CommandLinkClicked(DWORD f) override;
    IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL *, PWSTR *) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD *, DWORD *) override { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, PWSTR *) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }

    IFACEMETHODIMP Connect(IQueryContinueWithStatus *ui) override { return step(ui), S_OK; }
    IFACEMETHODIMP Disconnect() override { return E_NOTIMPL; }
    IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE *response, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *out,
                                    PWSTR *text, CREDENTIAL_PROVIDER_STATUS_ICON *icon) override
    {
        *response = CPGSR_NO_CREDENTIAL_NOT_FINISHED, *text = nullptr, *icon = CPSI_NONE;
        if (!ran)
            step(nullptr);
        ran = false;
        if (granted) {
            granted = false;
            HRESULT hr = credui() ? pack(domain, user, value[F_PASSWORD], out) : serialize(us, domain, user, value[F_PASSWORD], out);
            put(F_PASSWORD, L"");
            if (SUCCEEDED(hr))
                *response = CPGSR_RETURN_CREDENTIAL_FINISHED;
            return hr;
        }
        show();
        if (!message.empty()) {
            copy(message.s, text);
            *icon = CPSI_ERROR;
        }
        return S_OK;
    }
    IFACEMETHODIMP ReportResult(NTSTATUS st, NTSTATUS, PWSTR *text, CREDENTIAL_PROVIDER_STATUS_ICON *icon) override
    {
        *text = nullptr, *icon = CPSI_NONE;
        if (st < 0) {
            restart(L"");
            show();
        }
        return S_OK;
    }
};

class Provider : public ICredentialProvider, public ICredentialProviderFilter {
    LONG refs = 1;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO us = CPUS_INVALID;
    ICredentialProviderEvents *events = nullptr;
    UINT_PTR context = 0;
    Credential *tile = nullptr;
    bool submit = false;
    Str login, domain, password;

public:
    Provider() { InterlockedIncrement(&g_refs); }
    virtual ~Provider()
    {
        release(events);
        release(tile);
        InterlockedDecrement(&g_refs);
    }
    // Нажатие на способ подтверждения: LogonUI перечитывает плитки и сам отправляет выбранную.
    void resubmit()
    {
        submit = true;
        if (events)
            events->CredentialsChanged(context);
    }

    IFACEMETHODIMP QueryInterface(REFIID id, void **out) override
    {
        if (id == IID_IUnknown || id == IID_ICredentialProvider)
            *out = static_cast<ICredentialProvider *>(this);
        else if (id == IID_ICredentialProviderFilter)
            *out = static_cast<ICredentialProviderFilter *>(this);
        else
            return *out = nullptr, E_NOINTERFACE;
        return AddRef(), S_OK;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&refs); }
    IFACEMETHODIMP_(ULONG) Release() override
    {
        LONG n = InterlockedDecrement(&refs);
        if (!n)
            delete this;
        return n;
    }

    // ---- фильтр
    IFACEMETHODIMP Filter(CREDENTIAL_PROVIDER_USAGE_SCENARIO s, DWORD, GUID *ids, BOOL *allow, DWORD n) override
    {
        if (active(s))
            for (DWORD i = 0; i < n; i++)
                allow[i] = allow[i] && (ids[i] == CLSID_MfaGate || smartcard(ids[i]));
        return S_OK;
    }
    // Логин и пароль, которые прислала программа удалённого рабочего стола, отдаём нашему поставщику.
    IFACEMETHODIMP UpdateRemoteCredential(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *in, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *out) override
    {
        if (!in || !out || !in->rgbSerialization || !in->cbSerialization)
            return E_NOTIMPL;
        // вход по сертификату оставляем поставщику смарт-карт; пароль под его именем не пройдёт — смотрим на вид данных
        ULONG kind = 0;
        if (in->cbSerialization >= sizeof kind)
            CopyMemory(&kind, in->rgbSerialization, sizeof kind);
        if ((kind == KerbSmartCardLogon || kind == KerbCertificateLogon) && smartcard(in->clsidCredentialProvider))
            return E_NOTIMPL;
        *out = *in;
        out->clsidCredentialProvider = CLSID_MfaGate;
        out->rgbSerialization = (BYTE *)CoTaskMemAlloc(in->cbSerialization);
        if (!out->rgbSerialization)
            return E_OUTOFMEMORY;
        CopyMemory(out->rgbSerialization, in->rgbSerialization, in->cbSerialization);
        return S_OK;
    }

    // ---- поставщик
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO s, DWORD) override
    {
        if (!active(s))
            return E_NOTIMPL;
        us = s;
        return S_OK;
    }
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *in) override
    {
        if (!in || in->clsidCredentialProvider != CLSID_MfaGate)
            return E_INVALIDARG;
        DWORD l = ARRAYSIZE(login.s), d = ARRAYSIZE(domain.s), p = ARRAYSIZE(password.s);
        if (!CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, in->rgbSerialization, in->cbSerialization, login.s, &l, domain.s, &d, password.s, &p)) {
            l = ARRAYSIZE(login.s), d = ARRAYSIZE(domain.s), p = ARRAYSIZE(password.s);
            if (!CredUnPackAuthenticationBufferW(0, in->rgbSerialization, in->cbSerialization, login.s, &l, domain.s, &d, password.s, &p))
                return login.set(L""), password.set(L""), S_FALSE;   // покажем пустую форму
        }
        submit = !password.empty();
        return S_OK;
    }
    IFACEMETHODIMP Advise(ICredentialProviderEvents *e, UINT_PTR c) override
    {
        release(events);
        (events = e)->AddRef();
        context = c;
        return S_OK;
    }
    IFACEMETHODIMP UnAdvise() override { return release(events), S_OK; }
    IFACEMETHODIMP GetFieldDescriptorCount(DWORD *n) override { return *n = F_COUNT, S_OK; }
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD i, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR **out) override
    {
        if (i >= F_COUNT)
            return E_INVALIDARG;
        auto *d = (CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR *)CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR));
        if (!d)
            return E_OUTOFMEMORY;
        ZeroMemory(d, sizeof *d);
        d->dwFieldID = i;
        d->cpft = FIELDS[i].type;
        *out = d;
        return copy(FIELDS[i].label, &d->pszLabel);
    }
    IFACEMETHODIMP GetCredentialCount(DWORD *n, DWORD *def, BOOL *autoLogon) override
    {
        if (!tile) {
            tile = new (std::nothrow) Credential(this, us);
            if (!tile)
                return E_OUTOFMEMORY;
            if (us == CPUS_UNLOCK_WORKSTATION && login.empty())
                sessionUser(login, domain);
            tile->remote(login.s, domain.s, password.s);
            password.wipe();
        }
        *n = 1, *def = 0, *autoLogon = submit;
        submit = false;
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialAt(DWORD i, ICredentialProviderCredential **out) override
    {
        return i || !tile ? E_INVALIDARG : tile->QueryInterface(IID_ICredentialProviderCredential, (void **)out);
    }
};

IFACEMETHODIMP Credential::CommandLinkClicked(DWORD f)
{
    if (f == F_BACK) {
        restart(L"");
        put(F_LOGIN, L"");
        show();
        return S_OK;
    }
    for (auto &m : METHODS)
        if (m.field == (int)f && asking) {
            answer.set(m.method);
            owner->resubmit();
            return S_OK;
        }
    return E_INVALIDARG;
}

// ---------------------------------------------------------------------------------------------- COM
class Factory : public IClassFactory {
public:
    IFACEMETHODIMP QueryInterface(REFIID id, void **out) override
    {
        if (id != IID_IUnknown && id != IID_IClassFactory)
            return *out = nullptr, E_NOINTERFACE;
        return *out = this, S_OK;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return 2; }
    IFACEMETHODIMP_(ULONG) Release() override { return 1; }
    IFACEMETHODIMP CreateInstance(IUnknown *outer, REFIID id, void **out) override
    {
        *out = nullptr;
        if (outer)
            return CLASS_E_NOAGGREGATION;
        auto *p = new (std::nothrow) Provider;
        if (!p)
            return E_OUTOFMEMORY;
        HRESULT hr = p->QueryInterface(id, out);
        p->Release();
        return hr;
    }
    IFACEMETHODIMP LockServer(BOOL lock) override { return lock ? InterlockedIncrement(&g_refs) : InterlockedDecrement(&g_refs), S_OK; }
};
static Factory g_factory;

extern "C" HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID id, void **out)
{
    return clsid == CLSID_MfaGate ? g_factory.QueryInterface(id, out) : (*out = nullptr, CLASS_E_CLASSNOTAVAILABLE);
}
extern "C" HRESULT WINAPI DllCanUnloadNow() { return g_refs ? S_FALSE : S_OK; }
extern "C" BOOL WINAPI DllMain(HINSTANCE dll, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        g_dll = dll;
        DisableThreadLibraryCalls(dll);
    }
    return TRUE;
}
