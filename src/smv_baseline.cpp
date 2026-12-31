#include "smv_baseline.h"

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <psapi.h>
#include <tbs.h>
#include <tlhelp32.h>
#include <wbemidl.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <map>
#include <set>
#include <string>
#include <vector>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "tbs.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

namespace {

using std::wstring;

static wstring Lower(wstring s)
{
    for (wchar_t& c : s) {
        c = (wchar_t)towlower(c);
    }
    return s;
}

static wstring BaseName(const wstring& path)
{
    size_t pos = path.find_last_of(L"\\/");
    return pos == wstring::npos ? path : path.substr(pos + 1);
}

static bool FileExists(const wstring& path)
{
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static bool DirExists(const wstring& path)
{
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

static wstring ExecutablePath()
{
    wchar_t buf[32768];
    DWORD n = GetModuleFileNameW(nullptr, buf,
                                 (DWORD)(sizeof(buf) / sizeof(buf[0])));
    if (n == 0 || n >= (DWORD)(sizeof(buf) / sizeof(buf[0]))) {
        return wstring();
    }
    return wstring(buf, n);
}

static wstring DirectoryOf(const wstring& path)
{
    size_t pos = path.find_last_of(L"\\/");
    if (pos == wstring::npos) {
        return wstring();
    }
    if (pos == 2 && path.size() >= 3 && path[1] == L':' &&
        (path[2] == L'\\' || path[2] == L'/')) {
        return path.substr(0, 3);
    }
    return path.substr(0, pos);
}

static wstring JoinPath(const wstring& dir, const wchar_t* leaf)
{
    wstring out = dir;
    if (!out.empty() && out.back() != L'\\' && out.back() != L'/') {
        out.push_back(L'\\');
    }
    out += leaf;
    return out;
}

static wstring EnvValue(const wchar_t* name)
{
    wchar_t buf[32768];
    DWORD n = GetEnvironmentVariableW(name, buf,
                                      (DWORD)(sizeof(buf) / sizeof(buf[0])));
    if (n == 0 || n >= (DWORD)(sizeof(buf) / sizeof(buf[0]))) {
        return wstring();
    }
    return wstring(buf, n);
}

static bool EnsureDirectory(const wstring& dir)
{
    if (dir.empty()) {
        return false;
    }
    if (DirExists(dir)) {
        return true;
    }
    if (CreateDirectoryW(dir.c_str(), nullptr)) {
        return true;
    }
    return GetLastError() == ERROR_ALREADY_EXISTS && DirExists(dir);
}

static std::vector<wstring> StateDirectories()
{
    std::vector<wstring> dirs;
    wstring local = EnvValue(L"LOCALAPPDATA");
    if (!local.empty()) {
        dirs.push_back(JoinPath(local, L"SMV"));
    }
    wstring exe_dir = DirectoryOf(ExecutablePath());
    if (!exe_dir.empty()) {
        bool duplicate = false;
        for (const wstring& d : dirs) {
            if (_wcsicmp(d.c_str(), exe_dir.c_str()) == 0) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            dirs.push_back(exe_dir);
        }
    }
    return dirs;
}

static wstring Utf8ToWide(const std::string& s)
{
    if (s.empty()) {
        return wstring();
    }
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) {
        return wstring();
    }
    wstring out((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &out[0], n);
    return out;
}

static std::string WideToUtf8(const wstring& s)
{
    if (s.empty()) {
        return std::string();
    }
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0,
                                nullptr, nullptr);
    if (n <= 0) {
        return std::string();
    }
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), &out[0], n,
                        nullptr, nullptr);
    return out;
}

static bool ReadWholeFile(const wstring& path, std::string& data)
{
    data.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER size;
    if (!GetFileSizeEx(h, &size) || size.QuadPart < 0 ||
        size.QuadPart > (LONGLONG)(2 * 1024 * 1024)) {
        CloseHandle(h);
        return false;
    }
    data.resize((size_t)size.QuadPart);
    size_t off = 0;
    while (off < data.size()) {
        DWORD chunk = (DWORD)((data.size() - off > (1u << 20))
                                  ? (1u << 20)
                                  : (data.size() - off));
        DWORD got = 0;
        if (!ReadFile(h, &data[off], chunk, &got, nullptr) || got == 0) {
            CloseHandle(h);
            data.clear();
            return false;
        }
        off += got;
    }
    CloseHandle(h);
    return true;
}

static bool WriteWholeFile(const wstring& path, const std::string& data)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    size_t off = 0;
    bool ok = true;
    while (off < data.size()) {
        DWORD chunk = (DWORD)((data.size() - off > (1u << 20))
                                  ? (1u << 20)
                                  : (data.size() - off));
        DWORD written = 0;
        if (!WriteFile(h, &data[off], chunk, &written, nullptr) ||
            written == 0) {
            ok = false;
            break;
        }
        off += written;
    }
    if (!ok) {
        DeleteFileW(path.c_str());
    }
    CloseHandle(h);
    return ok;
}

static wstring LocalTimeText()
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[64];
    swprintf_s(buf, sizeof(buf) / sizeof(buf[0]),
               L"%04u-%02u-%02u %02u:%02u:%02u",
               (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
               (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond);
    return buf;
}

static void AddCheck(SmvBaselineReport& report, SmvBaselineSeverity severity,
                     const wchar_t* id, const wchar_t* title,
                     const wstring& detail)
{
    SmvBaselineCheck c;
    c.severity = severity;
    c.id = id;
    c.title = title;
    c.detail = detail;
    report.checks.push_back(std::move(c));
}

static const wchar_t* SeverityLabel(SmvBaselineSeverity severity)
{
    switch (severity) {
    case SMV_BL_FAIL: return L"不合格";
    case SMV_BL_WARN: return L"警告";
    case SMV_BL_INFO: return L"信息";
    default: return L"通过";
    }
}

static bool IsElevated()
{
    HANDLE token = nullptr;
    TOKEN_ELEVATION elevation;
    DWORD size = 0;
    bool result = false;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    ZeroMemory(&elevation, sizeof(elevation));
    if (GetTokenInformation(token, TokenElevation, &elevation,
                            sizeof(elevation), &size)) {
        result = elevation.TokenIsElevated != 0;
    }
    CloseHandle(token);
    return result;
}

static bool EnablePrivilege(const wchar_t* name)
{
    HANDLE token = nullptr;
    LUID luid;
    TOKEN_PRIVILEGES tp;
    bool ok = false;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        ZeroMemory(&tp, sizeof(tp));
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr,
                                  nullptr) &&
            GetLastError() == ERROR_SUCCESS) {
            ok = true;
        }
    }
    CloseHandle(token);
    return ok;
}

static const wchar_t* TrustErrorText(LONG status)
{
    switch ((DWORD)status) {
    case (DWORD)TRUST_E_NOSIGNATURE:
        return L"文件没有有效签名";
    case (DWORD)TRUST_E_SUBJECT_FORM_UNKNOWN:
        return L"签名主题格式未知";
    case (DWORD)TRUST_E_PROVIDER_UNKNOWN:
        return L"签名提供程序未知";
    case (DWORD)TRUST_E_BAD_DIGEST:
        return L"文件内容与签名不一致（可能被修改）";
    case (DWORD)CERT_E_UNTRUSTEDROOT:
        return L"证书链不可信（受信任根证书未安装或不受信任）";
    case (DWORD)CERT_E_EXPIRED:
        return L"签名证书已过期";
    case (DWORD)CERT_E_CHAINING:
        return L"证书链构建失败";
    default:
        return L"签名校验失败";
    }
}

static bool VerifyFileSignature(const wstring& path, wstring& detail)
{
    if (!FileExists(path)) {
        detail = L"文件不存在";
        return false;
    }
    WINTRUST_FILE_INFO file_info;
    ZeroMemory(&file_info, sizeof(file_info));
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = path.c_str();

    WINTRUST_DATA data;
    ZeroMemory(&data, sizeof(data));
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file_info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    data.dwUIContext = WTD_UICONTEXT_EXECUTE;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &action, &data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)WinVerifyTrust(nullptr, &action, &data);

    if (status == ERROR_SUCCESS) {
        detail = L"签名有效且证书受信任";
        return true;
    }
    wchar_t msg[256];
    swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
               L"%s（0x%08lX）", TrustErrorText(status),
               (unsigned long)status);
    detail = msg;
    return false;
}

static bool QueryDebugger(wstring& indicators)
{
    bool found = false;
    indicators.clear();
    if (IsDebuggerPresent()) {
        indicators += L"IsDebuggerPresent；";
        found = true;
    }
    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote) {
        indicators += L"CheckRemoteDebuggerPresent；";
        found = true;
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        typedef LONG (NTAPI *NtQueryInformationProcessFn)(
            HANDLE, ULONG, PVOID, ULONG, PULONG);
        NtQueryInformationProcessFn query =
            (NtQueryInformationProcessFn)(void*)GetProcAddress(
                ntdll, "NtQueryInformationProcess");
        if (query) {
            ULONG_PTR debug_port = 0;
            if (query(GetCurrentProcess(), 7, &debug_port,
                      (ULONG)sizeof(debug_port), nullptr) == 0 &&
                debug_port != 0) {
                indicators += L"ProcessDebugPort；";
                found = true;
            }
            HANDLE debug_object = nullptr;
            LONG s = query(GetCurrentProcess(), 0x1E, &debug_object,
                           (ULONG)sizeof(debug_object), nullptr);
            if (s == 0 && debug_object != nullptr) {
                indicators += L"ProcessDebugObjectHandle；";
                found = true;
                CloseHandle(debug_object);
            } else if (s == 0xC0000353 && debug_object != nullptr) {
                CloseHandle(debug_object);
            }
            ULONG debug_flags = 1;
            if (query(GetCurrentProcess(), 0x1F, &debug_flags,
                      (ULONG)sizeof(debug_flags), nullptr) == 0 &&
                debug_flags == 0) {
                indicators += L"ProcessDebugFlags；";
                found = true;
            }
        }

        typedef LONG (WINAPI *NtQuerySystemInformationFn)(
            ULONG, PVOID, ULONG, PULONG);
        NtQuerySystemInformationFn sys_query =
            (NtQuerySystemInformationFn)(void*)GetProcAddress(
                ntdll, "NtQuerySystemInformation");
        if (sys_query) {
            struct KernelDebugInfo {
                BOOLEAN enabled;
                BOOLEAN not_present;
            } info{};
            if (sys_query(35, &info, (ULONG)sizeof(info), nullptr) == 0 &&
                info.enabled && !info.not_present) {
                indicators += L"内核调试器已启用；";
                found = true;
            }
        }
    }
    return found;
}

static bool IsSecuritySoftwareName(const wstring& lower_name)
{
    static const wchar_t* const names[] = {
        L"msmpeng.exe", L"nissrv.exe", L"mpdefendercoreservice.exe",
        L"securityhealthservice.exe", L"securityhealthsystray.exe",
        L"sgrmbroker.exe", L"smartscreen.exe",
        L"hipsdaemon.exe", L"hipstray.exe", L"hipsmain.exe", L"wsctrlsvc.exe",
        L"360tray.exe", L"360safe.exe", L"360sd.exe", L"zhudongfangyu.exe",
        L"qqpctray.exe", L"qqpcrtp.exe",
        L"avp.exe", L"avpui.exe", L"ekrn.exe", L"egui.exe",
        L"vsserv.exe", L"bdagent.exe", L"bdredline.exe",
        L"mcshield.exe", L"mcapexe.exe", L"mfevtps.exe",
        L"ccsvchst.exe", L"smc.exe", L"pccntmon.exe", L"tmccsf.exe",
        L"avastsvc.exe", L"avastui.exe", L"avgwdsvc.exe", L"mbamservice.exe",
        L"csfalconservice.exe", L"sentinelone.exe", L"cylancesvc.exe",
        L"elastic-endpoint.exe"
    };
    for (const wchar_t* n : names) {
        if (lower_name == n) {
            return true;
        }
    }
    return false;
}

static bool IsSystemProcessName(const wstring& lower_name)
{
    static const wchar_t* const names[] = {
        L"system", L"system idle process", L"registry", L"memory compression",
        L"secure system", L"smss.exe", L"csrss.exe", L"wininit.exe",
        L"services.exe", L"lsass.exe", L"winlogon.exe", L"svchost.exe",
        L"dwm.exe", L"fontdrvhost.exe", L"spoolsv.exe", L"taskhostw.exe",
        L"sihost.exe", L"runtimebroker.exe", L"searchindexer.exe",
        L"wmiprvse.exe"
    };
    for (const wchar_t* n : names) {
        if (lower_name == n) {
            return true;
        }
    }
    return false;
}

static wstring ProcessBaseName(DWORD pid)
{
    if (pid == 4) {
        return L"System";
    }
    if (pid == 0) {
        return L"System Idle Process";
    }
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) {
        wchar_t buf[64];
        swprintf_s(buf, sizeof(buf) / sizeof(buf[0]), L"PID %lu",
                   (unsigned long)pid);
        return buf;
    }
    wchar_t path[32768];
    DWORD size = (DWORD)(sizeof(path) / sizeof(path[0]));
    wstring result;
    if (QueryFullProcessImageNameW(h, 0, path, &size) && size > 0) {
        result = BaseName(wstring(path, size));
    } else {
        wchar_t buf[64];
        swprintf_s(buf, sizeof(buf) / sizeof(buf[0]), L"PID %lu",
                   (unsigned long)pid);
        result = buf;
    }
    CloseHandle(h);
    return result;
}

static bool IsSecurityProcess(const wstring& name)
{
    wstring lower = Lower(name);
    return IsSecuritySoftwareName(lower) || IsSystemProcessName(lower);
}

static bool HasSecuritySoftware(wstring& found_names, bool& enumeration_ok,
                                int& process_count)
{
    found_names.clear();
    enumeration_ok = false;
    process_count = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return false;
    }
    PROCESSENTRY32W pe;
    ZeroMemory(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        enumeration_ok = true;
        do {
            process_count++;
            wstring name = Lower(pe.szExeFile);
            if (IsSecuritySoftwareName(name)) {
                if (found_names.find(name) == wstring::npos) {
                    if (!found_names.empty()) {
                        found_names += L", ";
                    }
                    found_names += name;
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return !found_names.empty();
}

struct HandleSnapshotEntry {
    void* object;
    ULONG_PTR unique_pid;
    ULONG_PTR handle_value;
    ULONG granted_access;
    USHORT creator_backtrace;
    USHORT object_type_index;
    ULONG handle_attributes;
    ULONG reserved;
};

struct HandleSnapshotHeader {
    ULONG_PTR number_of_handles;
    ULONG_PTR reserved;
    HandleSnapshotEntry entries[1];
};

static bool QuerySystemHandles(std::vector<unsigned char>& buffer,
                               ULONG_PTR& count, wstring& error)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        error = L"无法加载 ntdll";
        return false;
    }
    typedef LONG (WINAPI *NtQuerySystemInformationFn)(
        ULONG, PVOID, ULONG, PULONG);
    NtQuerySystemInformationFn query =
        (NtQuerySystemInformationFn)(void*)GetProcAddress(
            ntdll, "NtQuerySystemInformation");
    if (!query) {
        error = L"NtQuerySystemInformation 不可用";
        return false;
    }
    size_t capacity = 1u << 20;
    for (int attempt = 0; attempt < 8; attempt++) {
        buffer.resize(capacity);
        ULONG wanted = 0;
        LONG status = query(64, buffer.data(), (ULONG)capacity, &wanted);
        if (status == 0) {
            if (buffer.size() < sizeof(HandleSnapshotHeader)) {
                error = L"句柄快照过小";
                return false;
            }
            HandleSnapshotHeader* h =
                (HandleSnapshotHeader*)buffer.data();
            count = h->number_of_handles;
            return true;
        }
        if (status != (LONG)0xC0000004 && status != (LONG)0xC0000023) {
            wchar_t msg[128];
            swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
                       L"NtQuerySystemInformation(0x%08lX)", (unsigned long)status);
            error = msg;
            return false;
        }
        size_t next = wanted ? (size_t)wanted + 65536 : capacity * 2;
        if (next <= capacity) {
            next = capacity * 2;
        }
        if (next > (64u << 20)) {
            error = L"句柄快照过大";
            return false;
        }
        capacity = next;
    }
    error = L"句柄快照无法稳定读取";
    return false;
}

static void AddDetailProcess(std::wstring& detail, const wstring& name,
                             DWORD pid, ULONG access)
{
    if (!detail.empty()) {
        detail += L"；";
    }
    wchar_t buf[128];
    swprintf_s(buf, sizeof(buf) / sizeof(buf[0]),
               L"%s (PID %lu, access=0x%08lX)",
               name.c_str(), (unsigned long)pid, (unsigned long)access);
    detail += buf;
}

static SmvBaselineCheck CheckSuspiciousHandles()
{
    SmvBaselineCheck check;
    check.id = L"handles";
    check.title = L"进程内存访问";
    wstring detail;
    std::vector<unsigned char> buffer;
    ULONG_PTR count = 0;
    wstring error;

    EnablePrivilege(L"SeDebugPrivilege");
    HANDLE self = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                              GetCurrentProcessId());
    if (!self) {
        check.severity = SMV_BL_WARN;
        check.detail = L"无法打开当前进程句柄以进行访问检查";
        return check;
    }
    if (!QuerySystemHandles(buffer, count, error)) {
        CloseHandle(self);
        check.severity = SMV_BL_WARN;
        check.detail = L"无法枚举系统句柄（需要管理员/SeDebugPrivilege）：" + error;
        return check;
    }
    HandleSnapshotHeader* snapshot =
        (HandleSnapshotHeader*)buffer.data();
    void* self_object = nullptr;
    DWORD self_pid = GetCurrentProcessId();
    ULONG_PTR self_handle = (ULONG_PTR)self;
    for (ULONG_PTR i = 0; i < count; i++) {
        const HandleSnapshotEntry& e = snapshot->entries[i];
        if (e.unique_pid == (ULONG_PTR)self_pid &&
            e.handle_value == self_handle) {
            self_object = e.object;
            break;
        }
    }
    CloseHandle(self);
    if (!self_object) {
        check.severity = SMV_BL_WARN;
        check.detail = L"未能在系统句柄快照中定位当前进程对象";
        return check;
    }

    const ULONG dangerous = PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
                            PROCESS_VM_READ | PROCESS_VM_WRITE |
                            PROCESS_DUP_HANDLE | PROCESS_SET_INFORMATION |
                            PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE |
                            PROCESS_CREATE_PROCESS;
    std::map<DWORD, ULONG> owners;
    for (ULONG_PTR i = 0; i < count; i++) {
        const HandleSnapshotEntry& e = snapshot->entries[i];
        if (e.object != self_object || e.unique_pid == (ULONG_PTR)self_pid) {
            continue;
        }
        if ((e.granted_access & dangerous) == 0) {
            continue;
        }
        DWORD owner = (DWORD)e.unique_pid;
        owners[owner] |= e.granted_access;
    }

    for (const auto& item : owners) {
        DWORD pid = item.first;
        wstring name = ProcessBaseName(pid);
        if (IsSecurityProcess(name)) {
            continue;
        }
        AddDetailProcess(detail, name, pid, item.second);
    }
    if (detail.empty()) {
        check.severity = SMV_BL_PASS;
        check.detail = L"未发现非白名单进程持有高危内存/线程访问句柄";
    } else {
        check.severity = SMV_BL_FAIL;
        check.detail = L"发现非白名单进程持有高危访问句柄：" + detail;
    }
    return check;
}

static bool ReadDword(HKEY root, const wchar_t* subkey, const wchar_t* value,
                      DWORD& out)
{
    DWORD size = sizeof(out);
    DWORD type = 0;
    LONG r = RegGetValueW(root, subkey, value, RRF_RT_REG_DWORD, &type, &out,
                          &size);
    return r == ERROR_SUCCESS && size == sizeof(out);
}

static bool ReadMultiString(HKEY root, const wchar_t* subkey,
                            const wchar_t* value, wstring& first_entry)
{
    first_entry.clear();
    DWORD type = 0;
    DWORD size = 0;
    LONG r = RegGetValueW(root, subkey, value, RRF_RT_REG_MULTI_SZ, &type,
                          nullptr, &size);
    if (r != ERROR_SUCCESS || size < sizeof(wchar_t) || size > (1u << 20)) {
        return false;
    }
    std::vector<wchar_t> buf((size_t)size / sizeof(wchar_t) + 2, L'\0');
    r = RegGetValueW(root, subkey, value, RRF_RT_REG_MULTI_SZ, &type,
                     buf.data(), &size);
    if (r != ERROR_SUCCESS) {
        return false;
    }
    first_entry = buf.data();
    return true;
}

static bool KeyHasValues(HKEY root, const wchar_t* subkey)
{
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return false;
    }
    DWORD values = 0;
    DWORD subkeys = 0;
    LONG r = RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &subkeys, nullptr,
                              nullptr, &values, nullptr, nullptr, nullptr,
                              nullptr);
    RegCloseKey(key);
    return r == ERROR_SUCCESS && values > 0;
}

static bool KeyHasSubkey(HKEY root, const wchar_t* subkey, const wchar_t* child)
{
    wstring path = wstring(subkey) + L"\\" + child;
    HKEY key = nullptr;
    LONG r = RegOpenKeyExW(root, path.c_str(), 0, KEY_READ, &key);
    if (r == ERROR_SUCCESS) {
        RegCloseKey(key);
        return true;
    }
    return false;
}

static SmvBaselineCheck CheckVulnerableDrivers()
{
    SmvBaselineCheck check;
    check.id = L"drivers";
    check.title = L"已知漏洞驱动";
    LPVOID bases[2048];
    DWORD needed = 0;
    if (!EnumDeviceDrivers(bases, sizeof(bases), &needed)) {
        check.severity = SMV_BL_WARN;
        wchar_t buf[128];
        swprintf_s(buf, sizeof(buf) / sizeof(buf[0]),
                   L"无法枚举已加载驱动（Win32 error %lu）",
                   (unsigned long)GetLastError());
        check.detail = buf;
        return check;
    }
    DWORD count = needed / (DWORD)sizeof(LPVOID);
    if (count > sizeof(bases) / sizeof(bases[0])) {
        count = (DWORD)(sizeof(bases) / sizeof(bases[0]));
    }
    static const wchar_t* const known[] = {
        L"iqvw64e.sys", L"iqvw32.sys", L"rtcore64.sys", L"rtcore32.sys",
        L"gdrv.sys", L"gdrv2.sys", L"msio64.sys", L"msio32.sys",
        L"asupio.sys", L"asusio.sys", L"winio64.sys", L"winio.sys",
        L"winio32.sys", L"winio32a.sys", L"winring0x64.sys",
        L"winring0.sys", L"winring0x32.sys", L"dbutil_2_3.sys",
        L"pcdsrvc_x64.sys", L"cpuz_x64.sys", L"cpuz140_x64.sys",
        L"cpuz141_x64.sys", L"cpuz149_x64.sys", L"ene.sys",
        L"speedfan.sys", L"kprocesshacker.sys", L"kprocesshacker2.sys"
    };
    wstring hits;
    for (DWORD i = 0; i < count; i++) {
        wchar_t name[512] = {0};
        if (!GetDeviceDriverBaseNameW(bases[i], name,
                                      (DWORD)(sizeof(name) / sizeof(name[0]))) ||
            !name[0]) {
            continue;
        }
        wstring lower = Lower(name);
        for (const wchar_t* k : known) {
            if (lower == k) {
                if (!hits.empty()) {
                    hits += L", ";
                }
                hits += lower;
                break;
            }
        }
    }
    if (hits.empty()) {
        check.severity = SMV_BL_PASS;
        check.detail = L"未命中内置的高风险驱动名单";
    } else {
        check.severity = SMV_BL_FAIL;
        check.detail = L"命中已知高风险驱动，请核对版本/来源：" + hits;
    }
    return check;
}

static SmvBaselineCheck CheckDriverBlocklist()
{
    SmvBaselineCheck check;
    check.id = L"driver_blocklist";
    check.title = L"漏洞驱动阻止列表";
    DWORD enabled = 0;
    if (ReadDword(HKEY_LOCAL_MACHINE,
                  L"SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
                  L"VulnerableDriverBlocklistEnable", enabled)) {
        if (enabled) {
            check.severity = SMV_BL_PASS;
            check.detail = L"VulnerableDriverBlocklistEnable=1";
        } else {
            check.severity = SMV_BL_WARN;
            check.detail = L"Microsoft 漏洞驱动阻止列表已关闭";
        }
    } else {
        check.severity = SMV_BL_INFO;
        check.detail = L"未能读取阻止列表开关（可能由系统策略管理）";
    }
    return check;
}

static SmvBaselineCheck CheckRegistryToggle(const wchar_t* id, const wchar_t* title,
                                            const wchar_t* subkey, const wchar_t* value,
                                            const wchar_t* pass_detail,
                                            const wchar_t* fail_detail)
{
    SmvBaselineCheck check;
    check.id = id;
    check.title = title;
    DWORD enabled = 0;
    if (ReadDword(HKEY_LOCAL_MACHINE, subkey, value, enabled)) {
        if (enabled) {
            check.severity = SMV_BL_PASS;
            check.detail = pass_detail;
        } else {
            check.severity = SMV_BL_WARN;
            check.detail = fail_detail;
        }
    } else {
        check.severity = SMV_BL_INFO;
        check.detail = L"未能读取注册表开关（可能由固件/策略决定）";
    }
    return check;
}

static SmvBaselineCheck CheckSecureBoot()
{
    return CheckRegistryToggle(
        L"secure_boot", L"安全启动",
        L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
        L"UEFISecureBootEnabled",
        L"UEFI 安全启动已启用",
        L"UEFI 安全启动未启用");
}

static SmvBaselineCheck CheckHvci()
{
    return CheckRegistryToggle(
        L"hvci", L"内存完整性",
        L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
        L"Enabled",
        L"Hypervisor Enforced Code Integrity 已启用",
        L"Hypervisor Enforced Code Integrity 未启用");
}

static SmvBaselineCheck CheckSystemGuard()
{
    return CheckRegistryToggle(
        L"system_guard", L"固件保护",
        L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\SystemGuard",
        L"Enabled",
        L"System Guard 已启用（固件/平台保护）",
        L"System Guard 未启用（固件/平台保护）");
}

static const wchar_t* DumpTypeText(DWORD type)
{
    switch (type) {
    case 0: return L"禁用";
    case 1: return L"完整内存转储";
    case 2: return L"内核内存转储";
    case 3: return L"小内存转储";
    case 7: return L"自动内存转储";
    default: return L"其他";
    }
}

static SmvBaselineCheck CheckCrashDump()
{
    SmvBaselineCheck check;
    check.id = L"crash_dump";
    check.title = L"系统崩溃转储";
    DWORD enabled = 0;
    if (ReadDword(HKEY_LOCAL_MACHINE,
                  L"SYSTEM\\CurrentControlSet\\Control\\CrashControl",
                  L"CrashDumpEnabled", enabled)) {
        if (enabled == 0) {
            check.severity = SMV_BL_PASS;
            check.detail = L"CrashDumpEnabled=0";
        } else {
            check.severity = SMV_BL_WARN;
            wchar_t buf[160];
            swprintf_s(buf, sizeof(buf) / sizeof(buf[0]),
                       L"CrashDumpEnabled=%lu（%s）；崩溃时系统可能写入内存转储",
                       (unsigned long)enabled, DumpTypeText(enabled));
            check.detail = buf;
        }
    } else {
        check.severity = SMV_BL_INFO;
        check.detail = L"未能读取 CrashDumpEnabled";
    }
    return check;
}

static SmvBaselineCheck CheckWerDumps()
{
    SmvBaselineCheck check;
    check.id = L"wer_dumps";
    check.title = L"WER 本地转储";
    const wchar_t* base =
        L"SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\LocalDumps";
    bool global_hklm = KeyHasValues(HKEY_LOCAL_MACHINE, base);
    bool global_hkcu = KeyHasValues(HKEY_CURRENT_USER, base);
    bool smv_hklm = KeyHasSubkey(HKEY_LOCAL_MACHINE, base, L"smv_gui.exe");
    bool smv_hkcu = KeyHasSubkey(HKEY_CURRENT_USER, base, L"smv_gui.exe");
    if (global_hklm || global_hkcu || smv_hklm || smv_hkcu) {
        check.severity = SMV_BL_WARN;
        wstring detail = L"检测到 WER LocalDumps 全局或 SMV 专用配置：";
        if (global_hklm) detail += L"HKLM 全局；";
        if (global_hkcu) detail += L"HKCU 全局；";
        if (smv_hklm) detail += L"HKLM smv_gui.exe；";
        if (smv_hkcu) detail += L"HKCU smv_gui.exe；";
        check.detail = detail;
    } else {
        check.severity = SMV_BL_PASS;
        check.detail = L"未检测到 SMV 专用或全局 WER LocalDumps 配置";
    }
    return check;
}

static SmvBaselineCheck CheckPagefile()
{
    SmvBaselineCheck check;
    check.id = L"pagefile";
    check.title = L"页文件";
    wstring first;
    if (ReadMultiString(HKEY_LOCAL_MACHINE,
                        L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
                        L"PagingFiles", first) && !first.empty()) {
        check.severity = SMV_BL_WARN;
        check.detail = L"系统页文件启用：" + first;
    } else {
        check.severity = SMV_BL_PASS;
        check.detail = L"未检测到系统页文件配置";
    }
    return check;
}

static SmvBaselineCheck CheckHibernation()
{
    SmvBaselineCheck check;
    check.id = L"hibernation";
    check.title = L"休眠";
    DWORD enabled = 0;
    bool have_value = ReadDword(HKEY_LOCAL_MACHINE,
                                L"SYSTEM\\CurrentControlSet\\Control\\Power",
                                L"HibernateEnabled", enabled);
    bool file_present = FileExists(L"C:\\hiberfil.sys");
    if ((have_value && enabled != 0) || file_present) {
        check.severity = SMV_BL_WARN;
        if (have_value) {
            check.detail = enabled ? L"HibernateEnabled=1"
                                   : L"检测到 C:\\hiberfil.sys";
        } else {
            check.detail = L"检测到 C:\\hiberfil.sys";
        }
    } else {
        check.severity = SMV_BL_PASS;
        check.detail = L"未检测到生效的休眠文件/开关";
    }
    return check;
}

static SmvBaselineCheck CheckTpm()
{
    SmvBaselineCheck check;
    check.id = L"tpm";
    check.title = L"TPM";
    TPM_DEVICE_INFO ti;
    ZeroMemory(&ti, sizeof(ti));
    TBS_RESULT tr = Tbsi_GetDeviceInfo((UINT32)sizeof(ti), &ti);
    if (tr != TBS_SUCCESS) {
        wchar_t buf[160];
        swprintf_s(buf, sizeof(buf) / sizeof(buf[0]),
                   L"TPM 不可用/未就绪（Tbsi_GetDeviceInfo=0x%08lX）；"
                   L"无法离线评估固件漏洞",
                   (unsigned long)tr);
        check.severity = SMV_BL_WARN;
        check.detail = buf;
    } else if (ti.tpmVersion == TPM_VERSION_20) {
        check.severity = SMV_BL_PASS;
        check.detail = L"TPM 2.0 可用；固件漏洞需按 OEM/微软公告另行评估";
    } else if (ti.tpmVersion == TPM_VERSION_12) {
        check.severity = SMV_BL_WARN;
        check.detail = L"检测到 TPM 1.2，已过时；请评估升级/禁用";
    } else {
        wchar_t buf[128];
        swprintf_s(buf, sizeof(buf) / sizeof(buf[0]),
                   L"TPM 版本无法识别（0x%lX）", (unsigned long)ti.tpmVersion);
        check.severity = SMV_BL_WARN;
        check.detail = buf;
    }
    return check;
}

static SmvBaselineCheck CheckSecuritySoftware()
{
    SmvBaselineCheck check;
    check.id = L"security_software";
    check.title = L"安全软件";
    wstring names;
    bool ok = false;
    int process_count = 0;
    bool found = HasSecuritySoftware(names, ok, process_count);
    if (!ok) {
        check.severity = SMV_BL_WARN;
        check.detail = L"无法枚举安全软件进程";
    } else if (found) {
        check.severity = SMV_BL_PASS;
        check.detail = L"发现安全软件进程：" + names;
    } else {
        check.severity = SMV_BL_WARN;
        wchar_t buf[160];
        swprintf_s(buf, sizeof(buf) / sizeof(buf[0]),
                   L"未发现常见安全软件进程（共枚举到 %d 个进程）",
                   process_count);
        check.detail = buf;
    }
    return check;
}

} /* namespace */

bool smv_baseline_is_admin()
{
    return IsElevated();
}

bool smv_baseline_collect(SmvBaselineReport& report)
{
    report = SmvBaselineReport{};
    report.time_text = LocalTimeText();

    bool admin = IsElevated();
    AddCheck(report, admin ? SMV_BL_PASS : SMV_BL_WARN, L"admin",
             L"管理员权限",
             admin ? L"当前进程已以管理员身份运行"
                   : L"当前未以管理员身份运行；部分检查/证书安装可能需要 UAC 提升");

    {
        wstring exe = ExecutablePath();
        wstring dll = JoinPath(DirectoryOf(exe), L"smv_ghidra.dll");
        wstring exe_detail, dll_detail;
        bool exe_ok = VerifyFileSignature(exe, exe_detail);
        bool dll_ok = VerifyFileSignature(dll, dll_detail);
        SmvBaselineSeverity sev = (exe_ok && dll_ok) ? SMV_BL_PASS : SMV_BL_FAIL;
        wstring detail = L"smv_gui.exe：" + exe_detail + L"；smv_ghidra.dll：" + dll_detail;
        AddCheck(report, sev, L"signature", L"自身签名", detail);
    }

    {
        wstring indicators;
        bool debugged = QueryDebugger(indicators);
        if (debugged) {
            AddCheck(report, SMV_BL_FAIL, L"debugger", L"进程调试/附加",
                     L"检测到调试器指示：" + indicators);
        } else {
            AddCheck(report, SMV_BL_PASS, L"debugger", L"进程调试/附加",
                     L"未检测到用户态/内核态调试器");
        }
    }

    {
        SmvBaselineCheck c = CheckSuspiciousHandles();
        AddCheck(report, c.severity, c.id.c_str(), c.title.c_str(), c.detail);
    }

    {
        SmvBaselineCheck c = CheckVulnerableDrivers();
        AddCheck(report, c.severity, c.id.c_str(), c.title.c_str(), c.detail);
    }
    {
        SmvBaselineCheck c = CheckDriverBlocklist();
        AddCheck(report, c.severity, c.id.c_str(), c.title.c_str(), c.detail);
    }
    {
        SmvBaselineCheck c = CheckSecureBoot();
        AddCheck(report, c.severity, c.id.c_str(), c.title.c_str(), c.detail);
    }
    {
        SmvBaselineCheck c = CheckHvci();
        AddCheck(report, c.severity, c.id.c_str(), c.title.c_str(), c.detail);
    }
    {
        SmvBaselineCheck c = CheckSystemGuard();
        AddCheck(report, c.severity, c.id.c_str(), c.title.c_str(), c.detail);
    }
    {
        SmvBaselineCheck c = CheckCrashDump();
        AddCheck(report, c.severity, c.id.c_str(), c.title.c_str(), c.detail);
    }
    {
        SmvBaselineCheck c = CheckWerDumps();
        AddCheck(report, c.severity, c.id.c_str(), c.title.c_str(), c.detail);
    }
    {
        SmvBaselineCheck c = CheckPagefile();
        AddCheck(report, c.severity, c.id.c_str(), c.title.c_str(), c.detail);
    }
    {
        SmvBaselineCheck c = CheckHibernation();
        AddCheck(report, c.severity, c.id.c_str(), c.title.c_str(), c.detail);
    }
    {
        SmvBaselineCheck c = CheckTpm();
        AddCheck(report, c.severity, c.id.c_str(), c.title.c_str(), c.detail);
    }
    {
        SmvBaselineCheck c = CheckSecuritySoftware();
        AddCheck(report, c.severity, c.id.c_str(), c.title.c_str(), c.detail);
    }

    report.passes = 0;
    report.warnings = 0;
    report.failures = 0;
    for (const SmvBaselineCheck& c : report.checks) {
        if (c.severity == SMV_BL_FAIL) {
            report.failures++;
        } else if (c.severity == SMV_BL_WARN) {
            report.warnings++;
        } else if (c.severity == SMV_BL_PASS) {
            report.passes++;
        }
    }
    wchar_t head[512];
    swprintf_s(head, sizeof(head) / sizeof(head[0]),
               L"SMV 安全基线自检\r\n"
               L"时间：%s\r\n"
               L"结果：%d 项不合格 / %d 项警告 / %d 项通过\r\n"
               L"说明：本地只读启发式基线，不是完整漏洞扫描器；"
               L"固件漏洞（如 TPM）和未知内核漏洞需额外评估。\r\n\r\n",
               report.time_text.c_str(), report.failures, report.warnings,
               report.passes);
    report.text = head;
    report.issue_signature.clear();
    for (const SmvBaselineCheck& c : report.checks) {
        wchar_t line[1024];
        swprintf_s(line, sizeof(line) / sizeof(line[0]),
                   L"[%s] %s：%s\r\n", SeverityLabel(c.severity),
                   c.title.c_str(), c.detail.c_str());
        report.text += line;
        if (!report.issue_signature.empty()) {
            report.issue_signature += L"|";
        }
        report.issue_signature += c.id;
        report.issue_signature += L":";
        report.issue_signature += std::to_wstring((int)c.severity);
    }
    return true;
}

bool smv_baseline_save_last(const SmvBaselineReport& report,
                            wstring& path, wstring& error)
{
    path.clear();
    error.clear();
    std::string header = "SMV-BASELINE 1\r\n";
    std::string body = WideToUtf8(report.text);
    std::string data = header + body;
    for (const wstring& dir : StateDirectories()) {
        if (!EnsureDirectory(dir)) {
            continue;
        }
        wstring candidate = JoinPath(dir, L"baseline.txt");
        if (WriteWholeFile(candidate, data)) {
            path = candidate;
            return true;
        }
    }
    error = L"无法写入自检记录文件";
    return false;
}

bool smv_baseline_load_last(wstring& text, wstring& path)
{
    text.clear();
    path.clear();
    for (const wstring& dir : StateDirectories()) {
        wstring candidate = JoinPath(dir, L"baseline.txt");
        std::string data;
        if (!ReadWholeFile(candidate, data)) {
            continue;
        }
        const char* marker = "SMV-BASELINE 1";
        size_t marker_len = strlen(marker);
        if (data.size() < marker_len ||
            data.compare(0, marker_len, marker) != 0) {
            continue;
        }
        size_t start = marker_len;
        while (start < data.size() && (data[start] == '\r' || data[start] == '\n')) {
            start++;
        }
        text = Utf8ToWide(data.substr(start));
        path = candidate;
        return true;
    }
    return false;
}

wstring smv_baseline_format_details(const SmvBaselineReport& current,
                                    const wstring& last_text,
                                    const wstring& last_path)
{
    wstring out = L"===== 本次自检 =====\r\n";
    out += current.text;
    out += L"\r\n===== 上次自检 =====\r\n";
    if (last_text.empty()) {
        out += L"暂无上次自检记录。\r\n";
    } else {
        if (!last_path.empty()) {
            out += L"记录文件：" + last_path + L"\r\n\r\n";
        }
        out += last_text;
    }
    return out;
}

static wstring TrimReportLine(const wstring& s)
{
    size_t a = 0;
    size_t b = s.size();
    while (a < b && (s[a] == L' ' || s[a] == L'\t' || s[a] == L'\r' ||
                     s[a] == L'\n' || s[a] == L'\u3000')) {
        a++;
    }
    while (b > a && (s[b - 1] == L' ' || s[b - 1] == L'\t' ||
                     s[b - 1] == L'\r' || s[b - 1] == L'\n' ||
                     s[b - 1] == L'\u3000')) {
        b--;
    }
    return s.substr(a, b - a);
}

static bool StartsWithText(const wstring& s, const wchar_t* prefix)
{
    size_t n = wcslen(prefix);
    return s.size() >= n && s.compare(0, n, prefix) == 0;
}

static const wchar_t* KnownBaselineId(const wstring& title)
{
    struct Entry {
        const wchar_t* title;
        const wchar_t* id;
    };
    static const Entry entries[] = {
        {L"管理员权限", L"admin"},
        {L"自身签名", L"signature"},
        {L"进程调试/附加", L"debugger"},
        {L"进程内存访问", L"handles"},
        {L"已知漏洞驱动", L"drivers"},
        {L"漏洞驱动阻止列表", L"driver_blocklist"},
        {L"安全启动", L"secure_boot"},
        {L"内存完整性", L"hvci"},
        {L"固件保护", L"system_guard"},
        {L"系统崩溃转储", L"crash_dump"},
        {L"WER 本地转储", L"wer_dumps"},
        {L"页文件", L"pagefile"},
        {L"休眠", L"hibernation"},
        {L"TPM", L"tpm"},
        {L"安全软件", L"security_software"}
    };
    for (const Entry& e : entries) {
        if (title == e.title) {
            return e.id;
        }
    }
    return nullptr;
}

bool smv_baseline_parse_report(const wstring& text, SmvBaselineReport& report)
{
    report = SmvBaselineReport{};
    report.text = text;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find_first_of(L"\r\n", pos);
        if (end == wstring::npos) {
            end = text.size();
        }
        wstring line = text.substr(pos, end - pos);
        if (StartsWithText(line, L"时间")) {
            size_t colon = line.find_first_of(L"：:");
            if (colon != wstring::npos) {
                report.time_text = TrimReportLine(line.substr(colon + 1));
            }
        } else {
            struct SeverityPrefix {
                const wchar_t* prefix;
                SmvBaselineSeverity severity;
            };
            static const SeverityPrefix prefixes[] = {
                {L"[不合格] ", SMV_BL_FAIL},
                {L"[警告] ", SMV_BL_WARN},
                {L"[信息] ", SMV_BL_INFO},
                {L"[通过] ", SMV_BL_PASS}
            };
            for (const SeverityPrefix& p : prefixes) {
                if (!StartsWithText(line, p.prefix)) {
                    continue;
                }
                wstring rest = line.substr(wcslen(p.prefix));
                size_t colon = rest.find_first_of(L"：:");
                SmvBaselineCheck check;
                check.severity = p.severity;
                if (colon == wstring::npos) {
                    check.title = TrimReportLine(rest);
                } else {
                    check.title = TrimReportLine(rest.substr(0, colon));
                    check.detail = TrimReportLine(rest.substr(colon + 1));
                }
                if (!check.title.empty()) {
                    const wchar_t* known = KnownBaselineId(check.title);
                    if (known) {
                        check.id = known;
                    } else {
                        check.id = L"legacy_" +
                            std::to_wstring((unsigned long long)report.checks.size());
                    }
                    report.checks.push_back(std::move(check));
                }
                break;
            }
        }
        if (end >= text.size()) {
            break;
        }
        if (text[end] == L'\r' && end + 1 < text.size() &&
            text[end + 1] == L'\n') {
            pos = end + 2;
        } else {
            pos = end + 1;
        }
    }
    if (report.checks.empty()) {
        return false;
    }
    report.passes = 0;
    report.warnings = 0;
    report.failures = 0;
    report.issue_signature.clear();
    for (const SmvBaselineCheck& c : report.checks) {
        if (c.severity == SMV_BL_FAIL) {
            report.failures++;
        } else if (c.severity == SMV_BL_WARN) {
            report.warnings++;
        } else if (c.severity == SMV_BL_PASS) {
            report.passes++;
        }
        if (!report.issue_signature.empty()) {
            report.issue_signature += L"|";
        }
        report.issue_signature += c.id;
        report.issue_signature += L":";
        report.issue_signature += std::to_wstring((int)c.severity);
    }
    return true;
}

bool smv_baseline_load_settings(bool& auto_startup, bool& auto_import,
                                bool& auto_periodic)
{
    auto_startup = true;
    auto_import = true;
    auto_periodic = true;
    const char* marker = "SMV-BASELINE-SETTINGS 1";
    for (const wstring& dir : StateDirectories()) {
        std::string data;
        if (!ReadWholeFile(JoinPath(dir, L"settings.ini"), data)) {
            continue;
        }
        if (data.compare(0, strlen(marker), marker) != 0) {
            continue;
        }
        size_t pos = data.find('\n');
        while (pos != std::string::npos) {
            size_t begin = pos + 1;
            if (begin >= data.size()) {
                break;
            }
            pos = data.find('\n', begin);
            std::string line = data.substr(begin, pos == std::string::npos
                                                    ? std::string::npos
                                                    : pos - begin);
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            if (line.size() >= 8 && line.compare(0, 8, "startup=") == 0) {
                auto_startup = line.size() > 8 && line[8] == '1';
            } else if (line.size() >= 7 && line.compare(0, 7, "import=") == 0) {
                auto_import = line.size() > 7 && line[7] == '1';
            } else if (line.size() >= 9 && line.compare(0, 9, "periodic=") == 0) {
                auto_periodic = line.size() > 9 && line[9] == '1';
            }
            if (pos == std::string::npos) {
                break;
            }
        }
        return true;
    }
    return false;
}

bool smv_baseline_save_settings(bool auto_startup, bool auto_import,
                                bool auto_periodic)
{
    std::string data = "SMV-BASELINE-SETTINGS 1\r\n";
    data += auto_startup ? "startup=1\r\n" : "startup=0\r\n";
    data += auto_import ? "import=1\r\n" : "import=0\r\n";
    data += auto_periodic ? "periodic=1\r\n" : "periodic=0\r\n";
    for (const wstring& dir : StateDirectories()) {
        if (!EnsureDirectory(dir)) {
            continue;
        }
        if (WriteWholeFile(JoinPath(dir, L"settings.ini"), data)) {
            return true;
        }
    }
    return false;
}

static wstring WmiGetString(IWbemClassObject* object, const wchar_t* name)
{
    wstring value;
    VARIANT var;
    VariantInit(&var);
    if (SUCCEEDED(object->Get(name, 0, &var, nullptr, nullptr))) {
        if (var.vt == VT_BSTR && var.bstrVal) {
            value = var.bstrVal;
        }
    }
    VariantClear(&var);
    return value;
}

static bool IsVersionToken(const wstring& s, int& dots)
{
    dots = 0;
    if (s.empty()) {
        return false;
    }
    bool digit = false;
    for (wchar_t c : s) {
        if (c == L'.') {
            dots++;
        } else if (c >= L'0' && c <= L'9') {
            digit = true;
        } else {
            return false;
        }
    }
    return digit && dots > 0;
}

static bool ContainsFourDigitYear(const wstring& s)
{
    int digits = 0;
    for (wchar_t c : s) {
        if (c >= L'0' && c <= L'9') {
            digits++;
            if (digits >= 4) {
                return true;
            }
        } else {
            digits = 0;
        }
    }
    return false;
}

static bool IsUpperAsciiToken(const wstring& s)
{
    if (s.empty()) {
        return false;
    }
    bool any = false;
    for (wchar_t c : s) {
        if (c >= L'a' && c <= L'z') {
            return false;
        }
        if (c >= L'A' && c <= L'Z') {
            any = true;
        } else if (!((c >= L'0' && c <= L'9') || c == L'-' ||
                     c == L'_')) {
            return false;
        }
    }
    return any;
}

static wstring CleanTpmToolLine(const wstring& raw)
{
    wstring line = TrimReportLine(raw);
    size_t pos = 0;
    while (pos < line.size() &&
           (line[pos] == L'-' || line[pos] == L'\t' || line[pos] == L' ')) {
        pos++;
    }
    return TrimReportLine(line.substr(pos));
}

static bool RunTpmToolCapture(wstring& output, wstring& error)
{
    wchar_t sysdir[32768];
    UINT n = GetSystemDirectoryW(sysdir,
                                 (UINT)(sizeof(sysdir) / sizeof(sysdir[0])));
    if (n == 0 || n >= (UINT)(sizeof(sysdir) / sizeof(sysdir[0]))) {
        error = L"无法定位 System32";
        return false;
    }
    wstring exe = wstring(sysdir) + L"\\TpmTool.exe";
    if (!FileExists(exe)) {
        error = L"TpmTool.exe 不存在";
        return false;
    }
    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE read_pipe = nullptr;
    HANDLE write_pipe = nullptr;
    if (!CreatePipe(&read_pipe, &write_pipe, &sa, 0)) {
        error = L"无法创建 TPM 信息管道";
        return false;
    }
    SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (nul == INVALID_HANDLE_VALUE) {
        CloseHandle(read_pipe);
        CloseHandle(write_pipe);
        error = L"无法打开 NUL";
        return false;
    }
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput = nul;
    si.hStdOutput = write_pipe;
    si.hStdError = write_pipe;
    wstring cmd = L"\"" + exe + L"\" getdeviceinformation";
    std::vector<wchar_t> mutable_cmd(cmd.begin(), cmd.end());
    mutable_cmd.push_back(L'\0');
    BOOL created = CreateProcessW(exe.c_str(), mutable_cmd.data(),
                                  nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    DWORD create_error = GetLastError();
    CloseHandle(nul);
    CloseHandle(write_pipe);
    if (!created) {
        CloseHandle(read_pipe);
        wchar_t msg[128];
        swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
                   L"无法启动 TpmTool（Win32 error %lu）",
                   (unsigned long)create_error);
        error = msg;
        return false;
    }
    std::vector<unsigned char> data;
    char chunk[4096];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(read_pipe, chunk, sizeof(chunk), &got, nullptr) ||
            got == 0) {
            break;
        }
        data.insert(data.end(), chunk, chunk + got);
    }
    CloseHandle(read_pipe);
    DWORD wait = WaitForSingleObject(pi.hProcess, 15000);
    if (wait == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (wait == WAIT_TIMEOUT) {
        error = L"TpmTool 超时";
        return false;
    }
    if (exit_code != 0 || data.empty()) {
        error = L"TpmTool 未返回 TPM 信息";
        return false;
    }
    if (data.size() >= 2 && data[0] == 0xFF && data[1] == 0xFE) {
        size_t offset = 2;
        size_t chars = (data.size() - offset) / 2;
        output.resize(chars);
        if (chars != 0) {
            memcpy(&output[0], data.data() + offset, chars * sizeof(wchar_t));
        }
    } else {
        size_t offset = 0;
        if (data.size() >= 3 && data[0] == 0xEF && data[1] == 0xBB &&
            data[2] == 0xBF) {
            offset = 3;
        }
        UINT code_page = CP_UTF8;
        int needed = MultiByteToWideChar(
            CP_UTF8, 0, reinterpret_cast<const char*>(data.data()) + offset,
            static_cast<int>(data.size() - offset), nullptr, 0);
        if (needed <= 0) {
            code_page = CP_ACP;
            needed = MultiByteToWideChar(
                CP_ACP, 0,
                reinterpret_cast<const char*>(data.data()) + offset,
                static_cast<int>(data.size() - offset), nullptr, 0);
        }
        if (needed <= 0) {
            error = L"无法解码 TpmTool 输出";
            return false;
        }
        output.resize(static_cast<size_t>(needed));
        MultiByteToWideChar(
            code_page, 0, reinterpret_cast<const char*>(data.data()) + offset,
            static_cast<int>(data.size() - offset), &output[0], needed);
    }
    error.clear();
    return true;
}

static void ParseTpmToolOutput(const wstring& output, SmvTpmInfo& info)
{
    wstring manufacturer_id;
    wstring manufacturer_name;
    wstring manufacturer_version;
    wstring version_info;
    wstring spec_version;
    wstring ppi_version;
    wstring pc_client_version;
    bool after_pcr = false;
    bool version_info_pending = false;

    size_t pos = 0;
    while (pos < output.size()) {
        size_t end = output.find_first_of(L"\r\n", pos);
        if (end == wstring::npos) {
            end = output.size();
        }
        wstring line = CleanTpmToolLine(output.substr(pos, end - pos));
        if (!line.empty()) {
            wstring lower = Lower(line);
            if (lower.find(L"pcr7") != wstring::npos ||
                lower.find(L"bitlocker") != wstring::npos) {
                after_pcr = true;
            } else if (line.compare(0, 4, L"PPI ") == 0) {
                wstring v = TrimReportLine(line.substr(4));
                int dots = 0;
                if (ppi_version.empty() && IsVersionToken(v, dots)) {
                    ppi_version = v;
                }
            } else if (line.compare(0, 4, L"TPM ") == 0) {
                wstring rest = TrimReportLine(line.substr(4));
                if (!rest.empty()) {
                    int dots = 0;
                    if (IsVersionToken(rest, dots)) {
                        if ((rest == L"2.0" || rest == L"1.2") &&
                            spec_version.empty()) {
                            spec_version = rest;
                        } else if (!after_pcr) {
                            if (manufacturer_version.empty()) {
                                manufacturer_version = rest;
                            }
                        } else if (version_info.empty()) {
                            version_info = rest;
                            version_info_pending = true;
                        }
                    } else if (version_info_pending &&
                               ContainsFourDigitYear(rest)) {
                        version_info += L" (" + rest + L")";
                        version_info_pending = false;
                    } else if (rest.find(L'.') == wstring::npos) {
                        if (IsUpperAsciiToken(rest)) {
                            if (manufacturer_id.empty()) {
                                manufacturer_id = rest;
                            }
                        } else if (manufacturer_name.empty()) {
                            manufacturer_name = rest;
                        }
                    }
                }
            } else {
                int dots = 0;
                if (IsVersionToken(line, dots) && !version_info.empty() &&
                    pc_client_version.empty()) {
                    pc_client_version = line;
                }
            }
        }
        if (end >= output.size()) {
            break;
        }
        if (output[end] == L'\r' && end + 1 < output.size() &&
            output[end + 1] == L'\n') {
            pos = end + 2;
        } else {
            pos = end + 1;
        }
    }
    wstring manufacturer;
    if (!manufacturer_name.empty() && !manufacturer_id.empty()) {
        manufacturer = manufacturer_name + L" (" + manufacturer_id + L")";
    } else if (!manufacturer_name.empty()) {
        manufacturer = manufacturer_name;
    } else {
        manufacturer = manufacturer_id;
    }
    if (info.manufacturer.empty()) {
        info.manufacturer = manufacturer;
    }
    if (info.manufacturer_version.empty()) {
        info.manufacturer_version = manufacturer_version;
    }
    if (info.spec_version.empty()) {
        info.spec_version = spec_version;
    }
    if (info.version_info.empty()) {
        info.version_info = version_info;
    }
    if (info.ppi_version.empty()) {
        info.ppi_version = ppi_version;
    }
    if (info.pc_client_version.empty()) {
        info.pc_client_version = pc_client_version;
    }
}

bool smv_baseline_get_tpm_info(SmvTpmInfo& info)
{
    info = SmvTpmInfo{};
    TPM_DEVICE_INFO ti;
    ZeroMemory(&ti, sizeof(ti));
    TBS_RESULT tr = Tbsi_GetDeviceInfo((UINT32)sizeof(ti), &ti);
    if (tr == TBS_SUCCESS) {
        info.available = true;
        info.tpm_version = (int)ti.tpmVersion;
        info.interface_type = ti.tpmInterfaceType;
        info.implementation_revision = ti.tpmImpRevision;
        if (ti.tpmVersion == TPM_VERSION_20) {
            info.spec_version = L"2.0";
        } else if (ti.tpmVersion == TPM_VERSION_12) {
            info.spec_version = L"1.2";
        }
    }

    bool com_initialized = false;
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (SUCCEEDED(hr)) {
        com_initialized = true;
    } else if (hr != RPC_E_CHANGED_MODE) {
        wchar_t msg[128];
        swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
                   L"CoInitializeEx failed (0x%08lX)", (unsigned long)hr);
        info.wmi_error = msg;
    }

    IWbemLocator* locator = nullptr;
    IWbemServices* services = nullptr;
    IEnumWbemClassObject* enumerator = nullptr;
    IWbemClassObject* object = nullptr;
    bool can_query = SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE;
    if (can_query) {
        HRESULT local = CoCreateInstance(CLSID_WbemLocator, nullptr,
                                         CLSCTX_INPROC_SERVER,
                                         IID_PPV_ARGS(&locator));
        if (SUCCEEDED(local)) {
            BSTR ns = SysAllocString(L"ROOT\\CIMV2\\Security\\MicrosoftTpm");
            local = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0,
                                           nullptr, nullptr, &services);
            SysFreeString(ns);
        }
        if (SUCCEEDED(local) && services) {
            local = CoSetProxyBlanket(
                services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
                nullptr, EOAC_NONE);
        }
        if (SUCCEEDED(local) && services) {
            BSTR wql = SysAllocString(L"WQL");
            BSTR query = SysAllocString(L"SELECT * FROM Win32_Tpm");
            local = services->ExecQuery(
                wql, query,
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                nullptr, &enumerator);
            SysFreeString(wql);
            SysFreeString(query);
        }
        if (SUCCEEDED(local) && enumerator) {
            ULONG returned = 0;
            local = enumerator->Next(WBEM_INFINITE, 1, &object, &returned);
            if (SUCCEEDED(local) && returned == 1 && object) {
                info.manufacturer = WmiGetString(object, L"ManufacturerIdTxt");
                info.manufacturer_version =
                    WmiGetString(object, L"ManufacturerVersion");
                if (info.manufacturer_version.empty()) {
                    info.manufacturer_version =
                        WmiGetString(object, L"ManufacturerVersionFull20");
                }
                info.version_info =
                    WmiGetString(object, L"ManufacturerVersionInfo");
                info.ppi_version =
                    WmiGetString(object, L"PhysicalPresenceVersionInfo");
                wstring spec = WmiGetString(object, L"SpecVersion");
                if (!spec.empty()) {
                    info.spec_version = spec;
                }
                info.pc_client_version =
                    WmiGetString(object, L"PCClientSpecVersion");
                if (info.pc_client_version.empty()) {
                    info.pc_client_version =
                        WmiGetString(object, L"PCClientVersion");
                }
                info.wmi_ok = true;
            }
        }
        if (!info.wmi_ok) {
            if (info.wmi_error.empty()) {
                wchar_t msg[128];
                swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
                           L"CIM 查询失败 (0x%08lX)", (unsigned long)local);
                info.wmi_error = msg;
            }
        }
    }
    if (object) {
        object->Release();
    }
    if (enumerator) {
        enumerator->Release();
    }
    if (services) {
        services->Release();
    }
    if (locator) {
        locator->Release();
    }
    if (com_initialized) {
        CoUninitialize();
    }
    bool need_tool_details =
        info.manufacturer.empty() || info.manufacturer_version.empty() ||
        info.ppi_version.empty() || info.version_info.empty() ||
        info.pc_client_version.empty();
    if (info.available && need_tool_details) {
        wstring tool_output;
        wstring tool_error;
        if (RunTpmToolCapture(tool_output, tool_error)) {
            ParseTpmToolOutput(tool_output, info);
        } else if (!tool_error.empty()) {
            info.wmi_error += L" / ";
            info.wmi_error += tool_error;
        }
    }
    if (info.tpm_version == TPM_VERSION_20) {
        info.proof_status = L"就绪";
        info.storage_status = L"就绪";
    } else if (info.available) {
        info.proof_status = L"不可用";
        info.storage_status = L"不可用";
    }
    return info.available;
}
