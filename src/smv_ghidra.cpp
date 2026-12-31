/*
 * smv_ghidra.dll - native facade over a Ghidra headless analyzer.
 *
 * The SMV release carries the full Ghidra 12.2 distribution beside the
 * executable; this DLL prefers that copy, while still accepting a separately
 * installed Ghidra.  JDK 21 is a separate local prerequisite (it is not
 * bundled).  The GUI talks to this DLL; the DLL creates a private temporary
 * project, invokes analyzeHeadless with the embedded SMVDecompile
 * post-script, returns the resulting pseudo-C, and removes its temporary
 * files.  It also verifies the JDK so the GUI can offer an install link.
 */
#define SMV_GHIDRA_EXPORTS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string>
#include <vector>
#include <cstdio>
#include <cstdarg>
#include <cstdlib>
#include <cwchar>
#include <cstring>
#include <algorithm>
#include "smv_ghidra.h"
#include "smv_resources.h"

#ifndef RT_RCDATA
#define RT_RCDATA MAKEINTRESOURCEW(10)
#endif

#define SMV_GHIDRA_WAIT_MS (20ULL * 60ULL * 1000ULL)

static HINSTANCE g_hinst = NULL;

static void SetErr(char* err, size_t errcap, const char* fmt, ...)
{
    va_list ap;
    if (!err || errcap == 0) {
        return;
    }
    va_start(ap, fmt);
    _vsnprintf_s(err, errcap, _TRUNCATE, fmt, ap);
    va_end(ap);
}

static bool FileExists(const std::wstring& path)
{
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static bool DirExists(const std::wstring& path)
{
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

static bool EnsureDirectory(const std::wstring& path)
{
    if (path.empty()) {
        return false;
    }
    if (DirExists(path)) {
        return true;
    }
    if (CreateDirectoryW(path.c_str(), NULL)) {
        return true;
    }
    return GetLastError() == ERROR_ALREADY_EXISTS && DirExists(path);
}

static std::wstring ModuleDirectory()
{
    wchar_t path[32768];
    DWORD n = GetModuleFileNameW(g_hinst, path,
                                 (DWORD)(sizeof(path) / sizeof(path[0])));
    if (n == 0 || n >= (DWORD)(sizeof(path) / sizeof(path[0]))) {
        return L"";
    }
    std::wstring full(path, n);
    size_t pos = full.find_last_of(L"\\/");
    return pos == std::wstring::npos ? L"" : full.substr(0, pos);
}

static std::wstring EnvValue(const wchar_t* name)
{
    wchar_t buf[32768];
    DWORD n = GetEnvironmentVariableW(name, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])));
    if (n == 0 || n >= (DWORD)(sizeof(buf) / sizeof(buf[0]))) {
        return L"";
    }
    return buf;
}

static std::wstring TrimDir(std::wstring s)
{
    while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) {
        s.pop_back();
    }
    return s;
}

static bool ReadSmallFile(const std::wstring& path, std::string& out)
{
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER size;
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0 ||
        size.QuadPart > (LONGLONG)(64 * 1024)) {
        CloseHandle(h);
        return false;
    }
    out.resize((size_t)size.QuadPart);
    DWORD got = 0;
    BOOL ok = ReadFile(h, &out[0], (DWORD)out.size(), &got, NULL);
    CloseHandle(h);
    if (!ok || got != out.size()) {
        out.clear();
        return false;
    }
    return true;
}

static int JdkMajorVersion(const std::wstring& home)
{
    std::string text;
    if (!ReadSmallFile(home + L"\\release", text)) {
        return 0;
    }
    const char needle[] = "JAVA_VERSION=\"";
    size_t pos = text.find(needle);
    if (pos == std::string::npos) {
        return 0;
    }
    pos += sizeof(needle) - 1;
    size_t end = text.find('"', pos);
    std::string version = text.substr(pos, end == std::string::npos
                                             ? std::string::npos
                                             : end - pos);
    if (version.compare(0, 2, "1.") == 0) {
        return atoi(version.c_str() + 2);
    }
    return atoi(version.c_str());
}

static bool IsJdkHome(const std::wstring& home)
{
    if (home.empty()) {
        return false;
    }
    if (!FileExists(home + L"\\bin\\javac.exe") ||
        !FileExists(home + L"\\bin\\java.exe")) {
        return false;
    }
    int major = JdkMajorVersion(home);
    /* Ghidra 12.2 requires JDK 21; an unreadable release file is left for
       Ghidra's own launch validation to reject. */
    if (major != 0 && major < 21) {
        return false;
    }
    return true;
}

static std::wstring JdkHomeFromJavac(const std::wstring& tool)
{
    size_t file_slash = tool.find_last_of(L"\\/");
    if (file_slash == std::wstring::npos || file_slash == 0) {
        return L"";
    }
    size_t bin_slash = tool.find_last_of(L"\\/", file_slash - 1);
    if (bin_slash == std::wstring::npos) {
        return L"";
    }
    std::wstring dir = tool.substr(bin_slash + 1, file_slash - bin_slash - 1);
    if (_wcsicmp(dir.c_str(), L"bin") != 0) {
        return L"";
    }
    return TrimDir(tool.substr(0, bin_slash));
}

static bool FindJdkHome(std::wstring& found)
{
    found.clear();
    const wchar_t* envs[] = { L"JAVA_HOME", L"JDK_HOME", L"GHIDRA_JAVA_HOME" };
    for (const wchar_t* name : envs) {
        std::wstring value = TrimDir(EnvValue(name));
        if (IsJdkHome(value)) {
            found = value;
            return true;
        }
    }
    wchar_t tool[32768];
    DWORD n = SearchPathW(NULL, L"javac.exe", NULL,
                          (DWORD)(sizeof(tool) / sizeof(tool[0])), tool, NULL);
    if (n != 0 && n < (DWORD)(sizeof(tool) / sizeof(tool[0]))) {
        std::wstring home = JdkHomeFromJavac(std::wstring(tool, n));
        if (IsJdkHome(home)) {
            found = home;
            return true;
        }
    }
    return false;
}

static bool IsGhidraHome(const std::wstring& dir)
{
    if (dir.empty()) {
        return false;
    }
    return FileExists(dir + L"\\support\\analyzeHeadless.bat");
}

/* Search baseDir + pattern and return the first matching directory. */
static bool FindMatchingDir(const std::wstring& base, const wchar_t* pattern,
                            std::wstring& found)
{
    std::wstring dir = base;
    if (!dir.empty() && dir.back() != L'\\' && dir.back() != L'/') {
        dir.push_back(L'\\');
    }
    std::wstring search = dir + pattern;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(search.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    bool ok = false;
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
            wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) {
            std::wstring cand = dir + fd.cFileName;
            if (IsGhidraHome(cand)) {
                found = cand;
                ok = true;
                break;
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return ok;
}

static bool FindGhidraHome(std::wstring& found)
{
    found.clear();
    const wchar_t* envs[] = { L"SMV_GHIDRA_HOME", L"GHIDRA_HOME", L"GHIDRA_INSTALL_DIR" };
    for (const wchar_t* name : envs) {
        std::wstring v = EnvValue(name);
        if (IsGhidraHome(v)) {
            found = v;
            return true;
        }
    }

    /* Prefer the full Ghidra distribution shipped beside smv_gui.exe. */
    std::wstring module_dir = ModuleDirectory();
    if (!module_dir.empty()) {
        if (FindMatchingDir(module_dir, L"ghidra*", found)) return true;
        if (FindMatchingDir(module_dir + L"\\..", L"ghidra*", found)) return true;
        if (FindMatchingDir(module_dir + L"\\..\\tools", L"ghidra*", found)) return true;
    }

    std::wstring profile = EnvValue(L"USERPROFILE");
    if (!profile.empty()) {
        if (FindMatchingDir(profile + L"\\Desktop", L"ghidra*", found)) return true;
        if (FindMatchingDir(profile, L"ghidra*", found)) return true;
        if (FindMatchingDir(profile + L"\\Downloads", L"ghidra*", found)) return true;
    }

    wchar_t drives[1024];
    DWORD n = GetLogicalDriveStringsW((DWORD)(sizeof(drives) / sizeof(drives[0])), drives);
    if (n != 0 && n < (DWORD)(sizeof(drives) / sizeof(drives[0]))) {
        for (const wchar_t* p = drives; *p; p += wcslen(p) + 1) {
            std::wstring root(p);
            if (FindMatchingDir(root, L"ghidra*", found)) return true;
            if (FindMatchingDir(root + L"Tools", L"ghidra*", found)) return true;
            if (FindMatchingDir(root + L"Program Files", L"ghidra*", found)) return true;
            if (FindMatchingDir(root + L"Program Files (x86)", L"ghidra*", found)) return true;
        }
    }
    return false;
}

static bool WriteAll(HANDLE h, const void* data, size_t len)
{
    const unsigned char* p = (const unsigned char*)data;
    size_t off = 0;
    while (off < len) {
        DWORD chunk = (DWORD)((len - off > (64ULL << 20)) ? (64ULL << 20) : (len - off));
        DWORD written = 0;
        if (!WriteFile(h, p + off, chunk, &written, NULL) || written == 0) {
            return false;
        }
        off += written;
    }
    return true;
}

static bool WriteResourceToFile(int id, const std::wstring& path, char* err, size_t errcap)
{
    HRSRC res = FindResourceW(g_hinst, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!res) {
        SetErr(err, errcap, "embedded Ghidra script resource %d is missing", id);
        return false;
    }
    DWORD size = SizeofResource(g_hinst, res);
    HGLOBAL data = LoadResource(g_hinst, res);
    const void* p = data ? LockResource(data) : NULL;
    if (!p || size == 0) {
        SetErr(err, errcap, "embedded Ghidra script resource %d is empty", id);
        return false;
    }
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        SetErr(err, errcap, "cannot create temporary Ghidra script file (Win32 error %lu)",
               (unsigned long)GetLastError());
        return false;
    }
    bool ok = WriteAll(h, p, (size_t)size);
    DWORD e = GetLastError();
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(path.c_str());
        SetErr(err, errcap, "cannot write temporary Ghidra script file (Win32 error %lu)",
               (unsigned long)e);
    }
    return ok;
}

static bool MakeTempRootAt(const std::wstring& root, std::wstring& dir,
                           char* err, size_t errcap)
{
    unsigned long pid = GetCurrentProcessId();
    DWORD last_error = 0;
    for (unsigned attempt = 0; attempt < 64; attempt++) {
        std::wstring name = L"smv_ghidra_" + std::to_wstring(pid) + L"_" +
                            std::to_wstring(GetTickCount64()) + L"_" +
                            std::to_wstring(attempt);
        std::wstring candidate = root;
        if (!candidate.empty() && candidate.back() != L'\\' && candidate.back() != L'/') {
            candidate.push_back(L'\\');
        }
        candidate += name;
        if (CreateDirectoryW(candidate.c_str(), NULL)) {
            dir = candidate;
            return true;
        }
        last_error = GetLastError();
        if (last_error != ERROR_ALREADY_EXISTS) {
            break;
        }
    }
    if (last_error == ERROR_ALREADY_EXISTS || last_error == 0) {
        SetErr(err, errcap, "cannot create a unique temporary directory");
    } else {
        SetErr(err, errcap, "cannot create temporary directory (Win32 error %lu)",
               (unsigned long)last_error);
    }
    return false;
}

static bool MakeTempRoot(std::wstring& dir, char* err, size_t errcap)
{
    wchar_t temp[32768];
    DWORD n = GetTempPathW((DWORD)(sizeof(temp) / sizeof(temp[0])), temp);
    if (n != 0 && n < (DWORD)(sizeof(temp) / sizeof(temp[0]))) {
        if (MakeTempRootAt(std::wstring(temp), dir, err, errcap)) {
            if (err && errcap) {
                err[0] = 0;
            }
            return true;
        }
    }
    std::wstring module_dir = ModuleDirectory();
    if (!module_dir.empty()) {
        if (MakeTempRootAt(module_dir, dir, err, errcap)) {
            if (err && errcap) {
                err[0] = 0;
            }
            return true;
        }
    }
    if (n == 0 || n >= (DWORD)(sizeof(temp) / sizeof(temp[0]))) {
        SetErr(err, errcap, "GetTempPathW failed (Win32 error %lu)",
               (unsigned long)GetLastError());
    }
    return false;
}

static void RemoveTree(const std::wstring& dir)
{
    if (dir.empty() || !DirExists(dir)) {
        return;
    }
    std::wstring pattern = dir + L"\\*";
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) {
                continue;
            }
            std::wstring child = dir + L"\\" + fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                RemoveTree(child);
            } else {
                SetFileAttributesW(child.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(child.c_str());
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
}

static bool ReadFileBytes(const std::wstring& path, std::vector<unsigned char>& out,
                          char* err, size_t errcap)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        SetErr(err, errcap, "cannot read decompiler output (Win32 error %lu)",
               (unsigned long)GetLastError());
        return false;
    }
    LARGE_INTEGER li;
    if (!GetFileSizeEx(h, &li) || li.QuadPart < 0) {
        DWORD e = GetLastError();
        CloseHandle(h);
        SetErr(err, errcap, "cannot determine decompiler output size (Win32 error %lu)",
               (unsigned long)e);
        return false;
    }
    if (li.QuadPart > (LONGLONG)(64 * 1024 * 1024)) {
        CloseHandle(h);
        SetErr(err, errcap, "decompiler output is larger than 64 MiB");
        return false;
    }
    out.resize((size_t)li.QuadPart);
    size_t off = 0;
    while (off < out.size()) {
        DWORD chunk = (DWORD)((out.size() - off > (64ULL << 20)) ? (64ULL << 20) : (out.size() - off));
        DWORD got = 0;
        if (!ReadFile(h, out.data() + off, chunk, &got, NULL) || got == 0) {
            DWORD e = GetLastError();
            CloseHandle(h);
            SetErr(err, errcap, "cannot read decompiler output (Win32 error %lu)",
                   (unsigned long)e);
            return false;
        }
        off += got;
    }
    CloseHandle(h);
    return true;
}

static std::string ReadLogTail(const std::wstring& path)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return std::string();
    }
    LARGE_INTEGER size;
    std::string out;
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0) {
        CloseHandle(h);
        return out;
    }
    const size_t max_tail = 2000;
    size_t want = (size.QuadPart > (LONGLONG)max_tail) ? max_tail : (size_t)size.QuadPart;
    LARGE_INTEGER pos;
    pos.QuadPart = size.QuadPart - (LONGLONG)want;
    if (!SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) {
        CloseHandle(h);
        return out;
    }
    out.resize(want);
    DWORD got = 0;
    if (!ReadFile(h, &out[0], (DWORD)want, &got, NULL)) {
        out.clear();
    } else {
        out.resize(got);
    }
    CloseHandle(h);
    for (char& c : out) {
        unsigned char uc = (unsigned char)c;
        if (uc != '\r' && uc != '\n' && uc != '\t' && (uc < 0x20 || uc == 0x7F)) {
            c = ' ';
        }
    }
    return out;
}

static std::wstring QuoteArg(const std::wstring& s)
{
    return L"\"" + s + L"\"";
}

static std::vector<wchar_t> BuildGhidraEnvironment(const std::wstring& jdk_home,
                                                   const std::wstring& temp_root,
                                                   bool isolate_profile = true)
{
    std::vector<std::wstring> entries;
    LPWCH env = GetEnvironmentStringsW();
    if (env) {
        for (const wchar_t* p = env; *p; p += wcslen(p) + 1) {
            if (_wcsnicmp(p, L"JAVA_HOME=", 10) == 0 ||
                _wcsnicmp(p, L"PATH=", 5) == 0 ||
                (isolate_profile &&
                 (_wcsnicmp(p, L"TMP=", 4) == 0 ||
                  _wcsnicmp(p, L"TEMP=", 5) == 0 ||
                  _wcsnicmp(p, L"USERPROFILE=", 12) == 0 ||
                  _wcsnicmp(p, L"APPDATA=", 8) == 0 ||
                  _wcsnicmp(p, L"LOCALAPPDATA=", 13) == 0))) {
                continue;
            }
            entries.emplace_back(p);
        }
        FreeEnvironmentStringsW(env);
    }
    std::wstring path = jdk_home + L"\\bin";
    std::wstring old_path = EnvValue(L"PATH");
    if (!old_path.empty()) {
        path += L";" + old_path;
    }
    entries.push_back(L"JAVA_HOME=" + jdk_home);
    entries.push_back(L"PATH=" + path);
    if (isolate_profile) {
        entries.push_back(L"USERPROFILE=" + temp_root + L"\\profile");
        entries.push_back(L"APPDATA=" + temp_root + L"\\appdata");
        entries.push_back(L"LOCALAPPDATA=" + temp_root + L"\\localappdata");
        entries.push_back(L"TMP=" + temp_root + L"\\tmp");
        entries.push_back(L"TEMP=" + temp_root + L"\\tmp");
    }
    std::sort(entries.begin(), entries.end(),
              [](const std::wstring& a, const std::wstring& b) {
                  return _wcsicmp(a.c_str(), b.c_str()) < 0;
              });
    std::vector<wchar_t> block;
    for (const std::wstring& entry : entries) {
        block.insert(block.end(), entry.begin(), entry.end());
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

static bool RunAnalyzeHeadless(const std::wstring& ghidra_home,
                               const std::wstring& jdk_home,
                               const std::wstring& temp_root,
                               const std::wstring& sample_path,
                               const std::wstring& project_dir,
                               const std::wstring& script_dir,
                               const std::wstring& output_file,
                               const wchar_t* mode,
                               const std::wstring& log_file,
                               char* err, size_t errcap)
{
    std::wstring script_file = script_dir + L"\\SMVDecompile.java";
    if (!WriteResourceToFile(IDR_SMV_GHIDRA_SCRIPT, script_file, err, errcap)) {
        return false;
    }

    std::wstring comspec = EnvValue(L"ComSpec");
    if (comspec.empty() || !FileExists(comspec)) {
        comspec = L"C:\\Windows\\System32\\cmd.exe";
    }
    std::wstring headless = ghidra_home + L"\\support\\analyzeHeadless.bat";

    std::wstring inner = QuoteArg(headless) + L" " + QuoteArg(project_dir) +
        L" SMVProj -import " + QuoteArg(sample_path) +
        L" -scriptPath " + QuoteArg(script_dir) +
        L" -postScript SMVDecompile.java " + QuoteArg(output_file) +
        L" " + (mode ? mode : L"all") +
        L" -deleteProject -analysisTimeoutPerFile 600";
    std::wstring cmdline = QuoteArg(comspec) + L" /d /s /c \"" + inner + L"\"";

    SECURITY_ATTRIBUTES inherit_sa;
    ZeroMemory(&inherit_sa, sizeof(inherit_sa));
    inherit_sa.nLength = sizeof(inherit_sa);
    inherit_sa.bInheritHandle = TRUE;
    HANDLE log = CreateFileW(log_file.c_str(), GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE,
                             &inherit_sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (log == INVALID_HANDLE_VALUE) {
        SetErr(err, errcap, "cannot create Ghidra log file (Win32 error %lu)",
               (unsigned long)GetLastError());
        return false;
    }
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE,
                             &inherit_sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (nul == INVALID_HANDLE_VALUE) {
        CloseHandle(log);
        SetErr(err, errcap, "cannot open NUL for Ghidra stdin (Win32 error %lu)",
               (unsigned long)GetLastError());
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
    si.hStdOutput = log;
    si.hStdError = log;

    std::vector<wchar_t> env_block = BuildGhidraEnvironment(jdk_home, temp_root);
    std::vector<wchar_t> mutable_cmd(cmdline.begin(), cmdline.end());
    mutable_cmd.push_back(L'\0');
    BOOL created = CreateProcessW(comspec.c_str(), mutable_cmd.data(),
                                  NULL, NULL, TRUE,
                                  CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                                  env_block.data(), ghidra_home.c_str(), &si, &pi);
    DWORD create_error = GetLastError();
    CloseHandle(nul);
    CloseHandle(log);
    if (!created) {
        SetErr(err, errcap, "cannot start Ghidra headless (Win32 error %lu)",
               (unsigned long)create_error);
        return false;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, (DWORD)SMV_GHIDRA_WAIT_MS);
    bool timed_out = (wait == WAIT_TIMEOUT);
    DWORD exit_code = 0;
    if (timed_out) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 10000);
    } else {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (timed_out) {
        std::string tail = ReadLogTail(log_file);
        SetErr(err, errcap,
               "Ghidra headless timed out after 20 minutes. Log tail:\n%.1600s",
               tail.c_str());
        return false;
    }
    if (exit_code != 0) {
        std::string tail = ReadLogTail(log_file);
        SetErr(err, errcap,
               "Ghidra headless failed with exit code %lu. Log tail:\n%.1600s",
               (unsigned long)exit_code, tail.c_str());
        return false;
    }
    if (!FileExists(output_file)) {
        std::string tail = ReadLogTail(log_file);
        SetErr(err, errcap,
               "Ghidra headless finished without producing decompiler output. Log tail:\n%.1600s",
               tail.c_str());
        return false;
    }
    return true;
}

static bool IsValidProjectName(const wchar_t* name)
{
    if (!name || !name[0]) {
        return false;
    }
    if (wcscmp(name, L".") == 0 || wcscmp(name, L"..") == 0) {
        return false;
    }
    for (const wchar_t* p = name; *p; p++) {
        if (*p < 0x20 || wcschr(L"\\/:*?\"<>|", *p) != nullptr) {
            return false;
        }
    }
    return true;
}

static bool PreparePrivateTempDirs(const std::wstring& temp_root,
                                   char* err, size_t errcap)
{
    const wchar_t* subdirs[] = {L"profile", L"appdata", L"localappdata", L"tmp"};
    for (const wchar_t* sub : subdirs) {
        std::wstring path = temp_root + L"\\" + sub;
        if (!CreateDirectoryW(path.c_str(), NULL)) {
            DWORD e = GetLastError();
            if (e != ERROR_ALREADY_EXISTS) {
                SetErr(err, errcap,
                       "cannot create Ghidra temp directory (Win32 error %lu)",
                       (unsigned long)e);
                return false;
            }
        }
    }
    return true;
}

static bool RunHeadlessCommand(const std::wstring& ghidra_home,
                               const std::wstring& jdk_home,
                               const std::wstring& temp_root,
                               const std::wstring& inner,
                               const std::wstring& log_file,
                               char* err, size_t errcap)
{
    std::wstring comspec = EnvValue(L"ComSpec");
    if (comspec.empty() || !FileExists(comspec)) {
        comspec = L"C:\\Windows\\System32\\cmd.exe";
    }
    std::wstring cmdline = QuoteArg(comspec) + L" /d /s /c \"" + inner + L"\"";

    SECURITY_ATTRIBUTES inherit_sa;
    ZeroMemory(&inherit_sa, sizeof(inherit_sa));
    inherit_sa.nLength = sizeof(inherit_sa);
    inherit_sa.bInheritHandle = TRUE;
    HANDLE log = CreateFileW(log_file.c_str(), GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE,
                             &inherit_sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (log == INVALID_HANDLE_VALUE) {
        SetErr(err, errcap, "cannot create Ghidra log file (Win32 error %lu)",
               (unsigned long)GetLastError());
        return false;
    }
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE,
                             &inherit_sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (nul == INVALID_HANDLE_VALUE) {
        CloseHandle(log);
        SetErr(err, errcap, "cannot open NUL for Ghidra stdin (Win32 error %lu)",
               (unsigned long)GetLastError());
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
    si.hStdOutput = log;
    si.hStdError = log;

    std::vector<wchar_t> env_block =
        BuildGhidraEnvironment(jdk_home, temp_root);
    std::vector<wchar_t> mutable_cmd(cmdline.begin(), cmdline.end());
    mutable_cmd.push_back(L'\0');
    BOOL created = CreateProcessW(comspec.c_str(), mutable_cmd.data(),
                                  NULL, NULL, TRUE,
                                  CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                                  env_block.data(), ghidra_home.c_str(), &si, &pi);
    DWORD create_error = GetLastError();
    CloseHandle(nul);
    CloseHandle(log);
    if (!created) {
        SetErr(err, errcap, "cannot start Ghidra headless (Win32 error %lu)",
               (unsigned long)create_error);
        return false;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, (DWORD)SMV_GHIDRA_WAIT_MS);
    bool timed_out = (wait == WAIT_TIMEOUT);
    DWORD exit_code = 0;
    if (timed_out) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 10000);
    } else {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (timed_out) {
        std::string tail = ReadLogTail(log_file);
        SetErr(err, errcap,
               "Ghidra headless timed out after 20 minutes. Log tail:\n%.1600s",
               tail.c_str());
        return false;
    }
    if (exit_code != 0) {
        std::string tail = ReadLogTail(log_file);
        SetErr(err, errcap,
               "Ghidra headless failed with exit code %lu. Log tail:\n%.1600s",
               (unsigned long)exit_code, tail.c_str());
        return false;
    }
    return true;
}

static bool LaunchGhidraGui(const std::wstring& ghidra_home,
                            const std::wstring& jdk_home,
                            const std::wstring& project_gpr,
                            const std::wstring& profile_root,
                            const std::wstring& log_file,
                            char* err, size_t errcap)
{
    std::wstring ghidra_run = ghidra_home + L"\\ghidraRun.bat";
    if (!FileExists(ghidra_run)) {
        SetErr(err, errcap,
               "Ghidra GUI launcher not found (ghidraRun.bat missing)");
        return false;
    }
    std::wstring comspec = EnvValue(L"ComSpec");
    if (comspec.empty() || !FileExists(comspec)) {
        comspec = L"C:\\Windows\\System32\\cmd.exe";
    }
    std::wstring inner = QuoteArg(ghidra_run) + L" " + QuoteArg(project_gpr);
    std::wstring cmdline = QuoteArg(comspec) + L" /d /s /c \"" + inner + L"\"";

    SECURITY_ATTRIBUTES inherit_sa;
    ZeroMemory(&inherit_sa, sizeof(inherit_sa));
    inherit_sa.nLength = sizeof(inherit_sa);
    inherit_sa.bInheritHandle = TRUE;
    HANDLE log = CreateFileW(log_file.c_str(), GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE,
                             &inherit_sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (log == INVALID_HANDLE_VALUE) {
        SetErr(err, errcap, "cannot create Ghidra GUI log file (Win32 error %lu)",
               (unsigned long)GetLastError());
        return false;
    }
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE,
                             &inherit_sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (nul == INVALID_HANDLE_VALUE) {
        CloseHandle(log);
        SetErr(err, errcap, "cannot open NUL for Ghidra GUI stdin (Win32 error %lu)",
               (unsigned long)GetLastError());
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
    si.hStdOutput = log;
    si.hStdError = log;

    std::vector<wchar_t> env_block =
        BuildGhidraEnvironment(jdk_home, profile_root, true);
    std::vector<wchar_t> mutable_cmd(cmdline.begin(), cmdline.end());
    mutable_cmd.push_back(L'\0');
    BOOL created = CreateProcessW(comspec.c_str(), mutable_cmd.data(),
                                  NULL, NULL, TRUE,
                                  CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                                  env_block.data(), ghidra_home.c_str(), &si, &pi);
    DWORD create_error = GetLastError();
    CloseHandle(nul);
    CloseHandle(log);
    if (!created) {
        SetErr(err, errcap, "cannot start Ghidra GUI (Win32 error %lu)",
               (unsigned long)create_error);
        return false;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, 60000);
    if (wait == WAIT_TIMEOUT) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        SetErr(err, errcap, "Ghidra GUI launcher did not exit within 60 seconds");
        return false;
    }
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code != 0) {
        std::string tail = ReadLogTail(log_file);
        SetErr(err, errcap,
               "Ghidra GUI launcher failed with exit code %lu. Log tail:\n%.1200s",
               (unsigned long)exit_code, tail.c_str());
        return false;
    }
    return true;
}

static bool SaveWideAsUtf16(const std::vector<unsigned char>& bytes,
                            wchar_t** out_text, char* err, size_t errcap)
{
    int wlen;
    int offset = 0;
    if (bytes.size() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) {
        offset = 3;
    }
    wlen = MultiByteToWideChar(CP_UTF8, 0,
                               (const char*)bytes.data() + offset,
                               (int)(bytes.size() - offset), NULL, 0);
    if (wlen <= 0) {
        wlen = MultiByteToWideChar(CP_ACP, 0,
                                   (const char*)bytes.data() + offset,
                                   (int)(bytes.size() - offset), NULL, 0);
    }
    if (wlen <= 0) {
        SetErr(err, errcap, "cannot decode Ghidra decompiler output");
        return false;
    }
    size_t alloc_count = (size_t)wlen + 1;
    wchar_t* text = (wchar_t*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                        alloc_count * sizeof(wchar_t));
    if (!text) {
        SetErr(err, errcap, "out of memory for decompiler output");
        return false;
    }
    if (MultiByteToWideChar(CP_UTF8, 0, (const char*)bytes.data() + offset,
                            (int)(bytes.size() - offset), text, wlen) <= 0) {
        if (MultiByteToWideChar(CP_ACP, 0, (const char*)bytes.data() + offset,
                                (int)(bytes.size() - offset), text, wlen) <= 0) {
            HeapFree(GetProcessHeap(), 0, text);
            SetErr(err, errcap, "cannot decode Ghidra decompiler output");
            return false;
        }
    }
    text[wlen] = 0;
    *out_text = text;
    return true;
}

extern "C" {

SMV_GHIDRA_API int __cdecl smv_ghidra_find(wchar_t* home, size_t cap,
                                           char* err, size_t errcap)
{
    std::wstring found;
    if (!home || cap == 0) {
        SetErr(err, errcap, "invalid Ghidra home output buffer");
        return 0;
    }
    home[0] = 0;
    if (!FindGhidraHome(found)) {
        SetErr(err, errcap,
               "Ghidra installation not found. Keep the bundled ghidra_* directory "
               "beside smv_gui.exe, or set SMV_GHIDRA_HOME.");
        return 0;
    }
    if (found.size() + 1 > cap) {
        SetErr(err, errcap, "Ghidra home path does not fit in output buffer");
        return 0;
    }
    wcscpy_s(home, cap, found.c_str());
    return 1;
}

SMV_GHIDRA_API int __cdecl smv_ghidra_find_jdk(wchar_t* home, size_t cap,
                                               char* err, size_t errcap)
{
    std::wstring found;
    if (!home || cap == 0) {
        SetErr(err, errcap, "invalid JDK home output buffer");
        return 0;
    }
    home[0] = 0;
    if (!FindJdkHome(found)) {
        SetErr(err, errcap,
               "JDK 21 not found. Install a 64-bit JDK 21 and set JAVA_HOME "
               "(or add its bin directory to PATH).");
        return 0;
    }
    if (found.size() + 1 > cap) {
        SetErr(err, errcap, "JDK home path does not fit in output buffer");
        return 0;
    }
    wcscpy_s(home, cap, found.c_str());
    return 1;
}

SMV_GHIDRA_API int __cdecl smv_ghidra_decompile_ex(const wchar_t* sample_path,
                                                  const wchar_t* ghidra_home,
                                                  int mode,
                                                  wchar_t** out_text,
                                                  char* err, size_t errcap)
{
    std::wstring home;
    std::wstring jdk_home;
    std::wstring temp_root;
    std::wstring project_dir;
    std::wstring script_dir;
    std::wstring output_file;
    std::wstring log_file;
    std::vector<unsigned char> output;
    wchar_t* result = NULL;

    if (out_text) {
        *out_text = NULL;
    }
    if (!out_text || !sample_path || !sample_path[0]) {
        SetErr(err, errcap, "invalid decompile arguments");
        return 0;
    }
    if (err && errcap) {
        err[0] = 0;
    }
    if (ghidra_home && ghidra_home[0]) {
        home = ghidra_home;
        if (!IsGhidraHome(home)) {
            SetErr(err, errcap,
                   "provided Ghidra home is invalid (support\\analyzeHeadless.bat missing)");
            return 0;
        }
    } else if (!FindGhidraHome(home)) {
        SetErr(err, errcap,
               "Ghidra installation not found. Keep the bundled ghidra_* directory "
               "beside smv_gui.exe, or set SMV_GHIDRA_HOME.");
        return 0;
    }
    if (!FileExists(sample_path)) {
        SetErr(err, errcap, "sample to decompile does not exist");
        return 0;
    }
    if (!FindJdkHome(jdk_home)) {
        SetErr(err, errcap,
               "JDK 21 not found. Install a 64-bit JDK 21 and set JAVA_HOME "
               "(or add its bin directory to PATH).");
        return 0;
    }
    if (!MakeTempRoot(temp_root, err, errcap)) {
        return 0;
    }
    project_dir = temp_root + L"\\proj";
    script_dir = temp_root + L"\\scripts";
    output_file = temp_root + L"\\decompiled.c";
    log_file = temp_root + L"\\headless.log";

    bool ok = false;
    if (!CreateDirectoryW(project_dir.c_str(), NULL)) {
        SetErr(err, errcap, "cannot create Ghidra project directory (Win32 error %lu)",
               (unsigned long)GetLastError());
    } else if (!CreateDirectoryW(script_dir.c_str(), NULL)) {
        SetErr(err, errcap, "cannot create Ghidra script directory (Win32 error %lu)",
               (unsigned long)GetLastError());
    } else if (!CreateDirectoryW((temp_root + L"\\profile").c_str(), NULL)) {
        SetErr(err, errcap, "cannot create private Ghidra profile directory (Win32 error %lu)",
               (unsigned long)GetLastError());
    } else if (!CreateDirectoryW((temp_root + L"\\appdata").c_str(), NULL)) {
        SetErr(err, errcap, "cannot create private Ghidra appdata directory (Win32 error %lu)",
               (unsigned long)GetLastError());
    } else if (!CreateDirectoryW((temp_root + L"\\localappdata").c_str(), NULL)) {
        SetErr(err, errcap, "cannot create private Ghidra localappdata directory (Win32 error %lu)",
               (unsigned long)GetLastError());
    } else if (!CreateDirectoryW((temp_root + L"\\tmp").c_str(), NULL)) {
        SetErr(err, errcap, "cannot create private Ghidra temp directory (Win32 error %lu)",
               (unsigned long)GetLastError());
    } else if (!RunAnalyzeHeadless(home, jdk_home, temp_root, sample_path, project_dir, script_dir,
                                   output_file, mode == 1 ? L"entry" : L"all",
                                   log_file, err, errcap)) {
        ok = false;
    } else if (!ReadFileBytes(output_file, output, err, errcap)) {
        ok = false;
    } else if (!SaveWideAsUtf16(output, &result, err, errcap)) {
        ok = false;
    } else {
        ok = true;
    }
    RemoveTree(temp_root);
    if (!ok) {
        if (result) {
            HeapFree(GetProcessHeap(), 0, result);
        }
        return 0;
    }
    if (err && errcap) {
        err[0] = 0;
    }
    *out_text = result;
    return 1;
}

SMV_GHIDRA_API int __cdecl smv_ghidra_decompile(const wchar_t* sample_path,
                                                const wchar_t* ghidra_home,
                                                wchar_t** out_text,
                                                char* err, size_t errcap)
{
    return smv_ghidra_decompile_ex(sample_path, ghidra_home, 0, out_text, err, errcap);
}

SMV_GHIDRA_API int __cdecl smv_ghidra_gui_import(const wchar_t* sample_path,
                                                 const wchar_t* ghidra_home,
                                                 const wchar_t* project_dir,
                                                 const wchar_t* project_name,
                                                 char* err, size_t errcap)
{
    std::wstring home;
    std::wstring jdk_home;
    std::wstring temp_root;
    std::wstring project_gpr;
    std::wstring project_rep;
    std::wstring profile_root;
    std::wstring import_log;
    std::wstring launch_log;
    bool ok = false;

    if (err && errcap) {
        err[0] = 0;
    }
    if (!sample_path || !sample_path[0]) {
        SetErr(err, errcap, "invalid sample path");
        return 0;
    }
    if (!project_dir || !project_dir[0] || !project_name || !project_name[0]) {
        SetErr(err, errcap, "invalid Ghidra project path");
        return 0;
    }
    if (!IsValidProjectName(project_name)) {
        SetErr(err, errcap, "invalid Ghidra project name");
        return 0;
    }
    if (ghidra_home && ghidra_home[0]) {
        home = ghidra_home;
        if (!IsGhidraHome(home)) {
            SetErr(err, errcap,
                   "provided Ghidra home is invalid (support\\analyzeHeadless.bat missing)");
            return 0;
        }
    } else if (!FindGhidraHome(home)) {
        SetErr(err, errcap,
               "Ghidra installation not found. Keep the bundled ghidra_* directory "
               "beside smv_gui.exe, or set SMV_GHIDRA_HOME.");
        return 0;
    }
    if (!FileExists(sample_path)) {
        SetErr(err, errcap, "sample to import does not exist");
        return 0;
    }
    if (!FindJdkHome(jdk_home)) {
        SetErr(err, errcap,
               "JDK 21 not found. Install a 64-bit JDK 21 and set JAVA_HOME "
               "(or add its bin directory to PATH).");
        return 0;
    }

    project_gpr = std::wstring(project_dir) + L"\\" + project_name + L".gpr";
    project_rep = std::wstring(project_dir) + L"\\" + project_name + L".rep";
    profile_root = std::wstring(project_dir) + L"\\.smv-ghidra-profile";
    if (FileExists(project_gpr) || DirExists(project_rep)) {
        SetErr(err, errcap, "Ghidra project already exists at that path");
        return 0;
    }
    if (!DirExists(project_dir)) {
        if (!CreateDirectoryW(project_dir, NULL) &&
            GetLastError() != ERROR_ALREADY_EXISTS) {
            SetErr(err, errcap,
                   "cannot create Ghidra project directory (Win32 error %lu)",
                   (unsigned long)GetLastError());
            return 0;
        }
    }
    if (!MakeTempRoot(temp_root, err, errcap)) {
        return 0;
    }
    if (PreparePrivateTempDirs(temp_root, err, errcap)) {
        import_log = temp_root + L"\\gui_import.log";
        std::wstring headless = home + L"\\support\\analyzeHeadless.bat";
        std::wstring inner = QuoteArg(headless) + L" " +
            QuoteArg(project_dir) + L" " + QuoteArg(project_name) +
            L" -import " + QuoteArg(sample_path) +
            L" -analysisTimeoutPerFile 600";
        if (RunHeadlessCommand(home, jdk_home, temp_root, inner, import_log,
                               err, errcap)) {
            if (!FileExists(project_gpr)) {
                std::string tail = ReadLogTail(import_log);
                SetErr(err, errcap,
                       "Ghidra import finished without creating the project file. "
                       "Log tail:\n%.1200s", tail.c_str());
            } else if (!EnsureDirectory(profile_root)) {
                SetErr(err, errcap,
                       "cannot create Ghidra GUI profile directory (Win32 error %lu)",
                       (unsigned long)GetLastError());
            } else if (!PreparePrivateTempDirs(profile_root, err, errcap)) {
                /* error already set */
            } else {
                launch_log = profile_root + L"\\gui_launch.log";
                if (LaunchGhidraGui(home, jdk_home, project_gpr,
                                    profile_root, launch_log, err, errcap)) {
                    ok = true;
                }
            }
        }
    }
    RemoveTree(temp_root);
    return ok ? 1 : 0;
}

SMV_GHIDRA_API void __cdecl smv_ghidra_free(wchar_t* text)
{
    if (text) {
        SecureZeroMemory(text, wcslen(text) * sizeof(wchar_t));
        HeapFree(GetProcessHeap(), 0, text);
    }
}

} /* extern "C" */

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_hinst = hinst;
        DisableThreadLibraryCalls(hinst);
    }
    return TRUE;
}
