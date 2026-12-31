/*
 * Password-protected sample packaging through an embedded 7-Zip standalone.
 *
 * The sample is decrypted only into a pipe that feeds 7za's stdin; no
 * plaintext sample file is written.  The archive is produced in a temporary
 * sibling file and renamed over the requested destination after success.
 */
#include <windows.h>
#include <string>
#include <vector>
#include <cstring>
#include "smv_pack.h"
#include "smv_resources.h"

#ifndef RT_RCDATA
#define RT_RCDATA MAKEINTRESOURCEW(10)
#endif

namespace {

const DWORD kPackWaitMs = 20u * 60u * 1000u;

class UniqueHandle {
public:
    UniqueHandle() : h_(INVALID_HANDLE_VALUE) {}
    explicit UniqueHandle(HANDLE h) : h_(h) {}
    ~UniqueHandle() { Reset(); }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    HANDLE get() const { return h_; }
    bool valid() const { return h_ != INVALID_HANDLE_VALUE && h_ != NULL; }
    void Reset(HANDLE h = INVALID_HANDLE_VALUE) {
        if (valid()) {
            CloseHandle(h_);
        }
        h_ = h;
    }
private:
    HANDLE h_;
};

struct TempDirGuard {
    std::wstring dir;
    ~TempDirGuard();
};

std::wstring Win32Text(DWORD code)
{
    LPWSTR local = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER |
                             FORMAT_MESSAGE_FROM_SYSTEM |
                             FORMAT_MESSAGE_IGNORE_INSERTS,
                             NULL, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                             (LPWSTR)&local, 0, NULL);
    std::wstring s;
    if (n != 0 && local) {
        s.assign(local, n);
    }
    if (local) {
        LocalFree(local);
    }
    while (!s.empty() && (s.back() == L'\r' || s.back() == L'\n' || s.back() == L' ')) {
        s.pop_back();
    }
    return s;
}

std::wstring Win32Message(DWORD code)
{
    std::wstring s = L"Win32 error " + std::to_wstring((unsigned long)code);
    std::wstring t = Win32Text(code);
    if (!t.empty()) {
        s += L": " + t;
    }
    return s;
}

std::wstring JoinPath(const std::wstring& dir, const wchar_t* name)
{
    std::wstring s = dir;
    if (!s.empty() && s.back() != L'\\' && s.back() != L'/') {
        s.push_back(L'\\');
    }
    s += name;
    return s;
}

std::wstring QuoteArg(const std::wstring& s)
{
    return L"\"" + s + L"\"";
}

bool DirExists(const std::wstring& path)
{
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

void RemoveTree(const std::wstring& dir)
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

TempDirGuard::~TempDirGuard()
{
    if (!dir.empty()) {
        RemoveTree(dir);
    }
}

std::wstring Utf8ToWide(const char* data, size_t len)
{
    if (!data || len == 0) {
        return L"";
    }
    int n = MultiByteToWideChar(CP_UTF8, 0, data, (int)len, NULL, 0);
    if (n <= 0) {
        n = MultiByteToWideChar(CP_ACP, 0, data, (int)len, NULL, 0);
        if (n <= 0) {
            return L"";
        }
        std::wstring s((size_t)n, L'\0');
        MultiByteToWideChar(CP_ACP, 0, data, (int)len, &s[0], n);
        return s;
    }
    std::wstring s((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, data, (int)len, &s[0], n);
    return s;
}

std::wstring ReadTextTail(const std::wstring& path, size_t maxBytes)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return L"";
    }
    LARGE_INTEGER size;
    std::string bytes;
    if (GetFileSizeEx(h, &size) && size.QuadPart > 0) {
        size_t want = (size.QuadPart > (LONGLONG)maxBytes) ? maxBytes : (size_t)size.QuadPart;
        LARGE_INTEGER pos;
        pos.QuadPart = size.QuadPart - (LONGLONG)want;
        if (SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) {
            bytes.resize(want);
            DWORD got = 0;
            if (ReadFile(h, &bytes[0], (DWORD)want, &got, NULL)) {
                bytes.resize(got);
            } else {
                bytes.clear();
            }
        }
    }
    CloseHandle(h);
    for (char& c : bytes) {
        unsigned char uc = (unsigned char)c;
        if (uc != '\r' && uc != '\n' && uc != '\t' && (uc < 0x20 || uc == 0x7F)) {
            c = ' ';
        }
    }
    return Utf8ToWide(bytes.data(), bytes.size());
}

void AppendLog(std::wstring& message, const std::wstring& logPath)
{
    std::wstring tail = ReadTextTail(logPath, 2000);
    if (!tail.empty()) {
        message += L"\n7-Zip 输出：\n";
        message += tail;
    }
}

bool MakeTempDir(std::wstring& dir, std::wstring& error)
{
    wchar_t temp[32768];
    DWORD n = GetTempPathW((DWORD)(sizeof(temp) / sizeof(temp[0])), temp);
    if (n == 0 || n >= (DWORD)(sizeof(temp) / sizeof(temp[0]))) {
        error = L"无法获取临时目录（" + Win32Message(GetLastError()) + L"）。";
        return false;
    }
    std::wstring root(temp);
    for (unsigned attempt = 0; attempt < 64; attempt++) {
        std::wstring name = L"smv_pack_" + std::to_wstring((unsigned long)GetCurrentProcessId()) +
                            L"_" + std::to_wstring(GetTickCount64()) + L"_" +
                            std::to_wstring(attempt);
        std::wstring cand = JoinPath(root, name.c_str());
        if (CreateDirectoryW(cand.c_str(), NULL)) {
            dir = cand;
            return true;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS) {
            error = L"无法创建临时目录（" + Win32Message(GetLastError()) + L"）。";
            return false;
        }
    }
    error = L"无法创建唯一的临时目录。";
    return false;
}

bool WriteResource(HINSTANCE module, int id, const std::wstring& path, std::wstring& error)
{
    HRSRC res = FindResourceW(module, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!res) {
        error = L"内嵌的 7-Zip 资源不存在。";
        return false;
    }
    DWORD size = SizeofResource(module, res);
    HGLOBAL data = LoadResource(module, res);
    const void* p = data ? LockResource(data) : NULL;
    if (!p || size == 0) {
        error = L"内嵌的 7-Zip 资源为空。";
        return false;
    }
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        error = L"无法释放 7-Zip（" + Win32Message(GetLastError()) + L"）。";
        return false;
    }
    const unsigned char* bytes = (const unsigned char*)p;
    size_t left = (size_t)size;
    bool ok = true;
    while (left > 0) {
        DWORD chunk = (DWORD)((left > (64ULL << 20)) ? (64ULL << 20) : left);
        DWORD written = 0;
        if (!WriteFile(h, bytes, chunk, &written, NULL) || written == 0) {
            ok = false;
            break;
        }
        bytes += written;
        left -= written;
    }
    DWORD e = GetLastError();
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(path.c_str());
        error = L"写入 7-Zip 失败（" + Win32Message(e) + L"）。";
        return false;
    }
    return true;
}

struct PipeSink {
    HANDLE pipe;
    DWORD error;
    bool failed;
};

int WritePipeSink(void* ctx, const unsigned char* data, size_t len)
{
    PipeSink* sink = (PipeSink*)ctx;
    size_t off = 0;
    if (!sink || sink->pipe == INVALID_HANDLE_VALUE) {
        return 0;
    }
    while (off < len) {
        DWORD chunk = (DWORD)((len - off > (64ULL << 20)) ? (64ULL << 20) : (len - off));
        DWORD written = 0;
        if (!WriteFile(sink->pipe, data + off, chunk, &written, NULL) || written == 0) {
            sink->failed = true;
            sink->error = GetLastError();
            return 0;
        }
        off += written;
    }
    return 1;
}

} /* namespace */

bool smv_pack_archive(HINSTANCE module, SMV_SESSION_ITEM* item, int format,
                      const wchar_t* archive_path, std::wstring& error)
{
    std::wstring temp;
    TempDirGuard tempGuard;
    HANDLE pipeReadRaw = NULL;
    HANDLE pipeWriteRaw = NULL;
    SECURITY_ATTRIBUTES sa;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    UniqueHandle pipeRead;
    UniqueHandle pipeWrite;
    UniqueHandle logHandle;
    UniqueHandle process;
    UniqueHandle thread;
    std::wstring sevenza;
    std::wstring logPath;
    std::wstring partial;
    std::wstring sampleName;
    std::wstring cmdline;
    char streamErr[1024];
    int streamResult;
    PipeSink sink;
    DWORD exitCode = 0;
    DWORD waitResult;
    bool timedOut = false;

    error.clear();
    if (!item || !archive_path || !archive_path[0]) {
        error = L"打包参数无效。";
        return false;
    }
    if (format != SMV_PACK_ZIP && format != SMV_PACK_7Z) {
        error = L"不支持的压缩格式。";
        return false;
    }
    if (!MakeTempDir(temp, error)) {
        return false;
    }
    tempGuard.dir = temp;
    sevenza = JoinPath(temp, L"7za.exe");
    logPath = JoinPath(temp, L"7za.log");
    if (!WriteResource(module, IDR_SMV_7ZA, sevenza, error)) {
        return false;
    }

    partial = std::wstring(archive_path) + L".partial";
    DeleteFileW(partial.c_str());

    sampleName = smv_session_name(item);
    if (sampleName.empty()) {
        sampleName = L"sample.bin";
    }

    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&pipeReadRaw, &pipeWriteRaw, &sa, 0)) {
        error = L"无法创建管道（" + Win32Message(GetLastError()) + L"）。";
        return false;
    }
    pipeRead.Reset(pipeReadRaw);
    pipeWrite.Reset(pipeWriteRaw);
    if (!SetHandleInformation(pipeWrite.get(), HANDLE_FLAG_INHERIT, 0)) {
        error = L"无法配置匿名管道（" + Win32Message(GetLastError()) + L"）。";
        return false;
    }

    logHandle.Reset(CreateFileW(logPath.c_str(), GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL));
    if (!logHandle.valid()) {
        error = L"无法创建 7-Zip 日志（" + Win32Message(GetLastError()) + L"）。";
        return false;
    }

    cmdline = QuoteArg(sevenza) + L" a -t";
    cmdline += (format == SMV_PACK_ZIP) ? L"zip" : L"7z";
    cmdline += L" -pinfected -y -bd -bso0 -bsp0 -sccUTF-8";
    if (format == SMV_PACK_ZIP) {
        cmdline += L" -mem=ZipCrypto";
    }
    cmdline += L" " + QuoteArg(partial);
    cmdline += L" -si\"" + sampleName + L"\"";

    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput = pipeRead.get();
    si.hStdOutput = logHandle.get();
    si.hStdError = logHandle.get();

    std::vector<wchar_t> mutableCmd(cmdline.begin(), cmdline.end());
    mutableCmd.push_back(L'\0');
    if (!CreateProcessW(sevenza.c_str(), mutableCmd.data(), NULL, NULL, TRUE,
                        CREATE_NO_WINDOW, NULL, temp.c_str(), &si, &pi)) {
        error = L"无法启动内嵌的 7-Zip（" + Win32Message(GetLastError()) + L"）。";
        return false;
    }
    process.Reset(pi.hProcess);
    thread.Reset(pi.hThread);
    pipeRead.Reset();
    logHandle.Reset();

    sink.pipe = pipeWrite.get();
    sink.error = 0;
    sink.failed = false;
    ZeroMemory(streamErr, sizeof(streamErr));
    streamResult = smv_session_stream_plaintext(item, WritePipeSink, &sink,
                                                streamErr, sizeof(streamErr));
    pipeWrite.Reset();

    waitResult = WaitForSingleObject(process.get(), kPackWaitMs);
    if (waitResult == WAIT_TIMEOUT) {
        timedOut = true;
        TerminateProcess(process.get(), 1);
        WaitForSingleObject(process.get(), 10000);
        error = L"7-Zip 打包超时。";
    } else {
        if (!GetExitCodeProcess(process.get(), &exitCode)) {
            exitCode = (DWORD)-1;
        }
    }
    process.Reset();
    thread.Reset();

    if (timedOut) {
        AppendLog(error, logPath);
        DeleteFileW(partial.c_str());
        return false;
    }
    if (!streamResult) {
        error = L"读取样本数据失败：" + Utf8ToWide(streamErr, strlen(streamErr));
        if (streamErr[0] == '\0') {
            error = L"读取样本数据失败。";
        }
        AppendLog(error, logPath);
        DeleteFileW(partial.c_str());
        return false;
    }
    if (exitCode != 0) {
        error = L"7-Zip 打包失败（退出码 " + std::to_wstring((unsigned long)exitCode) + L"）。";
        AppendLog(error, logPath);
        DeleteFileW(partial.c_str());
        return false;
    }
    if (!MoveFileExW(partial.c_str(), archive_path, MOVEFILE_REPLACE_EXISTING)) {
        error = L"无法写入目标压缩包（" + Win32Message(GetLastError()) + L"）。";
        DeleteFileW(partial.c_str());
        return false;
    }
    return true;
}
