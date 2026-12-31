/*
 * Prefilled false-negative report templates and mailto: URI construction.
 *
 * The GUI performs the actual ShellExecute/open.  This module stays free of
 * socket or SMTP code and never sends anything silently.
 */
#include <windows.h>
#include <string>
#include <cstdio>
#include "smv_report.h"

namespace {

std::wstring FormatSize(uint64_t bytes)
{
    static const wchar_t* units[] = { L"B", L"KiB", L"MiB", L"GiB", L"TiB" };
    long double v = (long double)bytes;
    int unit = 0;
    wchar_t buf[64];
    while (v >= 1024.0L && unit < 4) {
        v /= 1024.0L;
        unit++;
    }
    if (unit == 0) {
        swprintf_s(buf, sizeof(buf) / sizeof(buf[0]), L"%llu B",
                   (unsigned long long)bytes);
    } else {
        swprintf_s(buf, sizeof(buf) / sizeof(buf[0]), L"%.1f %s",
                   (double)v, units[unit]);
    }
    return buf;
}

std::wstring BaseName(const std::wstring& path)
{
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return path;
    }
    return path.substr(pos + 1);
}

std::string WideToUtf8(const std::wstring& s)
{
    if (s.empty()) {
        return std::string();
    }
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), NULL, 0,
                                NULL, NULL);
    if (n <= 0) {
        return std::string();
    }
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), &out[0], n,
                        NULL, NULL);
    return out;
}

std::wstring PercentEncode(const std::wstring& s)
{
    static const wchar_t hex[] = L"0123456789ABCDEF";
    std::string utf8 = WideToUtf8(s);
    std::wstring out;
    for (unsigned char c : utf8) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back((wchar_t)c);
        } else {
            out.push_back(L'%');
            out.push_back(hex[(c >> 4) & 0x0F]);
            out.push_back(hex[c & 0x0F]);
        }
    }
    return out;
}

const wchar_t* Recipient(SmvReportTarget target)
{
    switch (target) {
    case SMV_REPORT_HUORONG: return L"seclab@huorong.cn";
    case SMV_REPORT_360: return L"opensoft@360.cn";
    default: return L"";
    }
}

} /* namespace */

bool smv_report_compose(SmvReportTarget target, const SMV_SESSION_ITEM* item,
                        const wchar_t* archive_path,
                        std::wstring& subject, std::wstring& body,
                        std::wstring& mailto_url, std::wstring& web_url,
                        std::wstring& error)
{
    std::wstring name;
    std::wstring hash;
    std::wstring short_hash;
    std::wstring archive_name;
    std::wstring size_text;
    std::wstring type_text;
    std::wstring archive_line;
    bool chinese = (target != SMV_REPORT_MICROSOFT);
    const wchar_t* recipient;

    subject.clear();
    body.clear();
    mailto_url.clear();
    web_url.clear();
    error.clear();

    if (!item) {
        error = L"没有选中的样本。";
        return false;
    }
    name = smv_session_name(item);
    hash = smv_session_sha256(item);
    short_hash = hash.size() > 12 ? hash.substr(0, 12) : hash;
    size_text = FormatSize(smv_session_size(item));
    type_text = smv_session_type(item);
    if (archive_path && archive_path[0]) {
        archive_name = BaseName(archive_path);
        archive_line = chinese
                           ? (L"压缩包：" + archive_name + L"（密码 infected）")
                           : (L"Archive: " + archive_name + L" (password: infected)");
    } else {
        archive_line = chinese ? L"压缩包：未生成（请先打包）"
                               : L"Archive: not packaged";
    }
    if (name.empty()) {
        name = L"sample.bin";
    }
    if (short_hash.empty()) {
        short_hash = L"-";
    }

    if (chinese) {
        std::wstring vendor;
        std::wstring greeting = L"您好，";
        switch (target) {
        case SMV_REPORT_HUORONG:
            vendor = L"火绒漏报反馈";
            greeting = L"火绒安全团队：";
            break;
        case SMV_REPORT_360:
            vendor = L"360漏报反馈";
            greeting = L"360安全团队：";
            break;
        default: vendor = L"疑似漏报样本"; break;
        }
        subject = vendor + L"：" + name + L" - " + short_hash;
        body = greeting + L"\r\n\r\n"
               L"疑似漏报样本：\r\n"
               L"文件：" + name + L"\r\n"
               L"大小：" + size_text + L"\r\n"
               L"类型：" + type_text + L"\r\n"
               L"SHA-256：" + hash + L"\r\n"
               + archive_line + L"\r\n"
               L"补充说明：<请填写漏报产品/版本和检测情况>\r\n\r\n"
               L"请协助分析，谢谢。";
    } else {
        subject = L"False negative report - " + name + L" - " + short_hash;
        body = L"Hello Microsoft Defender team,\r\n\r\n"
               L"I would like to report a false negative sample:\r\n"
               L"File: " + name + L"\r\n"
               L"Size: " + size_text + L"\r\n"
               L"Type: " + type_text + L"\r\n"
               L"SHA-256: " + hash + L"\r\n"
               + archive_line + L"\r\n"
               L"Notes: <please add the affected product/version and detection details>\r\n\r\n"
               L"Please analyze the sample. Thank you.";
    }

    if (target == SMV_REPORT_MICROSOFT) {
        web_url = L"https://www.microsoft.com/en-us/wdsi/filesubmission";
        return true;
    }

    recipient = Recipient(target);
    mailto_url = L"mailto:";
    mailto_url += recipient;
    mailto_url += L"?subject=";
    mailto_url += PercentEncode(subject);
    mailto_url += L"&body=";
    mailto_url += PercentEncode(body);
    return true;
}
