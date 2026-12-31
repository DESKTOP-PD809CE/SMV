/*
 * SMV GUI - session-based in-memory sample relay.
 *
 * The main view is a native Direct2D + DirectWrite self-drawn interface; file
 * dialogs, message boxes and popup menus use standard Windows UI.  The
 * session has no application-state persistence and the code has no direct
 * socket/HTTP/SMTP client.
 *
 * Explicit user actions may calculate SHA-256, write a password-protected
 * archive through the embedded 7-Zip tool, open the default mail client or a
 * vendor submission page, export plaintext, or run Ghidra headless through
 * smv_ghidra.dll.  The release carries a full Ghidra 12.2 distribution in
 * bin\ghidra_*; the DLL prefers it.  Nothing is sent or uploaded
 * automatically.  Ghidra analysis temporarily writes the selected sample to
 * disk; the temporary sample and the Ghidra project are removed when the
 * operation finishes.  JDK 21 is a separate prerequisite; if it is missing,
 * the GUI opens the official JDK download page.  Ghidra itself may keep its
 * own logs/cache under the user profile.
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <windowsx.h>
#include <commdlg.h>
#include <cderr.h>
#include <shellapi.h>
#include <d2d1.h>
#include <d2d1helper.h>
#include <dwrite.h>
#include <dwmapi.h>
#include <wrl/client.h>
#include <string>
#include <vector>
#include <utility>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <cstring>
#include <cwctype>
#include <thread>

#include "smv_session.h"
#include "smv_pack.h"
#include "smv_report.h"
#include "smv_baseline.h"

#pragma comment(lib, "d2d1.lib")
#pragma comment(lib, "dwrite.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

using Microsoft::WRL::ComPtr;

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif
#ifndef DWMWA_BORDER_COLOR
#define DWMWA_BORDER_COLOR 34
#endif
#ifndef DWMWA_CAPTION_COLOR
#define DWMWA_CAPTION_COLOR 35
#endif
#ifndef DWMWA_TEXT_COLOR
#define DWMWA_TEXT_COLOR 36
#endif

static const wchar_t* const kMainClass = L"SmvSessionGui";
static const wchar_t* const kViewClass = L"SmvViewer";
static const wchar_t* const kMainTitle = L"SMV 会话（内存中转）";
static const wchar_t* const kMainTitleDegraded = L"SMV 会话（允许分页降级）";
static const wchar_t* const kJdkDownloadUrl =
    L"https://adoptium.net/temurin/releases/?version=21";
static constexpr DWORD kImportBufferChars = 32768;

static const uint32_t kAccent = 0x5B9DFF;
static const uint32_t kAccentHot = 0x7DB4FF;
static const uint32_t kText = 0xE8EEF8;
static const uint32_t kMuted = 0x909DB0;
static const uint32_t kSoft = 0x65738A;
static const uint32_t kCard = 0x111925;
static const uint32_t kBorder = 0x222E41;
static const uint32_t kTrack = 0x202B3C;
static const uint32_t kDanger = 0xFF7B7B;
static const uint32_t kDangerBg = 0x2B171C;
static const uint32_t kDisabled = 0x151D29;

static const uint32_t kPageBg = 0xFFFFFF;
static const uint32_t kPageBgAlt = 0xF7F7F7;
static const uint32_t kPageBorder = 0xE3E3E3;
static const uint32_t kPageText = 0x1B1B1B;
static const uint32_t kPageMuted = 0x6E6E6E;
static const uint32_t kPageDivider = 0xE8E8E8;
static const uint32_t kPageGreen = 0x107C10;
static const uint32_t kPageAmber = 0xA46000;
static const uint32_t kPageRed = 0xC42B1C;
static const uint32_t kPageBlue = 0x0067C0;
static const uint32_t kPageScrollTrack = 0xEFEFEF;
static const uint32_t kPageScrollThumb = 0x9F9F9F;

static HINSTANCE g_instance;
static HWND g_main;
static HWND g_view_hwnd;
static std::vector<SMV_SESSION_ITEM*> g_items;
static float g_scale = 1.0f;
static float g_scroll = 0.0f;
static bool g_allow_unlocked = false;
static int g_sel = -1;
static int g_hover = 0;
static int g_hover_row = -1;

static std::wstring g_last_dir;
static std::wstring g_last_archive_path;
static const SMV_SESSION_ITEM* g_last_archive_owner = nullptr;
static std::wstring g_last_status;
static SmvBaselineReport g_baseline_current;
static SmvBaselineReport g_baseline_previous;
static std::wstring g_baseline_prompted_signature;
static std::wstring g_baseline_save_error;
static bool g_baseline_have_current = false;
static bool g_baseline_have_previous = false;
static bool g_baseline_checking = false;
static bool g_baseline_request_pending = false;
static int g_baseline_request_trigger = 0;
static bool g_show_baseline = false;
static int g_baseline_page = 0;
static bool g_baseline_auto_startup = true;
static bool g_baseline_auto_import = true;
static bool g_baseline_auto_periodic = true;
static float g_baseline_scroll = 0.0f;
static float g_baseline_content_h = 0.0f;
static float g_baseline_viewport_h = 0.0f;
static SmvTpmInfo g_tpm_info;
static bool g_tpm_info_loaded = false;

enum BaselinePage {
    BASELINE_PAGE_SUMMARY = 0,
    BASELINE_PAGE_DETAILS,
    BASELINE_PAGE_TPM,
    BASELINE_PAGE_TIMING
};

enum BaselineTrigger {
    BASELINE_TRIGGER_NONE = 0,
    BASELINE_TRIGGER_STARTUP,
    BASELINE_TRIGGER_IMPORT,
    BASELINE_TRIGGER_PERIODIC,
    BASELINE_TRIGGER_MANUAL
};

#define WM_SMV_GHIDRA_DONE (WM_APP + 1)
#define WM_SMV_BASELINE_RUN (WM_APP + 2)
#define SMV_STATUS_TIMER_ID 1
#define SMV_BASELINE_TIMER_ID 2

typedef int (__cdecl *SmvGhidraFindFn)(wchar_t*, size_t, char*, size_t);
typedef int (__cdecl *SmvGhidraFindJdkFn)(wchar_t*, size_t, char*, size_t);
typedef int (__cdecl *SmvGhidraDecompileFn)(const wchar_t*, const wchar_t*,
                                            wchar_t**, char*, size_t);
typedef int (__cdecl *SmvGhidraDecompileExFn)(const wchar_t*, const wchar_t*,
                                              int, wchar_t**, char*, size_t);
typedef int (__cdecl *SmvGhidraGuiImportFn)(const wchar_t*, const wchar_t*,
                                            const wchar_t*, const wchar_t*,
                                            char*, size_t);
typedef void (__cdecl *SmvGhidraFreeFn)(wchar_t*);

static HMODULE g_ghidra_dll = nullptr;
static SmvGhidraFindFn g_ghidra_find_fn = nullptr;
static SmvGhidraFindJdkFn g_ghidra_find_jdk_fn = nullptr;
static SmvGhidraDecompileFn g_ghidra_decompile_fn = nullptr;
static SmvGhidraDecompileExFn g_ghidra_decompile_ex_fn = nullptr;
static SmvGhidraGuiImportFn g_ghidra_gui_import_fn = nullptr;
static SmvGhidraFreeFn g_ghidra_free_fn = nullptr;
static std::thread* g_ghidra_thread = nullptr;
static bool g_ghidra_busy = false;

struct GhidraJobResult {
    bool ok;
    int mode = 0;
    std::wstring output;
    std::wstring error;
    std::wstring sample_name;
    std::wstring project_gpr;
};

static std::wstring g_view_text;
static ComPtr<IDWriteTextLayout> g_view_layout;
static std::wstring g_view_type;
static std::wstring g_view_detail;
static BYTE g_view_header[64];
static size_t g_view_header_len = 0;
static float g_view_scroll = 0.0f;
static float g_view_content_h = 0.0f;
static float g_view_viewport_h = 0.0f;
static int g_view_hover = 0;
static HWND g_view_find_dialog = nullptr;
static FINDREPLACEW g_view_find = {};
static wchar_t g_view_find_what[2048] = L"";
static bool g_view_search_valid = false;
static size_t g_view_search_pos = 0;
static UINT g_view_find_msg = 0;
static bool g_view_search_match_case = false;
static bool g_view_search_whole_word = false;
static std::wstring g_view_search_needle;

enum {
    VIEW_HIT_NONE = 0,
    VIEW_HIT_CLOSE,
    VIEW_HIT_COPY,
    VIEW_HIT_SAVE,
    VIEW_HIT_FIND
};

enum {
    HIT_NONE = 0,
    HIT_IMPORT,
    HIT_READ,
    HIT_DESTROY,
    HIT_DESTROYALL,
    HIT_HASH,
    HIT_PACK,
    HIT_REPORT,
    HIT_EXPORT,
    HIT_DECOMPILE,
    HIT_SECURITY,
    HIT_BASELINE_REFRESH,
    HIT_BASELINE_BACK,
    HIT_BASELINE_DETAILS,
    HIT_BASELINE_TIMING,
    HIT_BASELINE_TPM_ROW,
    HIT_BASELINE_TOGGLE_STARTUP,
    HIT_BASELINE_TOGGLE_IMPORT,
    HIT_BASELINE_TOGGLE_PERIODIC,
    HIT_ROW
};

struct Gfx {
    ComPtr<ID2D1Factory> d2d;
    ComPtr<IDWriteFactory> dw;
    ComPtr<ID2D1HwndRenderTarget> main_rt;
    ComPtr<ID2D1HwndRenderTarget> view_rt;
    ComPtr<IDWriteTextFormat> brand;
    ComPtr<IDWriteTextFormat> tag;
    ComPtr<IDWriteTextFormat> head;
    ComPtr<IDWriteTextFormat> head_r;
    ComPtr<IDWriteTextFormat> small_fmt;
    ComPtr<IDWriteTextFormat> small_r_fmt;
    ComPtr<IDWriteTextFormat> item;
    ComPtr<IDWriteTextFormat> meta_r;
    ComPtr<IDWriteTextFormat> button;
    ComPtr<IDWriteTextFormat> check;
    ComPtr<IDWriteTextFormat> note;
    ComPtr<IDWriteTextFormat> empty;
    ComPtr<IDWriteTextFormat> hint;
    ComPtr<IDWriteTextFormat> view;
    ComPtr<IDWriteTextFormat> view_head;
    ComPtr<IDWriteTextFormat> base_section;
    ComPtr<IDWriteTextFormat> mono_small;

    bool MakeFormat(ComPtr<IDWriteTextFormat>& out, const wchar_t* family, float size,
                    DWRITE_FONT_WEIGHT weight, DWRITE_TEXT_ALIGNMENT align,
                    DWRITE_PARAGRAPH_ALIGNMENT palign, DWRITE_WORD_WRAPPING wrap)
    {
        HRESULT hr = dw->CreateTextFormat(family, nullptr, weight,
                                          DWRITE_FONT_STYLE_NORMAL,
                                          DWRITE_FONT_STRETCH_NORMAL,
                                          size * g_scale, L"zh-CN",
                                          out.GetAddressOf());
        if (FAILED(hr)) {
            return false;
        }
        out->SetTextAlignment(align);
        out->SetParagraphAlignment(palign);
        out->SetWordWrapping(wrap);
        return true;
    }

    bool Initialize()
    {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) {
            return false;
        }
        hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED,
                               __uuidof(ID2D1Factory), nullptr,
                               reinterpret_cast<void**>(d2d.GetAddressOf()));
        if (FAILED(hr)) {
            return false;
        }
        hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED,
                                 __uuidof(IDWriteFactory),
                                 reinterpret_cast<IUnknown**>(dw.GetAddressOf()));
        if (FAILED(hr)) {
            return false;
        }
        if (!MakeFormat(brand, L"Segoe UI", 28.0f, DWRITE_FONT_WEIGHT_BOLD,
                        DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(tag, L"Microsoft YaHei UI", 12.5f, DWRITE_FONT_WEIGHT_NORMAL,
                        DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(head, L"Microsoft YaHei UI", 11.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD,
                        DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(head_r, L"Microsoft YaHei UI", 11.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD,
                        DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(small_fmt, L"Microsoft YaHei UI", 11.0f, DWRITE_FONT_WEIGHT_NORMAL,
                        DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(small_r_fmt, L"Microsoft YaHei UI", 11.0f, DWRITE_FONT_WEIGHT_NORMAL,
                        DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(item, L"Microsoft YaHei UI", 14.5f, DWRITE_FONT_WEIGHT_NORMAL,
                        DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(meta_r, L"Microsoft YaHei UI", 12.5f, DWRITE_FONT_WEIGHT_NORMAL,
                        DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(button, L"Microsoft YaHei UI", 13.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD,
                        DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(check, L"Microsoft YaHei UI", 13.5f, DWRITE_FONT_WEIGHT_NORMAL,
                        DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(note, L"Microsoft YaHei UI", 11.0f, DWRITE_FONT_WEIGHT_NORMAL,
                        DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(empty, L"Microsoft YaHei UI", 20.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD,
                        DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(hint, L"Microsoft YaHei UI", 12.5f, DWRITE_FONT_WEIGHT_NORMAL,
                        DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                        DWRITE_WORD_WRAPPING_WRAP) ||
            !MakeFormat(view, L"Consolas", 13.0f, DWRITE_FONT_WEIGHT_NORMAL,
                        DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                        DWRITE_WORD_WRAPPING_WRAP) ||
            !MakeFormat(view_head, L"Microsoft YaHei UI", 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD,
                        DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(base_section, L"Microsoft YaHei UI", 15.0f,
                        DWRITE_FONT_WEIGHT_SEMI_BOLD,
                        DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                        DWRITE_WORD_WRAPPING_NO_WRAP) ||
            !MakeFormat(mono_small, L"Consolas", 11.5f, DWRITE_FONT_WEIGHT_NORMAL,
                        DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                        DWRITE_WORD_WRAPPING_NO_WRAP)) {
            return false;
        }
        return true;
    }
};

static Gfx g_gfx;

#define P(v) ((float)(v) * g_scale)

static D2D1_COLOR_F Col(uint32_t rgb, float alpha = 1.0f)
{
    return D2D1::ColorF(float((rgb >> 16) & 0xFF) / 255.0f,
                        float((rgb >> 8) & 0xFF) / 255.0f,
                        float(rgb & 0xFF) / 255.0f, alpha);
}

static ComPtr<ID2D1SolidColorBrush> Solid(ID2D1RenderTarget* rt, uint32_t rgb,
                                          float alpha = 1.0f)
{
    ComPtr<ID2D1SolidColorBrush> brush;
    if (FAILED(rt->CreateSolidColorBrush(Col(rgb, alpha), brush.GetAddressOf()))) {
        return brush;
    }
    return brush;
}

static void FillRound(ID2D1RenderTarget* rt, const D2D1_RECT_F& r, float radius,
                      uint32_t rgb, float alpha = 1.0f)
{
    auto brush = Solid(rt, rgb, alpha);
    if (brush) {
        rt->FillRoundedRectangle(D2D1::RoundedRect(r, radius, radius), brush.Get());
    }
}

static void StrokeRound(ID2D1RenderTarget* rt, const D2D1_RECT_F& r, float radius,
                        uint32_t rgb, float alpha, float width)
{
    auto brush = Solid(rt, rgb, alpha);
    if (brush) {
        rt->DrawRoundedRectangle(D2D1::RoundedRect(r, radius, radius), brush.Get(),
                                 width, nullptr);
    }
}

static void DrawLine(ID2D1RenderTarget* rt, float x1, float y1, float x2, float y2,
                     uint32_t rgb, float alpha, float width)
{
    auto brush = Solid(rt, rgb, alpha);
    if (brush) {
        rt->DrawLine(D2D1::Point2F(x1, y1), D2D1::Point2F(x2, y2), brush.Get(),
                     width, nullptr);
    }
}

static void Text(ID2D1RenderTarget* rt, const wchar_t* text, IDWriteTextFormat* fmt,
                 const D2D1_RECT_F& r, uint32_t rgb, float alpha = 1.0f)
{
    auto brush = Solid(rt, rgb, alpha);
    if (!brush || !text || !fmt) {
        return;
    }
    rt->DrawText(text, static_cast<UINT32>(wcslen(text)), fmt, r, brush.Get(),
                 D2D1_DRAW_TEXT_OPTIONS_CLIP);
}

static uint32_t TypeColor(const wchar_t* type)
{
    if (!type || !*type) {
        return 0x7C8BA1;
    }
    if (wcsncmp(type, L"PE", 2) == 0 || wcsncmp(type, L"MZ", 2) == 0) {
        return 0xFF8E7A;
    }
    if (wcsncmp(type, L"ELF", 3) == 0) {
        return 0xC39BFF;
    }
    if (wcsncmp(type, L"Mach-O", 6) == 0 || wcsncmp(type, L"Java", 4) == 0) {
        return 0xFFB36B;
    }
    if (wcsncmp(type, L"ZIP", 3) == 0 || wcsncmp(type, L"7-Zip", 5) == 0 ||
        wcsncmp(type, L"RAR", 3) == 0 || wcsncmp(type, L"GZIP", 4) == 0 ||
        wcsncmp(type, L"BZIP2", 5) == 0 || wcsncmp(type, L"XZ", 2) == 0 ||
        wcsncmp(type, L"ZSTD", 4) == 0 || wcsncmp(type, L"CAB", 3) == 0 ||
        wcsncmp(type, L"TAR", 3) == 0 || wcsncmp(type, L"ISO9660", 7) == 0) {
        return 0xE8C66A;
    }
    if (wcsncmp(type, L"PDF", 3) == 0 || wcsncmp(type, L"OLE", 3) == 0 ||
        wcsncmp(type, L"RTF", 3) == 0) {
        return 0x65D6A6;
    }
    if (wcsncmp(type, L"PNG", 3) == 0 || wcsncmp(type, L"JPEG", 4) == 0 ||
        wcsncmp(type, L"GIF", 3) == 0 || wcsncmp(type, L"TIFF", 4) == 0 ||
        wcsncmp(type, L"ICO", 3) == 0 || wcsncmp(type, L"WEBP", 4) == 0 ||
        wcsncmp(type, L"BMP", 3) == 0 || wcsncmp(type, L"WAV", 3) == 0 ||
        wcsncmp(type, L"AVI", 3) == 0 || wcsncmp(type, L"OGG", 3) == 0 ||
        wcsncmp(type, L"FLAC", 4) == 0 || wcsncmp(type, L"MP3", 3) == 0 ||
        wcsncmp(type, L"MP4", 3) == 0) {
        return 0x5BC0EB;
    }
    if (wcsncmp(type, L"TEXT", 4) == 0 || wcsncmp(type, L"SCRIPT", 6) == 0 ||
        wcsncmp(type, L"XML", 3) == 0 || wcsncmp(type, L"HTML", 4) == 0) {
        return 0x9DB5D6;
    }
    if (wcsncmp(type, L"SQLite", 6) == 0 || wcsncmp(type, L"WASM", 4) == 0 ||
        wcsncmp(type, L"LNK", 3) == 0 || wcsncmp(type, L"CHM", 3) == 0 ||
        wcsncmp(type, L"REG", 3) == 0) {
        return 0x6FC5C3;
    }
    return 0x7C8BA1;
}

static void LockBadge(ID2D1RenderTarget* rt, float x, float y, float s)
{
    float cx = x + s * 0.5f;
    FillRound(rt, D2D1::RectF(x, y, x + s, y + s), s * 0.28f, kAccent, 0.14f);
    StrokeRound(rt, D2D1::RectF(x, y, x + s, y + s), s * 0.28f, kAccent, 0.35f, P(1.0f));
    {
        auto brush = Solid(rt, 0x8DB8FF);
        if (brush) {
            D2D1_ELLIPSE e = D2D1::Ellipse(D2D1::Point2F(cx, y + s * 0.43f),
                                           s * 0.15f, s * 0.17f);
            rt->DrawEllipse(e, brush.Get(), s * 0.055f, nullptr);
        }
    }
    FillRound(rt, D2D1::RectF(x + s * 0.30f, y + s * 0.47f,
                              x + s * 0.70f, y + s * 0.75f),
              s * 0.06f, 0x8DB8FF);
    FillRound(rt, D2D1::RectF(x + s * 0.465f, y + s * 0.56f,
                              x + s * 0.535f, y + s * 0.66f),
              s * 0.035f, 0x0B1018);
}

static void FileIcon(ID2D1RenderTarget* rt, float x, float y, float s)
{
    FillRound(rt, D2D1::RectF(x, y, x + s, y + s), s * 0.22f, 0xFFFFFF, 0.06f);
    StrokeRound(rt, D2D1::RectF(x, y, x + s, y + s), s * 0.22f, 0xFFFFFF, 0.10f, P(1.0f));
    DrawLine(rt, x + s * 0.30f, y + s * 0.38f, x + s * 0.70f, y + s * 0.38f,
             kAccent, 0.85f, P(1.6f));
    DrawLine(rt, x + s * 0.30f, y + s * 0.56f, x + s * 0.62f, y + s * 0.56f,
             kAccent, 0.55f, P(1.6f));
    DrawLine(rt, x + s * 0.30f, y + s * 0.72f, x + s * 0.52f, y + s * 0.72f,
             kAccent, 0.35f, P(1.6f));
}

static void DrawButton(ID2D1RenderTarget* rt, const D2D1_RECT_F& r, const wchar_t* label,
                       int kind, bool hover, bool enabled)
{
    uint32_t fill;
    uint32_t border;
    uint32_t text;
    if (!enabled) {
        fill = kDisabled;
        border = 0x202A39;
        text = 0x5A667A;
    } else if (kind == 0) {
        fill = hover ? kAccentHot : kAccent;
        border = fill;
        text = 0x0A101A;
    } else if (kind == 1) {
        fill = hover ? 0x3A1F25 : kDangerBg;
        border = 0x6B3239;
        text = kDanger;
    } else {
        fill = hover ? 0x1A2433 : 0x121A26;
        border = 0x2A3648;
        text = hover ? kText : 0xA8B4C6;
    }
    FillRound(rt, r, P(10), fill);
    StrokeRound(rt, r, P(10), border, 1.0f, P(1.0f));
    Text(rt, label, g_gfx.button.Get(), r, text);
}

static bool EnsureTarget(HWND hwnd, ComPtr<ID2D1HwndRenderTarget>& slot)
{
    RECT rc;
    GetClientRect(hwnd, &rc);
    UINT32 w = static_cast<UINT32>(rc.right - rc.left);
    UINT32 h = static_cast<UINT32>(rc.bottom - rc.top);
    if (w == 0 || h == 0) {
        return false;
    }
    if (!slot) {
        D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties(
            D2D1_RENDER_TARGET_TYPE_DEFAULT,
            D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE),
            96.0f, 96.0f);
        D2D1_HWND_RENDER_TARGET_PROPERTIES hp = D2D1::HwndRenderTargetProperties(
            hwnd, D2D1::SizeU(w, h));
        if (FAILED(g_gfx.d2d->CreateHwndRenderTarget(props, hp, slot.GetAddressOf()))) {
            return false;
        }
    } else {
        if (FAILED(slot->Resize(D2D1::SizeU(w, h)))) {
            return false;
        }
    }
    return true;
}

struct Layout {
    float W;
    float H;
    D2D1_RECT_F list;
    D2D1_RECT_F baseline;
    D2D1_RECT_F viewport;
    D2D1_RECT_F import;
    D2D1_RECT_F security;
    D2D1_RECT_F read;
    D2D1_RECT_F destroy;
    D2D1_RECT_F destroy_all;
    D2D1_RECT_F hash;
    D2D1_RECT_F pack;
    D2D1_RECT_F report;
    D2D1_RECT_F export_btn;
    D2D1_RECT_F decompile;
    D2D1_RECT_F hint;
    float row_h;
};

struct ViewLayout {
    D2D1_RECT_F card;
    D2D1_RECT_F viewport;
    D2D1_RECT_F close;
    D2D1_RECT_F copy_all;
    D2D1_RECT_F save;
    D2D1_RECT_F find;
};

static Layout MakeLayout(HWND hwnd)
{
    Layout L{};
    RECT rc;
    GetClientRect(hwnd, &rc);
    L.W = static_cast<float>(rc.right - rc.left);
    L.H = static_cast<float>(rc.bottom - rc.top);
    float left = P(28);
    float right = L.W - P(28);
    L.import = D2D1::RectF(right - P(120), P(28), right, P(28) + P(38));
    L.security = D2D1::RectF(L.import.left - P(12) - P(96), P(28),
                             L.import.left - P(12), P(28) + P(38));
    L.list = D2D1::RectF(left, P(112), right, L.H - P(118));
    if (L.list.bottom < L.list.top + P(150)) {
        L.list.bottom = L.list.top + P(150);
    }
    L.baseline = D2D1::RectF(left, P(112), right, L.H - P(52));
    if (L.baseline.bottom < L.baseline.top + P(220)) {
        L.baseline.bottom = L.baseline.top + P(220);
    }
    L.viewport = D2D1::RectF(L.list.left + P(2), L.list.top + P(76),
                             L.list.right - P(2), L.list.bottom - P(14));
    L.row_h = P(54);
    L.hint = D2D1::RectF(left, L.H - P(78), left + P(430), L.H - P(44));
    L.destroy_all = D2D1::RectF(right - P(112), L.H - P(80), right, L.H - P(42));
    L.destroy = D2D1::RectF(L.destroy_all.left - P(12) - P(112), L.H - P(80),
                            L.destroy_all.left - P(12), L.H - P(42));
    L.read = D2D1::RectF(L.destroy.left - P(12) - P(154), L.H - P(80),
                         L.destroy.left - P(12), L.H - P(42));
    {
        float x = left;
        float y = L.H - P(80);
        float h = P(38);
        L.hash = D2D1::RectF(x, y, x + P(92), y + h);
        x = L.hash.right + P(8);
        L.pack = D2D1::RectF(x, y, x + P(64), y + h);
        x = L.pack.right + P(8);
        L.report = D2D1::RectF(x, y, x + P(64), y + h);
        x = L.report.right + P(8);
        L.export_btn = D2D1::RectF(x, y, x + P(64), y + h);
        x = L.export_btn.right + P(8);
        L.decompile = D2D1::RectF(x, y, x + P(88), y + h);
    }
    return L;
}

static ViewLayout MakeViewLayout(HWND hwnd)
{
    ViewLayout L{};
    RECT rc;
    GetClientRect(hwnd, &rc);
    float W = static_cast<float>(rc.right - rc.left);
    float H = static_cast<float>(rc.bottom - rc.top);
    L.card = D2D1::RectF(P(20), P(20), W - P(20), H - P(20));
    L.viewport = D2D1::RectF(L.card.left + P(24), L.card.top + P(122),
                             L.card.right - P(32), L.card.bottom - P(70));
    {
        float y = L.card.bottom - P(24) - P(34);
        float h = P(34);
        L.close = D2D1::RectF(L.card.right - P(24) - P(96), y,
                              L.card.right - P(24), y + h);
        L.save = D2D1::RectF(L.close.left - P(8) - P(96), y,
                             L.close.left - P(8), y + h);
        L.copy_all = D2D1::RectF(L.save.left - P(8) - P(96), y,
                                 L.save.left - P(8), y + h);
        L.find = D2D1::RectF(L.copy_all.left - P(8) - P(80), y,
                             L.copy_all.left - P(8), y + h);
    }
    return L;
}

static bool PtIn(const D2D1_RECT_F& r, float x, float y)
{
    return x >= r.left && x < r.right && y >= r.top && y < r.bottom;
}

static int ViewHitTest(HWND hwnd, float x, float y)
{
    ViewLayout L = MakeViewLayout(hwnd);
    if (PtIn(L.close, x, y)) {
        return VIEW_HIT_CLOSE;
    }
    if (PtIn(L.copy_all, x, y)) {
        return VIEW_HIT_COPY;
    }
    if (PtIn(L.save, x, y)) {
        return VIEW_HIT_SAVE;
    }
    if (PtIn(L.find, x, y)) {
        return VIEW_HIT_FIND;
    }
    return VIEW_HIT_NONE;
}

static void ClampScroll()
{
    if (!g_main) {
        return;
    }
    Layout L = MakeLayout(g_main);
    float view_h = L.viewport.bottom - L.viewport.top;
    float content = static_cast<float>(g_items.size()) * L.row_h;
    float max_scroll = content - view_h;
    if (max_scroll < 0.0f) {
        max_scroll = 0.0f;
    }
    if (g_scroll > max_scroll) {
        g_scroll = max_scroll;
    }
    if (g_scroll < 0.0f) {
        g_scroll = 0.0f;
    }
}

static void EnsureVisible()
{
    if (!g_main || g_sel < 0) {
        return;
    }
    Layout L = MakeLayout(g_main);
    float top = static_cast<float>(g_sel) * L.row_h;
    float view_h = L.viewport.bottom - L.viewport.top;
    float bottom = top + L.row_h;
    if (top < g_scroll) {
        g_scroll = top;
    } else if (bottom > g_scroll + view_h) {
        g_scroll = bottom - view_h;
    }
    ClampScroll();
}

static int BaselineInfoCount(const SmvBaselineReport& report)
{
    int count = 0;
    for (const SmvBaselineCheck& c : report.checks) {
        if (c.severity == SMV_BL_INFO) {
            count++;
        }
    }
    return count;
}

static const wchar_t* BaselineFriendlyLabel(const SmvBaselineCheck& check)
{
    static const wchar_t* const ids[] = {
        L"secure_boot", L"hvci", L"system_guard", L"tpm", L"signature",
        L"debugger", L"handles", L"driver_blocklist", L"drivers",
        L"crash_dump", L"wer_dumps", L"pagefile", L"hibernation", L"admin",
        L"security_software"
    };
    static const wchar_t* const labels[] = {
        L"安全启动", L"内存完整性", L"固件保护", L"TPM 2.0", L"SMV 自身签名",
        L"调试器附加防护", L"进程内存访问保护", L"漏洞驱动阻止列表",
        L"已知漏洞驱动", L"系统崩溃转储", L"WER 本地转储", L"页文件",
        L"休眠", L"管理员权限", L"安全软件"
    };
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        if (check.id == ids[i]) {
            return labels[i];
        }
    }
    return check.title.c_str();
}

static std::wstring BaselineStatusForCheck(const SmvBaselineCheck& check)
{
    const std::wstring& id = check.id;
    if (id == L"admin") {
        if (check.severity == SMV_BL_PASS) return L"已提升";
        if (check.severity == SMV_BL_WARN) return L"未提升";
        return L"无法确认";
    }
    if (id == L"signature") {
        if (check.severity == SMV_BL_PASS) return L"已签名";
        if (check.severity == SMV_BL_FAIL) return L"签名无效";
        return L"未通过";
    }
    if (id == L"debugger") {
        if (check.severity == SMV_BL_PASS) return L"未检测到";
        if (check.severity == SMV_BL_FAIL) return L"检测到调试器";
        return L"无法确认";
    }
    if (id == L"handles") {
        if (check.severity == SMV_BL_PASS) return L"正常";
        if (check.severity == SMV_BL_FAIL) return L"发现异常";
        if (check.severity == SMV_BL_WARN) return L"需要管理员";
        return L"无法确认";
    }
    if (id == L"drivers") {
        if (check.severity == SMV_BL_PASS) return L"未发现";
        if (check.severity == SMV_BL_FAIL) return L"命中风险驱动";
        return L"无法确认";
    }
    if (id == L"driver_blocklist") {
        if (check.severity == SMV_BL_PASS) return L"已启用";
        if (check.severity == SMV_BL_WARN) return L"已关闭";
        return L"无法确认";
    }
    if (id == L"secure_boot" || id == L"hvci" ||
        id == L"system_guard") {
        if (check.severity == SMV_BL_PASS) return L"已启用";
        if (check.severity == SMV_BL_WARN) return L"未启用";
        return L"无法确认";
    }
    if (id == L"crash_dump" || id == L"wer_dumps" ||
        id == L"pagefile" || id == L"hibernation") {
        if (check.severity == SMV_BL_PASS) {
            return id == L"wer_dumps" ? L"未启用" : L"已禁用";
        }
        if (check.severity == SMV_BL_WARN) return L"已启用";
        return L"无法确认";
    }
    if (id == L"tpm") {
        if (check.severity == SMV_BL_PASS) return L"已启用";
        if (check.severity == SMV_BL_WARN) {
            return check.detail.find(L"1.2") != std::wstring::npos
                       ? L"版本过旧"
                       : L"未就绪";
        }
        return L"无法确认";
    }
    if (id == L"security_software") {
        if (check.severity == SMV_BL_PASS) return L"已发现";
        return L"未发现/受限";
    }
    switch (check.severity) {
    case SMV_BL_PASS: return L"正常";
    case SMV_BL_WARN: return L"注意";
    case SMV_BL_FAIL: return L"未通过";
    default: return L"无法确认";
    }
}

static uint32_t BaselineSeverityColor(SmvBaselineSeverity severity)
{
    switch (severity) {
    case SMV_BL_PASS: return kPageGreen;
    case SMV_BL_WARN: return kPageAmber;
    case SMV_BL_FAIL: return kPageRed;
    default: return kPageBlue;
    }
}

struct BaselineLine {
    int kind; /* 0 section, 1 check row, 2 key/value, 3 note */
    std::wstring label;
    std::wstring value;
    std::wstring id;
    SmvBaselineSeverity severity = SMV_BL_INFO;
};

static float BaselineLineHeight(int kind)
{
    if (kind == 0) return P(42);
    if (kind == 1) return P(38);
    if (kind == 2) return P(34);
    return P(32);
}

static float BaselineLinesHeight(const std::vector<BaselineLine>& lines)
{
    float height = 0.0f;
    for (const BaselineLine& line : lines) {
        height += BaselineLineHeight(line.kind);
    }
    return height;
}

static const SmvBaselineCheck* FindBaselineCheck(
    const SmvBaselineReport& report, const wchar_t* id)
{
    for (const SmvBaselineCheck& c : report.checks) {
        if (c.id == id) {
            return &c;
        }
    }
    return nullptr;
}

static std::vector<BaselineLine> BuildBaselineDetailLines(
    const SmvBaselineReport& report)
{
    struct Group {
        const wchar_t* name;
        const wchar_t* ids[6];
    };
    static const Group groups[] = {
        {L"安全启动", {L"secure_boot", nullptr}},
        {L"安全处理器", {L"tpm", nullptr}},
        {L"核心隔离", {L"hvci", L"system_guard", nullptr}},
        {L"SMV 自身保护", {L"signature", L"debugger", L"handles", nullptr}},
        {L"驱动与内核", {L"driver_blocklist", L"drivers", nullptr}},
        {L"内存与转储", {L"crash_dump", L"wer_dumps", L"pagefile",
                        L"hibernation", nullptr}},
        {L"运行环境", {L"admin", L"security_software", nullptr}}
    };
    std::vector<BaselineLine> lines;
    std::vector<std::wstring> used;
    for (const Group& group : groups) {
        bool any = false;
        for (const wchar_t* id : group.ids) {
            if (!id) break;
            if (FindBaselineCheck(report, id)) {
                any = true;
                break;
            }
        }
        if (!any) {
            continue;
        }
        BaselineLine section;
        section.kind = 0;
        section.label = group.name;
        lines.push_back(std::move(section));
        for (const wchar_t* id : group.ids) {
            if (!id) break;
            const SmvBaselineCheck* c = FindBaselineCheck(report, id);
            if (!c) continue;
            BaselineLine row;
            row.kind = 1;
            row.label = BaselineFriendlyLabel(*c);
            row.value = BaselineStatusForCheck(*c);
            row.id = c->id;
            row.severity = c->severity;
            lines.push_back(std::move(row));
            used.push_back(c->id);
        }
    }
    bool other = false;
    for (const SmvBaselineCheck& c : report.checks) {
        bool already = false;
        for (const std::wstring& id : used) {
            if (id == c.id) {
                already = true;
                break;
            }
        }
        if (already) {
            continue;
        }
        if (!other) {
            BaselineLine section;
            section.kind = 0;
            section.label = L"其他";
            lines.push_back(std::move(section));
            other = true;
        }
        BaselineLine row;
        row.kind = 1;
        row.label = BaselineFriendlyLabel(c);
        row.value = BaselineStatusForCheck(c);
        row.id = c.id;
        row.severity = c.severity;
        lines.push_back(std::move(row));
    }
    return lines;
}

static const wchar_t* TpmInterfaceText(unsigned int type)
{
    switch (type) {
    case 1: return L"1.2 I/O";
    case 2: return L"TrustZone";
    case 3: return L"硬件 TPM";
    case 4: return L"软件模拟器";
    case 5: return L"SPB";
    default: return L"未知";
    }
}

static std::vector<BaselineLine> BuildBaselineTpmLines()
{
    std::vector<BaselineLine> lines;
    if (!g_tpm_info.available) {
        BaselineLine note;
        note.kind = 3;
        note.value = L"未检测到可用的 TPM 2.0。";
        lines.push_back(std::move(note));
        return lines;
    }
    struct Group {
        const wchar_t* name;
        const wchar_t* labels[3];
        std::wstring values[3];
    };
    std::wstring manufacturer = g_tpm_info.manufacturer.empty()
                                    ? L"未获取"
                                    : g_tpm_info.manufacturer;
    std::wstring manufacturer_version =
        g_tpm_info.manufacturer_version.empty() ? L"未获取"
                                                : g_tpm_info.manufacturer_version;
    std::wstring spec = g_tpm_info.spec_version.empty() ? L"未知"
                                                        : g_tpm_info.spec_version;
    std::wstring ppi = g_tpm_info.ppi_version.empty() ? L"未获取"
                                                      : g_tpm_info.ppi_version;
    std::wstring version_info = g_tpm_info.version_info.empty()
                                    ? L"未获取"
                                    : g_tpm_info.version_info;
    std::wstring pc_client = g_tpm_info.pc_client_version.empty()
                                 ? L"未获取"
                                 : g_tpm_info.pc_client_version;
    std::wstring proof = g_tpm_info.proof_status.empty() ? L"未获取"
                                                         : g_tpm_info.proof_status;
    std::wstring storage = g_tpm_info.storage_status.empty()
                               ? L"未获取"
                               : g_tpm_info.storage_status;
    wchar_t revision[32];
    swprintf_s(revision, sizeof(revision) / sizeof(revision[0]), L"0x%X",
               g_tpm_info.implementation_revision);
    Group groups[] = {
        {L"规范", {L"制造商", L"制造商版本", L"规范版本"},
         {manufacturer, manufacturer_version, spec}},
        {L"支持 TCG 规范", {L"PPI 规范版本", L"TPM 规范子版本", L"电脑客户端规范版本"},
         {ppi, version_info, pc_client}},
        {L"状态", {L"证明", L"存储", nullptr}, {proof, storage, L""}},
        {L"设备", {L"接口类型", L"实现修订", nullptr},
         {TpmInterfaceText(g_tpm_info.interface_type), revision, L""}}
    };
    for (Group& group : groups) {
        int count = 0;
        for (const wchar_t* label : group.labels) {
            if (!label) break;
            count++;
        }
        if (count == 0) {
            continue;
        }
        BaselineLine section;
        section.kind = 0;
        section.label = group.name;
        lines.push_back(std::move(section));
        for (int i = 0; i < count; i++) {
            BaselineLine row;
            row.kind = 2;
            row.label = group.labels[i];
            row.value = group.values[i];
            lines.push_back(std::move(row));
        }
    }
    if (g_tpm_info.manufacturer.empty() ||
        g_tpm_info.manufacturer_version.empty() ||
        g_tpm_info.ppi_version.empty() ||
        g_tpm_info.version_info.empty() ||
        g_tpm_info.pc_client_version.empty()) {
        BaselineLine note;
        note.kind = 3;
        note.value = L"部分 TPM 详细信息需要管理员权限或系统 WMI 支持。";
        lines.push_back(std::move(note));
    }
    return lines;
}

static D2D1_RECT_F BaselineBackRect(const Layout& L)
{
    return D2D1::RectF(L.baseline.left + P(24), L.baseline.top + P(14),
                       L.baseline.left + P(124), L.baseline.top + P(42));
}

static D2D1_RECT_F BaselineRescanRect(const Layout& L)
{
    return D2D1::RectF(L.baseline.right - P(128), L.baseline.top + P(14),
                       L.baseline.right - P(24), L.baseline.top + P(42));
}

static D2D1_RECT_F BaselineTimingHeaderRect(const Layout& L)
{
    return D2D1::RectF(L.baseline.right - P(240), L.baseline.top + P(14),
                       L.baseline.right - P(140), L.baseline.top + P(42));
}

static D2D1_RECT_F BaselineContentRect(const Layout& L)
{
    return D2D1::RectF(L.baseline.left + P(36), L.baseline.top + P(128),
                       L.baseline.right - P(24), L.baseline.bottom - P(18));
}

static D2D1_RECT_F BaselineSummaryDetailsRect(const Layout& L)
{
    return D2D1::RectF(L.baseline.left + P(108), L.baseline.top + P(156),
                       L.baseline.left + P(250), L.baseline.top + P(188));
}

static D2D1_RECT_F BaselineTimingRowRect(const Layout& L, int index)
{
    D2D1_RECT_F content = BaselineContentRect(L);
    float top = content.top + static_cast<float>(index) * P(64);
    return D2D1::RectF(content.left, top, content.right, top + P(64));
}

static D2D1_RECT_F BaselineTimingSwitchRect(const Layout& L, int index)
{
    D2D1_RECT_F row = BaselineTimingRowRect(L, index);
    return D2D1::RectF(row.right - P(100), (row.top + row.bottom) * 0.5f - P(14),
                       row.right - P(32), (row.top + row.bottom) * 0.5f + P(14));
}

static const SmvBaselineReport* BaselineDetailsReport()
{
    if (g_baseline_have_current) {
        return &g_baseline_current;
    }
    if (g_baseline_have_previous) {
        return &g_baseline_previous;
    }
    return nullptr;
}

static void BaselineRefreshMetrics(HWND hwnd)
{
    if (!hwnd) {
        return;
    }
    Layout L = MakeLayout(hwnd);
    D2D1_RECT_F content = BaselineContentRect(L);
    g_baseline_viewport_h = content.bottom - content.top;
    if (g_baseline_viewport_h < 0.0f) {
        g_baseline_viewport_h = 0.0f;
    }
    if (g_baseline_page == BASELINE_PAGE_DETAILS) {
        const SmvBaselineReport* report = BaselineDetailsReport();
        g_baseline_content_h = report
                                   ? BaselineLinesHeight(
                                         BuildBaselineDetailLines(*report))
                                   : 0.0f;
    } else if (g_baseline_page == BASELINE_PAGE_TPM) {
        std::vector<BaselineLine> lines = BuildBaselineTpmLines();
        g_baseline_content_h = BaselineLinesHeight(lines);
    } else {
        g_baseline_content_h = g_baseline_viewport_h;
    }
    float max_scroll = g_baseline_content_h - g_baseline_viewport_h;
    if (max_scroll < 0.0f) {
        max_scroll = 0.0f;
    }
    if (g_baseline_scroll > max_scroll) {
        g_baseline_scroll = max_scroll;
    }
    if (g_baseline_scroll < 0.0f) {
        g_baseline_scroll = 0.0f;
    }
}

static int BaselineHitTest(HWND hwnd, float x, float y)
{
    Layout L = MakeLayout(hwnd);
    if (g_baseline_page != BASELINE_PAGE_TIMING &&
        PtIn(BaselineTimingHeaderRect(L), x, y)) {
        return HIT_BASELINE_TIMING;
    }
    if (PtIn(BaselineRescanRect(L), x, y)) {
        return HIT_BASELINE_REFRESH;
    }
    if (g_baseline_page != BASELINE_PAGE_SUMMARY &&
        PtIn(BaselineBackRect(L), x, y)) {
        return HIT_BASELINE_BACK;
    }
    if (g_baseline_page == BASELINE_PAGE_SUMMARY) {
        return PtIn(BaselineSummaryDetailsRect(L), x, y) &&
               BaselineDetailsReport() != nullptr
                   ? HIT_BASELINE_DETAILS
                   : HIT_NONE;
    }
    D2D1_RECT_F content = BaselineContentRect(L);
    if (!PtIn(content, x, y)) {
        return HIT_NONE;
    }
    if (g_baseline_page == BASELINE_PAGE_DETAILS) {
        const SmvBaselineReport* report = BaselineDetailsReport();
        if (!report) {
            return HIT_NONE;
        }
        std::vector<BaselineLine> lines =
            BuildBaselineDetailLines(*report);
        float offset = content.top - g_baseline_scroll;
        for (const BaselineLine& line : lines) {
            float height = BaselineLineHeight(line.kind);
            if (line.kind == 1 && line.id == L"tpm" &&
                y >= offset && y < offset + height) {
                return HIT_BASELINE_TPM_ROW;
            }
            offset += height;
        }
        return HIT_NONE;
    }
    if (g_baseline_page == BASELINE_PAGE_TIMING) {
        for (int i = 0; i < 3; i++) {
            if (PtIn(BaselineTimingRowRect(L, i), x, y)) {
                return HIT_BASELINE_TOGGLE_STARTUP + i;
            }
        }
    }
    return HIT_NONE;
}

static void ScrollBaselineBy(float delta)
{
    if (g_main) {
        BaselineRefreshMetrics(g_main);
    }
    float max_scroll = g_baseline_content_h - g_baseline_viewport_h;
    if (max_scroll < 0.0f) {
        max_scroll = 0.0f;
    }
    g_baseline_scroll += delta;
    if (g_baseline_scroll > max_scroll) {
        g_baseline_scroll = max_scroll;
    }
    if (g_baseline_scroll < 0.0f) {
        g_baseline_scroll = 0.0f;
    }
    if (g_main) {
        InvalidateRect(g_main, nullptr, FALSE);
    }
}

static int HitTest(HWND hwnd, float x, float y)
{
    Layout L = MakeLayout(hwnd);
    g_hover_row = -1;
    if (PtIn(L.import, x, y)) {
        return HIT_IMPORT;
    }
    if (PtIn(L.security, x, y)) {
        return HIT_SECURITY;
    }
    if (g_show_baseline) {
        return BaselineHitTest(hwnd, x, y);
    }
    if (PtIn(L.hash, x, y)) {
        return HIT_HASH;
    }
    if (PtIn(L.pack, x, y)) {
        return HIT_PACK;
    }
    if (PtIn(L.report, x, y)) {
        return HIT_REPORT;
    }
    if (PtIn(L.export_btn, x, y)) {
        return HIT_EXPORT;
    }
    if (PtIn(L.decompile, x, y)) {
        return HIT_DECOMPILE;
    }
    if (PtIn(L.read, x, y)) {
        return HIT_READ;
    }
    if (PtIn(L.destroy, x, y)) {
        return HIT_DESTROY;
    }
    if (PtIn(L.destroy_all, x, y)) {
        return HIT_DESTROYALL;
    }
    if (PtIn(L.viewport, x, y)) {
        float row_y = y + g_scroll - L.viewport.top;
        int idx = static_cast<int>(row_y / L.row_h);
        if (idx >= 0 && static_cast<size_t>(idx) < g_items.size()) {
            g_hover_row = idx;
            return HIT_ROW;
        }
    }
    return HIT_NONE;
}

static std::wstring Utf8ToWide(const char* s)
{
    std::wstring out;
    if (!s) {
        return out;
    }
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
    if (n <= 1) {
        return out;
    }
    out.resize(static_cast<size_t>(n));
    MultiByteToWideChar(CP_UTF8, 0, s, -1, &out[0], n);
    out.resize(static_cast<size_t>(n - 1));
    return out;
}

static void ShowError(HWND owner, const char* msg)
{
    std::wstring w = Utf8ToWide(msg && msg[0] ? msg : "operation failed");
    MessageBoxW(owner, w.empty() ? L"operation failed" : w.c_str(), L"SMV",
                MB_OK | MB_ICONERROR);
    if (!w.empty()) {
        SecureZeroMemory(&w[0], w.size() * sizeof(wchar_t));
    }
}

static std::wstring FormatBytesW(uint64_t bytes)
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

static std::wstring DirectoryOf(const std::wstring& path)
{
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return std::wstring();
    }
    if (pos == 2 && path.size() >= 3 && path[1] == L':' &&
        (path[2] == L'\\' || path[2] == L'/')) {
        return path.substr(0, 3);
    }
    return path.substr(0, pos);
}

static std::wstring BaseNameOf(const std::wstring& path)
{
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        return path;
    }
    return path.substr(pos + 1);
}

static void RememberDirectory(const std::wstring& file_path)
{
    std::wstring dir = DirectoryOf(file_path);
    if (!dir.empty()) {
        g_last_dir = dir;
    }
}

static SMV_SESSION_ITEM* SelectedItem()
{
    if (g_sel < 0 || static_cast<size_t>(g_sel) >= g_items.size()) {
        return nullptr;
    }
    return g_items[static_cast<size_t>(g_sel)];
}

static bool CommandAllowed()
{
    if (g_ghidra_busy) {
        MessageBoxW(g_main,
                    L"Ghidra 正在分析中。请等待完成后再进行其他操作。",
                    L"SMV", MB_OK | MB_ICONINFORMATION);
        return false;
    }
    return true;
}

static bool PickSavePath(const wchar_t* default_name, const wchar_t* filter,
                         const wchar_t* def_ext, const wchar_t* title,
                         std::wstring& out, HWND owner = nullptr)
{
    OPENFILENAMEW ofn{};
    std::vector<wchar_t> buffer(kImportBufferChars, L'\0');

    if (default_name && default_name[0]) {
        wcsncpy_s(buffer.data(), buffer.size(), default_name, _TRUNCATE);
    }
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner ? owner : g_main;
    ofn.lpstrFile = buffer.data();
    ofn.nMaxFile = static_cast<DWORD>(buffer.size());
    ofn.lpstrFilter = filter;
    ofn.nFilterIndex = 1;
    ofn.lpstrTitle = title;
    ofn.lpstrDefExt = def_ext;
    ofn.lpstrInitialDir = g_last_dir.empty() ? nullptr : g_last_dir.c_str();
    ofn.Flags = OFN_EXPLORER | OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST |
                OFN_NOCHANGEDIR | OFN_DONTADDTORECENT;
    if (GetSaveFileNameW(&ofn)) {
        out.assign(buffer.data());
        RememberDirectory(out);
        return true;
    }
    {
        DWORD e = CommDlgExtendedError();
        if (e != 0) {
            wchar_t msg[160];
            swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
                       L"无法打开保存对话框（错误 0x%08lX）。",
                       static_cast<unsigned long>(e));
            MessageBoxW(g_main, msg, L"SMV", MB_OK | MB_ICONERROR);
        }
    }
    return false;
}

static bool CopyTextToClipboard(const std::wstring& text)
{
    if (!OpenClipboard(g_main)) {
        return false;
    }
    EmptyClipboard();
    {
        size_t bytes = (text.size() + 1) * sizeof(wchar_t);
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if (!h) {
            CloseClipboard();
            return false;
        }
        void* p = GlobalLock(h);
        if (!p) {
            GlobalFree(h);
            CloseClipboard();
            return false;
        }
        memcpy(p, text.c_str(), bytes);
        GlobalUnlock(h);
        if (!SetClipboardData(CF_UNICODETEXT, h)) {
            GlobalFree(h);
            CloseClipboard();
            return false;
        }
    }
    CloseClipboard();
    return true;
}

static void WipeAndDeleteFile(const std::wstring& path)
{
    static const unsigned char zeros[65536] = { 0 };
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER size;
        if (GetFileSizeEx(h, &size) && size.QuadPart > 0) {
            LONGLONG left = size.QuadPart;
            while (left > 0) {
                DWORD chunk = (DWORD)((left > (LONGLONG)sizeof(zeros)) ? sizeof(zeros) : left);
                DWORD written = 0;
                if (!WriteFile(h, zeros, chunk, &written, NULL) || written == 0) {
                    break;
                }
                left -= written;
            }
            FlushFileBuffers(h);
        }
        CloseHandle(h);
    }
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(path.c_str());
}

static std::wstring ExecutableDirectory()
{
    wchar_t module[32768];
    DWORD n = GetModuleFileNameW(nullptr, module,
                                 (DWORD)(sizeof(module) / sizeof(module[0])));
    if (n == 0 || n >= (DWORD)(sizeof(module) / sizeof(module[0]))) {
        return std::wstring();
    }
    return DirectoryOf(std::wstring(module, n));
}

static bool MakeTempSamplePath(const std::wstring& name,
                               const std::wstring& base_in,
                               std::wstring& path,
                               std::wstring& error)
{
    std::wstring ext = L".bin";
    size_t dot;

    if (base_in.empty()) {
        error = L"无法获取临时目录。";
        return false;
    }
    dot = name.find_last_of(L'.');
    if (dot != std::wstring::npos && dot + 1 < name.size()) {
        std::wstring candidate = name.substr(dot);
        bool valid = candidate.size() >= 2 && candidate.size() <= 16;
        for (size_t i = 1; valid && i < candidate.size(); i++) {
            wchar_t c = candidate[i];
            if (!((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                  (c >= L'0' && c <= L'9'))) {
                valid = false;
            }
        }
        if (valid) {
            ext = candidate;
        }
    }
    for (unsigned attempt = 0; attempt < 64; attempt++) {
        std::wstring base = base_in;
        wchar_t leaf[160];
        if (!base.empty() && base.back() != L'\\' && base.back() != L'/') {
            base.push_back(L'\\');
        }
        swprintf_s(leaf, sizeof(leaf) / sizeof(leaf[0]),
                   L"smv_ghidra_sample_%lu_%llu_%u%s",
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)GetTickCount64(), attempt, ext.c_str());
        std::wstring candidate = base + leaf;
        if (GetFileAttributesW(candidate.c_str()) == INVALID_FILE_ATTRIBUTES) {
            path = candidate;
            return true;
        }
    }
    error = L"无法生成唯一的临时样本文件名。";
    return false;
}

static bool EnsureGhidraDll(std::wstring& error)
{
    wchar_t module[32768];
    DWORD n;
    std::wstring dir;
    std::wstring path;
    HMODULE dll;

    if (g_ghidra_dll) {
        return true;
    }
    n = GetModuleFileNameW(NULL, module, (DWORD)(sizeof(module) / sizeof(module[0])));
    if (n == 0 || n >= (DWORD)(sizeof(module) / sizeof(module[0]))) {
        error = L"无法获取 SMV 所在目录。";
        return false;
    }
    dir = DirectoryOf(std::wstring(module, n));
    path = dir;
    if (!path.empty() && path.back() != L'\\' && path.back() != L'/') {
        path.push_back(L'\\');
    }
    path += L"smv_ghidra.dll";
    dll = LoadLibraryW(path.c_str());
    if (!dll) {
        wchar_t msg[256];
        swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
                   L"无法加载 smv_ghidra.dll（Win32 error %lu）。该 DLL 应与 smv_gui.exe 放在同一目录。",
                   (unsigned long)GetLastError());
        error = msg;
        return false;
    }
    g_ghidra_find_fn = reinterpret_cast<SmvGhidraFindFn>(
        reinterpret_cast<void*>(GetProcAddress(dll, "smv_ghidra_find")));
    g_ghidra_find_jdk_fn = reinterpret_cast<SmvGhidraFindJdkFn>(
        reinterpret_cast<void*>(GetProcAddress(dll, "smv_ghidra_find_jdk")));
    g_ghidra_decompile_fn = reinterpret_cast<SmvGhidraDecompileFn>(
        reinterpret_cast<void*>(GetProcAddress(dll, "smv_ghidra_decompile")));
    g_ghidra_decompile_ex_fn = reinterpret_cast<SmvGhidraDecompileExFn>(
        reinterpret_cast<void*>(GetProcAddress(dll, "smv_ghidra_decompile_ex")));
    g_ghidra_gui_import_fn = reinterpret_cast<SmvGhidraGuiImportFn>(
        reinterpret_cast<void*>(GetProcAddress(dll, "smv_ghidra_gui_import")));
    g_ghidra_free_fn = reinterpret_cast<SmvGhidraFreeFn>(
        reinterpret_cast<void*>(GetProcAddress(dll, "smv_ghidra_free")));
    if (!g_ghidra_find_fn || !g_ghidra_find_jdk_fn ||
        !g_ghidra_decompile_fn || !g_ghidra_decompile_ex_fn ||
        !g_ghidra_gui_import_fn || !g_ghidra_free_fn) {
        g_ghidra_find_fn = nullptr;
        g_ghidra_find_jdk_fn = nullptr;
        g_ghidra_decompile_fn = nullptr;
        g_ghidra_decompile_ex_fn = nullptr;
        g_ghidra_gui_import_fn = nullptr;
        g_ghidra_free_fn = nullptr;
        FreeLibrary(dll);
        error = L"smv_ghidra.dll 缺少必要的导出函数。";
        return false;
    }
    g_ghidra_dll = dll;
    return true;
}

static bool CheckGhidraJdk()
{
    wchar_t jdk[2048];
    char err[2048] = {0};
    if (g_ghidra_find_jdk_fn &&
        g_ghidra_find_jdk_fn(jdk, sizeof(jdk) / sizeof(jdk[0]),
                             err, sizeof(err))) {
        return true;
    }
    MessageBoxW(g_main,
                L"未检测到可用的 JDK 21。Ghidra 12.2 反编译需要 64 位 JDK 21。\n\n"
                L"将打开 Adoptium Temurin 21 下载页。安装时请选择添加到 PATH，"
                L"或安装后设置 JAVA_HOME，并重新启动 SMV。",
                L"SMV - 需要 JDK 21", MB_OK | MB_ICONINFORMATION);
    HINSTANCE r = ShellExecuteW(g_main, L"open", kJdkDownloadUrl, nullptr, nullptr,
                                SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(r) <= 32) {
        MessageBoxW(g_main,
                    L"无法自动打开下载页，请手动访问：\n"
                    L"https://adoptium.net/temurin/releases/?version=21",
                    L"SMV - JDK 21", MB_OK | MB_ICONERROR);
    }
    return false;
}

static std::wstring BuildStatusText()
{
    wchar_t module[32768];
    DWORD n = GetModuleFileNameW(NULL, module, (DWORD)(sizeof(module) / sizeof(module[0])));
    std::wstring diskLabel = L"磁盘";
    ULARGE_INTEGER freeBytes{};
    bool diskOk = false;
    MEMORYSTATUSEX ms{};
    bool memOk;
    std::wstring status;
    wchar_t buf[256];

    if (n != 0 && n < (DWORD)(sizeof(module) / sizeof(module[0]))) {
        std::wstring modulePath(module, n);
        std::wstring dir = DirectoryOf(modulePath);
        if (modulePath.size() >= 2 && modulePath[1] == L':') {
            diskLabel = L"磁盘 " + modulePath.substr(0, 2);
        }
        if (!dir.empty()) {
            diskOk = GetDiskFreeSpaceExW(dir.c_str(), &freeBytes, NULL, NULL) != 0;
        }
    }
    ms.dwLength = sizeof(ms);
    memOk = GlobalMemoryStatusEx(&ms) != 0;

    swprintf_s(buf, sizeof(buf) / sizeof(buf[0]),
               L"中转站：%llu 项 · 已锁定 %s · 可用物理 %s · %s 剩余 %s",
               (unsigned long long)g_items.size(),
               FormatBytesW(smv_session_locked_bytes()).c_str(),
               memOk ? FormatBytesW(ms.ullAvailPhys).c_str() : L"--",
               diskLabel.c_str(),
               diskOk ? FormatBytesW(freeBytes.QuadPart).c_str() : L"--");
    status = buf;
    if (g_allow_unlocked) {
        status += L" · 允许分页（降级）";
    }
    if (g_ghidra_busy) {
        status += L" · Ghidra 分析中";
    }
    if (g_baseline_have_current) {
        if (g_baseline_current.failures > 0) {
            swprintf_s(buf, sizeof(buf) / sizeof(buf[0]),
                       L" · 基线：%d 不合格/%d 警告",
                       g_baseline_current.failures,
                       g_baseline_current.warnings);
            status += buf;
        } else if (g_baseline_current.warnings > 0) {
            swprintf_s(buf, sizeof(buf) / sizeof(buf[0]),
                       L" · 基线：%d 警告", g_baseline_current.warnings);
            status += buf;
        } else {
            status += L" · 基线：通过";
        }
    }
    return status;
}

static void RefreshStatus()
{
    std::wstring status = BuildStatusText();
    if (status != g_last_status) {
        g_last_status = status;
        if (g_main) {
            InvalidateRect(g_main, nullptr, FALSE);
        }
    }
}

static void DestroyItem(size_t index)
{
    if (index >= g_items.size()) {
        return;
    }
    if (g_last_archive_owner == g_items[index]) {
        g_last_archive_owner = nullptr;
        g_last_archive_path.clear();
    }
    smv_session_close(g_items[index]);
    g_items.erase(g_items.begin() + static_cast<std::ptrdiff_t>(index));
    if (g_sel >= static_cast<int>(g_items.size())) {
        g_sel = static_cast<int>(g_items.size()) - 1;
    }
    if (g_sel < 0 && !g_items.empty()) {
        g_sel = 0;
    }
    g_hover_row = -1;
    g_hover = HIT_NONE;
    ClampScroll();
}

static void DestroyAll()
{
    for (SMV_SESSION_ITEM* it : g_items) {
        smv_session_close(it);
    }
    g_items.clear();
    g_items.shrink_to_fit();
    g_last_archive_owner = nullptr;
    g_last_archive_path.clear();
    g_sel = -1;
    g_scroll = 0.0f;
    g_hover = HIT_NONE;
    g_hover_row = -1;
}

static bool AddItemCore(const wchar_t* path, char* err, size_t errcap)
{
    SMV_SESSION_ITEM* it = smv_session_open(path, g_allow_unlocked ? 1 : 0,
                                            err, errcap);
    RememberDirectory(path);
    if (!it) {
        return false;
    }
    g_items.push_back(it);
    g_sel = static_cast<int>(g_items.size()) - 1;
    g_scroll = 0.0f;
    EnsureVisible();
    if (g_main) {
        InvalidateRect(g_main, nullptr, FALSE);
    }
    return true;
}

static bool AddItem(const wchar_t* path)
{
    char err[1024] = {0};
    if (!AddItemCore(path, err, sizeof(err))) {
        ShowError(g_main, err);
        return false;
    }
    return true;
}

struct ImportFailure {
    std::wstring path;
    std::wstring message;
};

static bool IsLockFailure(const char* err)
{
    return err && (strstr(err, "VirtualLock") != nullptr ||
                   strstr(err, "Win32 error 1453") != nullptr);
}

static std::wstring BriefImportError(const char* err)
{
    if (IsLockFailure(err)) {
        return L"内存锁定失败（Win32 1453：工作集配额不足）";
    }
    {
        std::wstring message = Utf8ToWide(err && err[0] ? err : "operation failed");
        size_t line_end = message.find(L'\n');
        if (line_end != std::wstring::npos) {
            message.resize(line_end);
        }
        while (!message.empty() &&
               (message.back() == L'\r' || message.back() == L' ')) {
            message.pop_back();
        }
        if (message.size() > 220) {
            message.resize(220);
            message += L"...";
        }
        return message;
    }
}

static void EnableDegradedSessionUi()
{
    if (g_main) {
        SetWindowTextW(g_main, kMainTitleDegraded);
        InvalidateRect(g_main, nullptr, FALSE);
    }
}

static int BaselineTriggerPriority(int trigger)
{
    switch (trigger) {
    case BASELINE_TRIGGER_MANUAL: return 4;
    case BASELINE_TRIGGER_IMPORT: return 3;
    case BASELINE_TRIGGER_STARTUP: return 2;
    case BASELINE_TRIGGER_PERIODIC: return 1;
    default: return 0;
    }
}

static void RequestBaselineCheck(int trigger)
{
    if (!g_main) {
        return;
    }
    if (trigger == BASELINE_TRIGGER_STARTUP && !g_baseline_auto_startup) {
        return;
    }
    if (trigger == BASELINE_TRIGGER_IMPORT && !g_baseline_auto_import) {
        return;
    }
    if (trigger == BASELINE_TRIGGER_PERIODIC && !g_baseline_auto_periodic) {
        return;
    }
    if (g_baseline_request_pending) {
        if (BaselineTriggerPriority(trigger) >
            BaselineTriggerPriority(g_baseline_request_trigger)) {
            g_baseline_request_trigger = trigger;
        }
        return;
    }
    g_baseline_request_pending = true;
    g_baseline_request_trigger = trigger;
    PostMessageW(g_main, WM_SMV_BASELINE_RUN, 0, 0);
}

static void ImportPaths(const std::vector<std::wstring>& paths,
                        bool allow_retry_prompt = true)
{
    size_t ok = 0;
    size_t failed = 0;
    size_t skipped = 0;
    std::vector<ImportFailure> failures;
    std::vector<std::wstring> lock_failures;

    if (!CommandAllowed()) {
        return;
    }
    for (const std::wstring& path : paths) {
        DWORD attr;
        if (path.empty()) {
            continue;
        }
        attr = GetFileAttributesW(path.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES &&
            (attr & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            skipped++;
            if (failures.size() < 5) {
                failures.push_back({path, L"跳过：目前只支持导入文件，不支持文件夹。"});
            }
            continue;
        }
        {
            char err[1024] = {0};
            if (AddItemCore(path.c_str(), err, sizeof(err))) {
                ok++;
            } else {
                failed++;
                if (IsLockFailure(err)) {
                    lock_failures.push_back(path);
                }
                if (failures.size() < 5) {
                    failures.push_back({path, BriefImportError(err)});
                }
            }
        }
    }
    if (g_main) {
        InvalidateRect(g_main, nullptr, FALSE);
    }
    if (failed == 0 && skipped == 0) {
        RequestBaselineCheck(BASELINE_TRIGGER_IMPORT);
        return;
    }
    bool retried = false;
    {
        std::wstring text;
        wchar_t head[256];
        bool offer_retry = allow_retry_prompt && !g_allow_unlocked &&
                           !lock_failures.empty();
        swprintf_s(head, sizeof(head) / sizeof(head[0]),
                   L"导入完成：成功 %llu 个，失败 %llu 个，跳过文件夹 %llu 个。",
                   static_cast<unsigned long long>(ok),
                   static_cast<unsigned long long>(failed),
                   static_cast<unsigned long long>(skipped));
        text = head;
        for (const ImportFailure& failure : failures) {
            text += L"\n";
            text += failure.path;
            text += L"\n  ";
            text += failure.message;
        }
        if (failed + skipped > failures.size()) {
            wchar_t more[128];
            swprintf_s(more, sizeof(more) / sizeof(more[0]),
                       L"\n……另有 %llu 项失败/跳过未列出。",
                       static_cast<unsigned long long>(failed + skipped - failures.size()));
            text += more;
        }
        if (offer_retry) {
            wchar_t prompt[256];
            text += L"\n\n如要保持严格锁定：重新启动 SMV，并在启动提示中选择以管理员身份授权"
                    L"（或运行随附的 tools\\grant-lock-pages.ps1），然后注销并重新登录。";
            swprintf_s(prompt, sizeof(prompt) / sizeof(prompt[0]),
                       L"\n是否启用“允许分页降级”并重试这 %llu 个因锁定失败的文件？\n"
                       L"降级后数据可能进入页文件，安全性下降；仅本次会话生效。",
                       static_cast<unsigned long long>(lock_failures.size()));
            text += prompt;
        }
        {
            UINT flags = MB_OK | MB_ICONWARNING;
            if (offer_retry) {
                flags = MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2;
            }
            if (MessageBoxW(g_main, text.c_str(), L"SMV", flags) == IDYES &&
                offer_retry) {
                g_allow_unlocked = true;
                EnableDegradedSessionUi();
                retried = true;
                ImportPaths(lock_failures, false);
            }
        }
    }
    if (!retried) {
        RequestBaselineCheck(BASELINE_TRIGGER_IMPORT);
    }
}

/* ------------------------------------------------------------------------- */
/* Render plaintext preview in the custom viewer                             */
/* ------------------------------------------------------------------------- */

static bool RebuildViewLayout(HWND hwnd)
{
    g_view_layout.Reset();
    if (!hwnd || !g_gfx.dw || g_view_text.empty()) {
        return false;
    }
    ViewLayout L = MakeViewLayout(hwnd);
    float width = L.viewport.right - L.viewport.left;
    if (width < P(80)) {
        width = P(80);
    }
    g_view_viewport_h = L.viewport.bottom - L.viewport.top;
    g_view_content_h = 0.0f;
    if (SUCCEEDED(g_gfx.dw->CreateTextLayout(g_view_text.c_str(),
                                             static_cast<UINT32>(g_view_text.size()),
                                             g_gfx.view.Get(), width, P(1000000),
                                             g_view_layout.GetAddressOf()))) {
        DWRITE_TEXT_METRICS metrics{};
        if (SUCCEEDED(g_view_layout->GetMetrics(&metrics))) {
            g_view_content_h = metrics.height;
        }
    }
    float max_scroll = g_view_content_h - g_view_viewport_h;
    if (max_scroll < 0.0f) {
        max_scroll = 0.0f;
    }
    if (g_view_scroll > max_scroll) {
        g_view_scroll = max_scroll;
    }
    if (g_view_scroll < 0.0f) {
        g_view_scroll = 0.0f;
    }
    return g_view_layout != nullptr;
}

static void ViewPaint(HWND hwnd)
{
    if (!EnsureTarget(hwnd, g_gfx.view_rt)) {
        return;
    }
    ViewLayout L = MakeViewLayout(hwnd);
    ID2D1HwndRenderTarget* rt = g_gfx.view_rt.Get();

    rt->BeginDraw();
    rt->Clear(Col(0x0A0E15));
    FillRound(rt, D2D1::RectF(L.card.left, L.card.top + P(4),
                              L.card.right, L.card.bottom + P(8)),
              P(18), 0x000000, 0.35f);
    FillRound(rt, L.card, P(16), kCard);
    StrokeRound(rt, L.card, P(16), kBorder, 1.0f, P(1.0f));
    Text(rt, L"只读预览", g_gfx.view_head.Get(),
         D2D1::RectF(L.card.left + P(24), L.card.top + P(18),
                     L.card.right - P(200), L.card.top + P(42)), kText);
    Text(rt, L"只读 · 关闭后项目仍保留在会话",
         g_gfx.small_fmt.Get(),
         D2D1::RectF(L.card.left + P(110), L.card.top + P(18),
                     L.card.right - P(24), L.card.top + P(42)),
         kSoft);
    DrawLine(rt, L.card.left + P(24), L.card.top + P(48),
             L.card.right - P(24), L.card.top + P(48), 0x1E293A, 1.0f, P(1.0f));

    {
        const wchar_t* type = g_view_type.empty() ? L"BIN" : g_view_type.c_str();
        uint32_t type_color = TypeColor(type);
        D2D1_RECT_F badge = D2D1::RectF(L.card.left + P(24), L.card.top + P(56),
                                        L.card.left + P(214), L.card.top + P(84));
        wchar_t hline[256];

        FillRound(rt, badge, P(8), type_color, 0.12f);
        StrokeRound(rt, badge, P(8), type_color, 0.32f, P(1.0f));
        Text(rt, type, g_gfx.small_fmt.Get(),
             D2D1::RectF(badge.left + P(10), badge.top + P(3),
                         badge.right - P(6), badge.bottom), type_color);
        Text(rt, g_view_detail.c_str(), g_gfx.small_fmt.Get(),
             D2D1::RectF(badge.right + P(12), L.card.top + P(58),
                         L.card.right - P(24), L.card.top + P(84)), kMuted);

        wcsncpy_s(hline, sizeof(hline) / sizeof(hline[0]), L"文件头  ", _TRUNCATE);
        for (size_t i = 0; i < g_view_header_len && i < 32; i++) {
            size_t used = wcslen(hline);
            if (used + 4 >= sizeof(hline) / sizeof(hline[0])) {
                break;
            }
            _snwprintf_s(hline + used, sizeof(hline) / sizeof(hline[0]) - used,
                         _TRUNCATE, L"%02X ", (unsigned)g_view_header[i]);
        }
        Text(rt, hline, g_gfx.mono_small.Get(),
             D2D1::RectF(L.card.left + P(24), L.card.top + P(88),
                         L.card.right - P(24), L.card.top + P(110)), kSoft);
        DrawLine(rt, L.card.left + P(24), L.card.top + P(114),
                 L.card.right - P(24), L.card.top + P(114), 0x1E293A, 1.0f, P(1.0f));
    }

    if (g_view_layout) {
        auto brush = Solid(rt, 0xD9E4F3);
        if (brush) {
            rt->PushAxisAlignedClip(L.viewport, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            rt->DrawTextLayout(D2D1::Point2F(L.viewport.left, L.viewport.top - g_view_scroll),
                               g_view_layout.Get(), brush.Get(),
                               D2D1_DRAW_TEXT_OPTIONS_CLIP);
            rt->PopAxisAlignedClip();
        }
    }
    if (g_view_content_h > g_view_viewport_h) {
        float view = g_view_viewport_h;
        float max_scroll = g_view_content_h - view;
        float thumb_h = (view / g_view_content_h) * view;
        float thumb_y;
        if (thumb_h < P(32)) {
            thumb_h = P(32);
        }
        thumb_y = L.viewport.top + (view - thumb_h) *
                  (max_scroll > 0.0f ? (g_view_scroll / max_scroll) : 0.0f);
        FillRound(rt, D2D1::RectF(L.card.right - P(16), L.viewport.top,
                                  L.card.right - P(12), L.viewport.top + view),
                  P(2), kTrack, 0.9f);
        FillRound(rt, D2D1::RectF(L.card.right - P(16), thumb_y,
                                  L.card.right - P(12), thumb_y + thumb_h),
                  P(2), kAccent, 0.8f);
    }
    Text(rt, L"Ctrl+C 复制全部 · Ctrl+S 保存 · Ctrl+F 查找",
         g_gfx.note.Get(),
         D2D1::RectF(L.card.left + P(24), L.close.top,
                     L.find.left - P(16), L.close.bottom), kMuted);
    DrawButton(rt, L.find, L"查找…", 2, g_view_hover == VIEW_HIT_FIND, true);
    DrawButton(rt, L.save, L"保存…", 2, g_view_hover == VIEW_HIT_SAVE, true);
    DrawButton(rt, L.copy_all, L"复制全部", 2, g_view_hover == VIEW_HIT_COPY, true);
    DrawButton(rt, L.close, L"关闭", 2, g_view_hover == VIEW_HIT_CLOSE, true);
    if (rt->EndDraw() == D2DERR_RECREATE_TARGET) {
        g_gfx.view_rt.Reset();
        InvalidateRect(hwnd, nullptr, FALSE);
    }
}

static void ViewScrollBy(float delta)
{
    float max_scroll = g_view_content_h - g_view_viewport_h;
    if (max_scroll < 0.0f) {
        max_scroll = 0.0f;
    }
    g_view_scroll += delta;
    if (g_view_scroll > max_scroll) {
        g_view_scroll = max_scroll;
    }
    if (g_view_scroll < 0.0f) {
        g_view_scroll = 0.0f;
    }
    if (g_view_hwnd) {
        InvalidateRect(g_view_hwnd, nullptr, FALSE);
    }
}

static void ViewWipeText()
{
    if (!g_view_text.empty()) {
        SecureZeroMemory(&g_view_text[0], g_view_text.size() * sizeof(wchar_t));
        g_view_text.clear();
        g_view_text.shrink_to_fit();
    }
    if (!g_view_type.empty()) {
        SecureZeroMemory(&g_view_type[0], g_view_type.size() * sizeof(wchar_t));
        g_view_type.clear();
        g_view_type.shrink_to_fit();
    }
    if (!g_view_detail.empty()) {
        SecureZeroMemory(&g_view_detail[0], g_view_detail.size() * sizeof(wchar_t));
        g_view_detail.clear();
        g_view_detail.shrink_to_fit();
    }
    if (g_view_header_len != 0) {
        SecureZeroMemory(g_view_header, sizeof(g_view_header));
        g_view_header_len = 0;
    }
    g_view_layout.Reset();
}

static bool ViewIsWordChar(wchar_t c)
{
    return iswalnum(static_cast<wint_t>(c)) != 0 || c == L'_';
}

static bool ViewFindMatchAt(const std::wstring& text, size_t pos,
                            const std::wstring& needle, bool match_case,
                            bool whole_word)
{
    size_t n = needle.size();
    if (n == 0 || pos + n > text.size()) {
        return false;
    }
    if (whole_word) {
        if (pos > 0 && ViewIsWordChar(text[pos - 1])) {
            return false;
        }
        if (pos + n < text.size() && ViewIsWordChar(text[pos + n])) {
            return false;
        }
    }
    for (size_t i = 0; i < n; i++) {
        wchar_t a = text[pos + i];
        wchar_t b = needle[i];
        if (!match_case) {
            a = static_cast<wchar_t>(towlower(a));
            b = static_cast<wchar_t>(towlower(b));
        }
        if (a != b) {
            return false;
        }
    }
    return true;
}

static void ViewScrollToOffset(size_t pos)
{
    if (!g_view_layout) {
        return;
    }
    FLOAT x = 0.0f;
    FLOAT y = 0.0f;
    DWRITE_HIT_TEST_METRICS metrics{};
    if (SUCCEEDED(g_view_layout->HitTestTextPosition(
            static_cast<UINT32>(pos), FALSE, &x, &y, &metrics))) {
        float max_scroll = g_view_content_h - g_view_viewport_h;
        if (max_scroll < 0.0f) {
            max_scroll = 0.0f;
        }
        float target = y - g_view_viewport_h * 0.25f;
        if (target < 0.0f) {
            target = 0.0f;
        }
        if (target > max_scroll) {
            target = max_scroll;
        }
        g_view_scroll = target;
        if (g_view_hwnd) {
            InvalidateRect(g_view_hwnd, nullptr, FALSE);
        }
    }
}

static void ViewPerformFind(const FINDREPLACEW* fr)
{
    if (!fr || !fr->lpstrFindWhat || g_view_text.empty()) {
        return;
    }
    std::wstring needle = fr->lpstrFindWhat;
    if (needle.empty()) {
        return;
    }
    bool match_case = (fr->Flags & FR_MATCHCASE) != 0;
    bool whole_word = (fr->Flags & FR_WHOLEWORD) != 0;
    if (needle != g_view_search_needle ||
        match_case != g_view_search_match_case ||
        whole_word != g_view_search_whole_word) {
        g_view_search_needle = needle;
        g_view_search_match_case = match_case;
        g_view_search_whole_word = whole_word;
        g_view_search_valid = false;
        g_view_search_pos = 0;
    }
    if (needle.size() > g_view_text.size()) {
        MessageBoxW(g_view_hwnd, L"未找到匹配内容。", L"SMV - 查找",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }
    size_t n = needle.size();
    bool down = (fr->Flags & FR_DOWN) != 0;
    size_t found = std::wstring::npos;
    if (down) {
        size_t start = g_view_search_valid ? g_view_search_pos + n : 0;
        if (start > g_view_text.size()) {
            start = g_view_text.size();
        }
        for (size_t i = start; i + n <= g_view_text.size(); i++) {
            if (ViewFindMatchAt(g_view_text, i, needle, match_case, whole_word)) {
                found = i;
                break;
            }
        }
        if (found == std::wstring::npos && start > 0) {
            for (size_t i = 0; i < start && i + n <= g_view_text.size(); i++) {
                if (ViewFindMatchAt(g_view_text, i, needle, match_case, whole_word)) {
                    found = i;
                    break;
                }
            }
        }
    } else {
        long long max_start =
            static_cast<long long>(g_view_text.size()) - static_cast<long long>(n);
        long long from = g_view_search_valid
                             ? static_cast<long long>(g_view_search_pos) - 1
                             : max_start;
        if (from > max_start) {
            from = max_start;
        }
        if (from < -1) {
            from = -1;
        }
        for (long long i = from; i >= 0; i--) {
            if (ViewFindMatchAt(g_view_text, static_cast<size_t>(i), needle,
                                match_case, whole_word)) {
                found = static_cast<size_t>(i);
                break;
            }
        }
        if (found == std::wstring::npos) {
            for (long long i = max_start; i > from; i--) {
                if (ViewFindMatchAt(g_view_text, static_cast<size_t>(i), needle,
                                    match_case, whole_word)) {
                    found = static_cast<size_t>(i);
                    break;
                }
            }
        }
    }
    if (found == std::wstring::npos) {
        MessageBoxW(g_view_hwnd, L"未找到匹配内容。", L"SMV - 查找",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }
    g_view_search_pos = found;
    g_view_search_valid = true;
    ViewScrollToOffset(found);
}

static void ViewShowFindDialog()
{
    if (g_view_find_dialog && IsWindow(g_view_find_dialog)) {
        SetForegroundWindow(g_view_find_dialog);
        return;
    }
    if (!g_view_find_msg) {
        g_view_find_msg = RegisterWindowMessageW(FINDMSGSTRING);
    }
    ZeroMemory(&g_view_find, sizeof(g_view_find));
    g_view_find.lStructSize = sizeof(g_view_find);
    g_view_find.hwndOwner = g_view_hwnd;
    g_view_find.lpstrFindWhat = g_view_find_what;
    g_view_find.wFindWhatLen =
        static_cast<WORD>(sizeof(g_view_find_what) / sizeof(g_view_find_what[0]));
    g_view_find.Flags = FR_DOWN;
    g_view_find_dialog = FindTextW(&g_view_find);
    if (!g_view_find_dialog) {
        DWORD e = CommDlgExtendedError();
        if (e != 0) {
            wchar_t msg[160];
            swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
                       L"无法打开查找对话框（错误 0x%08lX）。", (unsigned long)e);
            MessageBoxW(g_view_hwnd, msg, L"SMV - 查找", MB_OK | MB_ICONWARNING);
        }
    }
}

static void ViewCopyAll()
{
    if (g_view_text.empty()) {
        return;
    }
    if (!CopyTextToClipboard(g_view_text)) {
        MessageBoxW(g_view_hwnd, L"无法把全部内容写入剪贴板。", L"SMV - 复制",
                    MB_OK | MB_ICONWARNING);
    }
}

static bool WriteUtf8BomFile(const std::wstring& path, const std::wstring& text,
                             std::wstring& error)
{
    int needed = WideCharToMultiByte(CP_UTF8, 0, text.data(),
                                     static_cast<int>(text.size()),
                                     nullptr, 0, nullptr, nullptr);
    if (needed < 0) {
        error = L"文本编码失败";
        return false;
    }
    std::string utf8;
    utf8.resize(static_cast<size_t>(needed));
    if (needed > 0) {
        WideCharToMultiByte(CP_UTF8, 0, text.data(),
                            static_cast<int>(text.size()), &utf8[0],
                            needed, nullptr, nullptr);
    }
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        wchar_t msg[128];
        swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
                   L"无法创建文件（Win32 error %lu）。", (unsigned long)GetLastError());
        error = msg;
        return false;
    }
    const unsigned char bom[3] = {0xEF, 0xBB, 0xBF};
    bool ok = true;
    DWORD written = 0;
    if (!WriteFile(h, bom, 3, &written, nullptr) || written != 3) {
        ok = false;
    }
    size_t off = 0;
    while (ok && off < utf8.size()) {
        DWORD chunk = static_cast<DWORD>(utf8.size() - off > (1u << 20)
                                             ? (1u << 20)
                                             : (utf8.size() - off));
        if (!WriteFile(h, utf8.data() + off, chunk, &written, nullptr) ||
            written == 0) {
            ok = false;
            break;
        }
        off += written;
    }
    if (!ok) {
        wchar_t msg[128];
        swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
                   L"写入文件失败（Win32 error %lu）。", (unsigned long)GetLastError());
        error = msg;
    }
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(path.c_str());
    }
    return ok;
}

static void ViewSaveText()
{
    if (g_view_text.empty()) {
        return;
    }
    if (MessageBoxW(g_view_hwnd,
                    L"保存会把当前查看内容写入磁盘，离开 SMV 的内存保护。\n\n继续？",
                    L"SMV - 保存", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
        return;
    }
    bool is_ghidra = (g_view_type == L"Ghidra");
    bool is_baseline = (g_view_type == L"基线");
    const wchar_t* default_name = is_ghidra ? L"decompiled.c"
                                  : is_baseline ? L"baseline.txt"
                                                : L"preview.txt";
    const wchar_t* filter = is_ghidra
        ? L"C 源文件 (*.c)\0*.c\0文本文件 (*.txt)\0*.txt\0所有文件 (*.*)\0*.*\0\0"
        : L"文本文件 (*.txt)\0*.txt\0所有文件 (*.*)\0*.*\0\0";
    const wchar_t* def_ext = is_ghidra ? L"c" : L"txt";
    std::wstring path;
    if (!PickSavePath(default_name, filter, def_ext, L"保存查看器内容", path,
                      g_view_hwnd)) {
        return;
    }
    std::wstring error;
    if (!WriteUtf8BomFile(path, g_view_text, error)) {
        MessageBoxW(g_view_hwnd, error.c_str(), L"SMV - 保存",
                    MB_OK | MB_ICONERROR);
        return;
    }
    std::wstring msg = L"已保存：\n" + path;
    MessageBoxW(g_view_hwnd, msg.c_str(), L"SMV - 保存",
                MB_OK | MB_ICONINFORMATION);
}

static LRESULT CALLBACK ViewProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (g_view_find_msg != 0 && msg == g_view_find_msg) {
        const FINDREPLACEW* fr = reinterpret_cast<const FINDREPLACEW*>(lp);
        if (fr) {
            if ((fr->Flags & FR_DIALOGTERM) != 0) {
                g_view_find_dialog = nullptr;
            } else if ((fr->Flags & FR_FINDNEXT) != 0) {
                ViewPerformFind(fr);
            }
        }
        return 0;
    }
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        BeginPaint(hwnd, &ps);
        if (!g_view_layout && !g_view_text.empty()) {
            RebuildViewLayout(hwnd);
        }
        ViewPaint(hwnd);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_SIZE:
        if (!g_view_text.empty()) {
            RebuildViewLayout(hwnd);
        }
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_MOUSEWHEEL: {
        int delta = GET_WHEEL_DELTA_WPARAM(wp);
        ViewScrollBy(-static_cast<float>(delta) / static_cast<float>(WHEEL_DELTA) * P(72));
        return 0;
    }
    case WM_KEYDOWN:
        if ((GetKeyState(VK_CONTROL) & 0x8000) != 0) {
            switch (wp) {
            case 'F':
                ViewShowFindDialog();
                return 0;
            case 'C':
                ViewCopyAll();
                return 0;
            case 'S':
                ViewSaveText();
                return 0;
            default:
                break;
            }
        }
        switch (wp) {
        case VK_ESCAPE:
            DestroyWindow(hwnd);
            return 0;
        case VK_PRIOR:
            ViewScrollBy(-(g_view_viewport_h * 0.85f));
            return 0;
        case VK_NEXT:
            ViewScrollBy(g_view_viewport_h * 0.85f);
            return 0;
        case VK_HOME:
            g_view_scroll = 0.0f;
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        case VK_END:
            g_view_scroll = g_view_content_h - g_view_viewport_h;
            if (g_view_scroll < 0.0f) {
                g_view_scroll = 0.0f;
            }
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        case VK_UP:
            ViewScrollBy(-P(36));
            return 0;
        case VK_DOWN:
            ViewScrollBy(P(36));
            return 0;
        default:
            break;
        }
        break;
    case WM_LBUTTONDOWN: {
        float x = static_cast<float>(GET_X_LPARAM(lp));
        float y = static_cast<float>(GET_Y_LPARAM(lp));
        int hit = ViewHitTest(hwnd, x, y);
        switch (hit) {
        case VIEW_HIT_CLOSE:
            DestroyWindow(hwnd);
            break;
        case VIEW_HIT_COPY:
            ViewCopyAll();
            break;
        case VIEW_HIT_SAVE:
            ViewSaveText();
            break;
        case VIEW_HIT_FIND:
            ViewShowFindDialog();
            break;
        default:
            break;
        }
        return 0;
    }
    case WM_MOUSEMOVE: {
        float x = static_cast<float>(GET_X_LPARAM(lp));
        float y = static_cast<float>(GET_Y_LPARAM(lp));
        int hit = ViewHitTest(hwnd, x, y);
        if (hit != g_view_hover) {
            g_view_hover = hit;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        SetCursor(LoadCursorW(nullptr, hit != VIEW_HIT_NONE ? IDC_HAND : IDC_ARROW));
        return 0;
    }
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (g_view_find_dialog && IsWindow(g_view_find_dialog)) {
            DestroyWindow(g_view_find_dialog);
        }
        g_view_find_dialog = nullptr;
        ViewWipeText();
        g_gfx.view_rt.Reset();
        g_view_hwnd = nullptr;
        g_view_hover = VIEW_HIT_NONE;
        g_view_scroll = 0.0f;
        g_view_content_h = 0.0f;
        g_view_viewport_h = 0.0f;
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static bool ShowViewer(const std::wstring& name, uint64_t size, wchar_t* view,
                       size_t view_len, const wchar_t* type, const wchar_t* detail,
                       const BYTE* header, size_t header_len,
                       const wchar_t* custom_title = nullptr)
{
    wchar_t title[400];
    MSG msg;

    if (custom_title && custom_title[0]) {
        wcsncpy_s(title, sizeof(title) / sizeof(title[0]), custom_title, _TRUNCATE);
    } else {
        swprintf_s(title, sizeof(title) / sizeof(title[0]),
                   L"SMV 查看 - %s（%llu 字节）", name.c_str(),
                   static_cast<unsigned long long>(size));
    }
    ViewWipeText();
    g_view_text.assign(view, view_len);
    smv_session_free_view(view, view_len);
    g_view_type = type ? type : L"";
    g_view_detail = detail ? detail : L"";
    g_view_header_len = header_len > sizeof(g_view_header) ? sizeof(g_view_header) : header_len;
    if (header && g_view_header_len != 0) {
        memcpy(g_view_header, header, g_view_header_len);
    }
    g_view_scroll = 0.0f;
    g_view_hover = VIEW_HIT_NONE;
    g_view_search_valid = false;
    g_view_search_pos = 0;
    g_view_search_match_case = false;
    g_view_search_whole_word = false;
    g_view_search_needle.clear();
    g_view_find_what[0] = L'\0';
    ZeroMemory(&g_view_find, sizeof(g_view_find));
    g_view_find_dialog = nullptr;
    g_view_find_msg = RegisterWindowMessageW(FINDMSGSTRING);
    g_view_hwnd = CreateWindowExW(WS_EX_DLGMODALFRAME, kViewClass, title,
                                  WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  CW_USEDEFAULT, CW_USEDEFAULT,
                                  static_cast<int>(P(900)), static_cast<int>(P(640)),
                                  g_main, nullptr, g_instance, nullptr);
    if (!g_view_hwnd) {
        ViewWipeText();
        ShowError(g_main, "cannot create viewer window");
        return false;
    }
    {
        BOOL dark = TRUE;
        COLORREF caption = RGB(11, 15, 23);
        COLORREF text_color = RGB(232, 238, 248);
        COLORREF border = RGB(32, 43, 61);
        (void)DwmSetWindowAttribute(g_view_hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE,
                                    &dark, sizeof(dark));
        (void)DwmSetWindowAttribute(g_view_hwnd, DWMWA_CAPTION_COLOR,
                                    &caption, sizeof(caption));
        (void)DwmSetWindowAttribute(g_view_hwnd, DWMWA_TEXT_COLOR,
                                    &text_color, sizeof(text_color));
        (void)DwmSetWindowAttribute(g_view_hwnd, DWMWA_BORDER_COLOR,
                                    &border, sizeof(border));
    }
    EnableWindow(g_main, FALSE);
    ShowWindow(g_view_hwnd, SW_SHOW);
    UpdateWindow(g_view_hwnd);
    SetFocus(g_view_hwnd);
    while (IsWindow(g_view_hwnd)) {
        if (!GetMessageW(&msg, nullptr, 0, 0)) {
            PostQuitMessage(static_cast<int>(msg.wParam));
            break;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (IsWindow(g_main)) {
        EnableWindow(g_main, TRUE);
        SetForegroundWindow(g_main);
        SetFocus(g_main);
    }
    return true;
}

static bool PromptBaselineIssues()
{
    if (!g_baseline_have_current) {
        return false;
    }
    std::wstring text = L"安全基线检测发现问题。\r\n\r\n";
    wchar_t head[256];
    swprintf_s(head, sizeof(head) / sizeof(head[0]),
               L"本次：%d 项不合格 / %d 项警告 / %d 项通过\r\n\r\n",
               g_baseline_current.failures, g_baseline_current.warnings,
               g_baseline_current.passes);
    text += head;
    int shown = 0;
    for (const SmvBaselineCheck& c : g_baseline_current.checks) {
        if (c.severity != SMV_BL_FAIL && c.severity != SMV_BL_WARN) {
            continue;
        }
        if (shown >= 8) {
            text += L"……\r\n";
            break;
        }
        text += (c.severity == SMV_BL_FAIL) ? L"[不合格] " : L"[警告] ";
        text += BaselineFriendlyLabel(c);
        text += L"：";
        text += BaselineStatusForCheck(c);
        text += L"\r\n";
        shown++;
    }
    text += L"\r\n是否查看详情？";
    return MessageBoxW(g_main, text.c_str(), L"SMV - 安全基线",
                       MB_YESNO | MB_ICONWARNING) == IDYES;
}

static void RunBaselineCheck(int trigger)
{
    if (g_baseline_checking || !g_main) {
        return;
    }
    if (trigger == BASELINE_TRIGGER_NONE) {
        trigger = BASELINE_TRIGGER_MANUAL;
    }
    g_baseline_checking = true;
    SmvBaselineReport report;
    if (!smv_baseline_collect(report)) {
        g_baseline_checking = false;
        MessageBoxW(g_main, L"安全基线自检执行失败。", L"SMV - 安全基线",
                    MB_OK | MB_ICONERROR);
        return;
    }
    if (g_baseline_have_current) {
        g_baseline_previous = g_baseline_current;
        g_baseline_have_previous = true;
    }
    g_baseline_current = report;
    g_baseline_have_current = true;

    {
        std::wstring path;
        std::wstring error;
        if (smv_baseline_save_last(g_baseline_current, path, error)) {
            g_baseline_save_error.clear();
        } else {
            g_baseline_save_error = error;
        }
    }

    bool has_issue = g_baseline_current.failures > 0 ||
                     g_baseline_current.warnings > 0;
    bool new_issue = has_issue &&
                     (g_baseline_current.issue_signature !=
                      g_baseline_prompted_signature);
    bool popup = has_issue &&
                 (trigger == BASELINE_TRIGGER_STARTUP ||
                  trigger == BASELINE_TRIGGER_IMPORT ||
                  trigger == BASELINE_TRIGGER_MANUAL ||
                  (trigger == BASELINE_TRIGGER_PERIODIC && new_issue));
    g_baseline_prompted_signature = g_baseline_current.issue_signature;
    if (!has_issue) {
        g_baseline_prompted_signature.clear();
    }
    g_tpm_info_loaded = false;
    if (g_show_baseline && g_baseline_page == BASELINE_PAGE_TPM) {
        (void)smv_baseline_get_tpm_info(g_tpm_info);
        g_tpm_info_loaded = true;
    }
    BaselineRefreshMetrics(g_main);
    InvalidateRect(g_main, nullptr, FALSE);
    RefreshStatus();
    if (popup) {
        bool view_details = PromptBaselineIssues();
        if (view_details) {
            g_show_baseline = true;
            g_baseline_page = BASELINE_PAGE_DETAILS;
            g_baseline_scroll = 0.0f;
            BaselineRefreshMetrics(g_main);
            InvalidateRect(g_main, nullptr, FALSE);
        }
    }
    g_baseline_checking = false;
}

/* ------------------------------------------------------------------------- */
/* Commands                                                                  */
/* ------------------------------------------------------------------------- */

static void ImportOpenSelection(wchar_t* buffer, size_t cap)
{
    std::vector<std::wstring> paths;
    size_t first_len;

    if (!buffer || cap == 0) {
        return;
    }
    first_len = wcsnlen(buffer, cap);
    if (first_len == 0 || first_len >= cap) {
        return;
    }
    if (first_len + 1 < cap && buffer[first_len + 1] != 0) {
        std::wstring directory(buffer, first_len);
        size_t pos = first_len + 1;
        while (pos < cap && buffer[pos] != 0) {
            size_t len = wcsnlen(buffer + pos, cap - pos);
            std::wstring full;
            if (len == 0 || len >= cap - pos) {
                break;
            }
            full = directory;
            if (!full.empty() && full.back() != L'\\' && full.back() != L'/') {
                full.push_back(L'\\');
            }
            full.append(buffer + pos, len);
            paths.push_back(std::move(full));
            pos += len + 1;
        }
    } else {
        paths.emplace_back(buffer, first_len);
    }
    ImportPaths(paths);
}

static void DoImport()
{
    OPENFILENAMEW ofn{};
    std::vector<wchar_t> buffer(kImportBufferChars, L'\0');

    if (!CommandAllowed()) {
        return;
    }
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_main;
    ofn.lpstrFile = buffer.data();
    ofn.nMaxFile = kImportBufferChars;
    ofn.lpstrFilter = L"所有文件\0*.*\0\0";
    ofn.nFilterIndex = 1;
    ofn.lpstrTitle = L"导入文件（可多选；只读；SMV 不会写回）";
    ofn.lpstrInitialDir = g_last_dir.empty() ? nullptr : g_last_dir.c_str();
    ofn.Flags = OFN_EXPLORER | OFN_ALLOWMULTISELECT |
                OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST |
                OFN_NOCHANGEDIR | OFN_DONTADDTORECENT;
    if (GetOpenFileNameW(&ofn)) {
        ImportOpenSelection(buffer.data(), buffer.size());
    } else {
        DWORD e = CommDlgExtendedError();
        if (e == FNERR_BUFFERTOOSMALL) {
            MessageBoxW(g_main,
                        L"一次选择的文件过多或路径过长。请分批导入。",
                        L"SMV", MB_OK | MB_ICONWARNING);
        } else if (e != 0) {
            wchar_t msg[160];
            swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
                       L"无法打开文件选择对话框（错误 0x%08lX）。",
                       static_cast<unsigned long>(e));
            MessageBoxW(g_main, msg, L"SMV", MB_OK | MB_ICONERROR);
        }
    }
    SecureZeroMemory(buffer.data(), buffer.size() * sizeof(wchar_t));
    if (g_main) {
        InvalidateRect(g_main, nullptr, FALSE);
    }
}

static void DoRead()
{
    if (!CommandAllowed()) {
        return;
    }
    if (g_sel < 0 || static_cast<size_t>(g_sel) >= g_items.size()) {
        MessageBoxW(g_main, L"请先选择一个项目。", L"SMV", MB_OK | MB_ICONINFORMATION);
        return;
    }
    size_t index = static_cast<size_t>(g_sel);
    SMV_SESSION_ITEM* item = g_items[index];
    std::wstring name = smv_session_name(item);
    uint64_t size = smv_session_size(item);
    char err[1024] = {0};
    wchar_t* view = nullptr;
    size_t view_len = 0;
    size_t header_len = 0;
    const wchar_t* type = smv_session_type(item);
    const wchar_t* detail = smv_session_detail(item);
    const uint8_t* header = smv_session_header(item, &header_len);

    if (!smv_session_build_view(item, &view, &view_len, err, sizeof(err))) {
        ShowError(g_main, err);
        InvalidateRect(g_main, nullptr, FALSE);
        return;
    }
    if (ShowViewer(name, size, view, view_len, type, detail, header, header_len)) {
        InvalidateRect(g_main, nullptr, FALSE);
    }
}

static void DoDestroySelected()
{
    if (!CommandAllowed()) {
        return;
    }
    if (g_sel < 0 || static_cast<size_t>(g_sel) >= g_items.size()) {
        MessageBoxW(g_main, L"请先选择一个项目。", L"SMV", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (MessageBoxW(g_main, L"销毁选定项目？该操作不可恢复。", L"SMV",
                    MB_YESNO | MB_ICONWARNING) != IDYES) {
        return;
    }
    DestroyItem(static_cast<size_t>(g_sel));
    InvalidateRect(g_main, nullptr, FALSE);
}

static void DoDestroyAll()
{
    if (!CommandAllowed()) {
        return;
    }
    if (g_items.empty()) {
        return;
    }
    if (MessageBoxW(g_main, L"销毁当前会话的全部项目？该操作不可恢复。", L"SMV",
                    MB_YESNO | MB_ICONWARNING) != IDYES) {
        return;
    }
    DestroyAll();
    InvalidateRect(g_main, nullptr, FALSE);
}

/* ------------------------------------------------------------------------- */
/* Tools: SHA-256, packaging, reporting, export, Ghidra                      */
/* ------------------------------------------------------------------------- */

static void DoHash()
{
    SMV_SESSION_ITEM* item;
    std::wstring msg;
    const wchar_t* hash;
    bool copied;

    if (!CommandAllowed()) {
        return;
    }
    item = SelectedItem();
    if (!item) {
        MessageBoxW(g_main, L"请先选择一个项目。", L"SMV", MB_OK | MB_ICONINFORMATION);
        return;
    }
    hash = smv_session_sha256(item);
    if (!hash || !hash[0]) {
        MessageBoxW(g_main, L"当前项目没有可用的 SHA-256 值。",
                    L"SMV - SHA-256", MB_OK | MB_ICONERROR);
        return;
    }
    msg = L"文件：" + std::wstring(smv_session_name(item)) +
          L"\nSHA-256：" + hash +
          L"\n大小：" + FormatBytesW(smv_session_size(item)) +
          L"\n类型：" + smv_session_type(item);
    copied = CopyTextToClipboard(hash);
    msg += copied ? L"\n\nSHA-256 已复制到剪贴板。"
                  : L"\n\n无法写入剪贴板，请手动复制。";
    MessageBoxW(g_main, msg.c_str(), L"SMV - SHA-256",
                MB_OK | (copied ? MB_ICONINFORMATION : MB_ICONWARNING));
}

static bool PickAndPackSelected(int format, std::wstring& archive)
{
    SMV_SESSION_ITEM* item;
    std::wstring name;
    std::wstring default_name;
    std::wstring pack_error;
    const wchar_t* filter;
    const wchar_t* title;
    const wchar_t* extension;
    bool ok;

    if (!CommandAllowed()) {
        return false;
    }
    item = SelectedItem();
    if (!item) {
        MessageBoxW(g_main, L"请先选择一个项目。", L"SMV", MB_OK | MB_ICONINFORMATION);
        return false;
    }
    name = smv_session_name(item);
    if (name.empty()) {
        name = L"sample.bin";
    }
    if (format == SMV_PACK_ZIP) {
        default_name = name + L".zip";
        filter = L"ZIP 压缩包 (*.zip)\0*.zip\0所有文件 (*.*)\0*.*\0\0";
        title = L"打包为 ZIP（密码 infected）";
        extension = L"zip";
    } else {
        default_name = name + L".7z";
        filter = L"7z 压缩包 (*.7z)\0*.7z\0所有文件 (*.*)\0*.*\0\0";
        title = L"打包为 7z（密码 infected）";
        extension = L"7z";
    }
    if (!PickSavePath(default_name.c_str(), filter, extension, title, archive)) {
        return false;
    }
    ok = smv_pack_archive(g_instance, item, format, archive.c_str(), pack_error);
    if (!ok) {
        MessageBoxW(g_main, pack_error.c_str(), L"SMV - 7-Zip 打包",
                    MB_OK | MB_ICONERROR);
        return false;
    }
    g_last_archive_owner = item;
    g_last_archive_path = archive;
    InvalidateRect(g_main, nullptr, FALSE);
    return true;
}

static void DoReportTarget(SmvReportTarget target)
{
    SMV_SESSION_ITEM* item;
    std::wstring archive;
    std::wstring subject;
    std::wstring body;
    std::wstring mailto;
    std::wstring web;
    std::wstring report_error;
    bool have_archive;

    if (!CommandAllowed()) {
        return;
    }
    item = SelectedItem();
    if (!item) {
        MessageBoxW(g_main, L"请先选择一个项目。", L"SMV", MB_OK | MB_ICONINFORMATION);
        return;
    }
    have_archive = g_last_archive_owner == item &&
                   !g_last_archive_path.empty() &&
                   GetFileAttributesW(g_last_archive_path.c_str()) != INVALID_FILE_ATTRIBUTES;
    if (!have_archive) {
        if (MessageBoxW(g_main,
                        L"还没有为当前样本生成密码压缩包。\n\n"
                        L"是否现在打包为 ZIP（密码 infected）？",
                        L"SMV - 上报", MB_YESNO | MB_ICONQUESTION) != IDYES) {
            return;
        }
        if (!PickAndPackSelected(SMV_PACK_ZIP, archive)) {
            return;
        }
    } else {
        archive = g_last_archive_path;
    }
    if (!smv_report_compose(target, item, archive.c_str(), subject, body,
                            mailto, web, report_error)) {
        MessageBoxW(g_main, report_error.c_str(), L"SMV - 上报",
                    MB_OK | MB_ICONERROR);
        return;
    }
    if (target == SMV_REPORT_MICROSOFT) {
        bool copied = CopyTextToClipboard(body);
        HINSTANCE r = ShellExecuteW(g_main, L"open", web.c_str(), NULL, NULL, SW_SHOWNORMAL);
        if ((INT_PTR)r <= 32) {
            wchar_t msg[300];
            swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
                       L"无法打开 Microsoft Defender 提交页（ShellExecute 返回 %lld）。",
                       (long long)(INT_PTR)r);
            MessageBoxW(g_main, msg, L"SMV - 上报", MB_OK | MB_ICONERROR);
            return;
        }
        {
            std::wstring msg = L"已打开 Microsoft Defender 文件提交页。\n\n";
            msg += copied ? L"英文上报模板已复制到剪贴板，可直接粘贴到提交说明中。\n\n"
                          : L"无法写入剪贴板，请手动复制模板。\n\n";
            msg += L"请上传密码压缩包：\n" + archive + L"\n\n密码：infected。";
            MessageBoxW(g_main, msg.c_str(), L"SMV - 上报",
                        MB_OK | MB_ICONINFORMATION);
        }
        return;
    }
    {
        HINSTANCE r = ShellExecuteW(g_main, L"open", mailto.c_str(), NULL, NULL, SW_SHOWNORMAL);
        if ((INT_PTR)r <= 32) {
            wchar_t msg[300];
            swprintf_s(msg, sizeof(msg) / sizeof(msg[0]),
                       L"无法打开邮件客户端（ShellExecute 返回 %lld）。",
                       (long long)(INT_PTR)r);
            MessageBoxW(g_main, msg, L"SMV - 上报", MB_OK | MB_ICONERROR);
            return;
        }
        {
            bool copied = CopyTextToClipboard(archive);
            std::wstring recipient = L"（未指定，请在邮件客户端中填写）";
            std::wstring msg = L"已打开邮件客户端并预填上报模板。\n\n";
            if (target == SMV_REPORT_HUORONG) {
                recipient = L"seclab@huorong.cn";
            } else if (target == SMV_REPORT_360) {
                recipient = L"opensoft@360.cn";
            }
            msg += L"收件人：" + recipient;
            msg += L"\n\nmailto 链接无法自动附加文件，请手动添加压缩包：\n";
            msg += archive;
            if (copied) {
                msg += L"\n\n压缩包路径已复制到剪贴板。";
            }
            msg += L"\n\n请在发送前检查模板并添加附件。";
            MessageBoxW(g_main, msg.c_str(), L"SMV - 上报",
                        MB_OK | MB_ICONINFORMATION);
        }
    }
}

static void DoReportMenu()
{
    SMV_SESSION_ITEM* item;
    HMENU menu;
    POINT pt{};
    int cmd;

    if (!CommandAllowed()) {
        return;
    }
    item = SelectedItem();
    if (!item) {
        MessageBoxW(g_main, L"请先选择一个项目。", L"SMV", MB_OK | MB_ICONINFORMATION);
        return;
    }
    menu = CreatePopupMenu();
    if (!menu) {
        return;
    }
    AppendMenuW(menu, MF_STRING, 1, L"Outlook / 默认邮件客户端（预填模板）");
    AppendMenuW(menu, MF_STRING, 2, L"火绒漏报邮箱  seclab@huorong.cn");
    AppendMenuW(menu, MF_STRING, 3, L"Microsoft Defender（WD）提交页");
    AppendMenuW(menu, MF_STRING, 4, L"360 漏报邮箱  opensoft@360.cn");
    SetForegroundWindow(g_main);
    GetCursorPos(&pt);
    cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_LEFTALIGN |
                                 TPM_TOPALIGN, pt.x, pt.y, 0, g_main, nullptr);
    DestroyMenu(menu);
    PostMessageW(g_main, WM_NULL, 0, 0);
    switch (cmd) {
    case 1: DoReportTarget(SMV_REPORT_OUTLOOK); break;
    case 2: DoReportTarget(SMV_REPORT_HUORONG); break;
    case 3: DoReportTarget(SMV_REPORT_MICROSOFT); break;
    case 4: DoReportTarget(SMV_REPORT_360); break;
    default: break;
    }
}

static void DoPackSelectedFormat(int format)
{
    std::wstring archive;
    std::wstring msg;
    if (!PickAndPackSelected(format, archive)) {
        return;
    }
    msg = L"压缩包已生成：\n" + archive +
          L"\n\n密码：infected\n\n"
          L"是否打开 Outlook / 默认邮件客户端并填充漏报模板？\n"
          L"（选“否”后仍可从“上报”菜单选择火绒、WD 或 360。）";
    if (MessageBoxW(g_main, msg.c_str(), L"SMV - 打包",
                    MB_YESNO | MB_ICONINFORMATION | MB_DEFBUTTON2) == IDYES) {
        DoReportTarget(SMV_REPORT_OUTLOOK);
    }
}

static void DoPackMenu()
{
    HMENU menu;
    POINT pt{};
    int cmd;

    if (!CommandAllowed()) {
        return;
    }
    if (!SelectedItem()) {
        MessageBoxW(g_main, L"请先选择一个项目。", L"SMV", MB_OK | MB_ICONINFORMATION);
        return;
    }
    menu = CreatePopupMenu();
    if (!menu) {
        return;
    }
    AppendMenuW(menu, MF_STRING, 1, L"打包为 ZIP（密码 infected，兼容多数提交渠道）");
    AppendMenuW(menu, MF_STRING, 2, L"打包为 7z（密码 infected）");
    SetForegroundWindow(g_main);
    GetCursorPos(&pt);
    cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_LEFTALIGN |
                                 TPM_TOPALIGN, pt.x, pt.y, 0, g_main, nullptr);
    DestroyMenu(menu);
    PostMessageW(g_main, WM_NULL, 0, 0);
    if (cmd != 1 && cmd != 2) {
        return;
    }
    DoPackSelectedFormat(cmd == 1 ? SMV_PACK_ZIP : SMV_PACK_7Z);
}

static void DoExport()
{
    SMV_SESSION_ITEM* item;
    std::wstring path;
    std::wstring name;
    char err[1024] = {0};

    if (!CommandAllowed()) {
        return;
    }
    item = SelectedItem();
    if (!item) {
        MessageBoxW(g_main, L"请先选择一个项目。", L"SMV", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (MessageBoxW(g_main,
                    L"导出会把样本解密为原始明文写入磁盘，离开 SMV 的内存保护。\n"
                    L"删除该文件也不保证彻底擦除其内容。\n\n继续导出？",
                    L"SMV - 导出明文",
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
        return;
    }
    name = smv_session_name(item);
    if (!PickSavePath(name.c_str(), L"所有文件 (*.*)\0*.*\0\0", nullptr,
                      L"导出明文样本", path)) {
        return;
    }
    if (!smv_session_export_plaintext(item, path.c_str(), err, sizeof(err))) {
        ShowError(g_main, err);
        WipeAndDeleteFile(path);
        return;
    }
    {
        std::wstring msg = L"明文样本已导出：\n" + path +
                           L"\n\n该文件不再受 SMV 的内存保护。";
        MessageBoxW(g_main, msg.c_str(), L"SMV - 导出明文",
                    MB_OK | MB_ICONINFORMATION);
    }
}

static void DoGhidraDecompile()
{
    SMV_SESSION_ITEM* item;
    std::wstring dll_error;
    wchar_t home[2048];
    char find_error[2048] = {0};
    std::wstring temp_path;
    std::wstring temp_error;
    std::wstring sample_name;
    std::wstring home_text;
    char export_error[1024] = {0};
    HWND target = g_main;
    int mode = 0;
    std::wstring gui_project_dir;
    std::wstring gui_project_name;
    std::wstring gui_project_gpr;

    if (!CommandAllowed()) {
        return;
    }
    item = SelectedItem();
    if (!item) {
        MessageBoxW(g_main, L"请先选择一个项目。", L"SMV", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (!EnsureGhidraDll(dll_error)) {
        MessageBoxW(g_main, dll_error.c_str(), L"SMV - Ghidra",
                    MB_OK | MB_ICONERROR);
        return;
    }
    home[0] = 0;
    if (!g_ghidra_find_fn(home, sizeof(home) / sizeof(home[0]),
                          find_error, sizeof(find_error))) {
        ShowError(g_main, find_error);
        return;
    }
    home_text = home;
    if (!CheckGhidraJdk()) {
        return;
    }
    sample_name = smv_session_name(item);
    if (sample_name.empty()) {
        sample_name = L"sample.bin";
    }
    {
        HMENU menu = CreatePopupMenu();
        if (!menu) {
            return;
        }
        AppendMenuW(menu, MF_STRING, 1, L"全部函数（默认）");
        AppendMenuW(menu, MF_STRING, 2, L"仅入口 / 导出函数");
        AppendMenuW(menu, MF_STRING, 3, L"在 Ghidra GUI 中打开（持久项目）");
        SetForegroundWindow(g_main);
        POINT pt{};
        GetCursorPos(&pt);
        int cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON |
                                 TPM_LEFTALIGN | TPM_TOPALIGN,
                                 pt.x, pt.y, 0, g_main, nullptr);
        DestroyMenu(menu);
        PostMessageW(g_main, WM_NULL, 0, 0);
        if (cmd == 1) {
            mode = 0;
        } else if (cmd == 2) {
            mode = 1;
        } else if (cmd == 3) {
            mode = 2;
        } else {
            return;
        }
    }
    if (mode == 2) {
        wchar_t stamp[256];
        SYSTEMTIME st;
        GetLocalTime(&st);
        std::wstring stem = sample_name;
        for (wchar_t& ch : stem) {
            if (ch < 32 || wcschr(L"\\/:*?\"<>|", ch) != nullptr) {
                ch = L'_';
            }
        }
        if (stem.size() > 48) {
            stem.resize(48);
        }
        if (stem.empty()) {
            stem = L"sample";
        }
        swprintf_s(stamp, sizeof(stamp) / sizeof(stamp[0]),
                   L"%s_%04u%02u%02u_%02u%02u%02u.gpr", stem.c_str(),
                   (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
                   (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond);
        std::wstring picked;
        const wchar_t* filter =
            L"Ghidra 项目 (*.gpr)\0*.gpr\0所有文件 (*.*)\0*.*\0\0";
        if (!PickSavePath(stamp, filter, L"gpr",
                          L"选择 Ghidra 项目保存位置（会写入磁盘）", picked)) {
            return;
        }
        if (picked.size() < 4 ||
            _wcsicmp(picked.c_str() + picked.size() - 4, L".gpr") != 0) {
            picked += L".gpr";
        }
        if (GetFileAttributesW(picked.c_str()) != INVALID_FILE_ATTRIBUTES) {
            MessageBoxW(g_main,
                        L"目标项目已存在。请选择一个新文件名，SMV 不会覆盖已有 Ghidra 项目。",
                        L"SMV - Ghidra", MB_OK | MB_ICONWARNING);
            return;
        }
        size_t slash = picked.find_last_of(L"\\/");
        if (slash == std::wstring::npos) {
            MessageBoxW(g_main, L"所选项目路径无效。", L"SMV - Ghidra",
                        MB_OK | MB_ICONWARNING);
            return;
        }
        gui_project_dir = picked.substr(0, slash);
        if (gui_project_dir.empty()) {
            gui_project_dir = L".";
        }
        std::wstring file_name = picked.substr(slash + 1);
        if (file_name.size() <= 4) {
            MessageBoxW(g_main, L"所选项目名称无效。", L"SMV - Ghidra",
                        MB_OK | MB_ICONWARNING);
            return;
        }
        gui_project_name = file_name.substr(0, file_name.size() - 4);
        gui_project_gpr = picked;
        std::wstring rep_dir =
            gui_project_dir + L"\\" + gui_project_name + L".rep";
        if (GetFileAttributesW(rep_dir.c_str()) != INVALID_FILE_ATTRIBUTES) {
            MessageBoxW(g_main,
                        L"目标项目目录已存在。请选择一个新项目名称。",
                        L"SMV - Ghidra", MB_OK | MB_ICONWARNING);
            return;
        }
        std::wstring confirm =
            L"将把当前样本（明文）导入持久 Ghidra 项目并写入磁盘。\n\n" +
            gui_project_gpr +
            L"\n\nGhidra GUI 将使用当前用户的配置打开；项目不会自动删除。\n\n"
            L"这会使样本明文离开 SMV 的内存保护。继续？";
        if (MessageBoxW(g_main, confirm.c_str(), L"SMV - Ghidra",
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
            return;
        }
    } else {
        std::wstring mode_text = mode == 1 ? L"仅入口 / 导出函数" : L"全部函数";
        std::wstring confirm = L"反编译方式：" + mode_text +
            L"\n\nGhidra 反编译需要把所选样本解密并临时写入磁盘，然后调用\n"
            L"Ghidra headless 分析。完成后会清理临时样本和 Ghidra 临时项目。\n\n"
            L"分析期间会占用较多 CPU/内存，SMV 暂不能关闭或进行其他操作。\n\n继续？";
        if (MessageBoxW(g_main, confirm.c_str(), L"SMV - Ghidra",
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
            return;
        }
    }
    {
        std::wstring bases[2];
        wchar_t temp_dir[32768];
        DWORD temp_len = GetTempPathW((DWORD)(sizeof(temp_dir) / sizeof(temp_dir[0])),
                                      temp_dir);
        if (temp_len != 0 && temp_len < (DWORD)(sizeof(temp_dir) / sizeof(temp_dir[0]))) {
            bases[0] = temp_dir;
        }
        bases[1] = ExecutableDirectory();
        bool exported = false;
        for (int pass = 0; pass < 2; pass++) {
            if (bases[pass].empty()) {
                continue;
            }
            if (pass > 0 && bases[pass] == bases[0]) {
                continue;
            }
            std::wstring attempt_path;
            if (!MakeTempSamplePath(sample_name, bases[pass], attempt_path, temp_error)) {
                continue;
            }
            export_error[0] = 0;
            if (smv_session_export_plaintext(item, attempt_path.c_str(), export_error,
                                              sizeof(export_error))) {
                temp_path = attempt_path;
                exported = true;
                break;
            }
            WipeAndDeleteFile(attempt_path);
        }
        if (!exported) {
            if (export_error[0]) {
                ShowError(g_main, export_error);
            } else {
                MessageBoxW(g_main, temp_error.c_str(), L"SMV - Ghidra",
                            MB_OK | MB_ICONERROR);
            }
            return;
        }
    }
    g_ghidra_busy = true;
    InvalidateRect(g_main, nullptr, FALSE);
    try {
        g_ghidra_thread = new std::thread([temp_path, home_text, target,
                                           sample_name, mode, gui_project_dir,
                                           gui_project_name, gui_project_gpr]() {
            GhidraJobResult* result = nullptr;
            wchar_t* output = nullptr;
            char err[4096] = {0};
            try {
                int rc = 0;
                if (mode == 2) {
                    rc = g_ghidra_gui_import_fn(
                        temp_path.c_str(), home_text.c_str(),
                        gui_project_dir.c_str(), gui_project_name.c_str(),
                        err, sizeof(err));
                } else {
                    rc = g_ghidra_decompile_ex_fn(
                        temp_path.c_str(), home_text.c_str(), mode, &output,
                        err, sizeof(err));
                }
                result = new GhidraJobResult();
                result->sample_name = sample_name;
                result->mode = mode;
                if (mode == 2) {
                    result->project_gpr = gui_project_gpr;
                    result->ok = (rc != 0);
                } else {
                    result->ok = (rc != 0 && output != nullptr);
                }
                if (output) {
                    result->output.assign(output);
                    g_ghidra_free_fn(output);
                    output = nullptr;
                }
                if (!result->ok) {
                    result->error = Utf8ToWide(err);
                    if (result->error.empty()) {
                        result->error = mode == 2
                                            ? L"Ghidra 项目导入或打开失败。"
                                            : L"Ghidra 反编译失败。";
                    }
                }
            } catch (...) {
                if (output && g_ghidra_free_fn) {
                    g_ghidra_free_fn(output);
                }
                if (result) {
                    delete result;
                    result = nullptr;
                }
            }
            WipeAndDeleteFile(temp_path);
            if (result) {
                if (!PostMessageW(target, WM_SMV_GHIDRA_DONE, 0,
                                  reinterpret_cast<LPARAM>(result))) {
                    delete result;
                }
            } else {
                PostMessageW(target, WM_SMV_GHIDRA_DONE, 0, 0);
            }
        });
    } catch (...) {
        g_ghidra_busy = false;
        WipeAndDeleteFile(temp_path);
        MessageBoxW(g_main, L"无法启动 Ghidra 分析线程。",
                    L"SMV - Ghidra", MB_OK | MB_ICONERROR);
        InvalidateRect(g_main, nullptr, FALSE);
    }
}

static void CompleteGhidraJob(GhidraJobResult* result)
{
    if (g_ghidra_thread) {
        if (g_ghidra_thread->joinable()) {
            g_ghidra_thread->join();
        }
        delete g_ghidra_thread;
        g_ghidra_thread = nullptr;
    }
    g_ghidra_busy = false;
    InvalidateRect(g_main, nullptr, FALSE);
    if (!result) {
        MessageBoxW(g_main, L"Ghidra 反编译失败（内部错误或内存不足）。",
                    L"SMV - Ghidra", MB_OK | MB_ICONERROR);
        return;
    }
    if (!result->ok) {
        std::wstring error = result->error.empty() ? L"Ghidra 反编译失败。"
                                                   : result->error;
        MessageBoxW(g_main, error.c_str(), L"SMV - Ghidra",
                    MB_OK | MB_ICONERROR);
        delete result;
        return;
    }
    if (result->mode == 2) {
        std::wstring project = result->project_gpr;
        delete result;
        result = nullptr;
        std::wstring msg =
            L"Ghidra 项目已创建并在 Ghidra GUI 中打开：\n" + project +
            L"\n\n项目已持久化到磁盘，SMV 的临时样本会被清理。";
        MessageBoxW(g_main, msg.c_str(), L"SMV - Ghidra",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }
    {
        size_t len = result->output.size();
        wchar_t* view = static_cast<wchar_t*>(
            HeapAlloc(GetProcessHeap(), 0, (len + 1) * sizeof(wchar_t)));
        if (!view) {
            MessageBoxW(g_main, L"内存不足，无法显示反编译结果。",
                        L"SMV - Ghidra", MB_OK | MB_ICONERROR);
            delete result;
            return;
        }
        if (len) {
            memcpy(view, result->output.data(), len * sizeof(wchar_t));
        }
        view[len] = 0;
        {
            std::wstring name = result->sample_name.empty()
                                    ? std::wstring(L"sample")
                                    : result->sample_name;
            std::wstring mode_label = result->mode == 1
                                          ? L"仅入口/导出"
                                          : L"全部函数";
            std::wstring title = L"SMV Ghidra 反编译（" + mode_label +
                                 L"） - " + name;
            std::wstring detail = L"Ghidra headless 反编译结果（" +
                                  mode_label + L"，临时文件已清理）";
            delete result;
            result = nullptr;
            ShowViewer(name, 0, view, len, L"Ghidra",
                       detail.c_str(),
                       nullptr, 0, title.c_str());
        }
    }
}

static void ShowItemContextMenu(POINT screen_pt)
{
    SMV_SESSION_ITEM* item;
    HMENU menu;
    int cmd;

    if (g_ghidra_busy) {
        return;
    }
    item = SelectedItem();
    if (!item) {
        return;
    }
    menu = CreatePopupMenu();
    if (!menu) {
        return;
    }
    AppendMenuW(menu, MF_STRING, 1, L"查看");
    AppendMenuW(menu, MF_STRING, 2, L"计算 SHA-256");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 3, L"打包为 ZIP（密码 infected）");
    AppendMenuW(menu, MF_STRING, 4, L"打包为 7z（密码 infected）");
    AppendMenuW(menu, MF_STRING, 5, L"上报…");
    AppendMenuW(menu, MF_STRING, 6, L"导出明文…");
    AppendMenuW(menu, MF_STRING, 7, L"反编译（Ghidra）");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 8, L"复制文件名");
    AppendMenuW(menu, MF_STRING, 9, L"销毁选中项目");
    SetForegroundWindow(g_main);
    cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_LEFTALIGN |
                                 TPM_TOPALIGN, screen_pt.x, screen_pt.y, 0, g_main, nullptr);
    DestroyMenu(menu);
    PostMessageW(g_main, WM_NULL, 0, 0);
    switch (cmd) {
    case 1: DoRead(); break;
    case 2: DoHash(); break;
    case 3: DoPackSelectedFormat(SMV_PACK_ZIP); break;
    case 4: DoPackSelectedFormat(SMV_PACK_7Z); break;
    case 5: DoReportMenu(); break;
    case 6: DoExport(); break;
    case 7: DoGhidraDecompile(); break;
    case 8: {
        std::wstring name = smv_session_name(item);
        if (name.empty() || !CopyTextToClipboard(name)) {
            MessageBoxW(g_main, L"无法复制文件名到剪贴板。", L"SMV",
                        MB_OK | MB_ICONWARNING);
        }
        break;
    }
    case 9: DoDestroySelected(); break;
    default: break;
    }
}

static void PaintBaselineStatusIcon(ID2D1RenderTarget* rt, float cx, float cy,
                                    float radius, SmvBaselineSeverity severity)
{
    uint32_t color = BaselineSeverityColor(severity);
    FillRound(rt, D2D1::RectF(cx - radius, cy - radius, cx + radius, cy + radius),
              radius, color, 1.0f);
    float stroke = radius * 0.20f;
    if (stroke < P(1.5f)) {
        stroke = P(1.5f);
    }
    const uint32_t white = 0xFFFFFF;
    if (severity == SMV_BL_PASS) {
        DrawLine(rt, cx - radius * 0.42f, cy + radius * 0.02f,
                 cx - radius * 0.12f, cy + radius * 0.34f, white, 1.0f, stroke);
        DrawLine(rt, cx - radius * 0.12f, cy + radius * 0.34f,
                 cx + radius * 0.46f, cy - radius * 0.30f, white, 1.0f, stroke);
    } else if (severity == SMV_BL_FAIL) {
        DrawLine(rt, cx - radius * 0.34f, cy - radius * 0.34f,
                 cx + radius * 0.34f, cy + radius * 0.34f, white, 1.0f, stroke);
        DrawLine(rt, cx + radius * 0.34f, cy - radius * 0.34f,
                 cx - radius * 0.34f, cy + radius * 0.34f, white, 1.0f, stroke);
    } else if (severity == SMV_BL_WARN) {
        DrawLine(rt, cx, cy - radius * 0.44f, cx, cy + radius * 0.10f,
                 white, 1.0f, stroke);
        FillRound(rt, D2D1::RectF(cx - radius * 0.11f, cy + radius * 0.28f,
                                  cx + radius * 0.11f, cy + radius * 0.50f),
                  radius * 0.11f, white, 1.0f);
    } else {
        DrawLine(rt, cx, cy - radius * 0.10f, cx, cy + radius * 0.42f,
                 white, 1.0f, stroke);
        FillRound(rt, D2D1::RectF(cx - radius * 0.11f, cy - radius * 0.44f,
                                  cx + radius * 0.11f, cy - radius * 0.22f),
                  radius * 0.11f, white, 1.0f);
    }
}

static uint32_t BaselineLinkColor(int hit)
{
    return g_hover == hit ? 0x004E9A : kPageBlue;
}

static void PaintBaselineHeaderLinks(ID2D1RenderTarget* rt, const Layout& L)
{
    if (g_baseline_page != BASELINE_PAGE_TIMING) {
        Text(rt, L"检测时机", g_gfx.item.Get(),
             BaselineTimingHeaderRect(L), BaselineLinkColor(HIT_BASELINE_TIMING));
    }
    Text(rt, L"立即检测", g_gfx.item.Get(),
         BaselineRescanRect(L), BaselineLinkColor(HIT_BASELINE_REFRESH));
    if (g_baseline_page != BASELINE_PAGE_SUMMARY) {
        Text(rt, L"‹ 返回", g_gfx.item.Get(), BaselineBackRect(L),
             BaselineLinkColor(HIT_BASELINE_BACK));
    }
}

static void PaintBaselineLightScrollbar(ID2D1RenderTarget* rt, const Layout& L)
{
    if (g_baseline_content_h <= g_baseline_viewport_h) {
        return;
    }
    D2D1_RECT_F content = BaselineContentRect(L);
    float x = L.baseline.right - P(14);
    float thumb_h = (g_baseline_viewport_h / g_baseline_content_h) *
                    g_baseline_viewport_h;
    if (thumb_h < P(32)) {
        thumb_h = P(32);
    }
    float max_scroll = g_baseline_content_h - g_baseline_viewport_h;
    float thumb_y = content.top + (g_baseline_viewport_h - thumb_h) *
                    (max_scroll > 0.0f
                         ? (g_baseline_scroll / max_scroll)
                         : 0.0f);
    FillRound(rt, D2D1::RectF(x, content.top, x + P(4), content.bottom),
              P(2), kPageScrollTrack, 1.0f);
    FillRound(rt, D2D1::RectF(x, thumb_y, x + P(4), thumb_y + thumb_h),
              P(2), kPageScrollThumb, 1.0f);
}

static std::wstring BaselineCountLine(const SmvBaselineReport& report,
                                      const wchar_t* prefix)
{
    wchar_t head[128];
    swprintf_s(head, sizeof(head) / sizeof(head[0]),
               L"%s：%d 项不合格 / %d 项警告 / %d 项通过",
               prefix, report.failures, report.warnings, report.passes);
    std::wstring line = head;
    int info = BaselineInfoCount(report);
    if (info > 0) {
        wchar_t more[48];
        swprintf_s(more, sizeof(more) / sizeof(more[0]), L" / %d 项提示", info);
        line += more;
    }
    if (!report.time_text.empty()) {
        line += L" · " + report.time_text;
    }
    return line;
}

static void PaintBaselineSummary(ID2D1RenderTarget* rt, const Layout& L)
{
    D2D1_RECT_F page = L.baseline;
    bool has_current = g_baseline_have_current;
    int failures = has_current ? g_baseline_current.failures : 0;
    int warnings = has_current ? g_baseline_current.warnings : 0;
    int info = has_current ? BaselineInfoCount(g_baseline_current) : 0;
    SmvBaselineSeverity status = SMV_BL_INFO;
    if (has_current) {
        if (failures > 0) {
            status = SMV_BL_FAIL;
        } else if (warnings > 0) {
            status = SMV_BL_WARN;
        } else if (info > 0) {
            status = SMV_BL_INFO;
        } else {
            status = SMV_BL_PASS;
        }
    }
    PaintBaselineStatusIcon(rt, page.left + P(64), page.top + P(80), P(28), status);
    Text(rt, L"安全基线", g_gfx.brand.Get(),
         D2D1::RectF(page.left + P(108), page.top + P(38),
                     page.right - P(282), page.top + P(80)), kPageText);

    std::wstring subtitle;
    if (!has_current) {
        subtitle = L"本次检测尚未运行。";
    } else if (failures > 0) {
        subtitle = L"检测到需要处理的安全问题。";
    } else if (warnings > 0) {
        subtitle = L"检测到需要关注的安全项目。";
    } else if (info > 0) {
        subtitle = L"部分检查项目需要确认。";
    } else {
        subtitle = L"无需执行任何操作。";
    }
    Text(rt, subtitle.c_str(), g_gfx.tag.Get(),
         D2D1::RectF(page.left + P(110), page.top + P(86),
                     page.right - P(48), page.top + P(112)), kPageMuted);
    if (has_current) {
        std::wstring counts = BaselineCountLine(g_baseline_current, L"本次检测");
        Text(rt, counts.c_str(), g_gfx.small_fmt.Get(),
             D2D1::RectF(page.left + P(110), page.top + P(116),
                         page.right - P(48), page.top + P(138)), kPageMuted);
    }
    if (BaselineDetailsReport()) {
        Text(rt, L"查看详情", g_gfx.item.Get(), BaselineSummaryDetailsRect(L),
             BaselineLinkColor(HIT_BASELINE_DETAILS));
    }
    DrawLine(rt, page.left + P(36), page.top + P(196),
             page.right - P(36), page.top + P(196), kPageDivider, 1.0f, P(1.0f));
    SmvBaselineSeverity prev_status = SMV_BL_INFO;
    if (g_baseline_have_previous) {
        if (g_baseline_previous.failures > 0) {
            prev_status = SMV_BL_FAIL;
        } else if (g_baseline_previous.warnings > 0) {
            prev_status = SMV_BL_WARN;
        } else if (BaselineInfoCount(g_baseline_previous) > 0) {
            prev_status = SMV_BL_INFO;
        } else {
            prev_status = SMV_BL_PASS;
        }
    }
    PaintBaselineStatusIcon(rt, page.left + P(50), page.top + P(232), P(9),
                            prev_status);
    Text(rt, L"上次检测", g_gfx.head.Get(),
         D2D1::RectF(page.left + P(72), page.top + P(203),
                     page.right - P(40), page.top + P(224)), kPageText);
    if (g_baseline_have_previous) {
        std::wstring prev = BaselineCountLine(g_baseline_previous, L"上次检测");
        prev.erase(0, 5); /* remove "上次检测：" */
        Text(rt, prev.c_str(), g_gfx.tag.Get(),
             D2D1::RectF(page.left + P(72), page.top + P(224),
                         page.right - P(40), page.top + P(250)), kPageMuted);
    } else {
        Text(rt, L"暂无记录", g_gfx.tag.Get(),
             D2D1::RectF(page.left + P(72), page.top + P(224),
                         page.right - P(40), page.top + P(250)), kPageMuted);
    }
    if (!g_baseline_save_error.empty()) {
        Text(rt, L"本次检测记录未能写入磁盘。", g_gfx.note.Get(),
             D2D1::RectF(page.left + P(72), page.top + P(256),
                         page.right - P(40), page.top + P(276)), kPageAmber);
    }
}

static void PaintBaselineDetails(ID2D1RenderTarget* rt, const Layout& L)
{
    D2D1_RECT_F page = L.baseline;
    D2D1_RECT_F content = BaselineContentRect(L);
    const SmvBaselineReport* report = BaselineDetailsReport();
    bool showing_previous = report && !g_baseline_have_current;
    Text(rt, L"安全核心功能", g_gfx.brand.Get(),
         D2D1::RectF(page.left + P(36), page.top + P(44),
                     page.right - P(260), page.top + P(82)), kPageText);
    std::wstring subtitle;
    if (!report) {
        subtitle = L"尚未运行本次安全检测。";
    } else if (showing_previous) {
        subtitle = L"显示上次检测结果；本次尚未运行检测。";
    } else if (report->failures > 0) {
        subtitle = L"检测到需要处理的安全问题。";
    } else if (report->warnings > 0) {
        subtitle = L"检测到需要关注的安全项目。";
    } else if (BaselineInfoCount(*report) > 0) {
        subtitle = L"部分检查项目需要确认。";
    } else {
        subtitle = L"当前会话已启用所有可检查的安全功能。";
    }
    Text(rt, subtitle.c_str(), g_gfx.tag.Get(),
         D2D1::RectF(page.left + P(38), page.top + P(86),
                     page.right - P(40), page.top + P(112)), kPageMuted);
    if (!report) {
        Text(rt, L"尚未运行安全基线检测。", g_gfx.empty.Get(), content,
             kPageMuted);
        return;
    }
    std::vector<BaselineLine> lines = BuildBaselineDetailLines(*report);
    rt->PushAxisAlignedClip(content, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    float offset = content.top - g_baseline_scroll;
    for (const BaselineLine& line : lines) {
        float height = BaselineLineHeight(line.kind);
        if (offset + height > content.top && offset < content.bottom) {
            D2D1_RECT_F row = D2D1::RectF(content.left, offset, content.right,
                                          offset + height);
            if (line.kind == 0) {
                Text(rt, line.label.c_str(), g_gfx.base_section.Get(),
                     D2D1::RectF(row.left + P(10), row.top + P(7),
                                 row.right - P(12), row.top + P(36)), kPageText);
                DrawLine(rt, row.left + P(10), row.top + height,
                         row.right - P(16), row.top + height, kPageDivider,
                         1.0f, P(1.0f));
            } else if (line.kind == 1) {
                if (line.id == L"tpm" && g_hover == HIT_BASELINE_TPM_ROW) {
                    FillRound(rt, D2D1::RectF(row.left, row.top + P(2),
                                              row.right - P(16), row.bottom - P(2)),
                              P(8), kPageBgAlt, 1.0f);
                }
                Text(rt, line.label.c_str(), g_gfx.item.Get(),
                     D2D1::RectF(row.left + P(10), row.top,
                                 row.right - P(24), row.bottom), kPageText);
                float status_x = content.left +
                    (content.right - content.left) * 0.56f;
                float cy = (row.top + row.bottom) * 0.5f;
                PaintBaselineStatusIcon(rt, status_x, cy, P(9), line.severity);
                uint32_t status_color =
                    line.severity == SMV_BL_PASS
                        ? kPageMuted
                        : BaselineSeverityColor(line.severity);
                Text(rt, line.value.c_str(), g_gfx.item.Get(),
                     D2D1::RectF(status_x + P(22), row.top,
                                 row.right - P(28), row.bottom), status_color);
                if (line.id == L"tpm") {
                    Text(rt, L"›", g_gfx.item.Get(),
                         D2D1::RectF(row.right - P(22), row.top,
                                     row.right - P(4), row.bottom), kPageMuted);
                }
                DrawLine(rt, row.left + P(10), row.bottom,
                         row.right - P(16), row.bottom, kPageDivider,
                         0.7f, P(1.0f));
            }
        }
        offset += height;
    }
    rt->PopAxisAlignedClip();
    PaintBaselineLightScrollbar(rt, L);
}

static void PaintBaselineTpm(ID2D1RenderTarget* rt, const Layout& L)
{
    D2D1_RECT_F page = L.baseline;
    D2D1_RECT_F content = BaselineContentRect(L);
    Text(rt, L"受信任的平台模块详细信息", g_gfx.brand.Get(),
         D2D1::RectF(page.left + P(36), page.top + P(44),
                     page.right - P(260), page.top + P(82)), kPageText);
    Text(rt, L"有关系统中受信任的平台模块 (TPM) 的信息。", g_gfx.tag.Get(),
         D2D1::RectF(page.left + P(38), page.top + P(86),
                     page.right - P(40), page.top + P(112)), kPageMuted);
    std::vector<BaselineLine> lines = BuildBaselineTpmLines();
    rt->PushAxisAlignedClip(content, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    float offset = content.top - g_baseline_scroll;
    for (const BaselineLine& line : lines) {
        float height = BaselineLineHeight(line.kind);
        if (offset + height > content.top && offset < content.bottom) {
            D2D1_RECT_F row = D2D1::RectF(content.left, offset, content.right,
                                          offset + height);
            if (line.kind == 0) {
                Text(rt, line.label.c_str(), g_gfx.base_section.Get(),
                     D2D1::RectF(row.left + P(10), row.top + P(7),
                                 row.right - P(12), row.top + P(36)), kPageText);
                DrawLine(rt, row.left + P(10), row.top + height,
                         row.right - P(16), row.top + height, kPageDivider,
                         1.0f, P(1.0f));
            } else if (line.kind == 2) {
                Text(rt, line.label.c_str(), g_gfx.item.Get(),
                     D2D1::RectF(row.left + P(10), row.top,
                                 row.left + P(250), row.bottom), kPageText);
                Text(rt, line.value.c_str(), g_gfx.item.Get(),
                     D2D1::RectF(row.left + P(260), row.top,
                                 row.right - P(10), row.bottom), kPageText);
            } else {
                Text(rt, line.value.c_str(), g_gfx.tag.Get(),
                     D2D1::RectF(row.left + P(10), row.top,
                                 row.right - P(10), row.bottom), kPageMuted);
            }
        }
        offset += height;
    }
    rt->PopAxisAlignedClip();
    PaintBaselineLightScrollbar(rt, L);
}

static void PaintBaselineTiming(ID2D1RenderTarget* rt, const Layout& L)
{
    D2D1_RECT_F page = L.baseline;
    Text(rt, L"检测时机", g_gfx.brand.Get(),
         D2D1::RectF(page.left + P(36), page.top + P(44),
                     page.right - P(260), page.top + P(82)), kPageText);
    Text(rt, L"选择 SMV 何时自动运行安全基线检测。", g_gfx.tag.Get(),
         D2D1::RectF(page.left + P(38), page.top + P(86),
                     page.right - P(40), page.top + P(112)), kPageMuted);
    bool states[3] = {g_baseline_auto_startup, g_baseline_auto_import,
                      g_baseline_auto_periodic};
    const wchar_t* titles[3] = {L"启动时", L"导入文件时", L"每 60 秒"};
    const wchar_t* notes[3] = {
        L"应用启动后自动执行一次安全基线检测",
        L"每次导入文件完成后自动执行安全基线检测",
        L"在后台每 60 秒自动执行安全基线检测"
    };
    for (int i = 0; i < 3; i++) {
        D2D1_RECT_F row = BaselineTimingRowRect(L, i);
        Text(rt, titles[i], g_gfx.item.Get(),
             D2D1::RectF(row.left + P(10), row.top + P(5),
                         row.right - P(130), row.top + P(31)), kPageText);
        Text(rt, notes[i], g_gfx.small_fmt.Get(),
             D2D1::RectF(row.left + P(10), row.top + P(30),
                         row.right - P(130), row.top + P(52)), kPageMuted);
        D2D1_RECT_F sw = BaselineTimingSwitchRect(L, i);
        FillRound(rt, sw, P(14), states[i] ? kPageBlue : 0xC8C8C8, 1.0f);
        float knob_r = P(10);
        float knob_cx = states[i] ? sw.right - P(14) : sw.left + P(14);
        float knob_cy = (sw.top + sw.bottom) * 0.5f;
        FillRound(rt, D2D1::RectF(knob_cx - knob_r, knob_cy - knob_r,
                                  knob_cx + knob_r, knob_cy + knob_r),
                  knob_r, 0xFFFFFF, 1.0f);
        Text(rt, states[i] ? L"已开启" : L"已关闭", g_gfx.small_fmt.Get(),
             D2D1::RectF(sw.left - P(60), row.top,
                         sw.left - P(8), row.bottom), kPageMuted);
        DrawLine(rt, row.left + P(10), row.bottom,
                 row.right - P(16), row.bottom, kPageDivider, 0.7f, P(1.0f));
    }
    Text(rt, L"关闭自动检测后，仍可随时点击右上角“立即检测”。",
         g_gfx.tag.Get(),
         D2D1::RectF(BaselineContentRect(L).left + P(10),
                     BaselineTimingRowRect(L, 2).bottom + P(14),
                     page.right - P(40),
                     BaselineTimingRowRect(L, 2).bottom + P(40)), kPageMuted);
}

static void PaintBaselinePage(ID2D1RenderTarget* rt, const Layout& L)
{
    FillRound(rt, L.baseline, P(16), kPageBg);
    StrokeRound(rt, L.baseline, P(16), kPageBorder, 1.0f, P(1.0f));
    PaintBaselineHeaderLinks(rt, L);
    if (g_baseline_page != BASELINE_PAGE_SUMMARY) {
        DrawLine(rt, L.baseline.left + P(36), L.baseline.top + P(118),
                 L.baseline.right - P(36), L.baseline.top + P(118),
                 kPageDivider, 1.0f, P(1.0f));
    }
    switch (g_baseline_page) {
    case BASELINE_PAGE_DETAILS:
        PaintBaselineDetails(rt, L);
        break;
    case BASELINE_PAGE_TPM:
        PaintBaselineTpm(rt, L);
        break;
    case BASELINE_PAGE_TIMING:
        PaintBaselineTiming(rt, L);
        break;
    default:
        PaintBaselineSummary(rt, L);
        break;
    }
}

/* ------------------------------------------------------------------------- */
/* Main window paint                                                         */
/* ------------------------------------------------------------------------- */

static void DrawBackground(ID2D1RenderTarget* rt, float W, float H)
{
    D2D1_GRADIENT_STOP stops[2]{};
    ComPtr<ID2D1GradientStopCollection> gsc;
    ComPtr<ID2D1LinearGradientBrush> brush;

    stops[0].position = 0.0f;
    stops[0].color = Col(0x0A0E15);
    stops[1].position = 1.0f;
    stops[1].color = Col(0x111B2A);
    if (SUCCEEDED(rt->CreateGradientStopCollection(stops, 2, D2D1_GAMMA_2_2,
                                                   D2D1_EXTEND_MODE_CLAMP,
                                                   gsc.GetAddressOf())) &&
        SUCCEEDED(rt->CreateLinearGradientBrush(
            D2D1::LinearGradientBrushProperties(D2D1::Point2F(0.0f, 0.0f),
                                                D2D1::Point2F(W, H)),
            D2D1::BrushProperties(), gsc.Get(), brush.GetAddressOf()))) {
        rt->FillRectangle(D2D1::RectF(0.0f, 0.0f, W, H), brush.Get());
    }
}

static void PaintMain(HWND hwnd)
{
    if (!EnsureTarget(hwnd, g_gfx.main_rt)) {
        return;
    }
    ID2D1HwndRenderTarget* rt = g_gfx.main_rt.Get();
    Layout L = MakeLayout(hwnd);
    float content_h = static_cast<float>(g_items.size()) * L.row_h;
    float view_h = L.viewport.bottom - L.viewport.top;
    wchar_t buf[64];

    rt->BeginDraw();
    DrawBackground(rt, L.W, L.H);

    LockBadge(rt, P(28), P(22), P(40));
    Text(rt, L"SMV", g_gfx.brand.Get(),
         D2D1::RectF(P(80), P(14), L.W - P(200), P(54)), kText);
    if (g_allow_unlocked) {
        Text(rt, L"降级模式：允许内存分页，数据可能进入页文件", g_gfx.tag.Get(),
             D2D1::RectF(P(81), P(54), L.W - P(200), P(78)), kDanger);
    } else {
        Text(rt, L"会话内安全中转 · 多选/拖拽导入 · 查看后保留", g_gfx.tag.Get(),
             D2D1::RectF(P(81), P(54), L.W - P(200), P(78)), kMuted);
    }
    DrawButton(rt, L.import, L"＋ 导入文件", 0, g_hover == HIT_IMPORT, !g_ghidra_busy);
    {
        int security_kind = (g_baseline_have_current &&
                             g_baseline_current.failures > 0) ? 1 : 2;
        const wchar_t* security_label = g_show_baseline ? L"返回会话" : L"安全自检";
        DrawButton(rt, L.security, security_label, security_kind,
                   g_hover == HIT_SECURITY, !g_ghidra_busy);
    }
    DrawLine(rt, P(28), P(100), L.W - P(28), P(100), 0x1D2737, 1.0f, P(1.0f));

    if (g_show_baseline) {
        FillRound(rt, D2D1::RectF(L.baseline.left, L.baseline.top + P(5),
                                  L.baseline.right, L.baseline.bottom + P(9)),
                  P(20), 0x000000, 0.35f);
        BaselineRefreshMetrics(hwnd);
        PaintBaselinePage(rt, L);
    } else {
        FillRound(rt, D2D1::RectF(L.list.left, L.list.top + P(5),
                                  L.list.right, L.list.bottom + P(9)),
                  P(20), 0x000000, 0.35f);
        FillRound(rt, L.list, P(16), kCard);
        StrokeRound(rt, L.list, P(16), kBorder, 1.0f, P(1.0f));
    Text(rt, L"会话项目", g_gfx.head.Get(),
         D2D1::RectF(L.list.left + P(22), L.list.top + P(14),
                     L.list.right - P(120), L.list.top + P(38)), kMuted);
    swprintf_s(buf, sizeof(buf) / sizeof(buf[0]), L"%llu 项",
               static_cast<unsigned long long>(g_items.size()));
    Text(rt, buf, g_gfx.head_r.Get(),
         D2D1::RectF(L.list.right - P(110), L.list.top + P(14),
                     L.list.right - P(22), L.list.top + P(38)), kSoft);
    Text(rt, L"名称", g_gfx.small_fmt.Get(),
         D2D1::RectF(L.list.left + P(48), L.list.top + P(44),
                     L.list.right - P(430), L.list.top + P(64)), kSoft);
    Text(rt, L"类型", g_gfx.small_fmt.Get(),
         D2D1::RectF(L.list.right - P(410), L.list.top + P(44),
                     L.list.right - P(200), L.list.top + P(64)), kSoft);
    Text(rt, L"大小", g_gfx.small_r_fmt.Get(),
         D2D1::RectF(L.list.right - P(160), L.list.top + P(44),
                     L.list.right - P(22), L.list.top + P(64)), kSoft);
    DrawLine(rt, L.list.left + P(22), L.list.top + P(70),
             L.list.right - P(22), L.list.top + P(70), 0x1C2636, 1.0f, P(1.0f));

    if (g_items.empty()) {
        float cx = (L.list.left + L.list.right) * 0.5f;
        float cy = (L.viewport.top + L.viewport.bottom) * 0.5f;
        float badge = P(64);
        LockBadge(rt, cx - badge * 0.5f, cy - P(96), badge);
        Text(rt, L"会话为空", g_gfx.empty.Get(),
             D2D1::RectF(L.list.left + P(20), cy - P(18),
                         L.list.right - P(20), cy + P(16)), kText);
        Text(rt, L"点击右上角“导入文件”（可多选），或把文件拖到窗口。\n数据仅在本进程内存，退出即销毁。",
             g_gfx.hint.Get(),
             D2D1::RectF(L.list.left + P(40), cy + P(26),
                         L.list.right - P(40), cy + P(86)), kMuted);
    } else {
        rt->PushAxisAlignedClip(L.viewport, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        for (size_t i = 0; i < g_items.size(); i++) {
            float y = L.viewport.top + static_cast<float>(i) * L.row_h - g_scroll;
            float row_top = y + P(3);
            float row_bottom = y + L.row_h - P(3);
            if (row_bottom <= L.viewport.top || row_top >= L.viewport.bottom) {
                continue;
            }
            D2D1_RECT_F row = D2D1::RectF(L.list.left + P(10), row_top,
                                          L.list.right - P(10), row_bottom);
            if (static_cast<int>(i) == g_sel) {
                FillRound(rt, row, P(12), kAccent, 0.15f);
                StrokeRound(rt, row, P(12), kAccent, 0.38f, P(1.0f));
            } else if (g_hover == HIT_ROW && g_hover_row == static_cast<int>(i)) {
                FillRound(rt, row, P(12), 0xFFFFFF, 0.045f);
            }
            FileIcon(rt, row.left + P(14),
                     (row.top + row.bottom) * 0.5f - P(12), P(24));
            {
                const wchar_t* type_name = smv_session_type(g_items[i]);
                uint32_t type_color = TypeColor(type_name);
                float row_mid = (row.top + row.bottom) * 0.5f;
                D2D1_RECT_F badge = D2D1::RectF(row.right - P(400), row_mid - P(14),
                                                row.right - P(214), row_mid + P(14));
                FillRound(rt, badge, P(8), type_color, 0.12f);
                StrokeRound(rt, badge, P(8), type_color, 0.32f, P(1.0f));
                Text(rt, type_name, g_gfx.check.Get(),
                     D2D1::RectF(badge.left + P(10), badge.top,
                                 badge.right - P(6), badge.bottom), type_color);
            }
            Text(rt, smv_session_name(g_items[i]), g_gfx.item.Get(),
                 D2D1::RectF(row.left + P(50), row.top,
                             row.right - P(430), row.bottom),
                 static_cast<int>(i) == g_sel ? kText : 0xD2DCEA);
            swprintf_s(buf, sizeof(buf) / sizeof(buf[0]), L"%llu 字节",
                       static_cast<unsigned long long>(smv_session_size(g_items[i])));
            Text(rt, buf, g_gfx.meta_r.Get(),
                 D2D1::RectF(row.right - P(160), row.top,
                             row.right - P(16), row.bottom), kMuted);
        }
        rt->PopAxisAlignedClip();

        if (content_h > view_h) {
            float tx = L.list.right - P(13);
            float thumb_h = (view_h / content_h) * view_h;
            float max_scroll = content_h - view_h;
            float thumb_y;
            if (thumb_h < P(32)) {
                thumb_h = P(32);
            }
            thumb_y = L.viewport.top + (view_h - thumb_h) *
                      (max_scroll > 0.0f ? (g_scroll / max_scroll) : 0.0f);
            FillRound(rt, D2D1::RectF(tx, L.viewport.top, tx + P(4),
                                      L.viewport.top + view_h),
                      P(2), kTrack, 0.9f);
            FillRound(rt, D2D1::RectF(tx, thumb_y, tx + P(4), thumb_y + thumb_h),
                      P(2), kAccent, 0.8f);
        }
    }
    }

    if (!g_show_baseline) {
        {
            bool item_enabled = g_sel >= 0 && !g_ghidra_busy;
            DrawButton(rt, L.hash, L"SHA-256", 2, g_hover == HIT_HASH, item_enabled);
            DrawButton(rt, L.pack, L"打包", 2, g_hover == HIT_PACK, item_enabled);
            DrawButton(rt, L.report, L"上报", 2, g_hover == HIT_REPORT, item_enabled);
            DrawButton(rt, L.export_btn, L"导出", 2, g_hover == HIT_EXPORT, item_enabled);
            DrawButton(rt, L.decompile, g_ghidra_busy ? L"分析中…" : L"反编译", 2,
                       g_hover == HIT_DECOMPILE, item_enabled);
        }
        DrawButton(rt, L.read, L"查看", 0,
                   g_hover == HIT_READ, g_sel >= 0 && !g_ghidra_busy);
        DrawButton(rt, L.destroy, L"销毁选中", 1, g_hover == HIT_DESTROY,
                   g_sel >= 0 && !g_ghidra_busy);
        DrawButton(rt, L.destroy_all, L"销毁全部", 2,
                   g_hover == HIT_DESTROYALL, !g_items.empty() && !g_ghidra_busy);
    }
    {
        std::wstring status = BuildStatusText();
        g_last_status = status;
        Text(rt, status.c_str(), g_gfx.note.Get(),
             D2D1::RectF(P(28), L.H - P(30), L.W - P(28), L.H - P(9)), kSoft);
    }
    if (rt->EndDraw() == D2DERR_RECREATE_TARGET) {
        g_gfx.main_rt.Reset();
        InvalidateRect(hwnd, nullptr, FALSE);
    }
}

/* ------------------------------------------------------------------------- */
/* Main window                                                               */
/* ------------------------------------------------------------------------- */

static void SelectIndex(int index)
{
    if (g_items.empty()) {
        g_sel = -1;
    } else {
        if (index < 0) {
            index = 0;
        }
        if (static_cast<size_t>(index) >= g_items.size()) {
            index = static_cast<int>(g_items.size()) - 1;
        }
        g_sel = index;
        EnsureVisible();
    }
    if (g_main) {
        InvalidateRect(g_main, nullptr, FALSE);
    }
}

static void SelectRelative(int delta)
{
    if (g_items.empty()) {
        return;
    }
    if (g_sel < 0) {
        g_sel = 0;
    } else {
        g_sel += delta;
    }
    if (g_sel < 0) {
        g_sel = 0;
    }
    if (static_cast<size_t>(g_sel) >= g_items.size()) {
        g_sel = static_cast<int>(g_items.size()) - 1;
    }
    EnsureVisible();
    InvalidateRect(g_main, nullptr, FALSE);
}

static LRESULT CALLBACK MainProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        BeginPaint(hwnd, &ps);
        PaintMain(hwnd);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        RECT rc{0, 0, static_cast<LONG>(P(900.0f)),
                static_cast<LONG>(P(620.0f))};
        DWORD style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_STYLE));
        DWORD ex_style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_EXSTYLE));
        AdjustWindowRectEx(&rc, style, FALSE, ex_style);
        mmi->ptMinTrackSize.x = rc.right - rc.left;
        mmi->ptMinTrackSize.y = rc.bottom - rc.top;
        return 0;
    }
    case WM_SIZE:
        ClampScroll();
        if (g_show_baseline) {
            BaselineRefreshMetrics(hwnd);
        }
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_MOUSEMOVE: {
        float x = static_cast<float>(GET_X_LPARAM(lp));
        float y = static_cast<float>(GET_Y_LPARAM(lp));
        int old_row = g_hover_row;
        int hit = HitTest(hwnd, x, y);
        if (hit != g_hover || (hit == HIT_ROW && g_hover_row != old_row)) {
            g_hover = hit;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        {
            TRACKMOUSEEVENT tme{};
            tme.cbSize = sizeof(tme);
            tme.dwFlags = TME_LEAVE;
            tme.hwndTrack = hwnd;
            TrackMouseEvent(&tme);
        }
        SetCursor(LoadCursorW(nullptr, hit != HIT_NONE ? IDC_HAND : IDC_ARROW));
        return 0;
    }
    case WM_MOUSELEAVE:
        if (g_hover != HIT_NONE) {
            g_hover = HIT_NONE;
            g_hover_row = -1;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_LBUTTONDOWN: {
        float x = static_cast<float>(GET_X_LPARAM(lp));
        float y = static_cast<float>(GET_Y_LPARAM(lp));
        int hit = HitTest(hwnd, x, y);
        SetFocus(hwnd);
        switch (hit) {
        case HIT_IMPORT:
            DoImport();
            break;
        case HIT_HASH:
            DoHash();
            break;
        case HIT_PACK:
            DoPackMenu();
            break;
        case HIT_REPORT:
            DoReportMenu();
            break;
        case HIT_EXPORT:
            DoExport();
            break;
        case HIT_DECOMPILE:
            DoGhidraDecompile();
            break;
        case HIT_SECURITY:
            if (g_show_baseline) {
                g_show_baseline = false;
                InvalidateRect(hwnd, nullptr, FALSE);
            } else {
                g_show_baseline = true;
                g_baseline_page = BASELINE_PAGE_SUMMARY;
                g_baseline_scroll = 0.0f;
                BaselineRefreshMetrics(hwnd);
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            break;
        case HIT_BASELINE_REFRESH:
            RequestBaselineCheck(BASELINE_TRIGGER_MANUAL);
            break;
        case HIT_BASELINE_BACK:
            g_baseline_page = (g_baseline_page == BASELINE_PAGE_TPM)
                                  ? BASELINE_PAGE_DETAILS
                                  : BASELINE_PAGE_SUMMARY;
            g_baseline_scroll = 0.0f;
            BaselineRefreshMetrics(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case HIT_BASELINE_DETAILS:
            g_baseline_page = BASELINE_PAGE_DETAILS;
            g_baseline_scroll = 0.0f;
            BaselineRefreshMetrics(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case HIT_BASELINE_TIMING:
            g_baseline_page = BASELINE_PAGE_TIMING;
            g_baseline_scroll = 0.0f;
            BaselineRefreshMetrics(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case HIT_BASELINE_TPM_ROW:
            if (!g_tpm_info_loaded) {
                (void)smv_baseline_get_tpm_info(g_tpm_info);
                g_tpm_info_loaded = true;
            }
            g_baseline_page = BASELINE_PAGE_TPM;
            g_baseline_scroll = 0.0f;
            BaselineRefreshMetrics(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case HIT_BASELINE_TOGGLE_STARTUP:
            g_baseline_auto_startup = !g_baseline_auto_startup;
            (void)smv_baseline_save_settings(g_baseline_auto_startup,
                                             g_baseline_auto_import,
                                             g_baseline_auto_periodic);
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case HIT_BASELINE_TOGGLE_IMPORT:
            g_baseline_auto_import = !g_baseline_auto_import;
            (void)smv_baseline_save_settings(g_baseline_auto_startup,
                                             g_baseline_auto_import,
                                             g_baseline_auto_periodic);
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case HIT_BASELINE_TOGGLE_PERIODIC:
            g_baseline_auto_periodic = !g_baseline_auto_periodic;
            (void)smv_baseline_save_settings(g_baseline_auto_startup,
                                             g_baseline_auto_import,
                                             g_baseline_auto_periodic);
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case HIT_READ:
            DoRead();
            break;
        case HIT_DESTROY:
            DoDestroySelected();
            break;
        case HIT_DESTROYALL:
            DoDestroyAll();
            break;
        case HIT_ROW:
            if (g_hover_row >= 0 && static_cast<size_t>(g_hover_row) < g_items.size()) {
                SelectIndex(g_hover_row);
            }
            break;
        default:
            break;
        }
        return 0;
    }
    case WM_LBUTTONDBLCLK: {
        float x = static_cast<float>(GET_X_LPARAM(lp));
        float y = static_cast<float>(GET_Y_LPARAM(lp));
        if (HitTest(hwnd, x, y) == HIT_ROW) {
            DoRead();
        }
        return 0;
    }
    case WM_MOUSEWHEEL: {
        int delta = GET_WHEEL_DELTA_WPARAM(wp);
        POINT pt{};
        pt.x = GET_X_LPARAM(lp);
        pt.y = GET_Y_LPARAM(lp);
        ScreenToClient(hwnd, &pt);
        Layout L = MakeLayout(hwnd);
        if (g_show_baseline) {
            if (PtIn(L.baseline, static_cast<float>(pt.x),
                     static_cast<float>(pt.y))) {
                ScrollBaselineBy(-static_cast<float>(delta) /
                                 static_cast<float>(WHEEL_DELTA) * P(72));
            }
            return 0;
        }
        if (pt.y >= L.viewport.top - static_cast<int>(P(20)) &&
            pt.y <= L.viewport.bottom + static_cast<int>(P(20))) {
            float content = static_cast<float>(g_items.size()) * L.row_h;
            float max_scroll = content - (L.viewport.bottom - L.viewport.top);
            if (max_scroll < 0.0f) {
                max_scroll = 0.0f;
            }
            g_scroll -= static_cast<float>(delta) / static_cast<float>(WHEEL_DELTA) * P(72);
            if (g_scroll < 0.0f) {
                g_scroll = 0.0f;
            }
            if (g_scroll > max_scroll) {
                g_scroll = max_scroll;
            }
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_CONTEXTMENU: {
        if (g_ghidra_busy || g_show_baseline) {
            return 0;
        }
        POINT screen_pt{};
        if (lp == -1) {
            if (g_sel < 0 || static_cast<size_t>(g_sel) >= g_items.size()) {
                return 0;
            }
            Layout L = MakeLayout(hwnd);
            screen_pt.x = static_cast<long>(
                L.list.left + P(80));
            screen_pt.y = static_cast<long>(
                L.viewport.top + static_cast<float>(g_sel) * L.row_h -
                g_scroll + L.row_h * 0.5f);
            ClientToScreen(hwnd, &screen_pt);
        } else {
            screen_pt.x = GET_X_LPARAM(lp);
            screen_pt.y = GET_Y_LPARAM(lp);
            POINT client_pt = screen_pt;
            ScreenToClient(hwnd, &client_pt);
            int hit = HitTest(hwnd, static_cast<float>(client_pt.x),
                              static_cast<float>(client_pt.y));
            if (hit != HIT_ROW || g_hover_row < 0) {
                return 0;
            }
            SetFocus(hwnd);
            SelectIndex(g_hover_row);
        }
        if (g_sel >= 0) {
            ShowItemContextMenu(screen_pt);
        }
        return 0;
    }
    case WM_KEYDOWN:
        if (g_show_baseline) {
            switch (wp) {
            case VK_UP:
                ScrollBaselineBy(-P(48));
                return 0;
            case VK_DOWN:
                ScrollBaselineBy(P(48));
                return 0;
            case VK_PRIOR:
                ScrollBaselineBy(-(g_baseline_viewport_h - P(40)));
                return 0;
            case VK_NEXT:
                ScrollBaselineBy(g_baseline_viewport_h - P(40));
                return 0;
            case VK_HOME:
                ScrollBaselineBy(-g_baseline_content_h);
                return 0;
            case VK_END:
                ScrollBaselineBy(g_baseline_content_h);
                return 0;
            case VK_ESCAPE:
                g_show_baseline = false;
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            default:
                break;
            }
        }
        switch (wp) {
        case VK_UP:
            SelectRelative(-1);
            return 0;
        case VK_DOWN:
            SelectRelative(1);
            return 0;
        case VK_PRIOR:
            SelectRelative(-8);
            return 0;
        case VK_NEXT:
            SelectRelative(8);
            return 0;
        case VK_RETURN:
            DoRead();
            return 0;
        case VK_DELETE:
            if (g_sel >= 0) {
                DoDestroySelected();
            }
            return 0;
        case VK_ESCAPE:
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
            return 0;
        default:
            break;
        }
        break;
    case WM_DROPFILES: {
        HDROP drop = reinterpret_cast<HDROP>(wp);
        UINT count = DragQueryFileW(drop, 0xFFFFFFFFu, nullptr, 0);
        std::vector<std::wstring> paths;
        if (count == 0 || count == 0xFFFFFFFFu) {
            DragFinish(drop);
            return 0;
        }
        for (UINT i = 0; i < count; i++) {
            UINT len = DragQueryFileW(drop, i, nullptr, 0);
            std::wstring path;
            if (len == 0) {
                continue;
            }
            path.resize(static_cast<size_t>(len) + 1, L'\0');
            if (DragQueryFileW(drop, i, &path[0], len + 1) == 0) {
                continue;
            }
            path.resize(len);
            paths.push_back(std::move(path));
        }
        DragFinish(drop);
        if (!paths.empty()) {
            ImportPaths(paths);
        }
        return 0;
    }
    case WM_TIMER:
        if (wp == SMV_STATUS_TIMER_ID) {
            RefreshStatus();
            return 0;
        }
        if (wp == SMV_BASELINE_TIMER_ID) {
            if (!g_ghidra_busy && !g_view_hwnd) {
                RequestBaselineCheck(BASELINE_TRIGGER_PERIODIC);
            }
            return 0;
        }
        break;
    case WM_SMV_GHIDRA_DONE:
        CompleteGhidraJob(reinterpret_cast<GhidraJobResult*>(lp));
        return 0;
    case WM_SMV_BASELINE_RUN: {
        int trigger = g_baseline_request_trigger;
        g_baseline_request_pending = false;
        g_baseline_request_trigger = BASELINE_TRIGGER_NONE;
        if (!g_ghidra_busy && !g_view_hwnd) {
            RunBaselineCheck(trigger);
        }
        return 0;
    }
    case WM_CLOSE:
        if (g_ghidra_busy) {
            MessageBoxW(hwnd, L"Ghidra 正在分析中，请等待完成后再退出。",
                        L"SMV", MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        if (!g_items.empty()) {
            if (MessageBoxW(hwnd, L"退出将销毁当前会话的全部项目，且不可恢复。继续？",
                            L"SMV", MB_YESNO | MB_ICONWARNING) != IDYES) {
                return 0;
            }
        }
        DestroyAll();
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, SMV_STATUS_TIMER_ID);
        KillTimer(hwnd, SMV_BASELINE_TIMER_ID);
        DestroyAll();
        g_gfx.main_rt.Reset();
        g_main = nullptr;
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* ------------------------------------------------------------------------- */
/* Entry points                                                              */
/* ------------------------------------------------------------------------- */

static int SelfTest(const wchar_t* path, bool allow_unlocked)
{
    char err[1024] = {0};
    wchar_t* view = nullptr;
    wchar_t* view2 = nullptr;
    size_t view_len = 0;
    size_t view2_len = 0;

    SMV_SESSION_ITEM* item = smv_session_open(path, allow_unlocked ? 1 : 0,
                                              err, sizeof(err));
    if (!item) {
        return 1;
    }
    if (!smv_session_detail(item) || smv_session_detail(item)[0] == 0) {
        smv_session_close(item);
        return 4;
    }
    if (!smv_session_build_view(item, &view, &view_len, err, sizeof(err)) ||
        !view || view_len == 0) {
        smv_session_free_view(view, view_len);
        smv_session_close(item);
        return 2;
    }
    /*
     * A view decrypts in place and re-encrypts with a fresh nonce.  Build a
     * second view to verify that the re-encrypted object still authenticates
     * and produces an identical preview.
     */
    if (!smv_session_build_view(item, &view2, &view2_len, err, sizeof(err)) ||
        !view2 || view2_len != view_len ||
        memcmp(view, view2, view_len * sizeof(wchar_t)) != 0) {
        smv_session_free_view(view, view_len);
        smv_session_free_view(view2, view2_len);
        smv_session_close(item);
        return 3;
    }
    smv_session_free_view(view, view_len);
    smv_session_free_view(view2, view2_len);
    smv_session_close(item);
    return 0;
}

static int GrantLockPagesHelper(const wchar_t* sid)
{
    char err[1024] = {0};
    wchar_t own_sid[256] = {0};
    const wchar_t* target = sid;

    if (!target || !target[0]) {
        if (!smv_session_get_user_sid(own_sid, sizeof(own_sid) / sizeof(own_sid[0]),
                                      err, sizeof(err))) {
            std::wstring message = L"无法读取当前用户 SID：\n";
            message += Utf8ToWide(err[0] ? err : "unknown error");
            MessageBoxW(nullptr, message.c_str(), L"SMV", MB_OK | MB_ICONERROR);
            return 1;
        }
        target = own_sid;
    }
    if (!smv_session_grant_lock_pages(target, err, sizeof(err))) {
        std::wstring message = L"写入“锁定内存页”权限失败：\n";
        message += Utf8ToWide(err[0] ? err : "unknown error");
        message += L"\n\n请确认该授权进程是以管理员身份（UAC）启动的。";
        MessageBoxW(nullptr, message.c_str(), L"SMV", MB_OK | MB_ICONERROR);
        return 1;
    }
    {
        std::wstring message = L"“锁定内存页”权限已写入账户：\n";
        message += target;
        message += L"\n\n请注销 Windows 并重新登录（或重启）。\n重新登录后，严格内存锁定模式即可生效。";
        MessageBoxW(nullptr, message.c_str(), L"SMV", MB_OK | MB_ICONINFORMATION);
    }
    return 0;
}

static int StartupLockPagesFlow()
{
    char err[1024] = {0};
    wchar_t sid[256] = {0};
    std::vector<wchar_t> exe(32768, L'\0');
    std::wstring params;
    SHELLEXECUTEINFOW sei{};
    DWORD exe_len;
    DWORD child_rc = 1;

    if (g_allow_unlocked) {
        return -1;
    }
    if (smv_session_lock_pages_ready()) {
        return -1;
    }

    {
        const wchar_t* prompt =
            L"当前登录会话没有“锁定内存页”权限（SeLockMemoryPrivilege）。\n\n"
            L"导入较大的文件时，严格模式可能因 Win32 1453 失败。\n\n"
            L"是否现在以管理员身份为当前用户写入该权限？\n"
            L"这会触发 Windows UAC 确认；授权后必须注销并重新登录才会生效。\n\n"
            L"选择“否”将继续启动，不修改任何权限。";
        if (MessageBoxW(nullptr, prompt, L"SMV",
                        MB_YESNO | MB_ICONINFORMATION | MB_DEFBUTTON2) != IDYES) {
            return -1;
        }
    }

    if (!smv_session_get_user_sid(sid, sizeof(sid) / sizeof(sid[0]),
                                  err, sizeof(err))) {
        ShowError(nullptr, err[0] ? err : "cannot read the current user SID");
        return -1;
    }

    exe_len = GetModuleFileNameW(nullptr, exe.data(), static_cast<DWORD>(exe.size()));
    if (exe_len == 0 || exe_len >= static_cast<DWORD>(exe.size())) {
        MessageBoxW(nullptr, L"无法定位当前 SMV 可执行文件。", L"SMV",
                    MB_OK | MB_ICONERROR);
        return -1;
    }
    params = L"--grant-lock-pages ";
    params += sid;

    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = exe.data();
    sei.lpParameters = params.c_str();
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) {
        DWORD e = GetLastError();
        if (e != ERROR_CANCELLED) {
            wchar_t message[256];
            swprintf_s(message, sizeof(message) / sizeof(message[0]),
                       L"无法启动管理员授权流程（Win32 error %lu）。",
                       static_cast<unsigned long>(e));
            MessageBoxW(nullptr, message, L"SMV", MB_OK | MB_ICONERROR);
        }
        return -1;
    }
    if (!sei.hProcess) {
        return -1;
    }
    (void)WaitForSingleObject(sei.hProcess, INFINITE);
    (void)GetExitCodeProcess(sei.hProcess, &child_rc);
    CloseHandle(sei.hProcess);
    return child_rc == 0 ? 0 : -1;
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, PWSTR cmd, int show)
{
    int argc = 0;
    LPWSTR* argv = nullptr;
    const wchar_t* initial_import = nullptr;
    const wchar_t* selftest_path = nullptr;
    const wchar_t* grant_sid = nullptr;
    bool grant_lock_pages = false;
    WNDCLASSEXW wc{};
    MSG msg{};
    HDC screen_dc;
    int dpi;

    (void)hPrev;
    (void)cmd;
    (void)show;

    SetProcessDPIAware();
    screen_dc = GetDC(nullptr);
    dpi = screen_dc ? GetDeviceCaps(screen_dc, LOGPIXELSX) : 96;
    if (screen_dc) {
        ReleaseDC(nullptr, screen_dc);
    }
    if (dpi < 96) {
        dpi = 96;
    }
    g_scale = static_cast<float>(dpi) / 96.0f;

    argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) {
        for (int argi = 1; argi < argc; ++argi) {
            if (wcscmp(argv[argi], L"--allow-unlocked") == 0) {
                g_allow_unlocked = true;
            } else if (wcscmp(argv[argi], L"--grant-lock-pages") == 0) {
                grant_lock_pages = true;
                if (argi + 1 < argc && argv[argi + 1][0] != L'-') {
                    grant_sid = argv[++argi];
                }
            } else if (wcscmp(argv[argi], L"--selftest") == 0 && argi + 1 < argc) {
                selftest_path = argv[++argi];
            } else if (wcscmp(argv[argi], L"--import") == 0 && argi + 1 < argc) {
                initial_import = argv[++argi];
            }
        }
        if (grant_lock_pages) {
            int rc = GrantLockPagesHelper(grant_sid);
            LocalFree(argv);
            return rc;
        }
        if (selftest_path) {
            int rc = SelfTest(selftest_path, g_allow_unlocked);
            LocalFree(argv);
            return rc;
        }
    }

    g_instance = hInst;
    if (!g_gfx.Initialize()) {
        MessageBoxW(nullptr, L"Direct2D/DirectWrite 初始化失败。", L"SMV",
                    MB_OK | MB_ICONERROR);
        if (argv) {
            LocalFree(argv);
        }
        return 1;
    }
    {
        int startup_rc = StartupLockPagesFlow();
        if (startup_rc >= 0) {
            if (argv) {
                LocalFree(argv);
            }
            return startup_rc;
        }
    }

    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = MainProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr;
    wc.lpszClassName = kMainClass;
    wc.style = CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS;
    if (!RegisterClassExW(&wc)) {
        if (argv) {
            LocalFree(argv);
        }
        return 1;
    }
    wc = WNDCLASSEXW{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = ViewProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr;
    wc.lpszClassName = kViewClass;
    wc.style = CS_HREDRAW | CS_VREDRAW;
    if (!RegisterClassExW(&wc)) {
        if (argv) {
            LocalFree(argv);
        }
        return 1;
    }

    g_main = CreateWindowExW(0, kMainClass,
                             g_allow_unlocked ? kMainTitleDegraded : kMainTitle,
                             WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU |
                             WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_THICKFRAME,
                             CW_USEDEFAULT, CW_USEDEFAULT,
                             static_cast<int>(P(1000)), static_cast<int>(P(700)),
                             nullptr, nullptr, hInst, nullptr);
    if (!g_main) {
        if (argv) {
            LocalFree(argv);
        }
        return 1;
    }
    {
        BOOL dark = TRUE;
        COLORREF caption = RGB(10, 14, 21);
        COLORREF text_color = RGB(232, 238, 248);
        COLORREF border = RGB(32, 43, 61);
        (void)DwmSetWindowAttribute(g_main, DWMWA_USE_IMMERSIVE_DARK_MODE,
                                    &dark, sizeof(dark));
        (void)DwmSetWindowAttribute(g_main, DWMWA_CAPTION_COLOR,
                                    &caption, sizeof(caption));
        (void)DwmSetWindowAttribute(g_main, DWMWA_TEXT_COLOR,
                                    &text_color, sizeof(text_color));
        (void)DwmSetWindowAttribute(g_main, DWMWA_BORDER_COLOR,
                                    &border, sizeof(border));
    }
    DragAcceptFiles(g_main, TRUE);
    {
        std::wstring last_text;
        std::wstring last_path;
        if (smv_baseline_load_last(last_text, last_path) &&
            smv_baseline_parse_report(last_text, g_baseline_previous)) {
            g_baseline_have_previous = true;
        }
    }
    (void)smv_baseline_load_settings(g_baseline_auto_startup,
                                     g_baseline_auto_import,
                                     g_baseline_auto_periodic);
    ShowWindow(g_main, SW_SHOWDEFAULT);
    UpdateWindow(g_main);
    SetTimer(g_main, SMV_STATUS_TIMER_ID, 1000, nullptr);
    SetTimer(g_main, SMV_BASELINE_TIMER_ID, 60000, nullptr);
    SetFocus(g_main);
    if (initial_import) {
        (void)AddItem(initial_import);
    }
    RequestBaselineCheck(BASELINE_TRIGGER_STARTUP);
    if (argv) {
        LocalFree(argv);
    }

    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}
