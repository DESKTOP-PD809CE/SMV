/*
 * SMV session core (C).  Reuses the vault/crypto implementation from smv.c
 * in this translation unit and exposes a tiny, opaque API to the GUI.
 *
 * No network and no TPM keys.  Each item is an independent in-memory SMV
 * vault with its own random root secret and locked pages.  Preview and hash
 * paths stay in memory; explicit stream/export APIs write only when the GUI
 * calls them for user-triggered packaging, export, or Ghidra analysis.
 */
#include <windows.h>
#include <wchar.h>
#include <stdlib.h>
#include "smv_session.h"

#define wmain smv_cli_wmain
#include "smv.c"
#undef wmain

struct SMV_SESSION_ITEM {
    SMV vault;
    WCHAR name[260];
    uint64_t size;
    WCHAR sha256[65];
    WCHAR type_label[64];
    WCHAR type_detail[192];
    BYTE header[64];
    size_t header_len;
};

typedef struct {
    WCHAR* p;
    size_t cap;
    size_t len;
} SMV_WBUF;

/* ------------------------------------------------------------------------- */
/* Read-only sample header analysis                                           */
/* ------------------------------------------------------------------------- */

static uint16_t smv_le16(const BYTE* p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t smv_le32(const BYTE* p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint16_t smv_be16(const BYTE* p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t smv_be32(const BYTE* p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static const WCHAR* smv_pe_machine_name(uint16_t m)
{
    switch (m) {
    case 0x014C: return L"x86";
    case 0x8664: return L"x64";
    case 0x01C0: return L"ARM";
    case 0x01C4: return L"ARMv7";
    case 0xAA64: return L"ARM64";
    case 0x0200: return L"IA64";
    case 0x5032: return L"RISC-V32";
    case 0x5064: return L"RISC-V64";
    case 0x5128: return L"RISC-V128";
    default: return L"未知";
    }
}

static const WCHAR* smv_pe_subsystem_name(uint16_t s)
{
    switch (s) {
    case 1: return L"Native";
    case 2: return L"Windows GUI";
    case 3: return L"Windows CUI";
    case 5: return L"OS/2 CUI";
    case 7: return L"POSIX CUI";
    case 9: return L"Windows CE GUI";
    case 10: return L"EFI application";
    case 11: return L"EFI boot service driver";
    case 12: return L"EFI runtime driver";
    case 13: return L"EFI ROM";
    case 14: return L"Xbox";
    case 16: return L"Windows boot application";
    default: return L"未知";
    }
}

static const WCHAR* smv_elf_machine_name(uint16_t m)
{
    switch (m) {
    case 2: return L"SPARC";
    case 3: return L"x86";
    case 8: return L"MIPS";
    case 20: return L"PowerPC";
    case 21: return L"PowerPC64";
    case 40: return L"ARM";
    case 43: return L"SPARCv9";
    case 50: return L"IA-64";
    case 62: return L"x86-64";
    case 183: return L"AArch64";
    case 243: return L"RISC-V";
    default: return L"未知";
    }
}

static const WCHAR* smv_elf_type_name(uint16_t t)
{
    switch (t) {
    case 0: return L"ET_NONE";
    case 1: return L"ET_REL";
    case 2: return L"ET_EXEC";
    case 3: return L"ET_DYN";
    case 4: return L"ET_CORE";
    default: return L"未知";
    }
}

static const WCHAR* smv_macho_cpu_name(uint32_t cpu)
{
    switch (cpu) {
    case 7: return L"x86";
    case 0x01000007u: return L"x86-64";
    case 12: return L"ARM";
    case 0x0100000Cu: return L"ARM64";
    case 18: return L"PowerPC";
    case 0x01000012u: return L"PowerPC64";
    default: return L"未知";
    }
}

static const WCHAR* smv_macho_filetype_name(uint32_t t)
{
    switch (t) {
    case 1: return L"object";
    case 2: return L"execute";
    case 6: return L"dylib";
    case 8: return L"bundle";
    case 10: return L"dSYM";
    case 11: return L"kext";
    default: return L"未知";
    }
}

static void smv_extension_of(const WCHAR* name, WCHAR* out, size_t cap)
{
    const WCHAR* base;
    const WCHAR* slash;
    const WCHAR* dot;
    if (!out || cap == 0) {
        return;
    }
    out[0] = 0;
    if (!name) {
        return;
    }
    base = name;
    slash = wcsrchr(name, L'\\');
    if (slash) {
        base = slash + 1;
    }
    slash = wcsrchr(base, L'/');
    if (slash) {
        base = slash + 1;
    }
    dot = wcsrchr(base, L'.');
    if (!dot || dot == base || dot[1] == 0) {
        return;
    }
    wcsncpy_s(out, cap, dot + 1, _TRUNCATE);
    CharLowerBuffW(out, (DWORD)wcslen(out));
}

static size_t smv_skip_text_start(const BYTE* d, size_t n)
{
    size_t i = 0;
    if (n >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) {
        i = 3;
    }
    while (i < n && (d[i] == ' ' || d[i] == '\t' || d[i] == '\r' || d[i] == '\n')) {
        i++;
    }
    return i;
}

static BOOL smv_ascii_prefix_ci(const BYTE* d, size_t n, const char* prefix)
{
    size_t i;
    if (!d || !prefix) {
        return FALSE;
    }
    for (i = 0; prefix[i] != '\0'; i++) {
        unsigned char a, b;
        if (i >= n) {
            return FALSE;
        }
        a = d[i];
        b = (unsigned char)prefix[i];
        if (a >= 'A' && a <= 'Z') {
            a = (unsigned char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (unsigned char)(b - 'A' + 'a');
        }
        if (a != b) {
            return FALSE;
        }
    }
    return TRUE;
}

static BOOL smv_text_probe(const BYTE* d, size_t n, BOOL* is_utf8)
{
    size_t probe, i, printable = 0;
    if (is_utf8) {
        *is_utf8 = FALSE;
    }
    if (n == 0) {
        if (is_utf8) {
            *is_utf8 = TRUE;
        }
        return TRUE;
    }
    if (memchr(d, 0, n) != NULL) {
        return FALSE;
    }
    if (smv_utf8_validate(d, n)) {
        if (is_utf8) {
            *is_utf8 = TRUE;
        }
        return TRUE;
    }
    probe = n > 4096 ? 4096 : n;
    for (i = 0; i < probe; i++) {
        BYTE c = d[i];
        if (c == '\t' || c == '\r' || c == '\n' || (c >= 0x20 && c <= 0x7E)) {
            printable++;
        }
    }
    return probe != 0 && printable * 100 >= probe * 95;
}

static void smv_analyze_sample(SMV_SESSION_ITEM* it, const BYTE* d, size_t n)
{
    WCHAR* type = it->type_label;
    WCHAR* detail = it->type_detail;
    const size_t tcap = sizeof(it->type_label) / sizeof(it->type_label[0]);
    const size_t dcap = sizeof(it->type_detail) / sizeof(it->type_detail[0]);
    WCHAR ext[32];
    BOOL utf8 = FALSE;

    type[0] = 0;
    detail[0] = 0;
    it->header_len = n < sizeof(it->header) ? n : sizeof(it->header);
    if (it->header_len != 0) {
        memcpy(it->header, d, it->header_len);
    }
    if (n == 0) {
        wcsncpy_s(type, tcap, L"EMPTY", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"空文件", _TRUNCATE);
        return;
    }
    smv_extension_of(it->name, ext, sizeof(ext) / sizeof(ext[0]));

    /* PE / PE32+ ------------------------------------------------------------------ */
    if (n >= 2 && d[0] == 'M' && d[1] == 'Z') {
        if (n >= 0x40) {
            uint32_t pe = smv_le32(d + 0x3C);
            if ((uint64_t)pe + 24 <= (uint64_t)n &&
                memcmp(d + pe, "PE\0\0", 4) == 0) {
                uint16_t machine = smv_le16(d + pe + 4);
                uint16_t sections = smv_le16(d + pe + 6);
                uint16_t opt_size = smv_le16(d + pe + 20);
                uint16_t chars = smv_le16(d + pe + 22);
                uint16_t magic = 0;
                uint16_t subsystem = 0;
                BOOL has_sub = FALSE;
                BOOL dll = (chars & 0x2000) != 0;
                const WCHAR* kind;
                const WCHAR* mach = smv_pe_machine_name(machine);

                if (opt_size >= 2 && (uint64_t)pe + 26 <= (uint64_t)n) {
                    magic = smv_le16(d + pe + 24);
                }
                kind = magic == 0x20B ? L"PE32+" : (magic == 0x10B ? L"PE32" : L"PE");
                _snwprintf_s(type, tcap, _TRUNCATE, L"%ls %ls%ls",
                             kind, mach, dll ? L" DLL" : L"");
                if (magic != 0 && opt_size >= 70 &&
                    (uint64_t)pe + 24 + 70 <= (uint64_t)n) {
                    subsystem = smv_le16(d + pe + 24 + 68);
                    has_sub = TRUE;
                }
                _snwprintf_s(detail, dcap, _TRUNCATE,
                             L"PE 头 @0x%lX；机器=%ls (0x%04X)；%u 节；子系统=%ls；DLL=%ls",
                             (unsigned long)pe, mach, (unsigned)machine,
                             (unsigned)sections,
                             has_sub ? smv_pe_subsystem_name(subsystem) : L"未知",
                             dll ? L"是" : L"否");
                return;
            }
        }
        wcsncpy_s(type, tcap, L"MZ/DOS", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"MZ 头但未找到有效 PE 签名", _TRUNCATE);
        return;
    }

    /* ELF ------------------------------------------------------------------------ */
    if (n >= 4 && d[0] == 0x7F && d[1] == 'E' && d[2] == 'L' && d[3] == 'F') {
        const WCHAR* cls = L"ELF";
        const WCHAR* mach = L"未知";
        BOOL endian_known = FALSE;
        BOOL little = TRUE;
        uint16_t et = 0, em = 0;

        if (n >= 5) {
            cls = d[4] == 2 ? L"ELF64" : (d[4] == 1 ? L"ELF32" : L"ELF");
        }
        if (n >= 6 && (d[5] == 1 || d[5] == 2)) {
            endian_known = TRUE;
            little = d[5] == 1;
        }
        if (n >= 20 && endian_known) {
            et = little ? smv_le16(d + 16) : smv_be16(d + 16);
            em = little ? smv_le16(d + 18) : smv_be16(d + 18);
            mach = smv_elf_machine_name(em);
            _snwprintf_s(type, tcap, _TRUNCATE, L"%ls %ls", cls, mach);
            _snwprintf_s(detail, dcap, _TRUNCATE,
                         L"%ls，%ls端；类型=%ls；机器=%ls (0x%X)",
                         cls, little ? L"小" : L"大",
                         smv_elf_type_name(et), mach, (unsigned)em);
        } else {
            wcsncpy_s(type, tcap, cls, _TRUNCATE);
            wcsncpy_s(detail, dcap,
                      n >= 20 ? L"ELF 头（字节序未知）" : L"ELF 头（数据不足）",
                      _TRUNCATE);
        }
        return;
    }

    /* Mach-O thin and fat, plus Java class -------------------------------------- */
    if (n >= 4) {
        BOOL thin = FALSE;
        BOOL mle = FALSE;
        BOOL m64 = FALSE;
        if (d[0] == 0xFE && d[1] == 0xED && d[2] == 0xFA &&
            (d[3] == 0xCE || d[3] == 0xCF)) {
            thin = TRUE;
            m64 = d[3] == 0xCF;
        } else if ((d[0] == 0xCE || d[0] == 0xCF) &&
                   d[1] == 0xFA && d[2] == 0xED && d[3] == 0xFE) {
            thin = TRUE;
            mle = TRUE;
            m64 = d[0] == 0xCF;
        }
        if (thin) {
            if (n >= 16) {
                uint32_t cpu = mle ? smv_le32(d + 4) : smv_be32(d + 4);
                uint32_t ft = mle ? smv_le32(d + 12) : smv_be32(d + 12);
                _snwprintf_s(type, tcap, _TRUNCATE, L"Mach-O %d %ls",
                             m64 ? 64 : 32, smv_macho_cpu_name(cpu));
                _snwprintf_s(detail, dcap, _TRUNCATE,
                             L"Mach-O %d 位，%ls端；CPU=%ls (0x%X)；filetype=%ls",
                             m64 ? 64 : 32, mle ? L"小" : L"大",
                             smv_macho_cpu_name(cpu), (unsigned)cpu,
                             smv_macho_filetype_name(ft));
            } else {
                _snwprintf_s(type, tcap, _TRUNCATE, L"Mach-O %d", m64 ? 64 : 32);
                wcsncpy_s(detail, dcap, L"Mach-O 头（数据不足）", _TRUNCATE);
            }
            return;
        }
        if (d[0] == 0xBE && d[1] == 0xBA && d[2] == 0xFE && d[3] == 0xCA) {
            if (n >= 8) {
                uint32_t nfat = smv_le32(d + 4);
                if (nfat >= 1 && nfat <= 64) {
                    wcsncpy_s(type, tcap, L"Mach-O universal", _TRUNCATE);
                    _snwprintf_s(detail, dcap, _TRUNCATE,
                                 L"Mach-O 通用二进制；架构数=%lu", (unsigned long)nfat);
                    return;
                }
            }
            wcsncpy_s(type, tcap, L"Mach-O universal", _TRUNCATE);
            wcsncpy_s(detail, dcap, L"Mach-O 通用二进制头", _TRUNCATE);
            return;
        }
        if (d[0] == 0xCA && d[1] == 0xFE && d[2] == 0xBA && d[3] == 0xBE) {
            if (n >= 8) {
                uint16_t minor = smv_be16(d + 4);
                uint16_t major = smv_be16(d + 6);
                uint32_t nfat = smv_be32(d + 4);
                if (major >= 45 && major <= 100 &&
                    (minor == 0 || minor == 0xFFFF)) {
                    wcsncpy_s(type, tcap, L"Java class", _TRUNCATE);
                    _snwprintf_s(detail, dcap, _TRUNCATE,
                                 L"Java 类文件；major=%u；minor=%u",
                                 (unsigned)major, (unsigned)minor);
                    return;
                }
                if (nfat >= 1 && nfat <= 64) {
                    wcsncpy_s(type, tcap, L"Mach-O universal", _TRUNCATE);
                    _snwprintf_s(detail, dcap, _TRUNCATE,
                                 L"Mach-O 通用二进制；架构数=%lu", (unsigned long)nfat);
                    return;
                }
            }
            wcsncpy_s(type, tcap, L"CAFEBABE", _TRUNCATE);
            wcsncpy_s(detail, dcap, L"Java class 或 Mach-O universal（无法确定）",
                      _TRUNCATE);
            return;
        }
    }

    /* Common executables / containers ------------------------------------------- */
    if (n >= 4 && d[0] == 'P' && d[1] == 'K' &&
        ((d[2] == 3 && d[3] == 4) || (d[2] == 5 && d[3] == 6) ||
         (d[2] == 7 && d[3] == 8))) {
        wcsncpy_s(type, tcap, L"ZIP", _TRUNCATE);
        if (ext[0]) {
            _snwprintf_s(detail, dcap, _TRUNCATE, L"ZIP 容器；扩展名 .%ls", ext);
        } else {
            wcsncpy_s(detail, dcap, L"ZIP 容器", _TRUNCATE);
        }
        return;
    }
    if (n >= 6 && d[0] == 0x37 && d[1] == 0x7A && d[2] == 0xBC &&
        d[3] == 0xAF && d[4] == 0x27 && d[5] == 0x1C) {
        wcsncpy_s(type, tcap, L"7-Zip", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"7-Zip 归档", _TRUNCATE);
        return;
    }
    if (n >= 7 && d[0] == 'R' && d[1] == 'a' && d[2] == 'r' &&
        d[3] == '!' && d[4] == 0x1A && d[5] == 0x07) {
        if (n >= 8 && d[6] == 0x01 && d[7] == 0x00) {
            wcsncpy_s(type, tcap, L"RAR5", _TRUNCATE);
            wcsncpy_s(detail, dcap, L"RAR5 归档", _TRUNCATE);
            return;
        }
        if (d[6] == 0x00) {
            wcsncpy_s(type, tcap, L"RAR4", _TRUNCATE);
            wcsncpy_s(detail, dcap, L"RAR4 归档", _TRUNCATE);
            return;
        }
    }
    if (n >= 3 && d[0] == 0x1F && d[1] == 0x8B && d[2] == 0x08) {
        wcsncpy_s(type, tcap, L"GZIP", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"GZIP 压缩流", _TRUNCATE);
        return;
    }
    if (n >= 4 && d[0] == 'B' && d[1] == 'Z' && d[2] == 'h' &&
        d[3] >= '1' && d[3] <= '9') {
        wcsncpy_s(type, tcap, L"BZIP2", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"BZIP2 压缩流", _TRUNCATE);
        return;
    }
    if (n >= 6 && d[0] == 0xFD && d[1] == 0x37 && d[2] == 0x7A &&
        d[3] == 0x58 && d[4] == 0x5A && d[5] == 0x00) {
        wcsncpy_s(type, tcap, L"XZ", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"XZ 压缩流", _TRUNCATE);
        return;
    }
    if (n >= 4 && d[0] == 0x28 && d[1] == 0xB5 && d[2] == 0x2F && d[3] == 0xFD) {
        wcsncpy_s(type, tcap, L"ZSTD", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"Zstandard 压缩流", _TRUNCATE);
        return;
    }
    if (n >= 4 && d[0] == 'M' && d[1] == 'S' && d[2] == 'C' && d[3] == 'F') {
        wcsncpy_s(type, tcap, L"CAB", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"CAB 归档", _TRUNCATE);
        return;
    }
    if (n >= 262 && memcmp(d + 257, "ustar", 5) == 0) {
        wcsncpy_s(type, tcap, L"TAR", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"POSIX tar 归档", _TRUNCATE);
        return;
    }
    if (n >= 32774 && memcmp(d + 32769, "CD001", 5) == 0) {
        wcsncpy_s(type, tcap, L"ISO9660", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"ISO 9660 光盘镜像", _TRUNCATE);
        return;
    }
    if (n >= 5 && memcmp(d, "%PDF-", 5) == 0) {
        wcsncpy_s(type, tcap, L"PDF", _TRUNCATE);
        if (n >= 8 && d[5] >= '0' && d[5] <= '9' && d[6] == '.' &&
            d[7] >= '0' && d[7] <= '9') {
            _snwprintf_s(detail, dcap, _TRUNCATE, L"PDF %d.%d 文档",
                         d[5] - '0', d[7] - '0');
        } else {
            wcsncpy_s(detail, dcap, L"PDF 文档", _TRUNCATE);
        }
        return;
    }
    if (n >= 8 && d[0] == 0xD0 && d[1] == 0xCF && d[2] == 0x11 &&
        d[3] == 0xE0 && d[4] == 0xA1 && d[5] == 0xB1 &&
        d[6] == 0x1A && d[7] == 0xE1) {
        wcsncpy_s(type, tcap, L"OLE/CFB", _TRUNCATE);
        if (ext[0]) {
            _snwprintf_s(detail, dcap, _TRUNCATE,
                         L"复合文件容器（Office/MSI 常见）；扩展名 .%ls", ext);
        } else {
            wcsncpy_s(detail, dcap, L"复合文件容器（Office/MSI 常见）", _TRUNCATE);
        }
        return;
    }
    if (n >= 5 && memcmp(d, "{\\rtf", 5) == 0) {
        wcsncpy_s(type, tcap, L"RTF", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"RTF 文档", _TRUNCATE);
        return;
    }

    /* Images and media ----------------------------------------------------------- */
    if (n >= 8 && d[0] == 0x89 && d[1] == 'P' && d[2] == 'N' && d[3] == 'G' &&
        d[4] == 0x0D && d[5] == 0x0A && d[6] == 0x1A && d[7] == 0x0A) {
        wcsncpy_s(type, tcap, L"PNG", _TRUNCATE);
        if (n >= 24 && memcmp(d + 12, "IHDR", 4) == 0) {
            _snwprintf_s(detail, dcap, _TRUNCATE, L"PNG 图像 %lu×%lu",
                         (unsigned long)smv_be32(d + 16),
                         (unsigned long)smv_be32(d + 20));
        } else {
            wcsncpy_s(detail, dcap, L"PNG 图像", _TRUNCATE);
        }
        return;
    }
    if (n >= 3 && d[0] == 0xFF && d[1] == 0xD8 && d[2] == 0xFF) {
        wcsncpy_s(type, tcap, L"JPEG", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"JPEG 图像", _TRUNCATE);
        return;
    }
    if (n >= 6 && (memcmp(d, "GIF87a", 6) == 0 || memcmp(d, "GIF89a", 6) == 0)) {
        wcsncpy_s(type, tcap, L"GIF", _TRUNCATE);
        if (n >= 10) {
            _snwprintf_s(detail, dcap, _TRUNCATE, L"GIF 图像 %u×%u",
                         (unsigned)smv_le16(d + 6), (unsigned)smv_le16(d + 8));
        } else {
            wcsncpy_s(detail, dcap, L"GIF 图像", _TRUNCATE);
        }
        return;
    }
    if (n >= 4 && ((d[0] == 'I' && d[1] == 'I' && d[2] == 0x2A && d[3] == 0x00) ||
                   (d[0] == 'M' && d[1] == 'M' && d[2] == 0x00 && d[3] == 0x2A))) {
        wcsncpy_s(type, tcap, L"TIFF", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"TIFF 图像", _TRUNCATE);
        return;
    }
    if (n >= 6 && d[0] == 0 && d[1] == 0 && d[2] == 1 && d[3] == 0 &&
        smv_le16(d + 4) > 0) {
        wcsncpy_s(type, tcap, L"ICO", _TRUNCATE);
        _snwprintf_s(detail, dcap, _TRUNCATE, L"图标；图像数=%u",
                     (unsigned)smv_le16(d + 4));
        return;
    }
    if (n >= 12 && memcmp(d, "RIFF", 4) == 0) {
        if (memcmp(d + 8, "WAVE", 4) == 0) {
            wcsncpy_s(type, tcap, L"WAV", _TRUNCATE);
            wcsncpy_s(detail, dcap, L"RIFF/WAVE 音频", _TRUNCATE);
        } else if (memcmp(d + 8, "AVI ", 4) == 0) {
            wcsncpy_s(type, tcap, L"AVI", _TRUNCATE);
            wcsncpy_s(detail, dcap, L"RIFF/AVI 视频", _TRUNCATE);
        } else if (memcmp(d + 8, "WEBP", 4) == 0) {
            wcsncpy_s(type, tcap, L"WEBP", _TRUNCATE);
            wcsncpy_s(detail, dcap, L"RIFF/WEBP 图像", _TRUNCATE);
        } else {
            wcsncpy_s(type, tcap, L"RIFF", _TRUNCATE);
            wcsncpy_s(detail, dcap, L"RIFF 容器", _TRUNCATE);
        }
        return;
    }
    if (n >= 4 && d[0] == 'B' && d[1] == 'M') {
        uint32_t dib = n >= 18 ? smv_le32(d + 14) : 0;
        if (dib == 12 || dib == 40 || dib == 52 || dib == 56 ||
            dib == 64 || dib == 108 || dib == 124) {
            wcsncpy_s(type, tcap, L"BMP", _TRUNCATE);
            _snwprintf_s(detail, dcap, _TRUNCATE, L"BMP 图像（DIB 头 %lu 字节）",
                         (unsigned long)dib);
            return;
        }
    }
    if (n >= 4 && memcmp(d, "OggS", 4) == 0) {
        wcsncpy_s(type, tcap, L"OGG", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"Ogg 容器", _TRUNCATE);
        return;
    }
    if (n >= 4 && memcmp(d, "fLaC", 4) == 0) {
        wcsncpy_s(type, tcap, L"FLAC", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"FLAC 音频", _TRUNCATE);
        return;
    }
    if (n >= 3 && memcmp(d, "ID3", 3) == 0) {
        wcsncpy_s(type, tcap, L"MP3", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"MP3（ID3 标签）", _TRUNCATE);
        return;
    }
    if (n >= 12 && memcmp(d + 4, "ftyp", 4) == 0) {
        wcsncpy_s(type, tcap, L"MP4", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"ISO BMFF / MP4 容器", _TRUNCATE);
        return;
    }

    /* Other recognizable headers ------------------------------------------------- */
    if (n >= 16 && memcmp(d, "SQLite format 3", 15) == 0 && d[15] == 0) {
        wcsncpy_s(type, tcap, L"SQLite", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"SQLite 3 数据库", _TRUNCATE);
        return;
    }
    if (n >= 8 && d[0] == 0x00 && d[1] == 'a' && d[2] == 's' && d[3] == 'm') {
        wcsncpy_s(type, tcap, L"WASM", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"WebAssembly 模块", _TRUNCATE);
        return;
    }
    if (n >= 4 && memcmp(d, "ITSF", 4) == 0) {
        wcsncpy_s(type, tcap, L"CHM", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"CHM 帮助文件", _TRUNCATE);
        return;
    }
    if (n >= 4 && memcmp(d, "regf", 4) == 0) {
        wcsncpy_s(type, tcap, L"REG", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"Windows 注册表 hive", _TRUNCATE);
        return;
    }
    if (n >= 20 && d[0] == 0x4C && d[1] == 0 && d[2] == 0 && d[3] == 0 &&
        d[4] == 0x01 && d[5] == 0x14 && d[6] == 0x02 && d[7] == 0 &&
        d[12] == 0xC0 && d[16] == 0x46) {
        wcsncpy_s(type, tcap, L"LNK", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"Windows 快捷方式", _TRUNCATE);
        return;
    }

    /* UTF-16 text with BOM -------------------------------------------------------- */
    if (n >= 4 && ((d[0] == 0xFF && d[1] == 0xFE) ||
                   (d[0] == 0xFE && d[1] == 0xFF))) {
        wcsncpy_s(type, tcap, L"TEXT", _TRUNCATE);
        if (ext[0]) {
            _snwprintf_s(detail, dcap, _TRUNCATE, L"UTF-16%ls 文本；扩展名 .%ls",
                         d[0] == 0xFF ? L"LE" : L"BE", ext);
        } else {
            _snwprintf_s(detail, dcap, _TRUNCATE, L"UTF-16%ls 文本",
                         d[0] == 0xFF ? L"LE" : L"BE");
        }
        return;
    }
    if (n >= 2 && d[0] == '#' && d[1] == '!') {
        wcsncpy_s(type, tcap, L"SCRIPT", _TRUNCATE);
        wcsncpy_s(detail, dcap, L"脚本（#! 开头）", _TRUNCATE);
        return;
    }

    /* Text-like files ------------------------------------------------------------- */
    if (smv_text_probe(d, n, &utf8)) {
        size_t start = smv_skip_text_start(d, n);
        if (n - start >= 5 && smv_ascii_prefix_ci(d + start, n - start, "<?xml")) {
            wcsncpy_s(type, tcap, L"XML", _TRUNCATE);
            if (ext[0]) {
                _snwprintf_s(detail, dcap, _TRUNCATE, L"XML 文档；扩展名 .%ls", ext);
            } else {
                wcsncpy_s(detail, dcap, L"XML 文档", _TRUNCATE);
            }
            return;
        }
        if ((n - start >= 9 &&
             smv_ascii_prefix_ci(d + start, n - start, "<!doctype")) ||
            (n - start >= 5 &&
             smv_ascii_prefix_ci(d + start, n - start, "<html"))) {
            wcsncpy_s(type, tcap, L"HTML", _TRUNCATE);
            if (ext[0]) {
                _snwprintf_s(detail, dcap, _TRUNCATE, L"HTML 文档；扩展名 .%ls", ext);
            } else {
                wcsncpy_s(detail, dcap, L"HTML 文档", _TRUNCATE);
            }
            return;
        }
        wcsncpy_s(type, tcap, L"TEXT", _TRUNCATE);
        if (ext[0]) {
            _snwprintf_s(detail, dcap, _TRUNCATE, L"%ls 文本；扩展名 .%ls",
                         utf8 ? L"UTF-8" : L"ASCII/ANSI", ext);
        } else {
            _snwprintf_s(detail, dcap, _TRUNCATE, L"%ls 文本",
                         utf8 ? L"UTF-8" : L"ASCII/ANSI");
        }
        return;
    }

    wcsncpy_s(type, tcap, L"BIN", _TRUNCATE);
    if (ext[0]) {
        _snwprintf_s(detail, dcap, _TRUNCATE, L"未识别的二进制文件头；扩展名 .%ls", ext);
    } else {
        wcsncpy_s(detail, dcap, L"未识别的二进制文件头", _TRUNCATE);
    }
}

static void smv_win32_err(char* err, size_t errcap, DWORD e, const char* what)
{
    char wb[256];
    smv_win32_text(e, wb, sizeof(wb));
    smv_seterr(err, errcap, "%s (Win32 error %lu: %s)",
               what, (unsigned long)e, wb);
}

static BOOL smv_file_size(const WCHAR* path, uint64_t* out, char* err, size_t errcap)
{
    HANDLE h;
    LARGE_INTEGER li;

    h = CreateFileW(path, GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        smv_win32_err(err, errcap, GetLastError(), "cannot open selected file");
        return FALSE;
    }
    if (!GetFileSizeEx(h, &li) || li.QuadPart < 0) {
        DWORD e = GetLastError();
        CloseHandle(h);
        smv_win32_err(err, errcap, e, "cannot read selected file size");
        return FALSE;
    }
    CloseHandle(h);
    *out = (uint64_t)li.QuadPart;
    return TRUE;
}

static BOOL smv_sha256_hex(const BYTE* data, size_t len, WCHAR out[65],
                           char* err, size_t errcap)
{
    static const WCHAR hex[] = L"0123456789abcdef";
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    BYTE digest[32];
    NTSTATUS st;
    size_t off = 0;
    size_t i;

    out[0] = 0;
    st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(st)) {
        smv_seterr(err, errcap,
                   "BCryptOpenAlgorithmProvider(SHA-256) failed (status 0x%08lX)",
                   (unsigned long)st);
        return FALSE;
    }
    st = BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0);
    if (!BCRYPT_SUCCESS(st)) {
        BCryptCloseAlgorithmProvider(alg, 0);
        smv_seterr(err, errcap,
                   "BCryptCreateHash(SHA-256) failed (status 0x%08lX)",
                   (unsigned long)st);
        return FALSE;
    }
    while (off < len) {
        ULONG chunk = (ULONG)((len - off > (64ULL << 20)) ? (64ULL << 20) : (len - off));
        st = BCryptHashData(hash, (PUCHAR)((const BYTE*)data + off), chunk, 0);
        if (!BCRYPT_SUCCESS(st)) {
            BCryptDestroyHash(hash);
            BCryptCloseAlgorithmProvider(alg, 0);
            smv_seterr(err, errcap,
                       "BCryptHashData(SHA-256) failed (status 0x%08lX)",
                       (unsigned long)st);
            return FALSE;
        }
        off += chunk;
    }
    st = BCryptFinishHash(hash, digest, (ULONG)sizeof(digest), 0);
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!BCRYPT_SUCCESS(st)) {
        smv_seterr(err, errcap,
                   "BCryptFinishHash(SHA-256) failed (status 0x%08lX)",
                   (unsigned long)st);
        SecureZeroMemory(digest, sizeof(digest));
        return FALSE;
    }
    for (i = 0; i < sizeof(digest); i++) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 0x0F];
    }
    out[64] = 0;
    SecureZeroMemory(digest, sizeof(digest));
    return TRUE;
}

/*
 * Read the source file directly into the already-locked data region and
 * encrypt it in place.  This avoids allocating a second, full-size locked
 * plaintext buffer (which is what pushed 96 KiB files over the default
 * working-set quota even when the vault itself was locked successfully).
 */
static BOOL smv_session_load_in_place(SMV_SESSION_ITEM* it, const WCHAR* path_w,
                                      uint64_t* out_size,
                                      char* err, size_t errcap)
{
    SMV* v = &it->vault;
    HANDLE h = INVALID_HANDLE_VALUE;
    LARGE_INTEGER li;
    uint64_t size = 0;
    uint64_t left = 0;
    size_t offset = 0;
    char wb[256];

    h = CreateFileW(path_w, GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        smv_win32_err(err, errcap, GetLastError(), "cannot open selected file");
        return FALSE;
    }
    if (!GetFileSizeEx(h, &li) || li.QuadPart < 0) {
        DWORD e = GetLastError();
        CloseHandle(h);
        smv_win32_err(err, errcap, e, "cannot read selected file size");
        return FALSE;
    }
    size = (uint64_t)li.QuadPart;
    if (size > SMV_MAX_OBJECT || size > (uint64_t)SIZE_MAX) {
        CloseHandle(h);
        smv_seterr(err, errcap,
                   "file is too large for one in-memory object (max %llu bytes)",
                   (unsigned long long)SMV_MAX_OBJECT);
        return FALSE;
    }
    if (size > v->capacity) {
        CloseHandle(h);
        smv_seterr(err, errcap,
                   "file changed size and is now larger than the vault "
                   "(%llu > %llu bytes)",
                   (unsigned long long)size, (unsigned long long)v->capacity);
        return FALSE;
    }
    left = size;
    while (left > 0) {
        DWORD chunk = (left > (64ULL << 20)) ? (64u << 20) : (DWORD)left;
        DWORD got = 0;
        if (!ReadFile(h, v->data + offset, chunk, &got, NULL) || got == 0) {
            DWORD e = GetLastError();
            smv_win32_text(e, wb, sizeof(wb));
            smv_seterr(err, errcap,
                       "read failed after %llu of %llu bytes: Win32 error %lu (%s)",
                       (unsigned long long)offset, (unsigned long long)size,
                       (unsigned long)e, wb);
            CloseHandle(h);
            smv_vault_wipe_object(v);
            return FALSE;
        }
        offset += got;
        left -= got;
    }
    CloseHandle(h);
    smv_analyze_sample(it, v->data, (size_t)size);
    if (!smv_sha256_hex(v->data, (size_t)size, it->sha256, err, errcap)) {
        smv_vault_wipe_object(v);
        return FALSE;
    }
    if (!smv_vault_store(v, v->data, (size_t)size, err, errcap)) {
        smv_vault_wipe_object(v);
        return FALSE;
    }
    if (out_size) {
        *out_size = size;
    }
    return TRUE;
}

static const WCHAR* smv_base_name(const WCHAR* path)
{
    const WCHAR* base = path;
    const WCHAR* p1 = wcsrchr(path, L'\\');
    const WCHAR* p2 = wcsrchr(path, L'/');
    if (p1 && p1 + 1 > base) {
        base = p1 + 1;
    }
    if (p2 && p2 + 1 > base) {
        base = p2 + 1;
    }
    return base;
}

static BOOL smv_wb_init(SMV_WBUF* b, size_t cap)
{
    if (!b || cap < 16) {
        return FALSE;
    }
    b->p = (WCHAR*)HeapAlloc(GetProcessHeap(), 0, cap * sizeof(WCHAR));
    if (!b->p) {
        return FALSE;
    }
    b->cap = cap;
    b->len = 0;
    b->p[0] = 0;
    return TRUE;
}

static void smv_wb_put(SMV_WBUF* b, WCHAR c)
{
    if (b && b->p && b->len + 1 < b->cap) {
        b->p[b->len++] = c;
        b->p[b->len] = 0;
    }
}

static void smv_wb_puts(SMV_WBUF* b, const WCHAR* s)
{
    if (!b || !s) {
        return;
    }
    while (*s) {
        smv_wb_put(b, *s++);
    }
}

static void smv_wb_printf(SMV_WBUF* b, const WCHAR* fmt, ...)
{
    va_list ap;
    int n;
    if (!b || !b->p || b->len + 1 >= b->cap) {
        return;
    }
    va_start(ap, fmt);
    n = _vsnwprintf_s(b->p + b->len, b->cap - b->len, _TRUNCATE, fmt, ap);
    va_end(ap);
    if (n < 0) {
        b->len = b->cap - 1;
        b->p[b->len] = 0;
    } else {
        b->len += (size_t)n;
    }
}

static BOOL smv_build_preview(const BYTE* data, size_t len, uint64_t total,
                              WCHAR** out, size_t* out_len)
{
    size_t preview = len;
    BOOL hex = FALSE;
    size_t cap;
    SMV_WBUF b;
    size_t i;

    if (!out || !out_len) {
        return FALSE;
    }
    *out = NULL;
    *out_len = 0;
    if (len > ((size_t)64 * 1024)) {
        preview = (size_t)64 * 1024;
        hex = TRUE;
    }
    if (len == 0) {
        if (!smv_wb_init(&b, 32)) {
            return FALSE;
        }
        smv_wb_puts(&b, L"(空对象)");
        *out = b.p;
        *out_len = b.len;
        return TRUE;
    }
    if (!hex && !smv_utf8_validate(data, len)) {
        hex = TRUE;
    }
    cap = preview * 12u + 1024u;
    if (cap < 1024) {
        cap = 1024;
    }
    if (!smv_wb_init(&b, cap)) {
        return FALSE;
    }
    if (hex) {
        if (len > preview) {
            smv_wb_printf(&b, L"[只显示前 %llu 字节，共 %llu 字节]\r\n\r\n",
                          (unsigned long long)preview, (unsigned long long)total);
        }
        for (i = 0; i < preview; i += 16) {
            size_t j;
            size_t rowlen = preview - i;
            if (rowlen > 16) {
                rowlen = 16;
            }
            smv_wb_printf(&b, L"%08llX  ", (unsigned long long)i);
            for (j = 0; j < 16; j++) {
                if (j < rowlen) {
                    smv_wb_printf(&b, L"%02X ", (unsigned)(data[i + j]));
                } else {
                    smv_wb_puts(&b, L"   ");
                }
                if (j == 7) {
                    smv_wb_put(&b, L' ');
                }
            }
            smv_wb_puts(&b, L" |");
            for (j = 0; j < rowlen; j++) {
                BYTE v = data[i + j];
                smv_wb_put(&b, (v >= 0x20 && v <= 0x7E) ? (WCHAR)v : L'.');
            }
            smv_wb_puts(&b, L"|\r\n");
        }
    } else {
        i = 0;
        while (i < len) {
            size_t used = 0;
            uint32_t cp = 0;
            if (!smv_utf8_decode_one(data + i, len - i, &used, &cp)) {
                smv_wb_puts(&b, L"[UTF-8 decode error]");
                break;
            }
            if (cp < 0x80) {
                if (cp >= 0x20 && cp <= 0x7E) {
                    smv_wb_put(&b, (WCHAR)cp);
                } else if (cp == L'\n') {
                    smv_wb_puts(&b, L"\\n");
                } else if (cp == L'\r') {
                    smv_wb_puts(&b, L"\\r");
                } else if (cp == L'\t') {
                    smv_wb_puts(&b, L"\\t");
                } else {
                    smv_wb_printf(&b, L"\\x%02lX", (unsigned long)cp);
                }
            } else if (smv_codepoint_is_disallowed_control(cp)) {
                smv_wb_printf(&b, L"\\u{%04lX}", (unsigned long)cp);
            } else if (cp <= 0xFFFF) {
                smv_wb_put(&b, (WCHAR)cp);
            } else {
                uint32_t v = cp - 0x10000u;
                smv_wb_put(&b, (WCHAR)(0xD800u + (v >> 10)));
                smv_wb_put(&b, (WCHAR)(0xDC00u + (v & 0x3FFu)));
            }
            i += used;
        }
    }
    *out = b.p;
    *out_len = b.len;
    return TRUE;
}

SMV_SESSION_ITEM* smv_session_open(const WCHAR* path_w, int allow_unlocked,
                                   char* err, size_t errcap)
{
    SMV_SESSION_ITEM* it = NULL;
    uint64_t size = 0;
    uint64_t got = 0;
    BOOL inited = FALSE;
    const WCHAR* base;
    size_t name_len;

    if (!path_w || !path_w[0]) {
        smv_seterr(err, errcap, "empty path");
        return NULL;
    }
    it = (SMV_SESSION_ITEM*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*it));
    if (!it) {
        smv_seterr(err, errcap, "out of memory");
        return NULL;
    }
    if (!smv_file_size(path_w, &size, err, errcap)) {
        goto fail;
    }
    if (size > SMV_MAX_OBJECT || size > (uint64_t)SIZE_MAX) {
        smv_seterr(err, errcap,
                   "file is too large for one in-memory object (max %llu bytes)",
                   (unsigned long long)SMV_MAX_OBJECT);
        goto fail;
    }
    base = smv_base_name(path_w);
    name_len = wcslen(base);
    if (name_len >= sizeof(it->name) / sizeof(it->name[0])) {
        name_len = sizeof(it->name) / sizeof(it->name[0]) - 1;
    }
    memcpy(it->name, base, name_len * sizeof(WCHAR));
    it->name[name_len] = 0;

    if (!smv_init(&it->vault, err, errcap)) {
        goto fail;
    }
    inited = TRUE;
    it->vault.quiet = TRUE;
    it->vault.tpm_mode = SMV_TPM_OFF;
    it->vault.allow_unlocked = allow_unlocked ? TRUE : FALSE;

    if (!smv_vault_create(&it->vault, size ? size : 1, FALSE, err, errcap)) {
        goto fail;
    }
    if (!smv_session_load_in_place(it, path_w, &got, err, errcap)) {
        goto fail;
    }

    it->size = got;

    return it;

fail:
    if (inited) {
        smv_cleanup(&it->vault);
    } else {
        SecureZeroMemory(&it->vault, sizeof(it->vault));
    }
    SecureZeroMemory(it->name, sizeof(it->name));
    SecureZeroMemory(it, sizeof(*it));
    HeapFree(GetProcessHeap(), 0, it);
    return NULL;
}

void smv_session_close(SMV_SESSION_ITEM* item)
{
    if (!item) {
        return;
    }
    if (item->vault.exists) {
        smv_vault_release(&item->vault, FALSE);
    }
    smv_cleanup(&item->vault);
    SecureZeroMemory(item->name, sizeof(item->name));
    SecureZeroMemory(item, sizeof(*item));
    HeapFree(GetProcessHeap(), 0, item);
}

const WCHAR* smv_session_name(const SMV_SESSION_ITEM* item)
{
    return item ? item->name : L"";
}

uint64_t smv_session_size(const SMV_SESSION_ITEM* item)
{
    return item ? item->size : 0;
}

const WCHAR* smv_session_sha256(const SMV_SESSION_ITEM* item)
{
    return item ? item->sha256 : L"";
}

uint64_t smv_session_locked_bytes(void)
{
    return (uint64_t)g_locked_bytes;
}

const WCHAR* smv_session_type(const SMV_SESSION_ITEM* item)
{
    return (item && item->type_label[0]) ? item->type_label : L"BIN";
}

const WCHAR* smv_session_detail(const SMV_SESSION_ITEM* item)
{
    return item ? item->type_detail : L"";
}

const uint8_t* smv_session_header(const SMV_SESSION_ITEM* item, size_t* out_len)
{
    if (out_len) {
        *out_len = item ? item->header_len : 0;
    }
    return item ? (const uint8_t*)item->header : NULL;
}

int smv_session_lock_pages_ready(void)
{
    DWORD e = 0;
    return smv_enable_privilege(L"SeLockMemoryPrivilege", &e) ? 1 : 0;
}

int smv_session_get_user_sid(WCHAR* out, size_t cap, char* err, size_t errcap)
{
    return smv_current_user_sid_string(out, cap, err, errcap) ? 1 : 0;
}

int smv_session_grant_lock_pages(const WCHAR* sid_text, char* err, size_t errcap)
{
    return smv_grant_lock_pages_for_sid(sid_text, err, errcap) ? 1 : 0;
}

/*
 * Authenticate and decrypt the vault in place.  On success the data region
 * briefly contains plaintext; smv_session_build_view() must re-encrypt it
 * before returning to its caller.  A failed authentication wipes the object.
 */
static BOOL smv_session_decrypt_in_place(SMV* v, char* err, size_t errcap)
{
    BYTE aad[SMV_AAD_LEN];
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS st;
    ULONG done = 0;

    if (!v || !v->exists) {
        smv_seterr(err, errcap, "no vault exists; create one first");
        return FALSE;
    }
    if (!v->has_data) {
        smv_seterr(err, errcap, "vault is empty; write something first");
        return FALSE;
    }
    if (v->data_len > SMV_MAX_OBJECT) {
        smv_seterr(err, errcap, "stored object exceeds the single-operation CNG limit");
        return FALSE;
    }
    if (!smv_gcm_start(v, v->nonce, &hKey, err, errcap)) {
        return FALSE;
    }
    smv_build_aad(aad, v->nonce, v->data_len);
    ZeroMemory(&auth, sizeof(auth));
    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = v->nonce;
    auth.cbNonce = SMV_NONCE_LEN;
    auth.pbAuthData = aad;
    auth.cbAuthData = SMV_AAD_LEN;
    auth.pbTag = v->tag;
    auth.cbTag = SMV_TAG_LEN;

    st = BCryptDecrypt(hKey,
                       (PUCHAR)(v->data_len ? v->data : NULL), (ULONG)v->data_len,
                       &auth, NULL, 0,
                       (PUCHAR)(v->data_len ? v->data : NULL), (ULONG)v->data_len,
                       &done, 0);
    if (!BCRYPT_SUCCESS(st) || (uint64_t)done != v->data_len) {
        if (st == (NTSTATUS)0xC000A002L) {
            smv_seterr(err, errcap,
                       "AES-GCM authentication failed; stored object was discarded "
                       "(possible corruption or tampering)");
        } else {
            smv_seterr(err, errcap,
                       "AES-256-GCM decryption failed (status 0x%08lX, %lu of %llu bytes); "
                       "stored object was discarded",
                       (unsigned long)st, (unsigned long)done,
                       (unsigned long long)v->data_len);
        }
        smv_gcm_end(v, &hKey);
        smv_vault_wipe_object(v);
        return FALSE;
    }
    smv_gcm_end(v, &hKey);
    SecureZeroMemory(aad, sizeof(aad));
    return TRUE;
}

int smv_session_stream_plaintext(SMV_SESSION_ITEM* item, SMV_SESSION_SINK sink,
                                 void* ctx, char* err, size_t errcap)
{
    SMV* v;
    BOOL sink_ok = FALSE;
    char reenc_err[512];

    if (!item) {
        smv_seterr(err, errcap, "no item");
        return 0;
    }
    if (!sink) {
        smv_seterr(err, errcap, "invalid plaintext sink");
        return 0;
    }
    v = &item->vault;
    if (!v->exists) {
        smv_seterr(err, errcap, "no vault exists; create one first");
        return 0;
    }
    if (!v->has_data) {
        smv_seterr(err, errcap, "vault is empty; write something first");
        return 0;
    }
    if (v->data_len > (uint64_t)SIZE_MAX) {
        smv_seterr(err, errcap, "stored object does not fit in SIZE_T");
        return 0;
    }
    if (!smv_session_decrypt_in_place(v, err, errcap)) {
        return 0;
    }
    sink_ok = sink(ctx, v->data, (size_t)v->data_len) ? TRUE : FALSE;
    if (!sink_ok) {
        smv_seterr(err, errcap, "plaintext consumer failed");
    }
    reenc_err[0] = '\0';
    if (!smv_vault_store(v, v->data, (size_t)v->data_len, reenc_err, sizeof(reenc_err))) {
        smv_vault_wipe_object(v);
        smv_seterr(err, errcap, "failed to re-encrypt after streaming: %s",
                   reenc_err[0] ? reenc_err : "unknown error");
        return 0;
    }
    return sink_ok ? 1 : 0;
}

typedef struct {
    HANDLE handle;
    BOOL failed;
    DWORD error;
} SMV_EXPORT_SINK;

static int smv_export_file_sink(void* ctx, const unsigned char* data, size_t len)
{
    SMV_EXPORT_SINK* sink = (SMV_EXPORT_SINK*)ctx;
    size_t off = 0;

    if (!sink || !sink->handle || sink->handle == INVALID_HANDLE_VALUE) {
        return 0;
    }
    while (off < len) {
        DWORD chunk = (DWORD)((len - off > (64ULL << 20)) ? (64ULL << 20) : (len - off));
        DWORD written = 0;
        if (!WriteFile(sink->handle, data + off, chunk, &written, NULL) ||
            written == 0) {
            sink->failed = TRUE;
            sink->error = GetLastError();
            return 0;
        }
        off += written;
    }
    return 1;
}

int smv_session_export_plaintext(SMV_SESSION_ITEM* item, const WCHAR* path_w,
                                 char* err, size_t errcap)
{
    SMV_EXPORT_SINK sink;
    char wb[256];
    DWORD e;
    int stream_ok;

    if (!item || !path_w || !path_w[0]) {
        smv_seterr(err, errcap, "invalid export arguments");
        return 0;
    }
    ZeroMemory(&sink, sizeof(sink));
    sink.handle = CreateFileW(path_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (sink.handle == INVALID_HANDLE_VALUE) {
        smv_win32_err(err, errcap, GetLastError(), "cannot create export file");
        return 0;
    }
    stream_ok = smv_session_stream_plaintext(item, smv_export_file_sink, &sink,
                                             err, errcap);
    if (!stream_ok && sink.failed) {
        smv_win32_text(sink.error, wb, sizeof(wb));
        smv_seterr(err, errcap,
                   "failed to write exported plaintext (Win32 error %lu: %s)",
                   (unsigned long)sink.error, wb);
    }
    if (stream_ok) {
        if (!FlushFileBuffers(sink.handle)) {
            e = GetLastError();
            smv_win32_text(e, wb, sizeof(wb));
            smv_seterr(err, errcap,
                       "failed to flush exported file (Win32 error %lu: %s)",
                       (unsigned long)e, wb);
            stream_ok = 0;
        }
    }
    CloseHandle(sink.handle);
    if (!stream_ok) {
        DeleteFileW(path_w);
        return 0;
    }
    return 1;
}

int smv_session_build_view(SMV_SESSION_ITEM* item, WCHAR** out, size_t* out_len,
                           char* err, size_t errcap)
{
    SMV* v;
    size_t len = 0;
    BOOL preview_ok = FALSE;
    char reenc_err[512];

    if (!out || !out_len) {
        smv_seterr(err, errcap, "invalid output arguments");
        return 0;
    }
    *out = NULL;
    *out_len = 0;
    if (!item) {
        smv_seterr(err, errcap, "no item");
        return 0;
    }
    v = &item->vault;
    if (!v->exists) {
        smv_seterr(err, errcap, "no vault exists; create one first");
        return 0;
    }
    if (!v->has_data) {
        smv_seterr(err, errcap, "vault is empty; write something first");
        return 0;
    }
    if (v->data_len > (uint64_t)SIZE_MAX) {
        smv_seterr(err, errcap, "stored object does not fit in SIZE_T");
        return 0;
    }
    len = (size_t)v->data_len;

    if (!smv_session_decrypt_in_place(v, err, errcap)) {
        return 0;
    }

    /*
     * From this point the data region contains plaintext.  Build the preview,
     * then always re-encrypt (even if preview allocation failed) before
     * returning.  The next view uses the fresh nonce/tag.
     */
    preview_ok = smv_build_preview(v->data, len, item->size, out, out_len);
    reenc_err[0] = '\0';
    if (!smv_vault_store(v, v->data, len, reenc_err, sizeof(reenc_err))) {
        smv_vault_wipe_object(v);
        if (preview_ok) {
            smv_session_free_view(*out, *out_len);
            *out = NULL;
            *out_len = 0;
        }
        smv_seterr(err, errcap, "failed to re-encrypt after preview: %s",
                   reenc_err[0] ? reenc_err : "unknown error");
        return 0;
    }
    if (!preview_ok) {
        smv_seterr(err, errcap, "out of memory while rendering preview");
        return 0;
    }
    return 1;
}

void smv_session_free_view(WCHAR* text, size_t len)
{
    if (text) {
        SecureZeroMemory(text, (len + 1) * sizeof(WCHAR));
        HeapFree(GetProcessHeap(), 0, text);
    }
}
