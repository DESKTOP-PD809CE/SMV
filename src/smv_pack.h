#ifndef SMV_PACK_H
#define SMV_PACK_H

#include <windows.h>
#include <string>
#include "smv_session.h"

enum {
    SMV_PACK_ZIP = 0,
    SMV_PACK_7Z = 1
};

/*
 * Create a password-protected ("infected") archive of one session item using
 * the embedded 7-Zip standalone tool.  The sample is streamed to 7za through
 * an anonymous pipe; no plaintext sample file is created.  The archive is
 * first written to a temporary sibling file and then atomically moved over
 * archive_path on success.
 *
 * module must contain the IDR_SMV_7ZA resource (the GUI executable).
 */
bool smv_pack_archive(HINSTANCE module, SMV_SESSION_ITEM* item, int format,
                      const wchar_t* archive_path, std::wstring& error);

#endif /* SMV_PACK_H */
