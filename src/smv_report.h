#ifndef SMV_REPORT_H
#define SMV_REPORT_H

#include <string>
#include "smv_session.h"

enum SmvReportTarget {
    SMV_REPORT_OUTLOOK = 0,
    SMV_REPORT_HUORONG = 1,
    SMV_REPORT_360 = 2,
    SMV_REPORT_MICROSOFT = 3
};

/*
 * Build a prefilled false-negative report template for target.
 *
 * Email targets (Outlook, Huorong, 360) produce a percent-encoded mailto:
 * URL in mailto_url and leave web_url empty.  Microsoft Defender uses a web
 * submission portal, so web_url is set and mailto_url is empty.
 * subject and body always contain the unencoded template.  For Outlook the
 * recipient is intentionally blank; Huorong/360 use the vendor's sample
 * submission email address.
 *
 * archive_path may be empty; if present, its basename is used rather than a
 * long full path, keeping mailto URLs reasonably short.
 */
bool smv_report_compose(SmvReportTarget target, const SMV_SESSION_ITEM* item,
                        const wchar_t* archive_path,
                        std::wstring& subject, std::wstring& body,
                        std::wstring& mailto_url, std::wstring& web_url,
                        std::wstring& error);

#endif /* SMV_REPORT_H */
