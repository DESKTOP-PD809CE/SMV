/*
 * SMV security baseline checks.
 *
 * These are best-effort, local, read-only checks.  They are not a
 * vulnerability scanner and do not claim to detect every kernel or firmware
 * weakness.  The GUI runs them at startup, after imports, periodically, and
 * on demand, and keeps the previous result in a small text file.
 */
#ifndef SMV_BASELINE_H
#define SMV_BASELINE_H

#include <string>
#include <vector>

enum SmvBaselineSeverity {
    SMV_BL_PASS = 0,
    SMV_BL_INFO = 1,
    SMV_BL_WARN = 2,
    SMV_BL_FAIL = 3
};

struct SmvBaselineCheck {
    SmvBaselineSeverity severity = SMV_BL_PASS;
    std::wstring id;
    std::wstring title;
    std::wstring detail;
};

struct SmvBaselineReport {
    std::wstring time_text;
    std::wstring text;
    std::wstring issue_signature;
    int passes = 0;
    int warnings = 0;
    int failures = 0;
    std::vector<SmvBaselineCheck> checks;
};

struct SmvTpmInfo {
    bool available = false;
    int tpm_version = 0;             /* TPM_VERSION_12 / TPM_VERSION_20 */
    unsigned int interface_type = 0;
    unsigned int implementation_revision = 0;
    bool wmi_ok = false;
    std::wstring wmi_error;
    std::wstring manufacturer;
    std::wstring manufacturer_version;
    std::wstring spec_version;
    std::wstring version_info;
    std::wstring ppi_version;
    std::wstring pc_client_version;
    std::wstring proof_status;
    std::wstring storage_status;
};

bool smv_baseline_is_admin();

/* Run all checks.  Returns false only if the report could not be constructed. */
bool smv_baseline_collect(SmvBaselineReport& report);

/* Persist or load the previous result.  The state file is plain UTF-8 text. */
bool smv_baseline_save_last(const SmvBaselineReport& report,
                            std::wstring& path, std::wstring& error);
bool smv_baseline_load_last(std::wstring& text, std::wstring& path);

/* Parse a previously saved text report back into checks. */
bool smv_baseline_parse_report(const std::wstring& text, SmvBaselineReport& report);

/* Query TBS plus the Win32_Tpm WMI provider for the TPM details page. */
bool smv_baseline_get_tpm_info(SmvTpmInfo& info);

/* Automatic-check switches (startup / import / periodic). */
bool smv_baseline_load_settings(bool& auto_startup, bool& auto_import,
                                bool& auto_periodic);
bool smv_baseline_save_settings(bool auto_startup, bool auto_import,
                                bool auto_periodic);

/* Format a current report and, if available, the previous report for display. */
std::wstring smv_baseline_format_details(const SmvBaselineReport& current,
                                         const std::wstring& last_text,
                                         const std::wstring& last_path);

#endif /* SMV_BASELINE_H */
