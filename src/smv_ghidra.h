/*
 * Native helper DLL for Ghidra headless integration.
 *
 * This is a thin wrapper around a bundled or installed Ghidra distribution
 * and a locally installed JDK 21.  It does not contain Ghidra itself; the
 * SMV release carries the full Ghidra distribution beside the executable.
 * Use LoadLibrary/GetProcAddress or link against the import library.  All
 * strings are UTF-16 except the UTF-8 error text returned through err.
 */
#ifndef SMV_GHIDRA_H
#define SMV_GHIDRA_H

#include <stddef.h>
#include <wchar.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef SMV_GHIDRA_EXPORTS
#define SMV_GHIDRA_API __declspec(dllexport)
#else
#define SMV_GHIDRA_API
#endif

/* Find a bundled or installed Ghidra root containing support\analyzeHeadless.bat. */
SMV_GHIDRA_API int __cdecl smv_ghidra_find(wchar_t* home, size_t cap,
                                           char* err, size_t errcap);

/*
 * Find a 64-bit JDK 21 (or newer) containing bin\java.exe and bin\javac.exe.
 * JAVA_HOME, JDK_HOME and PATH are checked.  JDK 21 is required by Ghidra
 * 12.2; the JDK itself is not bundled with SMV.
 */
SMV_GHIDRA_API int __cdecl smv_ghidra_find_jdk(wchar_t* home, size_t cap,
                                               char* err, size_t errcap);

/*
 * Import sample_path into a temporary Ghidra project, run analyzeHeadless
 * with the SMVDecompile post-script, and return the decompiled text in
 * *out_text.  *out_text is allocated with GetProcessHeap and must be freed
 * with smv_ghidra_free().
 */
SMV_GHIDRA_API int __cdecl smv_ghidra_decompile(const wchar_t* sample_path,
                                                const wchar_t* ghidra_home,
                                                wchar_t** out_text,
                                                char* err, size_t errcap);

/*
 * Extended variant.  mode 0 = all functions, mode 1 = external entry points
 * (PE exports/main entry) only.  Other values are treated as mode 0.
 */
SMV_GHIDRA_API int __cdecl smv_ghidra_decompile_ex(const wchar_t* sample_path,
                                                   const wchar_t* ghidra_home,
                                                   int mode,
                                                   wchar_t** out_text,
                                                   char* err, size_t errcap);

/*
 * Import sample_path into a persistent Ghidra project at
 * project_dir\project_name.gpr with full analysis, then launch the Ghidra
 * GUI on that project.  The project remains on disk.  The Ghidra GUI uses
 * the normal user profile settings; only JAVA_HOME/PATH are overridden for
 * the child process.
 */
SMV_GHIDRA_API int __cdecl smv_ghidra_gui_import(const wchar_t* sample_path,
                                                 const wchar_t* ghidra_home,
                                                 const wchar_t* project_dir,
                                                 const wchar_t* project_name,
                                                 char* err, size_t errcap);

SMV_GHIDRA_API void __cdecl smv_ghidra_free(wchar_t* text);

#ifdef __cplusplus
}
#endif

#endif /* SMV_GHIDRA_H */
