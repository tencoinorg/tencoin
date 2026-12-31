
; Tencoin Core - Windows installer (NSIS 3, https://nsis.sourceforge.io), laid out like the Bitcoin Core installer:
;   $INSTDIR\tencoin-qt.exe            the wallet (the node runs inside it)
;   $INSTDIR\daemon\tencoind.exe       the node without a window
;   $INSTDIR\daemon\tencoin-cli.exe    the command line client
;   $INSTDIR\uninstall.exe             also reachable from the Start menu and from "Installed apps"
; Build with scripts\build-windows.ps1. Result: dist\tencoin-core-1.0.0-win64-setup.exe
; The data directory (%APPDATA%\Tencoin: blocks, wallets, settings) is never touched by the uninstaller.

Unicode true
SetCompressor /SOLID lzma
RequestExecutionLevel admin

!define NAME      "Tencoin Core"
!define VERSION   "1.0.1"
!define PUBLISHER "A.Sh"
!define URL       "https://tencoin.org"
!define RELEASE   "..\target\release"
!define UNKEY     "Software\Microsoft\Windows\CurrentVersion\Uninstall\${NAME}"
!define RUNKEY    "Software\Microsoft\Windows\CurrentVersion\Run"
; the uninstall key of the earlier (Inno Setup) installer
!define OLDKEY    "Software\Microsoft\Windows\CurrentVersion\Uninstall\{6E1B5F0C-3C57-4E0B-9B52-7D2A4C9B1F10}_is1"

!include MUI2.nsh
!include x64.nsh
!include FileFunc.nsh

Name "${NAME}"
BrandingText "${NAME} ${VERSION}"
OutFile "..\dist\tencoin-core-${VERSION}-win64-setup.exe"
InstallDir "$PROGRAMFILES64\Tencoin"
InstallDirRegKey HKLM "Software\${NAME}" "InstallDir"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${NAME}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "${NAME} Setup"
VIAddVersionKey "CompanyName" "${PUBLISHER}"
VIAddVersionKey "LegalCopyright" "Copyright (C) 2026-2027 ${PUBLISHER}"

!define MUI_ICON   "tencoin.ico"
!define MUI_UNICON "tencoin.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Run ${NAME}"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchWallet

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE-MIT"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

; a running program keeps its .exe locked: ask the user to close it instead of leaving a half-installed folder
!macro CheckClosed UN
Function ${UN}CheckClosed
  retry:
  StrCpy $1 "$INSTDIR\tencoin-qt.exe"
  Call ${UN}IsLocked
  StrCmp $2 "1" busy
  StrCpy $1 "$INSTDIR\daemon\tencoind.exe"
  Call ${UN}IsLocked
  StrCmp $2 "1" busy
  Return
  busy:
  MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "${NAME} is running. Close it (File > Exit) and press Retry." /SD IDCANCEL IDRETRY retry
  Abort
FunctionEnd
Function ${UN}IsLocked
  StrCpy $2 "0"
  IfFileExists $1 0 done
  ClearErrors
  FileOpen $0 $1 a
  IfErrors 0 free
  StrCpy $2 "1"
  Goto done
  free:
  FileClose $0
  done:
FunctionEnd
!macroend
!insertmacro CheckClosed ""
!insertmacro CheckClosed "un."

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "${NAME} needs 64-bit Windows."
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext current
FunctionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext current
FunctionEnd

Function LaunchWallet
  ; through Explorer, so that the wallet does not inherit the administrator rights of the installer
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\tencoin-qt.exe"'
FunctionEnd

Section "${NAME} (required)" SecCore
  SectionIn RO
  ReadRegStr $0 HKLM "${OLDKEY}" "QuietUninstallString"
  StrCmp $0 "" +3
    DetailPrint "Removing the previous installation..."
    ExecWait '$0'
  Call CheckClosed

  SetOutPath "$INSTDIR"
  File "${RELEASE}\tencoin-qt.exe"
  File "tencoin.ico"
  File "..\LICENSE-MIT"
  File "..\LICENSE-APACHE"
  File "..\NOTICE"
  File "..\README.md"
  SetOutPath "$INSTDIR\daemon"
  File "${RELEASE}\tencoind.exe"
  File "${RELEASE}\tencoin-cli.exe"
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  CreateDirectory "$SMPROGRAMS\${NAME}"
  CreateShortcut "$SMPROGRAMS\${NAME}\${NAME}.lnk" "$INSTDIR\tencoin-qt.exe"
  CreateShortcut "$SMPROGRAMS\${NAME}\Uninstall ${NAME}.lnk" "$INSTDIR\uninstall.exe"

  WriteRegStr HKLM "Software\${NAME}" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${UNKEY}" "DisplayName" "${NAME}"
  WriteRegStr HKLM "${UNKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNKEY}" "Publisher" "${PUBLISHER}"
  WriteRegStr HKLM "${UNKEY}" "URLInfoAbout" "${URL}"
  WriteRegStr HKLM "${UNKEY}" "DisplayIcon" "$INSTDIR\tencoin.ico"
  WriteRegStr HKLM "${UNKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNKEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNKEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKLM "${UNKEY}" "EstimatedSize" "$0"
SectionEnd

Section "Desktop shortcut" SecDesktop
  CreateShortcut "$DESKTOP\${NAME}.lnk" "$INSTDIR\tencoin-qt.exe"
SectionEnd

Section "Allow through Windows Firewall (port 10110)" SecFirewall
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="${NAME} P2P"'
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="${NAME} P2P" dir=in action=allow protocol=TCP localport=10110 program="$INSTDIR\tencoin-qt.exe"'
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="${NAME} P2P" dir=in action=allow protocol=TCP localport=10110 program="$INSTDIR\daemon\tencoind.exe"'
SectionEnd

Section /o "Start when Windows starts" SecStartup
  WriteRegStr HKLM "${RUNKEY}" "${NAME}" '"$INSTDIR\tencoin-qt.exe"'
SectionEnd

Section "Add tencoin-cli to the PATH" SecPath
  nsExec::ExecToLog `powershell -NoProfile -Command "$$d='$INSTDIR\daemon'; $$p=[Environment]::GetEnvironmentVariable('Path','Machine'); if (($$p -split ';') -notcontains $$d) { [Environment]::SetEnvironmentVariable('Path', $$p.TrimEnd(';') + ';' + $$d, 'Machine') }"`
SectionEnd

Section "Uninstall"
  Call un.CheckClosed
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="${NAME} P2P"'
  nsExec::ExecToLog `powershell -NoProfile -Command "$$d='$INSTDIR\daemon'; $$p=[Environment]::GetEnvironmentVariable('Path','Machine'); if (($$p -split ';') -contains $$d) { [Environment]::SetEnvironmentVariable('Path', ((($$p -split ';') | Where-Object { $$_ -ne $$d }) -join ';'), 'Machine') }"`

  Delete "$INSTDIR\tencoin-qt.exe"
  Delete "$INSTDIR\tencoin.ico"
  Delete "$INSTDIR\LICENSE-MIT"
  Delete "$INSTDIR\LICENSE-APACHE"
  Delete "$INSTDIR\NOTICE"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\daemon\tencoind.exe"
  Delete "$INSTDIR\daemon\tencoin-cli.exe"
  RMDir "$INSTDIR\daemon"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\${NAME}\${NAME}.lnk"
  Delete "$SMPROGRAMS\${NAME}\Uninstall ${NAME}.lnk"
  RMDir "$SMPROGRAMS\${NAME}"
  Delete "$DESKTOP\${NAME}.lnk"
  DeleteRegValue HKLM "${RUNKEY}" "${NAME}"
  DeleteRegKey HKLM "${UNKEY}"
  DeleteRegKey HKLM "Software\${NAME}"
SectionEnd
