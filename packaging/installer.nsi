Unicode true
!include LogicLib.nsh
Name "sayswhat"
OutFile "${RESULT}"
InstallDir "$LOCALAPPDATA\Programs\sayswhat"
RequestExecutionLevel user
SetCompressor /SOLID lzma
Icon "icon.ico"
UninstallIcon "icon.ico"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "sayswhat"
VIAddVersionKey "FileDescription" "sayswhat"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "MIT"
Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\sayswhat"

Section
  SetOutPath "$INSTDIR"
  ClearErrors
  File "${FROM}\sayswhat-window.exe"
  ${If} ${Errors}
    SetErrorLevel 1
    Abort "Close sayswhat first"
  ${EndIf}
  File "${FROM}\sayswhat.exe"
  File "..\LICENSE"
  File "..\NOTICES"
  CreateShortcut "$SMPROGRAMS\sayswhat.lnk" "$INSTDIR\sayswhat-window.exe"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKCU "${KEY}" "DisplayName" "sayswhat"
  WriteRegStr HKCU "${KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${KEY}" "DisplayIcon" "$INSTDIR\sayswhat-window.exe"
  WriteRegStr HKCU "${KEY}" "Publisher" "umpty"
  WriteRegStr HKCU "${KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${KEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${KEY}" "NoRepair" 1
SectionEnd

Section Uninstall
  ExecWait '"$INSTDIR\sayswhat.exe" restore'
  ExecWait '"$INSTDIR\sayswhat.exe" ca remove' $0
  ${If} $0 <> 0
    SetErrorLevel 1
    Abort "The certificate could not be removed"
  ${EndIf}
  Delete "$INSTDIR\sayswhat-window.exe"
  Delete "$INSTDIR\sayswhat.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\NOTICES"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\sayswhat.lnk"
  DeleteRegKey HKCU "${KEY}"
SectionEnd
