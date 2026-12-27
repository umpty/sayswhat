[Setup]
AppId=sayswhat
AppName=sayswhat
AppVersion={#VERSION}
AppPublisher=umpty
AppPublisherURL=https://github.com/umpty/sayswhat
VersionInfoVersion={#VERSION}
DefaultDirName={localappdata}\Programs\sayswhat
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
MinVersion=10.0
ArchitecturesAllowed={#ARCH}
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\sayswhat-window.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
OutputDir=..\dist
OutputBaseFilename={#RESULT}

[Files]
Source: "..\target\{#TARGET}\release\sayswhat.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\{#TARGET}\release\sayswhat-window.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\NOTICES"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\sayswhat"; Filename: "{app}\sayswhat-window.exe"

[Code]
function Run(Words: String): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{app}\sayswhat.exe'), Words, '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

function InitializeUninstall(): Boolean;
begin
  Result := Run('restore') and Run('ca remove');
  if not Result then
    SuppressibleMsgBox('The certificate or the proxy setting could not be removed. Run "sayswhat ca remove" to see why.', mbError, MB_OK, IDOK);
end;
