#ifndef AppVersion
  #define AppVersion "2.0.0"
#endif
#ifndef ExePath
  #define ExePath "..\..\dist\agyconnect-windows-amd64.exe"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\win-dist"
#endif
#ifndef OutputBase
  #define OutputBase "AgyConnect-Windows-PC-Setup"
#endif
#ifndef ArchAllowed
  #define ArchAllowed "x64compatible"
#endif
#ifndef Arch64Bit
  #define Arch64Bit "x64compatible"
#endif

[Setup]
AppId={{8E7B4E63-6E1A-4D7F-9A4B-3F5D2A9C1B0E}
AppName=AgyConnect
AppVersion={#AppVersion}
AppVerName=AgyConnect {#AppVersion}
AppPublisher=AgyConnect
AppPublisherURL=https://github.com/javadSharifi/AgyConnect
DefaultDirName={autopf}\AgyConnect
DefaultGroupName=AgyConnect
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed={#ArchAllowed}
ArchitecturesInstallIn64BitMode={#Arch64Bit}
SetupIconFile=..\..\assets\icon.ico
UninstallDisplayIcon={app}\agyconnect.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
; Restart Manager handles graceful closes for windowed instances; verify headless
; daemon/watcher shutdown on Windows upgrades before changing to force close.
CloseApplications=yes
CloseApplicationsFilter=agyconnect.exe
RestartApplications=no
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBase}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#ExePath}"; DestDir: "{app}"; DestName: "agyconnect.exe"; Flags: ignoreversion

[Icons]
Name: "{group}\AgyConnect"; Filename: "{app}\agyconnect.exe"
Name: "{group}\{cm:UninstallProgram,AgyConnect}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\AgyConnect"; Filename: "{app}\agyconnect.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\agyconnect.exe"; Description: "{cm:LaunchProgram,AgyConnect}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Stop daemon, uninstall auto-start service, remove shim, and restore OS system proxy before removing files.
Filename: "{app}\agyconnect.exe"; Parameters: "service disable"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "StopService"
Filename: "{app}\agyconnect.exe"; Parameters: "vpn off"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "DisableVPN"
Filename: "{app}\agyconnect.exe"; Parameters: "down"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "StopDaemon"
Filename: "{app}\agyconnect.exe"; Parameters: "shim uninstall"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "RemoveShim"
Filename: "taskkill.exe"; Parameters: "/F /IM agyconnect.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillRemaining"

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  StateDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    StateDir := ExpandConstant('{%USERPROFILE}\.config\agy-proxy');
    if DirExists(StateDir) then
    begin
      if MsgBox('Also remove AgyConnect local state directory (' + StateDir + ')?' + #13#10 + #13#10 +
                'This deletes the local CA certificate/key (ca.pem, ca.key), proxy token, logs, VPN state, and saved account snapshots.' + #13#10 +
                'Note: If you manually imported ca.pem into the Windows Trusted Root store, remove "agy-proxy local CA" using certmgr.msc.',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(StateDir, True, True, True);
      end;
    end;
  end;
end;
