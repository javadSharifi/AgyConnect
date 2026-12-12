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
