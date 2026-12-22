#define MyAppName "RKN, Nice Try VPN"
#ifndef MyAppVersion
  #define MyAppVersion "1.3.2"
#endif
#ifndef OutputDirPath
  #define OutputDirPath "..\dist"
#endif
#ifndef OutputName
  #define OutputName "RKN-Nice-Try-VPN-Setup-" + MyAppVersion + "-x64"
#endif
#define MyAppPublisher "Beround-1"
#define MyAppURL "https://github.com/Beround-1/RKN-Nice-Try-VPN"
#define MyAppExeName "aether-vpn.exe"

[Setup]
AppId={{9E7A4C22-6D13-4F81-98E2-31A4D7C09B21}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={localappdata}\Programs\AetherVPN
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDirPath}
OutputBaseFilename={#OutputName}
SetupIconFile=aether.ico
UninstallDisplayIcon={app}\aether.ico
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "stage\x64\cores\sing-box.exe"; DestDir: "{app}\cores"; Flags: ignoreversion
Source: "stage\x64\cores\xray.exe"; DestDir: "{app}\cores"; Flags: ignoreversion
Source: "stage\x64\cores\libcronet.dll"; DestDir: "{app}\cores"; Flags: ignoreversion
Source: "stage\x64\cores\xray-LICENSE.txt"; DestDir: "{app}\cores"; Flags: ignoreversion
Source: "stage\x64\cores\sing-box-LICENSE.txt"; DestDir: "{app}\cores"; Flags: ignoreversion
Source: "stage\x64\cores\Sources.txt"; DestDir: "{app}\cores"; Flags: ignoreversion
Source: "stage\x64\aether-vpn.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "stage\x64\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "aether.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\aether.ico"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"; IconFilename: "{app}\aether.ico"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\aether.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
