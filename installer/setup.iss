; Script Inno Setup 6 — Installateur complet LiveCastProbe + FFmpeg intégré
#define MyAppName "LiveCastProbe"
#define MyAppVersion "1.3.0"
#define MyAppPublisher "LiveCastProbe Open Source Project"
#define MyAppExeName "LiveCastProbe.exe"

[Setup]
AppId={{B49E1C72-8A34-4E59-9D11-7C2F6A80E315}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
OutputDir=..\release_output
OutputBaseFilename=LiveCastProbe-Setup-v{#MyAppVersion}
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
UninstallDisplayIcon={app}\{#MyAppExeName}
ChangesEnvironment=yes

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "Créer un raccourci sur le Bureau"; GroupDescription: "Raccourcis :"
Name: "addffmpegpath"; Description: "Ajouter également FFmpeg au PATH Windows (rend la commande 'ffmpeg' utilisable partout sur ce PC)"; GroupDescription: "Composants supplémentaires :"; Flags: checkedonce

[Files]
Source: "..\dist\LiveCastProbe\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\README.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\README_LOGICIEL.md"; DestDir: "{app}\docs"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Manuel du logiciel (README)"; Filename: "{app}\docs\README_LOGICIEL.md"
Name: "{group}\Désinstaller {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Lancer {#MyAppName} maintenant"; Flags: nowait postinstall skipifsilent

[Code]
const
  EnvKeyMachine = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
  EnvKeyUser = 'Environment';

function NeedsAddPath(Param: string; RootKey: Integer; SubKey: string): boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(RootKey, SubKey, 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Param) + ';', ';' + Uppercase(OrigPath) + ';') = 0;
end;

procedure AddDirToPath(DirPath: string);
var
  RootKey: Integer;
  SubKey, OrigPath: string;
begin
  if IsAdminInstallMode then
  begin
    RootKey := HKLM;
    SubKey := EnvKeyMachine;
  end
  else
  begin
    RootKey := HKCU;
    SubKey := EnvKeyUser;
  end;

  if NeedsAddPath(DirPath, RootKey, SubKey) then
  begin
    if not RegQueryStringValue(RootKey, SubKey, 'Path', OrigPath) then
      OrigPath := '';
    if (OrigPath <> '') and (OrigPath[Length(OrigPath)] <> ';') then
      OrigPath := OrigPath + ';';
    OrigPath := OrigPath + DirPath;
    RegWriteExpandStringValue(RootKey, SubKey, 'Path', OrigPath);
  end;
end;

procedure RemoveDirFromPath(DirPath: string);
var
  RootKey: Integer;
  SubKey, OrigPath, Target: string;
  P: Integer;
begin
  if IsAdminInstallMode then
  begin
    RootKey := HKLM;
    SubKey := EnvKeyMachine;
  end
  else
  begin
    RootKey := HKCU;
    SubKey := EnvKeyUser;
  end;

  if not RegQueryStringValue(RootKey, SubKey, 'Path', OrigPath) then
    exit;

  Target := ';' + DirPath;
  P := Pos(Uppercase(Target), Uppercase(OrigPath));
  if P > 0 then
  begin
    Delete(OrigPath, P, Length(Target));
    RegWriteExpandStringValue(RootKey, SubKey, 'Path', OrigPath);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addffmpegpath') then
  begin
    AddDirToPath(ExpandConstant('{app}\bin'));
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    RemoveDirFromPath(ExpandConstant('{app}\bin'));
  end;
end;
