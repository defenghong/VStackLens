#define MyAppName "VStackLens"
#define MyAppVersion "0.3.2"
#define MyAppPublisher "VStackLens"
#define MyAppExeName "VStackLens.exe"
#define MySourceDir "..\..\dist\VStackLens"
#define MyAppIcon "..\..\src\vstacklens\assets\icons\vstacklens.ico"

[Setup]
AppId={{9C640561-1635-435F-8372-786DB26012E7}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\VStackLens
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir=..\..\dist\installer
OutputBaseFilename=VStackLens-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
MinVersion=10.0.14393
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline
WizardStyle=modern
SetupIconFile={#MyAppIcon}
UninstallDisplayIcon={app}\{#MyAppExeName}

[Files]
Source: "{#MySourceDir}\*"; DestDir: "{app}"; Excludes: "\_internal\rulepacks\deep-kb-v0\*"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#MySourceDir}\_internal\rulepacks\deep-kb-v0\*"; DestDir: "{app}\rulepacks\deep-kb-v0"; Flags: ignoreversion recursesubdirs createallsubdirs

[InstallDelete]
; Remove files left by earlier contaminated onedir builds before an in-place upgrade.
; Only bundled rulepack directories are replaced; per-user data stays outside {app}.
Type: filesandordirs; Name: "{app}\_internal\rulepacks\builtin-vsphere-v1"
Type: filesandordirs; Name: "{app}\_internal\rulepacks\builtin-hcl-v1"
Type: filesandordirs; Name: "{app}\_internal\rulepacks\deep-kb-v0"
Type: filesandordirs; Name: "{app}\rulepacks\deep-kb-v0"
Type: files; Name: "{app}\_internal\api-ms-win-*.dll"
Type: files; Name: "{app}\_internal\ext-ms-win-*.dll"
Type: files; Name: "{app}\_internal\VCRUNTIME140.dll"
Type: files; Name: "{app}\_internal\VCRUNTIME140_1.dll"
Type: files; Name: "{app}\_internal\ucrtbase.dll"
Type: files; Name: "{app}\_internal\icuuc.dll"
Type: files; Name: "{app}\_internal\icudt*.dll"
Type: files; Name: "{app}\_internal\libcrypto-3-x64.dll"
Type: files; Name: "{app}\_internal\libssl-3-x64.dll"

[Icons]
Name: "{group}\VStackLens"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\VStackLens"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#MyAppExeName}"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,VStackLens}"; Flags: nowait postinstall skipifsilent

[Code]
var DeleteLocalData: Boolean;

function GetFileAttributesW(lpFileName: String): Cardinal;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function SafeLocalTree(const Root: String): Boolean;
var Rec: TFindRec; Path: String;
begin
  Result := True;
  if (GetFileAttributesW(Root) and $400) <> 0 then begin Result := False; exit; end;
  if FindFirst(AddBackslash(Root) + '*', Rec) then begin
    try
      repeat
        if (Rec.Name <> '.') and (Rec.Name <> '..') then begin
          Path := AddBackslash(Root) + Rec.Name;
          if (Rec.Attributes and $400) <> 0 then begin Result := False; exit; end;
          if (Rec.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
            if not SafeLocalTree(Path) then begin Result := False; exit; end;
        end;
      until not FindNext(Rec);
    finally
      FindClose(Rec);
    end;
  end else Result := False;
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  DeleteLocalData := False;
  if not UninstallSilent then
    DeleteLocalData := MsgBox('是否同时删除当前 Windows 用户的 VStackLens 默认本地数据？此操作不可恢复。自定义路径中的文件不会被删除。', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var Root: String;
begin
  if (CurUninstallStep = usPostUninstall) and DeleteLocalData then begin
    Root := ExpandConstant('{localappdata}\VStackLens');
    if DirExists(Root) then begin
      if not SafeLocalTree(Root) then
        MsgBox('本地数据目录包含链接，出于安全原因未自动删除，请手动核对。', mbError, MB_OK)
      else if not DelTree(Root, True, True, True) then
        MsgBox('本地数据未能完全删除，请检查是否仍被占用。', mbError, MB_OK);
    end;
  end;
end;
