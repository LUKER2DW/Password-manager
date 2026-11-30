; Vault's installer for Windows (Inno Setup 6: free, its licence has no fee; WiX 6+ binaries
; carry a paid maintenance fee). Built by .github/workflows/release.yml, or by hand:
;
;   iscc /DVersion=0.5.1 /DBin=..\..\..\target\release /DOut=..\..\..\target\installer vault.iss
;
; It installs for the whole computer into C:\Program Files\Vault (administrators only can change
; it, so a program running as the user can't replace Vault), with:
;   - vault-desktop.exe (the app, also the browser extension's native host) and
;     vault-updater.exe (the update service), always;
;   - vault.exe (the `vault` command) if chosen (on by default), and on PATH if chosen too
;     (off by default); a later install without them removes them;
;   - the update service VaultUpdater (LocalSystem, started at boot), which installs new
;     releases (docs/ARCHITECTURE.md, "Three ways to run it"; THREAT_MODEL.md §2.2);
;   - HKLM\Software\Vault\InstallDir (how the app knows it is installed) and the machine-wide
;     update choices under HKLM\Software\Vault\Updates (kept as they are on an upgrade);
;   - a Start menu shortcut, and a desktop one if chosen.
; An upgrade keeps the earlier install's choices (the update service's runs silently).
; The uninstaller removes all of it, and for the user who uninstalls, what the app registered
; for them (start at sign-in, .vault files, the browser extension's host, SSH_AUTH_SOCK) when it
; names this installation. Each user's own files (%LOCALAPPDATA%\vault) and vaults are kept.
;
; Code signing (docs/CODE_SIGNING.md, pending): pass /DSignTool=<name> with a SignTool of that
; name configured in ISCC (/S), and the installer, its uninstaller and the programs it carries
; are signed as they are built. The programs themselves are signed before (release.yml).

#ifndef Version
  #error Pass the version: iscc /DVersion=x.y.z vault.iss
#endif
#ifndef Bin
  #define Bin "..\..\..\target\release"
#endif
#ifndef Out
  #define Out "..\..\..\target\installer"
#endif

#define AppName "Vault"
#define Repository "https://github.com/LUKER2DW/Password-manager"
#define Service "VaultUpdater"

[Setup]
; The installer speaks Windows' own display language (Brazilian Portuguese or English) without
; asking: the app has a language setting of its own, and an update installs silently anyway.
ShowLanguageDialog=no
LanguageDetectionMethod=uilanguage
; Never change the AppId: it is how an upgrade finds the installed copy.
AppId={{3194C592-B53E-4E41-A079-E020E2225604}
AppName={#AppName}
AppVersion={#Version}
AppVerName={#AppName} {#Version}
AppPublisher=The Vault project
AppPublisherURL={#Repository}
AppSupportURL={#Repository}/issues
AppUpdatesURL={#Repository}/releases
AppCopyright=GPL-3.0-or-later
VersionInfoVersion={#Version}.0
VersionInfoProductName={#AppName}
VersionInfoDescription=Vault password manager setup
DefaultDirName={autopf}\Vault
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
UsePreviousAppDir=yes
DirExistsWarning=no
; For the whole computer, into Program Files: administrators only.
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
; Light: one solid LZMA2 block, only the files listed below.
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes
OutputDir={#Out}
OutputBaseFilename=Vault-Setup-{#Version}
SetupIconFile=..\assets\app.ico
UninstallDisplayIcon={app}\vault-desktop.exe
UninstallDisplayName={#AppName}
WizardStyle=modern
; A copy of Vault still running is closed first (the update service installs only once none
; runs; /FORCECLOSEAPPLICATIONS covers a browser's native host started meanwhile).
CloseApplications=yes
RestartApplications=no
CloseApplicationsFilter=*.exe
; PATH may change (the `vault` command), and Windows is told.
ChangesEnvironment=yes
SetupLogging=yes
#ifdef SignTool
SignTool={#SignTool}
SignedUninstaller=yes
#endif

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "ptbr"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[CustomMessages]
en.DesktopShortcut=Create a desktop shortcut
ptbr.DesktopShortcut=Criar um atalho na área de trabalho
en.CliGroup=The vault command:
ptbr.CliGroup=O comando vault:
en.Cli=Install the vault command (vault.exe)
ptbr.Cli=Instalar o comando vault (vault.exe)
en.CliOnPath=Add it to PATH (for every user)
ptbr.CliOnPath=Adicioná-lo ao PATH (para todos os usuários)
en.ServiceName=Vault update service
ptbr.ServiceName=Serviço de atualização do Vault
en.ServiceText=Looks for new releases of Vault on GitHub and installs them, signed by the project's key.
ptbr.ServiceText=Procura novas versões do Vault no GitHub e as instala, assinadas pela chave do projeto.
en.UpdatesNote=Vault's update service looks for a new release on GitHub every hour (one anonymous request, nothing about your vaults) and installs it once Vault is closed. Settings → About in Vault turns either off, for everyone on this computer.
ptbr.UpdatesNote=O serviço de atualização do Vault procura uma nova versão no GitHub a cada hora (um pedido anônimo, nada sobre seus cofres) e a instala quando o Vault está fechado. Configurações → Sobre, no Vault, desliga qualquer um dos dois, para todos neste computador.
en.ServiceFailed=The update service couldn't be set up (sc.exe answered %1). Vault works, but updates won't install by themselves; installing again may fix it.
ptbr.ServiceFailed=Não foi possível configurar o serviço de atualização (sc.exe respondeu %1). O Vault funciona, mas as atualizações não serão instaladas sozinhas; instalar de novo pode resolver.

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopShortcut}"; Flags: unchecked
; The `vault` command (on by default: earlier versions always installed it), and PATH only
; with it. Never rename these: an upgrade finds the earlier choices by their names.
Name: "cli"; Description: "{cm:Cli}"; GroupDescription: "{cm:CliGroup}"
Name: "cli\path"; Description: "{cm:CliOnPath}"; Flags: unchecked

[Files]
Source: "{#Bin}\vault-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bin}\vault.exe"; DestDir: "{app}"; Flags: ignoreversion; Tasks: cli
Source: "{#Bin}\vault-updater.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Dirs]
; The update service's folder, made by an administrator (the service then gives it an access
; list of SYSTEM and Administrators only, and refuses it if someone else owns it).
Name: "{commonappdata}\Vault"

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\vault-desktop.exe"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\vault-desktop.exe"; Tasks: desktopicon

[Registry]
; How the app knows it is installed (vault_platform::install_mode).
Root: HKLM; Subkey: "Software\Vault"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletekey
; The computer's update choices: on by default, kept as they are on an upgrade.
Root: HKLM; Subkey: "Software\Vault\Updates"; ValueType: dword; ValueName: "CheckAutomatically"; ValueData: "1"; Flags: createvalueifdoesntexist
Root: HKLM; Subkey: "Software\Vault\Updates"; ValueType: dword; ValueName: "InstallAutomatically"; ValueData: "1"; Flags: createvalueifdoesntexist
; The `vault` command on PATH, when chosen.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: cli; Check: AddToPath

[InstallDelete]
; The `vault` command left out of this install: an earlier install's copy goes.
Type: files; Name: "{app}\vault.exe"; Tasks: not cli

[Run]
Filename: "{app}\vault-desktop.exe"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\net.exe"; Parameters: "stop {#Service}"; Flags: runhidden waituntilterminated; RunOnceId: "StopService"
Filename: "{sys}\sc.exe"; Parameters: "delete {#Service}"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteService"

[Code]
const
  Directory = $10;
  ReparsePoint = $400;

var
  { Whether the install before this one (0.6.0) put the `vault` command on PATH, under the
    task's former name `clipath`: read once at the start, before this install records its
    own choices in the same place. }
  PathBefore: Boolean;

function InitializeSetup(): Boolean;
var
  Tasks: string;
begin
  PathBefore := RegQueryStringValue(HKLM, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{3194C592-B53E-4E41-A079-E020E2225604}_is1', 'Inno Setup: Selected Tasks', Tasks)
    and (Pos(',clipath,', ',' + Lowercase(Tasks) + ',') > 0);
  Result := True;
end;

{ The `vault` command on PATH: chosen now, or chosen under the former name before (an upgrade
  that asks nothing keeps it). }
function PathChosen(): Boolean;
begin
  Result := WizardIsTaskSelected('cli\path') or (WizardSilent() and WizardIsTaskSelected('cli') and PathBefore);
end;

{ Whether `Dir` is not on the machine's PATH yet. }
function NotOnPath(Dir: string): Boolean;
var
  Path: string;
begin
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Path) then
    Result := True
  else
    Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Path) + ';') = 0;
end;

{ Whether this install adds its folder to PATH: chosen, and not there yet. }
function AddToPath(): Boolean;
begin
  Result := PathChosen() and NotOnPath(ExpandConstant('{app}'));
end;

{ Runs a program of System32 and answers its exit code (-1 when it didn't start). }
function RunSystem(Program_, Params: string): Integer;
var
  Code: Integer;
begin
  if Exec(ExpandConstant('{sys}\') + Program_, Params, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Result := Code
  else
    Result := -1;
end;

{ Before files are replaced: the update service stopped (when the service itself started this
  installer, it ends and this installer goes on). }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  RunSystem('net.exe', 'stop {#Service}');
  Result := '';
end;

{ The update service made, or pointed at this installation again, then started. }
procedure SetUpService();
var
  BinPath: string;
  Code: Integer;
begin
  BinPath := '"\"' + ExpandConstant('{app}') + '\vault-updater.exe\" service"';
  Code := RunSystem('sc.exe', 'config {#Service} binPath= ' + BinPath + ' start= auto obj= LocalSystem');
  if Code <> 0 then
    Code := RunSystem('sc.exe', 'create {#Service} binPath= ' + BinPath + ' start= auto obj= LocalSystem DisplayName= "' + CustomMessage('ServiceName') + '"');
  if Code <> 0 then
  begin
    SuppressibleMsgBox(FmtMessage(CustomMessage('ServiceFailed'), [IntToStr(Code)]), mbError, MB_OK, IDOK);
    exit;
  end;
  RunSystem('sc.exe', 'description {#Service} "' + CustomMessage('ServiceText') + '"');
  { Started again a minute after it fails, twice; the count clears after a day. }
  RunSystem('sc.exe', 'failure {#Service} reset= 86400 actions= restart/60000/restart/60000//');
  RunSystem('net.exe', 'start {#Service}');
end;

{ The last page says what the update service does. }
procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpSelectTasks) and PathBefore and WizardIsTaskSelected('cli') then
    WizardSelectTasks('cli\path');
  if CurPageID = wpFinished then
    WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 + CustomMessage('UpdatesNote');
end;

procedure RemoveFromPath(); forward;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    { PATH left out of this install: an earlier install's entry goes. }
    if not PathChosen() then
      RemoveFromPath();
    SetUpService();
  end;
end;

{ Whether `Path` is a folder that is not a link (a junction or a symbolic link): the
  uninstaller never deletes through a link someone put in the service's folder's place. }
function IsPlainFolder(Path: string): Boolean;
var
  Found: TFindRec;
begin
  Result := False;
  if FindFirst(Path, Found) then
  begin
    try
      Result := ((Found.Attributes and Directory) <> 0) and ((Found.Attributes and ReparsePoint) = 0);
    finally
      FindClose(Found);
    end;
  end;
end;

{ A per-user registry value removed when it names this installation. }
procedure RemoveIfOurs(Key, Name: string);
var
  Value: string;
begin
  if RegQueryStringValue(HKCU, Key, Name, Value) and (Pos(Uppercase(ExpandConstant('{app}')), Uppercase(Value)) > 0) then
    RegDeleteValue(HKCU, Key, Name);
end;

{ A per-user key removed when its default value names this installation. }
procedure RemoveKeyIfOurs(Key, Probe: string);
var
  Value: string;
begin
  if RegQueryStringValue(HKCU, Probe, '', Value) and (Pos(Uppercase(ExpandConstant('{app}')), Uppercase(Value)) > 0) then
    RegDeleteKeyIncludingSubkeys(HKCU, Key);
end;

{ The uninstalling user's registrations that name this installation: what the app wrote for
  them (Settings). Other users' stay until they turn them off; they point at a program that is
  gone, which Windows and the browsers ignore. }
procedure RemoveUserRegistrations();
var
  Value: string;
begin
  RemoveIfOurs('Software\Microsoft\Windows\CurrentVersion\Run', 'PasswordVault');
  RemoveKeyIfOurs('Software\Classes\PasswordVault.Vault', 'Software\Classes\PasswordVault.Vault\shell\open\command');
  RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Classes\Applications\vault-desktop.exe');
  RegDeleteValue(HKCU, 'Software\Classes\.vault\OpenWithProgids', 'PasswordVault.Vault');
  if RegQueryStringValue(HKCU, 'Software\Classes\.vault', '', Value) and (Value = 'PasswordVault.Vault') then
    RegDeleteValue(HKCU, 'Software\Classes\.vault', '');
  { The browser extension's native host: its manifests are in the user's own folder. }
  RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Google\Chrome\NativeMessagingHosts\vault.desktop.browser_host');
  RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Microsoft\Edge\NativeMessagingHosts\vault.desktop.browser_host');
  RegDeleteKeyIncludingSubkeys(HKCU, 'Software\Mozilla\NativeMessagingHosts\vault.desktop.browser_host');
  { SSH_AUTH_SOCK, when it names the app's own agent pipe. }
  if RegQueryStringValue(HKCU, 'Environment', 'SSH_AUTH_SOCK', Value) and (Pos('VAULT', Uppercase(Value)) > 0) then
    RegDeleteValue(HKCU, 'Environment', 'SSH_AUTH_SOCK');
end;

{ This installation taken off the machine's PATH. }
procedure RemoveFromPath();
var
  Path, Dir: string;
  At: Integer;
begin
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Path) then
    exit;
  Dir := ExpandConstant('{app}');
  At := Pos(';' + Uppercase(Dir), Uppercase(Path));
  if At > 0 then
  begin
    Delete(Path, At, Length(Dir) + 1);
    RegWriteExpandStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Path);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Folder: string;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    RemoveFromPath();
    RemoveUserRegistrations();
    { The service's downloads and its folder, unless one of them is a link. }
    Folder := ExpandConstant('{commonappdata}\Vault');
    if IsPlainFolder(Folder) and ((not DirExists(Folder + '\updates')) or IsPlainFolder(Folder + '\updates')) then
      DelTree(Folder, True, True, True);
  end;
end;
