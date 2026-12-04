; Vault's installer for Windows (Inno Setup 6: free, its licence has no fee; WiX 6+ binaries
; carry a paid maintenance fee). Built by .github/workflows/release.yml, or by hand:
;
;   iscc /DVersion=0.5.1 /DBin=..\..\..\target\release /DOut=..\..\..\target\installer vault.iss
;
; It installs for the whole computer into C:\Program Files\Vault (administrators only can change
; it, so a program running as the user can't replace Vault), with:
;   - vault-desktop.exe (the app, also the browser extension's native host) and
;     vault-updater.exe (the update service), always;
;   - the add-ons chosen on the Add-ons page (a later install without one removes it):
;     - the browser extension's link (on by default), recorded under
;       HKLM\Software\Vault\Addons (BrowserExtension, 1 or 0): left out, the app never
;       answers a browser (vault_platform::install_mode::addons);
;     - vault.exe, the `vault` command (on by default), and on PATH if chosen too (off);
;     - vault-mcp.exe, the MCP server AI agents use (off by default): the app answers only
;       this one, in its own folder;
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
DefaultDirName={commonpf64}\Vault
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
UsePreviousAppDir=no
DisableDirPage=yes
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
en.AddonsTitle=Add-ons
ptbr.AddonsTitle=Complementos
en.AddonsDescription=Choose which tools to install with Vault.
ptbr.AddonsDescription=Escolha as ferramentas que deseja instalar com o Vault.
en.AddonsHint=Run Setup again to add or remove these tools.
ptbr.AddonsHint=Você pode adicionar ou remover essas ferramentas executando o instalador novamente.
en.ShortcutTitle=Desktop shortcut
ptbr.ShortcutTitle=Atalho na área de trabalho
en.ShortcutDescription=Choose whether to add Vault to your desktop.
ptbr.ShortcutDescription=Escolha se deseja adicionar o Vault à área de trabalho.
en.UpdateTitle=Update Vault
ptbr.UpdateTitle=Atualizar o Vault
en.UpdateDescription=Vault %1 is installed in %2.
ptbr.UpdateDescription=O Vault %1 está instalado em %2.
en.KeepOptions=Keep my installation settings
ptbr.KeepOptions=Manter minhas configurações de instalação
en.ChangeOptions=Change installation settings
ptbr.ChangeOptions=Alterar as configurações de instalação
en.NoShortcut=No desktop shortcut
ptbr.NoShortcut=Sem atalho na área de trabalho
en.Browser=Browser extension link: Chrome, Edge and Firefox fill and save logins through Vault
ptbr.Browser=Ligação com a extensão do navegador: Chrome, Edge e Firefox preenchem e salvam logins pelo Vault
en.Cli=The vault command (vault.exe), for terminals and scripts
ptbr.Cli=O comando vault (vault.exe), para terminais e scripts
en.CliOnPath=Add it to PATH (for every user)
ptbr.CliOnPath=Adicioná-lo ao PATH (para todos os usuários)
en.Mcp=MCP server for AI agents (vault-mcp.exe): agents such as Claude Code sign in for you without seeing a password
ptbr.Mcp=Servidor MCP para agentes de IA (vault-mcp.exe): agentes como o Claude Code entram por você sem ver nenhuma senha
en.ServiceName=Vault update service
ptbr.ServiceName=Serviço de atualização do Vault
en.ServiceText=Looks for new releases of Vault on GitHub and installs them, signed by the project's key.
ptbr.ServiceText=Procura novas versões do Vault no GitHub e as instala, assinadas pela chave do projeto.
en.UpdatesNote=Vault's update service looks for a new release on GitHub every hour (one anonymous request, nothing about your vaults) and installs it once Vault is closed. Settings → About in Vault turns either off, for everyone on this computer.
ptbr.UpdatesNote=O serviço de atualização do Vault procura uma nova versão no GitHub a cada hora (um pedido anônimo, nada sobre seus cofres) e a instala quando o Vault está fechado. Configurações → Sobre, no Vault, desliga qualquer um dos dois, para todos neste computador.
en.ServiceFailed=The update service couldn't be set up (sc.exe answered %1). Vault works, but updates won't install by themselves; installing again may fix it.
ptbr.ServiceFailed=Não foi possível configurar o serviço de atualização (sc.exe respondeu %1). O Vault funciona, mas as atualizações não serão instaladas sozinhas; instalar de novo pode resolver.

en.ProgramBusy=Setup could not replace %1. Quit Vault from the notification area, close any Vault command or MCP client still using this installation, and try again.
ptbr.ProgramBusy=O instalador não conseguiu substituir %1. Encerre o Vault pela área de notificação, feche qualquer comando do Vault ou cliente MCP que ainda use esta instalação e tente novamente.

en.UpdaterBusy=The update service is still using %1. Stop VaultUpdater and retry.
ptbr.UpdaterBusy=O serviço de atualização ainda está usando %1. Pare o VaultUpdater e tente novamente.
en.UnsafeInstallPath=Setup needs the protected Vault folder under Program Files. It could not verify the folder's owner and permissions. Vault data was left in place.
ptbr.UnsafeInstallPath=O instalador precisa da pasta protegida do Vault em Arquivos de Programas. Não foi possível verificar o proprietário e as permissões da pasta. Os dados do Vault foram mantidos.

en.VaultsTitle=Vault folder
ptbr.VaultsTitle=Pasta dos cofres
en.VaultsDescription=Choose where new vaults are created for your Windows account.
ptbr.VaultsDescription=Escolha onde criar novos cofres para sua conta do Windows.
en.VaultsOption=Use Documents\Vaults for new vaults
ptbr.VaultsOption=Usar Documentos\Vaults para novos cofres
en.VaultsHint=The folder grants access to your account, administrators and Windows. If Documents is synced, its provider may copy the encrypted vault files.
ptbr.VaultsHint=A pasta permite acesso à sua conta, aos administradores e ao Windows. Se Documentos for sincronizada, o provedor poderá copiar os arquivos de cofre criptografados.
en.VaultsFailed=Vault could not configure Documents\Vaults. Check the folder permissions and run Setup again to enable it.
ptbr.VaultsFailed=O Vault não conseguiu configurar Documentos\Vaults. Verifique as permissões da pasta e execute o instalador novamente para ativá-la.

[Tasks]
; The add-ons. Never rename these: an upgrade finds the earlier choices by their names, and one
; new to it gets its default (on for the browser link, as before; off for the MCP server).
Name: "browser"; Description: "{cm:Browser}"
; The `vault` command (on by default: earlier versions always installed it), and PATH only
; with it.
Name: "cli"; Description: "{cm:Cli}"
Name: "cli\path"; Description: "{cm:CliOnPath}"; Flags: unchecked
Name: "mcp"; Description: "{cm:Mcp}"; Flags: unchecked

[Files]
Source: "check-install-path.ps1"; Flags: dontcopy
Source: "..\assets\vaults.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "vaults-folder.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bin}\vault-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion; BeforeInstall: CheckProgramReplacement('vault-desktop.exe')
Source: "{#Bin}\vault.exe"; DestDir: "{app}"; Flags: ignoreversion; Tasks: cli; BeforeInstall: CheckProgramReplacement('vault.exe')
Source: "{#Bin}\vault-mcp.exe"; DestDir: "{app}"; Flags: ignoreversion; Tasks: mcp; BeforeInstall: CheckProgramReplacement('vault-mcp.exe')
Source: "{#Bin}\vault-updater.exe"; DestDir: "{app}"; Flags: ignoreversion; BeforeInstall: CheckProgramReplacement('vault-updater.exe')
Source: "..\..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

#ifdef MaintenanceSetup
; The build embeds an installer made from the same binaries. It is installed with
; the other protected program files and never copied from a user-writable download.
Source: "{#MaintenanceSetup}"; DestDir: "{app}\maintenance"; DestName: "Vault-Setup.exe"; Flags: ignoreversion
#endif

[Dirs]
; The update service's folder, made by an administrator (the service then gives it an access
; list of SYSTEM and Administrators only, and refuses it if someone else owns it).
Name: "{commonappdata}\Vault"

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\vault-desktop.exe"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\vault-desktop.exe"; Check: DesktopShortcutChosen

[Registry]
; How the app knows it is installed (vault_platform::install_mode).
Root: HKLM; Subkey: "Software\Vault"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletekey
; The computer's update choices: on by default, kept as they are on an upgrade.
Root: HKLM; Subkey: "Software\Vault\Updates"; ValueType: dword; ValueName: "CheckAutomatically"; ValueData: "1"; Flags: createvalueifdoesntexist
Root: HKLM; Subkey: "Software\Vault\Updates"; ValueType: dword; ValueName: "InstallAutomatically"; ValueData: "1"; Flags: createvalueifdoesntexist
; The browser extension's link, chosen or not (the app reads it; only administrators write it).
Root: HKLM; Subkey: "Software\Vault\Addons"; ValueType: dword; ValueName: "BrowserExtension"; ValueData: "1"; Tasks: browser
Root: HKLM; Subkey: "Software\Vault\Addons"; ValueType: dword; ValueName: "BrowserExtension"; ValueData: "0"; Tasks: not browser
; The `vault` command on PATH, when chosen.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: cli; Check: AddToPath

[InstallDelete]
; An add-on left out of this install: an earlier install's copy goes.
Type: files; Name: "{app}\vault.exe"; Tasks: not cli
Type: files; Name: "{app}\vault-mcp.exe"; Tasks: not mcp

[Run]
Filename: "{app}\vault-desktop.exe"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\net.exe"; Parameters: "stop {#Service}"; Flags: runhidden waituntilterminated; RunOnceId: "StopService"
Filename: "{sys}\sc.exe"; Parameters: "delete {#Service}"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteService"

[Code]
const
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{3194C592-B53E-4E41-A079-E020E2225604}_is1';
  Directory = $10;
  ReparsePoint = $400;

var
  { Whether the install before this one (0.6.0) put the `vault` command on PATH, under the
    task's former name `clipath`: read once at the start, before this install records its
    own choices in the same place. }
  PathBefore, Existing, ShortcutBefore: Boolean;
  PreviousTasks, InstalledDir, InstalledVersion, OriginalAddons: string;
  ChoicesCaptured, OriginalShortcut, PreviousVaultFolder: Boolean;
  UpdatePage, ShortcutPage, VaultsPage: TInputOptionWizardPage;
  UpdaterDisabled: Boolean;

function InitializeSetup(): Boolean;
begin
  Existing := RegQueryStringValue(HKLM, UninstallKey, 'InstallLocation', InstalledDir);
  if not Existing then
    Existing := RegQueryStringValue(HKLM, 'Software\Vault', 'InstallDir', InstalledDir);
  Existing := Existing and (InstalledDir <> '') and DirExists(InstalledDir);
  RegQueryStringValue(HKLM, UninstallKey, 'DisplayVersion', InstalledVersion);
  RegQueryStringValue(HKLM, UninstallKey, 'Inno Setup: Selected Tasks', PreviousTasks);
  PreviousTasks := ',' + Lowercase(PreviousTasks) + ',';
  PathBefore := Pos(',clipath,', PreviousTasks) > 0;
  Result := True;
end;

function HasTask(Tasks, Name: string): Boolean;
begin
  Result := Pos(',' + Name + ',', ',' + Lowercase(Tasks) + ',') > 0;
end;

procedure InitializeWizard();
var
  Tasks, MergeTasks: string;
begin
  if Existing then
  begin
    UpdatePage := CreateInputOptionPage(wpWelcome, CustomMessage('UpdateTitle'),
      FmtMessage(CustomMessage('UpdateDescription'), [InstalledVersion, InstalledDir]), '', True, False);
    UpdatePage.Add(CustomMessage('KeepOptions'));
    UpdatePage.Add(CustomMessage('ChangeOptions'));
    if (ExpandConstant('{param:MODIFY|0}') = '1') or (CompareText(ExpandConstant('{srcexe}'), AddBackslash(InstalledDir) + 'maintenance\Vault-Setup.exe') = 0) then UpdatePage.SelectedValueIndex := 1
    else UpdatePage.SelectedValueIndex := 0;
  end;
  ShortcutPage := CreateInputOptionPage(wpSelectTasks, CustomMessage('ShortcutTitle'),
    CustomMessage('ShortcutDescription'), '', False, False);
  VaultsPage := CreateInputOptionPage(ShortcutPage.ID, CustomMessage('VaultsTitle'),
    CustomMessage('VaultsDescription'), CustomMessage('VaultsHint'), False, False);
  VaultsPage.Add(CustomMessage('VaultsOption'));
  PreviousVaultFolder := GetPreviousData('DocumentsVaults', '0') = '1';
  VaultsPage.Values[0] := PreviousVaultFolder;
  ShortcutPage.Add(CustomMessage('DesktopShortcut'));
  ShortcutBefore := Existing and (GetPreviousData('DesktopShortcut', '') = '1');
  if Existing and (GetPreviousData('DesktopShortcut', '') = '') then
    ShortcutBefore := (Pos(',desktopicon,', PreviousTasks) > 0) or FileExists(ExpandConstant('{autodesktop}\Vault.lnk'));
  ShortcutPage.Values[0] := ShortcutBefore;
  { Preserve the former desktopicon task for unattended installs. }
  Tasks := ExpandConstant('{param:TASKS|#default}');
  MergeTasks := ExpandConstant('{param:MERGETASKS|}');
  if Tasks <> '#default' then ShortcutPage.Values[0] := HasTask(Tasks, 'desktopicon');
  if HasTask(MergeTasks, 'desktopicon') then ShortcutPage.Values[0] := True;
  if HasTask(MergeTasks, '!desktopicon') then ShortcutPage.Values[0] := False;
  if PathBefore and (Tasks = '#default') and (MergeTasks = '') then WizardSelectTasks('cli\path');
end;

function DesktopShortcutChosen(): Boolean;
begin
  Result := ShortcutPage.Values[0];
end;

procedure RegisterPreviousData(PreviousDataKey: Integer);
begin
  if VaultsPage.Values[0] then SetPreviousData(PreviousDataKey, 'DocumentsVaults', '1')
  else SetPreviousData(PreviousDataKey, 'DocumentsVaults', '0');
  if DesktopShortcutChosen() then SetPreviousData(PreviousDataKey, 'DesktopShortcut', '1')
  else SetPreviousData(PreviousDataKey, 'DesktopShortcut', '0');
end;

{ Going Back from a customized upgrade and choosing Keep restores the original choices. }
function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if not Existing then exit;
  if CurPageID <> UpdatePage.ID then exit;
  if not ChoicesCaptured then
  begin
    OriginalAddons := Copy(PreviousTasks, 2, Length(PreviousTasks) - 2);
    if PathBefore then OriginalAddons := OriginalAddons + ',cli,cli\path';
    OriginalShortcut := DesktopShortcutChosen();
    ChoicesCaptured := True;
  end
  else if UpdatePage.SelectedValueIndex = 0 then
  begin
    WizardSelectTasks('!browser,!cli\path,!cli,!mcp');
    if OriginalAddons <> '' then WizardSelectTasks(OriginalAddons);
    ShortcutPage.Values[0] := OriginalShortcut;
    VaultsPage.Values[0] := GetPreviousData('DocumentsVaults', '0') = '1';
  end;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if Existing then
    if UpdatePage.SelectedValueIndex = 0 then
      Result := (PageID = wpSelectDir) or (PageID = wpSelectTasks) or (PageID = ShortcutPage.ID) or (PageID = VaultsPage.ID);
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpSelectTasks then
  begin
    WizardForm.PageNameLabel.Caption := CustomMessage('AddonsTitle');
    WizardForm.PageDescriptionLabel.Caption := CustomMessage('AddonsDescription');
    WizardForm.SelectTasksLabel.Caption := CustomMessage('AddonsHint');
  end;
  if CurPageID = wpFinished then
    WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 + CustomMessage('UpdatesNote');
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo,
  MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: string): string;
var
  ShortcutText: string;
begin
  if DesktopShortcutChosen() then ShortcutText := CustomMessage('DesktopShortcut')
  else ShortcutText := CustomMessage('NoShortcut');
  Result := MemoDirInfo + NewLine + NewLine + MemoTasksInfo + NewLine + Space + ShortcutText;
end;

{ The `vault` command on PATH: chosen now, or chosen under the former name before (an upgrade
  that asks nothing keeps it). }
function PathChosen(): Boolean;
begin
  Result := WizardIsTaskSelected('cli\path');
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

procedure RemovePathEntry(Dir: string); forward;

function CheckInstallPath(RequireUpdater: Boolean): Boolean;
var
  Programs, Params: string;
begin
  Programs := ExpandConstant('{commonpf64}');
  Result := False;
  if CompareText(RemoveBackslashUnlessRoot(ExpandConstant('{app}')), AddBackslash(Programs) + 'Vault') <> 0 then
    exit;
  ExtractTemporaryFile('check-install-path.ps1');
  Params := '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' +
    ExpandConstant('{tmp}\check-install-path.ps1') + '" -ProgramFilesPath "' + Programs + '"';
  if RequireUpdater then Params := Params + ' -RequireUpdater';
  Result := RunSystem('WindowsPowerShell\v1.0\powershell.exe', Params) = 0;
end;

{ Closing the desktop window may only send it to the notification area. The native host,
  CLI agent and MCP server can also run without a window. Match the full image path on
  the same process handle used to stop it, so PID reuse cannot select another program. }
function EnumProcesses(var First: Cardinal; Bytes: Cardinal; var Used: Cardinal): Boolean;
  external 'EnumProcesses@psapi.dll stdcall';
function OpenProcess(Access: Cardinal; InheritHandle: Boolean; Pid: Cardinal): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function QueryImage(Process: THandle; Flags: Cardinal; Buffer: string; var Size: Cardinal): Boolean;
  external 'QueryFullProcessImageNameW@kernel32.dll stdcall';
function TerminateProcess(Process: THandle; ExitCode: Cardinal): Boolean;
  external 'TerminateProcess@kernel32.dll stdcall';
function WaitForSingleObject(Handle: THandle; Timeout: Cardinal): Cardinal;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function CloseHandle(Handle: THandle): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';
function EnumWindows(Callback, Pid: THandle): Boolean;
  external 'EnumWindows@user32.dll stdcall';
function GetWindowThreadProcessId(Window: THandle; var Pid: Cardinal): Cardinal;
  external 'GetWindowThreadProcessId@user32.dll stdcall';
function PostMessage(Window: THandle; Msg: Cardinal; WParam, LParam: THandle): Boolean;
  external 'PostMessageW@user32.dll stdcall';
function CreateFile(Path: string; Access, Share: Cardinal; Security: THandle;
  Creation, Flags: Cardinal; Template: THandle): THandle;
  external 'CreateFileW@kernel32.dll stdcall';

function AskWindowToClose(Window, Pid: THandle): Boolean;
var
  Owner: Cardinal;
begin
  if (GetWindowThreadProcessId(Window, Owner) <> 0) and (Owner = Cardinal(Pid)) then
    PostMessage(Window, $0010, 0, 0); { WM_CLOSE }
  Result := True;
end;

procedure CloseInstalledProgram(Path: string);
var
  Pids: array of Cardinal;
  Used, Size: Cardinal;
  I: Integer;
  H: THandle;
  Image: string;
begin
  SetArrayLength(Pids, 1024);
  repeat
    if not EnumProcesses(Pids[0], GetArrayLength(Pids) * 4, Used) then exit;
    if Used < Cardinal(GetArrayLength(Pids) * 4) then break;
    SetArrayLength(Pids, GetArrayLength(Pids) * 2);
  until False;
  for I := 0 to Integer(Used div 4) - 1 do
  begin
    H := OpenProcess($101001, False, Pids[I]); { synchronize, limited query, terminate }
    if H <> 0 then
    try
      Size := 32768;
      SetLength(Image, Size);
      if QueryImage(H, 0, Image, Size) and (CompareText(Copy(Image, 1, Size), Path) = 0) then
      begin
        if CompareText(ExtractFileName(Path), 'vault-desktop.exe') = 0 then
        begin
          EnumWindows(CreateCallback(@AskWindowToClose), Pids[I]);
          if WaitForSingleObject(H, 1500) = 0 then continue;
        end;
        Log('Stopping installed Vault process ' + IntToStr(Pids[I]) + ': ' + Path);
        if TerminateProcess(H, 0) then WaitForSingleObject(H, 3000);
      end;
    finally
      CloseHandle(H);
    end;
  end;
end;

function CanReplaceFile(Path: string): Boolean;
var
  Handle: THandle;
  ErrorCode: Integer;
begin
  { GENERIC_WRITE detects a mapped executable. DELETE also checks delete sharing, which
    Setup needs for replacement. Nothing is opened with truncate or delete-on-close. }
  Handle := CreateFile(Path, $40010000, 7, 0, 3, 0, 0);
  if Handle = THandle(-1) then
  begin
    ErrorCode := DLLGetLastError();
    Result := (ErrorCode = 2) or (ErrorCode = 3); { file or path not found }
  end
  else
  begin
    CloseHandle(Handle);
    Result := True;
  end;
end;

function PrepareProgramReplacement(Name: string): string;
var
  Path: string;
begin
  Result := '';
  Path := AddBackslash(ExpandConstant('{app}')) + Name;
  if CanReplaceFile(Path) then exit;
  if Name = 'vault-updater.exe' then
  begin
    Result := FmtMessage(CustomMessage('UpdaterBusy'), [Path]);
    exit;
  end;
  CloseInstalledProgram(Path);
  if not CanReplaceFile(Path) then
    Result := FmtMessage(CustomMessage('ProgramBusy'), [Path]);
end;

procedure CheckProgramReplacement(Name: string);
var
  Problem: string;
begin
  { The browser can start another native host after the first check. Recheck at the
    point of replacement, while the updater is already stopped. }
  Problem := PrepareProgramReplacement(Name);
  if Problem <> '' then
  begin
    Log(Problem);
    SuppressibleMsgBox(Problem, mbError, MB_OK, IDOK);
    Abort();
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Result := CustomMessage('UnsafeInstallPath');
  if not CheckInstallPath(False) then exit;
  if not UpdaterDisabled then
  begin
    { Disable any older registration before replacing its path. A failed migration
      leaves the service disabled instead of restarting a binary from the old location. }
    Code := RunSystem('sc.exe', 'config {#Service} start= disabled');
    if (Code <> 0) and (Code <> 1060) then
    begin
      Result := FmtMessage(CustomMessage('ServiceFailed'), [IntToStr(Code)]);
      exit;
    end;
    if Code = 0 then RunSystem('net.exe', 'stop {#Service}');
    UpdaterDisabled := True;
  end;
  if Existing and (CompareText(RemoveBackslashUnlessRoot(InstalledDir), ExpandConstant('{app}')) <> 0) then
    RemovePathEntry(InstalledDir);
  Result := PrepareProgramReplacement('vault-updater.exe');
  if Result = '' then Result := PrepareProgramReplacement('vault-desktop.exe');
  if Result = '' then Result := PrepareProgramReplacement('vault.exe');
  if Result = '' then Result := PrepareProgramReplacement('vault-mcp.exe');
end;

{ The update service made, or pointed at this installation again, then started. }
procedure SetUpService();
var
  BinPath: string;
  Code: Integer;
begin
  if not CheckInstallPath(True) then
  begin
    SuppressibleMsgBox(CustomMessage('UnsafeInstallPath'), mbError, MB_OK, IDOK);
    Abort();
  end;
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



procedure RemoveFromPath(); forward;

{ Remove a previously selected shortcut only if it still opens this installation. }
procedure RemoveOldShortcut();
var
  Path: string;
  Shell, Shortcut: Variant;
begin
  if not ShortcutBefore or DesktopShortcutChosen() then exit;
  Path := ExpandConstant('{autodesktop}\Vault.lnk');
  if not FileExists(Path) then exit;
  try
    Shell := CreateOleObject('WScript.Shell');
    Shortcut := Shell.CreateShortcut(Path);
    if CompareText(Shortcut.TargetPath, ExpandConstant('{app}\vault-desktop.exe')) = 0 then
      DeleteFile(Path);
  except
    Log('Could not inspect the existing desktop shortcut.');
  end;
end;

procedure ConfigureVaultFolder();
var
  Mode, Params: string;
  Code: Integer;
begin
  if WizardSilent() then exit;
  if Existing then
    if UpdatePage.SelectedValueIndex = 0 then exit;
  if not VaultsPage.Values[0] and not PreviousVaultFolder then exit;
  if VaultsPage.Values[0] then Mode := 'Enable' else Mode := 'Disable';
  Params := '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' +
    ExpandConstant('{app}\vaults-folder.ps1') + '" -Mode ' + Mode;
  if not ExecAsOriginalUser(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    Params, '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
    SuppressibleMsgBox(CustomMessage('VaultsFailed'), mbError, MB_OK, IDOK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    { PATH left out of this install: an earlier install's entry goes. }
    if not PathChosen() then
      RemoveFromPath();
    ConfigureVaultFolder();
    RemoveOldShortcut();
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
begin
  RemovePathEntry(ExpandConstant('{app}'));
end;

procedure RemovePathEntry(Dir: string);
var
  Path, Remaining, Entry, Kept: string;
  At: Integer;
  Changed: Boolean;
begin
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Path) then
    exit;
  Remaining := Path;
  Changed := False;
  Dir := RemoveBackslashUnlessRoot(Trim(Dir));
  while Remaining <> '' do
  begin
    At := Pos(';', Remaining);
    if At = 0 then At := Length(Remaining) + 1;
    Entry := Copy(Remaining, 1, At - 1);
    Delete(Remaining, 1, At);
    if CompareText(RemoveBackslashUnlessRoot(Trim(Entry)), Dir) = 0 then Changed := True
    else if Entry <> '' then
    begin
      if Kept <> '' then Kept := Kept + ';';
      Kept := Kept + Entry;
    end;
  end;
  if Changed then
    RegWriteExpandStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Kept);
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
