#!/bin/bash
# Tests the WiX tool check of scripts/build-msi.sh without building (runs on macOS and in Git Bash): with
# --check-tools and WINVPN_WIX_DIR pointing at a copy, a replaced or missing tool fails before anything runs, and a
# folder that does not exist yet (a first build) passes. Also checks that a build checks the tools before
# `tauri build` runs and again after it; the WinVPN Service's fragment (--service-fragment: the rendering, its
# refusals, the config JSON), the committed template's service settings (no failure actions), the gate that keeps
# MsiServiceConfigFailureActions out of the MSI, pe-imports.mjs' --machine, --subsystem and --exports, that the
# service exe and wireguard.dll are gated before and after `tauri build`, and the app gate's debug markers (the
# updater's --test-install-msi). Security review part 2: the template's install-folder pin, dialog skip and SDDL (P2-M2), and
# the MSI table gates (--check-msi-rows: Upgrade and LaunchCondition for P2-L2, MsiLockPermissionsEx, the sequences
# and WelcomeDlg's NewDialog for P2-M2; the pre-logon page) on good and bad rows; the custom-action pin of the
# embedded WebView2 bootstrapper and its signature gate (P2-L1).
set -euo pipefail
cd "$(dirname "$0")/.."
SCRIPT="$PWD/scripts/build-msi.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "ok   - $1"; }
nok() { FAIL=$((FAIL+1)); echo "FAIL - $1"; }
check() { local desc="$1"; shift; if "$@"; then ok "$desc"; else nok "$desc"; fi; }
has() { grep -qF -- "$2" <<<"$1"; }
lacks_step() { ! grep -qE "==> ($2)" <<<"$1"; }

check "bash -n" bash -n "$SCRIPT"
if command -v shellcheck >/dev/null 2>&1; then
  # build-msi.sh's own findings are not this test's subject (its node -e snippets are single-quoted on purpose).
  check "shellcheck" shellcheck "$0"
else
  echo "skip - shellcheck is not installed"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/test-build-msi.XXXXXXXX")"
trap 'rm -rf "${WORK:?}"' EXIT
run() { WINVPN_WIX_DIR="$1" "$SCRIPT" --check-tools 2>&1; }

# A tool that is not the pinned one (a modified copy): refused, nothing else runs.
mkdir "$WORK/wix"
for tool in candle.exe light.exe dark.exe; do printf 'not %s\n' "$tool" >"$WORK/wix/$tool"; done
status=0; out="$(run "$WORK/wix")" || status=$?
check "a modified tool fails" test "$status" != 0
check "it names the tool and its hash" has "$out" "candle.exe has SHA-256 $(sha256sum "$WORK/wix/candle.exe" | cut -d' ' -f1)"
check "it fails before the build" lacks_step "$out" "versions|build"

# A folder with a tool missing: refused.
rm "$WORK/wix/candle.exe"
status=0; out="$(run "$WORK/wix")" || status=$?
check "a missing tool fails" test "$status" != 0
check "it says which" has "$out" "candle.exe is missing"

# No folder yet (a first build): the Tauri CLI downloads and checks the zip; passes.
status=0; out="$(run "$WORK/none")" || status=$?
check "no folder yet passes" test "$status" = 0
check "it says the tools are checked after the build" has "$out" "checked after the build"

# WINVPN_WIX_DIR is refused for a real build (it would check a folder the Tauri CLI does not use).
status=0; out="$(WINVPN_WIX_DIR="$WORK/wix" "$SCRIPT" --arch x64 2>&1)" || status=$?
check "WINVPN_WIX_DIR without --check-tools fails" test "$status" != 0
check "it says why" has "$out" "WINVPN_WIX_DIR is only for --check-tools"

# In a build the check before `tauri build` comes first, and the check after it stays.
before="$(grep -n '^  check_wix_tools$' "$SCRIPT" | head -1 | cut -d: -f1)"
tauri="$(grep -n 'npx --no-install tauri build' "$SCRIPT" | head -1 | cut -d: -f1)"
after="$(grep -n '^  check_wix_tools$' "$SCRIPT" | tail -1 | cut -d: -f1)"
check "the tools are checked before tauri build" test "$before" -lt "$tauri"
check "and again after it" test "$after" -gt "$tauri"

# The service fragment (Task 15 of the 2b plan): rendered from the template with two absolute Windows paths, the
# `tauri build --config` JSON valid and adding it after tauri.windows.conf.json's fragment.
TEMPLATE="$PWD/app/src-tauri/wix/service.wxs.in"
EXE_W='C:\Users\dev\work\target\winvpn-wix\x64\files\WinVPNService.exe'
DLL_W='C:\Users\dev\work\target\winvpn-wix\x64\files\wireguard.dll'
PLAP_W='C:\Users\dev\work\target\winvpn-wix\x64\files\WinVPNPLAP.dll'
frag() { "$SCRIPT" --service-fragment "$1" "$2" "$3" "$PLAP_W" "$WORK/service.wxs" 2>&1; }
status=0; out="$(frag "$TEMPLATE" "$EXE_W" "$DLL_W")" || status=$?
check "the fragment renders" test "$status" = 0
check "the service exe is its source" grep -qF "Source=\"$EXE_W\"" "$WORK/service.wxs"
check "wireguard.dll is its source" grep -qF "Source=\"$DLL_W\"" "$WORK/service.wxs"
check "the pre-logon DLL is its source" grep -qF "Source=\"$PLAP_W\"" "$WORK/service.wxs"
no_placeholder() { ! grep -qE '@[A-Za-z0-9_]+@' "$1"; }
check "no placeholder is left" no_placeholder "$WORK/service.wxs"
json="$(tail -n 1 <<<"$out")"
check "the config JSON is valid" node -e 'JSON.parse(process.argv[1])' "$json"
check "it keeps the file associations' fragment first and adds the service's" node -e '
  const w = JSON.parse(process.argv[1]).bundle.windows.wix;
  const ok = JSON.stringify(w.fragmentPaths) === JSON.stringify(["wix/file-associations.wxs", process.argv[2]])
    && JSON.stringify(w.componentGroupRefs) === JSON.stringify(["WinVPNServiceComponents"]) && !("componentRefs" in w);
  process.exit(ok ? 0 : 1);' "$json" "$WORK/service.wxs"

# A template with a placeholder build-msi.sh does not know: refused.
sed 's|Name="wireguard.dll"|Name="@OTHER@"|' "$TEMPLATE" >"$WORK/other.wxs.in"
status=0; out="$(frag "$WORK/other.wxs.in" "$EXE_W" "$DLL_W")" || status=$?
check "a template with a placeholder left fails" test "$status" != 0
check "it says so" has "$out" "a placeholder is left"
# A template that uses a path twice: refused (each source exactly once).
sed 's|@WIREGUARD_DLL@|@SERVICE_EXE@|' "$TEMPLATE" >"$WORK/twice.wxs.in"
status=0; out="$(frag "$WORK/twice.wxs.in" "$EXE_W" "$DLL_W")" || status=$?
check "a path used twice fails" test "$status" != 0
# Paths that are not absolute Windows paths of plain characters: refused (XML, sed and JSON never see them).
for bad in 'target\mvpn.exe' '/c/Users/dev/mvpn.exe' 'C:\a"b\mvpn.exe' 'C:\a&b\mvpn.exe' 'C:\a|b\mvpn.exe' 'C:\a<b\mvpn.exe'; do
  status=0; out="$(frag "$TEMPLATE" "$bad" "$DLL_W")" || status=$?
  check "the path $bad is refused" test "$status" != 0
  check "  with the reason" has "$out" "not an absolute Windows path of plain characters"
done
status=0; out="$("$SCRIPT" --service-fragment "$TEMPLATE" "$EXE_W" "$DLL_W" 'target\WinVPNPLAP.dll' "$WORK/service.wxs" 2>&1)" || status=$?
check "a relative pre-logon DLL path is refused" test "$status" != 0
check "  with the reason" has "$out" "not an absolute Windows path of plain characters"

# The committed template: the service as the plan fixes it (LocalSystem, automatic, own process, `service`, start on
# install, stop on install and uninstall, delete on uninstall) and fixed component GUIDs.
t="$(cat "$TEMPLATE")"
check "the template installs the service as LocalSystem" has "$t" 'Name="WinVPN" DisplayName="WinVPN Service"'
check "  own process, automatic, LocalSystem" has "$t" 'Type="ownProcess" Start="auto" Account="LocalSystem"'
check "  with the argument service" has "$t" 'Arguments="service" Vital="yes"'
check "  controlled on install and uninstall" has "$t" 'Start="install" Stop="both" Remove="uninstall" Wait="yes"'
check "  each placeholder once" test "$(grep -c '@SERVICE_EXE@' "$TEMPLATE"):$(grep -c '@WIREGUARD_DLL@' "$TEMPLATE"):$(grep -c '@PLAP_DLL@' "$TEMPLATE")" = 1:1:1
check "  four fixed component GUIDs" test "$(grep -cE 'Guid="\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}"' "$TEMPLATE")" = 4
# The pre-logon page's text names the ProgramData folder: a dialog text only (Text="..." of a Text control).
no_custom_action() { ! perl -0pe 's/<!--.*?-->//gs; s/<Control Id="\w+" Type="Text"[^>]*>//gs' "$1" | grep -qiE 'CustomAction|ProgramData|CommonAppData|RemoveFolder|util:'; }
check "  no custom action element, no ProgramData (outside comments and dialog texts)" no_custom_action "$TEMPLATE"
# The install folder (security review part 2, P2-M2): pinned to Program Files in both sequences, the folder dialog
# skipped, an explicit protected ACL by SID (MsiLockPermissionsEx), never the name-based LockPermissions.
uncommented="$(perl -0pe 's/<!--.*?-->//gs' "$TEMPLATE")"
check "  INSTALLDIR is pinned to Program Files before CostFinalize, in both sequences" has "$uncommented" \
  '<SetProperty Id="INSTALLDIR" Value="[ProgramFiles64Folder]WinVPN\" Before="CostFinalize" Sequence="both" />'
check "  two SetProperty: the pin and the pre-logon page's checkbox" test "$(grep -c '<SetProperty' <<<"$uncommented")" = 2
# The pre-logon provider (pre-logon plan, Task 17): its own feature, off unless asked for, the COM class and the
# PLAP key in its component, which only that feature installs.
check "  the PreLogon feature is off unless asked for" has "$uncommented" '<Feature Id="PreLogon" Title="Pre-logon VPN"'
check "  level 1000, on with PRELOGON=1" has "$uncommented" '<Condition Level="1">PRELOGON="1"</Condition>'
check "  Level 1000" perl -0ne 'exit(/<Feature Id="PreLogon"[^>]*\sLevel="1000"/ ? 0 : 1)' <<<"$uncommented"
check "  the provider's CLSID" test "$(grep -c '{6B8E2F4A-3C1D-4E7B-9A52-0D4F8C1E7B36}' <<<"$uncommented")" = 2
check "  registered as a PLAP" has "$uncommented" 'Key="Software\Microsoft\Windows\CurrentVersion\Authentication\PLAP Providers\{6B8E2F4A-3C1D-4E7B-9A52-0D4F8C1E7B36}"'
check "  in-process, Apartment" has "$uncommented" '<RegistryValue Name="ThreadingModel" Type="string" Value="Apartment" />'
check "  the server is the installed DLL" has "$uncommented" '<RegistryValue Type="string" Value="[#WinVPNPLAPDll]" />'
check "  only the PreLogon feature installs it" test "$(grep -c '<ComponentRef Id="WinVPNPLAPDll" />' <<<"$uncommented")" = 1
check "  inside the PreLogon feature" \
  perl -0ne 'exit(/<Feature Id="PreLogon"[^>]*>\s*<ComponentRef Id="WinVPNPLAPDll" \/>/ ? 0 : 1)' <<<"$uncommented"
check "  WelcomeDlg skips the folder dialog, to the pre-logon page" has "$uncommented" \
  '<Publish Dialog="WelcomeDlg" Control="Next" Event="NewDialog" Value="PreLogonDlg" Order="3">1</Publish>'
check "  VerifyReadyDlg goes back to the pre-logon page" has "$uncommented" \
  '<Publish Dialog="VerifyReadyDlg" Control="Back" Event="NewDialog" Value="PreLogonDlg" Order="3">NOT Installed</Publish>'
# The pre-logon page (PreLogonDlg): a checkbox bound to PRELOGON_UI, which sets the PreLogon feature through the
# AddLocal and Remove control events (the feature's Level condition is evaluated before any dialog), pre-ticked
# from the feature's request state after MigrateFeatureStates, in the UI sequence only.
check "  the pre-logon page is a dialog" has "$uncommented" '<Dialog Id="PreLogonDlg" Width="370" Height="270"'
check "  its checkbox sets PRELOGON_UI to 1" \
  perl -0ne 'exit(/<Control Id="PreLogonCheckBox" Type="CheckBox"[^>]*\sProperty="PRELOGON_UI" CheckBoxValue="1"/ ? 0 : 1)' <<<"$uncommented"
check "  pre-ticked from the feature's request state, in the UI sequence only" has "$uncommented" \
  '<SetProperty Id="PRELOGON_UI" Value="1" After="MigrateFeatureStates" Sequence="ui">&amp;PreLogon=3</SetProperty>'
sddl_line="$(grep -E '^INSTALLDIR_SDDL=' "$SCRIPT" || true)"
eval "$sddl_line"
check "  the folder's ACL is build-msi.sh's SDDL" has "$uncommented" "Sddl=\"${INSTALLDIR_SDDL:-none}\""
check "  protected, SYSTEM and Administrators full control" has "${INSTALLDIR_SDDL:-}" 'D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
check "  in the InstallDirAcl component's CreateFolder" \
  perl -0ne 'exit(/<Component Id="InstallDirAcl"[^>]*>\s*<CreateFolder>\s*<PermissionEx Id="InstallDirSddl"/ ? 0 : 1)' <<<"$uncommented"
check "  the component is in the service's group" has "$uncommented" '<ComponentRef Id="InstallDirAcl" />'
no_lock_permissions() { ! grep -qE '<Permission[ >]' <<<"$1"; }
check "  no name-based Permission (LockPermissions)" no_lock_permissions "$uncommented"
# No failure actions (CP1: Windows Installer's MsiServiceConfigFailureActions fails a restart action with error 1939;
# the service sets its own recovery), and the build fails if the table comes back with a row.
no_failure_actions() { ! perl -0pe 's/<!--.*?-->//gs' "$1" | grep -qiE 'ServiceConfigFailureActions|<Failure'; }
check "  no failure actions (outside comments)" no_failure_actions "$TEMPLATE"
check "the build looks for the failure-actions table" \
  grep -qF "FROM \\\`_Tables\\\` WHERE \\\`Name\\\`='MsiServiceConfigFailureActions'" "$SCRIPT"
check "  and fails on a row, naming error 1939" grep -qF 'die "the MSI has failure actions (MsiServiceConfigFailureActions:' "$SCRIPT"
check "  no longer expects failure-action rows" test "$(grep -c 'msi_expect.*failure actions' "$SCRIPT")" = 0

# The MSI table gates (build-msi.sh --check-msi-rows WHAT FILE [ARGS]: the same checks the build runs on the tables
# msi-query.ps1 reads, here on rows written by hand).
rows() { printf '%b' "$1" >"$WORK/rows.txt"; "$SCRIPT" --check-msi-rows "$2" "$WORK/rows.txt" "${@:3}" 2>&1; }
gate_ok() { local status=0 out; out="$(rows "$@")" || status=$?; [ "$status" = 0 ] || { echo "$out" >&2; return 1; }; }
gate_fails() { local status=0; rows "$@" >/dev/null || status=$?; [ "$status" != 0 ]; }
UC='{72446277-03C5-4DBB-AC44-49785F029CF8}'
# Upgrade (P2-L2): an older or the same version is upgraded (513: migrate features + maximum inclusive), a newer one
# only detected (2) and refused through WIX_DOWNGRADE_DETECTED; never AllowDowngrades' single row.
good_upgrade="$UC\t\t2.0.0\t513\tWIX_UPGRADE_DETECTED\n$UC\t2.0.0\t\t2\tWIX_DOWNGRADE_DETECTED\n"
check "upgrade gate: the downgrade-refusing rows pass" gate_ok "$good_upgrade" upgrade 2.0.0 "$UC"
check "  in either order" gate_ok "$UC\t2.0.0\t\t2\tWIX_DOWNGRADE_DETECTED\n$UC\t\t2.0.0\t513\tWIX_UPGRADE_DETECTED\n" upgrade 2.0.0 "$UC"
check "  AllowDowngrades (one row, any version) fails" gate_fails "$UC\t0.0.0\t\t257\tWIX_UPGRADE_DETECTED\n" upgrade 2.0.0 "$UC"
check "  no downgrade row fails" gate_fails "$UC\t\t2.0.0\t513\tWIX_UPGRADE_DETECTED\n" upgrade 2.0.0 "$UC"
check "  a same-version reinstall refused (258) fails" \
  gate_fails "$UC\t\t2.0.0\t1\tWIX_UPGRADE_DETECTED\n$UC\t2.0.0\t\t258\tWIX_DOWNGRADE_DETECTED\n" upgrade 2.0.0 "$UC"
check "  another version fails" gate_fails "$good_upgrade" upgrade 2.0.1 "$UC"
check "  another UpgradeCode fails" gate_fails "$good_upgrade" upgrade 2.0.0 '{00000000-0000-0000-0000-000000000000}'
check "launch condition gate: the downgrade refusal passes" gate_ok 'NOT WIX_DOWNGRADE_DETECTED\tA newer version of WinVPN is already installed.\n' launch
check "  none fails" gate_fails '' launch
# MsiLockPermissionsEx (P2-M2): exactly the install folder's row with build-msi.sh's SDDL, unconditional.
check "lock gate: the install folder's row passes" gate_ok "INSTALLDIR\tCreateFolder\t${INSTALLDIR_SDDL:-}\t\n" lock
check "  another SDDL fails" gate_fails 'INSTALLDIR\tCreateFolder\tD:(A;OICI;FA;;;WD)\t\n' lock
check "  a condition fails" gate_fails "INSTALLDIR\tCreateFolder\t${INSTALLDIR_SDDL:-}\tNOT Installed\n" lock
check "  another folder fails" gate_fails "ApplicationProgramsFolder\tCreateFolder\t${INSTALLDIR_SDDL:-}\t\n" lock
check "  no row fails" gate_fails '' lock
check "  a second row fails" \
  gate_fails "INSTALLDIR\tCreateFolder\t${INSTALLDIR_SDDL:-}\t\nINSTALLDIR\tCreateFolder\tD:(A;;FA;;;WD)\t\n" lock
# A sequence (InstallUISequence, InstallExecuteSequence): SetINSTALLDIR unconditional and before CostFinalize;
# FindRelatedProducts before LaunchConditions (the downgrade refusal sees what it found).
seq="AppSearch\t50\t\nFindRelatedProducts\t25\t\nLaunchConditions\t100\t\nSetINSTALLDIR\t998\t\nCostFinalize\t1000\t\n"
check "sequence gate: the pin before CostFinalize passes" gate_ok "$seq" sequence
check "  after CostFinalize fails" gate_fails "${seq/SetINSTALLDIR\\t998/SetINSTALLDIR\\t1001}" sequence
check "  with a condition fails" gate_fails "${seq/SetINSTALLDIR\\t998\\t/SetINSTALLDIR\\t998\\tNOT Installed}" sequence
check "  missing fails" gate_fails "${seq/SetINSTALLDIR\\t998\\t\\n/}" sequence
check "  FindRelatedProducts after LaunchConditions fails" gate_fails "${seq/FindRelatedProducts\\t25/FindRelatedProducts\\t101}" sequence
# The folder dialog (P2-M2): WelcomeDlg's Next ends in VerifyReadyDlg (the last true NewDialog wins).
welcome="InstallDirDlg\tNOT Installed\t1\nVerifyReadyDlg\tInstalled AND PATCH\t1\nInstallDirDlg\t1\t2\nPreLogonDlg\t1\t3\n"
check "dialog gate: WelcomeDlg straight to the pre-logon page passes" gate_ok "$welcome" welcome
check "  the folder dialog last fails" gate_fails "InstallDirDlg\t1\t2\nPreLogonDlg\t1\t3\nInstallDirDlg\t1\t4\n" welcome
check "  a condition on the skip fails" gate_fails "InstallDirDlg\t1\t2\nPreLogonDlg\tNOT Installed\t3\n" welcome
check "  straight to VerifyReadyDlg (no pre-logon page) fails" gate_fails "InstallDirDlg\t1\t2\nVerifyReadyDlg\t1\t3\n" welcome
check "  a second row at the last Ordering fails" gate_fails "InstallDirDlg\t1\t3\nPreLogonDlg\t1\t3\n" welcome
# The pre-logon page (--check-msi-rows prelogon-dialog): one file of tagged rows, as the build writes it from six
# queries: dialog (Dialog, Control_First, Control_Default, Control_Cancel), control (PreLogonDlg's Control, Type,
# Property), checkbox (CheckBox: Property, Value), event (ControlEvent of PreLogonDlg and of VerifyReadyDlg's Back:
# Dialog_, Control_, Event, Argument, Condition, Ordering), uiseq (InstallUISequence: Action, Sequence, Condition),
# execseq (InstallExecuteSequence: Action).
pl_dialog='dialog\tPreLogonDlg\tNext\tNext\tCancel\n'
pl_control='control\tNext\tPushButton\t\ncontrol\tBack\tPushButton\t\ncontrol\tCancel\tPushButton\t\ncontrol\tPreLogonCheckBox\tCheckBox\tPRELOGON_UI\n'
pl_checkbox='checkbox\tPRELOGON_UI\t1\n'
pl_event='event\tPreLogonDlg\tNext\tAddLocal\tPreLogon\tPRELOGON_UI="1"\t1\nevent\tPreLogonDlg\tNext\tRemove\tPreLogon\tNOT PRELOGON_UI\t2\nevent\tPreLogonDlg\tNext\tNewDialog\tVerifyReadyDlg\t1\t3\nevent\tPreLogonDlg\tBack\tNewDialog\tWelcomeDlg\t1\t1\nevent\tPreLogonDlg\tCancel\tSpawnDialog\tCancelDlg\t1\t1\nevent\tVerifyReadyDlg\tBack\tNewDialog\tInstallDirDlg\tNOT Installed\t1\nevent\tVerifyReadyDlg\tBack\tNewDialog\tMaintenanceTypeDlg\tInstalled AND NOT PATCH\t2\nevent\tVerifyReadyDlg\tBack\tNewDialog\tPreLogonDlg\tNOT Installed\t3\n'
pl_uiseq='uiseq\tCostFinalize\t1000\t\nuiseq\tMigrateFeatureStates\t1200\t\nuiseq\tSetPRELOGON_UI\t1201\t&PreLogon=3\nuiseq\tWelcomeDlg\t1297\tNOT Installed OR PATCH\n'
pl_execseq='execseq\tCostFinalize\nexecseq\tMigrateFeatureStates\nexecseq\tSetINSTALLDIR\n'
pl_good="$pl_dialog$pl_control$pl_checkbox$pl_event$pl_uiseq$pl_execseq"
check "pre-logon page gate: the page passes" gate_ok "$pl_good" prelogon-dialog
check "  in another row order" gate_ok "$pl_execseq$pl_uiseq$pl_event$pl_checkbox$pl_control$pl_dialog" prelogon-dialog
# A variant of the good rows: the first OLD replaced by NEW (literal text; fails when OLD is not there).
swap() { [[ "$pl_good" == *"$1"* ]] || { echo "swap: '$1' is not in the rows" >&2; return 1; }; printf '%s' "${pl_good%%"$1"*}$2${pl_good#*"$1"}"; }
check "  no PreLogonDlg fails" gate_fails "$(swap "$pl_dialog" '')" prelogon-dialog
check "  no default button fails" gate_fails "$(swap 'Next\tNext\tCancel' 'Next\t\tCancel')" prelogon-dialog
check "  no cancel button fails" gate_fails "$(swap 'Next\tNext\tCancel' 'Next\tNext\t')" prelogon-dialog
check "  the checkbox bound to another property fails" gate_fails "$(swap 'CheckBox\tPRELOGON_UI' 'CheckBox\tPRELOGON')" prelogon-dialog
check "  no checkbox control fails" gate_fails "$(swap 'control\tPreLogonCheckBox\tCheckBox\tPRELOGON_UI\n' '')" prelogon-dialog
check "  another checkbox value fails" gate_fails "$(swap "$pl_checkbox" 'checkbox\tPRELOGON_UI\tyes\n')" prelogon-dialog
check "  no CheckBox row fails" gate_fails "$(swap "$pl_checkbox" '')" prelogon-dialog
check "  no AddLocal fails" gate_fails "$(swap 'AddLocal' 'DoAction')" prelogon-dialog
check "  an unconditional AddLocal fails" gate_fails "$(swap 'PRELOGON_UI="1"\t1' '1\t1')" prelogon-dialog
check "  AddLocal of another feature fails" gate_fails "$(swap 'AddLocal\tPreLogon' 'AddLocal\tALL')" prelogon-dialog
check "  no Remove fails" gate_fails "$(swap '\tRemove\t' '\tReset\t')" prelogon-dialog
check "  a Remove with another condition fails" gate_fails "$(swap 'NOT PRELOGON_UI' '1')" prelogon-dialog
check "  AddLocal after the NewDialog fails" gate_fails "$(swap 'PRELOGON_UI="1"\t1' 'PRELOGON_UI="1"\t4')" prelogon-dialog
check "  Next not to VerifyReadyDlg fails" gate_fails "$(swap 'NewDialog\tVerifyReadyDlg\t1\t3' 'NewDialog\tInstallDirDlg\t1\t3')" prelogon-dialog
check "  a later NewDialog on Next fails" gate_fails "${pl_good}event\tPreLogonDlg\tNext\tNewDialog\tInstallDirDlg\t1\t4\n" prelogon-dialog
check "  Back not to WelcomeDlg fails" gate_fails "$(swap 'NewDialog\tWelcomeDlg' 'NewDialog\tInstallDirDlg')" prelogon-dialog
check "  VerifyReadyDlg back to another dialog last fails" gate_fails "${pl_good}event\tVerifyReadyDlg\tBack\tNewDialog\tWelcomeDlg\tNOT Installed\t4\n" prelogon-dialog
check "  VerifyReadyDlg back without the page fails" gate_fails "$(swap '\tPreLogonDlg\tNOT Installed\t3' '\tWelcomeDlg\tNOT Installed\t3')" prelogon-dialog
check "  no SetPRELOGON_UI fails" gate_fails "$(swap 'uiseq\tSetPRELOGON_UI\t1201\t&PreLogon=3\n' '')" prelogon-dialog
check "  SetPRELOGON_UI before MigrateFeatureStates fails" gate_fails "$(swap 'SetPRELOGON_UI\t1201' 'SetPRELOGON_UI\t1199')" prelogon-dialog
check "  SetPRELOGON_UI after WelcomeDlg fails" gate_fails "$(swap 'SetPRELOGON_UI\t1201' 'SetPRELOGON_UI\t1298')" prelogon-dialog
check "  SetPRELOGON_UI with another condition fails" gate_fails "$(swap '&PreLogon=3' 'PRELOGON="1"')" prelogon-dialog
check "  no MigrateFeatureStates in the UI sequence fails" gate_fails "$(swap 'uiseq\tMigrateFeatureStates\t1200\t\n' '')" prelogon-dialog
check "  SetPRELOGON_UI in the execute sequence fails" gate_fails "${pl_good}execseq\tSetPRELOGON_UI\n" prelogon-dialog
check "  an unknown tag fails" gate_fails "${pl_good}other\tx\n" prelogon-dialog
# The pre-logon DLL's component (Directory_, KeyPath, Attributes): INSTALLDIR, its own file the key path, and 64-bit
# (bit 256, msidbComponentAttributes64bit: its COM class and PLAP key go into the 64-bit registry view LogonUI reads).
check "plap component gate: INSTALLDIR, its key path, 64-bit passes" gate_ok 'INSTALLDIR\tWinVPNPLAPDll\t256\n' plap-component
check "  with other bits besides 256 passes" gate_ok 'INSTALLDIR\tWinVPNPLAPDll\t264\n' plap-component
check "  without bit 256 fails" gate_fails 'INSTALLDIR\tWinVPNPLAPDll\t0\n' plap-component
check "  other bits without 256 fail" gate_fails 'INSTALLDIR\tWinVPNPLAPDll\t520\n' plap-component
check "  a non-numeric attribute fails" gate_fails 'INSTALLDIR\tWinVPNPLAPDll\tx256\n' plap-component
check "  another folder fails" gate_fails 'ProgramMenuFolder\tWinVPNPLAPDll\t256\n' plap-component
check "  another key path fails" gate_fails 'INSTALLDIR\tWinVPNServiceExe\t256\n' plap-component
check "  no row fails" gate_fails '' plap-component
check "  two rows fail" gate_fails 'INSTALLDIR\tWinVPNPLAPDll\t256\nINSTALLDIR\tWinVPNPLAPDll\t256\n' plap-component
# The pre-logon DLL's File rows (FileName, Component_): exactly one row installs WinVPNPLAP.dll (long name, any case:
# the file system ignores it), and it is the PreLogon feature's component. CI's ICE30 (2.1.17): the Tauri bundler
# had also packed the DLL it found next to WinVPN.exe into a component of its own, which installs always.
check "plap file gate: one row, WinVPNPLAPDll passes" \
  gate_ok 'apzkuvcg.dll|WinVPNPLAP.dll\tWinVPNPLAPDll\nwinvpn.exe|WinVPN.exe\tPath\nwireguard.dll\tWireGuardDll\n' plap-file
check "  a long name without a short one passes" gate_ok 'WinVPNPLAP.dll\tWinVPNPLAPDll\n' plap-file
check "  a second row in Tauri's component fails (ICE30)" \
  gate_fails 'apzkuvcg.dll|WinVPNPLAP.dll\tWinVPNPLAPDll\napzkuvcg.dll|WinVPNPLAP.dll\tIf38127274f014404abb71630ccda05c5\n' plap-file
check "  a second row in another case fails" \
  gate_fails 'WinVPNPLAP.dll\tWinVPNPLAPDll\nwinvpnplap.dll\tOther\n' plap-file
check "  the only row in another component fails" gate_fails 'apzkuvcg.dll|WinVPNPLAP.dll\tOther\n' plap-file
check "  no row fails" gate_fails 'winvpn.exe|WinVPN.exe\tPath\n' plap-file
check "  a name that only ends in it is another file" \
  gate_fails 'OldWinVPNPLAP.dll\tWinVPNPLAPDll\n' plap-file
check "an unknown table check fails" gate_fails '' other

# The build runs them all on the MSI.
for what in upgrade launch lock sequence welcome prelogon-dialog plap-component plap-file; do
  check "  the build runs the $what gate" grep -qE "check_msi_rows $what " "$SCRIPT"
done
check "  LockPermissions must stay empty" grep -qF "'LockPermissions'" "$SCRIPT"
# The WebView2 bootstrapper (P2-L1): embedded, run from the Binary table, Microsoft's signature checked at build.
check "the custom actions include the embedded bootstrapper" grep -qF 'InvokeBootstrapper 1026 MicrosoftEdgeWebview2Setup.exe' "$SCRIPT"
check "  and never the downloading one" test "$(grep -c 'DownloadAndInvokeBootstrapper 1058' "$SCRIPT")" = 0
check "  and the pin of INSTALLDIR" grep -qF 'SetINSTALLDIR 51 INSTALLDIR' "$SCRIPT"
check "  and the pre-logon page's checkbox setter" grep -qF 'SetPRELOGON_UI 51 PRELOGON_UI' "$SCRIPT"
# shellcheck disable=SC2016 # the script's text, not an expansion
check "  its Authenticode signer is checked" grep -qF 'gate_webview2_bootstrapper "$DARK/Binary/MicrosoftEdgeWebview2Setup.exe"' "$SCRIPT"

# pe-imports.mjs --machine and --subsystem on a minimal PE header.
node -e '
  const b = Buffer.alloc(0x200); b.write("MZ", 0, "latin1"); b.writeUInt32LE(0x80, 0x3c);
  b.write("PE\0\0", 0x80, "latin1"); b.writeUInt16LE(0xaa64, 0x84); b.writeUInt16LE(0xf0, 0x84 + 16);
  b.writeUInt16LE(0x20b, 0x98); b.writeUInt16LE(3, 0x98 + 68);
  require("fs").writeFileSync(process.argv[1], b);' "$WORK/pe.bin"
check "pe-imports.mjs --machine" test "$(node scripts/pe-imports.mjs --machine "$WORK/pe.bin")" = aa64
check "pe-imports.mjs --subsystem" test "$(node scripts/pe-imports.mjs --subsystem "$WORK/pe.bin")" = 3
# pe-imports.mjs --exports on a minimal PE32+ DLL: one section (RVA 0x1000 at file offset 0x200) holding the export
# directory (data directory 0), its name pointer table and the names; printed sorted, one per line.
pe_dll() { # OUT, export names...
  node -e '
    const names = process.argv.slice(2);
    const b = Buffer.alloc(0x400); b.write("MZ", 0, "latin1"); b.writeUInt32LE(0x80, 0x3c);
    b.write("PE\0\0", 0x80, "latin1"); b.writeUInt16LE(0xaa64, 0x84); b.writeUInt16LE(1, 0x86);
    b.writeUInt16LE(0xf0, 0x84 + 16); b.writeUInt16LE(0x20b, 0x98);
    const sec = 0x98 + 0xf0;
    b.writeUInt32LE(0x200, sec + 8); b.writeUInt32LE(0x1000, sec + 12); b.writeUInt32LE(0x200, sec + 16);
    b.writeUInt32LE(0x200, sec + 20);
    const file = (rva) => rva - 0x1000 + 0x200;
    if (names.length) {
      b.writeUInt32LE(0x1000, 0x98 + 112); b.writeUInt32LE(0x100, 0x98 + 112 + 4);
      b.writeUInt32LE(names.length, file(0x1000) + 24); b.writeUInt32LE(0x1040, file(0x1000) + 32);
      let at = 0x1080;
      names.forEach((n, i) => {
        b.writeUInt32LE(at, file(0x1040) + 4 * i); b.write(n + "\0", file(at), "latin1"); at += n.length + 1;
      });
    }
    require("fs").writeFileSync(process.argv[1], b);' "$@"
}
pe_dll "$WORK/dll.bin" DllGetClassObject DllCanUnloadNow
check "pe-imports.mjs --exports" test "$(node scripts/pe-imports.mjs --exports "$WORK/dll.bin")" = "$(printf 'DllCanUnloadNow\nDllGetClassObject')"
pe_dll "$WORK/dll.bin" DllCanUnloadNow DllGetClassObject DllRegisterServer
check "  a third export is listed" test "$(node scripts/pe-imports.mjs --exports "$WORK/dll.bin" | wc -l | tr -d ' ')" = 3
pe_dll "$WORK/dll.bin"
no_exports() { local out; out="$(node scripts/pe-imports.mjs --exports "$1")" && [ -z "$out" ]; }
check "  none: nothing printed" no_exports "$WORK/dll.bin"

# In a build the service and wireguard.dll are gated before `tauri build` and again unpacked from the MSI.
first_gate="$(grep -n '^  gate_service_exe ' "$SCRIPT" | head -1 | cut -d: -f1)"
last_gate="$(grep -n '^  gate_service_exe ' "$SCRIPT" | tail -1 | cut -d: -f1)"
first_dll="$(grep -n '^  gate_wireguard_dll ' "$SCRIPT" | head -1 | cut -d: -f1)"
last_dll="$(grep -n '^  gate_wireguard_dll ' "$SCRIPT" | tail -1 | cut -d: -f1)"
check "the service exe is gated before tauri build" test "$first_gate" -lt "$tauri"
check "  and after it" test "$last_gate" -gt "$tauri"
check "wireguard.dll is gated before tauri build" test "$first_dll" -lt "$tauri"
check "  and after it" test "$last_dll" -gt "$tauri"
first_plap="$(grep -n '^  gate_plap_dll ' "$SCRIPT" | head -1 | cut -d: -f1 || true)"
last_plap="$(grep -n '^  gate_plap_dll ' "$SCRIPT" | tail -1 | cut -d: -f1 || true)"
check "the pre-logon DLL is gated before tauri build" test "${first_plap:-0}" -gt 0 -a "${first_plap:-0}" -lt "$tauri"
check "  and after it" test "${last_plap:-0}" -gt "$tauri"
# The Tauri bundler packs every DLL next to the main binary (target/<triple>/release) into a component of its own:
# the provider is built into a target folder of its own, and nothing is left next to WinVPN.exe before tauri build.
# shellcheck disable=SC2016 # the script's text, not an expansion
check "  built into its own target folder" grep -qF 'cargo build --release --locked -p macvpn-plap --lib --target "$TARGET" --target-dir "$PLAP_TARGET_DIR"' "$SCRIPT"
plap_dir="$(grep -E '^  PLAP_TARGET_DIR=' "$SCRIPT" || true)"
check "  which is not cargo's default one" test "$plap_dir" = '  PLAP_TARGET_DIR=target/plap'
# shellcheck disable=SC2016 # the script's text, not an expansion
check "  the DLL is taken from there" grep -qF 'PLAP_DLL="$PLAP_TARGET_DIR/$TARGET/release/WinVPNPLAP.dll"' "$SCRIPT"
stray="$(grep -n '^  remove_stray_dlls ' "$SCRIPT" | head -1 | cut -d: -f1 || true)"
check "  stray DLLs next to the main binary are removed before tauri build" test "${stray:-0}" -gt 0 -a "${stray:-0}" -lt "$tauri"
check "  no two MSI files install to the same path" grep -qF 'die "two files of the MSI install to' "$SCRIPT"
check "  its imports are pinned" grep -qE '^PLAP_IMPORTS=\(' "$SCRIPT"
no_vcruntime() { ! sed -n '/^PLAP_IMPORTS=(/,/^)/p' "$SCRIPT" | grep -qi vcruntime; }
check "  never vcruntime140.dll (LogonUI's machine may not have it)" no_vcruntime
check "  the provider links the VC runtime statically" grep -qF 'rustc-link-arg-cdylib=/DEFAULTLIB:{lib}' crates/plap/build.rs
plap_exports="$(grep -E '^PLAP_EXPORTS=\(' "$SCRIPT" || true)"
check "  its exports are pinned: exactly the two COM entry points" test "$plap_exports" = 'PLAP_EXPORTS=(DllCanUnloadNow DllGetClassObject)'
# shellcheck disable=SC2016 # the script's text, not an expansion
check "  read from the export table" grep -qF 'node scripts/pe-imports.mjs --exports "$1"' "$SCRIPT"
plap_markers="$(grep -E '^PLAP_DEBUG_MARKERS=\(' "$SCRIPT" || true)"
check "  the test pipe is a debug marker" has "$plap_markers" "WinVPN-test-"
check "the build checks the PreLogon feature row" grep -qF "WHERE \\\`Feature\\\`='PreLogon'" "$SCRIPT"
check "  its condition" grep -qF "'PreLogon\\t1\\tPRELOGON=\"1\"'" "$SCRIPT"
check "  and its registry rows" grep -qF 'die "the MSI'"'"'s pre-logon registry rows are' "$SCRIPT"
# shellcheck disable=SC2016 # the script's text, not an expansion
check "tauri build gets the service's config" grep -qF -- '--config "$WIX_CONFIG"' "$SCRIPT"

# The app's release gate refuses the updater's debug-only local-MSI hook (2b plan, Task 18); every marker is a
# pattern, never an option (`grep -e`: "--test-install-msi" starts with dashes).
markers_line="$(grep -E '^APP_DEBUG_MARKERS=\(' "$SCRIPT")"
check "the app's debug markers include the updater's hook" has "$markers_line" "--test-install-msi"
# shellcheck disable=SC2016 # the script's text, not an expansion
check "  the gate loops over them with grep -e" grep -qF 'grep -a -q -F -e "$marker" "$1"' "$SCRIPT"
eval "$markers_line"
printf 'xx--test-install-msiyy' >"$WORK/app.bin"
caught=""
for marker in "${APP_DEBUG_MARKERS[@]}"; do
  if LC_ALL=C grep -a -q -F -e "$marker" "$WORK/app.bin"; then caught="$marker"; fi
done
check "  a binary with the hook is caught" test "$caught" = "--test-install-msi"
printf 'a release binary' >"$WORK/app.bin"
caught=""
for marker in "${APP_DEBUG_MARKERS[@]}"; do
  if LC_ALL=C grep -a -q -F -e "$marker" "$WORK/app.bin"; then caught="$marker"; fi
done
check "  a binary without debug markers passes" test -z "$caught"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
