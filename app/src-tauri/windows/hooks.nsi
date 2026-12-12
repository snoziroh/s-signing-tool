; NSIS hooks for the Tauri installer (see bundle.windows.nsis.installerHooks).
; Remove the "start with Windows" entry so uninstalling does not leave a dead Run command.

!macro NSIS_HOOK_POSTUNINSTALL
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Digicore Signing Tool"
!macroend
