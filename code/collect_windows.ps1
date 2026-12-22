<#
  Сбор сведений об обновлениях на этом компьютере (только чтение, ничего не меняется).
  Результат: JSON в формате, который понимает patchmon.py.
  Имя компьютера в файл не попадает: пишется только короткий хеш.

  Запуск:
    powershell -ExecutionPolicy Bypass -File collect_windows.ps1 -Role workstation -Out host.json
#>
param(
    [ValidateSet('workstation', 'server', 'internet_facing')][string]$Role = 'workstation',
    [string]$Out = 'host.json'
)

$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$major = if ([int]$cv.CurrentBuildNumber -ge 22000) { 11 } else { 10 }
$osName = 'Win{0}-{1}' -f $major, $cv.DisplayVersion
$build = '{0}.{1}' -f $cv.CurrentBuildNumber, $cv.UBR

$fixes = @(Get-HotFix)
$kbs = @($fixes | Select-Object -ExpandProperty HotFixID)
$last = ($fixes | Where-Object { $_.InstalledOn } | Measure-Object -Property InstalledOn -Maximum).Maximum

$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

$sha = [System.Security.Cryptography.SHA256]::Create()
$hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($env:COMPUTERNAME))
$id = 'H-' + (($hash[0..3] | ForEach-Object { $_.ToString('x2') }) -join '')

$today = (Get-Date).ToString('yyyy-MM-dd')
$record = [ordered]@{
    host           = $id
    os             = $osName
    role           = $Role
    build          = $build
    installed_kbs  = $kbs
    last_install   = if ($last) { $last.ToString('yyyy-MM-dd') } else { $null }
    pending_reboot = [bool]$pending
    report_date    = $today
    apps           = @()
}
$doc = [ordered]@{ title = 'Сбор с одного узла'; as_of = $today; hosts = @($record) }
$doc | ConvertTo-Json -Depth 5 | Set-Content -Path $Out -Encoding UTF8
Write-Host ('Сохранено: {0} (сборка {1}, обновлений в списке: {2}, перезагрузка ожидается: {3})' -f $Out, $build, $kbs.Count, $pending)
