# Usage (Windows PowerShell 5.1, elevated the first time to register the event source):
#   .\mark-run.ps1 -RunId R20261210-ARTEX-WEB-01 -Phase START
param(
  [Parameter(Mandatory)][ValidatePattern('^R\d{8}-[A-Z0-9]+-[A-Z0-9]+-\d{2}$')][string]$RunId,
  [Parameter(Mandatory)][ValidateSet('START','END')][string]$Phase,
  [string]$Zone = 'marker.lab.internal'
)
$ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
if (-not [System.Diagnostics.EventLog]::SourceExists('LabMarker')) { New-EventLog -LogName Application -Source LabMarker }
Write-EventLog -LogName Application -Source LabMarker -EventId 9999 -EntryType Information -Message "run_id=$RunId phase=$Phase ts=$ts"
try { Resolve-DnsName -Name ("$RunId-$Phase.$Zone".ToLower()) -ErrorAction Stop | Out-Null } catch { }   # NXDOMAIN is fine
Add-Content -Path 'C:\ProgramData\labmarker.csv' -Value "$ts,$RunId,$Phase,$env:COMPUTERNAME"
Write-Output "$ts $RunId $Phase marked on $env:COMPUTERNAME"
