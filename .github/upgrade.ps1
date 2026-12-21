$ErrorActionPreference = 'Stop'
$target = (Get-Content VERSION -Raw).Trim()
$base = "https://github.com/tsy9542/nagisend/releases/download"
$root = Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString())
$env:APPDATA = "$root\settings"
New-Item -ItemType Directory "$env:APPDATA\NagiSend" | Out-Null
foreach ($tag in @('v1.4.0',$target)) {
    foreach ($asset in @('Nagi-Windows-x64.zip','SHA256SUMS.txt')) {
        Invoke-WebRequest "$base/$tag/$asset" -OutFile "$root\$asset" -MaximumRetryCount 4 -RetryIntervalSec 5
    }
    $zip = "$root\Nagi-Windows-x64.zip"
    if ((Get-FileHash $zip).Hash -ne ((Get-Content "$root\SHA256SUMS.txt" -Raw) -split '\s+')[0]) { throw "ZIP digest mismatch" }
    Expand-Archive $zip "$root\$tag"
    if ((Get-Content "$root\$tag\VERSION" -Raw).Trim() -ne $tag) {throw "incorrect release"}
}
$dir = "$root\v1.4.0"
$exe = "$dir\Nagi.exe"
$old = (Get-FileHash $exe).Hash
$new = (Get-FileHash "$root\$target\Nagi.exe").Hash
if ($old -eq $new) { throw "same binary" }
foreach ($mode in @('auto','manual')) {
    Set-Content "$env:APPDATA\NagiSend\updates.txt" -Value $mode -Encoding ascii -NoNewline
    $log = "$root\$mode.log"
    $p = Start-Process $exe -WorkingDirectory $dir -PassThru -RedirectStandardOutput $log
    try {
        $deadline = (Get-Date).AddSeconds(125)
        $passed = $false
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 750
            if ($p.HasExited) {throw "early exit"}
            $raw = Get-Content $log -Raw
            if ($raw -notmatch '(http://127\.0\.0\.1:\d+)/#([A-Z2-7]+)') {continue}
            $origin = $Matches[1]
            $headers = @{Origin=$origin; 'X-Session'=$Matches[2]}
            $status = Invoke-RestMethod "$origin/api" -Method Post -Headers $headers -ContentType 'application/json' -Body '{"Action":"updateStatus"}'
            if ($status.Mode -ne $mode) {throw "wrong mode"}
            if ($mode -eq 'auto') {
                if ($status.Version -ne 'v1.4.0') {throw "wrong starting version"}
                if (!$status.Installed) {
                    if (!$status.Working) {Write-Host $status.Message}
                    continue
                }
                $bak = @(Get-ChildItem $dir -Filter 'Nagi.exe.v1.4.0-*.bak')
                if ($bak.Count -ne 1 -or (Get-FileHash $bak[0].FullName).Hash -ne $old) {throw "backup mismatch"}
                if ((Get-FileHash $exe).Hash -ne $new) {throw "replacement mismatch"}
                Write-Host "Original v1.4.0 installed $target from public release. Backup and replacement match SHA-256."
            } elseif ($status.Version -ne $target) {throw "wrong version after restart"}
            else {Write-Host "Restarted $target and checked local API."}
            $passed = $true
            break
        }
        if (!$passed) {throw "upgrade timeout"}
    } finally {
        if (!$p.HasExited) {Stop-Process -InputObject $p -Force; $p.WaitForExit()}
    }
}
