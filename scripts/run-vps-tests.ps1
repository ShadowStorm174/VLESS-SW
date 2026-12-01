param(
    [ValidateRange(16, 1440)]
    [int]$DurationMinutes = 20
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$testConfigDir = Join-Path $env:USERPROFILE '.vless-sw-test'
$clientConfig = Join-Path $testConfigDir 'client.yaml'
$rootCa = Join-Path $testConfigDir 'ca.pem'
$logPath = Join-Path $testConfigDir ("run-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))

if (-not (Test-Path -LiteralPath $clientConfig) -or -not (Test-Path -LiteralPath $rootCa)) {
    throw "Missing $clientConfig or $rootCa. Copy the VPS test client config and CA there first."
}
$yaml = Get-Content -Raw -LiteralPath $clientConfig
$serverMatch = [regex]::Match($yaml, '(?m)^server:\s*([^\s#]+)')
$uuidMatch = [regex]::Match($yaml, '(?m)^uuid:\s*([^\s#]+)')
$sniMatch = [regex]::Match($yaml, '(?m)^sni:\s*([^\s#]+)')
if (-not $serverMatch.Success -or -not $uuidMatch.Success -or -not $sniMatch.Success) {
    throw 'client.yaml must contain server, uuid, and sni fields'
}
$endpoint = [regex]::Match($serverMatch.Groups[1].Value, '^(.+):(\d+)$')
if (-not $endpoint.Success) { throw 'client.yaml server must be host:port' }
$serverHost = $endpoint.Groups[1].Value
$serverPort = $endpoint.Groups[2].Value
$uuid = $uuidMatch.Groups[1].Value
$sni = $sniMatch.Groups[1].Value
$bash = 'C:\Program Files\Git\bin\bash.exe'
if (-not (Test-Path -LiteralPath $bash)) { throw 'Install Git for Windows (Git Bash) to run remote carrier smoke tests.' }
$curlExe = Join-Path $env:USERPROFILE 'msys64\ucrt64\bin\curl.exe'
if (-not (Test-Path -LiteralPath $curlExe)) { throw "MSYS2 UCRT64 curl not found: $curlExe" }

Start-Transcript -LiteralPath $logPath | Out-Null
Push-Location $repoRoot
try {
    Write-Output '== Unit, race, vet, and cross-build tests =='
    & (Join-Path $PSScriptRoot 'test-all.ps1')
    if ($LASTEXITCODE -ne 0) { throw 'test-all.ps1 failed' }

    Write-Output '== VPS carrier smoke tests =='
    $env:SW_UUID = $uuid
    $env:SW_SNI = $sni
    $env:SW_SERVER_HOST = $serverHost
    $env:SW_SERVER_PORT = $serverPort
    $env:SW_ROOT_CA = $rootCa
    $env:SW_CURL_WIN = $curlExe
    $rootCaPosix = (& $bash -c 'cygpath -u "$SW_ROOT_CA"').Trim()
    $curlPosix = (& $bash -c 'cygpath -u "$SW_CURL_WIN"').Trim()
    if (-not $rootCaPosix -or -not $curlPosix) { throw 'Could not convert Windows paths for Git Bash.' }
    $env:SW_ROOT_CA = $rootCaPosix
    $env:SW_CURL = $curlPosix
    & $bash -c 'scripts/smoke-remote-client.sh "$SW_SERVER_HOST" "$SW_SERVER_PORT" "$SW_ROOT_CA"'
    if ($LASTEXITCODE -ne 0) { throw 'remote carrier smoke tests failed' }

    Write-Output '== Bad-auth / decoy timing audit =='
    $timingExe = Join-Path $testConfigDir 'sw-timing-audit.exe'
    go build -trimpath -ldflags='-s -w' -o $timingExe ./cmd/sw-timing-audit
    if ($LASTEXITCODE -ne 0) { throw 'failed to build sw-timing-audit' }
    $timingCsv = Join-Path $testConfigDir ("timing-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    & $timingExe -config $clientConfig -root-ca $rootCa -samples 200 -output $timingCsv
    if ($LASTEXITCODE -ne 0) { throw 'bad-auth / decoy timing audit failed' }

    Write-Output '== Sustained UDP / ratchet test =='
    $loadExe = Join-Path $testConfigDir 'sw-loadtest.exe'
    $env:CGO_ENABLED = '0'
    go build -trimpath -ldflags='-s -w' -o $loadExe ./cmd/sw-loadtest
    if ($LASTEXITCODE -ne 0) { throw 'failed to build sw-loadtest' }
    Write-Output '== Sustained TCP / record-ratchet test =='
    $tcpLoadExe = Join-Path $testConfigDir 'sw-tcploadtest.exe'
    go build -trimpath -ldflags='-s -w' -o $tcpLoadExe ./cmd/sw-tcploadtest
    if ($LASTEXITCODE -ne 0) { throw 'failed to build sw-tcploadtest' }
    & $tcpLoadExe -config $clientConfig -root-ca $rootCa -duration ("{0}m" -f $DurationMinutes) -tcp-host 127.0.0.1 -tcp-port 38446
    if ($LASTEXITCODE -ne 0) { throw 'TCP / record-ratchet load test failed' }
    Write-Output '== Parallel UDP throughput sample (64 streams, 1 minute) =='
    & $loadExe -config $clientConfig -root-ca $rootCa -duration 1m -parallel 64 -udp-host 127.0.0.1 -udp-port 38445
    if ($LASTEXITCODE -ne 0) { throw 'parallel UDP throughput sample failed' }
    & $loadExe -config $clientConfig -root-ca $rootCa -duration ("{0}m" -f $DurationMinutes) -udp-host 127.0.0.1 -udp-port 38445
    if ($LASTEXITCODE -ne 0) { throw 'UDP / ratchet load test failed' }
    Write-Output '== Sustained UDP / QUIC DATAGRAM ratchet test =='
    $quicConfig = Join-Path $testConfigDir 'client-quic-datagram.yaml'
    $quicYaml = $yaml -replace '(?m)^carrier:\s*[^\r\n]+', 'carrier: quic-datagram'
    Set-Content -LiteralPath $quicConfig -Value $quicYaml -Encoding ascii
    & $loadExe -config $quicConfig -root-ca $rootCa -duration ("{0}m" -f $DurationMinutes) -udp-host 127.0.0.1 -udp-port 38445
    if ($LASTEXITCODE -ne 0) { throw 'QUIC DATAGRAM ratchet load test failed' }
    Write-Output "All requested local/VPS test stages passed. Log: $logPath"
}
finally {
    Remove-Item Env:SW_UUID,Env:SW_SNI,Env:SW_SERVER_HOST,Env:SW_SERVER_PORT,Env:SW_ROOT_CA,Env:SW_CURL_WIN,Env:SW_CURL,Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
    Stop-Transcript | Out-Null
}
