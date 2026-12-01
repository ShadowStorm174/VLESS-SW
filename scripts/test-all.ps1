$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$gccDirectory = Join-Path $env:USERPROFILE 'msys64\ucrt64\bin'
$gccPath = Join-Path $gccDirectory 'gcc.exe'
if (-not (Test-Path -LiteralPath $gccPath)) {
    throw "CGO compiler not found: $gccPath"
}

$oldPath = $env:PATH
$oldCgo = $env:CGO_ENABLED
$oldCc = $env:CC
Push-Location $repoRoot
try {
    $env:PATH = "$gccDirectory;$oldPath"
    $env:CC = $gccPath
    $env:CGO_ENABLED = '1'

    go test ./...
    if ($LASTEXITCODE -ne 0) { throw 'go test failed' }
    go test -race ./...
    if ($LASTEXITCODE -ne 0) { throw 'go test -race failed' }
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }

    $env:CGO_ENABLED = '0'
    foreach ($target in @(
        @('linux', 'amd64'), @('linux', 'arm64'),
        @('windows', 'amd64'), @('windows', 'arm64'),
        @('darwin', 'amd64'), @('darwin', 'arm64')
    )) {
        $env:GOOS = $target[0]
        $env:GOARCH = $target[1]
        Write-Output "Building $($target[0])/$($target[1])"
        go build ./cmd/...
        if ($LASTEXITCODE -ne 0) { throw "cross-build failed: $($target[0])/$($target[1])" }
    }
    Write-Output 'All test, race, vet, and cross-build checks passed.'
}
finally {
    $env:PATH = $oldPath
    if ($null -eq $oldCgo) { Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue } else { $env:CGO_ENABLED = $oldCgo }
    if ($null -eq $oldCc) { Remove-Item Env:CC -ErrorAction SilentlyContinue } else { $env:CC = $oldCc }
    Remove-Item Env:GOOS,Env:GOARCH -ErrorAction SilentlyContinue
    Pop-Location
}
