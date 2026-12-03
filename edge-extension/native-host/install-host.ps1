param(
    [Parameter(Mandatory = $true)]
    [string]$ExtensionId
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$HostExe = Join-Path $RepoRoot "GoPasswordNativeHost.exe"

if (-not (Test-Path $HostExe)) {
    Write-Host "Compilando GoPasswordNativeHost.exe..."
    Push-Location $RepoRoot
    go build -o GoPasswordNativeHost.exe ./cmd/native-host
    Pop-Location
}

$ManifestPath = Join-Path $PSScriptRoot "com.gopassword.vault.json"
$Manifest = @{
    name            = "com.gopassword.vault"
    description     = "GoPassword Native Messaging Host"
    path            = $HostExe
    type            = "stdio"
    allowed_origins = @("chrome-extension://$ExtensionId/")
} | ConvertTo-Json -Depth 4

Set-Content -Path $ManifestPath -Value $Manifest -Encoding UTF8

$RegPath = "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.gopassword.vault"
New-Item -Path $RegPath -Force | Out-Null
Set-ItemProperty -Path $RegPath -Name "(Default)" -Value $ManifestPath

Write-Host "Host nativo registrado com sucesso para a extensao $ExtensionId!"
Write-Host "Manifesto: $ManifestPath"
