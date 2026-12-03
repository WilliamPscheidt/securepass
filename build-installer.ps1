$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
Push-Location $Root

try {
    Write-Host "1/5 Gerando recurso de icone (.syso)..."
    windres -i app.rc -o app_windows_amd64.syso -O coff
    Copy-Item app_windows_amd64.syso cmd\installer\app_windows_amd64.syso -Force

    Write-Host "2/5 Compilando GoPassword.exe e GoPasswordNativeHost.exe..."
    go build -ldflags="-H windowsgui" -o GoPassword.exe .
    go build -o GoPasswordNativeHost.exe ./cmd/native-host

    Write-Host "3/5 Preparando payload do instalador..."
    $Payload = Join-Path $Root "cmd\installer\payload"
    if (Test-Path $Payload) { Remove-Item $Payload -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $Payload | Out-Null

    Copy-Item "GoPassword.exe" (Join-Path $Payload "GoPassword.exe")
    Copy-Item "GoPasswordNativeHost.exe" (Join-Path $Payload "GoPasswordNativeHost.exe")
    Copy-Item "assets\icon.ico" (Join-Path $Payload "icon.ico")
    Copy-Item "assets\icon.png" (Join-Path $Payload "icon.png")
    Copy-Item "edge-extension" (Join-Path $Payload "edge-extension") -Recurse

    Write-Host "4/5 Compilando GoPasswordSetup.exe..."
    go build -ldflags="-H windowsgui" -o GoPasswordSetup.exe ./cmd/installer

    Write-Host "5/5 Limpando arquivos temporarios..."
    Remove-Item $Payload -Recurse -Force

    Write-Host "Instalador gerado com sucesso: $(Join-Path $Root 'GoPasswordSetup.exe')"
}
finally {
    Pop-Location
}
