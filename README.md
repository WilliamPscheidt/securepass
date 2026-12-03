# securepass

Sistema de armazenamento seguro de senhas em **Go** com interface gráfica desktop (**Fyne**) e extensão para **Microsoft Edge** (Manifest V3 + Native Messaging).

## Arquitetura de Segurança

- **KDF**: Argon2id (`64 MiB`, `4` iterações, `4` threads, salt aleatório de `32 bytes`).
- **Criptografia Autenticada**: XChaCha20-Poly1305 com nonce aleatório de `24 bytes` por salvamento e cabeçalho autenticado via **AAD**.
- **Escrita Atômica**: Gravação em arquivo temporário com `Sync()` seguida de `Rename()` atômico.
- **Proteção de Memória**: Chaves e segredos zerados via `ZeroBytes` ao bloquear ou fechar o aplicativo.
- **Auto-Lock & Clipboard**: Bloqueio automático por inatividade e limpeza automática da área de transferência.
- **Ícones de Sites**: Busca assíncrona de favicons por domínio com proteção contra SSRF e limite de tamanho.

## Como Compilar e Executar

```powershell
# Executar testes unitários
go test -v ./internal/security ./internal/vault

# Compilar aplicativo desktop
go build -ldflags="-H windowsgui" -o GoPassword.exe .

# Compilar Native Messaging Host para a extensão Edge
go build -o GoPasswordNativeHost.exe ./cmd/native-host
```

## Extensão para Microsoft Edge

1. Abra `edge://extensions` e ative o **Modo de desenvolvedor**.
2. Clique em **Carregar sem pacote** e selecione a pasta `edge-extension/`.
3. Copie o **ID da extensão** gerado pelo Edge.
4. Execute no PowerShell:
   ```powershell
   .\edge-extension\native-host\install-host.ps1 -ExtensionId "<ID_DA_EXTENSAO>"
   ```
