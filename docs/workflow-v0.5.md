# Alteração do workflow para a v0.5.0 / GS Boost (colar no GitHub)

A Muse não tem permissão para editar arquivos em `.github/workflows/`,
então esta alteração precisa ser feita uma vez pelo Gabriel no site do
GitHub. Ela faz três coisas:

1. **Ícone + informações de versão** no executável (mitigação de
   SmartScreen — não elimina o aviso sem certificado; ver README).
2. **Renomeia o executável para `GSBoost.exe`** (rebrand GS Boost).
3. **Atualiza o manifesto** (`update.json`) e a release para apontarem
   para o nome novo do asset — sem isso o atualizador procuraria o
   `GabrielBoost.exe` antigo e não acharia.
4. **Injeta o segredo de assinatura das keys** no `.exe` a partir do
   secret `GSBOOST_SIGNING_SECRET` do GitHub (o valor nunca aparece no
   repositório nem nos logs).

## Antes de tudo: criar o secret de assinatura das keys

1. No seu PC, gere o segredo: `GSBoost.exe --gerar-segredo` (ou
   `python gabriel_boost.py --gerar-segredo`). Ele cria
   `~/.gsboost-secret` e mostra o valor — guarde no seu cofre.
2. No GitHub: repositório → **Settings → Secrets and variables →
   Actions → New repository secret**, nome `GSBOOST_SIGNING_SECRET`,
   valor = o mesmo segredo do passo 1.
3. Gere a sua key admin: `GSBoost.exe --gerar-key-admin`.

Sem o secret cadastrado, a fábrica falha de propósito no passo
"Injetar segredo de assinatura" (melhor falhar do que publicar um
`.exe` que aceita keys do segredo de desenvolvimento).

## Passo a passo (recomendado: substituir o arquivo inteiro)

1. Abra o editor do workflow:
   `https://github.com/gwsouza/gabrielboost/edit/main/.github/workflows/build-windows.yml`
2. Selecione tudo (Ctrl+A), apague e cole o conteúdo completo abaixo.
3. Clique em **Commit changes**. Confira a indentação: espaços, nunca TAB.
4. Publique a release com a tag **`v0.5.0`** (Releases → Draft a new
   release → Select tag → `v0.5.0` → Create new tag → título
   `GS Boost v0.5.0` → Publish release). A fábrica compila e anexa
   `GSBoost.exe` + `update.json`.
5. Teste o atualizador a partir do app antigo (Administrador → Baixar e
   instalar atualização). Observação: a troca acontece no lugar, então o
   arquivo no disco pode continuar com o nome antigo — para ficar
   `GSBoost.exe`, baixe o asset da release uma vez. Depois disso,
   atualizações voltam a ser automáticas.

## Conteúdo completo do workflow

```yaml
name: Compilar GS Boost (.exe Windows)

on:
  workflow_dispatch:
  push:
    tags: ["v*"]

permissions:
  contents: write

jobs:
  build:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Testes
        run: |
          pip install pytest
          python -m pytest tests -q
      - name: Gerar ícone do app
        run: python assets/make_icon.py
      - name: Injetar segredo de assinatura das keys
        shell: pwsh
        env:
          GSBOOST_SIGNING_SECRET: ${{ secrets.GSBOOST_SIGNING_SECRET }}
        run: |
          if (-not $env:GSBOOST_SIGNING_SECRET) {
            throw "Secret GSBOOST_SIGNING_SECRET não cadastrado (Settings > Secrets and variables > Actions)."
          }
          $escaped = $env:GSBOOST_SIGNING_SECRET.Replace('\', '\\').Replace('"', '\"')
          "SECRET = `"$escaped`"" | Out-File -Encoding utf8 _gsboost_secret.py
      - name: Baixar sensor de temperatura (LibreHardwareMonitor)
        shell: pwsh
        run: |
          $rel = Invoke-RestMethod "https://api.github.com/repos/LibreHardwareMonitor/LibreHardwareMonitor/releases/latest"
          $asset = $rel.assets | Where-Object { $_.name -like "LibreHardwareMonitor*.zip" } | Select-Object -First 1
          Invoke-WebRequest $asset.browser_download_url -OutFile lhm.zip
          Expand-Archive lhm.zip -DestinationPath lhm -Force
          New-Item -ItemType Directory -Force sensores | Out-Null
          Copy-Item (Get-ChildItem lhm -Recurse -Filter "LibreHardwareMonitorLib.dll").FullName sensores/
          Get-ChildItem sensores
      - name: Compilar .exe (PyInstaller)
        run: |
          pip install pyinstaller pythonnet
          pyinstaller --onefile --windowed --name GSBoost --icon assets/gsboost.ico --version-file version_info.txt --hidden-import _gsboost_secret --hidden-import clr --add-data "sensores;sensores" gabriel_boost.py
      - name: Gerar manifesto de atualização (update.json)
        shell: pwsh
        run: |
          $version = (python gabriel_boost.py --version).Split()[-1]
          $sha = (Get-FileHash dist/GSBoost.exe -Algorithm SHA256).Hash.ToLower()
          $manifest = @{
            version = $version
            url = "https://github.com/${{ github.repository }}/releases/latest/download/GSBoost.exe"
            sha256 = $sha
            notes = "GS Boost $version"
          } | ConvertTo-Json
          $manifest | Out-File -Encoding utf8 update.json
          Get-Content update.json
      - uses: actions/upload-artifact@v4
        with:
          name: GSBoost-windows
          path: |
            dist/GSBoost.exe
            update.json
      - name: Publicar release (somente em tag v*)
        if: startsWith(github.ref, 'refs/tags/v')
        shell: pwsh
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          $ErrorActionPreference = "Continue"
          gh release view "${{ github.ref_name }}" *> $null
          if ($LASTEXITCODE -eq 0) {
            gh release upload "${{ github.ref_name }}" dist/GSBoost.exe update.json --clobber
          } else {
            gh release create "${{ github.ref_name }}" dist/GSBoost.exe update.json --title "GS Boost ${{ github.ref_name }}" --generate-notes
          }
```
