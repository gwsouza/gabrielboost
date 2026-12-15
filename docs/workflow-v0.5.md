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
      - name: Compilar .exe (PyInstaller)
        run: |
          pip install pyinstaller
          pyinstaller --onefile --windowed --name GSBoost --icon assets/gsboost.ico --version-file version_info.txt gabriel_boost.py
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
