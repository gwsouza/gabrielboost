# Alteração do workflow para a v0.5.0 (colar no GitHub)

A Muse não tem permissão para editar arquivos em `.github/workflows/`,
então esta alteração precisa ser feita uma vez pelo Gabriel no site do
GitHub. Ela adiciona o **ícone** e as **informações de versão** ao
`GabrielBoost.exe` compilado (mitigação de SmartScreen — não elimina o
aviso sem certificado de assinatura; ver README).

## Passo a passo

1. Abra o editor do workflow:
   `https://github.com/gwsouza/gabrielboost/edit/main/.github/workflows/build-windows.yml`
2. Localize o bloco **Compilar .exe (PyInstaller)**:

   ```yaml
         - name: Compilar .exe (PyInstaller)
           run: |
             pip install pyinstaller
             pyinstaller --onefile --windowed --name GabrielBoost gabriel_boost.py
   ```

3. Substitua por:

   ```yaml
         - name: Gerar ícone do app
           run: python assets/make_icon.py
         - name: Compilar .exe (PyInstaller)
           run: |
             pip install pyinstaller
             pyinstaller --onefile --windowed --name GabrielBoost --icon assets/gabrielboost.ico --version-file version_info.txt gabriel_boost.py
   ```

   Atenção à indentação: os `- name:` alinhados com os outros passos e o
   conteúdo do `run: |` com 2 espaços a mais que o `run:`.

4. Clique em **Commit changes**.
5. Depois publique a release com a tag **`v0.5.0`** (Releases → Draft a
   new release → Select tag → `v0.5.0` → Create new tag → título
   `GabrielBoost v0.5.0` → Publish release). A fábrica compila já com
   ícone + versão embutidos e anexa `GabrielBoost.exe` e `update.json`.
6. No app antigo, guia **Administrador → Baixar e instalar atualização**
   para testar o atualizador de ponta a ponta.
