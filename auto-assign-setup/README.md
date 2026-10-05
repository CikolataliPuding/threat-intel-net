# Auto-assign by role — kurulum

Bu klasördeki dosyaları `.github/` altına taşıyın, sonra bu klasörü silin:

| Dosya | Hedef |
|---|---|
| `roles.yml` | `.github/roles.yml` |
| `auto-assign.yml` | `.github/workflows/auto-assign.yml` |
| `assign-by-role.js` | `.github/scripts/assign-by-role.js` |
| `assign-by-role.test.js` | `.github/scripts/assign-by-role.test.js` |

PowerShell (repo kökünden):

```powershell
New-Item -ItemType Directory -Force .github\scripts | Out-Null
Move-Item auto-assign-setup\roles.yml .github\roles.yml
Move-Item auto-assign-setup\auto-assign.yml .github\workflows\auto-assign.yml
Move-Item auto-assign-setup\assign-by-role*.js .github\scripts\
Remove-Item -Recurse auto-assign-setup
```

Sonra:

1. `.github/roles.yml` içinde Rol 2–4 kullanıcı adlarını doldurun (herkes repo collaborator olmalı).
2. Branch + PR açın (`chore/auto-assign`), merge edin.
3. Actions → **auto-assign** → *Run workflow*: önce `dry_run` açık, özete bakın; sonra kapalı çalıştırın.

Yerel test: `node --test .github/scripts/assign-by-role.test.js`
