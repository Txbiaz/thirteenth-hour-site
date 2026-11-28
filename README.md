# thirteenth-hour-site

Verschlüsselte interne Projektseite, ausgeliefert über GitHub Pages.

- Der Branch `gh-pages` enthält nur eine Login-Seite, CSS/JS und `payload.json`.
- `payload.json` ist mit AES-256-GCM verschlüsselt (Schlüssel per PBKDF2-SHA-256, 600.000 Iterationen).
- Klartext und Build-Skripte liegen nicht in diesem Repository.
