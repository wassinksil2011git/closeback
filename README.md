# Closeback

Closeback is een Python-site voor klantberichten, facturen en een ondernemersnetwerk. De pagina's en `server.py` horen bij elkaar. Alleen de HTML-bestanden publiceren is niet genoeg.

De server gebruikt de Python-standaardbibliotheek. Sleutels en wachtwoorden komen uit omgevingsvariabelen of een lokaal `.env`-bestand, niet uit de broncode.
Test
## Bestanden

| Pad | Rol |
| --- | --- |
| `server.py` | De server en de API |
| `*.html`, `assets/` | Pagina's en afbeeldingen |
| `requirements.txt` | Python-pakketten; nu geen extra pakketten |
| `.env.example` | Voorbeeld van lokale instellingen, zonder geheimen |
| `render.yaml` | Deploybeschrijving voor Render |
| `Dockerfile`, `docker-compose.yml` | Dezelfde site in een container |
| `tests/` | Geautomatiseerde tests |
| `DATABASE_SETUP.md` | Accounts, facturen, AI, Mollie en beheer |

## Lokaal starten

1. Installeer Python 3.12.
2. Open een terminal in deze map.
3. Installeer de afhankelijkheden en start de site:

   ```powershell
   python -m pip install -r requirements.txt
   python server.py
   ```

4. Open [http://127.0.0.1:8000](http://127.0.0.1:8000).

Registreren en inloggen werken zo direct. De database staat op Windows in `%LOCALAPPDATA%\Closeback\closeback.sqlite3`.

Optionele instellingen, zoals e-mail of OpenAI, zet je in een bestand `.env`. Kopieer `.env.example` en vul alleen in wat je nodig hebt. Bestaande omgevingsvariabelen blijven voorgaan op `.env`.

```powershell
copy .env.example .env
```

## Tests

```powershell
python -m unittest discover -s tests -t .
```

## Docker

Docker is niet nodig voor lokaal gebruik. Dezelfde site starten in een container:

```powershell
docker compose up --build
```

Open daarna [http://localhost:8080](http://localhost:8080).

## Deployen op Render

1. Zet deze map in een Git-repository en push die naar GitHub of GitLab.
2. Maak op [Render](https://render.com) een nieuwe **Blueprint** en wijs naar deze repository. Render leest `render.yaml`.
3. Vul bij de eerste deploy `APP_BASE_URL` in met het adres dat Render toont, bijvoorbeeld `https://closeback-xxxx.onrender.com`. Gebruik precies dat adres, inclusief `https://`.
4. Startcommando is `python server.py`. Render zet zelf de poort in `PORT`. De server luistert dan op `0.0.0.0`.

Optionele variabelen stel je in het Render-dashboard in, niet in `render.yaml` of de code: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `OPENAI_API_KEY`, `OPENAI_MODEL`, `MOLLIE_API_KEY`, `CLOSEBACK_ADMIN_EMAIL` en de `CLOSEBACK_LEGAL_*`-gegevens. Wat elke variabele doet, staat in `DATABASE_SETUP.md`.

De gratis Render-service valt na ongeveer vijftien minuten zonder bezoekers in slaap. Het eerste bezoek daarna duurt ongeveer een minuut. Accounts en uploads staan in een SQLite-bestand op de tijdelijke schijf (`/tmp/closeback.sqlite3`) en verdwijnen als de service slaapt of opnieuw start. Dat past bij een testsessie, niet bij blijvende accounts of betalingen.

Zet `CLOSEBACK_ALLOW_UNVERIFIED_ADMIN` niet aan op Render. Die optie werkt alleen op deze computer.

## Geheimen

Zet API-sleutels, SMTP-wachtwoorden en Mollie-sleutels alleen in `.env` op je eigen computer of in de omgevingsvariabelen van Render. `.env` hoort niet in git. Het voorbeeld `.env.example` bevat geen echte waarden.
