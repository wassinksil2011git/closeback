# Closeback configuratie

Installatie, lokaal starten en deployment op Render staan in [README.md](README.md).

Closeback gebruikt een SQLite-database en een Python-server. Gebruikers, gehashte wachtwoorden, beheerdersverificatiecodes, sessies, abonnementen en maandelijkse berichtlimieten worden daarin bewaard. Wachtwoorden, verificatiecodes en sessietokens worden niet als leesbare tekst opgeslagen. Browserwijzigingen worden op dezelfde herkomst gecontroleerd; de server voegt onder meer Content-Security-Policy, framebescherming en, bij HTTPS, HSTS toe. Login-, registratie- en AI-verzoeken hebben eenvoudige limieten per serverproces.

## Lokaal starten op Windows

1. Installeer Python 3.10 of hoger.
2. Normale accounts kunnen direct registreren en inloggen. Stel SMTP alleen in als je het beheerdersaccount wilt verifiëren. Gebruik bij Gmail een app-wachtwoord, niet je gewone accountwachtwoord:

   ```powershell
   $env:SMTP_HOST = "smtp.gmail.com"
   $env:SMTP_PORT = "587"
   $env:SMTP_USER = "jouw-adres@gmail.com"
   $env:SMTP_PASSWORD = "jouw-app-wachtwoord"
   $env:SMTP_FROM = "jouw-adres@gmail.com"
   $env:APP_BASE_URL = "http://127.0.0.1:8000"
   $env:OPENAI_API_KEY = "jouw-openai-api-sleutel"
   $env:CLOSEBACK_ADMIN_EMAIL = "beheerder@jouwdomein.nl"
   ```

3. Start de site vanuit deze map:

   ```powershell
   python server.py
   ```

4. Open `http://127.0.0.1:8000`. Een normaal account wordt na registratie direct aangemaakt en ingelogd. In productie moet alleen het ingestelde beheerdersaccount een verificatiecode van 6 cijfers invoeren; die code is 24 uur geldig en kan maximaal 5 keer worden geprobeerd.

Voor uitsluitend lokaal gebruik kun je het beheerdersaccount zonder e-mailverificatie instellen door vóór het starten `CLOSEBACK_ALLOW_UNVERIFIED_ADMIN=1` te zetten, met `CLOSEBACK_HOST=127.0.0.1` en `APP_BASE_URL=http://127.0.0.1:8000`. Gebruik deze optie nooit online. De app weigert de uitzondering zodra de host of basis-URL niet lokaal is; het account blijft dan onbevestigd en krijgt geen beheerrechten totdat het e-mailadres is geverifieerd.

De database staat op Windows standaard in `%LOCALAPPDATA%\Closeback\closeback.sqlite3` en blijft bestaan als je de sitebestanden bijwerkt. Stel `CLOSEBACK_DB_PATH` in om een andere opslaglocatie te gebruiken.

Accountgegevens, abonnementen, maandgebruik en actieve sessies worden in deze database bewaard. Een geslaagde login blijft standaard 30 dagen actief, ook na een serverherstart. Het wachtwoord wordt alleen als veilige hash opgeslagen. Abonnementen blijven aan het account gekoppeld; opzeggen stopt toekomstige verlengingen en bewaart de abonnementsgegevens.

## Profiel en facturen

Op `/profiel` kan een ingelogde gebruiker het e-mailadres en wachtwoord wijzigen. Voor beide acties is het huidige wachtwoord nodig; andere actieve sessies worden daarna beëindigd. Betaalde Mollie-abonnementen kunnen daar worden opgezegd. Een handmatig toegekend plan kan de gebruiker daar zelf beëindigen.

De aparte Closeback App start op `/closeback-app` en biedt de modules Berichten en Facturen. Op `/facturen` kan iedere gebruiker facturen voor eigen klanten maken, opslaan en later afdrukken of via de printdialoog als PDF opslaan. Facturen zijn per account afgeschermd, krijgen een oplopend nummer per jaar en kunnen als concept, verzonden, betaald of geannuleerd worden bijgehouden. De zakelijke afdruk/PDF toont de bedrijfsgegevens, klant, factuur- en vervaldatum, betalingsgegevens, btw-specificatie per tarief en totalen. Upload bij je bedrijfsgegevens optioneel een PNG-, JPG- of WebP-logo van maximaal 5 MB; het logo wordt bewaard voor nieuwe facturen en als momentopname bij iedere factuur opgeslagen. De app verstuurt geen facturen. Met `OPENAI_API_KEY` kan de AI-factuurassistent een concept uit een vrije beschrijving voorbereiden. Alleen die beschrijving wordt naar OpenAI gestuurd; bedrijfsprofiel, IBAN en opgeslagen facturen worden niet meegestuurd. AI mag ontbrekende klantgegevens, bedragen, hoeveelheden, btw-tarieven of datums niet invullen. Totalen en btw worden door de server berekend. Controleer alle AI-velden en vul ontbrekende gegevens aan voordat je opslaat. Vul bedrijfsnaam, adres, btw-nummer, KvK-nummer en IBAN zelf in en controleer zelf of je facturen voldoen aan de regels die voor jouw onderneming gelden.

Voor iedere succesvolle Mollie-betaling voor Pro of Unlimited wordt automatisch een betaalde abonnementfactuur aan het account van de klant toegevoegd. Mollie-betalingen zijn idempotent gekoppeld aan facturen, zodat herhaalde webhooks geen dubbele facturen maken. Pro kost €4,99 exclusief 21% btw (€6,04 inclusief); Unlimited kost €12,49 exclusief btw (€15,11 inclusief). Handmatig toegekende plannen zijn gratis en krijgen geen factuur.

Stel voor abonnementfacturen de officiële gegevens van Closeback als servervariabelen in. Naam en adres zijn verplicht; de overige gegevens zijn optioneel. Gebruik de echte juridische bedrijfsgegevens, geen voorbeeldwaarden:

```powershell
$env:CLOSEBACK_LEGAL_NAME = "Juridische bedrijfsnaam"
$env:CLOSEBACK_LEGAL_ADDRESS = "Officieel vestigingsadres"
$env:CLOSEBACK_LEGAL_EMAIL = "facturen@jouwdomein.nl"
$env:CLOSEBACK_VAT_NUMBER = "Btw-nummer indien van toepassing"
$env:CLOSEBACK_KVK_NUMBER = "KvK-nummer indien van toepassing"
$env:CLOSEBACK_IBAN = "IBAN indien gewenst op facturen"
```

Zolang de verplichte Closeback-factuurgegevens ontbreken, weigert de server nieuwe betaalde abonnementen af te rekenen. Betalingen vereisen daarnaast de Mollie-configuratie hieronder. Klantfacturen gebruiken de gegevens die de gebruiker zelf op `/facturen` invult; abonnementfacturen gebruiken de serverinstellingen voor Closeback.

## AI-berichten en ondernemersnetwerk

De accountnaam wordt bij registratie één keer opgeslagen en automatisch als afzender onder gegenereerde berichten gezet. Op `/berichten` kunnen gebruikers een branche of beroep invullen of een snelle branchekeuze maken. De situatieknoppen passen zich aan voor onder meer fietsenmakers, autobedrijven/garages en makelaars; werkplaatsberichten omvatten reparatie-updates, gereedmeldingen, onderhoud, APK- of veiligheidscontroles en onderdelen. Met `OPENAI_API_KEY` gebruikt berichtgeneratie de OpenAI Responses API; optioneel kun je `OPENAI_MODEL` instellen (standaard `gpt-4.1-mini`). De beschrijving, branche, naam van de ontvanger en accountnaam worden bij AI-generatie naar OpenAI gestuurd. Zonder sleutel gebruikt Closeback een vaste complete template en doet geen externe API-aanroep. Controleer ieder bericht en verstuur het zelf. De limiet wordt server-side per account bijgehouden: Gratis 5 berichten, Pro 50 berichten en Unlimited onbeperkt per kalendermaand (UTC). Mislukte AI-aanvragen verbruiken geen tegoed.

Closeback Connect is de zelfstandige netwerkapp op `/closeback-connect`, met de ledenfeed op `/closeback-connect/feed`. `/connectback` en `/netwerk` blijven beschikbaar als compatibiliteitsroutes. Connect is beschikbaar voor accounts met Pro of Unlimited (inclusief een admin-toekenning en een nog lopende betaalperiode na opzegging); gratis accounts krijgen een upgradeverwijzing. Beheerders behouden toegang, ook wanneer Connect in onderhoud staat. In Connect zijn profielen, posts met foto's of MP4/WebM-video, likes, reacties, volgers, stories die na 24 uur verlopen, zoeken/ontdekken, meldingen en rapporteren beschikbaar. Veranderde toegangs- en moderatieregels worden server-side gecontroleerd; een ingeschakelde functie kan daardoor niet worden gebruikt via een rechtstreekse API-aanroep. Foto's zijn JPG, PNG of WebP tot 5 MB; video's zijn MP4/WebM tot 25 MB. Profielmedia en communitymedia zijn alleen via ingelogde routes zichtbaar. Beheerders kunnen ongepaste posts en reacties verwijderen. Deel geen vertrouwelijke persoonsgegevens of woninginformatie.

## Beheerdersaccount

Stel `CLOSEBACK_ADMIN_EMAIL` in op het e-mailadres van de accounteigenaar en verifieer dat account. Alleen dit eigenaarsaccount kan de accountbrede gebruikers-, abonnements- en activiteitsgegevens in het adminpanel bekijken en beheren; andere gebruikers zien alleen hun eigen factuurprofiel, facturen en accountgegevens. Beheerdersrollen bieden geen toegang tot facturen of accountbrede overzichten. Beheerders kunnen Connect blijven gebruiken volgens hun rol. Verwijderen van accounts is niet beschikbaar. Het dashboard toont account- en Connect-statistieken, activiteit, moderatierapporten en gebruikers, plus de actieve abonnementenmix en het aantal gegenereerde berichten per maand over zes maanden. Gebruikers kunnen op abonnement, status en rol worden gefilterd en op aanmaakdatum, berichtgebruik of naam worden gesorteerd. De accounteigenaar kan rollen, blokkades, abonnementen en Connect-functies beheren, inclusief onderhoudsmodus. Onderhoudsmodus beperkt alleen Connect; beheer blijft bereikbaar. Elke database wordt bij het starten automatisch gemigreerd met tabellen voor volgers, stories, meldingen, moderatierapporten, platforminstellingen en activiteiten. Maak voor updates en livegang eerst een back-up van de SQLite-database.

## Abonnementen en betalingen

Automatische maandbetalingen lopen via Mollie. Stel op de productieserver deze variabelen in:

```powershell
$env:MOLLIE_API_KEY = "jouw-mollie-live-api-sleutel"
$env:APP_BASE_URL = "https://jouw-domein.nl"
```

Gebruik voor echte betalingen een live API-sleutel uit Mollie en zorg dat het domein publiek via HTTPS bereikbaar is. Mollie moet de webhook op `https://jouw-domein.nl/api/mollie-webhook` kunnen bereiken. De betaalmethode/mandaat voor terugkerende betalingen moet in Mollie actief zijn. De opgegeven bankrekening voor uitbetalingen stel je in bij Mollie; de IBAN is niet de betaal-API-sleutel.

## Online hosten

De Python-server moet continu draaien; alleen `index.html` hosten is niet voldoende. Stel SMTP-, OpenAI- en Mollie-instellingen als omgevingsvariabelen in, niet in de broncode of frontend. Zet `APP_BASE_URL` op het publieke HTTPS-adres, publiceer de Python-server niet rechtstreeks op het internet en gebruik een onderhouden reverse proxy met TLS, firewall en requestlimieten. Als die proxy de inkomende `X-Forwarded-For`-header overschrijft met het echte client-IP, kun je `CLOSEBACK_TRUST_PROXY=1` instellen voor IP-gebaseerde limieten; zet dit nooit aan wanneer clients de header zelf kunnen aanleveren. Beperk bestandssysteemrechten op de SQLite-database tot het serviceaccount, versleutel back-ups en houd het besturingssysteem, Python en dependencies bijgewerkt. De ingebouwde requestlimieten werken per serverproces en vervangen geen productie-WAF of gedistribueerde limieten. Geen enkele applicatie kan als volledig hackbestendig worden gegarandeerd. Voor meerdere gelijktijdige appservers is een gedeelde database nodig in plaats van SQLite. Test eerst registratie, beheerdersverificatie, generatie, betaling, terugkerende betaling en opzegging op een testomgeving voordat je live betalingen accepteert.
