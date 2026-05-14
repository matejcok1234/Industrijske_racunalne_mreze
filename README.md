# Upravljanje Universal robotom uz proširenje (Web Sučelje)

Ovaj repozitorij sadrži PHP web aplikaciju za upravljanje Universal robotom (UR). Aplikacija komunicira s robotom putem URScript sučelja, Dashboard servera i RealTime sučelja te pruža korisniku jednostavno web sučelje za kontrolu gibanja i programa robota.

## Značajke

- **Ručno upravljanje (TCP i Zglobovi):** Translacija alata (X, Y, Z), rotacija alata (Rx, Ry, Rz) i pomicanje pojedinačnih zglobova (J1-J6).
- **Apsolutne koordinate:** Postavljanje TCP-a u zadane apsolutne pozicije (u radijanima i milimetrima).
- **Upravljanje programima:** Učitavanje, pokretanje i zaustavljanje `.urp` programa preko Dashboard sučelja (port 29999).
- **Očitanje stanja (RealTime):** Prikaz trenutnih pozicija zglobova i stanja alata (TCP pose) pomoću RealTime sučelja (port 30003).
- **Soft E-STOP:** Mogućnost brzog softverskog zaustavljanja robota i trenutnog programa.
- **SSH Integracija:** Prikaz liste dostupnih programa na robotu putem SSH veze.

## Struktura datoteka

- `site/public/` - Glavne stranice aplikacije (sučelje za robota, prijava, odjava).
- `site/src/` - Pozadinska logika (autentikacija, rate limiting, logging).
- `site/storage/` - Sigurno spremište za zapisivanje aplikacijskih logova.
- `Caddyfile` - Konfiguracija za pokretanje lokalnog HTTPS servera i reverse proxy-ja.
- `Cok_Matej_Upravljanje_Universal_robotom_uz_prosirenje.pdf` - Dokumentacija rada i projekta.

## Preduvjeti i pokretanje

1. **PHP:** Potreban je PHP 7.4 ili noviji s omogućenim `sockets` i `ssh2` ekstenzijama.
2. **Pokretanje aplikacije:**
   Za brzo lokalno testiranje možete koristiti ugrađeni PHP server u mapi `site/public`:
   ```bash
   cd site/public
   php -S localhost:9000
   ```
   Za naprednije postavljanje s Caddyjem, možete koristiti priloženi `Caddyfile` koji postavlja reverse proxy i automatske lokalne SSL certifikate.

3. **Spajanje na robota:** 
   U web sučelju upišite IP adresu robota (zadana adresa je `192.168.40.27`). Možete također upisati SSH podatke (korisničko ime i lozinku) ako želite dohvaćati listu programa s robota.
