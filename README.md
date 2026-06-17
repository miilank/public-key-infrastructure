## Public Key Infrastructure

> Sistem za centralizovano izdavanje, čuvanje i upravljanje digitalnim sertifikatima prema **X.509** standardu.

### Sadržaj

- [Pregled](#pregled)
- [Tehnologije](#tehnologije)
- [Korisničke uloge](#korisničke-uloge)
- [Funkcionalnosti](#funkcionalnosti)
- [Kriptografska arhitektura](#kriptografska-arhitektura)
- [Hijerarhija ključeva](#hijerarhija-ključeva)
- [Lanac poverenja](#lanac-poverenja)
- [Neki bitni servisi](#neki-bitni-servisi)
- [Konfiguracija](#konfiguracija)
- [HTTPS](#https)

---

### Pregled

Aplikacija implementira **infrastrukturu javnih ključeva** koja podržava izdavanje sertifikata na svim nivoima hijerarhije (Root CA - Intermediate CA - End-Entity), njihovo bezbedno čuvanje, preuzimanje u obliku keystore-a, povlačenje uz CRL proveru, kao i kompletan sistem autentikacije sa dvofaktorskom zaštitom.

Sistem prati dobre prakse iz oblasti kriptografije: privatni ključevi se nikad ne čuvaju u plaintext obliku, koristi se trostepena hijerarhija ključeva za njihovu zaštitu, a sva komunikacija ide preko HTTPS-a.

---

### Tehnologije

**Backend**
- Java 21, Spring Boot 4
- Spring Security + JWT (access / refresh token)
- Bouncy Castle
- PostgreSQL

**Frontend**
- Angular 21

---

### Korisničke uloge

| Uloga | Prava |
|---|---|
| Administrator | Vidi sve sertifikate, izdaje sve tipove, dodaje CA korisnike |
| CA korisnik | Izdaje i vidi sertifikate samo za svoju organizaciju |
| Obični korisnik | Vidi samo svoje EE sertifikate, može uploadovati CSR (Certificate Signing Request) |


<p align="center">
  <img src="docs/slike/00-login.png" alt="PKI sistem" width="720"/>
</p>

---

### Funkcionalnosti

#### 1. Registracija i aktivacija naloga

Obični korisnici se registruju preko forme (email, lozinka uz minimalne zahteve jačine, ime, prezime, organizacija). Pored osnovnih podataka korisnik unosi i **svoj javni ključ**, koji server čuva i koristi za verifikaciju identiteta.

Nakon uspešne registracije korisniku se šalje mejl sa aktivacionim linkom.

Klikom na link otvara se stranica gde korisnik uploaduje **svoj privatni ključ**.

<p align="center">
  <img src="docs/slike/01-registration.png" alt="PKI sistem" width="720"/>
</p>

<p align="center">
  <img src="docs/slike/02-registration.png" alt="PKI sistem" width="720"/>
</p>

#### 2. Registracija CA korisnika

Administrator kreira organizaciju i CA korisnika unutar nje. CA korisnik dobija mejl sa aktivacionim linkom koji vodi na stranicu za postavljanje lozinke.

<p align="center">
  <img src="docs/slike/03-org-creation.png" alt="PKI sistem" width="720"/>
</p>

<p align="center">
  <img src="docs/slike/04-ca-registration.png" alt="PKI sistem" width="720"/>
</p>

<p align="center">
  <img src="docs/slike/05-ca-registration.png" alt="PKI sistem" width="720"/>
</p>

#### 3. Prijava i rad sa tokenima

Prijava ide preko email-a i lozinke. Po uspešnoj prijavi generišu se **access token** (kratak životni vek) i **refresh token** (znatno duži). Access token se šalje kroz zaglavlje svakog narednog zahteva, a po isteku se obnavlja pomoću refresh tokena.

#### 4. Dvofaktorska autentikacija (2FA)

Obični korisnik može u profilu uključiti obaveznu 2FA. Pri prijavi tada, uz lozinku, unosi i kod iz authenticator aplikacije (Google / Microsoft Authenticator). Povezivanje ide skeniranjem QR koda.

<p align="center">
  <img src="docs/slike/06-user-2fa.png" alt="PKI sistem" width="720"/>
</p>

<p align="center">
  <img src="docs/slike/07-user-2fa.png" alt="PKI sistem" width="720"/>
</p>

<p align="center">
  <img src="docs/slike/08-user-2fa.png" alt="PKI sistem" width="720"/>
</p>

<p align="center">
  <img src="docs/slike/09-user-2fa.png" alt="PKI sistem" width="720"/>
</p>

#### 5. Izdavanje sertifikata

Sistem podržava izdavanje na svim nivoima, sa proizvoljnim brojem intermediate nivoa. Korisnik unosi podatke o vlasniku (X500Name), period važenja, ekstenzije,... i bira CA izdavaoca. Pre potpisivanja proverava se **validnost izdavaoca**: period važenja, ispravnost potpisa i status povučenosti.

Admin kreira sertifikat i ima pregled svih sertifikata u sistemu.
<p align="center">
  <img src="docs/slike/10-admin-certificate-creation-1.png" alt="PKI sistem" width="720"/>
</p>

<p align="center">
  <img src="docs/slike/11-admin-certificate-creation-2.png" alt="PKI sistem" width="720"/>
</p>

<p align="center">
  <img src="docs/slike/12-admin-certificates.png" alt="PKI sistem" width="720"/>
</p>

Kada kliknemo na `View`:
<p align="center">
  <img src="docs/slike/13-admin-certificates-view.png" alt="PKI sistem" width="720"/>
</p>

CA može da izdaje sertifikat i ima pregled sertifikata na nivou svoje organizacije(slično kao prethodno prikazano).

<p align="center">
  <img src="docs/slike/14-ca-certificates.png" alt="PKI sistem" width="720"/>
</p>

Krajnji korisnik može pribaviti sertifikat na dva načina: slanjem zahteva za potpisivanje (CSR) sertifikacionom telu ili automatskim generisanjem (autogenerate), pri čemu sistem sam kreira par ključeva.

<p align="center">
  <img src="docs/slike/15-ee-certificates.png" alt="PKI sistem" width="720"/>
</p>

#### 6. Čuvanje sertifikata

Privatni ključevi se u bazi čuvaju **enkriptovani ključem organizacije**, koji je sam enkriptovan master ključem (vidi [Hijerarhiju ključeva](#hijerarhija-ključeva)). Master ključ nikad ne ulazi u bazu.

#### 7. Preuzimanje sertifikata

Sertifikat i pripadajući privatni ključ se na serveru pakuju u **keystore (PKCS12)**. Ako se preuzima bez privatnog ključa, dostupan je `.cer` / `.pem` format.

<p align="center">
  <img src="docs/slike/16-certificate-download.png" alt="PKI sistem" width="720"/>
</p>

#### 8. CSR (Certificate Signing Request)

End-entity korisnik lokalno generiše ključeve (npr. preko `openssl`-a), pravi CSR i uploaduje ga u `.pem` formatu. Bira CA za potpis i trajanje (uz poštovanje trajanja izabranog CA). Server nikad ne vidi privatni ključ.

Alternativa je **autogenerate** - server generiše par ključeva i nudi preuzimanje keystore-a *odmah* nakon generisanja; privatni ključ se ne može preuzeti naknadno.

<p align="center">
  <img src="docs/slike/17-ee-csr-request.png" alt="PKI sistem" width="720"/>
</p>

<p align="center">
  <img src="docs/slike/18-ee-autogenerate-1.png" alt="PKI sistem" width="720"/>
</p>

<p align="center">
  <img src="docs/slike/19-ee-autogenerate-2.png" alt="PKI sistem" width="720"/>
</p>

#### 9. Pregled sertifikata

- Administrator vidi **sve** sertifikate
<p align="center">
  <img src="docs/slike/12-admin-certificates.png" alt="PKI sistem" width="720"/>
</p>

- CA korisnik ima pregled sertifikata na nivou **svoje organizacije**
<p align="center">
  <img src="docs/slike/14-ca-certificates.png" alt="PKI sistem" width="720"/>
</p>

- Obični korisnik vidi **svoje EE** sertifikate
<p align="center">
  <img src="docs/slike/20-ee-certificates.png" alt="PKI sistem" width="720"/>
</p>


#### 10. Povlačenje sertifikata (Revocation)

Svaki korisnik može povući svoj sertifikat uz obavezno navođenje **razloga iz X.509 standarda**. Povučeni sertifikati (i njihovi ključevi) se više ne nude za dalje izdavanje. Provera povučenosti se vrši preko **CRL** servisa (`CRL Distribution Point` ekstenzija u sertifikatu).

<p align="center">
  <img src="docs/slike/21-revoke-certificate.png" alt="PKI sistem" width="720"/>
</p>

#### 11. Rotacija master ključa

Sistem podržava periodičnu rotaciju master ključa (npr. svakih 6 meseci). Pri rotaciji se generiše novi master ključ, a svi podaci enkriptovani starim ključem se automatski re-enkriptuju novim - bez narušavanja performansi tokom redovne upotrebe.

---

### Kriptografska arhitektura

Stvarni sertifikat se čuva kao **PEM enkodovani X.509 v3** sadržaj u koloni `certificateData`.

#### Proces potpisivanja sertifikata

Kada issuer (Root CA ili Intermediate CA) potpisuje novi sertifikat:

1. Pre kreiranja potpisa, generišu se RSA ključevi za novi sertifikat (javni i privatni)
2. Uzimaju se svi podaci novog sertifikata(po X.509, dakle neki atributi ne upadaju, kao RSA privatni ključ) uključujući njegov javni ključ
3. Izračunava se SHA-256 hash tih podataka
4. Hash se enkriptuje RSA privatnim ključem issuera – rezultat je digitalni potpis
5. Potpis se ugrađuje u sertifikat zajedno sa svim ostalim podacima
6. Celi sertifikat se serijalizuje u PEM format i čuva u `certificateData`

Bouncy Castle biblioteka automatski obavlja korake 3-6.

Provera potpisa funkcioniše obrnuto: uzima se javni ključ issuera iz njegovog `certificateData`, dekriptuje se potpis, izračunava se hash sadržaja i poredi sa dekriptovanim hashom. Bouncy Castle to radi jednim pozivom `certificate.verify(issuerPublicKey)`.

#### Čuvanje privatnih ključeva

Privatni ključ se čuva u `encryptedPrivateKey` koloni u tabeli `certificates`, ali nije prisutan za sve sertifikate:

- **ROOT i INTERMEDIATE** – uvek imaju privatni ključ u bazi jer se koristi za potpisivanje novih sertifikata
- **END_ENTITY (autogenerate)** – server generiše RSA par, privatni ključ se enkriptuje i privremeno čuva samo da bi korisnik mogao preuzeti keystore odmah nakon generisanja; korisnik ne može naknadno preuzeti privatni ključ
- **END_ENTITY (CSR upload)** – korisnik sam generiše ključeve lokalno i serveru šalje samo CSR sa javnim ključem; server nikad ne vidi privatni ključ i `encryptedPrivateKey` ostaje null

Privatni ključ se nikad ne čuva u plaintext obliku.

#### Simetrični algoritam - AES-256-GCM

Specifikacija nalaže da se kriptografski algoritmi dobro istraže i da se primene dobre prakse. Na osnovu toga odabran je AES-256-GCM kao algoritam za svu simetričnu enkripciju u sistemu.

AES-256 je simetrični algoritam koji koristi 256-bitni ključ, što ga čini otpornim na brute force napade. GCM (Galois/Counter Mode) je mod rada koji uz enkripciju pruža i proveru integriteta podataka kroz authentication tag – svaka izmena enkriptovanih podataka u bazi biće detektovana pri dekripciji.

Svaka enkripcija generiše novi nasumični IV (Initialization Vector) od 12 bajtova. IV osigurava da isti plaintext enkriptovan istim ključem svaki put daje drugačiji rezultat, čime se sprečava analiza uzoraka. IV nije tajan i čuva se uz enkriptovane podatke – spojeni su u jedan Base64 string koji se upisuje u bazu.

---

### Hijerarhija ključeva

Trostepena zaštita privatnih ključeva sertifikata:

```
masterKey (AES-256-GCM)
    └── enkriptuje → orgKey (AES-256-GCM) - po organizaciji
                        └── enkriptuje → RSA privatni ključ sertifikata
```

#### Master key

- Jedan AES-256-GCM ključ za celi sistem
- Čuva se u `application.properties` (`encryption.master-key`)
- Nikad ne ulazi u bazu
- Sve ostalo u sistemu zavisi od njega
- Sistem podržava periodičnu rotaciju master ključa (npr. svakih 6 meseci ili godinu dana), pri čemu se svi podaci enkriptovani starim ključem automatski re-enkriptuju novim.

#### Organization key (orgKey)

- Jedan AES-256-GCM ključ po organizaciji
- Generiše se kada se kreira organizacija
- Enkriptuje se master ključem i čuva u tabeli `organization_keys`
- Izoluje organizacije kriptografski – kompromitovanje jednog org ključa ne utiče na druge

#### RSA privatni ključ sertifikata

- Enkriptuje se orgKey-om organizacije kojoj sertifikat pripada (AES-256-GCM)
- Čuva se u `encryptedPrivateKey` koloni u tabeli `certificates`
- Nikad se ne čuva u plaintext obliku

---

### Lanac poverenja

```
Root CA (self-signed, issuer = null)
    └── Intermediate CA (signed by Root CA)
            └── End-Entity (signed by Intermediate CA)
```

- ROOT sertifikat sam sebe potpisuje, nema issuera
- INTERMEDIATE sertifikat ima CA prava (BasicConstraints: CA=true) i može potpisivati dalje
- END_ENTITY sertifikat nema CA prava i ne može biti issuer

---

### Neki bitni servisi

#### CryptoService

Bavi se AES-256-GCM operacijama:
- `encrypt(plaintext, keyBase64)` – enkriptuje string, vraća Base64 (IV + ciphertext)
- `decrypt(encryptedData, keyBase64)` – dekriptuje Base64 string
- `generateKey()` – generiše novi random AES-256 ključ

#### KeyManagementService

Bavi se upravljanjem ključevima:
- `generateOrgKey(organization)` – kreira i čuva enkriptovani org ključ za organizaciju
- `getOrgKey(organization)` – dekriptuje i vraća org ključ u plaintext obliku
- `encryptPrivateKey(privateKeyPem, organization)` – enkriptuje RSA privatni ključ
- `decryptPrivateKey(encryptedPrivateKey, organization)` – dekriptuje RSA privatni ključ

---

#### Tok pri kreiranju organizacije

```
1. Kreira se Organization entitet
2. keyManagementService.generateOrgKey(organization)
   - generiše random AES-256 orgKey (generiše se samo ključ, bez moda)
   - enkriptuje orgKey masterKey-om (AES-256-GCM - mod se koristi pri enkripciji)
   - čuva enkriptovani orgKey u organization_keys tabeli
```

#### Tok pri čuvanju sertifikata

```
1. Generišu se RSA ključevi za novi sertifikat
2. Bouncy Castle potpisuje sertifikat privatnim ključem issuera
3. certificateData (PEM) - direktno u bazu
4. keyManagementService.encryptPrivateKey(rsaPrivateKey, organization)
   - uzme enkriptovani orgKey iz baze
   - dekriptuje ga masterKey-om
   - enkriptuje RSA privatni ključ orgKey-om
   - vraća enkriptovani string
5. encryptedPrivateKey - u bazu
```

#### Tok pri čitanju privatnog ključa

```
1. Uzme encryptedPrivateKey iz certificates tabele
2. keyManagementService.decryptPrivateKey(encryptedPrivateKey, organization)
   - uzme enkriptovani orgKey iz baze za tu organizaciju
   - dekriptuje orgKey masterKey-om
   - dekriptuje RSA privatni ključ orgKey-om
   - vraća RSA privatni ključ u plaintext obliku
3. Koristi se za potpisivanje
4. Izbacuje se iz memorije
```

---

### Konfiguracija

Stvarni `application.properties` je u `.gitignore` jer sadrži master ključ i kredencijale. Master ključ se mogao čuvati u environment variables, ali u ovom projektu to nije tako implementirano.

Ovde se nalazi **`application.properties`** sa svim potrebnim ključevima i prekrivenim (placeholder) vrednostima - kopiraj ga i popuni svojim podacima.

```
spring.application.name=backend

spring.datasource.url=jdbc:postgresql://localhost:5432/ib
spring.datasource.username=<DB_USERNAME>
spring.datasource.password=<DB_PASSWORD>

spring.jpa.hibernate.ddl-auto=update
spring.jpa.show-sql=true
spring.jpa.properties.hibernate.dialect=org.hibernate.dialect.PostgreSQLDialect

jwt.expiration=900000
jwt.refresh-expiration=604800000
jwt.secret=<JWT_SECRET_BASE64>

encryption.master-key=<MASTER_KEY_BASE64>

sendgrid.api.key=<SENDGRID_API_KEY>
sendgrid.from.email=<FROM_EMAIL>

server.port=8443

spring.ssl.bundle.pem.local.keystore.certificate=file:certs/server-certificate.pem
spring.ssl.bundle.pem.local.keystore.private-key=file:certs/server-key.pem

server.ssl.bundle=local

encryption.rotation.cron=0 0 0 1 */6 *
```

---

### HTTPS

Backend servira isključivo HTTPS na portu `8443`.

Frontend se može pokrenuti u dva režima:

- `npm start` - HTTP (razvoj)
- `npm run start-https` - HTTPS

Za potpunu HTTPS komunikaciju između klijenta i servera koristi se `npm run start-https`.
