# Public Key Infrastructure

### 🟢 Pregled sistema

Sistem implementira infrastrukturu javnih ključeva (PKI) koja podržava centralizovano izdavanje, čuvanje i upravljanje digitalnim sertifikatima prema X.509 standardu.

---

### 🟢 Korisničke uloge

| Uloga | Prava |
|---|---|
| Administrator | Vidi sve sertifikate, izdaje sve tipove, dodaje CA korisnike |
| CA korisnik | Izdaje i vidi sertifikate samo za svoju organizaciju |
| Obični korisnik | Vidi samo svoje EE sertifikate, može uploadovati CSR (Certificate Signing Request) |

---

### 🟢 Kriptografska arhitektura

Svaki sertifikat sadrži sljedeće atribute:

- **commonName** – CN, ime osobe ili servera
- **organizationName** – O, naziv organizacije
- **organizationUnit** – OU, odjeljenje unutar organizacije
- **locality** – L, grad
- **state** – S, provincija ili regija
- **country** – C, dvoslovni kod države (npr. RS)
- **email** – E, email adresa vlasnika
- **validFrom / validTo** – period važenja sertifikata
- **serialNumber** – jedinstven identifikator sertifikata u sistemu
- **type** – tip sertifikata: ROOT CA, INTERMEDIATE CA ili END_ENTITY
- **status** – trenutni status: ACTIVE, REVOKED(povučen od strane administratora iako nije istekao rok validnosti) ili EXPIRED(istekao rok validnosti)
- **issuer** – referenca na sertifikat koji je potpisao ovaj sertifikat (null za ROOT); ovaj atribut zajedno sa atributom `type` čini lanac povjerenja
- **user** – korisnik koji posjeduje sertifikat (samo za END_ENTITY, null za CA sertifikate, tj. za sertifikate koji imaju pravo da potpisuju druge sertifikate svojim privatnim RSA ključem)
- **organization** – organizacija kojoj sertifikat pripada
- **encryptedPrivateKey** – RSA privatni ključ vlasnika, enkriptovan AES ključem organizacije prije upisa u bazu
- **certificateData** je PEM enkodovani X.509 v3 sertifikat koji sadrži:
   - **Version** – verzija X.509 standarda (v3)
   - **Serial number** – serijski broj sertifikata
   - **Signature algorithm** – algoritam korišten za potpis (SHA256withRSA)
   - **Issuer** – X500Name onoga ko je potpisao (CN, O, OU, L, S, C, E)
   - **Validity** – period važenja (validFrom, validTo)
   - **Subject** – X500Name vlasnika (CN, O, OU, L, S, C, E)
   - **Public key** – RSA javni ključ vlasnika
   - **Extensions**:
      - BasicConstraints – da li sertifikat ima CA prava (CA: TRUE za ROOT i INTERMEDIATE, CA: FALSE za END_ENTITY)
      - KeyUsage – namjena ključa (keyCertSign za CA sertifikate, digitalSignature za END_ENTITY)
      - SubjectKeyIdentifier – jedinstveni identifikator javnog ključa
      - CRL Distribution Points – URL za provjeru povučenosti sertifikata
   - **Signature** – digitalni potpis issuera (SHA-256 hash sadržaja enkriptovan RSA privatnim ključem issuera); unutar je sertifikata ali je fizički odvojen od njega

Bouncy Castle biblioteka automatski upisuje version, signature algorithm, signature(sam ga izračunava), ostalo programer navodi kroz builder.

X500Name polja (commonName, organizationName, organizationUnit, locality, state, country, email) su izvučena kao zasebne kolone radi lakšeg pretražavanja u bazi, ali su ta ista polja sadržana i unutar `certificateData`. Atributi kao type, status, user i organization su dodatni atributi van X.509 standarda koji služe za upravljanje sertifikatima u sistemu.

`certificateData` je jedini atribut koji sadrži stvarni X.509 sertifikat – sve ostalo su pomoćni podaci. Čuva se direktno u bazi u PEM formatu.

Po X.509 standardu, kombinacija `(issuer, serialNumber)` mora biit jedinstvena u cijelom sistemu(koristi se za identifikaciju sertifikata u CRL listi povučenih sertifikata).

Privatni ključ se čuva u `encryptedPrivateKey` koloni u tabeli `certificates`, ali nije prisutan za sve sertifikate:

- **ROOT i INTERMEDIATE** – uvijek imaju privatni ključ u bazi jer se koristi za potpisivanje novih sertifikata
- **END_ENTITY (autogenerate)** – server generiše RSA par, privatni ključ se enkriptuje i privremeno čuva samo da bi korisnik mogao preuzeti keystore odmah nakon generisanja; korisnik ne može naknadno preuzeti privatni ključ
- **END_ENTITY (CSR upload)** – korisnik sam generiše ključeve lokalno i serveru šalje samo CSR sa javnim ključem; server nikad ne vidi privatni ključ i `encryptedPrivateKey` ostaje null

Privatni ključ se nikad ne čuva u plaintext obliku.

### 🟢 Proces potpisivanja sertifikata

Kada issuer (Root CA ili Intermediate CA) potpisuje novi sertifikat:

1. Prije kreiranja potpisa, generišu se RSA ključevi za novi sertifikat (javni i privatni)
2. Uzimaju se svi podaci novog sertifikata(po X.509, dakle neki atributi ne upadaju, kao RSA privatni ključ) uključujući njegov javni ključ
3. Izračunava se SHA-256 hash tih podataka
4. Hash se enkriptuje RSA privatnim ključem issuera – rezultat je digitalni potpis
5. Potpis se ugrađuje u sertifikat zajedno sa svim ostalim podacima
6. Cijeli sertifikat se serijalizuje u PEM format i čuva u `certificateData`

Bouncy Castle biblioteka automatski obavlja korake 3-6.

Provjera potpisa funkcioniše obrnuto: uzima se javni ključ issuera iz njegovog `certificateData`, dekriptuje se potpis, izračunava se hash sadržaja i poredi sa dekriptovanim hashom. Bouncy Castle to radi jednim pozivom `certificate.verify(issuerPublicKey)`.

---

### 🟢 Hijerarhija ključeva

Sistem koristi trostepenu hijerarhiju ključeva za zaštitu privatnih ključeva sertifikata.

```
masterKey (AES-256-GCM)
    └── enkriptuje - orgKey (AES-256-GCM) per organizacija
                        └── enkriptuje - RSA privatni ključ sertifikata
```

#### Master key

- Jedan AES-256-GCM ključ za cijeli sistem
- Čuva se u `application.properties` kao environment variable (`encryption.master-key`)
- Nikad ne ulazi u bazu
- Sve ostalo u sistemu zavisi od njega
- Sistem podržava periodičnu rotaciju master ključa (npr. svakih 6 mjeseci ili godinu dana), pri čemu se svi podaci enkriptovani starim ključem automatski re-enkriptuju novim.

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

### 🟢 Algoritam – AES-256-GCM

Specifikacija nalaže da se kriptografski algoritmi dobro istraže i da se primijene dobre prakse. Na osnovu toga odabran je AES-256-GCM kao algoritam za svu simetričnu enkripciju u sistemu.

AES-256 je simetrični algoritam koji koristi 256-bitni ključ, što ga čini otpornim na brute force napade. GCM (Galois/Counter Mode) je mod rada koji uz enkripciju pruža i provjeru integriteta podataka kroz authentication tag – svaka izmjena enkriptovanih podataka u bazi biće detektovana pri dekripciji.

Svaka enkripcija generiše novi nasumični IV (Initialization Vector) od 12 bajtova. IV osigurava da isti plaintext enkriptovan istim ključem svaki put daje drugačiji rezultat, čime se sprječava analiza uzoraka. IV nije tajan i čuva se uz enkriptovane podatke – spojeni su u jedan Base64 string koji se upisuje u bazu.

---

### 🟢 Lanac povjerenja

```
Root CA (self-signed, issuer = null)
    └── Intermediate CA (signed by Root CA)
            └── End-Entity (signed by Intermediate CA)
```

- ROOT sertifikat sam sebe potpisuje, nema issuera
- INTERMEDIATE sertifikat ima CA prava (BasicConstraints: CA=true) i može potpisivati dalje
- END_ENTITY sertifikat nema CA prava i ne može biti issuer

---

### 🟢 Servisi

### CryptoService

Bavi se AES-256-GCM operacijama:
- `encrypt(plaintext, keyBase64)` – enkriptuje string, vraća Base64 (IV + ciphertext)
- `decrypt(encryptedData, keyBase64)` – dekriptuje Base64 string
- `generateKey()` – generiše novi random AES-256 ključ

### KeyManagementService

Bavi se upravljanjem ključevima:
- `generateOrgKey(organization)` – kreira i čuva enkriptovani org ključ za organizaciju
- `getOrgKey(organization)` – dekriptuje i vraća org ključ u plaintext obliku
- `encryptPrivateKey(privateKeyPem, organization)` – enkriptuje RSA privatni ključ
- `decryptPrivateKey(encryptedPrivateKey, organization)` – dekriptuje RSA privatni ključ

---

### Tok pri kreiranju organizacije

```
1. Kreira se Organization entitet
2. keyManagementService.generateOrgKey(organization)
   - generiše random AES-256 orgKey (generiše se samo ključ, bez moda)
   - enkriptuje orgKey masterKey-om (AES-256-GCM - mod se koristi pri enkripciji)
   - čuva enkriptovani orgKey u organization_keys tabeli
```

### Tok pri čuvanju sertifikata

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

### Tok pri čitanju privatnog ključa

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

### 🟢 Tehnologije

- Java 21, Spring Boot 4
- PostgreSQL
- Bouncy Castle (bcprov-jdk18on, bcpkix-jdk18on)
- Spring Security + JWT
- Angular 21 (frontend)

