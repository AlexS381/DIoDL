# DIoDL — Guida di integrazione pfSense

Questa guida porta DIoDL da zero a operativo su pfSense. Il target è un
amministratore pfSense che non ha mai visto il progetto. Non si assumono
conoscenze pregresse su DIoDL, ma si assume familiarità con pfSense, Unbound,
e la shell FreeBSD.

---

## Indice

1. [Cosa fa DIoDL e cosa NON fa](#1-cosa-fa-diodl-e-cosa-non-fa)
2. [Prerequisiti](#2-prerequisiti)
3. [Struttura dei file](#3-struttura-dei-file)
4. [Deploy dei file sul firewall](#4-deploy-dei-file-sul-firewall)
5. [Configurazione di Unbound in pfSense](#5-configurazione-di-unbound-in-pfsense)
6. [Configurazione di DIoDL](#6-configurazione-di-diodl)
7. [Legitimation lists](#7-legitimation-lists)
8. [Database OUI](#8-database-oui)
9. [Configurazione dell'anchor pf](#9-configurazione-dellanchor-pf)
10. [Riavvio di Unbound](#10-riavvio-di-unbound)
11. [Verifica post-installazione](#11-verifica-post-installazione)
12. [Troubleshooting](#12-troubleshooting)
13. [Operazioni post-installazione comuni](#13-operazioni-post-installazione-comuni)

---

## 1. Cosa fa DIoDL e cosa NON fa

DIoDL implementa il principio seguente: **nessuna connessione uscente da un
dispositivo IoT è autorizzata a meno che non sia stata preceduta da una query
DNS che corrisponde a una legitimation policy configurata dall'amministratore.**

Il flusso concreto è questo:

1. Un dispositivo IoT fa una query DNS per `api.meross.com`.
2. Unbound la intercetta e chiama il modulo Python di DIoDL.
3. DIoDL verifica se `api.meross.com` compare nella lista di legittimazione del
   gruppo Meross. Se sì: risolve la query, estrae gli IP dalla risposta, li
   aggiunge a una tabella pf dinamica con TTL. La connessione è autorizzata.
4. Se il dominio non è in lista: la query viene rifiutata (REFUSED), nessuna
   regola pf viene creata, la connessione non parte.
5. Se il dispositivo tenta di connettersi a un IP hardcoded senza una query DNS
   precedente: la regola di default deny blocca e logga la connessione. DIoDL
   la rileva dai log pf e la segnala nel dashboard.

**DIoDL NON:**
- sostituisce il firewall, l'IDS/IPS, o la segmentazione VLAN
- controlla il traffico LAN-to-LAN
- fa deep packet inspection
- ha agenti sui dispositivi
- genera traffico DNS aggiuntivo
- si accende in stato parziale: se manca una dipendenza, si ferma con errore
  esplicito

---

## 2. Prerequisiti

### 2.1 Software

| Componente | Versione minima | Note |
|---|---|---|
| pfSense | 2.6 o 2.7+ | Entrambe supportate. Il parser DHCP si adatta automaticamente (ISC dhcpd su ≤2.6, Kea su 2.7+). |
| Unbound | qualsiasi versione inclusa in pfSense | Deve avere il supporto al modulo Python compilato. Nelle versioni standard di pfSense è incluso. |
| Python | 3.8+ | Incluso in pfSense. Nessuna installazione richiesta. |
| tcpdump | qualsiasi versione inclusa in pfSense | Usato da DIoDL per leggere il pflog. Presente di default. |

### 2.2 Configurazione di rete richiesta

- **Almeno un'interfaccia dedicata ai dispositivi IoT.** Non è obbligatorio che
  sia una VLAN, ma è fortemente raccomandato. Applicare DIoDL sulla LAN
  principale funziona, ma significa che DIoDL intercetta le query DNS di tutti i
  dispositivi — computer inclusi — il che non è il caso d'uso inteso.
- **I dispositivi IoT devono usare Unbound come resolver DNS.** Se i dispositivi
  sono configurati (via DHCP) per usare un DNS diverso (es. 8.8.8.8 direttamente),
  DIoDL non vede le loro query e non può fare nulla. Verificare che il DHCP
  dell'interfaccia IoT serva l'IP del firewall come DNS server.
- **pf deve essere attivo.** Su pfSense è attivo per default. DIoDL lo verifica
  all'avvio.
- **Il logging pf deve essere abilitato sull'interfaccia IoT.** Serve per la
  rilevazione degli IP hardcoded. Vedere sezione [9](#9-configurazione-dellanchor-pf).

### 2.3 Coesistenza con pfBlockerNG

DIoDL opera su un anchor pf separato (`diodl`) e non modifica le regole di
pfBlockerNG. L'ordine di installazione non è rilevante. Le due cose coesistono.

### 2.4 Accesso SSH

Tutta l'installazione avviene via SSH o dalla console pfSense. È necessario
accesso root (o sudo) alla shell.

---

## 3. Struttura dei file

Dopo il deploy, la struttura sul firewall sarà:

```
/usr/local/etc/diodl/
├── diodl.conf              ← configurazione principale (JSON)
├── oui.txt                 ← database OUI → gruppo/brand
└── lists/
    ├── meross.txt           ← legitimation list per Meross
    ├── philips.txt          ← legitimation list per Philips
    └── <brand>.txt          ← una per ogni brand/gruppo

/usr/local/etc/diodl/src/   ← codice sorgente
├── diodl.py                ← entry point, modulo Unbound
├── platform/
│   ├── base.py
│   └── pf.py
└── core/
    ├── cache.py
    ├── ttl.py
    └── legitimation.py

/etc/pf.anchors/diodl       ← anchor pf (scritto da DIoDL all'avvio)
```

L'anchor pf in `/etc/pf.anchors/diodl` viene scritto e gestito automaticamente
da DIoDL. Non editarlo a mano.

---

## 4. Deploy dei file sul firewall

### 4.1 Clonare il repository

Da una macchina con accesso SSH al firewall, oppure direttamente dalla shell
pfSense:

```bash
# Crea la directory di destinazione
mkdir -p /usr/local/etc/diodl

# Clona il repository
cd /tmp
git clone https://github.com/AlexS381/DIoDL.git diodl-src

# Copia il codice sorgente
cp -r /tmp/diodl-src/src /usr/local/etc/diodl/

# Crea le directory di dati
mkdir -p /usr/local/etc/diodl/lists
```

Se git non è disponibile sul firewall, trasferisci i file via SCP o SFTP dalla
tua macchina:

```bash
# Dalla tua macchina locale, dopo aver clonato il repo:
scp -r ./src root@<ip-firewall>:/usr/local/etc/diodl/
```

### 4.2 Verifica che i file siano al loro posto

```bash
ls /usr/local/etc/diodl/src/
# Deve mostrare: diodl.py  platform/  core/

ls /usr/local/etc/diodl/src/platform/
# Deve mostrare: base.py  pf.py

ls /usr/local/etc/diodl/src/core/
# Deve mostrare: cache.py  legitimation.py  ttl.py
```

### 4.3 Permessi

```bash
# Il codice deve essere leggibile da root (Unbound gira come root su pfSense)
chmod -R 755 /usr/local/etc/diodl/src/
chmod 700 /usr/local/etc/diodl/
```

---

## 5. Configurazione di Unbound in pfSense

Questa è la parte che si fa dall'interfaccia web di pfSense. Ci sono due
impostazioni da modificare, entrambe nella stessa pagina.

### 5.1 Aprire la configurazione di Unbound

Navigare in: **Services → DNS Resolver → General Settings**

Scorrere in basso fino alla sezione **Advanced Settings** e cliccare su di essa
per espanderla (se non è già espansa).

### 5.2 Abilitare il modulo Python

Cercare il campo **Custom Options** (è una textarea grande vicino al fondo della
pagina).

Aggiungere queste due righe — se il campo Custom Options è già usato per altre
direttive, aggiungile dopo quelle esistenti:

```
python-script: "/usr/local/etc/diodl/src/diodl.py"
module-config: "python validator iterator"
```

**Spiegazione delle due righe:**

- `python-script` indica a Unbound dove si trova il modulo Python da caricare.
  Il path deve corrispondere esattamente a dove hai messo `diodl.py` nel deploy.
- `module-config` definisce la catena di moduli Unbound. `python` deve venire
  per primo, prima di `validator` e `iterator`. Se la sequenza è diversa,
  Unbound non chiama il modulo nel momento corretto. **Non cambiare l'ordine.**

> **Attenzione:** Se hai già una `module-config` personalizzata nelle Custom
> Options per altri motivi, sostituiscila con quella sopra — non avere due righe
> `module-config`. Se hai già `python` in una `module-config` esistente (es. per
> pfBlockerNG), lascia quella e aggiungi solo la riga `python-script`.

> **Nota — versioni pfSense e priorità di module-config:** Su alcune versioni di
> pfSense, le Custom Options vengono scritte in un file include separato (es.
> `/var/unbound/unbound.conf` o un file incluso da esso) e la `module-config`
> generata automaticamente da pfSense può avere priorità su quella che scrivi
> nelle Custom Options — con il risultato che il modulo Python non viene caricato
> anche se la configurazione sembra corretta.
>
> Per verificare quale configurazione sta effettivamente usando Unbound e dove
> vengono scritte le Custom Options:
>
> ```bash
> # Mostra il file di configurazione principale che Unbound sta leggendo
> unbound-checkconf -f /var/unbound/unbound.conf 2>&1 | head -5
>
> # Vedere quale module-config è attiva dopo l'espansione degli include
> grep -r "module-config" /var/unbound/
> ```
>
> Se `grep` trova una `module-config` in un file diverso da quello dove pfSense
> scrive le Custom Options, aggiungere la direttiva direttamente in quel file.
> Il file più comune è `/var/unbound/unbound.conf`. Attenzione: pfSense rigenera
> questo file ad ogni salvataggio della configurazione DNS — una modifica diretta
> viene sovrascritta. In quel caso, usare un hook post-salvataggio (package
> `shellcmd`, trigger `after_filter_configure_run`) per riscrivere la riga dopo
> ogni rigenerazione.

### 5.3 Abilitare il rate limiting DNS (opzionale ma raccomandato)

Sempre nelle Custom Options, aggiungere:

```
ip-ratelimit: 100
ip-ratelimit-factor: 10
```

Questo limita le query DNS per IP a 100/secondo, con un burst di 10x. Un
dispositivo IoT compromesso che tenta un DNS flood viene bloccato da Unbound
prima che raggiunga il modulo Python. Valori ragionevoli per reti domestiche
o small business — non toccano il traffico normale.

### 5.4 Salvare

Cliccare **Save** in fondo alla pagina.

**Non riavviare Unbound ancora.** Prima bisogna creare la configurazione di
DIoDL (sezione 6) e le legitimation lists (sezione 7). Se Unbound riparte senza
`diodl.conf`, il modulo si blocca al primo check e segnala errore.

---

## 6. Configurazione di DIoDL

DIoDL legge la sua configurazione da `/usr/local/etc/diodl/diodl.conf`. Il file
è in formato JSON.

### 6.1 Creare diodl.conf

```bash
cat > /usr/local/etc/diodl/diodl.conf << 'EOF'
{
  "interfaces": ["em1"],
  "list_dir": "/usr/local/etc/diodl/lists",
  "oui_db_path": "/usr/local/etc/diodl/oui.txt",
  "timing_mode": "blocking",
  "quarantine_policy": "block",
  "sweep_interval": 30,
  "consensus_threshold": 0.80,
  "log_level": "INFO",
  "passlist": [],
  "static_ip_whitelist": {}
}
EOF
```

### 6.2 Parametri obbligatori

Questi quattro parametri devono essere presenti e corretti, altrimenti DIoDL
non parte.

**`interfaces`** — Lista delle interfacce su cui DIoDL opera. Usa i nomi delle
interfacce come li vede FreeBSD (es. `em0`, `igb1`, `vlan10`), non i nomi
pfSense come "VLAN_IOT". Per trovare il nome corretto:

```bash
ifconfig | grep -E '^[a-z]' | awk -F: '{print $1}'
```

Oppure in pfSense: **Interfaces → Interface Assignments** — la colonna "Network
port" mostra il nome reale dell'interfaccia per ogni interfaccia configurata.

Esempio con VLAN: se la VLAN IoT è configurata su `em0` come VLAN 10, il nome
dell'interfaccia sarà `em0.10` oppure `vlan10` a seconda di come pfSense la ha
creata. Verificare con `ifconfig`.

**`list_dir`** — Directory dove stanno le legitimation lists. Lasciare il valore
di default a meno di voler usare un path diverso.

**`oui_db_path`** — Path del database OUI. Vedere sezione [8](#8-database-oui).

**`timing_mode`** — `"blocking"` o `"async"`. Per interfacce IoT usare
`"blocking"`: Unbound aspetta che DIoDL aggiorni la tabella pf prima di
restituire la risposta DNS al dispositivo, eliminando la race condition tra DNS
reply e prima connessione. La latenza aggiunta è 1–5ms (una chiamata pfctl
locale), irrilevante per dispositivi IoT. Usare `"async"` solo se si applica
DIoDL a interfacce con traffico interattivo (es. LAN generale).

**`quarantine_policy`** — `"block"` o `"learning"`. Con `"block"`, i dispositivi
con OUI sconosciuto vengono bloccati. Con `"learning"`, vengono osservati e il
loro traffico viene lasciato passare. Usare `"learning"` temporaneamente per
scoprire cosa fanno dispositivi nuovi, poi passare a `"block"`.

### 6.3 Parametri opzionali

**`sweep_interval`** — Ogni quanti secondi il TTL sweep thread controlla le
regole scadute. Default: 30. Una regola pf può rimanere attiva fino a 30 secondi
dopo la scadenza del TTL DNS — intenzionale: meglio tenere aperta una regola di
qualche secondo in più che interrompere una connessione attiva.

**`consensus_threshold`** — Frazione di dispositivi in un gruppo che deve aver
contattato un dominio per considerarlo legittimo per consensus (0.0–1.0).
Default: 0.80 (80%). Non scendere sotto 0.70 senza una ragione specifica: più
basso è il threshold, più facile è per un dispositivo compromesso inquinare il
baseline degli altri.

**`log_level`** — `"DEBUG"`, `"INFO"`, o `"WARNING"`. Default: `"INFO"`. Con
`"INFO"` ogni query allow/deny viene loggata. Con `"WARNING"` si vedono solo
errori e avvisi. Usare `"DEBUG"` per il troubleshooting iniziale e poi tornare
a `"INFO"`.

**`passlist`** — Lista di indirizzi MAC che DIoDL ignora completamente. I
dispositivi in questa lista passano senza alcun controllo di legittimazione.
Formato: `["aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"]`. Usare per dispositivi
che non devono essere gestiti da DIoDL (es. un laptop sulla stessa interfaccia
IoT durante il troubleshooting). I MAC devono essere in lowercase con `:` come
separatore.

**`static_ip_whitelist`** — IP hardcoded a cui un gruppo specifico è autorizzato
a connettersi anche senza una query DNS precedente. Formato:
`{"1.2.3.4": "meross", "5.6.7.8": "philips"}`. Usare per dispositivi il cui
firmware si connette a IP fissi senza passare per DNS. Questi IP compaiono
comunque nel dashboard come segnalazioni.

### 6.4 Override per interfaccia (opzionale)

Se hai più interfacce con timing mode diverso:

```json
{
  "interfaces": ["em1", "em2"],
  "timing_mode": "blocking",
  "interface_timing": {
    "em1": "blocking",
    "em2": "async"
  }
}
```

Il campo `interface_timing` sovrascrive `timing_mode` per le interfacce
specificate. Le interfacce non presenti in `interface_timing` usano il
`timing_mode` globale.

---

## 7. Legitimation lists

Una legitimation list è un file di testo che specifica quali domini (e su quali
porte/protocolli) un gruppo di dispositivi è autorizzato a contattare.

### 7.1 Formato del file

Un file per brand/gruppo, con nome `<gruppo>.txt` nella directory `list_dir`.
Il nome del file (senza `.txt`) diventa il nome del gruppo, che deve corrispondere
al nome del brand nel database OUI.

```
# Commento — linee che iniziano con # sono ignorate
# Linee vuote sono ignorate

# Formato: dominio  protocollo/porta
api.meross.com          tcp/443
iot.meross.com          tcp/443
mqtt.meross.com         tcp/8883
time.cloudflare.com     udp/123

# Wildcard: *.dominio.com corrisponde a qualsiasi subdominio
# ma NON al dominio base stesso
*.cdn.meross.com        tcp/443
```

**Protocolli supportati:** `tcp`, `udp`, `any`

**Porte comuni per IoT:**
- `tcp/80` — HTTP
- `tcp/443` — HTTPS
- `tcp/1883` — MQTT non cifrato
- `tcp/8883` — MQTT TLS
- `udp/5683` — CoAP
- `udp/123` — NTP

**Wildcard:** `*.esempio.com` corrisponde a `foo.esempio.com` e
`a.b.esempio.com`, ma NON a `esempio.com` stesso. Il wildcard copre solo i
sottodomini, non il dominio radice.

### 7.2 Creare la prima legitimation list

Esempio per dispositivi Meross:

```bash
cat > /usr/local/etc/diodl/lists/meross.txt << 'EOF'
# Meross IoT devices
# Aggiornato: 2026-04

api.meross.com          tcp/443
iot.meross.com          tcp/443
mqtt.meross.com         tcp/8883
euiotc-api.meross.com   tcp/443
time.cloudflare.com     udp/123
EOF
```

### 7.3 Verificare la sintassi prima di avviare

DIoDL logga le righe malformate e le salta senza fermarsi, ma è meglio
accorgersene prima. Una riga malformata tipica:

```bash
# Sbagliato — manca la parte protocollo/porta
api.meross.com

# Sbagliato — porta fuori range
api.meross.com  tcp/99999

# Corretto
api.meross.com  tcp/443
```

Se una riga è malformata, DIoDL la logga così:
```
WARNING legitimation: /usr/local/etc/diodl/lists/meross.txt:3: malformed entry (skipped)
```

Il numero dopo il `:` è il numero di riga nel file.

### 7.4 Nessuna lista per un gruppo

Se un gruppo non ha una lista (es. la marca è nel database OUI ma non esiste
il file `.txt` corrispondente), DIoDL logga un warning e quel gruppo usa solo
il behavioral consensus. In pratica, con `quarantine_policy: "block"`, i
dispositivi di quel brand vengono classificati correttamente come gruppo ma non
ottengono alcuna legittimazione finché non si crea il file.

---

## 8. Database OUI

Il database OUI mappa i primi tre ottetti del MAC address al nome del gruppo
(brand). Questo è come DIoDL sa che `a4:c1:38:xx:xx:xx` è un dispositivo
Meross e non Philips.

### 8.1 Formato del file

```
# OUI  <TAB o spazi>  nome_gruppo
# Il nome gruppo deve corrispondere al nome del file .txt in lists/

a4:c1:38    meross
ec:fa:bc    meross
b0:be:76    philips
00:17:88    philips
d8:0d:17    ikea
```

- Prima colonna: i primi tre ottetti del MAC, separati da `:`, in lowercase.
- Seconda colonna: nome del gruppo. Deve essere `[a-z0-9_-]`, max 32 caratteri.
  Deve corrispondere esattamente al nome del file `.txt` nella `list_dir`
  (senza estensione).
- Le righe che iniziano con `#` sono commenti. Le righe vuote sono ignorate.

### 8.2 Creare il database OUI

```bash
cat > /usr/local/etc/diodl/oui.txt << 'EOF'
# DIoDL OUI database
# Formato: OUI<TAB>gruppo
# OUI = primi 3 ottetti del MAC, lowercase, separati da ':'

# Meross
a4:c1:38    meross
ec:fa:bc    meross

# Philips Hue
b0:be:76    philips
00:17:88    philips

# IKEA Tradfri
d8:0d:17    ikea
EOF
```

### 8.3 Trovare l'OUI di un dispositivo

Da pfSense, controllare la ARP table: **Diagnostics → ARP Table**. La colonna
MAC mostra l'indirizzo completo. I primi tre ottetti (es. `a4:c1:38`) sono l'OUI.

Per verificare a quale vendor corrisponde un OUI specifico:

```bash
# Sulla shell pfSense
grep -i "a4:c1:38" /usr/local/etc/diodl/oui.txt
```

### 8.4 Ottenere un database OUI completo dal registro IEEE

Il registro IEEE pubblico contiene tutti gli OUI assegnati con il nome del
vendor corrispondente. È liberamente scaricabile in formato CSV:

**URL registro:** `https://regauth.standards.ieee.org/standards-ra-web/pub/view.html#registries`

Dalla pagina, scaricare il file **MA-L** (MAC Address Block Large) in formato
CSV — è quello che copre la grande maggioranza dei vendor IoT. Il file si chiama
tipicamente `oui.csv`.

Lo script seguente converte il CSV IEEE nel formato che DIoDL si aspetta. Il
campo vendor viene usato come nome del gruppo, normalizzato in lowercase con
spazi e caratteri non validi rimossi. Dato che il registro IEEE ha spesso
nomi vendor lunghi e con caratteri speciali, il risultato è un punto di partenza:
i nomi dei gruppi andranno rinominati manualmente per corrispondere alle
legitimation lists (es. `philips_lighting_bv` → `philips`).

```bash
#!/bin/sh
# Converte il CSV OUI IEEE in formato DIoDL oui.txt
# Uso: sh ieee_oui_convert.sh oui.csv >> /usr/local/etc/diodl/oui.txt

INPUT="$1"

if [ -z "$INPUT" ] || [ ! -f "$INPUT" ]; then
  echo "Uso: $0 <file-csv-ieee>" >&2
  exit 1
fi

# Il CSV IEEE ha questa struttura (prima riga = header):
# Registry,Assignment,Organization Name,Organization Address
# MA-L,A4C138,Meross Technology Co. Ltd,,...

tail -n +2 "$INPUT" | while IFS=',' read -r registry assignment orgname rest; do
  # Saltare righe vuote o con assignment non valido
  [ -z "$assignment" ] && continue
  [ ${#assignment} -ne 6 ] && continue

  # Formattare l'OUI: AABBCC → aa:bb:cc
  a=$(echo "$assignment" | cut -c1-2 | tr '[:upper:]' '[:lower:]')
  b=$(echo "$assignment" | cut -c3-4 | tr '[:upper:]' '[:lower:]')
  c=$(echo "$assignment" | cut -c5-6 | tr '[:upper:]' '[:lower:]')
  oui="${a}:${b}:${c}"

  # Normalizzare il nome vendor: lowercase, spazi → underscore,
  # rimuovere caratteri non in [a-z0-9_-], troncare a 32 caratteri
  group=$(echo "$orgname" | tr '[:upper:]' '[:lower:]' \
    | tr ' ' '_' \
    | tr -cd 'a-z0-9_-' \
    | cut -c1-32)

  [ -z "$group" ] && group="unknown"

  printf '%s\t%s\n' "$oui" "$group"
done
```

**Uso tipico:**

```bash
# Scaricare il CSV IEEE (dalla macchina locale o direttamente sul firewall)
fetch -o /tmp/oui.csv "https://standards-oui.ieee.org/oui/oui.csv"
# oppure: curl -o /tmp/oui.csv "https://standards-oui.ieee.org/oui/oui.csv"

# Convertire e aggiungere al database
sh ieee_oui_convert.sh /tmp/oui.csv >> /usr/local/etc/diodl/oui.txt
```

Dopo la conversione, cercare i brand presenti in rete e rinominare i gruppi
perché corrispondano ai file `.txt` nella `list_dir`. Per esempio, se il CSV
genera `philips_lighting_bv` come nome gruppo ma la lista è `philips.txt`:

```bash
sed -i '' 's/\tphilips_lighting_bv$/\tphilips/' /usr/local/etc/diodl/oui.txt
```

### 8.4 Dispositivo con OUI sconosciuto

Se un dispositivo ha un OUI non presente nel database, DIoDL lo assegna
automaticamente al gruppo `quarantine`. Con `quarantine_policy: "block"`, il
dispositivo non ottiene nessuna legittimazione. Questo è il comportamento
corretto: i dispositivi sconosciuti devono essere esplicitamente classificati
prima di ricevere accesso.

DIoDL logga:
```
INFO diodl: unknown OUI aa:bb:cc for mac aa:bb:cc:dd:ee:ff — assigned to quarantine
```

---

## 9. Configurazione dell'anchor pf

DIoDL scrive e carica il suo anchor pf automaticamente all'avvio
(`/etc/pf.anchors/diodl`). Tuttavia, per rendere le regole persistenti al
riavvio di pfSense, l'anchor deve essere referenziato nel ruleset principale.

### 9.1 Aggiungere l'anchor al ruleset pfSense

In pfSense, le regole pf custom si aggiungono tramite: **Firewall → Rules →
scheda corrispondente all'interfaccia**, oppure tramite la funzionalità
**Floating Rules** per regole che coprono più interfacce.

Il modo più diretto per ancorare le regole DIoDL è aggiungere una chiamata
anchor nel file di configurazione pf. Nelle versioni recenti di pfSense,
il metodo supportato è usare i **System Tunables** o aggiungere le direttive
nelle **Custom Options** di pf.

**Metodo raccomandato — aggiungere l'anchor call tramite shell:**

Creare (o modificare) il file `/etc/pf.conf.local`:

```bash
cat >> /etc/pf.conf << 'EOF'

# DIoDL anchor — aggiunto manualmente
anchor "diodl"
load anchor "diodl" from "/etc/pf.anchors/diodl"
EOF
```

> **Nota importante:** pfSense rigenera `/etc/pf.conf` ad ogni riavvio
> o cambio di regole dall'interfaccia web. Le modifiche dirette a
> `/etc/pf.conf` vengono sovrascritte. Per garantire la persistenza, usare
> `/etc/pf.conf.local` (se la tua versione di pfSense lo supporta) oppure
> uno shell script che viene eseguito tramite **System → Advanced →
> Notifications → Shellcmd** (package `shellcmd`) dopo ogni riavvio.

**Verifica immediata senza riavvio:**

```bash
# Caricare l'anchor manualmente (DIoDL lo fa già all'avvio, questo è per test)
pfctl -a diodl -f /etc/pf.anchors/diodl
```

### 9.2 Struttura dell'anchor generata da DIoDL

All'avvio, DIoDL scrive `/etc/pf.anchors/diodl` con questa struttura (adattata
alle tue interfacce):

```pf
# DIoDL anchor — managed automatically, do not edit by hand

table <diodl_passlist> persist

# Pass list — bypass completo per i MAC in lista
pass out quick on em1 from <diodl_passlist> to any

# Default deny + log — deve essere l'ultima regola per interfaccia
block return out log on em1 from any to any
```

Le tabelle dinamiche per gruppo (`diodl_meross_dst`, `diodl_philips_dst`, ecc.)
vengono create e popolate da DIoDL durante il runtime, man mano che i
dispositivi fanno query DNS. Non sono presenti nel file anchor statico perché
il loro contenuto cambia continuamente.

### 9.3 Abilitare il logging pf sull'interfaccia IoT

Il logging è necessario per la rilevazione degli IP hardcoded. Se non è già
abilitato:

**In pfSense:** **Firewall → Rules → [scheda interfaccia IoT]**

Per ogni regola che vuoi loggare (o per la regola di default), abilitare il
flag **Log** nella configurazione della regola (matita per modificare →
spuntare "Log packets that are handled by this rule").

Oppure, verificare che il block out log nell'anchor DIoDL sia attivo — DIoDL
lo aggiunge automaticamente alla sua regola di default deny. Le connessioni
bloccate dall'anchor DIoDL vengono sempre loggare su `pflog0`.

---

## 10. Riavvio di Unbound

A questo punto:
- I file DIoDL sono in `/usr/local/etc/diodl/`
- `diodl.conf` è configurato con le interfacce corrette
- Almeno una legitimation list `.txt` esiste nella `list_dir`
- Il database OUI esiste in `oui_db_path`
- La configurazione Unbound (`module-config` e `python-script`) è stata salvata

Ora riavviare Unbound.

**Da pfSense web UI:**
**Services → DNS Resolver** → cliccare il pulsante **Restart** (non Apply,
proprio Restart).

**Da shell:**
```bash
service unbound restart
```

**Verificare che Unbound sia ripartito:**
```bash
service unbound status
# Deve mostrare: unbound is running as pid XXXX
```

---

## 11. Verifica post-installazione

Seguire questi passaggi nell'ordine. Ogni passaggio costruisce sulla verifica
precedente. Se un passaggio fallisce, fermarsi e andare alla sezione
[Troubleshooting](#12-troubleshooting) prima di continuare.

### Passo 1 — Unbound è in esecuzione

```bash
service unbound status
```

Output atteso: `unbound is running as pid XXXX`

Se Unbound non parte, vedere [Unbound non parte](#121-unbound-non-parte).

### Passo 2 — DIoDL ha caricato il modulo senza errori

```bash
grep -i diodl /var/log/resolver.log | tail -20
```

Output atteso (le righe esatte variano, ma devono esserci):
```
2026-04-25 10:00:01 INFO     diodl: initialising (pid=1234)
2026-04-25 10:00:01 INFO     diodl: log level set to INFO
2026-04-25 10:00:01 INFO     platform/pf: dependency check passed
2026-04-25 10:00:01 INFO     oui: loaded 8 entries from /usr/local/etc/diodl/oui.txt
2026-04-25 10:00:01 INFO     legitimation: loaded 2 group(s): meross, philips
2026-04-25 10:00:01 INFO     platform/pf: base rules installed in anchor 'diodl'
2026-04-25 10:00:01 INFO     diodl: ready — interfaces=em1 timing=blocking quarantine=block ...
```

La riga `diodl: ready` indica che tutto è andato bene. Se non compare, vedere
[DIoDL non si avvia](#122-diodl-non-si-avvia).

### Passo 3 — L'anchor pf è attivo

```bash
pfctl -a diodl -s rules
```

Output atteso:
```
pass out quick on em1 from <diodl_passlist> to any
block return out log on em1 from any to any
```

Se non appare nulla o appare `pfctl: anchor 'diodl' not found`, vedere
[Anchor pf non trovato](#123-anchor-pf-non-trovato).

### Passo 4 — Le tabelle pf esistono

```bash
pfctl -a diodl -s Tables
```

Output atteso (minimo):
```
diodl_passlist
```

Questa tabella viene creata all'avvio. Le tabelle dei gruppi (`diodl_meross_dst`,
ecc.) vengono create solo alla prima query DNS intercettata per quel gruppo.

### Passo 5 — Test con una query DNS reale

Da un dispositivo sulla rete IoT (o simulando da pfSense stesso), fare una
query DNS per un dominio presente nella legitimation list:

```bash
# Dalla shell pfSense — simula una query dall'IP del dispositivo IoT
# (questo non simula il MAC, quindi il dispositivo andrà in quarantine,
#  ma verifica che il resolver risponda)
dig @127.0.0.1 api.meross.com A
```

Controllare il log:
```bash
grep -i "api.meross.com" /var/log/resolver.log | tail -5
```

Se il dominio è in lista e il MAC del dispositivo è mappato a `meross` nell'OUI:
```
INFO diodl: ALLOW [A] mac=a4:c1:38:xx:xx:xx group=meross domain=api.meross.com port=443/tcp source=vendor_list
```

### Passo 6 — Verificare che la tabella venga popolata

Dopo che un dispositivo IoT reale (non la shell pfSense) ha fatto una query per
un dominio in lista:

```bash
pfctl -a diodl -t diodl_meross_dst -T show
```

Deve apparire l'IP (o gli IP) che il DNS ha restituito per quel dominio.
Se la tabella è vuota, il MAC del dispositivo probabilmente non è mappato
all'OUI corretto — vedere [Dispositivo non classificato](#126-dispositivo-non-classificato).

### Passo 7 — Verificare il blocco per domini non in lista

Sempre dal dispositivo IoT reale, o da un client che simula quella sorgente,
fare una query per un dominio che NON è nella legitimation list:

```bash
# Questo dovrebbe essere rifiutato se il dispositivo è classificato come meross
dig @<ip-firewall> some-random-domain.com A
```

Log atteso:
```
INFO diodl: DENY [A] mac=a4:c1:38:xx:xx:xx group=meross domain=some-random-domain.com source=default_deny
```

La risposta DNS deve essere `REFUSED` (rcode 5), non `NXDOMAIN`.

---

## 12. Troubleshooting

### 12.1 Unbound non parte

**Sintomo:** `service unbound status` mostra che Unbound non è in esecuzione.

**Prima cosa da verificare:**

```bash
# Log di sistema
tail -50 /var/log/resolver.log
# oppure
grep -i "unbound\|error\|fatal" /var/log/system.log | tail -30
```

**Causa frequente 1 — Errore di sintassi nelle Custom Options**

Un errore nella direttiva `module-config` o `python-script` impedisce l'avvio
di Unbound.

Verificare che in **Services → DNS Resolver → General Settings → Custom Options**
ci siano esattamente queste due righe (senza variazioni di sintassi):

```
python-script: "/usr/local/etc/diodl/src/diodl.py"
module-config: "python validator iterator"
```

Verificare anche che non ci sia un'altra riga `module-config` in conflitto
(duplicata).

**Causa frequente 2 — File Python non trovato**

```bash
ls -la /usr/local/etc/diodl/src/diodl.py
```

Se il file non esiste, il path in `python-script` non corrisponde a dove hai
messo i file. Correggere il path nelle Custom Options di Unbound.

**Causa frequente 3 — Errore di sintassi in diodl.py**

```bash
python3 -c "import py_compile; py_compile.compile('/usr/local/etc/diodl/src/diodl.py')"
```

Se restituisce un errore di sintassi, il file è corrotto durante il trasferimento.
Rifare il deploy.

---

### 12.2 DIoDL non si avvia (Unbound parte ma il modulo non carica)

**Sintomo:** Unbound parte, ma `grep -i diodl /var/log/resolver.log` non mostra
la riga `diodl: ready`, oppure mostra errori di dipendenza.

**Causa frequente 1 — diodl.conf non trovato**

```
ERROR diodl: Configuration file not found: /usr/local/etc/diodl/diodl.conf
```

Creare il file come descritto in sezione [6](#6-configurazione-di-diodl).

**Causa frequente 2 — diodl.conf malformato**

```
ERROR diodl: Cannot parse configuration file /usr/local/etc/diodl/diodl.conf
```

Verificare che il JSON sia valido:

```bash
python3 -c "import json; json.load(open('/usr/local/etc/diodl/diodl.conf'))"
```

Se restituisce un errore, il JSON non è valido. Problemi frequenti: virgola
mancante o di troppo, virgolette non chiuse, commenti nel JSON (non supportati
nello standard JSON).

**Causa frequente 3 — Chiavi obbligatorie mancanti**

```
ERROR diodl: Configuration file is missing required keys: oui_db_path, timing_mode
```

Il messaggio dice esattamente quali chiavi mancano. Aggiungere quelle chiavi
al file `diodl.conf`.

**Causa frequente 4 — pf non attivo**

```
ERROR diodl: pf is installed but reports Disabled
```

pf deve essere attivo. Su pfSense è attivo per default. Se è disabilitato:
**Firewall → Settings → Advanced** e verificare che pf sia abilitato.

**Causa frequente 5 — tcpdump non trovato**

```
ERROR diodl: tcpdump not found
```

```bash
pkg install tcpdump
```

**Causa frequente 6 — interfaccia pflog0 non trovata**

```
ERROR diodl: pflog interface pflog0 not found
```

Verificare che il logging pf sia abilitato:

```bash
ifconfig pflog0
```

Se l'interfaccia non esiste:

```bash
pfctl -e   # abilita pf se disabilitato
# oppure controllare che 'set loginterface' sia in pf.conf
```

---

### 12.3 Anchor pf non trovato

**Sintomo:** `pfctl -a diodl -s rules` non restituisce nulla o dà errore.

Questo può succedere se Unbound (e quindi DIoDL) non si è mai avviato con
successo. Verificare prima che la riga `diodl: ready` sia nei log.

Se DIoDL è avviato correttamente ma l'anchor non è visibile:

```bash
pfctl -s Anchors
```

Deve comparire `diodl` nell'elenco. Se non c'è, caricare l'anchor manualmente:

```bash
pfctl -a diodl -f /etc/pf.anchors/diodl
```

Se `/etc/pf.anchors/diodl` non esiste, DIoDL non ha avuto la possibilità di
scriverlo (init fallita). Correggere gli errori di avvio prima.

---

### 12.4 Query DNS non vengono intercettate

**Sintomo:** I dispositivi IoT fanno query DNS, Unbound risponde, ma i log di
DIoDL non mostrano nulla per quei dispositivi.

**Causa frequente 1 — Interfaccia sbagliata in diodl.conf**

Il campo `interfaces` deve contenere il nome dell'interfaccia come lo vede
FreeBSD, non il nome pfSense. Verificare:

```bash
# Vedere tutti i nomi delle interfacce
ifconfig | grep -E '^[a-z]' | awk '{print $1}' | tr -d ':'

# Verificare su quale interfaccia il dispositivo IoT è connesso
arp -an | grep <ip-dispositivo>
```

**Causa frequente 2 — Il dispositivo usa un DNS server diverso**

DIoDL intercetta solo le query che arrivano a Unbound. Se il dispositivo IoT
è configurato (via DHCP o manualmente) per usare un DNS diverso (es. 8.8.8.8,
1.1.1.1), le query non passano per Unbound.

Verificare la configurazione DHCP per l'interfaccia IoT: **Services → DHCP
Server → [interfaccia IoT]** — il campo **DNS Servers** deve contenere l'IP
del firewall, non DNS esterni.

Verificare anche che non ci siano regole firewall che consentono ai dispositivi
di raggiungere DNS esterni direttamente (es. una regola `pass` verso `any:53`).

**Causa frequente 3 — Unbound non ascolta sull'interfaccia IoT**

Verificare in **Services → DNS Resolver → Network Interfaces** che Unbound sia
configurato per ascoltare sull'interfaccia IoT, o su `All`.

---

### 12.5 Le tabelle pf restano vuote

**Sintomo:** DIoDL logga `ALLOW` per le query, ma `pfctl -a diodl -t diodl_<gruppo>_dst -T show` non mostra IP.

**Causa frequente 1 — Nome della tabella sbagliato nella query**

Il nome della tabella è `diodl_<gruppo>_dst` dove `<gruppo>` è il nome del
gruppo (es. `meross`, non `Meross`). Il nome è sempre lowercase.

```bash
# Elencare tutte le tabelle nell'anchor DIoDL
pfctl -a diodl -s Tables
```

**Causa frequente 2 — pfctl fallisce silenziosamente**

Alzare il log level a DEBUG e riprovare:

```bash
# In diodl.conf
"log_level": "DEBUG"
```

Poi riavviare Unbound e fare una query. Nel log si vedranno i dettagli delle
chiamate pfctl.

```bash
grep -i "pf table\|pfctl" /var/log/resolver.log | tail -20
```

---

### 12.6 Dispositivo non classificato (finisce in quarantine)

**Sintomo:** `grep "quarantine" /var/log/resolver.log` mostra il dispositivo IoT.

Il dispositivo ha un OUI non presente nel database `oui.txt`. 

```bash
# Trovare il MAC del dispositivo dall'ARP table
arp -an | grep <ip-dispositivo>
# Output esempio: ? (192.168.10.5) at a4:c1:38:xx:xx:xx on em1

# Verificare se i primi tre ottetti sono nel database OUI
grep -i "a4:c1:38" /usr/local/etc/diodl/oui.txt
```

Se non è presente: aggiungere la riga nel database OUI e inviare SIGHUP a
Unbound per ricaricare (o riavviare Unbound):

```bash
echo "a4:c1:38    meross" >> /usr/local/etc/diodl/oui.txt

# Ricaricare le liste senza riavviare Unbound (SIGHUP ricarica le legitimation list,
# ma il database OUI viene ricaricato solo al restart completo)
kill -HUP $(pgrep unbound)
```

Per il database OUI, il SIGHUP ricarica solo le legitimation lists (file `.txt`).
Per aggiornare il database OUI occorre riavviare Unbound.

---

### 12.7 Dispositivi legittimi bloccati

**Sintomo:** Un dispositivo che dovrebbe avere accesso non riesce a connettersi
ai suoi server, e il log mostra DENY per domini che dovrebbero essere in lista.

**Causa frequente 1 — Il dominio non è nella legitimation list**

```bash
grep "api.meross.com" /usr/local/etc/diodl/lists/meross.txt
```

Se non c'è, aggiungerlo. Poi ricaricare le liste con SIGHUP:

```bash
kill -HUP $(pgrep unbound)
```

Il SIGHUP ricarica tutte le legitimation lists senza riavviare Unbound.

**Causa frequente 2 — Wildcard non copre il subdominio**

Un entry `*.meross.com` NON copre `meross.com` stesso. Se il dispositivo
contatta direttamente il dominio base, aggiungere anche quello come entry esatta.

**Causa frequente 3 — CNAME chain**

Alcuni provider risolvono i loro domini tramite CNAME verso CDN. DIoDL intercetta
la risposta finale, quindi l'IP restituito potrebbe appartenere a un CDN
(es. Akamai, Cloudflare). La connessione avviene verso quell'IP, non verso
il dominio originale. Questo è il comportamento corretto.

Se però il dispositivo contatta direttamente il dominio CNAME (invece del dominio
che hai in lista), aggiungere anche quel dominio alla lista.

**Causa frequente 4 — Il dispositivo usa IP hardcoded**

Se il log non mostra nemmeno la query DNS per una destinazione che il dispositivo
sta cercando di raggiungere, il dispositivo potrebbe usare un IP hardcoded.
Controllare i blocchi pf:

```bash
tcpdump -n -r /var/log/pflog -e 2>/dev/null | grep <ip-dispositivo> | tail -20
```

Se appare un blocco verso un IP senza che ci sia stata una query DNS:
aggiungere quell'IP al `static_ip_whitelist` in `diodl.conf` associandolo
al gruppo corretto.

---

### 12.8 Log di diagnostica rapida

**Vedere tutto quello che DIoDL sta facendo in tempo reale:**

```bash
tail -f /var/log/resolver.log | grep diodl
```

**Vedere solo i blocchi:**

```bash
tail -f /var/log/resolver.log | grep "DENY"
```

**Stato completo dell'anchor e delle tabelle:**

```bash
pfctl -a diodl -s all
```

**Numero di IP in ogni tabella:**

```bash
pfctl -a diodl -s Tables | while read table; do
  count=$(pfctl -a diodl -t "$table" -T show 2>/dev/null | wc -l)
  echo "$table: $count IPs"
done
```

**Statistiche pf per l'anchor DIoDL:**

```bash
pfctl -a diodl -s info
```

---

## 13. Operazioni post-installazione comuni

### 13.1 Aggiungere un nuovo brand/gruppo

1. Aggiungere l'OUI del brand in `/usr/local/etc/diodl/oui.txt`:
   ```bash
   echo "dc:a6:32    raspberry" >> /usr/local/etc/diodl/oui.txt
   ```

2. Creare la legitimation list:
   ```bash
   cat > /usr/local/etc/diodl/lists/raspberry.txt << 'EOF'
   # Raspberry Pi
   archive.raspberrypi.org   tcp/443
   deb.debian.org            tcp/443
   EOF
   ```

3. Riavviare Unbound (necessario per ricaricare il database OUI):
   ```bash
   service unbound restart
   ```

### 13.2 Aggiungere un dominio a una lista esistente

```bash
echo "new-endpoint.meross.com  tcp/443" >> /usr/local/etc/diodl/lists/meross.txt

# Ricaricare le liste senza riavviare Unbound
kill -HUP $(pgrep unbound)
```

Verificare che la ricarica sia avvenuta:
```bash
grep "reloading all lists" /var/log/resolver.log | tail -3
```

### 13.3 Aggiungere un dispositivo alla pass list

Aggiungere il MAC in `diodl.conf`:

```json
"passlist": ["aa:bb:cc:dd:ee:ff"]
```

Poi riavviare Unbound.

### 13.4 Attivare la learning mode per i dispositivi in quarantine

```json
"quarantine_policy": "learning"
```

Riavviare Unbound. In learning mode, i dispositivi con OUI sconosciuto vengono
osservati: le loro query vengono loggare e conteggiate per il behavioral
consensus, ma il traffico viene lasciato passare. Dopo il periodo di
osservazione, controllare i log per capire quale OUI aggiungere al database,
poi tornare a `"block"` e riavviare.

### 13.5 Svuotare tutte le tabelle pf di DIoDL

```bash
pfctl -a diodl -s Tables | while read table; do
  pfctl -a diodl -t "$table" -T flush
  echo "Flushed $table"
done
```

Questo rimuove tutti gli IP dalle tabelle. DIoDL li riaggiunge man mano che
i dispositivi fanno nuove query DNS. Utile dopo aver modificato il
`static_ip_whitelist` o durante il troubleshooting.

### 13.6 Ricaricare la configurazione senza riavviare Unbound

**Legitimation lists** (file `.txt`): inviare SIGHUP a Unbound.
```bash
kill -HUP $(pgrep unbound)
```

**Database OUI** (`oui.txt`): richiede riavvio di Unbound.

**diodl.conf**: richiede riavvio di Unbound.

---

## Note finali

DIoDL v0.1 è un proof of concept. Il core è funzionante e testato. Alcune
funzionalità previste (dashboard, behavioral consensus persistente, UI di
gestione) sono in sviluppo e documentate in `DESIGN.md`.

Per problemi non coperti da questa guida: controllare i log con log level
`DEBUG` e aprire una issue con il contenuto del log rilevante.

```bash
# Snapshot diagnostico completo per una issue
{
  echo "=== diodl.conf ==="
  cat /usr/local/etc/diodl/diodl.conf
  echo "=== OUI DB entries ==="
  grep -v "^#" /usr/local/etc/diodl/oui.txt | head -20
  echo "=== pf anchor rules ==="
  pfctl -a diodl -s rules 2>&1
  echo "=== pf tables ==="
  pfctl -a diodl -s Tables 2>&1
  echo "=== last 50 DIoDL log lines ==="
  grep diodl /var/log/resolver.log | tail -50
} > /tmp/diodl-diagnostics.txt 2>&1

cat /tmp/diodl-diagnostics.txt
```
