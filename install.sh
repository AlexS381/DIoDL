#!/bin/sh
# =============================================================================
# install.sh — DIoDL installer for FreeBSD / pfSense
# =============================================================================
#
# Usage:
#   sh install.sh <archive.tar.gz>
#
# The archive must have the following internal structure:
#   diodl/
#   diodl/diodl.py
#   diodl/platform/
#   diodl/core/
#   diodl/docs/
#
# What this script does:
#   1. Checks dependencies (pfctl, unbound, python3, tcpdump)
#   2. Extracts the archive to /usr/local/etc/diodl/src/
#   3. Creates required directories (lists/, etc.)
#   4. Generates /usr/local/etc/diodl/diodl.conf interactively
#      (skipped if diodl.conf already exists — idempotent)
#   5. Sets permissions
#   6. Prints manual Unbound configuration instructions
#
# Idempotency:
#   Running this script a second time is safe.
#   Existing files are overwritten only for source code.
#   diodl.conf is NEVER overwritten if it already exists.
#
# =============================================================================

set -e

# ---------------------------------------------------------------------------
# Colours (safe — fall back gracefully on dumb terminals)
# ---------------------------------------------------------------------------
if [ -t 1 ]; then
    RED='\033[0;31m'; YEL='\033[0;33m'; GRN='\033[0;32m'
    CYN='\033[0;36m'; BLD='\033[1m'; RST='\033[0m'
else
    RED=''; YEL=''; GRN=''; CYN=''; BLD=''; RST=''
fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
info()  { printf "${GRN}[INFO]${RST}  %s\n" "$*"; }
warn()  { printf "${YEL}[WARN]${RST}  %s\n" "$*"; }
error() { printf "${RED}[ERROR]${RST} %s\n" "$*" >&2; }
die()   { error "$*"; exit 1; }
sep()   { printf "${CYN}%s${RST}\n" "────────────────────────────────────────────────────────────"; }

ask() {
    # ask <variable_name> <prompt> [default]
    _var="$1"; _prompt="$2"; _default="${3:-}"
    if [ -n "$_default" ]; then
        printf "%s [%s]: " "$_prompt" "$_default"
    else
        printf "%s: " "$_prompt"
    fi
    read -r _input
    if [ -z "$_input" ] && [ -n "$_default" ]; then
        _input="$_default"
    fi
    eval "$_var='$_input'"
}

ask_choice() {
    # ask_choice <variable_name> <prompt> <choice1> <choice2> [default]
    _var="$1"; _prompt="$2"; _c1="$3"; _c2="$4"; _default="${5:-$3}"
    while true; do
        printf "%s (%s/%s) [%s]: " "$_prompt" "$_c1" "$_c2" "$_default"
        read -r _input
        [ -z "$_input" ] && _input="$_default"
        if [ "$_input" = "$_c1" ] || [ "$_input" = "$_c2" ]; then
            eval "$_var='$_input'"
            return
        fi
        warn "  Risposta non valida. Inserire '$_c1' oppure '$_c2'."
    done
}

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
INSTALL_BASE="/usr/local/etc/diodl"
SRC_DIR="${INSTALL_BASE}/src"
LISTS_DIR="${INSTALL_BASE}/lists"
CONF_FILE="${INSTALL_BASE}/diodl.conf"
OUI_FILE="${INSTALL_BASE}/oui.txt"
ARCHIVE_TOP="diodl"   # expected top-level directory inside the tar.gz

# ---------------------------------------------------------------------------
# Step 0 — Argument check
# ---------------------------------------------------------------------------
sep
printf "${BLD}DIoDL — Script di installazione${RST}\n"
sep

if [ $# -lt 1 ]; then
    die "Uso: sh install.sh <archivio.tar.gz>"
fi

ARCHIVE="$1"

[ -f "$ARCHIVE" ] || die "File non trovato: $ARCHIVE"

case "$ARCHIVE" in
    *.tar.gz|*.tgz) ;;
    *) die "L'archivio deve essere un file .tar.gz (ricevuto: $ARCHIVE)" ;;
esac

# ---------------------------------------------------------------------------
# Step 1 — Dependency check
# ---------------------------------------------------------------------------
sep
info "Verifica dipendenze..."

MISSING=""

check_dep() {
    _cmd="$1"; _label="${2:-$1}"
    if command -v "$_cmd" >/dev/null 2>&1; then
        info "  OK  $_label ($(command -v "$_cmd"))"
    else
        warn "  MANCA $_label — non trovato nel PATH"
        MISSING="${MISSING} ${_label}"
    fi
}

check_dep pfctl   "pfctl"
check_dep python3 "python3"
check_dep tcpdump "tcpdump"

# Unbound: binary may be named 'unbound' or located in /usr/sbin
if command -v unbound >/dev/null 2>&1; then
    info "  OK  unbound ($(command -v unbound))"
elif [ -x /usr/sbin/unbound ]; then
    info "  OK  unbound (/usr/sbin/unbound)"
else
    warn "  MANCA unbound — non trovato"
    MISSING="${MISSING} unbound"
fi

# pf kernel module / status
if command -v pfctl >/dev/null 2>&1; then
    if pfctl -s info >/dev/null 2>&1; then
        info "  OK  pf è attivo"
    else
        warn "  ATTENZIONE  pf sembra disabilitato. DIoDL richiede pf attivo."
        warn "              Su pfSense: Firewall → Settings → Advanced → pf enabled."
    fi
fi

if [ -n "$MISSING" ]; then
    sep
    warn "Dipendenze mancanti:${MISSING}"
    warn "L'installazione continua, ma DIoDL non funzionerà correttamente"
    warn "finché queste dipendenze non saranno soddisfatte."
    sep
    printf "Continuare comunque? (s/n) [n]: "
    read -r _cont
    case "$_cont" in
        s|S|y|Y) ;;
        *) die "Installazione annullata." ;;
    esac
fi

# ---------------------------------------------------------------------------
# Step 2 — Validate archive contents
# ---------------------------------------------------------------------------
sep
info "Verifica struttura dell'archivio: $ARCHIVE"

# Check that the expected top-level dir and key file exist in the archive
if ! tar -tzf "$ARCHIVE" 2>/dev/null | grep -q "^${ARCHIVE_TOP}/diodl\.py$"; then
    die "Struttura archivio non valida: manca '${ARCHIVE_TOP}/diodl.py' nel tar.gz."
fi

info "  Struttura archivio verificata."

# ---------------------------------------------------------------------------
# Step 3 — Create directory tree
# ---------------------------------------------------------------------------
sep
info "Creazione directory..."

for _dir in "$INSTALL_BASE" "$SRC_DIR" "$LISTS_DIR"; do
    if [ -d "$_dir" ]; then
        info "  esiste già  $_dir"
    else
        mkdir -p "$_dir"
        info "  creata      $_dir"
    fi
done

# ---------------------------------------------------------------------------
# Step 4 — Extract archive
# ---------------------------------------------------------------------------
sep
info "Estrazione archivio in ${SRC_DIR} ..."

TMPDIR_EXTRACT=$(mktemp -d /tmp/diodl_install.XXXXXX)
trap 'rm -rf "$TMPDIR_EXTRACT"' EXIT INT TERM

tar -xzf "$ARCHIVE" -C "$TMPDIR_EXTRACT"

# Verify the extracted top-level directory exists
if [ ! -d "${TMPDIR_EXTRACT}/${ARCHIVE_TOP}" ]; then
    die "Dopo l'estrazione non trovo la directory '${ARCHIVE_TOP}/' nell'archivio."
fi

EXTRACTED="${TMPDIR_EXTRACT}/${ARCHIVE_TOP}"

# Copy source files — always overwrite (idempotent for code)
cp -f  "${EXTRACTED}/diodl.py"   "${SRC_DIR}/diodl.py"
info "  copiato  diodl.py → ${SRC_DIR}/diodl.py"

for _subdir in platform core; do
    if [ -d "${EXTRACTED}/${_subdir}" ]; then
        cp -Rf "${EXTRACTED}/${_subdir}" "${SRC_DIR}/"
        info "  copiato  ${_subdir}/ → ${SRC_DIR}/${_subdir}/"
    else
        warn "  non trovato nella sorgente: ${_subdir}/ (potrebbe non essere necessario)"
    fi
done

# Copy docs/ if present (optional)
if [ -d "${EXTRACTED}/docs" ]; then
    cp -Rf "${EXTRACTED}/docs" "${INSTALL_BASE}/"
    info "  copiato  docs/ → ${INSTALL_BASE}/docs/"
fi

# ---------------------------------------------------------------------------
# Step 5 — Permissions
# ---------------------------------------------------------------------------
sep
info "Impostazione permessi..."

chmod 700  "$INSTALL_BASE"
chmod -R 755 "$SRC_DIR"
if [ -d "${INSTALL_BASE}/docs" ]; then
    chmod -R 755 "${INSTALL_BASE}/docs"
fi

info "  ${INSTALL_BASE}      → 700"
info "  ${SRC_DIR}  → 755 (ricorsivo)"

# ---------------------------------------------------------------------------
# Step 6 — Generate diodl.conf (interactive, skipped if already exists)
# ---------------------------------------------------------------------------
sep

if [ -f "$CONF_FILE" ]; then
    info "diodl.conf già presente in ${CONF_FILE} — non verrà sovrascritto."
    info "(Eliminarlo manualmente se si vuole rigenerarlo.)"
else
    printf "${BLD}Configurazione guidata di DIoDL${RST}\n"
    printf "Rispondere alle domande qui sotto. Premere INVIO per accettare il valore tra [parentesi].\n"
    sep

    # ---- Interfaces ----
    printf "\n"
    info "Interfacce da monitorare"
    printf "  DIoDL opera solo sulle interfacce che specifichi qui.\n"
    printf "  Usa i nomi FreeBSD (es: em1, igb0, vlan10) — NON i nomi pfSense.\n"
    printf "  Per vedere i nomi disponibili:\n"
    printf "    ifconfig | grep -E '^[a-z]' | awk -F: '{print \$1}'\n\n"
    ask IFACE_INPUT "Interfaccia IoT da monitorare (una sola, oppure lista separata da virgole)" "em1"

    # Normalise: strip spaces, build JSON array
    # Convert "em1, vlan10 , igb2" → ["em1","vlan10","igb2"]
    IFACES_JSON=$(printf '%s' "$IFACE_INPUT" | \
        awk '{
            n=split($0,a,",");
            printf "[";
            for(i=1;i<=n;i++){
                gsub(/^[[:space:]]+|[[:space:]]+$/,"",a[i]);
                if(length(a[i])>0){
                    if(i>1) printf ",";
                    printf "\"%s\"", a[i]
                }
            }
            printf "]"
        }')

    # ---- Timing mode ----
    printf "\n"
    info "Timing mode"
    printf "  blocking — DIoDL aggiorna la tabella pf PRIMA di restituire la risposta DNS.\n"
    printf "             Nessuna race condition. Latenza aggiuntiva ~1-5ms. Raccomandata per IoT.\n"
    printf "  async    — La risposta DNS viene inoltrata subito; pf aggiornato in background.\n"
    printf "             Adatta solo se DIoDL è applicato su LAN generale con traffico interattivo.\n\n"
    ask_choice TIMING_MODE "Timing mode" "blocking" "async" "blocking"

    # ---- Quarantine policy ----
    printf "\n"
    info "Quarantine policy"
    printf "  block    — Dispositivi con OUI sconosciuto vengono BLOCCATI.\n"
    printf "             Scegli questa dopo aver configurato il database OUI.\n"
    printf "  learning — Dispositivi con OUI sconosciuto vengono OSSERVATI (traffico permesso).\n"
    printf "             Scegli questa inizialmente per scoprire i dispositivi presenti.\n\n"
    ask_choice QUARANTINE_POLICY "Quarantine policy" "block" "learning" "learning"

    # ---- Write diodl.conf ----
    sep
    info "Scrittura ${CONF_FILE} ..."

    cat > "$CONF_FILE" << EOF
{
  "interfaces": ${IFACES_JSON},
  "list_dir": "${LISTS_DIR}",
  "oui_db_path": "${OUI_FILE}",
  "timing_mode": "${TIMING_MODE}",
  "quarantine_policy": "${QUARANTINE_POLICY}",
  "sweep_interval": 30,
  "consensus_threshold": 0.80,
  "log_level": "INFO",
  "passlist": [],
  "static_ip_whitelist": {}
}
EOF

    chmod 600 "$CONF_FILE"
    info "  Scritto: ${CONF_FILE}"
    info "  Permessi: 600 (solo root)"

    # Quick JSON syntax validation
    if python3 -c "import json,sys; json.load(open('${CONF_FILE}'))" 2>/dev/null; then
        info "  JSON sintassi verificata."
    else
        error "Il file generato non è JSON valido. Controllare manualmente: ${CONF_FILE}"
    fi
fi

# ---------------------------------------------------------------------------
# Step 7 — Create placeholder OUI database if missing
# ---------------------------------------------------------------------------
sep

if [ -f "$OUI_FILE" ]; then
    info "oui.txt già presente in ${OUI_FILE} — non modificato."
else
    info "Creazione oui.txt di esempio in ${OUI_FILE} ..."
    cat > "$OUI_FILE" << 'EOF'
# DIoDL — OUI database
# Formato: <prefisso-MAC>  <nome-gruppo>
# Il nome-gruppo deve corrispondere al nome del file in lists/ (senza .txt)
# Prefissi accettati: AA:BB:CC  oppure  AA-BB-CC  oppure  AABBCC
#
# Esempi — rimuovere il commento e aggiungere i propri OUI:
# a4:c1:38    meross
# ec:fa:bc    meross
# 00:17:88    philips
# dc:a6:32    raspberry
EOF
    chmod 644 "$OUI_FILE"
    info "  Scritto placeholder: ${OUI_FILE}"
    info "  Aggiungere gli OUI reali prima di avviare DIoDL."
fi

# ---------------------------------------------------------------------------
# Step 8 — Create example legitimation list if lists/ is empty
# ---------------------------------------------------------------------------
if [ -z "$(ls -A "$LISTS_DIR" 2>/dev/null)" ]; then
    info "Creazione lista di esempio in ${LISTS_DIR}/meross.txt ..."
    cat > "${LISTS_DIR}/meross.txt" << 'EOF'
# Meross IoT devices — lista di legittimazione di esempio
# Formato: dominio  protocollo/porta
# Rinomina questo file o creane di nuovi con il nome del brand (es. philips.txt)

api.meross.com          tcp/443
iot.meross.com          tcp/443
mqtt.meross.com         tcp/8883
euiotc-api.meross.com   tcp/443
time.cloudflare.com     udp/123
EOF
    chmod 644 "${LISTS_DIR}/meross.txt"
    info "  Scritto: ${LISTS_DIR}/meross.txt (esempio)"
fi

# ---------------------------------------------------------------------------
# Step 9 — Summary and manual Unbound configuration instructions
# ---------------------------------------------------------------------------
sep
printf "${BLD}${GRN}Installazione completata.${RST}\n"
sep

printf "\n"
printf "${BLD}Struttura installata:${RST}\n"
printf "  ${SRC_DIR}/diodl.py          ← entry point modulo Unbound\n"
printf "  ${SRC_DIR}/platform/         ← layer piattaforma (pf, FreeBSD)\n"
printf "  ${SRC_DIR}/core/             ← cache, TTL, legitimation engine\n"
printf "  ${CONF_FILE}     ← configurazione DIoDL (JSON)\n"
printf "  ${OUI_FILE}          ← database OUI → gruppo\n"
printf "  ${LISTS_DIR}/            ← legitimation lists (<brand>.txt)\n"
printf "\n"

sep
printf "${BLD}${YEL}PASSO MANUALE — Configurazione Unbound (pfSense web UI)${RST}\n"
sep
printf "\n"
printf "Questo passo NON può essere automatizzato: richiede l'interfaccia web pfSense.\n\n"

printf "${BLD}1. Aprire:${RST} Services → DNS Resolver → General Settings\n"
printf "   Scorrere fino alla sezione ${BLD}Advanced Settings${RST} ed espanderla.\n\n"

printf "${BLD}2. Nel campo \"Custom Options\" aggiungere queste righe:${RST}\n\n"
printf "   ${CYN}python-script: \"/usr/local/etc/diodl/src/diodl.py\"${RST}\n"
printf "   ${CYN}module-config: \"python validator iterator\"${RST}\n\n"

printf "   ${YEL}ATTENZIONE:${RST} Se esiste già una riga 'module-config' (es. per pfBlockerNG),\n"
printf "   NON aggiungerne una seconda. Aggiungere solo 'python' come PRIMO elemento\n"
printf "   della module-config esistente, es:\n"
printf "   ${CYN}module-config: \"python validator iterator\"${RST}  ← python SEMPRE per primo\n\n"

printf "${BLD}3. (Facoltativo ma raccomandato) Rate limiting DNS — aggiungere:${RST}\n\n"
printf "   ${CYN}ip-ratelimit: 100${RST}\n"
printf "   ${CYN}ip-ratelimit-factor: 10${RST}\n\n"

printf "${BLD}4. Cliccare Save.${RST}\n\n"

printf "${BLD}5. NON riavviare Unbound ancora.${RST} Prima:\n"
printf "   a) Popolare ${OUI_FILE} con gli OUI dei propri dispositivi IoT\n"
printf "   b) Creare o adattare le legitimation lists in ${LISTS_DIR}/\n"
printf "   c) Verificare la configurazione in ${CONF_FILE}\n\n"

printf "${BLD}6. Poi riavviare Unbound:${RST}\n\n"
printf "   ${CYN}service unbound restart${RST}\n\n"
printf "   oppure da pfSense: Services → DNS Resolver → Restart\n\n"

sep
printf "${BLD}Verifica post-avvio:${RST}\n"
printf "\n"
printf "  # DIoDL ha caricato correttamente?\n"
printf "  ${CYN}grep -i diodl /var/log/resolver.log | tail -5${RST}\n"
printf "  # Riga attesa: INFO diodl: ready\n\n"

printf "  # L'anchor pf è attivo?\n"
printf "  ${CYN}pfctl -a diodl -s rules${RST}\n\n"

printf "  # Validare manualmente il JSON di configurazione:\n"
printf "  ${CYN}python3 -c \"import json; json.load(open('${CONF_FILE}')); print('OK')\"${RST}\n\n"

sep
printf "Per il troubleshooting completo vedere: ${INSTALL_BASE}/docs/INSTALL.md\n"
printf "oppure la sezione 12 della guida di integrazione pfSense.\n"
sep
printf "\n"
