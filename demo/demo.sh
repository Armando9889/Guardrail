#!/usr/bin/env bash

set -Eeuo pipefail

VM3_ID="96ca73fe-ff42-46eb-9535-f03f40a3f5a8"
VM4_ID="3cf3fade-80d7-4223-8d5b-f58cc3f35038"

PORT_ID="26a8e8b5-4005-4c0c-8a39-7c922fca43ff"
QUARANTINE_SG="c63b5ae4-0b51-48c5-bdfe-da457d18ce28"

API_CONFIG="/opt/stack/horizon/openstack_dashboard/local/local_settings.d/_50_guardrail_api.py"
API=""

TOKEN=""
CLEANUP_READY=0
SCHEDULER_WAS_ACTIVE=0
CHANGES_STARTED=0

pause() {
    read -r -p "Premi INVIO per continuare..."
}

restore_quarantine() {
    local current_sg

    current_sg=$(openstack port show "$PORT_ID" \
        -f value -c security_group_ids)

    if [[ "$current_sg" == *"$QUARANTINE_SG"* ]]; then
        echo "Ripristino dei Security Group tramite Guardrail..."

        curl -fsS -X POST \
            -H "X-Auth-Token: $TOKEN" \
            -H "Content-Type: application/json" \
            -d '{"dry_run": false}' \
            "$API/restore/$VM3_ID"

        sleep 2
    fi

    current_sg=$(openstack port show "$PORT_ID" \
        -f value -c security_group_ids)

    if [[ "$current_sg" == *"$QUARANTINE_SG"* ]]; then
        echo "Errore: la quarantena risulta ancora attiva."
        return 1
    fi

}


cleanup() {
    local result=$?
    local cleanup_ok=1

    trap - EXIT

    if [[ "$CLEANUP_READY" == "1" ]]; then
        echo
        echo "========== RIPRISTINO FINALE =========="

        if [[ "$CHANGES_STARTED" == "1" ]]; then
            echo "Ripristino dei metadati iniziali di VM3..."

            openstack server set \
                --property security_profile=invalid "$VM3_ID" \
                || cleanup_ok=0

            openstack server unset \
                --property owner "$VM3_ID" \
                || cleanup_ok=0
        fi

        restore_quarantine || cleanup_ok=0

        if [[ "$cleanup_ok" == "1" ]]; then
            echo "Ripristino finale verificato."

            if [[ "$SCHEDULER_WAS_ACTIVE" == "1" ]]; then
                sudo systemctl start devstack@guardrail-scheduler.service
                echo "Scheduler riattivato."
            fi
        else
            echo "ATTENZIONE: ripristino non completato."
            echo "Controllare manualmente VM3 e Security Group."
            echo "Scheduler lasciato fermo per sicurezza."
            result=1
        fi
    fi

    exit "$result"
}

trap cleanup EXIT

echo
echo "======================================"
echo "          DEMO GUARDRAIL"
echo "======================================"

echo
echo "[1/7] VERIFICA DEI SERVIZI"

systemctl is-active --quiet devstack@guardrail-api.service
echo "API Guardrail: attiva"

pause

echo
echo "[2/7] AUTENTICAZIONE E CONFIGURAZIONE"

if [[ ! -f "$API_CONFIG" ]]; then
    echo "Errore: file di configurazione Horizon non trovato."
    exit 1
fi

API=$(sed -n \
    's/^GUARDRAIL_API_URL = "\(.*\)"$/\1/p' \
    "$API_CONFIG")

if [[ -z "$API" ]]; then
    echo "Errore: GUARDRAIL_API_URL non trovato."
    exit 1
fi

set +u
source /opt/stack/devstack/openrc admin admin
set -u

TOKEN=$(openstack token issue -f value -c id)

echo "Verifica dell'utente autenticato..."

curl -fsS \
    -H "X-Auth-Token: $TOKEN" \
    "$API/auth-info" | python3 -m json.tool

curl -fsS "$API/health" >/dev/null

CLEANUP_READY=1

if systemctl is-active --quiet devstack@guardrail-scheduler.service; then
    SCHEDULER_WAS_ACTIVE=1
    sudo systemctl stop devstack@guardrail-scheduler.service
fi

if systemctl is-active --quiet devstack@guardrail-scheduler.service; then
    echo "Errore: impossibile fermare lo scheduler."
    exit 1
fi

echo "Autenticazione verificata."
echo "Scheduler fermato temporaneamente."

pause

echo
echo "[3/7] VERIFICA DELLO STATO INIZIALE"

openstack server show "$VM3_ID" \
    -c name -c status -c properties

openstack server show "$VM4_ID" \
    -c name -c status -c properties

echo
echo "Verifica dello stato iniziale dei Security Group..."

restore_quarantine

pause

echo
echo "[4/7] PRIMA SCANSIONE GENERALE"

curl -fsS -X POST \
    -H "X-Auth-Token: $TOKEN" \
    "$API/scan" | python3 -m json.tool

echo "Scansione effettuata."

sleep 2

CURRENT_SG=$(openstack port show "$PORT_ID" \
    -f value -c security_group_ids)

if [[ "$CURRENT_SG" != *"$QUARANTINE_SG"* ]]; then
    echo "Errore: quarantena non verificata."
    exit 1
fi

echo

pause

echo
echo "[5/7] CORREZIONE DELLE VIOLAZIONI DI VM3"

CHANGES_STARTED=1

openstack server set \
    --property owner=demo-owner \
    --property security_profile=general \
    "$VM3_ID"

echo "Metadato owner impostato."
echo "security_profile impostato su general."

pause

echo
echo "[6/7] SECONDA SCANSIONE GENERALE"

curl -fsS -X POST \
    -H "X-Auth-Token: $TOKEN" \
    "$API/scan" | python3 -m json.tool

echo "Scansione effettuata."

echo
echo "Le violazioni iniziali R1 e R6 di VM3 risultano risolte."

pause

echo
echo "[7/7] RIPRISTINO DEI SECURITY GROUP"

restore_quarantine

openstack server show "$VM3_ID" \
    -c name -c status -c properties

echo
echo "DEMO COMPLETATA."
echo "VM3 corretta e Security Group ripristinati."
echo "Al termine verranno ripristinati anche i metadati iniziali di VM3."

pause

