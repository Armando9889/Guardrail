#!/usr/bin/env bash

set -Eeuo pipefail

VM_ID="d29803f5-6234-42ed-97f1-b8e74bcf2f6f"
PORT_ID="46ef0919-acaa-4579-afbc-b6b0037749f2"

QUARANTINE_SG="ae44f533-c1cb-4d7e-992e-ab862abdbb94"
API="http://127.0.0.1:9876"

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
            "$API/restore/$VM_ID"

        sleep 2
    fi

    current_sg=$(openstack port show "$PORT_ID" \
        -f value -c security_group_ids)

    if [[ "$current_sg" == *"$QUARANTINE_SG"* ]]; then
        echo "Errore: la quarantena risulta ancora attiva."
        return 1
    fi

    echo "Security Group ripristinati."
}

cleanup() {
    local result=$?
    local cleanup_ok=1

    trap - EXIT

    if [[ "$CLEANUP_READY" == "1" ]]; then
        echo
        echo "========== RIPRISTINO FINALE =========="

        if [[ "$CHANGES_STARTED" == "1" ]]; then
            echo "Ripristino dei metadati iniziali..."

            openstack server set \
                --property security_profile=invalid "$VM_ID" || cleanup_ok=0

            openstack server unset \
                --property owner "$VM_ID" || cleanup_ok=0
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
            echo "Controllare manualmente VM e Security Group."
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

echo
echo "[2/7] AUTENTICAZIONE"

set +u
source /opt/stack/devstack/openrc admin admin
set -u

TOKEN=$(openstack token issue -f value -c id)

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

echo "Autenticazione verificata. Scheduler fermato temporaneamente."

echo
echo "[3/7] VERIFICA DELLA VM"

openstack server show "$VM_ID" \
    -c name -c status -c image -c properties

echo
echo "Verifica dello stato iniziale dei Security Group..."

restore_quarantine

pause

echo
echo "[4/7] SCANSIONE E QUARANTENA"

SCAN_RESULT=$(curl -fsS -X POST \
    -H "X-Auth-Token: $TOKEN" \
    "$API/scan")

printf '%s\n' "$SCAN_RESULT" | python3 -c '
import json
import sys

data = json.load(sys.stdin)
vm_id = sys.argv[1]
violations = [
    v for v in data.get("violations", [])
    if v.get("instance_id") == vm_id
]

for v in violations:
    print("- {}: {}".format(v.get("rule"), v.get("message")))

rules = {v.get("rule") for v in violations}

if not {"R1", "R6"}.issubset(rules):
    print("Errore: non sono state rilevate entrambe le violazioni attese.")
    sys.exit(1)
' "$VM_ID"

sleep 2

CURRENT_SG=$(openstack port show "$PORT_ID" \
    -f value -c security_group_ids)

if [[ "$CURRENT_SG" != *"$QUARANTINE_SG"* ]]; then
    echo "Errore: quarantena non verificata."
    exit 1
fi

echo "Quarantena reale verificata sulla VM."

pause

echo
echo "[5/7] CORREZIONE AMMINISTRATIVA"

CHANGES_STARTED=1

openstack server set \
    --property owner=demo-owner \
    --property security_profile=general \
    "$VM_ID"

echo "Metadato owner impostato."
echo "security_profile impostato su general."

pause

echo
echo "[6/7] SECONDA SCANSIONE"

SCAN_RESULT=$(curl -fsS -X POST \
    -H "X-Auth-Token: $TOKEN" \
    "$API/scan")

printf '%s\n' "$SCAN_RESULT" | python3 -c '
import json
import sys

data = json.load(sys.stdin)
vm_id = sys.argv[1]

violations = [
    v for v in data.get("violations", [])
    if v.get("instance_id") == vm_id
]

if violations:
    print("Sono ancora presenti violazioni:")
    for v in violations:
        print("- {}: {}".format(v.get("rule"), v.get("message")))
    sys.exit(1)

print("Nessuna violazione rilevata sulla VM.")
' "$VM_ID"

echo "Correzione verificata."

pause

echo
echo "[7/7] RIPRISTINO"

restore_quarantine

openstack server show "$VM_ID" \
    -c name -c status -c properties

echo
echo "DEMO COMPLETATA."
echo "VM verificata, violazioni corrette e quarantena ripristinata."

