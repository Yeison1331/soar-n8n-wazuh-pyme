#!/bin/bash
# Prueba SOAR: ráfaga de N eventos de phishing desde una IP con pésima reputación (AbuseIPDB)
# Uso: bash prueba-ip-sucia.sh [cantidad] [ip]   (si no das IP, toma la peor de la lista negra de AbuseIPDB)
N=${1:-10}
KEY="${ABUSEIPDB_API_KEY:?Defina la variable ABUSEIPDB_API_KEY}"
IP=$2
if [ -z "$IP" ]; then
  IP=$(curl -s -G https://api.abuseipdb.com/api/v2/blacklist -d confidenceMinimum=100 -d limit=5 \
       -H "Key: $KEY" -H "Accept: application/json" | grep -oE '"ipAddress":"[0-9.]+"' | head -1 | cut -d'"' -f4)
fi
[ -z "$IP" ] && { echo "No se pudo obtener una IP de AbuseIPDB; pásala a mano: bash $0 10 1.2.3.4"; exit 1; }
echo "IP sucia elegida: $IP  ->  https://www.abuseipdb.com/check/$IP"
for i in $(seq 1 "$N"); do
  TEV=$(date -u -d "-8 seconds" +%Y-%m-%dT%H:%M:%S+00:00)     # cuándo "ocurrió" el evento en el equipo
  TAL=$(date +%Y-%m-%dT%H:%M:%S.000%z)                         # cuándo lo alertó Wazuh
  curl -s -X POST http://localhost:5678/webhook/wazuh-alertas -H 'Content-Type: application/json' -d "{
    \"timestamp\":\"$TAL\",
    \"rule\":{\"id\":\"100103\",\"level\":10,\"description\":\"SOC LAB: phishing desde IP con mala reputacion (evento $i de $N)\",\"groups\":[\"soc_lab\",\"phishing\"],\"mitre\":{\"id\":[\"T1566\"]}},
    \"agent\":{\"id\":\"001\",\"name\":\"ibero-ws-pc01\",\"ip\":\"192.168.56.20\"},
    \"data\":{\"scenario\":\"phishing\",\"username\":\"empleado01\",\"source_ip\":\"$IP\",\"url\":\"http://$IP/login\",\"timestamp\":\"$TEV\"}}"
  echo "  evento $i enviado"
  sleep 2
done
echo "Listo. Esperado: 1 ticket, 1 tarjeta y 1 bloqueo; los otros $((N-1)) eventos se agrupan en el mismo incidente."
