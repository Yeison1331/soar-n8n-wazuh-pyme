#!/bin/bash
# O2 - 30 incidentes que pasan por WAZUH (reglas de Camilo) -> n8n -> GLPI/Telegram/contencion
# Escribe eventos JSON en /var/ossec/logs/soar-sim.json del manager (Wazuh los lee como un log real).
# Uso: bash o2-mediciones.sh            (30 incidentes)
#      bash o2-mediciones.sh prueba     (1 solo incidente de phishing para validar)
C=single-node-wazuh.manager-1
F=/var/ossec/logs/soar-sim.json
KEY="${ABUSEIPDB_API_KEY:?Defina la variable ABUSEIPDB_API_KEY}"
N=30; [ "$1" = "prueba" ] && N=1
ESPERA=20   # segundos entre incidentes (VirusTotal gratis: 4 consultas/min)
LOG=/root/o2-registro.csv

mapfile -t IPS < <(curl -s -G https://api.abuseipdb.com/api/v2/blacklist -d confidenceMinimum=100 -d limit=60 \
  -H "Key: $KEY" -H "Accept: application/json" | grep -oE '"ipAddress":"[0-9.]+"' | cut -d'"' -f4 | shuf)
[ ${#IPS[@]} -lt $N ] && { echo "AbuseIPDB devolvio ${#IPS[@]} IPs, se necesitan $N"; exit 1; }
echo "IPs sucias obtenidas: ${#IPS[@]}"
[ -f $LOG ] || echo "n,escenario,ip,usuario,t0_evento" > $LOG

ev() { docker exec -i $C sh -c "cat >> $F"; }
ts() { date +%Y-%m-%dT%H:%M:%S.%3N%:z; }

for i in $(seq 1 $N); do
  IP=${IPS[$((i-1))]}
  case $(( (i-1) % 3 )) in
    0) ESC=mfa_fatigue;       [ "$1" = "prueba" ] && ESC=phishing ;;
    1) ESC=phishing ;;
    2) ESC=impossible_travel ;;
  esac
  [ "$1" = "prueba" ] && ESC=phishing
  U=$(printf "empleado%02d" $i)
  T0=$(ts)
  case $ESC in
    mfa_fatigue)
      for k in $(seq 1 8); do
        echo "{\"timestamp\":\"$(ts)\",\"source\":\"SOC-LAB-SYNTHETIC\",\"event_type\":\"mfa\",\"mfa_status\":\"denied\",\"scenario\":\"mfa_fatigue\",\"username\":\"$U\",\"source_ip\":\"$IP\",\"app\":\"Microsoft 365\",\"incidente\":\"O2-$i\"}" | ev
        sleep 1
      done ;;
    phishing)
      echo "{\"timestamp\":\"$T0\",\"source\":\"SOC-LAB-SYNTHETIC\",\"event_type\":\"email\",\"scenario\":\"phishing\",\"phishing_detected\":\"true\",\"username\":\"$U\",\"source_ip\":\"$IP\",\"url\":\"http://$IP/login\",\"incidente\":\"O2-$i\"}" | ev ;;
    impossible_travel)
      echo "{\"timestamp\":\"$T0\",\"source\":\"SOC-LAB-SYNTHETIC\",\"event_type\":\"login\",\"scenario\":\"impossible_travel\",\"username\":\"$U\",\"source_ip\":\"$IP\",\"geo_prev\":\"Bogota, CO\",\"geo_now\":\"Frankfurt, DE\",\"minutes_between\":15,\"incidente\":\"O2-$i\"}" | ev ;;
  esac
  echo "$i,$ESC,$IP,$U,$T0" >> $LOG
  echo "[$(date +%H:%M:%S)] O2-$i  $ESC  $IP  $U"
  [ $i -lt $N ] && sleep $ESPERA
done
echo "Listo: $N incidentes. Registro en $LOG"
