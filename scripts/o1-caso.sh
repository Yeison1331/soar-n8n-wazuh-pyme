#!/bin/bash
# O1 - lanza UN incidente para atención MANUAL (flujo n8n despublicado)
# Uso: bash /root/o1-caso.sh M7 mfa|phishing|viaje
C=single-node-wazuh.manager-1; F=/var/ossec/logs/soar-sim.json; LOG=/root/o1-registro.csv
CASO=$1; ESC=$2
[ -z "$ESC" ] && { echo "Uso: bash $0 M7 mfa|phishing|viaje"; exit 1; }
grep -q "^$CASO," $LOG 2>/dev/null && { echo "El caso $CASO ya fue lanzado"; exit 1; }
# IP distinta a TODAS las usadas en O2 y O1, tomada de un rango Tor público distinto al de O2.
# (La versión inicial consultaba AbuseIPDB por cada IP; se retiró al agotarse el límite diario de la cuenta gratuita.
#  La reputación la consulta el analista durante la atención.)
USADAS=$(cut -d, -f3 /root/o2-registro.csv $LOG 2>/dev/null)
IP=""; S="verificar"
for cand in $(seq 224 255 | sed "s/^/185.220.100./" | shuf); do
  echo "$USADAS" | grep -qx "$cand" && continue
  IP=$cand; break
done
[ -z "$IP" ] && { echo "No quedan IP libres en el rango"; exit 1; }
# Datos variados por caso
NOMBRES=(lmartinez jgomez acastro mrodriguez dlopez sramirez cfernandez pvargas ntorres eherrera kmorales vjimenez rortiz amendoza gsuarez)
APPS=("Microsoft 365" "VPN corporativa" "Portal de nómina" "Correo Outlook" "ERP Siigo")
GEOS=("Frankfurt, DE" "Amsterdam, NL" "Bucarest, RO" "Moscú, RU" "Singapur, SG" "Lagos, NG" "Kiev, UA")
ORIG=("Bogotá, CO" "Medellín, CO" "Cali, CO" "Barranquilla, CO" "Bucaramanga, CO")
URLS=("factura-pendiente" "verificar-cuenta" "nomina-diciembre" "paquete-retenido" "bono-navidad")
# Hashes SHA256 de malware PUBLICAMENTE conocido (solo el indicador, no el archivo)
HASHES=("ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa" "24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c" "027cc450ef5f8c5f653329641ec1fed91f694e0d229928963b30f6b0d7d3a745" "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
ADJ=("Factura_DIAN_2026.zip" "Soporte_pago.pdf.exe" "Nomina_Diciembre.docm" "Guia_Servientrega.js")
REM=("facturacion@dian-co.info" "soporte@bancol0mbia-seguro.com" "nomina@rrhh-empresa.net" "envios@servientrega-co.top")
ASU=("Factura electrónica pendiente de pago" "Su cuenta será bloqueada hoy" "Desprendible de nómina diciembre" "Su paquete está retenido")
n=${CASO//[!0-9]/}; n=${n:-1}
U="${NOMBRES[$(( (n-1) % 15 ))]}.$CASO"
APP=${APPS[$(( n % 5 ))]}; GEO=${GEOS[$(( n % 7 ))]}; ORI=${ORIG[$(( n % 5 ))]}; URL=${URLS[$(( n % 5 ))]}; k4=$(( n % 4 )); H=${HASHES[$k4]}; AD=${ADJ[$k4]}; RM=${REM[$k4]}; AS=${ASU[$k4]}; MIN=$(( 5 + n % 25 ))
ev() { docker exec -i $C sh -c "cat >> $F"; }; ts() { date +%Y-%m-%dT%H:%M:%S.%3N%:z; }
[ -f $LOG ] || echo "caso,escenario,ip,usuario,t0_evento,abuse" > $LOG
T0=$(ts)
case $ESC in
  mfa) for k in $(seq 1 8); do echo "{\"timestamp\":\"$(ts)\",\"source\":\"SOC-LAB-SYNTHETIC\",\"event_type\":\"mfa\",\"mfa_status\":\"denied\",\"scenario\":\"mfa_fatigue\",\"username\":\"$U\",\"source_ip\":\"$IP\",\"app\":\"$APP\",\"incidente\":\"O1-$CASO\"}" | ev; sleep 1; done ;;
  phishing) echo "{\"timestamp\":\"$T0\",\"source\":\"SOC-LAB-SYNTHETIC\",\"event_type\":\"email\",\"scenario\":\"phishing\",\"phishing_detected\":\"true\",\"username\":\"$U\",\"source_ip\":\"$IP\",\"url\":\"http://$IP/$URL\",\"sender\":\"$RM\",\"subject\":\"$AS\",\"attachment\":\"$AD\",\"sha256\":\"$H\",\"incidente\":\"O1-$CASO\"}" | ev ;;
  viaje) echo "{\"timestamp\":\"$T0\",\"source\":\"SOC-LAB-SYNTHETIC\",\"event_type\":\"login\",\"scenario\":\"impossible_travel\",\"username\":\"$U\",\"source_ip\":\"$IP\",\"geo_prev\":\"$ORI\",\"geo_now\":\"$GEO\",\"minutes_between\":$MIN,\"incidente\":\"O1-$CASO\"}" | ev ;;
  *) echo "Escenario: mfa | phishing | viaje"; exit 1 ;;
esac
echo "$CASO,$ESC,$IP,$U,$T0,$S" >> $LOG
echo "================================================"
echo " CASO O1-$CASO ($ESC) LANZADO   T0 = $(date +%H:%M:%S)"
echo " Usuario: $U   IP: $IP"
[ "$ESC" = "phishing" ] && echo " Adjunto: $AD  SHA256: $H"
echo " -> Analista: buscar en Wazuh el usuario $U"
echo "================================================"
