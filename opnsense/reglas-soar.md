# Firewall OPNsense: alias y reglas que usa el agente

El agente no crea ni modifica reglas. Solo agrega direcciones IP al alias `soar_bloqueadas`
por medio de la API (`POST /api/firewall/alias_util/add/soar_bloqueadas`).

## Alias

| Nombre | Tipo | Contenido inicial | Descripción |
|---|---|---|---|
| soar_bloqueadas | Host(s) | vacío | IP bloqueadas por el agente SOAR n8n |

## Reglas

| Orden | Interfaz | Acción | Origen | Destino | Registro | Descripción |
|---|---|---|---|---|---|---|
| 1 | WAN | Bloquear (rápida) | soar_bloqueadas | cualquiera | sí | SOAR: bloqueo entrante IPs maliciosas |
| 1 | LAN | Bloquear (rápida) | cualquiera | soar_bloqueadas | sí | SOAR: bloqueo saliente hacia IPs maliciosas |
| 50 | LAN | Permitir | red LAN | cualquiera | no | Default allow LAN to any rule |
| 111 | OPT1 | Permitir | 192.168.56.0/24 | 192.168.56.30 | no | Admin web/API/SSH desde host-only |

Las reglas de bloqueo deben quedar **antes** de la regla que permite el tráfico de la LAN;
de lo contrario no tienen efecto.

## Creación por API (ejemplo)

```bash
FW=https://192.168.56.30
api() { curl -sk -u "$OPNSENSE_KEY:$OPNSENSE_SECRET" -H 'Content-Type: application/json' -X POST "$FW/api/$1" ${2:+-d "$2"}; }

api firewall/alias/addItem '{"alias":{"enabled":"1","name":"soar_bloqueadas","type":"host","content":"","description":"IPs bloqueadas por el agente SOAR n8n"}}'
api firewall/alias/reconfigure
api firewall/filter/addRule '{"rule":{"enabled":"1","action":"block","quick":"1","interface":"wan","direction":"in","ipprotocol":"inet","protocol":"any","source_net":"soar_bloqueadas","destination_net":"any","log":"1","description":"SOAR: bloqueo entrante IPs maliciosas"}}'
api firewall/filter/addRule '{"rule":{"enabled":"1","action":"block","quick":"1","interface":"lan","direction":"in","ipprotocol":"inet","protocol":"any","source_net":"any","destination_net":"soar_bloqueadas","log":"1","description":"SOAR: bloqueo saliente hacia IPs maliciosas"}}'
api firewall/filter/apply
```
