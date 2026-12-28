# Agente autónomo SOAR con N8N y Wazuh para PyMEs

Proyecto particular de la Especialización en Ciberseguridad, Corporación Universitaria Iberoamericana (ficha 18719).

**Título:** Diseño e implementación de un agente autónomo SOAR basado en N8N para la automatización de la respuesta a incidentes de ciberseguridad en la recepción, análisis y correlación en SIEM (Wazuh) para empresas PyMEs en Colombia.

**Autores:** Cristian Alexander Laguna Rodríguez, Yeison Arley Quintero Benítez y Camilo Andrés Romero Posada.
**Docente asesora:** Ing. Roslay Maryeline Bautista Delgado.

## Qué hace

El agente es un flujo de N8N que recibe las alertas de Wazuh y hace el trabajo que normalmente haría un analista:

1. Recibe la alerta por un *webhook* (integración de Wazuh).
2. Identifica el escenario: fatiga de MFA, *impossible travel*, *phishing* con *malware* o *malware* detectado en el equipo.
3. Consulta la reputación de la IP en AbuseIPDB y VirusTotal, y la del *hash* del adjunto cuando existe.
4. Decide la respuesta: bloquea si AbuseIPDB da 50 o más, o si VirusTotal marca 3 motores o más. Si no, escala el caso a un analista.
5. Abre el ticket en GLPI con categoría, urgencia, impacto y acuerdos de nivel de servicio (15 min para atender y 60 para resolver).
6. Bloquea la IP en el equipo Windows (respuesta activa de Wazuh) y en el firewall perimetral OPNsense (alias `soar_bloqueadas`).
7. Avisa al equipo por Telegram, registra la línea de tiempo y guarda MTTD, MTTA, MTTC y MTTR en el ticket.

Si llegan más alertas del mismo incidente, el agente las agrega como seguimiento al ticket abierto y no crea uno nuevo.

## Resultados

Se compararon dos mediciones en el mismo laboratorio y con las mismas reglas de detección:

- **O2, con el agente:** 30 incidentes generados el 20 de diciembre de 2026; Wazuh detectó 29.
- **O1, atención manual con el agente desactivado:** 29 incidentes generados esa misma noche y atendidos del 21 al 24 de diciembre; Wazuh detectó 27 y se analizaron 26.

| Métrica | Atención manual (O1) | Con el agente (O2) | Reducción |
|---|---|---|---|
| MTTD (evento → alerta) | 1,2 s | 1,2 s | Sin cambio: lo determina Wazuh |
| Espera hasta iniciar la atención | 44,2 h en promedio (20,6 a 89,1 h) | 4,3 s (MTTA) | No aplica |
| MTTC, todos los casos | 6,3 min | 8,1 s | 97,9 % |
| MTTR, todos los casos | 9,6 min | 8,8 s | 98,5 % |
| MTTC, casos equivalentes | 7,5 min | 8,1 s | 98,2 % |
| MTTR, casos equivalentes | 8,8 min | 8,8 s | 98,3 % |

En O1, el MTTC y el MTTR se cuentan desde que el analista inicia la atención; en O2, desde la alerta. Los casos equivalentes son incidentes con IP de reputación maliciosa que terminaron contenidos en las dos mediciones (14 en O1 y 28 en O2). El detalle está en el informe final y en la carpeta `datos/`.

## Contenido del repositorio

| Carpeta | Contenido |
|---|---|
| `n8n/` | Flujo del agente exportado de N8N (v22, 33 nodos), con las claves reemplazadas por marcadores |
| `wazuh/` | Reglas personalizadas 100100 a 100103, fuente de registros del laboratorio e integraciones con N8N y VirusTotal |
| `opnsense/` | Alias y reglas del firewall que usa el agente, con los comandos de API para crearlos |
| `glpi/` | Configuración de GLPI (API, categorías, SLA, plugin Fields) y `docker-compose.override.yml` |
| `scripts/` | Generadores de incidentes de las mediciones y comando de bloqueo manual |
| `datos/` | Dataset de las dos mediciones en Excel y CSV: marcas de tiempo de origen, verificación de la reputación de las IP, registro de bloqueos manuales y diccionario de columnas |

## Arquitectura del laboratorio

| Máquina | Función | Red |
|---|---|---|
| ibero-soc-srv01 (Ubuntu Server) | Wazuh 4.14, N8N y GLPI 12 en Docker | 192.168.56.10 (gestión) |
| ibero-fw01 (OPNsense 26.7) | Firewall perimetral | WAN 10.0.2.15 · LAN 10.10.10.1/24 · gestión 192.168.56.30 |
| ibero-ws-pc01 (Windows 11) | Estación de trabajo con agente de Wazuh | LAN 10.10.10.128, detrás del firewall |

Todo se virtualizó en VirtualBox, con una red interna para la LAN y una red solo anfitrión para la gestión.

## Cómo ejecutarlo

### 1. Requisitos

- VirtualBox con tres máquinas como las de la tabla anterior.
- En el servidor: Docker y Docker Compose.
- Cuentas gratuitas de AbuseIPDB y VirusTotal, y un bot de Telegram con su chat.

### 2. Claves

Copie `.env.example` como `.env` y complete los valores. **No suba el `.env` al repositorio.**
En el flujo de N8N las claves están en el nodo **Normalizar alerta**, dentro del bloque `CONFIG`, con marcadores como `TU_ABUSEIPDB_API_KEY`. Reemplácelos por sus valores antes de publicar el flujo.

### 3. Wazuh

1. Instale Wazuh 4.14 en modo *single-node* con el repositorio oficial `wazuh-docker`.
2. Copie `wazuh/local_soc_lab_rules.xml` en `/var/ossec/etc/rules/` del manager.
3. Agregue a `/var/ossec/etc/ossec.conf` los bloques de `wazuh/ossec_localfile.xml` y `wazuh/ossec_integraciones.xml`.
4. Cree el archivo de eventos y reinicie el manager:

```bash
docker exec single-node-wazuh.manager-1 sh -c 'touch /var/ossec/logs/soar-sim.json && chown wazuh:wazuh /var/ossec/logs/soar-sim.json'
docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
```

5. Instale el agente de Wazuh en el equipo Windows y active la respuesta activa `netsh` para bloquear IP.

### 4. GLPI

Siga `glpi/configuracion-glpi.md`: active la API, cree el usuario `soar-bot`, las categorías, los dos SLA y el bloque "Métricas SOC" del plugin Fields.

### 5. OPNsense

Cree una clave de API para el usuario administrador y luego el alias y las reglas de `opnsense/reglas-soar.md`.

### 6. N8N

1. Levante N8N en Docker, publicado en el puerto 5678.
2. Importe `n8n/SOAR-01-Respuesta-alertas-Wazuh-v22.json` (*Import from file*).
3. Complete el bloque `CONFIG` del nodo **Normalizar alerta** y publique el flujo.

### 7. Probar

```bash
export ABUSEIPDB_API_KEY=...       # o: set -a; . ./.env; set +a
bash scripts/o2-mediciones.sh prueba   # un incidente de phishing
```

En unos segundos debe aparecer la alerta en Wazuh, la ejecución en N8N, el ticket en GLPI, la IP en el alias `soar_bloqueadas` y el aviso en Telegram.

## Scripts

| Script | Uso |
|---|---|
| `scripts/o2-mediciones.sh` | Genera los 30 incidentes de la medición con el agente (10 por escenario). `prueba` genera uno solo |
| `scripts/o1-caso.sh` | Genera un incidente para la medición manual: `bash o1-caso.sh M7 mfa\|phishing\|viaje` |
| `scripts/bloquear-ip` | Bloqueo manual en OPNsense durante la medición O1, con registro: `bloquear-ip O1-M7 185.220.100.246` |
| `scripts/prueba-ip-sucia.sh` | Envía una alerta de prueba directamente al *webhook* de N8N |

Los eventos son sintéticos y se escriben en `/var/ossec/logs/soar-sim.json` del manager, que Wazuh lee como cualquier otro registro. Las IP y los *hashes* son indicadores públicos; no se descarga ni se ejecuta *malware*. Para probar la detección de archivos se usa el archivo de prueba EICAR.

## Seguridad

- Ningún archivo de este repositorio contiene claves, *tokens* ni contraseñas reales.
- Las claves usadas durante el proyecto se regeneran al finalizar.
- Recomendación: en una instalación real, guarde las claves en las credenciales de N8N o en variables de entorno, no dentro del nodo **Normalizar alerta**.
- El laboratorio es aislado y no debe conectarse a redes de producción.
