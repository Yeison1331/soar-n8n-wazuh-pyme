# Configuración de GLPI usada por el agente

- **Versión:** GLPI 12.0.3 en Docker, con el plugin **Fields 1.25.1**.
- **API REST:** activa en `Configuración > General > API`, con un cliente de API para la red del laboratorio.
  El agente usa un *App-Token* y el *User-Token* del usuario técnico `soar-bot`.
- **Categorías ITIL:** 1 = MFA Fatigue, 2 = Impossible Travel, 3 = Phishing/Malware.
- **Usuario técnico:** `soar-bot` (los tickets quedan asignados a este usuario).
- **Acuerdos de nivel de servicio** (SLM "SOC Lab - Respuesta a incidentes"):
  - SLA 1, tiempo para atender (TTO): 15 minutos.
  - SLA 2, tiempo para resolver (TTR): 60 minutos.
- **Plugin Fields:** bloque "Métricas SOC (segundos)" asociado a Ticket, con los campos numéricos
  `mttdsegfield`, `mttasegfield`, `mttcsegfield` y `mttrsegfield`. El agente los actualiza con
  `PUT /apirest.php/Ticket/{id}` enviando `c_id: 1` y los cuatro valores.
