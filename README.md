# cisco-email-mcp

Servidor MCP **de solo lectura** para investigación de phishing y trazabilidad de correo en Cisco Secure Email:

- 1 Secure Email and Web Manager (SMA, AsyncOS 16.5.0-505): Message Tracking, cuarentena y reportes.
- Clúster de Secure Email Gateways (ESA, AsyncOS 16.5.0-825): salud y colas, consultados en paralelo.

## Seguridad

- Solo se emiten peticiones `GET`. Un hook del cliente HTTP bloquea cualquier otro método.
- No hay herramientas para liberar, borrar o modificar mensajes ni configuración.
- TLS 1.2 como mínimo. `CISCO_VERIFY_SSL=false` por defecto (certificados autofirmados).
- Autenticación HTTP Basic. Usa una cuenta con rol de solo lectura.
- Las credenciales no se registran ni se devuelven. Los logs van a stderr.

## Puesta en marcha

1. Instala los requisitos de [REQUISITOS.md](REQUISITOS.md).
2. Copia `.env.example` a `%USERPROFILE%\secrets\cisco-email.env` y completa los valores.
3. `uv sync --system-certs`
4. Copia `.kiro/settings/mcp.json.example` a `.kiro/settings/mcp.json` y reemplaza `RUTA/A/cisco-email-mcp` por la ruta de esta carpeta (usa `/`).
5. Reconecta el MCP desde el panel MCP de Kiro.

Orden de búsqueda del archivo de variables: `CISCO_ENV_FILE`, `~/secrets/cisco-email.env`, `cisco-email.env` o `.env` junto a `server.py`. Las variables ya definidas en el entorno tienen prioridad.

## Variables

| Variable | Descripción |
|---|---|
| `SMA_URL` | `https://sma:6443` |
| `ESA_CLUSTER_URLS` | URLs de los ESA separadas por coma |
| `CISCO_API_USER` / `CISCO_API_PASS` | Credenciales generales |
| `SMA_USER` / `SMA_PASS` | Sobrescriben las generales para el SMA |
| `ESA_USER` / `ESA_PASS` | Sobrescriben las generales para los ESA |
| `CISCO_VERIFY_SSL` | `true`/`false` (por defecto `false`) |
| `CISCO_CA_BUNDLE` | CA propia si la validación está activa |
| `CISCO_TIMEOUT` | Segundos (por defecto 30) |

## Herramientas

| Herramienta | Endpoint (GET) |
|---|---|
| `get_cluster_health` | SMA `/sma/api/v2.0/version`; ESA `/esa/api/v2.0/version` y sondas de sistema/colas |
| `search_message_tracking` | `/sma/api/v2.0/message-tracking/messages` |
| `analyze_message_verdict_and_trace` | `/sma/api/v2.0/message-tracking/messages/{mid}` (respaldo: `/message-tracking/details`) |
| `find_phishing_campaign_impact` | `/sma/api/v2.0/message-tracking/messages` agrupado |
| `list_quarantine_messages` | `/sma/api/v2.0/quarantine/messages` (`spam` y `pvo`) |
| `inspect_quarantined_message` | `/sma/api/v2.0/quarantine/messages/{mid}` (respaldo: `?mid=`) |
| `get_threat_and_phishing_summary` | `/sma/api/v2.0/reporting/mail_*` |

Todas devuelven un bloque `iocs` con: `sender_ip`, `mail_from`, `header_from`, `reply_to`, `urls`, `attachments_sha256`, `spf_dkim_dmarc`, `verdicts`, `final_action`.

## Limitaciones conocidas

- Los nombres de parámetros de filtro, las rutas de las sondas ESA (`system/status`, `work-queue`, `delivery-queue`) y los informes de `reporting` se escribieron sin acceso a un equipo real. Si alguno devuelve 404 o 400, el error incluye la respuesta exacta de Cisco para corregir la ruta en `server.py`.
- `url` y `verdict` de `search_message_tracking` se filtran localmente sobre hasta 250 mensajes.
- La API ESA v2.0 puede exigir autenticación por token (JWT) en lugar de Basic en algunas versiones. Si ves 401 con credenciales correctas, revisa este punto.
- Los IOCs se extraen del JSON devuelto, sin descargar el cuerpo del correo. `urls` y `attachments_sha256` solo aparecen si Cisco los incluye.

## Prueba rápida

```
.venv\Scripts\python.exe -c "import asyncio,server; print([t.name for t in asyncio.run(server.mcp.list_tools())])"
```
