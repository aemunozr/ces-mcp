# Requisitos

Cada usuario instala y configura estos componentes en su equipo. No se incluyen en el repositorio.

## MCP

Este proyecto es un servidor MCP en sí mismo y no depende de otros MCP.

## Herramientas

| Herramienta | Versión mínima | Notas |
|---|---|---|
| Python | 3.11 | |
| uv | 0.5 | Usar `uv --system-certs` por la inspección TLS de la red corporativa |

## Acceso a Cisco

- Conectividad HTTPS al puerto 6443 del SMA y de cada ESA.
- Cuenta de API de solo lectura en SMA y ESA.

## Credenciales

Los nombres de las variables están en `.env.example`. Los valores se guardan en `~/secrets/cisco-email.env` y no se suben a git.
