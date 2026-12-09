"""Servidor MCP de SOLO LECTURA para Cisco Secure Email (SMA + clúster ESA, AsyncOS 16.5).

Reglas de diseño:
- Solo se emiten peticiones HTTP GET (el cliente rechaza cualquier otro método).
- TLS 1.2 como mínimo. Validación de certificado controlada por CISCO_VERIFY_SSL.
- HTTP Basic Auth. Las credenciales nunca se registran ni se devuelven.
- stdout está reservado para el protocolo MCP; los logs van a stderr.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import ssl
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Any, Literal

import httpx
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, Field, field_validator

logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
log = logging.getLogger("cisco-email-mcp")


# --------------------------------------------------------------------------- #
# Configuración
# --------------------------------------------------------------------------- #
def _load_env() -> str | None:
    """Carga variables desde CISCO_ENV_FILE, ~/secrets/cisco-email.env o junto a server.py."""
    here = Path(__file__).resolve().parent
    candidates: list[Path] = []
    if os.environ.get("CISCO_ENV_FILE"):
        candidates.append(Path(os.path.expandvars(os.environ["CISCO_ENV_FILE"])).expanduser())
    candidates += [
        Path.home() / "mcp" / "secrets" / "cisco-email-mcp" / "cisco-email.env",
        Path.home() / "secrets" / "cisco-email.env",
        here / "cisco-email.env",
        here / ".env",
    ]
    for c in candidates:
        if c.is_file():
            load_dotenv(c, override=False)
            return c.name  # solo el nombre; no se expone la ruta
    return None


_ENV_LOADED = _load_env()


def _bool(v: str | None, default: bool) -> bool:
    if v is None or v.strip() == "":
        return default
    return v.strip().lower() in {"1", "true", "yes", "y", "on"}


class ConfigError(Exception):
    pass


class Settings(BaseModel):
    sma_url: str
    esa_urls: list[str]
    sma_user: str
    sma_pass: str
    esa_user: str
    esa_pass: str
    verify_ssl: bool
    ca_bundle: str | None
    timeout: float

    @classmethod
    def load(cls) -> "Settings":
        env = os.environ
        sma_url = (env.get("SMA_URL") or "").strip().rstrip("/")
        esa_urls = [u.strip().rstrip("/") for u in (env.get("ESA_CLUSTER_URLS") or "").split(",") if u.strip()]
        user = env.get("CISCO_API_USER", "")
        pwd = env.get("CISCO_API_PASS", "")
        s = cls(
            sma_url=sma_url,
            esa_urls=esa_urls,
            sma_user=env.get("SMA_USER") or user,
            sma_pass=env.get("SMA_PASS") or pwd,
            esa_user=env.get("ESA_USER") or user,
            esa_pass=env.get("ESA_PASS") or pwd,
            verify_ssl=_bool(env.get("CISCO_VERIFY_SSL"), False),
            ca_bundle=env.get("CISCO_CA_BUNDLE") or None,
            timeout=float(env.get("CISCO_TIMEOUT") or 30),
        )
        return s


def _ssl_context(s: Settings) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=s.ca_bundle) if s.verify_ssl else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # AsyncOS 16.5 eliminó TLS 1.0/1.1
    if not s.verify_ssl:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


# --------------------------------------------------------------------------- #
# Cliente HTTP de solo lectura
# --------------------------------------------------------------------------- #
class ApiError(Exception):
    def __init__(self, status: int | None, url: str, body: str, hint: str = ""):
        super().__init__(f"{status} {url}")
        self.status, self.url, self.body, self.hint = status, url, body, hint

    def to_dict(self) -> dict[str, Any]:
        return {"http_status": self.status, "url": self.url, "cisco_response": self.body, "hint": self.hint}


_HINTS = {
    401: "Credenciales rechazadas. Revisa CISCO_API_USER/CISCO_API_PASS (o SMA_USER/SMA_PASS, ESA_USER/ESA_PASS).",
    403: "Autenticado pero sin permiso. Verifica el rol del usuario y que la API AsyncOS esté habilitada en la interfaz (puerto 6443).",
    404: "Ruta o recurso no encontrado. Revisa la ruta contra la documentación de la API de AsyncOS 16.5 o el identificador consultado.",
    429: "Límite de peticiones alcanzado. Reintenta más tarde o reduce la frecuencia.",
}


async def _guard_get_only(request: httpx.Request) -> None:
    if request.method != "GET":
        raise RuntimeError(f"Método {request.method} bloqueado: este servidor es de solo lectura.")


async def api_get(base_url: str, path: str, user: str, pwd: str, s: Settings, params: dict[str, Any] | None = None) -> Any:
    """Única vía de salida HTTP. Solo GET."""
    url = f"{base_url}{path}"
    clean = {k: v for k, v in (params or {}).items() if v not in (None, "")}
    try:
        async with httpx.AsyncClient(
            verify=_ssl_context(s),
            auth=httpx.BasicAuth(user, pwd),
            timeout=httpx.Timeout(s.timeout),
            headers={"Accept": "application/json"},
            event_hooks={"request": [_guard_get_only]},
        ) as c:
            r = await c.get(url, params=clean)
    except httpx.TimeoutException as e:
        raise ApiError(None, url, f"Timeout: {type(e).__name__}", "El equipo no respondió a tiempo.") from e
    except httpx.HTTPError as e:
        raise ApiError(None, url, f"{type(e).__name__}: {e}", "Error de red/TLS. Revisa URL, puerto 6443 y CISCO_VERIFY_SSL.") from e
    if r.status_code >= 400:
        raise ApiError(r.status_code, str(r.url), r.text[:2000], _HINTS.get(r.status_code, ""))
    try:
        return r.json()
    except ValueError:
        return {"raw": r.text[:5000]}


def sma_get(s: Settings, path: str, params: dict[str, Any] | None = None) -> Any:
    if not s.sma_url:
        raise ConfigError("Falta SMA_URL.")
    return api_get(s.sma_url, path, s.sma_user, s.sma_pass, s, params)


def _settings() -> Settings:
    s = Settings.load()
    return s


def _err(e: Exception) -> dict[str, Any]:
    if isinstance(e, ApiError):
        return {"ok": False, "error": e.to_dict()}
    if isinstance(e, ConfigError):
        return {"ok": False, "error": {"config": str(e)}}
    log.exception("Error inesperado")
    return {"ok": False, "error": {"unexpected": f"{type(e).__name__}: {e}"}}


# --------------------------------------------------------------------------- #
# Utilidades: fechas, IOCs, parseo
# --------------------------------------------------------------------------- #
def to_cisco_ts(value: str) -> str:
    v = value.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    # La API de AsyncOS solo acepta segundos 00 y microsegundos 000.
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:00.000Z")


def window(start: str | None, end: str | None, hours_back: int = 24) -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    e = to_cisco_ts(end) if end else to_cisco_ts(now.isoformat())
    s = to_cisco_ts(start) if start else to_cisco_ts((now - timedelta(hours=hours_back)).isoformat())
    return s, e


class DateRange(BaseModel):
    start: str | None = None
    end: str | None = None

    @field_validator("start", "end")
    @classmethod
    def _iso(cls, v: str | None) -> str | None:
        if v:
            try:
                to_cisco_ts(v)
            except ValueError as ex:
                raise ValueError(f"Fecha no válida (se espera ISO8601): {v}") from ex
        return v


RE_IP = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
RE_URL = re.compile(r"https?://[^\s\"'<>\\)\]]+", re.I)
RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
RE_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def walk(obj: Any, path: str = ""):
    """Recorre un JSON devolviendo (clave_en_minúsculas, valor) de cada hoja y contenedor."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k).lower(), v
            yield from walk(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for v in obj:
            yield from walk(v, path)


def find_key(obj: Any, *names: str) -> Any:
    wanted = {n.lower() for n in names}
    for k, v in walk(obj):
        if k in wanted and v not in (None, "", [], {}):
            return v
    return None


def as_list(v: Any) -> list[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def uniq(items) -> list[str]:
    seen, out = set(), []
    for i in items:
        if i is None:
            continue
        i = str(i).strip()
        if i and i.lower() not in seen:
            seen.add(i.lower())
            out.append(i)
    return out


def blob(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, default=str)


def empty_iocs() -> dict[str, Any]:
    return {
        "sender_ip": [],
        "mail_from": [],
        "header_from": [],
        "reply_to": [],
        "urls": [],
        "attachments_sha256": [],
        "spf_dkim_dmarc": {"spf": None, "dkim": None, "dmarc": None},
        "verdicts": [],
        "final_action": None,
    }


def auth_results(text: str) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for name in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{name}\b\s*[=:(\s]\s*\(?\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy|quarantine|reject)", text, re.I)
        out[name] = m.group(1).lower() if m else None
    return out


VERDICT_KEYWORDS = {
    "PHISH": ["phish"],
    "SPAM": ["spam", "suspect"],
    "VIRUS": ["virus"],
    "MALWARE": ["malware", "amp", "malicious"],
    "OUTBREAK": ["outbreak", "vof"],
    "DELIVERED": ["deliver"],
    "DROPPED": ["drop", "reject", "bounce", "abort"],
    "QUARANTINED": ["quarantin"],
    "GRAYMAIL": ["graymail", "marketing", "bulk"],
}


def status_text(attrs: Any) -> str:
    """Texto de los campos relacionados con veredicto/estado/acción (para filtrar y clasificar)."""
    parts = []
    for k, v in walk(attrs):
        if any(t in k for t in ("verdict", "status", "action", "quarant", "disposition", "summary", "description")):
            parts.append(blob(v))
    return " ".join(parts).lower()


def detect_verdicts(text: str) -> list[str]:
    t = text.lower()
    return [name for name, kws in VERDICT_KEYWORDS.items() if any(k in t for k in kws)]


def final_action_from(text: str) -> str | None:
    t = text.lower()
    for label, kws in (("QUARANTINED", ["quarantin"]), ("DROPPED", ["drop", "reject", "abort", "bounce"]), ("DELIVERED", ["deliver"])):
        if any(k in t for k in kws):
            return label
    return None


def item_attrs(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        a = item.get("attributes")
        return a if isinstance(a, dict) else item
    return {}


def iocs_from_attrs(attrs: dict[str, Any], text_extra: str = "") -> dict[str, Any]:
    ioc = empty_iocs()
    ioc["sender_ip"] = uniq(as_list(find_key(attrs, "senderip", "sender_ip", "ip")))
    ioc["mail_from"] = uniq(as_list(find_key(attrs, "sender", "envelopesender", "mailfrom")))
    ioc["header_from"] = uniq(as_list(find_key(attrs, "headerfrom", "header_from", "from")))
    ioc["reply_to"] = uniq(as_list(find_key(attrs, "replyto", "reply_to", "reply-to")))
    full = blob(attrs) + " " + text_extra
    ioc["urls"] = uniq(RE_URL.findall(full))
    ioc["attachments_sha256"] = uniq(h.lower() for h in RE_SHA256.findall(full))
    ioc["spf_dkim_dmarc"] = auth_results(full)
    st = status_text(attrs)
    ioc["verdicts"] = detect_verdicts(st)
    ioc["final_action"] = final_action_from(st)
    return ioc


def merge_iocs(items: list[dict[str, Any]]) -> dict[str, Any]:
    out = empty_iocs()
    for it in items:
        for k in ("sender_ip", "mail_from", "header_from", "reply_to", "urls", "attachments_sha256", "verdicts"):
            out[k] = uniq(out[k] + it.get(k, []))
        for p, v in it.get("spf_dkim_dmarc", {}).items():
            if v and not out["spf_dkim_dmarc"].get(p):
                out["spf_dkim_dmarc"][p] = v
    return out


def summarize_item(item: Any) -> dict[str, Any]:
    a = item_attrs(item)
    return {
        "mid": a.get("mid"),
        "icid": a.get("icid"),
        "serial_number": a.get("serialNumber") or a.get("serial_number"),
        "timestamp": a.get("timestamp"),
        "sender": a.get("sender"),
        "recipient": a.get("recipient"),
        "subject": a.get("subject"),
        "sender_ip": a.get("senderIp"),
        "message_status": a.get("messageStatus") or a.get("status"),
        "verdicts_detected": detect_verdicts(status_text(a)),
        "attributes": a,
    }


# --------------------------------------------------------------------------- #
# Servidor MCP
# --------------------------------------------------------------------------- #
mcp = FastMCP("cisco-email-readonly")

Verdict = Literal["SPAM", "PHISH", "VIRUS", "MALWARE", "OUTBREAK", "DELIVERED", "DROPPED", "QUARANTINED"]
ISO = "ISO8601, p. ej. 2026-11-26T08:00:00Z"
MAX_PAGE = 250


def _tracking_params(
    start: str,
    end: str,
    sender: str | None,
    recipient: str | None,
    subject: str | None,
    sender_ip: str | None,
    attachment_name: str | None,
    file_hash: str | None,
) -> dict[str, Any]:
    p: dict[str, Any] = {"startDate": start, "endDate": end, "searchOption": "messages", "ciscoHost": "All_Hosts"}
    if sender:
        p.update(envelopeSenderfilterOperator="contains", envelopeSenderfilterValue=sender)
    if recipient:
        p.update(envelopeRecipientfilterOperator="contains", envelopeRecipientfilterValue=recipient)
    if subject:
        p.update(subjectfilterOperator="contains", subjectfilterValue=subject)
    if sender_ip:
        p["senderIp"] = sender_ip
    if attachment_name:
        p.update(attachmentNameOperator="contains", attachmentNameValue=attachment_name)
    if file_hash:
        p["fileSha256"] = file_hash.lower()
    return p


async def _fetch_tracking(s: Settings, params: dict[str, Any], max_items: int) -> tuple[list[Any], int | None]:
    items: list[Any] = []
    total: int | None = None
    offset = 0
    while len(items) < max_items:
        page = min(MAX_PAGE, max_items - len(items))
        data = await sma_get(s, "/sma/api/v2.0/message-tracking/messages", {**params, "offset": offset, "limit": page})
        batch = data.get("data", []) if isinstance(data, dict) else []
        if isinstance(data, dict):
            total = (data.get("meta") or {}).get("totalCount", total)
        items += batch
        if len(batch) < page:
            break
        offset += page
    return items, total


def _post_filter(items: list[Any], verdict: str | None, url: str | None) -> list[Any]:
    out = []
    for it in items:
        a = item_attrs(it)
        if verdict:
            if verdict not in detect_verdicts(status_text(a)):
                continue
        if url and url.lower() not in blob(a).lower():
            continue
        out.append(it)
    return out


# 1 ------------------------------------------------------------------------ #
@mcp.tool()
async def get_cluster_health() -> dict[str, Any]:
    """Estado de salud del SMA y de cada nodo del clúster ESA (solo lectura, en paralelo).

    Consulta Message Tracking (limit=1) en el SMA y sondas /esa/api/v2.0/* en cada ESA
    de ESA_CLUSTER_URLS. Un nodo caído o con timeout
    se reporta sin interrumpir al resto.
    """
    try:
        s = _settings()
    except Exception as e:  # noqa: BLE001
        return _err(e)

    esa_probes = {
        "version": "/esa/api/v2.0/version",
        "system_status": "/esa/api/v2.0/system/status",
        "work_queue": "/esa/api/v2.0/system/work-queue",
        "delivery_queue": "/esa/api/v2.0/system/delivery-queue",
    }

    async def probe(label: str, base: str, path: str, user: str, pwd: str):
        try:
            return label, {"ok": True, "data": await api_get(base, path, user, pwd, s)}
        except Exception as e:  # noqa: BLE001
            return label, {"ok": False, "error": e.to_dict() if isinstance(e, ApiError) else str(e)}

    async def sma_check():
        if not s.sma_url:
            return {"ok": False, "error": "Falta SMA_URL."}
        # /sma/api/v2.0/version no existe en AsyncOS; se usa una consulta mínima que sí existe.
        st, en = window(None, None, hours_back=1)
        try:
            await api_get(s.sma_url, "/sma/api/v2.0/message-tracking/messages", s.sma_user, s.sma_pass, s,
                          {"startDate": st, "endDate": en, "searchOption": "messages", "ciscoHost": "All_Hosts", "limit": 1})
            return {"ok": True}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": e.to_dict() if isinstance(e, ApiError) else str(e)}

    async def esa_check(base: str):
        res = await asyncio.gather(*[probe(k, base, p, s.esa_user, s.esa_pass) for k, p in esa_probes.items()])
        d = dict(res)
        # shortcut: "reachable" = el equipo contestó por HTTP (cualquier código salvo 401/403/sin respuesta); las rutas ESA no están verificadas, cambiar si se confirma un endpoint de salud.
        answered = any(
            v["ok"] or (isinstance(v.get("error"), dict) and v["error"].get("http_status") not in (None, 401, 403))
            for v in d.values()
        )
        return {"node": base, "reachable": answered, "probes": d}

    sma, *nodes = await asyncio.gather(sma_check(), *[esa_check(u) for u in s.esa_urls])
    return {
        "ok": True,
        "sma": {"url": s.sma_url, **sma},
        "esa_nodes": nodes,
        "summary": {
            "sma_reachable": sma.get("ok", False),
            "esa_reachable": sum(1 for n in nodes if n["reachable"]),
            "esa_total": len(nodes),
        },
        "notes": ["Las sondas distintas de 'version' son opcionales; un 404 indica que esa ruta no existe en la versión instalada."],
    }


# 2 ------------------------------------------------------------------------ #
@mcp.tool()
async def search_message_tracking(
    sender: Annotated[str | None, Field(description="Remitente del sobre (contiene)")] = None,
    recipient: Annotated[str | None, Field(description="Destinatario (contiene)")] = None,
    subject: Annotated[str | None, Field(description="Asunto (contiene)")] = None,
    sender_ip: Annotated[str | None, Field(description="IP del remitente")] = None,
    attachment_name: Annotated[str | None, Field(description="Nombre de adjunto (contiene)")] = None,
    file_hash: Annotated[str | None, Field(description="SHA256 del adjunto", pattern=r"^[A-Fa-f0-9]{64}$")] = None,
    url: Annotated[str | None, Field(description="URL a buscar (filtro local sobre los resultados)")] = None,
    verdict: Annotated[Verdict | None, Field(description="Veredicto (filtro local sobre estado/veredictos)")] = None,
    startDate: Annotated[str | None, Field(description=f"Inicio, {ISO}. Por defecto: 24 h atrás")] = None,
    endDate: Annotated[str | None, Field(description=f"Fin, {ISO}. Por defecto: ahora")] = None,
    limit: Annotated[int, Field(ge=1, le=500, description="Máximo de resultados")] = 25,
) -> dict[str, Any]:
    """Busca mensajes en Message Tracking del SMA (GET /sma/api/v2.0/message-tracking/messages).

    Los filtros sender/recipient/subject/sender_ip/attachment_name/file_hash se envían a la API.
    'url' y 'verdict' se aplican localmente sobre las páginas devueltas (hasta 250 por consulta
    cuando se usan), por lo que pueden omitir coincidencias fuera de esa ventana.
    Devuelve los mensajes y un bloque 'iocs' normalizado.
    """
    try:
        DateRange(start=startDate, end=endDate)
        s = _settings()
        st, en = window(startDate, endDate)
        params = _tracking_params(st, en, sender, recipient, subject, sender_ip, attachment_name, file_hash)
        local = bool(url or verdict)
        items, total = await _fetch_tracking(s, params, MAX_PAGE if local else limit)
        items = _post_filter(items, verdict, url)[:limit]
        msgs = [summarize_item(i) for i in items]
        notes = []
        if local:
            notes.append("Filtros 'url'/'verdict' aplicados localmente sobre hasta 250 mensajes de la ventana.")
        return {
            "ok": True,
            "window": {"start": st, "end": en},
            "total_count_api": total,
            "returned": len(msgs),
            "messages": msgs,
            "iocs": merge_iocs([iocs_from_attrs(m["attributes"]) for m in msgs]),
            "notes": notes,
        }
    except Exception as e:  # noqa: BLE001
        return _err(e)


# 3 ------------------------------------------------------------------------ #
CONTROL_PATTERNS = {
    "anti_spam": r"anti-?spam|spam|suspect",
    "anti_virus": r"anti-?virus|virus",
    "amp": r"\bamp\b|advanced malware|file reputation|file analysis|malware",
    "outbreak_filters": r"outbreak|vof",
    "graymail": r"graymail|marketing|social network|bulk",
    "sender_auth": r"\bspf\b|\bdkim\b|\bdmarc\b",
    "policy_filters": r"policy|content filter|message filter|dlp|dictionary",
}


@mcp.tool()
async def analyze_message_verdict_and_trace(
    mid: Annotated[str, Field(pattern=r"^\d+$", description="Cisco MID del mensaje")],
    serial_number: Annotated[str | None, Field(description="Número de serie del ESA de origen")] = None,
    icid: Annotated[str | None, Field(pattern=r"^\d+$", description="ICID de la conexión")] = None,
    startDate: Annotated[str | None, Field(description=f"Inicio, {ISO}. Por defecto: 7 días atrás")] = None,
    endDate: Annotated[str | None, Field(description=f"Fin, {ISO}. Por defecto: ahora")] = None,
) -> dict[str, Any]:
    """Detalle y traza de un mensaje (GET /sma/api/v2.0/message-tracking/messages/{mid}).

    Estructura cómo fue catalogado: Anti-Spam, Anti-Virus, AMP, Outbreak Filters, Graymail,
    SPF/DKIM/DMARC y políticas, además de la acción final y los IOCs. Si la ruta con {mid}
    devuelve 404, reintenta con GET /message-tracking/details?mid=... (también solo lectura).
    """
    try:
        DateRange(start=startDate, end=endDate)
        s = _settings()
        st, en = window(startDate, endDate, hours_back=24 * 7)
        params = {"startDate": st, "endDate": en, "serialNumber": serial_number, "icid": icid, "mid": mid}
        notes = []
        try:
            raw = await sma_get(s, f"/sma/api/v2.0/message-tracking/messages/{mid}", params)
        except ApiError as e:
            if e.status != 404:
                raise
            notes.append("Ruta /messages/{mid} no encontrada; se usó /message-tracking/details.")
            raw = await sma_get(s, "/sma/api/v2.0/message-tracking/details", params)

        data = raw.get("data", raw) if isinstance(raw, dict) else raw
        events = []
        for k, v in walk(data):
            if k == "summary" and isinstance(v, list):
                events = [e for e in v if isinstance(e, dict)]
                break
        event_texts = [f"{e.get('description', '')}".strip() for e in events]
        all_text = "\n".join(event_texts) + " " + blob(data)

        classification: dict[str, list[str]] = {}
        for name, pat in CONTROL_PATTERNS.items():
            hits = [t for t in event_texts if re.search(pat, t, re.I)]
            if hits:
                classification[name] = hits

        attrs = find_key(data, "attributes") if not isinstance(data, list) else None
        base = attrs if isinstance(attrs, dict) else (data if isinstance(data, dict) else {})
        ioc = iocs_from_attrs(base, all_text)
        if events:
            ioc["final_action"] = final_action_from(event_texts[-1]) or final_action_from(" ".join(event_texts)) or ioc["final_action"]
            ioc["verdicts"] = uniq(ioc["verdicts"] + detect_verdicts(" ".join(event_texts)))
        ioc["sender_ip"] = uniq(ioc["sender_ip"] + RE_IP.findall(blob(base.get("senderIp", ""))))

        return {
            "ok": True,
            "mid": mid,
            "classification": classification,
            "timeline": [
                {"timestamp": e.get("timestamp"), "description": e.get("description"), "last_event": e.get("lastEvent")}
                for e in events
            ],
            "final_action": ioc["final_action"],
            "iocs": ioc,
            "raw": data,
            "notes": notes,
        }
    except Exception as e:  # noqa: BLE001
        return _err(e)


# 4 ------------------------------------------------------------------------ #
@mcp.tool()
async def find_phishing_campaign_impact(
    subject: Annotated[str | None, Field(description="Asunto (contiene)")] = None,
    sender: Annotated[str | None, Field(description="Remitente (contiene)")] = None,
    sender_ip: Annotated[str | None, Field(description="IP del remitente")] = None,
    file_hash: Annotated[str | None, Field(pattern=r"^[A-Fa-f0-9]{64}$", description="SHA256 de adjunto")] = None,
    hours_back: Annotated[int, Field(ge=1, le=24 * 30, description="Ventana en horas")] = 24,
    max_messages: Annotated[int, Field(ge=1, le=5000, description="Tope de mensajes a analizar")] = 1000,
) -> dict[str, Any]:
    """Mide el impacto de una campaña en Message Tracking del SMA.

    Requiere al menos uno de subject, sender, sender_ip o file_hash. Agrupa total de correos,
    destinatarios únicos y desglose Entregados vs. Bloqueados/Cuarentenados.
    """
    try:
        if not any([subject, sender, sender_ip, file_hash]):
            return {"ok": False, "error": {"validation": "Indica al menos subject, sender, sender_ip o file_hash."}}
        s = _settings()
        st, en = window(None, None, hours_back)
        params = _tracking_params(st, en, sender, None, subject, sender_ip, None, file_hash)
        items, total = await _fetch_tracking(s, params, max_messages)

        delivered, blocked, other = [], [], []
        recipients: list[str] = []
        for it in items:
            a = item_attrs(it)
            recipients += [str(r) for r in as_list(a.get("recipient"))]
            act = final_action_from(status_text(a))
            row = {"mid": a.get("mid"), "recipient": a.get("recipient"), "timestamp": a.get("timestamp"), "status": a.get("messageStatus") or act}
            (delivered if act == "DELIVERED" else blocked if act in ("DROPPED", "QUARANTINED") else other).append(row)

        recips = uniq(recipients)
        delivered_rcpt = uniq(r for row in delivered for r in as_list(row["recipient"]))
        notes = []
        if total is not None and total > len(items):
            notes.append(f"Resultado truncado: se analizaron {len(items)} de {total} mensajes. Sube max_messages.")
        return {
            "ok": True,
            "window": {"start": st, "end": en},
            "total_messages": len(items),
            "total_count_api": total,
            "unique_recipients": recips,
            "unique_recipients_count": len(recips),
            "delivered": {"count": len(delivered), "recipients": delivered_rcpt, "messages": delivered[:100]},
            "blocked_or_quarantined": {"count": len(blocked), "messages": blocked[:100]},
            "other_or_unknown": {"count": len(other), "messages": other[:100]},
            "iocs": merge_iocs([iocs_from_attrs(item_attrs(i)) for i in items]),
            "notes": notes,
        }
    except Exception as e:  # noqa: BLE001
        return _err(e)


# 5 ------------------------------------------------------------------------ #
QUARANTINE_TYPES = {"spam": "spam", "policy": "pvo"}


@mcp.tool()
async def list_quarantine_messages(
    quarantine: Annotated[Literal["spam", "policy", "all"], Field(description="Cuarentena a consultar")] = "all",
    sender: Annotated[str | None, Field(description="Remitente (contiene)")] = None,
    recipient: Annotated[str | None, Field(description="Destinatario (contiene)")] = None,
    subject: Annotated[str | None, Field(description="Asunto (contiene)")] = None,
    startDate: Annotated[str | None, Field(description=f"Inicio, {ISO}. Por defecto: 7 días atrás")] = None,
    endDate: Annotated[str | None, Field(description=f"Fin, {ISO}. Por defecto: ahora")] = None,
    limit: Annotated[int, Field(ge=1, le=250)] = 25,
) -> dict[str, Any]:
    """Lista mensajes en cuarentena del SMA (GET /sma/api/v2.0/quarantine/messages), solo lectura.

    Cuarentenas: 'spam' y 'policy' (la API usa quarantineType=spam y pvo). La API admite un
    filtro de servidor por consulta: se usa el primero entre sender/recipient/subject y el
    resto se aplica localmente.
    """
    try:
        DateRange(start=startDate, end=endDate)
        s = _settings()
        st, en = window(startDate, endDate, hours_back=24 * 7)
        wanted = ["spam", "policy"] if quarantine == "all" else [quarantine]
        filters = [(f, v) for f, v in (("envelopeSender", sender), ("envelopeRecipient", recipient), ("subject", subject)) if v]
        server_f, local_f = (filters[0], filters[1:]) if filters else (None, [])

        async def one(name: str):
            params: dict[str, Any] = {
                "quarantineType": QUARANTINE_TYPES[name],
                "startDate": st,
                "endDate": en,
                "offset": 0,
                "limit": limit,
            }
            if server_f:
                params.update(filterBy=server_f[0], filterOperator="contains", filterValue=server_f[1])
            try:
                return name, await sma_get(s, "/sma/api/v2.0/quarantine/messages", params)
            except Exception as e:  # noqa: BLE001
                return name, _err(e)

        results = dict(await asyncio.gather(*[one(n) for n in wanted]))
        out: dict[str, Any] = {}
        all_attrs: list[dict[str, Any]] = []
        for name, res in results.items():
            if isinstance(res, dict) and res.get("ok") is False:
                out[name] = res
                continue
            items = res.get("data", []) if isinstance(res, dict) else []
            keep = []
            for it in items:
                a = item_attrs(it)
                if all(v.lower() in blob(a).lower() for _, v in local_f):
                    keep.append({"quarantine": name, **a})
                    all_attrs.append(a)
            out[name] = {"total_count_api": (res.get("meta") or {}).get("totalCount") if isinstance(res, dict) else None, "messages": keep}
        return {"ok": True, "window": {"start": st, "end": en}, "quarantines": out, "iocs": merge_iocs([iocs_from_attrs(a) for a in all_attrs])}
    except Exception as e:  # noqa: BLE001
        return _err(e)


# 6 ------------------------------------------------------------------------ #
def parse_headers(raw: Any) -> list[tuple[str, str]]:
    """Convierte cualquier representación de cabeceras en una lista (nombre, valor)."""
    pairs: list[tuple[str, str]] = []
    if isinstance(raw, str):
        cur: list[str] = []
        for line in raw.splitlines():
            if line[:1] in (" ", "\t") and cur:
                cur[-1] += " " + line.strip()
            elif line.strip():
                cur.append(line.strip())
        for line in cur:
            if ":" in line:
                n, v = line.split(":", 1)
                pairs.append((n.strip(), v.strip()))
    elif isinstance(raw, list):
        for x in raw:
            if isinstance(x, str):
                pairs += parse_headers(x)
            elif isinstance(x, dict):
                n = x.get("name") or x.get("header") or x.get("key")
                v = x.get("value")
                if n is not None:
                    pairs.append((str(n), str(v)))
                else:
                    pairs += [(str(k), str(v)) for k, v in x.items()]
    elif isinstance(raw, dict):
        for k, v in raw.items():
            for vv in as_list(v):
                pairs.append((str(k), str(vv)))
    return pairs


@mcp.tool()
async def inspect_quarantined_message(
    mid: Annotated[str, Field(pattern=r"^\d+$", description="MID del mensaje en cuarentena")],
    quarantine: Annotated[Literal["spam", "policy", "auto"], Field(description="Cuarentena; 'auto' prueba ambas")] = "auto",
) -> dict[str, Any]:
    """Detalle y cabeceras SMTP completas de un mensaje en cuarentena (GET .../quarantine/messages/{mid}).

    Extrae Received, Authentication-Results, Return-Path, Reply-To, From y Message-ID.
    No libera, borra ni modifica el mensaje.
    """
    try:
        s = _settings()
        names = ["spam", "policy"] if quarantine == "auto" else [quarantine]
        raw, used, tried = None, None, []
        for n in names:
            qt = QUARANTINE_TYPES[n]
            for path, params in (
                (f"/sma/api/v2.0/quarantine/messages/{mid}", {"quarantineType": qt}),
                ("/sma/api/v2.0/quarantine/messages", {"quarantineType": qt, "mid": mid}),
            ):
                try:
                    raw = await sma_get(s, path, params)
                    used = n
                    break
                except ApiError as e:
                    tried.append(e.to_dict())
                    if e.status not in (404, 400):
                        raise
            if raw is not None:
                break
        if raw is None:
            return {"ok": False, "error": {"not_found": f"MID {mid} no encontrado en cuarentena.", "attempts": tried}}

        data = raw.get("data", raw) if isinstance(raw, dict) else raw
        hdr_raw = find_key(data, "messageheaders", "message_headers", "headers", "header", "rawheaders")
        pairs = parse_headers(hdr_raw)

        def first(name: str) -> str | None:
            return next((v for n, v in pairs if n.lower() == name.lower()), None)

        all_vals = lambda name: [v for n, v in pairs if n.lower() == name.lower()]  # noqa: E731
        text = "\n".join(f"{n}: {v}" for n, v in pairs)
        ioc = iocs_from_attrs(data if isinstance(data, dict) else {}, text)
        received = all_vals("Received")
        ioc["header_from"] = uniq(ioc["header_from"] + all_vals("From"))
        ioc["reply_to"] = uniq(ioc["reply_to"] + all_vals("Reply-To"))
        ioc["mail_from"] = uniq(ioc["mail_from"] + all_vals("Return-Path"))
        ioc["sender_ip"] = uniq(ioc["sender_ip"] + [ip for r in received[-1:] for ip in RE_IP.findall(r)])
        ioc["spf_dkim_dmarc"] = auth_results(first("Authentication-Results") or text)
        ioc["final_action"] = ioc["final_action"] or "QUARANTINED"
        ioc["verdicts"] = uniq(ioc["verdicts"] + ["QUARANTINED"])
        return {
            "ok": True,
            "mid": mid,
            "quarantine": used,
            "key_headers": {
                "Return-Path": first("Return-Path"),
                "Reply-To": first("Reply-To"),
                "From": first("From"),
                "To": first("To"),
                "Subject": first("Subject"),
                "Message-ID": first("Message-ID"),
                "Authentication-Results": all_vals("Authentication-Results"),
                "Received": received,
            },
            "all_headers": [{"name": n, "value": v} for n, v in pairs],
            "iocs": ioc,
            "details": data,
        }
    except Exception as e:  # noqa: BLE001
        return _err(e)


# 7 ------------------------------------------------------------------------ #
REPORT_ENDPOINTS = {
    "incoming_traffic_summary": "mail_incoming_traffic_summary",
    "top_malicious_senders_by_ip": "mail_incoming_ip_hostname_detail",
    "outbreak_filters_threats": "mail_vof_threat_summary",
    "virus_types": "mail_virus_type_detail",
    "amp_threat_names": "mail_amp_threatname_summary",
}


@mcp.tool()
async def get_threat_and_phishing_summary(
    hours_back: Annotated[int, Field(ge=1, le=24 * 90, description="Ventana en horas")] = 24,
    top: Annotated[int, Field(ge=1, le=100, description="Elementos por ranking")] = 10,
) -> dict[str, Any]:
    """Métricas consolidadas de amenazas desde GET /sma/api/v2.0/reporting/... en el SMA.

    Incluye resumen de tráfico entrante por categoría (spam, virus, amenazas, etc.), top
    remitentes por IP, Outbreak Filters, tipos de virus y amenazas AMP. Cada informe se
    consulta en paralelo; si uno falla (p. ej. 404 por ruta distinta) se reporta y los demás continúan.
    """
    try:
        s = _settings()
        st, en = window(None, None, hours_back)
        base = {"startDate": st, "endDate": en, "device_type": "esa", "top": top}

        async def one(label: str, ep: str):
            try:
                return label, {"ok": True, "endpoint": ep, "data": await sma_get(s, f"/sma/api/v2.0/reporting/{ep}", base)}
            except Exception as e:  # noqa: BLE001
                return label, {"endpoint": ep, **_err(e)}

        res = dict(await asyncio.gather(*[one(k, v) for k, v in REPORT_ENDPOINTS.items()]))
        full = blob({k: v.get("data") for k, v in res.items() if v.get("ok")})
        ioc = empty_iocs()
        ioc["sender_ip"] = uniq(RE_IP.findall(blob(res["top_malicious_senders_by_ip"].get("data", ""))))
        ioc["attachments_sha256"] = uniq(h.lower() for h in RE_SHA256.findall(full))
        return {"ok": True, "window": {"start": st, "end": en}, "reports": res, "iocs": ioc}
    except Exception as e:  # noqa: BLE001
        return _err(e)


if __name__ == "__main__":
    log.info("Iniciando cisco-email-mcp (solo lectura). Archivo de entorno: %s", _ENV_LOADED or "ninguno")
    mcp.run()
