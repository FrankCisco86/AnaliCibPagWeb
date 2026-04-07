import time
import socket
import urllib.request
import urllib.error
from datetime import datetime, timezone, timedelta

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    CRYPTOGRAPHY_OK = True
except ImportError:
    CRYPTOGRAPHY_OK = False


# ─── Autoridades certificadoras reconocidas ───────────────────────────────────
CAS_CONFIABLES = [
    "DigiCert", "Let's Encrypt", "Sectigo", "GlobalSign",
    "Comodo", "GoDaddy", "Entrust", "IdenTrust", "Certum",
    "Amazon", "Microsoft", "Google Trust Services"
]

TLS_SEGURAS = ("TLSv1.2", "TLSv1.3")


# ══════════════════════════════════════════════════════════════════════════════
#  EVALUACION PRINCIPAL
# ══════════════════════════════════════════════════════════════════════════════
def evaluar_certificado(sitio, cert_der, version_tls):
    """
    Evalua los 10 criterios de seguridad sobre el sitio.
    Modifica y devuelve el objeto SitioWeb con los resultados.
    """

    # ── Criterio 1: HTTPS activo ─────────────────────────────────────────────
    sitio.https_activo = cert_der is not None
    if not sitio.https_activo:
        # Sin HTTPS no tiene sentido evaluar certificado
        # Pero si evaluamos los criterios de cabeceras HTTP
        _evaluar_cabeceras(sitio)
        _evaluar_redireccion(sitio)
        return sitio

    # ── Criterio 5: Version TLS ──────────────────────────────────────────────
    sitio.version_tls = version_tls if version_tls else "N/A"
    sitio.tls_seguro  = version_tls in TLS_SEGURAS

    # ── Analisis del certificado X.509 ───────────────────────────────────────
    if CRYPTOGRAPHY_OK:
        try:
            cert = x509.load_der_x509_certificate(cert_der, default_backend())

            # Criterio 2: Dominio valido
            try:
                san = cert.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName)
                dominios_cert = san.value.get_values_for_type(x509.DNSName)
                wildcard = "*." + ".".join(sitio.url.split(".")[1:])
                sitio.dominio_valido = (
                    sitio.url in dominios_cert or wildcard in dominios_cert
                )
            except x509.ExtensionNotFound:
                try:
                    cn = cert.subject.get_attributes_for_oid(
                        x509.NameOID.COMMON_NAME)
                    sitio.dominio_valido = any(
                        sitio.url in c.value for c in cn)
                except Exception:
                    sitio.dominio_valido = False

            # Criterio 3: Certificadora confiable
            try:
                emisor = cert.issuer.rfc4514_string()
                sitio.certificadora = emisor
                sitio.ca_confiable  = any(ca in emisor for ca in CAS_CONFIABLES)
            except Exception:
                sitio.certificadora = "Desconocida"
                sitio.ca_confiable  = False

            # Criterio 4 y 9: Vigencia y dias para expirar
            try:
                ahora = datetime.now(timezone.utc)
                sitio.fecha_expiracion = cert.not_valid_after_utc
                sitio.vigente = ahora < cert.not_valid_after_utc
                dias = (cert.not_valid_after_utc - ahora).days
                sitio.dias_para_expirar = dias
                # Criterio 9: vence en mas de 30 dias
                sitio.cert_vigencia_ok = dias > 30
            except Exception:
                sitio.vigente          = False
                sitio.cert_vigencia_ok = False

        except Exception as e:
            print(f"  [ERROR] Certificado de {sitio.url}: {e}")
    else:
        print("  [AVISO] Instala 'cryptography' para analisis completo.")

    # ── Criterios 6, 7, 8, 10: Cabeceras HTTP ────────────────────────────────
    _evaluar_redireccion(sitio)
    _evaluar_cabeceras(sitio)

    return sitio


# ── Criterio 6: Redireccion HTTP → HTTPS ─────────────────────────────────────
def _evaluar_redireccion(sitio):
    try:
        url_http = f"http://{sitio.url}"
        req = urllib.request.Request(url_http, headers={"User-Agent": "Mozilla/5.0"})
        resp = urllib.request.urlopen(req, timeout=6)
        # Si llego aqui sin redirigir a HTTPS, no redirige
        sitio.redirige_https = resp.url.startswith("https://")
    except urllib.error.URLError:
        sitio.redirige_https = False
    except Exception:
        sitio.redirige_https = False


# ── Criterios 7, 8 y 10: Cabeceras de seguridad + tiempo de respuesta ────────
def _evaluar_cabeceras(sitio):
    try:
        url_https = f"https://{sitio.url}"
        req = urllib.request.Request(url_https, headers={"User-Agent": "Mozilla/5.0"})
        t_inicio = time.time()
        resp = urllib.request.urlopen(req, timeout=8)
        t_respuesta = time.time() - t_inicio

        headers = {k.lower(): v for k, v in resp.headers.items()}

        # Criterio 7: HSTS
        sitio.hsts_activo = "strict-transport-security" in headers

        # Criterio 8: Tiempo de respuesta < 5 segundos
        sitio.tiempo_respuesta  = round(t_respuesta, 2)
        sitio.respuesta_rapida  = t_respuesta < 5.0

        # Criterio 10: X-Frame-Options
        sitio.xframe_ok = "x-frame-options" in headers

    except Exception:
        sitio.hsts_activo      = False
        sitio.respuesta_rapida = False
        sitio.xframe_ok        = False
        sitio.tiempo_respuesta = None
