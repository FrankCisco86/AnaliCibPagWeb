class SitioWeb:
    def __init__(self, url):
        self.url              = url

        # ── Criterios originales (5) ──────────────────────────────────────
        self.https_activo     = False   # 1. Usa HTTPS
        self.dominio_valido   = False   # 2. Dominio coincide con el cert.
        self.ca_confiable     = False   # 3. Certificadora reconocida
        self.vigente          = False   # 4. Certificado no expirado
        self.tls_seguro       = False   # 5. TLS 1.2 o superior

        # ── Criterios nuevos (5) ─────────────────────────────────────────
        self.redirige_https   = False   # 6. HTTP redirige a HTTPS
        self.hsts_activo      = False   # 7. Cabecera HSTS presente
        self.respuesta_rapida = False   # 8. Tiempo de respuesta < 5 seg
        self.cert_vigencia_ok = False   # 9. Certificado vence en +30 dias
        self.xframe_ok        = False   # 10. Cabecera X-Frame-Options presente

        # ── Datos informativos ────────────────────────────────────────────
        self.certificadora      = "N/A"
        self.version_tls        = "N/A"
        self.fecha_expiracion   = None
        self.dias_para_expirar  = None
        self.tiempo_respuesta   = None  # en segundos

    @property
    def certificado_valido(self):
        return all([
            self.https_activo,
            self.dominio_valido,
            self.ca_confiable,
            self.vigente,
            self.tls_seguro
        ])

    @property
    def resultado(self):
        if self.certificado_valido:
            return "VALIDO"
        elif self.https_activo:
            return "PARCIAL"
        else:
            return "RIESGO"
