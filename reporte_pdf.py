"""
========================================================
 Generador de Reporte PDF
 Archivo: reporte_pdf.py
========================================================
Genera un reporte profesional en PDF con:
  - Portada
  - Resumen ejecutivo
  - Descripcion de los 10 criterios
  - Ficha por cada sitio analizado
  - Conclusiones y recomendaciones

Requisitos:
    pip install reportlab
"""

from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, HRFlowable
)


# ─── PALETA DE COLORES ────────────────────────────────────────────────────────
NAVY    = colors.HexColor("#1B2A4A")
BLUE    = colors.HexColor("#2E6DB4")
GRAY    = colors.HexColor("#5A5A5A")
LIGHT   = colors.HexColor("#F4F7FC")
GREEN   = colors.HexColor("#1D7A55")
RED     = colors.HexColor("#991B1B")
AMBER   = colors.HexColor("#92400E")
SILVER  = colors.HexColor("#BBBBBB")
WHITE   = colors.white
BLACK   = colors.black


# ─── ESTILOS ──────────────────────────────────────────────────────────────────
def crear_estilos():
    base = getSampleStyleSheet()

    estilos = {
        "titulo_portada": ParagraphStyle("titulo_portada",
            fontName="Helvetica-Bold", fontSize=24,
            textColor=WHITE, alignment=TA_CENTER, spaceAfter=8),

        "subtitulo_portada": ParagraphStyle("subtitulo_portada",
            fontName="Helvetica", fontSize=13,
            textColor=SILVER, alignment=TA_CENTER, spaceAfter=6),

        "h1": ParagraphStyle("h1",
            fontName="Helvetica-Bold", fontSize=15,
            textColor=NAVY, spaceBefore=18, spaceAfter=8),

        "h2": ParagraphStyle("h2",
            fontName="Helvetica-Bold", fontSize=12,
            textColor=BLUE, spaceBefore=12, spaceAfter=6),

        "h3": ParagraphStyle("h3",
            fontName="Helvetica-Bold", fontSize=11,
            textColor=NAVY, spaceBefore=10, spaceAfter=4),

        "body": ParagraphStyle("body",
            fontName="Helvetica", fontSize=10,
            textColor=colors.HexColor("#333333"),
            alignment=TA_JUSTIFY, spaceAfter=6, leading=15),

        "body_center": ParagraphStyle("body_center",
            fontName="Helvetica", fontSize=10,
            textColor=colors.HexColor("#333333"),
            alignment=TA_CENTER, spaceAfter=4),

        "small": ParagraphStyle("small",
            fontName="Helvetica", fontSize=9,
            textColor=GRAY, spaceAfter=4),

        "bullet": ParagraphStyle("bullet",
            fontName="Helvetica", fontSize=10,
            textColor=colors.HexColor("#333333"),
            leftIndent=16, spaceAfter=4, leading=14),

        "tag_verde": ParagraphStyle("tag_verde",
            fontName="Helvetica-Bold", fontSize=9,
            textColor=GREEN, alignment=TA_CENTER),

        "tag_rojo": ParagraphStyle("tag_rojo",
            fontName="Helvetica-Bold", fontSize=9,
            textColor=RED, alignment=TA_CENTER),

        "tag_amber": ParagraphStyle("tag_amber",
            fontName="Helvetica-Bold", fontSize=9,
            textColor=AMBER, alignment=TA_CENTER),

        "footer": ParagraphStyle("footer",
            fontName="Helvetica", fontSize=8,
            textColor=GRAY, alignment=TA_CENTER),
    }
    return estilos


# ─── HELPERS ─────────────────────────────────────────────────────────────────
def si_no(v):
    return "SI" if v else "NO"

def color_resultado(r):
    return {"VALIDO": GREEN, "PARCIAL": AMBER, "RIESGO": RED}.get(r, BLACK)

def calcular_vulnerabilidad(s):
    puntos = 0
    if not s.https_activo:     puntos += 10
    if not s.dominio_valido:   puntos += 10
    if not s.ca_confiable:     puntos += 10
    if not s.vigente:          puntos += 10
    if not s.tls_seguro:       puntos += 10
    if not s.redirige_https:   puntos += 10
    if not s.hsts_activo:      puntos += 10
    if not s.respuesta_rapida: puntos += 10
    if not s.cert_vigencia_ok: puntos += 10
    if not s.xframe_ok:        puntos += 10
    if puntos == 0:    return puntos, "Sin riesgo"
    elif puntos <= 10: return puntos, "Muy bajo"
    elif puntos <= 20: return puntos, "Bajo"
    elif puntos <= 40: return puntos, "Moderado"
    elif puntos <= 60: return puntos, "Alto"
    elif puntos <= 80: return puntos, "Muy alto"
    else:              return puntos, "Critico"

def color_vuln(pct):
    if pct == 0:    return GREEN
    elif pct <= 20: return colors.HexColor("#5F5E5A")
    elif pct <= 40: return AMBER
    elif pct <= 60: return colors.HexColor("#B45309")
    else:           return RED

def sp(h=6):
    return Spacer(1, h)

def linea():
    return HRFlowable(width="100%", thickness=0.5,
                      color=colors.HexColor("#CCCCCC"), spaceAfter=8)


# ══════════════════════════════════════════════════════════════════════════════
#  FUNCION PRINCIPAL
# ══════════════════════════════════════════════════════════════════════════════
def generar_reporte_pdf(resultados, ruta_salida):
    """
    Genera el PDF completo y lo guarda en ruta_salida.
    """
    E = crear_estilos()
    fecha = datetime.now().strftime("%d/%m/%Y %H:%M")

    doc = SimpleDocTemplate(
        ruta_salida,
        pagesize=letter,
        leftMargin=0.8*inch, rightMargin=0.8*inch,
        topMargin=0.8*inch,  bottomMargin=0.8*inch,
        title="Reporte de Analisis HTTPS y SSL/TLS",
        author="Analizador HTTPS — Ciberseguridad en Paginas Web"
    )

    historia = []

    # ── PORTADA ───────────────────────────────────────────────────────────────
    historia += _portada(E, fecha, len(resultados))
    historia.append(PageBreak())

    # ── RESUMEN EJECUTIVO ─────────────────────────────────────────────────────
    historia += _resumen_ejecutivo(E, resultados, fecha)
    historia.append(PageBreak())

    # ── DESCRIPCION DE LOS 10 CRITERIOS ──────────────────────────────────────
    historia += _descripcion_criterios(E)
    historia.append(PageBreak())

    # ── FICHA POR SITIO ───────────────────────────────────────────────────────
    historia.append(Paragraph("3. Ficha de analisis por sitio web", E["h1"]))
    historia.append(linea())
    historia.append(sp(4))
    for i, sitio in enumerate(resultados):
        historia += _ficha_sitio(E, sitio, i + 1)
        if i < len(resultados) - 1:
            historia.append(sp(10))
            historia.append(linea())
            historia.append(sp(6))

    historia.append(PageBreak())

    # ── CONCLUSIONES ──────────────────────────────────────────────────────────
    historia += _conclusiones(E, resultados)

    doc.build(historia,
              onFirstPage=_pie_pagina,
              onLaterPages=_pie_pagina)

    return ruta_salida


# ─── PORTADA ──────────────────────────────────────────────────────────────────
def _portada(E, fecha, total):
    ancho_util = 6.4 * inch

    bloque_titulo = Table(
        [[Paragraph("REPORTE DE ANALISIS", E["titulo_portada"])],
         [Paragraph("Protocolo HTTPS y Certificacion SSL/TLS", E["titulo_portada"])],
         [sp(4)],
         [Paragraph("Ciberseguridad en Paginas Web", E["subtitulo_portada"])],
         [Paragraph("Evaluacion con 10 criterios de seguridad web", E["subtitulo_portada"])],
        ],
        colWidths=[ancho_util]
    )
    bloque_titulo.setStyle(TableStyle([
        ("BACKGROUND",  (0,0), (-1,-1), NAVY),
        ("ROUNDEDCORNERS", [8]),
        ("TOPPADDING",  (0,0), (-1,-1), 28),
        ("BOTTOMPADDING",(0,-1),(-1,-1), 28),
        ("LEFTPADDING", (0,0), (-1,-1), 20),
        ("RIGHTPADDING",(0,0), (-1,-1), 20),
    ]))

    datos_info = [
        ["Fecha de analisis:", fecha],
        ["Sitios analizados:", str(total)],
        ["Criterios evaluados:", "10 criterios de seguridad"],
        ["Herramienta:", "Analizador HTTPS — CustomTkinter + Python"],
    ]
    tabla_info = Table(datos_info, colWidths=[2*inch, 4.4*inch])
    tabla_info.setStyle(TableStyle([
        ("FONTNAME",    (0,0), (0,-1), "Helvetica-Bold"),
        ("FONTNAME",    (1,0), (1,-1), "Helvetica"),
        ("FONTSIZE",    (0,0), (-1,-1), 10),
        ("TEXTCOLOR",   (0,0), (0,-1), NAVY),
        ("TEXTCOLOR",   (1,0), (1,-1), GRAY),
        ("BOTTOMPADDING",(0,0),(-1,-1), 6),
        ("TOPPADDING",  (0,0),(-1,-1), 6),
        ("LINEBELOW",   (0,0),(-1,-2), 0.3, colors.HexColor("#DDDDDD")),
    ]))

    return [
        sp(60),
        bloque_titulo,
        sp(30),
        tabla_info,
        sp(20),
    ]


# ─── RESUMEN EJECUTIVO ────────────────────────────────────────────────────────
def _resumen_ejecutivo(E, resultados, fecha):
    total   = len(resultados)
    validos = sum(1 for s in resultados if s.resultado == "VALIDO")
    parcial = sum(1 for s in resultados if s.resultado == "PARCIAL")
    riesgo  = sum(1 for s in resultados if s.resultado == "RIESGO")
    pct_v   = round(validos * 100 / total) if total else 0

    vulns   = [calcular_vulnerabilidad(s)[0] for s in resultados]
    prom_v  = round(sum(vulns) / len(vulns)) if vulns else 0
    _, etq_prom = calcular_vulnerabilidad(type("S", (), {
        "https_activo": True, "dominio_valido": True, "ca_confiable": True,
        "vigente": True, "tls_seguro": True, "redirige_https": True,
        "hsts_activo": True, "respuesta_rapida": True,
        "cert_vigencia_ok": True, "xframe_ok": True,
    })())
    _, etq_prom = (prom_v, "Sin riesgo") if prom_v == 0 else \
                  (prom_v, "Muy bajo")   if prom_v <= 10 else \
                  (prom_v, "Bajo")       if prom_v <= 20 else \
                  (prom_v, "Moderado")   if prom_v <= 40 else \
                  (prom_v, "Alto")       if prom_v <= 60 else \
                  (prom_v, "Muy alto")   if prom_v <= 80 else \
                  (prom_v, "Critico")

    # Tarjetas de metricas
    tarjetas = Table([
        [
            Paragraph(str(total),   ParagraphStyle("m", fontName="Helvetica-Bold", fontSize=28, textColor=NAVY,  alignment=TA_CENTER)),
            Paragraph(str(validos), ParagraphStyle("m", fontName="Helvetica-Bold", fontSize=28, textColor=GREEN, alignment=TA_CENTER)),
            Paragraph(str(parcial), ParagraphStyle("m", fontName="Helvetica-Bold", fontSize=28, textColor=AMBER, alignment=TA_CENTER)),
            Paragraph(str(riesgo),  ParagraphStyle("m", fontName="Helvetica-Bold", fontSize=28, textColor=RED,   alignment=TA_CENTER)),
            Paragraph(f"{prom_v}%", ParagraphStyle("m", fontName="Helvetica-Bold", fontSize=28, textColor=color_vuln(prom_v), alignment=TA_CENTER)),
        ],
        [
            Paragraph("Analizados",         E["body_center"]),
            Paragraph("Validos",            E["body_center"]),
            Paragraph("Parciales",          E["body_center"]),
            Paragraph("En riesgo",          E["body_center"]),
            Paragraph("Vuln. promedio",     E["body_center"]),
        ],
    ], colWidths=[1.28*inch]*5)
    tarjetas.setStyle(TableStyle([
        ("BACKGROUND",   (0,0), (-1,-1), LIGHT),
        ("ROUNDEDCORNERS", [6]),
        ("TOPPADDING",   (0,0), (-1,-1), 12),
        ("BOTTOMPADDING",(0,-1),(-1,-1), 10),
        ("ALIGN",        (0,0), (-1,-1), "CENTER"),
        ("LINEAFTER",    (0,0), (-2,-1), 0.5, colors.HexColor("#DDDDDD")),
    ]))

    # Hallazgos mas relevantes
    sin_hsts    = sum(1 for s in resultados if not s.hsts_activo)
    sin_xframe  = sum(1 for s in resultados if not s.xframe_ok)
    sin_redir   = sum(1 for s in resultados if not s.redirige_https)
    prox_exp    = [s for s in resultados if s.dias_para_expirar is not None and s.dias_para_expirar < 30]

    parrafos = [
        Paragraph("1. Resumen ejecutivo", E["h1"]),
        linea(),
        sp(4),
        Paragraph(
            f"El presente reporte corresponde al analisis de seguridad web realizado el {fecha} "
            f"sobre una muestra de {total} sitios web. La evaluacion se baso en 10 criterios de "
            f"seguridad que abarcan aspectos de certificacion digital, configuracion del protocolo "
            f"HTTPS y cabeceras de seguridad HTTP.",
            E["body"]),
        sp(8),
        tarjetas,
        sp(14),
        Paragraph("1.1 Hallazgos principales", E["h2"]),
        Paragraph(
            f"Del total de {total} sitios analizados, {validos} ({pct_v}%) cumplen con los 5 criterios "
            f"originales de certificacion digital y son clasificados como VALIDOS. Sin embargo, al "
            f"considerar los 10 criterios completos, la vulnerabilidad promedio del conjunto es de "
            f"{prom_v}% ({etq_prom}), lo que indica areas de mejora en la configuracion de seguridad.",
            E["body"]),
        sp(6),
        Paragraph("Los hallazgos mas relevantes del analisis son:", E["body"]),
        sp(4),
        Paragraph(f"• {sin_hsts} de {total} sitios NO tienen la cabecera HSTS activa, lo que permite "
                  f"que un atacante pueda interceptar la primera conexion HTTP antes de la redireccion.",
                  E["bullet"]),
        Paragraph(f"• {sin_xframe} de {total} sitios NO tienen la cabecera X-Frame-Options, lo que "
                  f"los expone a ataques de Clickjacking.", E["bullet"]),
        Paragraph(f"• {sin_redir} de {total} sitios NO redirigen automaticamente de HTTP a HTTPS, "
                  f"permitiendo conexiones inseguras.", E["bullet"]),
    ]

    if prox_exp:
        nombres = ", ".join(s.url for s in prox_exp)
        parrafos.append(Paragraph(
            f"• {len(prox_exp)} sitio(s) tienen su certificado proximo a vencer (menos de 30 dias): {nombres}.",
            E["bullet"]))

    return parrafos


# ─── DESCRIPCION DE CRITERIOS ─────────────────────────────────────────────────
def _descripcion_criterios(E):
    criterios = [
        ("01", "HTTPS activo",
         "Verifica que el sitio web utilice el protocolo HTTPS en lugar de HTTP. "
         "Sin HTTPS, toda la informacion viaja en texto plano y puede ser interceptada.",
         "ssl / socket", "10%", "Original"),
        ("02", "Dominio valido",
         "Comprueba que el certificado digital corresponde exactamente al dominio del sitio. "
         "Un certificado de otro dominio indica una posible suplantacion.",
         "cryptography", "10%", "Original"),
        ("03", "CA confiable",
         "Verifica que el certificado fue emitido por una Autoridad Certificadora reconocida "
         "como DigiCert, Let's Encrypt, GlobalSign, entre otras.",
         "cryptography", "10%", "Original"),
        ("04", "Vigencia del certificado",
         "Confirma que el certificado no ha expirado. Un certificado vencido genera advertencias "
         "en el navegador y expone al usuario a riesgos.",
         "datetime", "10%", "Original"),
        ("05", "TLS 1.2 o superior",
         "Evalua que el servidor use TLS 1.2 o TLS 1.3. Las versiones anteriores (SSL, TLS 1.0, 1.1) "
         "tienen vulnerabilidades conocidas y estan obsoletas.",
         "ssl", "10%", "Original"),
        ("06", "Redireccion HTTP a HTTPS",
         "Verifica que al acceder por HTTP el servidor redirige automaticamente a HTTPS. "
         "Sin esta redireccion un usuario podria quedarse en la version insegura.",
         "urllib", "10%", "Nuevo"),
        ("07", "Cabecera HSTS",
         "Detecta si el servidor envia el encabezado Strict-Transport-Security, que indica al "
         "navegador que siempre use HTTPS, incluso si el usuario escribe HTTP manualmente.",
         "urllib", "10%", "Nuevo"),
        ("08", "Tiempo de respuesta",
         "Mide si el servidor responde en menos de 5 segundos. Un tiempo mayor puede indicar "
         "infraestructura debil, sobrecarga o configuracion deficiente.",
         "socket / time", "10%", "Nuevo"),
        ("09", "Vigencia mayor a 30 dias",
         "Verifica que el certificado no venza en los proximos 30 dias. Un certificado proximo "
         "a expirar es un riesgo inminente si no se renueva a tiempo.",
         "datetime", "10%", "Nuevo"),
        ("10", "Cabecera X-Frame-Options",
         "Detecta si el servidor incluye la cabecera X-Frame-Options, que protege contra ataques "
         "de Clickjacking donde se carga el sitio dentro de un iframe malicioso.",
         "urllib", "10%", "Nuevo"),
    ]

    filas_tabla = [[
        Paragraph("No.", ParagraphStyle("th", fontName="Helvetica-Bold", fontSize=9, textColor=WHITE, alignment=TA_CENTER)),
        Paragraph("Criterio", ParagraphStyle("th", fontName="Helvetica-Bold", fontSize=9, textColor=WHITE)),
        Paragraph("Descripcion", ParagraphStyle("th", fontName="Helvetica-Bold", fontSize=9, textColor=WHITE)),
        Paragraph("Libreria", ParagraphStyle("th", fontName="Helvetica-Bold", fontSize=9, textColor=WHITE, alignment=TA_CENTER)),
        Paragraph("Peso", ParagraphStyle("th", fontName="Helvetica-Bold", fontSize=9, textColor=WHITE, alignment=TA_CENTER)),
        Paragraph("Tipo", ParagraphStyle("th", fontName="Helvetica-Bold", fontSize=9, textColor=WHITE, alignment=TA_CENTER)),
    ]]

    for num, nombre, desc, lib, peso, tipo in criterios:
        col_tipo = GREEN if tipo == "Original" else BLUE
        filas_tabla.append([
            Paragraph(num,    ParagraphStyle("td", fontName="Helvetica-Bold", fontSize=9, textColor=NAVY, alignment=TA_CENTER)),
            Paragraph(nombre, ParagraphStyle("td", fontName="Helvetica-Bold", fontSize=9, textColor=NAVY)),
            Paragraph(desc,   ParagraphStyle("td", fontName="Helvetica", fontSize=8, textColor=GRAY, leading=12)),
            Paragraph(lib,    ParagraphStyle("td", fontName="Helvetica", fontSize=8, textColor=GRAY, alignment=TA_CENTER)),
            Paragraph(peso,   ParagraphStyle("td", fontName="Helvetica-Bold", fontSize=9, textColor=NAVY, alignment=TA_CENTER)),
            Paragraph(tipo,   ParagraphStyle("td", fontName="Helvetica-Bold", fontSize=9, textColor=col_tipo, alignment=TA_CENTER)),
        ])

    tabla = Table(filas_tabla,
                  colWidths=[0.35*inch, 1.2*inch, 2.9*inch, 0.85*inch, 0.45*inch, 0.55*inch])
    tabla.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),  (-1,0),  NAVY),
        ("BACKGROUND",   (0,1),  (-1,1),  LIGHT),
        ("ROWBACKGROUNDS",(0,1), (-1,-1), [LIGHT, WHITE]),
        ("GRID",         (0,0),  (-1,-1), 0.3, colors.HexColor("#DDDDDD")),
        ("VALIGN",       (0,0),  (-1,-1), "TOP"),
        ("TOPPADDING",   (0,0),  (-1,-1), 6),
        ("BOTTOMPADDING",(0,0),  (-1,-1), 6),
        ("LEFTPADDING",  (0,0),  (-1,-1), 6),
        ("RIGHTPADDING", (0,0),  (-1,-1), 6),
    ]))

    return [
        Paragraph("2. Descripcion de los 10 criterios de evaluacion", E["h1"]),
        linea(),
        sp(4),
        Paragraph(
            "La metodologia de evaluacion utiliza 10 criterios de seguridad web, cada uno con un peso "
            "del 10% sobre el total de vulnerabilidad. Los primeros 5 son los criterios originales de "
            "certificacion digital; los ultimos 5 son criterios adicionales de configuracion de seguridad.",
            E["body"]),
        sp(10),
        tabla,
        sp(8),
        Paragraph(
            "Un sitio con 0% de vulnerabilidad cumple los 10 criterios. Cada criterio que no se cumple "
            "suma 10 puntos porcentuales al nivel de vulnerabilidad.",
            E["small"]),
    ]


# ─── FICHA POR SITIO ──────────────────────────────────────────────────────────
def _ficha_sitio(E, s, num):
    pct_v, etq_v = calcular_vulnerabilidad(s)
    col_v        = color_vuln(pct_v)
    col_res      = color_resultado(s.resultado)

    # Nombre corto de CA
    ca_corta = "N/A"
    for n_ca in ["DigiCert", "Let's Encrypt", "Sectigo", "GlobalSign",
                 "Comodo", "GoDaddy", "Entrust", "Amazon", "Google Trust"]:
        if s.certificadora and n_ca in s.certificadora:
            ca_corta = n_ca
            break

    def celda_si_no(v):
        txt  = "SI" if v else "NO"
        col  = GREEN if v else RED
        return Paragraph(txt, ParagraphStyle("sn", fontName="Helvetica-Bold",
                                              fontSize=9, textColor=col, alignment=TA_CENTER))

    # Encabezado de la ficha
    enc = Table([[
        Paragraph(f"{num:02d}. {s.url}", ParagraphStyle("fe",
            fontName="Helvetica-Bold", fontSize=13, textColor=WHITE)),
        Paragraph(s.resultado, ParagraphStyle("fr",
            fontName="Helvetica-Bold", fontSize=11, textColor=col_res, alignment=TA_CENTER)),
        Paragraph(f"{pct_v}% — {etq_v}", ParagraphStyle("fv",
            fontName="Helvetica-Bold", fontSize=11, textColor=col_v, alignment=TA_CENTER)),
    ]], colWidths=[3.5*inch, 1.4*inch, 1.4*inch])
    enc.setStyle(TableStyle([
        ("BACKGROUND",   (0,0), (0,0), NAVY),
        ("BACKGROUND",   (1,0), (1,0), colors.HexColor("#F0F4FA")),
        ("BACKGROUND",   (2,0), (2,0), colors.HexColor("#F9F9F9")),
        ("TOPPADDING",   (0,0), (-1,-1), 10),
        ("BOTTOMPADDING",(0,0), (-1,-1), 10),
        ("LEFTPADDING",  (0,0), (-1,-1), 10),
        ("RIGHTPADDING", (0,0), (-1,-1), 10),
        ("BOX",          (0,0), (-1,-1), 0.5, colors.HexColor("#CCCCCC")),
    ]))

    # Tabla de criterios
    criterios_data = [
        [Paragraph("Criterio", ParagraphStyle("th2", fontName="Helvetica-Bold", fontSize=9, textColor=WHITE)),
         Paragraph("Resultado", ParagraphStyle("th2", fontName="Helvetica-Bold", fontSize=9, textColor=WHITE, alignment=TA_CENTER)),
         Paragraph("Criterio", ParagraphStyle("th2", fontName="Helvetica-Bold", fontSize=9, textColor=WHITE)),
         Paragraph("Resultado", ParagraphStyle("th2", fontName="Helvetica-Bold", fontSize=9, textColor=WHITE, alignment=TA_CENTER))],
        [Paragraph("1. HTTPS activo",         ParagraphStyle("tc", fontName="Helvetica", fontSize=9)), celda_si_no(s.https_activo),
         Paragraph("6. Redireccion HTTPS",     ParagraphStyle("tc", fontName="Helvetica", fontSize=9)), celda_si_no(s.redirige_https)],
        [Paragraph("2. Dominio valido",        ParagraphStyle("tc", fontName="Helvetica", fontSize=9)), celda_si_no(s.dominio_valido),
         Paragraph("7. Cabecera HSTS",         ParagraphStyle("tc", fontName="Helvetica", fontSize=9)), celda_si_no(s.hsts_activo)],
        [Paragraph("3. CA confiable",          ParagraphStyle("tc", fontName="Helvetica", fontSize=9)), celda_si_no(s.ca_confiable),
         Paragraph("8. Respuesta rapida",      ParagraphStyle("tc", fontName="Helvetica", fontSize=9)), celda_si_no(s.respuesta_rapida)],
        [Paragraph("4. Vigencia del cert.",    ParagraphStyle("tc", fontName="Helvetica", fontSize=9)), celda_si_no(s.vigente),
         Paragraph("9. Expira en +30 dias",    ParagraphStyle("tc", fontName="Helvetica", fontSize=9)), celda_si_no(s.cert_vigencia_ok)],
        [Paragraph("5. TLS 1.2 o superior",   ParagraphStyle("tc", fontName="Helvetica", fontSize=9)), celda_si_no(s.tls_seguro),
         Paragraph("10. X-Frame-Options",      ParagraphStyle("tc", fontName="Helvetica", fontSize=9)), celda_si_no(s.xframe_ok)],
    ]

    tabla_crit = Table(criterios_data, colWidths=[1.9*inch, 0.8*inch, 1.9*inch, 0.8*inch])
    tabla_crit.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,0), NAVY),
        ("ROWBACKGROUNDS",(0,1), (-1,-1), [LIGHT, WHITE]),
        ("GRID",          (0,0), (-1,-1), 0.3, colors.HexColor("#DDDDDD")),
        ("TOPPADDING",    (0,0), (-1,-1), 5),
        ("BOTTOMPADDING", (0,0), (-1,-1), 5),
        ("LEFTPADDING",   (0,0), (-1,-1), 8),
        ("RIGHTPADDING",  (0,0), (-1,-1), 8),
        ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
    ]))

    # Informacion tecnica
    dias_txt = f"{s.dias_para_expirar} dias" if s.dias_para_expirar is not None else "N/A"
    resp_txt = f"{s.tiempo_respuesta}s" if s.tiempo_respuesta else "N/A"
    exp_txt  = s.fecha_expiracion.strftime("%Y-%m-%d") if s.fecha_expiracion else "N/A"

    info_data = [
        [Paragraph("Version TLS:",        ParagraphStyle("li", fontName="Helvetica-Bold", fontSize=9, textColor=NAVY)),
         Paragraph(s.version_tls,         ParagraphStyle("lv", fontName="Helvetica", fontSize=9, textColor=GRAY)),
         Paragraph("Certificadora:",       ParagraphStyle("li", fontName="Helvetica-Bold", fontSize=9, textColor=NAVY)),
         Paragraph(ca_corta,              ParagraphStyle("lv", fontName="Helvetica", fontSize=9, textColor=GRAY))],
        [Paragraph("Fecha expiracion:",   ParagraphStyle("li", fontName="Helvetica-Bold", fontSize=9, textColor=NAVY)),
         Paragraph(exp_txt,               ParagraphStyle("lv", fontName="Helvetica", fontSize=9, textColor=GRAY)),
         Paragraph("Dias para expirar:",  ParagraphStyle("li", fontName="Helvetica-Bold", fontSize=9, textColor=NAVY)),
         Paragraph(dias_txt,              ParagraphStyle("lv", fontName="Helvetica", fontSize=9, textColor=GRAY))],
        [Paragraph("Tiempo respuesta:",   ParagraphStyle("li", fontName="Helvetica-Bold", fontSize=9, textColor=NAVY)),
         Paragraph(resp_txt,              ParagraphStyle("lv", fontName="Helvetica", fontSize=9, textColor=GRAY)),
         Paragraph("Vulnerabilidad:",     ParagraphStyle("li", fontName="Helvetica-Bold", fontSize=9, textColor=NAVY)),
         Paragraph(f"{pct_v}% — {etq_v}",ParagraphStyle("lv", fontName="Helvetica-Bold", fontSize=9, textColor=col_v))],
    ]

    tabla_info = Table(info_data, colWidths=[1.3*inch, 1.4*inch, 1.3*inch, 1.4*inch])
    tabla_info.setStyle(TableStyle([
        ("TOPPADDING",   (0,0), (-1,-1), 5),
        ("BOTTOMPADDING",(0,0), (-1,-1), 5),
        ("LEFTPADDING",  (0,0), (-1,-1), 8),
        ("RIGHTPADDING", (0,0), (-1,-1), 8),
        ("LINEBELOW",    (0,0), (-1,-2), 0.3, colors.HexColor("#EEEEEE")),
        ("BACKGROUND",   (0,0), (-1,-1), colors.HexColor("#FAFAFA")),
        ("BOX",          (0,0), (-1,-1), 0.5, colors.HexColor("#CCCCCC")),
    ]))

    return [enc, sp(4), tabla_crit, sp(4), tabla_info]


# ─── CONCLUSIONES ─────────────────────────────────────────────────────────────
def _conclusiones(E, resultados):
    total   = len(resultados)
    validos = sum(1 for s in resultados if s.resultado == "VALIDO")
    pct_v   = round(validos * 100 / total) if total else 0
    sin_hsts   = sum(1 for s in resultados if not s.hsts_activo)
    sin_xframe = sum(1 for s in resultados if not s.xframe_ok)
    sin_redir  = sum(1 for s in resultados if not s.redirige_https)
    prox_exp   = [s for s in resultados if s.dias_para_expirar is not None and s.dias_para_expirar < 30]

    recs = [
        ("Implementar HTTPS en todos los sistemas",
         "Todo sitio web que maneje datos de usuarios debe usar HTTPS con un certificado valido "
         "emitido por una CA reconocida como Let's Encrypt (gratuito) o DigiCert."),
        ("Activar la redireccion HTTP a HTTPS",
         "Configurar el servidor para redirigir automaticamente todas las peticiones HTTP a HTTPS "
         "mediante un codigo de respuesta 301, evitando conexiones inseguras."),
        ("Implementar la cabecera HSTS",
         "Agregar el encabezado Strict-Transport-Security al servidor con un max-age de al menos "
         "31536000 segundos (1 anio) para forzar el uso de HTTPS en el navegador."),
        ("Activar X-Frame-Options",
         "Configurar la cabecera X-Frame-Options con el valor DENY o SAMEORIGIN para proteger "
         "el sitio contra ataques de Clickjacking."),
        ("Monitorear la vigencia del certificado",
         "Establecer alertas automaticas cuando el certificado este proximo a expirar (menos de "
         "30 dias). Herramientas como Certbot renuevan certificados Let's Encrypt automaticamente."),
        ("Actualizar a TLS 1.3",
         "Configurar el servidor para usar TLS 1.3 como version preferente y deshabilitar "
         "versiones anteriores (SSL, TLS 1.0, TLS 1.1) que tienen vulnerabilidades conocidas."),
    ]

    elementos = [
        Paragraph("4. Conclusiones y recomendaciones", E["h1"]),
        linea(),
        sp(4),
        Paragraph("4.1 Conclusiones del analisis", E["h2"]),
        Paragraph(
            f"El analisis realizado sobre {total} sitios web con 10 criterios de seguridad permite "
            f"concluir que el {pct_v}% de los sitios evaluados cumple con los criterios basicos de "
            f"certificacion digital. Sin embargo, al considerar criterios avanzados de configuracion "
            f"de seguridad, se identificaron areas de mejora significativas en la mayoria de los sitios.",
            E["body"]),
        sp(6),
        Paragraph(
            f"Los principales hallazgos muestran que {sin_hsts} sitios carecen de la cabecera HSTS, "
            f"{sin_xframe} no tienen X-Frame-Options activo y {sin_redir} no realizan la redireccion "
            f"automatica de HTTP a HTTPS. Estas deficiencias, aunque los sitios tengan HTTPS activo, "
            f"representan vectores de ataque que pueden ser explotados por actores maliciosos.",
            E["body"]),
        sp(6),
    ]

    if prox_exp:
        nombres = ", ".join(s.url for s in prox_exp)
        elementos.append(Paragraph(
            f"Adicionalmente, {len(prox_exp)} sitio(s) tienen su certificado proximo a vencer en "
            f"menos de 30 dias ({nombres}), lo que representa un riesgo inminente que requiere "
            f"atencion inmediata.",
            E["body"]))
        elementos.append(sp(6))

    elementos.append(Paragraph("4.2 Recomendaciones para microempresas", E["h2"]))
    elementos.append(Paragraph(
        "Con base en los resultados del analisis, se establecen las siguientes recomendaciones "
        "ordenadas por prioridad para mejorar la seguridad web:",
        E["body"]))
    elementos.append(sp(6))

    for i, (titulo, desc) in enumerate(recs, 1):
        elementos.append(Paragraph(
            f"<b>{i}. {titulo}</b>",
            ParagraphStyle("rec_t", fontName="Helvetica-Bold", fontSize=10,
                           textColor=NAVY, spaceBefore=8, spaceAfter=3)))
        elementos.append(Paragraph(desc, E["body"]))

    elementos += [
        sp(14),
        HRFlowable(width="100%", thickness=1, color=NAVY),
        sp(6),
        Paragraph(
            f"Reporte generado el {datetime.now().strftime('%d/%m/%Y a las %H:%M')} "
            f"por el Analizador HTTPS — Ciberseguridad en Paginas Web.",
            E["footer"]),
    ]

    return elementos


# ─── PIE DE PAGINA ────────────────────────────────────────────────────────────
def _pie_pagina(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(GRAY)
    canvas.drawString(0.8*inch, 0.4*inch,
                      "Analizador HTTPS — Ciberseguridad en Paginas Web")
    canvas.drawRightString(letter[0] - 0.8*inch, 0.4*inch,
                           f"Pagina {doc.page}")
    canvas.setStrokeColor(colors.HexColor("#CCCCCC"))
    canvas.line(0.8*inch, 0.55*inch, letter[0] - 0.8*inch, 0.55*inch)
    canvas.restoreState()
