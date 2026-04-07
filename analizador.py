"""
========================================================
 Analizador de Protocolo HTTPS y Certificacion Digital
 Proyecto: Ciberseguridad en Paginas Web
========================================================
Uso:
    python analizador.py

Requisitos:
    pip install cryptography

Salida:
    - Tabla de resultados en consola
    - Archivo resultados_https.csv en la misma carpeta
"""

from modelo    import SitioWeb
from conexion  import conectar_sitio
from evaluador import evaluar_certificado
from reporte   import generar_reporte


# -------------------------------------------------------
# Lista de 15 sitios web a analizar
# Puedes modificar esta lista con los sitios que necesites
# -------------------------------------------------------
SITIOS = [
    "google.com",
    "wikipedia.org",
    "github.com",
    "youtube.com",
    "facebook.com",
    "twitter.com",
    "amazon.com",
    "netflix.com",
    "microsoft.com",
    "apple.com",
    "linkedin.com",
    "instagram.com",
    "paypal.com",
    "reddit.com",
    "stackoverflow.com",
    "jkanime.net",
]


def main():
    print("=" * 95)
    print("  ANALIZADOR DE PROTOCOLO HTTPS Y CERTIFICACION DIGITAL")
    print("  Iniciando analisis de {} sitios web...".format(len(SITIOS)))
    print("=" * 95)

    resultados = []

    for i, dominio in enumerate(SITIOS, 1):
        print(f"  [{i:02d}/{len(SITIOS)}] Analizando: {dominio:<30}", end="", flush=True)

        # Etapa 2 y 6: Conexion + version TLS
        cert_der, version_tls = conectar_sitio(dominio)

        # Etapa 3, 4, 5: Evaluar los 5 criterios
        sitio = SitioWeb(dominio)
        sitio = evaluar_certificado(sitio, cert_der, version_tls)

        resultados.append(sitio)

        # Indicador rapido mientras corre
        icono = "OK     " if sitio.certificado_valido else ("PARCIAL" if sitio.https_activo else "RIESGO ")
        print(f"-> [{icono}]")

    # Etapa 7 y 8: Reporte completo + exportar CSV
    generar_reporte(resultados)


if __name__ == "__main__":
    main()
