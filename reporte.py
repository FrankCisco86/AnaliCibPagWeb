import csv
from datetime import datetime


def generar_reporte(sitios, archivo="resultados_https.csv"):
    """
    Imprime la tabla de resultados en consola y exporta el CSV.
    """

    # ---------- TABLA EN CONSOLA ----------
    separador = "-" * 95
    encabezado = (
        f"{'Sitio web':<28} {'HTTPS':<7} {'Dominio':<9} "
        f"{'CA':<9} {'Vigente':<9} {'TLS':<10} {'Resultado'}"
    )

    print("\n" + "=" * 95)
    print("  RESULTADOS DEL ANALISIS — PROTOCOLO HTTPS Y CERTIFICACION DIGITAL")
    print("=" * 95)
    print(encabezado)
    print(separador)

    for s in sitios:
        si_no = lambda v: "SI " if v else "NO "
        print(
            f"{s.url:<28} {si_no(s.https_activo):<7} {si_no(s.dominio_valido):<9}"
            f"{si_no(s.ca_confiable):<9} {si_no(s.vigente):<9} "
            f"{s.version_tls:<10} {s.resultado}"
        )

    print(separador)

    # ---------- ESTADISTICAS ----------
    total    = len(sitios)
    validos  = sum(1 for s in sitios if s.resultado == "VALIDO")
    parcial  = sum(1 for s in sitios if s.resultado == "PARCIAL")
    riesgo   = sum(1 for s in sitios if s.resultado == "RIESGO")

    print(f"\n  Total analizado : {total}")
    print(f"  Validos         : {validos}  ({validos*100//total if total else 0}%)")
    print(f"  Parciales       : {parcial}  ({parcial*100//total if total else 0}%)")
    print(f"  En riesgo       : {riesgo}  ({riesgo*100//total if total else 0}%)")

    # Certificadoras mas frecuentes
    cas = {}
    for s in sitios:
        if s.certificadora and s.certificadora != "N/A":
            # Extraer nombre corto de la cadena rfc4514
            for nombre in ["DigiCert", "Let's Encrypt", "Sectigo", "GlobalSign",
                           "Comodo", "GoDaddy", "Entrust", "IdenTrust",
                           "Amazon", "Microsoft", "Google Trust Services"]:
                if nombre in s.certificadora:
                    cas[nombre] = cas.get(nombre, 0) + 1
                    break

    if cas:
        top = sorted(cas.items(), key=lambda x: x[1], reverse=True)[:3]
        print(f"  CAs mas usadas  : {', '.join(f'{k} ({v})' for k, v in top)}")

    # TLS dominante
    versiones = [s.version_tls for s in sitios if s.version_tls != "N/A"]
    if versiones:
        dominante = max(set(versiones), key=versiones.count)
        print(f"  TLS dominante   : {dominante}")

    # ---------- EXPORTAR CSV ----------
    fecha_hoy = datetime.now().strftime("%Y-%m-%d %H:%M")
    with open(archivo, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        # Encabezado del CSV
        writer.writerow([
            "Sitio web", "HTTPS activo", "Dominio valido",
            "CA confiable", "Vigente", "Version TLS",
            "Certificadora", "Fecha expiracion", "Resultado"
        ])
        for s in sitios:
            writer.writerow([
                s.url,
                "SI" if s.https_activo   else "NO",
                "SI" if s.dominio_valido  else "NO",
                "SI" if s.ca_confiable   else "NO",
                "SI" if s.vigente        else "NO",
                s.version_tls,
                s.certificadora,
                s.fecha_expiracion.strftime("%Y-%m-%d") if s.fecha_expiracion else "N/A",
                s.resultado
            ])
        # Fila de resumen al final
        writer.writerow([])
        writer.writerow(["RESUMEN", "", "", "", "", "", "", "", ""])
        writer.writerow(["Fecha de analisis", fecha_hoy])
        writer.writerow(["Total sitios", total])
        writer.writerow(["Validos", validos])
        writer.writerow(["Parciales", parcial])
        writer.writerow(["En riesgo", riesgo])

    print(f"\n  Reporte exportado a: {archivo}")
    print("=" * 95 + "\n")
