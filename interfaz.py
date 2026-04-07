"""
========================================================
 Interfaz Grafica — Analizador HTTPS y SSL/TLS
 Archivo: interfaz.py
 Libreria: CustomTkinter
========================================================
Requisitos:
    pip install customtkinter
    pip install cryptography
    pip install reportlab

Uso:
    python interfaz.py
"""

import threading
import csv
import os
from datetime import datetime

import customtkinter as ctk
from tkinter import filedialog, messagebox

from modelo      import SitioWeb
from conexion    import conectar_sitio
from evaluador   import evaluar_certificado
from reporte_pdf import generar_reporte_pdf


# ─── CONFIGURACION VISUAL ────────────────────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

COLORES = {
    "valido":  "#a6e3a1",
    "parcial": "#fab387",
    "riesgo":  "#f38ba8",
}


# ─── CALCULO DE VULNERABILIDAD (10 criterios) ────────────────────────────────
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

    if puntos == 0:      return 0,      "Sin riesgo", "#a6e3a1"
    elif puntos <= 10:   return puntos, "Muy bajo",   "#cdd6f4"
    elif puntos <= 20:   return puntos, "Bajo",       "#cdd6f4"
    elif puntos <= 40:   return puntos, "Moderado",   "#fab387"
    elif puntos <= 60:   return puntos, "Alto",       "#f9a825"
    elif puntos <= 80:   return puntos, "Muy alto",   "#f38ba8"
    else:                return puntos, "Critico",    "#ff6b6b"


# ══════════════════════════════════════════════════════════════════════════════
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Analizador HTTPS — Ciberseguridad en Paginas Web")
        self.geometry("1500x800")
        self.minsize(1200, 650)
        self.resizable(True, True)
        self.resultados  = []
        self.analizando  = False
        self.lista_urls  = []       # URLs ingresadas por el usuario
        self._construir_ui()

    # ── UI ───────────────────────────────────────────────────────────────────
    def _construir_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        # ── ENCABEZADO ───────────────────────────────────────────────────────
        hdr = ctk.CTkFrame(self, fg_color=("#1B2A4A", "#181825"), corner_radius=0)
        hdr.grid(row=0, column=0, sticky="ew")
        ctk.CTkLabel(hdr,
            text="Analizador de Protocolo HTTPS y Certificacion SSL/TLS",
            font=ctk.CTkFont(size=16, weight="bold"), text_color="#cdd6f4"
        ).grid(row=0, column=0, padx=20, pady=(12, 2), sticky="w")
        ctk.CTkLabel(hdr,
            text="Ciberseguridad en Paginas Web · 2026",
            font=ctk.CTkFont(size=11), text_color="#6c7086"
        ).grid(row=1, column=0, padx=20, pady=(0, 10), sticky="w")

        # ── PANEL DE URLS ─────────────────────────────────────────────────────
        url_frame = ctk.CTkFrame(self, corner_radius=8)
        url_frame.grid(row=1, column=0, sticky="ew", padx=14, pady=(12, 6))
        url_frame.grid_columnconfigure(1, weight=1)

        # Etiqueta
        ctk.CTkLabel(url_frame,
            text="Sitios a analizar:",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#cdd6f4"
        ).grid(row=0, column=0, padx=(14, 8), pady=(12, 4), sticky="w")

        # Contador de URLs
        self.lbl_contador = ctk.CTkLabel(url_frame,
            text="0 sitios en la lista",
            font=ctk.CTkFont(size=11),
            text_color="#6c7086"
        )
        self.lbl_contador.grid(row=0, column=1, padx=8, pady=(12, 4), sticky="w")

        # Campo de entrada + botones
        entrada_frame = ctk.CTkFrame(url_frame, fg_color="transparent")
        entrada_frame.grid(row=1, column=0, columnspan=3, sticky="ew",
                           padx=14, pady=(0, 8))
        entrada_frame.grid_columnconfigure(0, weight=1)

        self.entry_url = ctk.CTkEntry(
            entrada_frame,
            placeholder_text="Escribe el dominio  ej: google.com  o  https://google.com",
            height=36,
            font=ctk.CTkFont(size=12)
        )
        self.entry_url.grid(row=0, column=0, padx=(0, 8), sticky="ew")
        # Agregar con Enter
        self.entry_url.bind("<Return>", lambda e: self._agregar_url())

        self.btn_agregar = ctk.CTkButton(
            entrada_frame,
            text="+ Agregar",
            width=110, height=36,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color=("#185FA5", "#0C447C"),
            hover_color=("#0C447C", "#042C53"),
            command=self._agregar_url
        )
        self.btn_agregar.grid(row=0, column=1, padx=(0, 8))

        self.btn_limpiar_lista = ctk.CTkButton(
            entrada_frame,
            text="Limpiar lista",
            width=120, height=36,
            font=ctk.CTkFont(size=12),
            fg_color=("#5F5E5A", "#444441"),
            hover_color=("#444441", "#2C2C2A"),
            command=self._limpiar_lista_urls
        )
        self.btn_limpiar_lista.grid(row=0, column=2)

        # Lista de URLs agregadas (scrollable)
        self.frame_lista = ctk.CTkScrollableFrame(
            url_frame,
            height=110,
            fg_color=("gray90", "#1e1e2e"),
            corner_radius=6
        )
        self.frame_lista.grid(row=2, column=0, columnspan=3,
                              sticky="ew", padx=14, pady=(0, 12))
        self.frame_lista.grid_columnconfigure(0, weight=1)

        # Mensaje inicial
        self.lbl_vacia = ctk.CTkLabel(
            self.frame_lista,
            text="No hay sitios en la lista. Agrega una URL arriba para comenzar.",
            font=ctk.CTkFont(size=11),
            text_color="#6c7086"
        )
        self.lbl_vacia.grid(row=0, column=0, pady=20)

        # ── CONTROLES ────────────────────────────────────────────────────────
        ctrl = ctk.CTkFrame(self, corner_radius=8)
        ctrl.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 6))
        ctrl.grid_columnconfigure(3, weight=1)

        self.btn_iniciar = ctk.CTkButton(
            ctrl, text="Iniciar analisis", width=160, height=36,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._iniciar_analisis)
        self.btn_iniciar.grid(row=0, column=0, padx=(14, 8), pady=12)

        self.btn_exportar = ctk.CTkButton(
            ctrl, text="Exportar CSV", width=140, height=36,
            font=ctk.CTkFont(size=13),
            fg_color=("#3B6D11", "#27500A"),
            hover_color=("#2C5F2D", "#1D3A0D"),
            state="disabled", command=self._exportar_csv)
        self.btn_exportar.grid(row=0, column=1, padx=(0, 8), pady=12)

        self.btn_reporte = ctk.CTkButton(
            ctrl, text="Exportar reporte", width=160, height=36,
            font=ctk.CTkFont(size=13),
            fg_color=("#712B13", "#4A1B0C"),
            hover_color=("#993C1D", "#712B13"),
            state="disabled", command=self._exportar_reporte)
        self.btn_reporte.grid(row=0, column=2, padx=(0, 14), pady=12)

        # Barra de progreso
        prog_frame = ctk.CTkFrame(ctrl, fg_color="transparent")
        prog_frame.grid(row=0, column=3, padx=(0, 14), pady=12, sticky="ew")
        prog_frame.grid_columnconfigure(0, weight=1)

        self.lbl_progreso = ctk.CTkLabel(
            prog_frame,
            text="Agrega sitios a la lista y presiona Iniciar analisis.",
            font=ctk.CTkFont(size=11), text_color="#a6adc8")
        self.lbl_progreso.grid(row=0, column=0, sticky="w", pady=(0, 4))

        self.barra = ctk.CTkProgressBar(prog_frame, height=10, corner_radius=6)
        self.barra.set(0)
        self.barra.grid(row=1, column=0, sticky="ew")

        self.lbl_pct = ctk.CTkLabel(
            prog_frame, text="0%", width=38,
            font=ctk.CTkFont(size=11, weight="bold"), text_color="#89b4fa")
        self.lbl_pct.grid(row=1, column=1, padx=(8, 0))

        # ── METRICAS ──────────────────────────────────────────────────────────
        met = ctk.CTkFrame(self, fg_color="transparent")
        met.grid(row=3, column=0, sticky="nsew", padx=14, pady=(0, 6))
        met.grid_columnconfigure((0, 1, 2, 3), weight=1)
        met.grid_rowconfigure(1, weight=1)

        self.tarjetas = {}
        for i, (k, lbl, col) in enumerate([
            ("total",   "Sitios analizados",   "#cdd6f4"),
            ("validos", "Certificados validos", "#a6e3a1"),
            ("parcial", "Parciales",            "#fab387"),
            ("riesgo",  "En riesgo",            "#f38ba8"),
        ]):
            card = ctk.CTkFrame(met, corner_radius=8)
            card.grid(row=0, column=i, padx=5, pady=(0, 4), sticky="ew")
            card.grid_columnconfigure(0, weight=1)
            num = ctk.CTkLabel(card, text="—",
                font=ctk.CTkFont(size=18, weight="bold"), text_color=col)
            num.grid(row=0, column=0, pady=(6, 1))
            ctk.CTkLabel(card, text=lbl, font=ctk.CTkFont(size=9),
                text_color="#6c7086").grid(row=1, column=0, pady=(0, 6))
            self.tarjetas[k] = num

        # ── TABLA ─────────────────────────────────────────────────────────────
        tabla_frame = ctk.CTkFrame(met, corner_radius=8)
        tabla_frame.grid(row=1, column=0, columnspan=4, sticky="nsew", padx=5)
        tabla_frame.grid_columnconfigure(0, weight=1)
        tabla_frame.grid_rowconfigure(1, weight=1)

        COLS   = ["Sitio web",  "HTTPS", "Dominio", "CA",   "Vigente",
                  "TLS",        "Certif.", "Result.", "Redirec.", "HSTS",
                  "Resp.(s)",   "Expira",  "X-Frame", "Vulnerabilidad"]
        ANCHOS = [155,           55,       65,        55,     60,
                  72,            120,      78,         72,     55,
                  70,            65,       65,         130]

        enc = ctk.CTkFrame(tabla_frame, fg_color=("#1B2A4A", "#313244"),
                           corner_radius=0, height=32)
        enc.grid(row=0, column=0, sticky="ew")
        enc.grid_propagate(False)
        for j, (col, ancho) in enumerate(zip(COLS, ANCHOS)):
            ctk.CTkLabel(enc, text=col,
                font=ctk.CTkFont(size=10, weight="bold"),
                text_color="#89b4fa", width=ancho, anchor="center"
            ).grid(row=0, column=j, padx=1, pady=5)

        self.scroll_tabla = ctk.CTkScrollableFrame(
            tabla_frame, fg_color=("gray95", "#1e1e2e"), corner_radius=0)
        self.scroll_tabla.grid(row=1, column=0, sticky="nsew")

        # ── ESTADO ────────────────────────────────────────────────────────────
        self.lbl_estado = ctk.CTkLabel(
            self, text="  Listo. Agrega sitios web para comenzar el analisis.",
            font=ctk.CTkFont(size=10), text_color="#6c7086",
            anchor="w", height=24,
            fg_color=("gray90", "#181825"), corner_radius=0)
        self.lbl_estado.grid(row=4, column=0, sticky="ew")

    # ── GESTION DE URLs ───────────────────────────────────────────────────────
    def _agregar_url(self):
        texto = self.entry_url.get().strip()
        if not texto:
            return

        # Limpiar protocolo si lo escribio
        texto = texto.replace("https://", "").replace("http://", "").rstrip("/")

        if not texto:
            messagebox.showwarning("URL invalida", "Escribe un dominio valido.\nEjemplo: google.com")
            return

        if texto in self.lista_urls:
            messagebox.showwarning("Duplicado", f"'{texto}' ya esta en la lista.")
            self.entry_url.delete(0, "end")
            return

        self.lista_urls.append(texto)
        self.entry_url.delete(0, "end")
        self._refrescar_lista()

    def _eliminar_url(self, url):
        if url in self.lista_urls:
            self.lista_urls.remove(url)
        self._refrescar_lista()

    def _limpiar_lista_urls(self):
        if not self.lista_urls:
            return
        if messagebox.askyesno("Confirmar", "¿Deseas limpiar toda la lista de sitios?"):
            self.lista_urls.clear()
            self._refrescar_lista()

    def _refrescar_lista(self):
        # Limpiar widgets de la lista
        for w in self.frame_lista.winfo_children():
            w.destroy()

        if not self.lista_urls:
            self.lbl_vacia = ctk.CTkLabel(
                self.frame_lista,
                text="No hay sitios en la lista. Agrega una URL arriba para comenzar.",
                font=ctk.CTkFont(size=11), text_color="#6c7086"
            )
            self.lbl_vacia.grid(row=0, column=0, pady=20)
            self.lbl_contador.configure(text="0 sitios en la lista")
            self.lbl_progreso.configure(
                text="Agrega sitios a la lista y presiona Iniciar analisis.")
            return

        total = len(self.lista_urls)
        self.lbl_contador.configure(
            text=f"{total} sitio{'s' if total != 1 else ''} en la lista")
        self.lbl_progreso.configure(
            text=f"Listo para analizar {total} sitio{'s' if total != 1 else ''}.")

        for i, url in enumerate(self.lista_urls):
            fila = ctk.CTkFrame(
                self.frame_lista,
                fg_color=("#252535" if i % 2 == 0 else "#1e1e2e"),
                corner_radius=0, height=28
            )
            fila.grid(row=i, column=0, sticky="ew", pady=1)
            fila.grid_columnconfigure(1, weight=1)
            fila.grid_propagate(False)

            # Numero
            ctk.CTkLabel(fila,
                text=f"{i+1:02d}.",
                font=ctk.CTkFont(size=10),
                text_color="#6c7086", width=28
            ).grid(row=0, column=0, padx=(8, 4))

            # URL
            ctk.CTkLabel(fila,
                text=url,
                font=ctk.CTkFont(size=11),
                text_color="#cdd6f4", anchor="w"
            ).grid(row=0, column=1, sticky="w")

            # Boton eliminar
            ctk.CTkButton(fila,
                text="x", width=24, height=20,
                font=ctk.CTkFont(size=10),
                fg_color=("#991B1B", "#7A1818"),
                hover_color=("#7A1818", "#601212"),
                command=lambda u=url: self._eliminar_url(u)
            ).grid(row=0, column=2, padx=(4, 8))

    # ── ANALISIS ─────────────────────────────────────────────────────────────
    def _iniciar_analisis(self):
        if self.analizando:
            return
        if not self.lista_urls:
            messagebox.showwarning(
                "Sin sitios",
                "Agrega al menos un sitio web a la lista antes de iniciar el analisis.")
            return

        self.analizando = True
        self.resultados = []
        self.btn_iniciar.configure(state="disabled", text="Analizando...")
        self.btn_exportar.configure(state="disabled")
        self.btn_reporte.configure(state="disabled")
        self.btn_agregar.configure(state="disabled")
        self.btn_limpiar_lista.configure(state="disabled")
        self._limpiar_tabla()
        self._actualizar_tarjetas(0, 0, 0, 0)
        self.barra.set(0)
        self.lbl_pct.configure(text="0%")
        threading.Thread(target=self._ejecutar_analisis, daemon=True).start()

    def _ejecutar_analisis(self):
        sitios = list(self.lista_urls)
        total  = len(sitios)
        for i, dominio in enumerate(sitios):
            self.after(0, self.lbl_estado.configure,
                       {"text": f"  Analizando [{i+1}/{total}]: {dominio}"})
            sitio    = SitioWeb(dominio)
            cert_der, version_tls = conectar_sitio(dominio)
            sitio    = evaluar_certificado(sitio, cert_der, version_tls)
            self.resultados.append(sitio)
            progreso = (i + 1) / total
            self.after(0, self._actualizar_progreso, i + 1, total, progreso)
            self.after(0, self._agregar_fila_tabla, sitio)
        self.after(0, self._analisis_terminado)

    def _analisis_terminado(self):
        self.analizando = False
        self.btn_iniciar.configure(state="normal", text="Iniciar analisis")
        self.btn_exportar.configure(state="normal")
        self.btn_reporte.configure(state="normal")
        self.btn_agregar.configure(state="normal")
        self.btn_limpiar_lista.configure(state="normal")
        self.barra.set(1)
        self.lbl_pct.configure(text="100%")
        total   = len(self.resultados)
        validos = sum(1 for s in self.resultados if s.resultado == "VALIDO")
        parcial = sum(1 for s in self.resultados if s.resultado == "PARCIAL")
        riesgo  = sum(1 for s in self.resultados if s.resultado == "RIESGO")
        self._actualizar_tarjetas(total, validos, parcial, riesgo)
        self.lbl_progreso.configure(
            text=f"Analisis completado — {total} sitios procesados.")
        self.lbl_estado.configure(
            text=f"  Completado {datetime.now().strftime('%d/%m/%Y %H:%M')}  ·  "
                 f"{validos} validos  ·  {parcial} parciales  ·  {riesgo} en riesgo")

    # ── TABLA ─────────────────────────────────────────────────────────────────
    def _limpiar_tabla(self):
        for w in self.scroll_tabla.winfo_children():
            w.destroy()

    def _agregar_fila_tabla(self, s):
        n  = len(self.scroll_tabla.winfo_children())
        bg = ("gray92", "#252535") if n % 2 == 0 else ("gray96", "#1e1e2e")

        fila = ctk.CTkFrame(self.scroll_tabla, fg_color=bg,
                            corner_radius=0, height=30)
        fila.pack(fill="x")
        fila.pack_propagate(False)

        def si_no(v):
            return ("SI", COLORES["valido"]) if v else ("NO", COLORES["riesgo"])

        res_color = {
            "VALIDO":  COLORES["valido"],
            "PARCIAL": COLORES["parcial"],
            "RIESGO":  COLORES["riesgo"],
        }.get(s.resultado, "#cdd6f4")

        ca_corta = "N/A"
        for n_ca in ["DigiCert", "Let's Encrypt", "Sectigo", "GlobalSign",
                     "Comodo", "GoDaddy", "Entrust", "Amazon", "Google Trust"]:
            if s.certificadora and n_ca in s.certificadora:
                ca_corta = n_ca
                break

        pct_v, etq_v, col_v = calcular_vulnerabilidad(s)
        txt_resp = f"{s.tiempo_respuesta}s" if s.tiempo_respuesta else "N/A"
        col_resp = COLORES["valido"] if s.respuesta_rapida else COLORES["riesgo"]
        if s.dias_para_expirar is not None:
            txt_dias = f"{s.dias_para_expirar}d"
            col_dias = COLORES["valido"] if s.cert_vigencia_ok else COLORES["riesgo"]
        else:
            txt_dias, col_dias = "N/A", "#6c7086"

        h_txt,  h_col  = si_no(s.https_activo)
        d_txt,  d_col  = si_no(s.dominio_valido)
        c_txt,  c_col  = si_no(s.ca_confiable)
        v_txt,  v_col  = si_no(s.vigente)
        r_txt,  r_col  = si_no(s.redirige_https)
        hs_txt, hs_col = si_no(s.hsts_activo)
        xf_txt, xf_col = si_no(s.xframe_ok)

        celdas = [
            (s.url,           "#cdd6f4", 155),
            (h_txt,           h_col,      55),
            (d_txt,           d_col,      65),
            (c_txt,           c_col,      55),
            (v_txt,           v_col,      60),
            (s.version_tls,   "#a6adc8",  72),
            (ca_corta,        "#a6adc8", 120),
            (s.resultado,     res_color,  78),
            (r_txt,           r_col,      72),
            (hs_txt,          hs_col,     55),
            (txt_resp,        col_resp,   70),
            (txt_dias,        col_dias,   65),
            (xf_txt,          xf_col,    65),
            (f"{pct_v}% — {etq_v}", col_v, 130),
        ]

        for texto, color, ancho in celdas:
            ctk.CTkLabel(
                fila,
                text=str(texto) if texto else "N/A",
                font=ctk.CTkFont(size=10),
                text_color=color,
                width=ancho,
                anchor="center"
            ).pack(side="left", padx=1)

    # ── PROGRESO ──────────────────────────────────────────────────────────────
    def _actualizar_progreso(self, actual, total, progreso):
        self.barra.set(progreso)
        self.lbl_pct.configure(text=f"{int(progreso * 100)}%")
        self.lbl_progreso.configure(
            text=f"Analizando sitio {actual} de {total}...")

    # ── TARJETAS ──────────────────────────────────────────────────────────────
    def _actualizar_tarjetas(self, total, validos, parcial, riesgo):
        self.tarjetas["total"].configure(text=str(total))
        self.tarjetas["validos"].configure(text=str(validos))
        self.tarjetas["parcial"].configure(text=str(parcial))
        self.tarjetas["riesgo"].configure(text=str(riesgo))

    # ── EXPORTAR CSV ──────────────────────────────────────────────────────────
    def _exportar_csv(self):
        if not self.resultados:
            messagebox.showwarning("Sin datos", "No hay resultados para exportar.")
            return
        ruta = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("Archivo CSV", "*.csv")],
            initialfile="resultados_https.csv",
            title="Guardar reporte CSV"
        )
        if not ruta:
            return
        with open(ruta, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([
                "Sitio web", "HTTPS activo", "Dominio valido",
                "CA confiable", "Vigente", "Version TLS", "Certificadora",
                "Fecha expiracion", "Dias para expirar", "Resultado",
                "Redireccion HTTPS", "HSTS activo", "Tiempo respuesta (s)",
                "Cert vigencia +30d", "X-Frame-Options",
                "Vulnerabilidad (%)", "Nivel vulnerabilidad"
            ])
            for s in self.resultados:
                pct_v, etq_v, _ = calcular_vulnerabilidad(s)
                writer.writerow([
                    s.url,
                    "SI" if s.https_activo    else "NO",
                    "SI" if s.dominio_valido   else "NO",
                    "SI" if s.ca_confiable    else "NO",
                    "SI" if s.vigente         else "NO",
                    s.version_tls, s.certificadora,
                    s.fecha_expiracion.strftime("%Y-%m-%d") if s.fecha_expiracion else "N/A",
                    s.dias_para_expirar if s.dias_para_expirar is not None else "N/A",
                    s.resultado,
                    "SI" if s.redirige_https   else "NO",
                    "SI" if s.hsts_activo      else "NO",
                    s.tiempo_respuesta if s.tiempo_respuesta else "N/A",
                    "SI" if s.cert_vigencia_ok else "NO",
                    "SI" if s.xframe_ok        else "NO",
                    f"{pct_v}%", etq_v
                ])
            writer.writerow([])
            writer.writerow(["Fecha de analisis",
                             datetime.now().strftime("%Y-%m-%d %H:%M")])
            writer.writerow(["Total sitios", len(self.resultados)])
            writer.writerow(["Criterios evaluados", "10"])
        messagebox.showinfo("Exportacion exitosa",
                            f"Reporte guardado en:\n{ruta}")
        self.lbl_estado.configure(
            text=f"  CSV exportado: {os.path.basename(ruta)}")

    # ── EXPORTAR REPORTE PDF ──────────────────────────────────────────────────
    def _exportar_reporte(self):
        if not self.resultados:
            messagebox.showwarning("Sin datos",
                                   "No hay resultados para generar el reporte.")
            return
        ruta = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[("Archivo PDF", "*.pdf")],
            initialfile="reporte_https.pdf",
            title="Guardar reporte PDF"
        )
        if not ruta:
            return
        self.btn_reporte.configure(state="disabled", text="Generando...")
        self.lbl_estado.configure(text="  Generando reporte PDF...")
        threading.Thread(
            target=self._generar_pdf_hilo, args=(ruta,), daemon=True
        ).start()

    def _generar_pdf_hilo(self, ruta):
        try:
            generar_reporte_pdf(self.resultados, ruta)
            self.after(0, self._reporte_listo, ruta)
        except Exception as e:
            self.after(0, lambda: messagebox.showerror(
                "Error", f"Error al generar PDF:\n{e}"))
            self.after(0, self.btn_reporte.configure,
                       {"state": "normal", "text": "Exportar reporte"})

    def _reporte_listo(self, ruta):
        self.btn_reporte.configure(state="normal", text="Exportar reporte")
        self.lbl_estado.configure(
            text=f"  Reporte PDF generado: {os.path.basename(ruta)}")
        messagebox.showinfo("Reporte generado",
                            f"Reporte PDF guardado exitosamente en:\n{ruta}")


# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    app = App()
    app.mainloop()
