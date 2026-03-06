# -*- coding: utf-8 -*-
"""
Gera o relatório PDF com a análise STRIDE.
Separado do main.py só para não ficar um arquivo gigante.
"""

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm, cm
from reportlab.lib.enums import TA_JUSTIFY
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from datetime import datetime


COR_SEV = {"Crítica": "#e74c3c", "Alta": "#e67e22", "Média": "#f1c40f", "Baixa": "#2ecc71"}


def gerar_relatorio_pdf(componentes, caminho_pdf, imagem_origem=""):
    # Fonte com suporte a acentos (Windows)
    pdfmetrics.registerFont(TTFont("Arial", r"C:\Windows\Fonts\arial.ttf"))
    pdfmetrics.registerFont(TTFont("Arial-Bold", r"C:\Windows\Fonts\arialbd.ttf"))

    doc = SimpleDocTemplate(caminho_pdf, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    s = getSampleStyleSheet()

    secao = ParagraphStyle("S", parent=s["Heading1"], fontSize=13, spaceBefore=10,
                           fontName="Arial-Bold", spaceAfter=6)
    corpo = ParagraphStyle("C", parent=s["Normal"], fontSize=10, spaceAfter=4,
                           alignment=TA_JUSTIFY, leading=12, fontName="Arial")
    verde = ParagraphStyle("V", parent=s["Normal"], fontSize=9, leftIndent=12, fontName="Arial")

    el = []  # elementos do PDF

    # --- Resumo ---
    el.append(Paragraph("Resumo", secao))
    el.append(Paragraph(f"Gerado em: {datetime.now().strftime('%d/%m/%Y %H:%M')}", corpo))

    total_ameacas = sum(len(c.get("ameacas", [])) for c in componentes)
    n_criticas = sum(1 for c in componentes for a in c.get("ameacas", []) if a["severidade"] == "Crítica")
    n_anom = sum(1 for c in componentes if c.get("anomalia"))

    el.append(Paragraph(
        f"Análise identificou <b>{len(componentes)} componentes</b>, "
        f"<b>{total_ameacas} ameaças STRIDE</b> ({n_criticas} críticas), "
        f"e <b>{n_anom} anomalias</b> detectadas pelo Isolation Forest.", corpo))

    # Tabela resumo
    tab = [["Métrica", "Valor"],
           ["Componentes", str(len(componentes))],
           ["Ameaças STRIDE", str(total_ameacas)],
           ["Ameaças Críticas", str(n_criticas)],
           ["Anomalias", str(n_anom)]]
    t = Table(tab, colWidths=[180, 100])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
        ("FONTNAME", (0, 0), (-1, 0), "Arial-Bold"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.gray),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.white]),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    el.append(Spacer(1, 5*mm))
    el.append(t)

    # --- Componentes ---
    el.append(Spacer(1, 6*mm))
    el.append(Paragraph("Componentes detectados", secao))

    rows = [["#", "Componente", "Tipo", "Confiança", "Anomalia?"]]
    for i, c in enumerate(componentes, 1):
        rows.append([str(i), c["nome"][:30], c["tipo"].replace("_", " ").title(),
                     f"{c['confianca']:.0%}", "SIM" if c.get("anomalia") else "Não"])
    t2 = Table(rows, colWidths=[25, 130, 100, 65, 60])
    st = [("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
          ("FONTNAME", (0, 0), (-1, 0), "Arial-Bold"),
          ("FONTSIZE", (0, 0), (-1, -1), 8),
          ("ALIGN", (0, 0), (-1, -1), "CENTER"),
          ("FONTNAME", (0, 1), (-1, -1), "Arial"),
          ("GRID", (0, 0), (-1, -1), 0.5, colors.gray),
          ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.white]),
          ("TOPPADDING", (0, 0), (-1, -1), 4),
          ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
    for i, c in enumerate(componentes, 1):
        if c.get("anomalia"):
            st.append(("BACKGROUND", (4, i), (4, i), colors.HexColor("#e74c3c")))
            st.append(("TEXTCOLOR", (4, i), (4, i), colors.white))
    t2.setStyle(TableStyle(st))
    el.append(t2)

    # --- STRIDE detalhado ---
    el.append(Spacer(1, 6*mm))
    el.append(Paragraph("Ameaças por componente", secao))

    for i, comp in enumerate(componentes, 1):
        el.append(Paragraph(
            f"<b>{i}. {comp['nome']}</b> ({comp['tipo'].replace('_', ' ').title()})",
            ParagraphStyle("ct", parent=s["Heading3"], fontSize=11, spaceBefore=8, fontName="Arial-Bold")))

        if comp.get("anomalia"):
            el.append(Paragraph("Anomalia detectada",
                      ParagraphStyle("al", parent=s["Normal"], fontSize=9,
                                     textColor=colors.HexColor("#e74c3c"),
                                     fontName="Arial-Bold")))

        for a in comp.get("ameacas", []):
            cor = COR_SEV.get(a["severidade"], "#999999")
            rows_a = [["STRIDE", "Ameaça", "Severidade"],
                      [f"{a['stride']} - {a['categoria']}", a["ameaca"][:55], a["severidade"]]]
            ta = Table(rows_a, colWidths=[120, 210, 65])
            ta.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                ("FONTNAME", (0, 0), (-1, 0), "Arial-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("FONTNAME", (0, 1), (-1, -1), "Arial"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.gray),
                ("BACKGROUND", (2, 1), (2, 1), colors.HexColor(cor)),
                ("TEXTCOLOR", (2, 1), (2, 1), colors.white),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]))
            el.append(ta)
            for contra in a["contramedidas"]:
                el.append(Paragraph(f"- {contra}", verde))
            el.append(Spacer(1, 2*mm))

        if not comp.get("ameacas"):
            el.append(Paragraph("Sem ameaças específicas catalogadas.", corpo))

    doc.build(el)
