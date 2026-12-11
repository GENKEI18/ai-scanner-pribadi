import os, json, io
import streamlit as st
from google import genai
from google.genai import types
from pydantic import BaseModel
from PIL import Image
import pandas as pd
import openpyxl
from openpyxl.styles import Font, Alignment, Border, Side, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.drawing.image import Image as XLImage
from docx import Document
from fpdf import FPDF

st.set_page_config(page_title="Scanner Logam", page_icon="📋", layout="wide")
st.title("📋 AI Scanner Formulir Logam")
files = st.file_uploader("Pilih Foto Formulir", type=["jpg", "jpeg", "png", "webp"], accept_multiple_files=True)
api_key = st.secrets.get("GEMINI_API_KEY", os.getenv("GEMINI_API_KEY", ""))

with st.sidebar:
    st.success("✅ Tersambung") if api_key else st.warning("API Key Kosong")
    model_choice = st.selectbox("AI:", ["gemini-3.5-flash", "gemini-3.5-flash-lite"])

class FormLogam(BaseModel):
    judul: list[str]
    info_kiri: list[list[str]]
    info_kanan: list[list[str]]
    header_tabel: list[str]
    isi_tabel: list[list[str]]
    keterangan: list[str]
    ttd_kiri: list[str]
    ttd_kanan: list[str]
    footer: list[str]

if files and api_key and st.button(f"🚀 Proses ({len(files)} Foto)", type="primary", use_container_width=True):
    client, res, bar = genai.Client(api_key=api_key), [], st.progress(0)
    prompt = "Ekstrak 100% akurat formulir pemeriksaan logam ini: judul, info_kiri [label, nilai], info_kanan [label, nilai], header_tabel (9 kolom), isi_tabel (semua baris; kolom Marking & Serial Number biarkan '' pada baris kosong/merged; periksa angka tulisan tangan 4 vs 6/9 teliti), keterangan, ttd_kiri, ttd_kanan, footer."
    for i, f in enumerate(files):
        try:
            r = client.models.generate_content(model=model_choice, contents=[Image.open(f), prompt], config=types.GenerateContentConfig(response_mime_type="application/json", response_schema=FormLogam, temperature=0.0))
            res.append({"fn": f.name, "d": json.loads(r.text)})
        except Exception as e: st.error(f"Error {f.name}: {e}")
        bar.progress((i + 1) / len(files))
    st.session_state["res"] = res

def make_excel(all_d):
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    th, md = Side(border_style="thin"), Side(border_style="medium")
    b_all = Border(left=th, right=th, top=th, bottom=th)
    fb, fr, fs = Font("Arial", 9, bold=True), Font("Arial", 9), Font("Arial", 8, italic=True)
    for idx, it in enumerate(all_d):
        d = it["d"]
        ws = wb.create_sheet(title=f"Hal_{idx+1}"[:31])
        rc, logo = 1, os.path.exists("logo.png")
        for i, ln in enumerate(d.get("judul", ["FORMULIR", "HASIL PEMERIKSAAN LAPANGAN", "PENIMBANGAN DAN PENGUKURAN LOGAM"])):
            ws.merge_cells(start_row=rc, start_column=2 if logo else 1, end_row=rc, end_column=9)
            ws.cell(rc, 2 if logo else 1, ln).font = Font("Arial", 10, bold=True)
            rc += 1
        if logo:
            ws.merge_cells(start_row=1, start_column=1, end_row=rc-1, end_column=1)
            im = XLImage("logo.png"); im.width, im.height = 80, 45; ws.add_image(im, "A1")
        for r in range(1, rc):
            for c in range(1, 10): ws.cell(r, c).border = Border(top=md if r==1 else None, bottom=md if r==rc-1 else None, left=md if c==1 else None, right=md if c==9 else None)
        ki, ka = d.get("info_kiri", []), d.get("info_kanan", [])
        si = rc
        for i in range(max(len(ki), len(ka))):
            kl, kn = ki[i] if i<len(ki) else ["",""], ka[i] if i<len(ka) else ["",""]
            if kl[0]:
                ws.merge_cells(start_row=rc, start_column=1, end_row=rc, end_column=2); ws.cell(rc, 1, str(kl[0]).rstrip(":")).font = fr
                ws.merge_cells(start_row=rc, start_column=3, end_row=rc, end_column=5); ws.cell(rc, 3, f": {str(kl[1]).lstrip(':') if len(kl)>1 else ''}").font = fb if i<2 else fr
            if kn[0]:
                ws.merge_cells(start_row=rc, start_column=6, end_row=rc, end_column=7); ws.cell(rc, 6, str(kn[0]).rstrip(":")).font = fr
                ws.merge_cells(start_row=rc, start_column=8, end_row=rc, end_column=9); ws.cell(rc, 8, f": {str(kn[1]).lstrip(':') if len(kn)>1 else ''}").font = fb if i==0 else fr
            rc += 1
        for r in range(si, rc):
            for c in range(1, 10): ws.cell(r, c).border = Border(left=md if c in [1,6] else None, right=md if c==9 else None, bottom=md if r==rc-1 else None)
        for ci, h in enumerate(d.get("header_tabel", ["Marking","Ingot ke","Berat (Kg)","PA (mm)","LA (mm)","Tinggi (mm)","PB (mm)","LB (mm)","Serial Number"])[:9], 1):
            c = ws.cell(rc, ci, h); c.font, c.border = fb, b_all; c.fill = PatternFill("solid", fgColor="D9E1F2"); c.alignment = Alignment("center", "center", wrap_text=True)
        ws.row_dimensions[rc].height = 25; rc += 1
        sd = rc
        for rv in d.get("isi_tabel", []):
            for ci in range(1, 10):
                c = ws.cell(rc, ci, str(rv[ci-1] if ci-1<len(rv) else ""))
                c.font, c.border, c.alignment = fr, b_all, Alignment("center", "center")
            rc += 1
        for col_i in:
            r = sd
            while r <= rc - 1:
                if str(ws.cell(r, col_i).value or "").strip():
                    nr = r + 1
                    while nr <= rc - 1 and not str(ws.cell(nr, col_i).value or "").strip(): nr += 1
                    if nr - 1 >= r + 1:
                        ws.merge_cells(start_row=r+1, start_column=col_i, end_row=nr-1, end_column=col_i)
                        for mr in range(r+1, nr): ws.cell(mr, col_i).border = Border(left=th, right=th, top=th, bottom=th, diagonal=th, diagonalDown=True)
                    r = nr
                else: r += 1
        rc += 1
        for k in d.get("keterangan", []): ws.merge_cells(start_row=rc, start_column=1, end_row=rc, end_column=9); ws.cell(rc, 1, k).font = fs; rc += 1
        rc += 1
        tk, tkn = d.get("ttd_kiri", []), d.get("ttd_kanan", [])
        for i in range(max(len(tk), len(tkn))):
            ws.merge_cells(start_row=rc, start_column=1, end_row=rc, end_column=4); ck = ws.cell(rc, 1, tk[i] if i<len(tk) else ""); ck.font, ck.alignment = fb if "(" in str(ck.value) else fr, Alignment("center")
            ws.merge_cells(start_row=rc, start_column=6, end_row=rc, end_column=9); ckn = ws.cell(rc, 6, tkn[i] if i<len(tkn) else ""); ckn.font, ckn.alignment = fb if "(" in str(ckn.value) else fr, Alignment("center")
            rc += 1
        for i, w in enumerate([16,9,11,10,10,11,10,10,18], 1): ws.column_dimensions[get_column_letter(i)].width = w
        ws.page_setup.paperSize, ws.page_setup.fitToWidth, ws.page_setup.fitToHeight, ws.sheet_properties.pageSetUpPr.fitToPage = ws.PAPERSIZE_A4, 1, 1, True
    buf = io.BytesIO(); wb.save(buf); buf.seek(0); return buf

def make_word(all_d):
    doc = Document()
    for idx, it in enumerate(all_d):
        d = it["d"]
        if idx > 0: doc.add_page_break()
        for ln in d.get("judul", []): doc.add_paragraph(ln).runs[0].bold = True
        tbl = ([d["header_tabel"]] if d.get("header_tabel") else []) + d.get("isi_tabel", [])
        if tbl:
            wt = doc.add_table(rows=len(tbl), cols=9); wt.style = 'Table Grid'
            for ri, rw in enumerate(tbl):
                for ci in range(9): wt.cell(ri, ci).text = "\\" if (ri>0 and ci in [0,8] and not str(rw[ci] if ci<len(rw) else "").strip()) else str(rw[ci] if ci<len(rw) else "")
    buf = io.BytesIO(); doc.save(buf); buf.seek(0); return buf

def make_pdf(all_d):
    pdf = FPDF(); cl = lambda t: str(t).encode('latin-1','replace').decode('latin-1')
    for it in all_d:
        d = it["d"]; pdf.add_page(); pdf.set_font("Helvetica","B",10)
        for ln in d.get("judul", []): pdf.cell(0, 5, cl(ln), ln=True)
        tbl = ([d["header_tabel"]] if d.get("header_tabel") else []) + d.get("isi_tabel", [])
        if tbl:
            cw = (pdf.w - 20) / 9
            for ri, rw in enumerate(tbl):
                pdf.set_font("Helvetica", "B" if ri==0 else "", 7.5)
                for ci in range(9):
                    xp, yp, v = pdf.get_x(), pdf.get_y(), str(rw[ci] if ci<len(rw) else "")
                    pdf.cell(cw, 4.8, cl(v)[:20], border=1, align="C")
                    if ri>0 and ci in [0,8] and not v.strip(): pdf.line(xp, yp, xp+cw, yp+4.8)
                pdf.ln()
    return bytes(pdf.output())

if "res" in st.session_state and st.session_state["res"]:
    bd = st.session_state["res"]
    c1, c2, c3 = st.columns(3)
    c1.download_button("📊 Excel", make_excel(bd), "formulir_logam.xlsx", use_container_width=True)
    c2.download_button("📄 Word", make_word(bd), "formulir_logam.docx", use_container_width=True)
    c3.download_button("📕 PDF", make_pdf(bd), "formulir_logam.pdf", use_container_width=True)
