# frontend/app.py
import streamlit as st
import requests
import pandas as pd
from io import StringIO, BytesIO
from supabase import create_client, Client
import os
import hashlib
import time

st.set_page_config(page_title="Detección Phishing", layout="wide")

# CONFIG: reemplaza si hace falta o usa variables de entorno
N8N_WEBHOOK_BASE = os.getenv("N8N_BASE", "http://localhost:5678")
N8N_WEBHOOK_PATH = "/webhook/analyze"   # coincide con el workflow
N8N_WEBHOOK_URL = f"{N8N_WEBHOOK_BASE}{N8N_WEBHOOK_PATH}"

SUPABASE_URL = os.getenv("SUPABASE_URL", "https://uvwrstubdeljulbuisbn.supabase.co")
SUPABASE_KEY = os.getenv("SUPABASE_KEY", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InV2d3JzdHViZGVsanVsYnVpc2JuIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTc2MTI1NTE0OCwiZXhwIjoyMDc2ODMxMTQ4fQ.5RAR8cbzGf0w1TCU9SBuKNLc2B3J2kW8IdybfMJ63k8")

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)

st.title("🛡️ Sistema de Detección de Phishing (Streamlit → n8n → Supabase)")

# Sidebar
st.sidebar.header("Configuración")
user_email = st.sidebar.text_input("Email analista", "analyst@company.com")
st.sidebar.markdown("**n8n webhook:** " + N8N_WEBHOOK_URL)

# Simple functions
def send_url_to_n8n(url, created_by):
    payload = {"url": url, "created_by": created_by}
    try:
        resp = requests.post(N8N_WEBHOOK_URL, json=payload, timeout=30)
        return resp.status_code, resp.json() if resp.content else {}
    except Exception as e:
        return None, {"error": str(e)}

def get_stats():
    try:
        # simple counts with RPC-ish queries (if REST not allowed, use SQL Editor in Supabase)
        total = supabase.table("url_analysis").select("id", count="exact").execute().count or 0
        phishing = supabase.table("url_analysis").select("id", count="exact").eq("prediction","PHISHING").execute().count or 0
        suspicious = supabase.table("url_analysis").select("id", count="exact").eq("prediction","SUSPICIOUS").execute().count or 0
        legitimate = supabase.table("url_analysis").select("id", count="exact").eq("prediction","LEGITIMATE").execute().count or 0
        risk_dist = {}
        for r in ["LOW","MEDIUM","HIGH","CRITICAL"]:
            c = supabase.table("url_analysis").select("id", count="exact").eq("risk_level",r).execute().count or 0
            risk_dist[r] = c
        recent = supabase.table("url_analysis").select("*").order("created_at", desc=True).limit(10).execute().data or []
        return {"total":total,"phishing":phishing,"suspicious":suspicious,"legitimate":legitimate,"risk_dist":risk_dist,"recent":recent}
    except Exception as e:
        return {"error": str(e)}

# Pages
mode = st.sidebar.selectbox("Modo", ["Dashboard","Analizar URL","Analizar CSV"])

if mode == "Dashboard":
    st.header("Dashboard")
    with st.spinner("Cargando..."):
        stats = get_stats()
    if "error" in stats:
        st.error("Error conectando con Supabase: " + stats["error"])
    else:
        c1,c2,c3,c4 = st.columns(4)
        c1.metric("Total analizado", stats["total"])
        c2.metric("Phishing", stats["phishing"])
        c3.metric("Sospechosos", stats["suspicious"])
        c4.metric("Legítimos", stats["legitimate"])
        st.subheader("Distribución por riesgo")
        df_risk = pd.DataFrame(list(stats["risk_dist"].items()), columns=["risk","count"])
        st.bar_chart(df_risk.set_index("risk"))
        st.subheader("Análisis recientes")
        if stats["recent"]:
            df_recent = pd.json_normalize(stats["recent"])
            display_df = df_recent[["url","prediction","risk_level","probability","created_at"]]
            st.dataframe(display_df)
        else:
            st.info("No hay resultados aún.")

elif mode == "Analizar URL":
    st.header("Analizar URL individual")
    url = st.text_input("URL (incluye http:// o https://)")
    if st.button("Analizar"):
        if not url:
            st.warning("Ingresa una URL")
        else:
            status, resp = send_url_to_n8n(url, user_email)
            if status is None:
                st.error("Error: " + resp.get("error",""))
            else:
                st.success(f"Enviado a n8n (status {status})")
                st.json(resp)

elif mode == "Analizar CSV":
    st.header("Analizar URLs desde CSV")
    uploaded = st.file_uploader("Sube CSV con columna 'url'", type=["csv"])
    if uploaded:
        df = pd.read_csv(uploaded)
        st.write(f"Encontradas {len(df)} filas")
        if "url" not in df.columns:
            st.error("El CSV debe tener columna llamada 'url'")
        else:
            if st.button("Enviar todas (máx 100)"):
                urls = df["url"].dropna().astype(str).tolist()[:100]
                results = []
                for u in urls:
                    status, resp = send_url_to_n8n(u, user_email)
                    results.append({"url":u,"status":status,"response":resp})
                    time.sleep(0.2)
                st.success(f"Enviadas {len(results)} URLs")
                st.dataframe(pd.json_normalize(results))
