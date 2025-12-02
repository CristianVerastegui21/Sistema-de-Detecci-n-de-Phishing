# app.py
import streamlit as st
import requests
import pandas as pd
import plotly.express as px
from datetime import datetime
import time
import base64
from io import BytesIO
import os
from pathlib import Path
from dotenv import load_dotenv
from supabase import create_client

# ==========================================================
# 🔧 CARGAR .env Y VARIABLES
# ==========================================================
env_path = Path(__file__).parent / ".env"
load_dotenv(dotenv_path=env_path)

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

# n8n webhook base (por defecto local)
N8N_BASE = os.getenv("N8N_BASE", "http://localhost:5678")
N8N_WEBHOOK_PATH = os.getenv("N8N_WEBHOOK_PATH", "/webhook/analyze")  # path completo relativo al /webhook
N8N_WEBHOOK_URL = f"{N8N_BASE}{N8N_WEBHOOK_PATH}"

if not SUPABASE_URL or not SUPABASE_KEY:
    # Si no hay supabase, mostrar error en UI y evitar que falle la importación del cliente
    st.error("❌ No se encontró SUPABASE_URL o SUPABASE_KEY en el archivo .env")
    supabase = None
else:
    supabase = create_client(SUPABASE_URL, SUPABASE_KEY)
    st.sidebar.success("🔗 Conectado a Supabase")

# ==========================================================
# ⚙️ CONFIGURACIÓN DE LA APLICACIÓN
# ==========================================================
st.set_page_config(
    page_title="Sistema de Detección de Phishing",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ==========================================================
# 🎨 ESTILOS
# ==========================================================
st.markdown("""
<style>
    .main-header {
        font-size: 2.2rem;
        color: #1f77b4;
        text-align: center;
        margin-bottom: 1rem;
    }
</style>
""", unsafe_allow_html=True)

# ==========================================================
# 🔁 CLASE FRONTAL PARA LLAMADAS
# ==========================================================
class PhishingFrontend:
    def __init__(self):
        # URL del webhook (ej: http://localhost:5678/webhook/analyze)
        self.n8n_webhook = N8N_WEBHOOK_URL

    def analyze_single_url(self, url: str, user_email: str) -> dict:
        """Envía una URL al webhook de n8n y devuelve la respuesta."""
        try:
            payload = {
                "url": url,
                "check_threat_intel": True,
                "created_by": user_email
            }
            resp = requests.post(self.n8n_webhook, json=payload, timeout=30)
            if 200 <= resp.status_code < 300:
                try:
                    return resp.json()
                except Exception:
                    return {"ok": True, "status_code": resp.status_code, "text": resp.text}
            else:
                st.error(f"Error del webhook (status {resp.status_code}): {resp.text}")
                return None
        except Exception as e:
            st.error(f"Error analizando URL: {e}")
            return None

    def analyze_batch_urls(self, urls: list, user_email: str, sleep_between: float = 0.15) -> dict:
        """Envía múltiples URLs al webhook (iterativo). Retorna lista de respuestas."""
        results = []
        for u in urls:
            if not u:
                continue
            res = self.analyze_single_url(u, user_email)
            results.append({"url": u, "response": res})
            time.sleep(sleep_between)
        return {"results": results, "total_processed": len(results)}

    def analyze_csv_file(self, uploaded_file, user_email: str) -> dict:
        """Lee CSV (columna 'url') y envía cada URL al webhook."""
        try:
            # Acepta tanto BytesIO como UploadedFile de Streamlit
            if hasattr(uploaded_file, "getvalue"):
                content = uploaded_file.getvalue()
                df = pd.read_csv(BytesIO(content))
            else:
                df = pd.read_csv(uploaded_file)

            if "url" not in df.columns:
                st.error("El CSV debe contener la columna 'url'")
                return {}

            urls = df["url"].dropna().astype(str).tolist()[:500]  # límite razonable
            return self.analyze_batch_urls(urls, user_email)
        except Exception as e:
            st.error(f"Error procesando CSV: {e}")
            return {}

    def get_statistics(self) -> dict:
        """Obtiene estadísticas desde la tabla url_analysis en Supabase."""
        if not supabase:
            return {}
        try:
            # Traer filas (puedes optimizar con RPC o SQL si hay muchos datos)
            res = supabase.table("url_analysis").select("*").execute()
            data = res.data or []
            if not data:
                return {}
            df = pd.DataFrame(data)
            total = len(df)
            phishing_count = len(df[df["prediction"] == "PHISHING"]) if "prediction" in df.columns else 0
            suspicious_count = len(df[df["prediction"] == "SUSPICIOUS"]) if "prediction" in df.columns else 0
            legitimate_count = len(df[df["prediction"] == "LEGITIMATE"]) if "prediction" in df.columns else 0
            risk_counts = df["risk_level"].value_counts().to_dict() if "risk_level" in df.columns else {}
            return {
                "total_analyzed": total,
                "phishing_count": phishing_count,
                "suspicious_count": suspicious_count,
                "legitimate_count": legitimate_count,
                "risk_distribution": risk_counts
            }
        except Exception as e:
            st.error(f"Error cargando estadísticas: {e}")
            return {}

    def get_recent_analyses(self) -> list:
        """Obtiene los últimos 10 análisis de Supabase (url_analysis)."""
        if not supabase:
            return []
        try:
            result = (
                supabase.table("url_analysis")
                .select("url, prediction, risk_level, probability, created_at")
                .order("created_at", desc=True)
                .limit(10)
                .execute()
            )
            return result.data or []
        except Exception as e:
            st.error(f"Error cargando análisis recientes: {e}")
            return []

# ==========================================================
# 🌐 UI - MAIN
# ==========================================================
def main():
    st.markdown('<h1 class="main-header">🛡️ Sistema de Detección de Phishing</h1>', unsafe_allow_html=True)
    frontend = PhishingFrontend()

    st.sidebar.title("Navegación")
    app_mode = st.sidebar.selectbox(
        "Selecciona el modo",
        ["📊 Dashboard", "🔍 Análisis Individual", "📁 Análisis por Lote", "📈 Reportes"]
    )
    user_email = st.sidebar.text_input("📧 Email del analista", "analyst@company.com")

    if app_mode == "📊 Dashboard":
        show_dashboard(frontend)
    elif app_mode == "🔍 Análisis Individual":
        show_individual_analysis(frontend, user_email)
    elif app_mode == "📁 Análisis por Lote":
        show_batch_analysis(frontend, user_email)
    elif app_mode == "📈 Reportes":
        show_reports(frontend)

# ==========================================================
# 🔧 VISTAS Y FUNCIONES AUXILIARES
# ==========================================================
def show_dashboard(frontend: PhishingFrontend):
    st.header("📊 Dashboard de Seguridad")
    with st.spinner("Cargando estadísticas..."):
        stats = frontend.get_statistics()
        recent_analyses = frontend.get_recent_analyses()
    if not stats:
        st.info("No hay datos aún en la tabla `url_analysis`.")
        return

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Analizado", stats.get('total_analyzed', 0))
    c2.metric("Sitios de Phishing", stats.get('phishing_count', 0))
    c3.metric("Sitios Sospechosos", stats.get('suspicious_count', 0))
    c4.metric("Sitios Legítimos", stats.get('legitimate_count', 0))

    col1, col2 = st.columns(2)
    with col1:
        preds = {
            'Phishing': stats.get('phishing_count', 0),
            'Sospechoso': stats.get('suspicious_count', 0),
            'Legítimo': stats.get('legitimate_count', 0)
        }
        dfp = pd.DataFrame({"Categoría": list(preds.keys()), "Cantidad": list(preds.values())})
        fig = px.pie(dfp, names="Categoría", values="Cantidad", title="Distribución de Predicciones")
        st.plotly_chart(fig, use_container_width=True)
    with col2:
        rd = stats.get('risk_distribution', {})
        if rd:
            dfr = pd.DataFrame({"Nivel de Riesgo": list(rd.keys()), "Cantidad": list(rd.values())})
            fig2 = px.bar(dfr, x="Nivel de Riesgo", y="Cantidad", title="Distribución por Nivel de Riesgo")
            st.plotly_chart(fig2, use_container_width=True)

    st.subheader("🔍 Análisis Recientes")
    if recent_analyses:
        df_recent = pd.DataFrame(recent_analyses)
        if not df_recent.empty:
            st.dataframe(df_recent[["url", "prediction", "risk_level", "probability", "created_at"]])
    else:
        st.info("No hay análisis recientes para mostrar")

def show_individual_analysis(frontend: PhishingFrontend, user_email: str):
    st.header("🔍 Análisis Individual de URL")
    url = st.text_input("Ingresa la URL a analizar:", placeholder="https://example.com/login")
    if st.button("🚀 Analizar URL"):
        if not url or not url.startswith(("http://", "https://")):
            st.warning("Incluye protocolo (http:// o https://)")
            return
        with st.spinner("Enviando URL al webhook de n8n..."):
            result = frontend.analyze_single_url(url, user_email)
        if result:
            st.success("Respuesta recibida")
            st.json(result)

def show_batch_analysis(frontend: PhishingFrontend, user_email: str):
    st.header("📁 Análisis por Lote")
    uploaded_file = st.file_uploader("Sube un CSV con columna 'url'", type=["csv"])
    if uploaded_file is not None:
        if st.button("📊 Analizar archivo CSV"):
            with st.spinner("Procesando CSV y enviando a n8n..."):
                result = frontend.analyze_csv_file(uploaded_file, user_email)
            if result:
                st.success("Análisis por lote completado")
                st.write(f"Total procesado: {result.get('total_processed', 0)}")
                if result.get("results"):
                    df = pd.DataFrame(result["results"])
                    st.dataframe(df)
    st.markdown("---")
    st.write("O pega varias URLs (una por línea):")
    urls_text = st.text_area("", height=120)
    if st.button("🔍 Analizar URLs pegadas"):
        urls = [u.strip() for u in urls_text.splitlines() if u.strip()]
        with st.spinner(f"Enviando {len(urls)} URLs a n8n..."):
            res = frontend.analyze_batch_urls(urls, user_email)
        st.success("Envío completado")
        st.write(res)

def show_reports(frontend: PhishingFrontend):
    st.header("📈 Reportes y Estadísticas")
    days = st.slider("Días a incluir en el reporte", 1, 365, 30)
    if st.button("📄 Generar reporte (resumen)"):
        stats = frontend.get_statistics()
        if not stats:
            st.error("No hay datos para generar el reporte")
            return
        # Para demo, generamos un CSV de resumen descargable
        df = pd.DataFrame([stats])
        csv = df.to_csv(index=False)
        b64 = base64.b64encode(csv.encode()).decode()
        href = f'<a href="data:file/csv;base64,{b64}" download="reporte_resumen.csv">📥 Descargar reporte CSV</a>'
        st.markdown(href, unsafe_allow_html=True)
        st.success("Reporte generado (CSV)")


# ==========================================================
# 🚀 EJECUCIÓN
# ==========================================================
if __name__ == "__main__":
    main()
