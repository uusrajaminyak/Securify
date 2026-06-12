"""
Securify - Passive Vulnerability Scanner API with AI Dual-View
Author: Yustinus Hendi Setyawan
Role: Lead Backend / Security Engineer
"""

import os
import json
import httpx
import asyncio
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from urllib.parse import urlparse
from dotenv import load_dotenv

# PUSTAKA SDK GOOGLE GENERASI TERBARU
from google import genai
from google.genai import types

# ==========================================
# KONFIGURASI ENVIRONMENT
# ==========================================
load_dotenv()
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")

# ==========================================
# INISIALISASI FASTAPI & CORS
# ==========================================
app = FastAPI(
    title="Securify - AI Powered Passive Scanner",
    description="Backend audit keamanan web pasif dengan analisis AI via SDK Google GenAI.",
    version="4.0.0" # Naik versi karena arsitektur baru!
)

origins = [
    "http://localhost:3000",
    "http://localhost:3001",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: str

# ==========================================
# MODUL AI KONSULTAN KEAMANAN SIBER
# ==========================================
async def generate_ai_report(vulnerabilities_list: list) -> dict:
    if not vulnerabilities_list:
        return {
            "executive_summary": "Tidak ada anomali atau celah keamanan pasif yang terdeteksi pada target.",
            "technical_summary": "Pengecekan keamanan lapisan HTTP mengindikasikan implementasi yang standar."
        }

    api_key = GOOGLE_API_KEY.strip() if GOOGLE_API_KEY else None
    if not api_key:
        return {
            "executive_summary": "Konfigurasi API Key Google belum diatur.",
            "technical_summary": "Variabel GOOGLE_API_KEY tidak ditemukan pada file .env."
        }

    prompt = f"""
    Anda adalah Konsultan Keamanan Siber Senior. Analisis daftar kerentanan ini: {json.dumps(vulnerabilities_list)}
    
    Berikan respons HANYA dalam format JSON murni dengan struktur persis seperti ini:
    {{
      "executive_summary": "Ringkasan 1 paragraf untuk manajer fokus pada risiko bisnis.",
      "technical_summary": "Ringkasan 1 paragraf untuk teknisi fokus pada perbaikan teknis."
    }}
    """

    # INISIALISASI CLIENT DI SINI (Sebelum masuk ke dalam blok percobaan/retry)
    try:
        client = genai.Client(api_key=api_key)
    except Exception as e:
        return {
            "executive_summary": "Gagal menginisialisasi klien AI.",
            "technical_summary": f"Kesalahan internal SDK saat memuat API Key: {str(e)}"
        }

    max_retries = 3
    base_delay = 2 # detik

    for attempt in range(max_retries):
        try:
            # Dibungkus dalam asyncio.to_thread agar tidak memblokir server FastAPI
            def fetch_from_gemini():
                return client.models.generate_content(
                    model='gemini-2.5-flash',
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        response_mime_type="application/json",
                        temperature=0.2,
                    )
                )

            response = await asyncio.to_thread(fetch_from_gemini)
            raw_output = response.text.strip()
            
            # Pembersihan formatting markdown
            if raw_output.startswith("```json"):
                raw_output = raw_output.replace("```json", "", 1)
                if raw_output.endswith("```"):
                    raw_output = raw_output[::-1].replace("```", "", 1)[::-1]
            elif raw_output.startswith("```"):
                raw_output = raw_output.replace("```", "", 1)
                if raw_output.endswith("```"):
                    raw_output = raw_output[::-1].replace("```", "", 1)[::-1]
                    
            return json.loads(raw_output.strip())

        except Exception as e:
            error_msg = str(e)
            # Jika error adalah 503 (Unavailable) atau 429 (Too Many Requests)
            if "503" in error_msg or "429" in error_msg:
                if attempt < max_retries - 1:
                    sleep_time = base_delay * (2 ** attempt) # Eksponensial: 2, 4, 8 detik
                    print(f"Server AI sibuk. Mencoba lagi dalam {sleep_time} detik... (Percobaan {attempt + 1}/{max_retries})")
                    await asyncio.sleep(sleep_time)
                    continue # Ulangi loop
            
            # Jika bukan 503/429, atau jatah retry sudah habis
            print(f"GenAI SDK Error: {e}")
            return {
                "executive_summary": "Layanan AI konsultan keamanan saat ini sedang sibuk dan tidak dapat diakses setelah beberapa kali percobaan.",
                "technical_summary": f"Fallback aktif. Kesalahan teknis pada SDK: {error_msg}"
            }

# ==========================================
# MODUL PEMINDAI PASIF
# ==========================================
async def scan_target_logic(url: str) -> dict:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed_url = urlparse(url)
    base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
    path_scanned = parsed_url.path if parsed_url.path else "/"
    
    vulnerabilities = []
    vuln_id_counter = 1
    security_score = 100

    try:
        async with httpx.AsyncClient(timeout=7.0, follow_redirects=True) as client:
            response = await client.get(url)
            headers = response.headers

            header_checks = [
                {
                    "name": "Strict-Transport-Security (HSTS)",
                    "header": "Strict-Transport-Security",
                    "severity": "Kritis",
                    "deduction": 20,
                    "desc": "Header HSTS tidak aktif. Hal ini memungkinkan penyerang melakukan downgrade attack (HTTPS ke HTTP)."
                },
                {
                    "name": "Content-Security-Policy (CSP)",
                    "header": "Content-Security-Policy",
                    "severity": "Tinggi",
                    "deduction": 15,
                    "desc": "Header CSP tidak ditemukan. Aplikasi rentan terhadap eksekusi skrip berbahaya via Cross-Site Scripting (XSS)."
                },
                {
                    "name": "X-Frame-Options",
                    "header": "X-Frame-Options",
                    "severity": "Sedang",
                    "deduction": 10,
                    "desc": "Header X-Frame-Options tidak dikonfigurasi, membuka celah serangan Clickjacking."
                }
            ]

            for check in header_checks:
                if check["header"] not in headers:
                    vulnerabilities.append({
                        "id": f"v{vuln_id_counter}",
                        "name": f"Missing Security Header: {check['name']}",
                        "severity": check["severity"],
                        "path": path_scanned,
                        "desc": check["desc"]
                    })
                    vuln_id_counter += 1
                    security_score -= check["deduction"]

            if parsed_url.query:
                vulnerabilities.append({
                    "id": f"v{vuln_id_counter}",
                    "name": "URL Parameter Enumeration (Potential Injection Vector)",
                    "severity": "Rendah",
                    "path": f"{path_scanned}?{parsed_url.query}",
                    "desc": "Ditemukan parameter kueri dinamis. Titik ini rentan terhadap injeksi (SQLi/XSS) jika validasi server tidak ketat."
                })
                vuln_id_counter += 1
                security_score -= 5

            public_files = [
                {"path": "/robots.txt", "name": "Exposed robots.txt"},
                {"path": "/.well-known/security.txt", "name": "Exposed security.txt"}
            ]

            for file_info in public_files:
                try:
                    file_url = f"{base_url}{file_info['path']}"
                    file_response = await client.get(file_url)
                    if file_response.status_code == 200:
                        vulnerabilities.append({
                            "id": f"v{vuln_id_counter}",
                            "name": f"Public File Exposure: {file_info['name']}",
                            "severity": "Rendah",
                            "path": file_info["path"],
                            "desc": f"File {file_info['path']} terekspos secara publik."
                        })
                        vuln_id_counter += 1
                        security_score -= 5
                except httpx.RequestError:
                    continue

    except Exception:
        security_score = 0

    final_score = max(0, security_score)

    return {
        "target_url": url,
        "score": final_score,
        "vulnerabilities": vulnerabilities
    }

# ==========================================
# ENDPOINT UTAMA
# ==========================================
@app.post("/api/scan")
async def scan_target(request: ScanRequest):
    if not request.url:
        raise HTTPException(status_code=400, detail="URL target tidak boleh kosong.")

    try:
        scan_results = await scan_target_logic(request.url)
        
        if scan_results["score"] == 0 and not scan_results["vulnerabilities"]:
             raise HTTPException(status_code=502, detail="Gagal terhubung ke host target.")
        
        ai_report = await generate_ai_report(scan_results["vulnerabilities"])
        scan_results["ai_report"] = ai_report
        
        return scan_results

    except HTTPException as e:
        raise e
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Terjadi kesalahan internal: {str(e)}")