import os
from dotenv import load_dotenv
from google import genai

# Muat API Key dari .env
load_dotenv()
api_key = os.getenv("GOOGLE_API_KEY")

if not api_key:
    print("API Key tidak ditemukan!")
    exit()

print(f"Menggunakan API Key: {api_key[:10]}... (disensor)")
print("-" * 40)
print("Daftar SEMUA model yang tersedia:")
print("-" * 40)

try:
    # Inisialisasi SDK baru
    client = genai.Client(api_key=api_key.strip())
    
    # Langsung cetak namanya saja, tanpa filter
    for model in client.models.list():
        print(model.name)
            
    print("-" * 40)
    print("Selesai!")
except Exception as e:
    print(f"Gagal menghubungi server: {e}")