"""
Punto de entrada de la API.

Ejecutar en desarrollo:
    pip install -r requirements.txt
    uvicorn main:app --reload --port 8000

Documentación interactiva (Swagger) disponible en:
    http://localhost:8000/docs
"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers import passwords

app = FastAPI(
    title="Password Toolkit API",
    description="API para generar contraseñas seguras y analizar su fortaleza.",
    version="1.0.0",
)

# Angular corre por defecto en localhost:4200 durante desarrollo
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:4200"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(passwords.router)


@app.get("/health")
def health_check():
    return {"status": "ok"}
