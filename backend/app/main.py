from fastapi import FastAPI
from app.routers import health

app = FastAPI(
    title="Cyber Deception Framework",
    description="API for the Cyber Deception Framework",
    version="0.1.0",
)

app.include_router(health.router, prefix="/api")
