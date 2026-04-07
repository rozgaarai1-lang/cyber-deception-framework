from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.models.database import init_db
from app.routers import health
from app.routers import honeypots
from app.routers import segments
from app.routers import suggestions


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="Cyber Deception Framework",
    description="API for the Cyber Deception Framework",
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(health.router, prefix="/api")
app.include_router(segments.router, prefix="/api")
app.include_router(honeypots.router, prefix="/api")
app.include_router(suggestions.router, prefix="/api")
