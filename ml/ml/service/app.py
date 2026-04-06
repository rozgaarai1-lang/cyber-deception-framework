from contextlib import asynccontextmanager

from fastapi import FastAPI

from ml.service.dependencies import ARTIFACTS_DIR, model_store
from ml.service.routes import router


@asynccontextmanager
async def lifespan(app: FastAPI):
    model_store.load_all()
    yield


def create_app() -> FastAPI:
    application = FastAPI(
        title="Cyber Deception ML Service",
        version="0.1.0",
        lifespan=lifespan,
    )
    application.include_router(router)
    return application


app = create_app()
