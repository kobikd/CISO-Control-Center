from fastapi import FastAPI, APIRouter
from fastapi.middleware.cors import CORSMiddleware
from app.auth.router import router as auth_router
from app.api.v1.assets import router as assets_router
from app.api.v1.vulnerabilities import router as vulns_router
from app.api.v1.libraries import router as libraries_router

app = FastAPI(title="CISO Control Center API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)

api_v1 = APIRouter(prefix="/api/v1")
api_v1.include_router(assets_router)
api_v1.include_router(vulns_router)
api_v1.include_router(libraries_router)
app.include_router(api_v1)
