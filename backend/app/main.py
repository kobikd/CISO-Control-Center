from fastapi import FastAPI, APIRouter
from fastapi.middleware.cors import CORSMiddleware
from app.auth.router import router as auth_router
from app.api.v1.assets import router as assets_router
from app.api.v1.vulnerabilities import router as vulns_router
from app.api.v1.libraries import router as libraries_router
from app.api.v1.intel import router as intel_router
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.settings import router as settings_router
from app.api.v1.vendors import router as vendors_router
from app.api.v1.teams import router as teams_router
from app.api.v1.web_libraries import router as web_libraries_router

app = FastAPI(title="CISO Control Center API", version="0.1.0")


@app.on_event("startup")
async def _seed_vendor_map():
    from app.database import AsyncSessionLocal
    from app.scanning.seed import seed_default_vendor_map
    async with AsyncSessionLocal() as db:
        await seed_default_vendor_map(db)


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
api_v1.include_router(intel_router)
api_v1.include_router(dashboard_router)
api_v1.include_router(settings_router)
api_v1.include_router(vendors_router)
api_v1.include_router(teams_router)
api_v1.include_router(web_libraries_router)
app.include_router(api_v1)
