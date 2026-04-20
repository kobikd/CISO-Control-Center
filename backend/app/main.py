from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from app.auth.router import router as auth_router
from app.auth.middleware import get_current_user

app = FastAPI(title="CISO Control Center API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)

# API v1 router — routes added in Tasks 7-9
from fastapi import APIRouter
api_v1 = APIRouter(prefix="/api/v1", dependencies=[Depends(get_current_user)])

# Placeholder stub so auth middleware fires before Task 7 adds the real assets router
@api_v1.get("/assets")
async def assets_stub():
    return []

app.include_router(api_v1)
