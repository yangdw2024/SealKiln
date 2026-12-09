from fastapi import FastAPI
from control_plane.adapters.afdian import router as afdian_router
from control_plane.adapters.douyin_feige import router as douyin_router
from control_plane.adapters.web_webhook import router as web_router
from control_plane.adapters.global_commerce import router as global_commerce_router
from control_plane.adapters.xianyu_bridge import router as xianyu_router
from control_plane.admin import router as admin_router
from control_plane.db import init_db

app = FastAPI(title="Order Adapters & Admin Console")
init_db()
app.include_router(web_router)
app.include_router(douyin_router)
app.include_router(xianyu_router)
app.include_router(global_commerce_router)
app.include_router(afdian_router)
app.include_router(admin_router)


@app.get("/health")
def health():
    return {"ok": True, "service": "webhook_server"}
