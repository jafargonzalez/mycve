from fastapi.testclient import TestClient
import agent.app as app_mod
c = TestClient(app_mod.app)
r = c.get("/")
print("GET / ->", r.status_code, len(r.content))
