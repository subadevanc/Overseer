import overseer_engine as engine


def scaled(bundle, name):
    return bundle["scaler"].transform([engine.DEMO_SCENARIOS[name]])[0].tolist()


# ── Model ─────────────────────────────────────────────────────────────────────

def test_prediction_shape(bundle):
    r = engine.predict_one(scaled(bundle, "dos_syn"), bundle)
    assert 0.0 <= r["threat_score"] <= 1.0
    assert set(r["scores"]) == {"random_forest", "gradient_boost", "autoencoder"}
    assert len(r["xai_top_features"]) == 10
    assert r["soar_actions"] == engine.SOAR_ACTIONS[r["attack_family"]]


def test_dos_scores_above_normal(bundle):
    dos = engine.predict_one(scaled(bundle, "dos_syn"), bundle)
    normal = engine.predict_one(scaled(bundle, "normal"), bundle)
    assert dos["is_threat"]
    assert dos["threat_score"] > normal["threat_score"]


def test_every_kdd_label_has_a_family():
    for family in set(engine.KDD_ATTACK_MAP.values()):
        assert family in engine.ATTACK_LABELS
        assert engine.ATTACK_LABELS[family] in engine.SOAR_ACTIONS


# ── API ───────────────────────────────────────────────────────────────────────

def test_health(client):
    assert client.get("/health").get_json()["status"] == "online"


def test_predict(client):
    r = client.post("/predict", json={"features": engine.DEMO_SCENARIOS["normal"]})
    assert r.status_code == 200
    assert "threat_score" in r.get_json()
    assert client.get("/stats").get_json()["total_predictions"] == 1


def test_predict_rejects_bad_input(client):
    assert client.post("/predict", json={"features": [1, 2, 3]}).status_code == 400
    assert client.post("/predict", json={"features": ["x"] * 41}).status_code == 400
    assert client.post("/predict", json={"features": [float("nan")] * 41}).status_code == 400
    assert client.post("/predict", data="not json").status_code == 400


def test_predict_demo(client):
    r = client.post("/predict_demo", json={"scenario": "port_scan"}).get_json()
    assert r["attack_family"] == "Port Scan / Probe"
    assert client.post("/predict_demo", json={"scenario": "nope"}).status_code == 400


def test_inject_alert_is_sanitised(client):
    r = client.post("/inject_alert", json={
        "attack_family": "DNS Tunneling" + "x" * 500,
        "threat_score": 7,
        "src": "10.0.0.5",
        "soar_actions": ["BLOCK_IP"] * 50,
        "timestamp": 1e20,
    })
    assert r.status_code == 200
    alert = client.get("/stats").get_json()["recent_alerts"][-1]
    assert len(alert["family"]) <= 60
    assert alert["score"] == 1.0
    assert len(alert["soar"]) == 10
    assert alert["timestamp"] < 1e12


def test_inject_alert_rejects_bad_src(client):
    r = client.post("/inject_alert", json={"src": "<script>", "attack_family": "x"})
    assert r.status_code == 400


def test_token_required_when_set(token_client):
    body = {"features": engine.DEMO_SCENARIOS["normal"]}
    assert token_client.post("/predict", json=body).status_code == 401
    assert token_client.post("/inject_alert", json={}).status_code == 401
    ok = token_client.post("/predict", json=body, headers={"X-Overseer-Token": "test-token"})
    assert ok.status_code == 200
    assert token_client.get("/health").status_code == 200


# ── Threat intel and alerts ───────────────────────────────────────────────────

def test_otx_skips_private_and_invalid(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("no network call expected")
    monkeypatch.setattr(engine.urllib.request, "urlopen", boom)
    assert engine.otx_enrich("172.16.4.2")["private"] is True
    assert engine.otx_enrich("127.0.0.1")["private"] is True
    assert "error" in engine.otx_enrich("../../etc/passwd")


def test_email_skipped_without_smtp(monkeypatch):
    monkeypatch.setattr(engine, "SMTP_SENDER", "")
    def boom(*a, **k):
        raise AssertionError("SMTP should not be used")
    monkeypatch.setattr(engine.smtplib, "SMTP_SSL", boom)
    engine.send_threat_email("DoS/DDoS", "1.2.3.4", 0.9, ["BLOCK_IP"])


def test_email_escapes_html(monkeypatch):
    sent = {}

    class FakeSMTP:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def login(self, *a): pass
        def sendmail(self, frm, to, msg): sent["msg"] = msg

    monkeypatch.setattr(engine, "SMTP_SENDER", "a@example.com")
    monkeypatch.setattr(engine, "SMTP_RECEIVER", "b@example.com")
    monkeypatch.setattr(engine, "SMTP_PASSWORD", "x")
    monkeypatch.setattr(engine.smtplib, "SMTP_SSL", FakeSMTP)
    engine._email_last_sent.clear()
    engine.send_threat_email("<img src=x onerror=alert(1)>", "1.2.3.4", 0.9, ["BLOCK_IP"])
    assert "<img" not in sent["msg"]
