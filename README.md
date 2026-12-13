# OverSeer

**Machine-learning intrusion detection for a home attack lab.** OverSeer sniffs traffic between an attacker VM and a vulnerable target, scores each flow with an ensemble model, explains the score, and answers with real `iptables` blocks.

Built by Flaggers United.

![CI](https://github.com/subadevanc/Overseer/actions/workflows/ci.yml/badge.svg)

## How it works

```
 Parrot OS (attacker)              Windows host                     Browser
 ┌───────────────────────┐   POST  ┌──────────────────────────┐ GET  ┌────────────────────┐
 │ parrot_bridge.py      │ ──────▶ │ overseer_engine.py       │ ◀─── │ overseer_dashboard │
 │  Scapy sniffer        │ /predict│  Flask API on :5000      │/stats│  live alert feed   │
 │  flow → 41 KDD99 feats│ /inject │  RF + GB + autoencoder   │      │  XAI + SOAR log    │
 │  spoof + DNS-tunnel   │  _alert │  feature-importance XAI  │      └────────────────────┘
 │  iptables SOAR blocks │ ◀────── │  OTX lookup, email alert │
 └───────────────────────┘  score  └──────────────────────────┘
            │ attacks (attack_scripts.sh)
            ▼
 Metasploitable (target)
```

1. **Sensor** (`parrot_bridge.py` on Linux, `pcap_bridge.py` on Windows) groups packets into flows and turns each flow into the 41 KDD Cup 99 features.
2. **Engine** (`overseer_engine.py`) scales the features and scores them with three models: Random Forest (45%), Gradient Boosting (35%) and an MLP autoencoder trained only on normal traffic (20%). A score above 0.5 is a threat, and a fourth model names the attack family.
3. **Explain and respond:** every prediction carries its top 10 features and a list of response actions for that family (block IP, rate limit, reset session, isolate host).
4. **Act:** `parrot_bridge.py` applies the blocking actions with `iptables` and removes its rules on exit. It also has rule-based detectors for IP spoofing and DNS tunnelling (Shannon entropy, label length, query rate).
5. **Watch:** the dashboard polls the engine every second. Optional AlienVault OTX lookups enrich public source IPs, and optional Gmail alerts go out per attack family with a 30 second cooldown.

## Detects

| Attack | How it's spotted | Tested with |
| --- | --- | --- |
| DoS / SYN flood | ML model (KDD99 `dos` family) | `hping3` |
| Port scan | ML model plus a fast rule: 15 unique ports from one source | `nmap` |
| Brute force | ML model (`r2l`) | `hydra` |
| Root shell | ML model (`u2r`) | `netcat`, Metasploit |
| IP spoofing | Rule: source outside the lab allow-list | `parrot_bridge.py --demo-spoof` |
| DNS tunnelling | Rule: entropy, length and rate of DNS queries | `parrot_bridge.py --demo-dns` |

## Run it

### Engine and dashboard (any OS, no root)

```bash
git clone https://github.com/subadevanc/Overseer.git
cd Overseer
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python overseer_engine.py --test     # score one demo DoS flow with the bundled model
python overseer_engine.py --serve    # API on http://127.0.0.1:5000
```

Open `overseer_dashboard.html` in a browser. Without sensors it still runs the built-in demo scenarios: `dos_syn`, `dos_udp`, `port_scan`, `brute_force`, `sql_injection`, `reverse_shell` and `normal`.

```bash
curl -X POST localhost:5000/predict_demo -H 'Content-Type: application/json' -d '{"scenario":"port_scan"}'
```

### Full lab

| VM | Role | Address (default) |
| --- | --- | --- |
| Windows host | Engine and dashboard | 192.168.56.1 |
| Metasploitable | Target | 192.168.56.101 |
| Parrot OS | Attacker and sensor | 192.168.56.102 |

All three sit on a VirtualBox host-only network.

```bash
# Windows host: listen on the lab network and require a token from sensors
set OVERSEER_HOST=0.0.0.0
set OVERSEER_API_TOKEN=<long random string>
python overseer_engine.py --serve

# Parrot OS
./overseer_setup.sh                                  # installs Python deps and attack tools
export OVERSEER_API_TOKEN=<same string>
sudo -E python3 parrot_bridge.py                     # sensor + iptables response
OVERSEER_TARGET=192.168.56.101 ./attack_scripts.sh all   # in a second terminal
```

Only run the attack scripts against machines you own.

### Settings

| Variable | Default | Used by |
| --- | --- | --- |
| `OVERSEER_HOST` | `127.0.0.1` | Engine bind address. Use `0.0.0.0` for the lab. |
| `OVERSEER_PORT` | `5000` | Engine port. |
| `OVERSEER_API_TOKEN` | unset | When set, `/predict`, `/inject_alert` and `/report_threat` need it in the `X-Overseer-Token` header. Sensors send it from the same variable. |
| `OVERSEER_IFACE`, `OVERSEER_TARGET`, `OVERSEER_ATTACKER`, `OVERSEER_ENGINE` | lab values above | Sensors. On Windows, `find_iface.py` lists interface names. |
| `OTX_API_KEY` | unset | AlienVault OTX enrichment. Skipped when unset. |
| `SMTP_SENDER`, `SMTP_RECEIVER`, `SMTP_PASSWORD` | unset | Gmail alert emails. Skipped when unset. |

## API

| Method | Path | Body | Returns |
| --- | --- | --- | --- |
| GET | `/health` | | status and uptime |
| GET | `/stats` | | counters, last 20 alerts, email log |
| POST | `/predict` | `{"features": [41 numbers]}` | score, family, per-model scores, top features, actions |
| POST | `/predict_demo` | `{"scenario": "dos_syn"}` | same, for a built-in scenario |
| POST | `/inject_alert` | `{"attack_family", "threat_score", "src", "soar_actions", "detail"}` | adds a rule-based alert to the feed |
| GET | `/otx/<ip>` | | OTX reputation for a public IPv4 address |

## Security of the tool itself

An IDS that anyone can feed is a liability, so the engine:

- binds to localhost unless you choose otherwise, and warns when it listens on the network without a token;
- checks the API token in constant time;
- validates every input: exactly 41 finite numbers, known demo scenarios only, IP-address sources, capped string lengths and list sizes, and a 64 KB body limit;
- escapes alert text in the dashboard and in alert emails, since family names and details can arrive from the network;
- only sends OTX lookups for valid public IPv4 addresses;
- calls `iptables` with argument lists, never a shell, and undoes its own rules on exit.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -v
```

13 tests train a small model from synthetic data, then cover predictions, every API endpoint, input validation, the token check, OTX filtering and email escaping. CI runs them on every push and checks that the bundled model loads.

## Limits

- **Dataset:** KDD Cup 99 is from 1999 and its traffic looks nothing like a modern network. `--train` downloads the real 10% subset when it can and otherwise generates a synthetic stand-in. The bundled `overseer_models.pkl` was trained on that synthetic data, so its near-perfect accuracy says little. Retrain on real data (or on CIC-IDS2017) for honest numbers.
- **Features:** the sensors estimate the KDD99 content features (`hot`, `num_failed_logins`, and so on) from packet headers, which is approximate.
- **Model files:** `joblib` files are pickles. Only load models you trained yourself, and retrain if your scikit-learn version differs.
- **Scope:** a lab prototype, not a production IDS. Blocking acts on the sensor host only.

## Files

| File | What it is |
| --- | --- |
| `overseer_engine.py` | Training, inference and the Flask API |
| `overseer_dashboard.html` | Single-file dashboard |
| `parrot_bridge.py` | Linux sensor with spoofing and DNS-tunnel rules and iptables response |
| `pcap_bridge.py` | Windows sensor (Npcap) |
| `find_iface.py` | Lists Windows capture interfaces |
| `attack_scripts.sh` | Lab attack scenarios: `dos`, `scan`, `brute`, `sqli`, `shell`, `all` |
| `overseer_setup.sh` | Parrot OS setup |
| `overseer_models.pkl` | Bundled trained models |
| `tests/` | pytest suite |

## Roadmap

- Train and report results on CIC-IDS2017 with a proper held-out test set
- Flow features from Zeek instead of hand-built approximations
- Concept-drift detection and scheduled retraining
- Attack-path graphs for lateral movement
