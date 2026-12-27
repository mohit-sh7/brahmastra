# Benchmarks: Brahmastra vs OWASP ZAP

> **Status:** Live **OWASP Juice Shop** and **DVWA** benchmark runs against **OWASP ZAP** are **not yet populated** because this build environment has no outbound Docker/registry access. Run the commands below on a Docker-enabled machine to reproduce and publish real numbers without fabrication.

## Reproducible Commands

### 1. OWASP Juice Shop
```bash
docker run -d --name juice -p 3000:3000 bkimminich/juice-shop

# Brahmastra (passive + active staging scan)
python3 cli.py \
  --url http://localhost:3000 \
  --confirm-ownership \
  --out benchmarks/brahmastra-juice.json

# OWASP ZAP baseline
docker run --rm --network host -v "$(pwd)/benchmarks:/zap/wrk:rw" \
  ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
  -t http://localhost:3000 -J zap-juice.json

# Compare CWE coverage
python3 benchmarks/run_benchmark.py \
  --brahmastra benchmarks/brahmastra-juice.json \
  --zap benchmarks/zap-juice.json \
  --expected-cwes CWE-79,CWE-89,CWE-639,CWE-693,CWE-1021,CWE-614,CWE-942
```

### 2. DVWA
```bash
docker run -d --name dvwa -p 8081:80 vulnerables/web-dvwa

python3 cli.py \
  --url http://localhost:8081 \
  --confirm-ownership \
  --out benchmarks/brahmastra-dvwa.json

docker run --rm --network host -v "$(pwd)/benchmarks:/zap/wrk:rw" \
  ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
  -t http://localhost:8081 -J zap-dvwa.json

python3 benchmarks/run_benchmark.py \
  --brahmastra benchmarks/brahmastra-dvwa.json \
  --zap benchmarks/zap-dvwa.json
```

## Results Table (To Be Populated From Real Runs)

| Target | Scanner | Caught | Missed | False Positives | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| OWASP Juice Shop | Brahmastra | *pending* | *pending* | *pending* | Run above command in Docker-enabled env |
| OWASP Juice Shop | OWASP ZAP | *pending* | *pending* | *pending* | Run above command in Docker-enabled env |
| DVWA | Brahmastra | *pending* | *pending* | *pending* | Run above command in Docker-enabled env |
| DVWA | OWASP ZAP | *pending* | *pending* | *pending* | Run above command in Docker-enabled env |
