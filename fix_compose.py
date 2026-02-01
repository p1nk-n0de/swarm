content = """version: '3.8'
services:
  redis:
    image: redis:7-alpine
    container_name: leviathan-redis
    ports:
      - "6379:6379"
    volumes:
      - redis-/data
    command: redis-server --appendonly yes --maxmemory 4gb --maxmemory-policy allkeys-lru
    restart: unless-stopped
  ollama-mistral:
    image: ollama/ollama:latest
    container_name: leviathan-ollama-1
    ports:
      - "11434:11434"
    volumes:
      - ollama-1-/root/.ollama
    environment:
      - OLLAMA_HOST=0.0.0.0:11434
    restart: unless-stopped
  ollama-mixtral:
    image: ollama/ollama:latest
    container_name: leviathan-ollama-2
    ports:
      - "11435:11434"
    volumes:
      - ollama-2-/root/.ollama
    environment:
      - OLLAMA_HOST=0.0.0.0:11434
    restart: unless-stopped
  ollama-deepseek:
    image: ollama/ollama:latest
    container_name: leviathan-ollama-3
    ports:
      - "11436:11434"
    volumes:
      - ollama-3-/root/.ollama
    environment:
      - OLLAMA_HOST=0.0.0.0:11434
    restart: unless-stopped
  leviathan:
    build: .
    container_name: leviathan-app
    depends_on:
      - redis
      - ollama-mistral
      - ollama-mixtral
      - ollama-deepseek
    ports:
      - "8000:8000"
    volumes:
      - .//app/data
      - ./logs:/app/logs
    environment:
      - REDIS_HOST=redis
      - REDIS_PORT=6379
      - OLLAMA_PORT_1=11434
      - OLLAMA_PORT_2=11435
      - OLLAMA_PORT_3=11436
      - GITLAB_TOKEN=${GITLAB_TOKEN}
      - GITHUB_TOKEN=${GITHUB_TOKEN}
      - ETHERSCAN_API_KEY=${ETHERSCAN_API_KEY}
      - ETHEREUM_RPC=${ETHEREUM_RPC:-https://eth.llamarpc.com}
      - TARGET_CPU=85.0
      - AGENT_COUNT=20
      - HEADLESS=true
    restart: unless-stopped
  prometheus:
    image: prom/prometheus:latest
    container_name: leviathan-prometheus
    ports:
      - "9090:9090"
    volumes:
      - ./prometheus.yml:/etc/prometheus/prometheus.yml
      - prometheus-/prometheus
    command:
      - '--config.file=/etc/prometheus/prometheus.yml'
      - '--storage.tsdb.path=/prometheus'
    restart: unless-stopped
  grafana:
    image: grafana/grafana:latest
    container_name: leviathan-grafana
    ports:
      - "3000:3000"
    volumes:
      - grafana-/var/lib/grafana
    environment:
      - GF_SECURITY_ADMIN_PASSWORD=leviathan
      - GF_USERS_ALLOW_SIGN_UP=false
    restart: unless-stopped
volumes:
  redis-
  ollama-1-
  ollama-2-
  ollama-3-
  prometheus-
  grafana-
networks:
  default:
    name: leviathan-network
"""

with open('docker-compose.yml', 'w') as f:
    f.write(content)

print("Done!")
