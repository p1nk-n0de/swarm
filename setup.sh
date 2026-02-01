#!/bin/bash
# Leviathan V2-Neural Setup Script

set -e

echo "╔═══════════════════════════════════════════════════════════════════╗"
echo "║ LEVIATHAN V2-NEURAL - Automated Setup                            ║"
echo "╚═══════════════════════════════════════════════════════════════════╝"
echo ""

# Check for Docker
if ! command -v docker &> /dev/null; then
    echo "[!] Docker not found. Please install Docker first."
    exit 1
fi

# Check for Docker Compose
if ! command -v docker-compose &> /dev/null; then
    echo "[!] Docker Compose not found. Please install Docker Compose first."
    exit 1
fi

# Create .env if not exists
if [ ! -f .env ]; then
    echo "[*] Creating .env file from template..."
    cp .env.example .env
    echo "[!] Please edit .env and add your API tokens before running."
    echo ""
    read -p "Press Enter to continue after editing .env..."
fi

# Create directories
echo "[*] Creating data directories..."
mkdir -p data/chromadb data/lora_adapters logs grafana-dashboards

# Pull Docker images
echo "[*] Pulling Docker images..."
docker-compose pull

# Build application
echo "[*] Building Leviathan application..."
docker-compose build

# Start services
echo "[*] Starting services..."
docker-compose up -d redis
sleep 5

echo "[*] Starting Ollama instances (this may take a while)..."
docker-compose up -d ollama-mistral ollama-mixtral ollama-deepseek
sleep 30

echo "[*] Pulling LLM models..."
docker exec leviathan-ollama-1 ollama pull mistral:latest
docker exec leviathan-ollama-2 ollama pull mixtral:8x7b-instruct-v0.1-q4_K_M
docker exec leviathan-ollama-3 ollama pull deepseek-r1:14b

echo "[*] Starting monitoring stack..."
docker-compose up -d prometheus grafana

echo "[*] Starting main Leviathan application..."
docker-compose up -d leviathan

echo ""
echo "╔═══════════════════════════════════════════════════════════════════╗"
echo "║ SETUP COMPLETE                                                    ║"
echo "╠═══════════════════════════════════════════════════════════════════╣"
echo "║ API Dashboard:    http://localhost:8000                           ║"
echo "║ Prometheus:       http://localhost:9090                           ║"
echo "║ Grafana:          http://localhost:3000 (admin/leviathan)         ║"
echo "║                                                                   ║"
echo "║ View logs:        docker-compose logs -f leviathan                ║"
echo "║ Stop system:      docker-compose down                             ║"
echo "║ Full reset:       docker-compose down -v                          ║"
echo "╚═══════════════════════════════════════════════════════════════════╝"
echo ""
