# LEVIATHAN V2-NEURAL

> **Sovereign Cyber-Capital Engine**: Autonomous Bug Bounty Hunting Swarm  
> **Optimized for Apple Silicon M4 Pro (24GB Unified Memory)**

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-green.svg)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](https://www.docker.com/)

---

## 📋 Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Features](#features)
- [Quick Start](#quick-start)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [API Documentation](#api-documentation)
- [Monitoring](#monitoring)
- [Development](#development)
- [Production Deployment](#production-deployment)
- [Troubleshooting](#troubleshooting)
- [Performance Tuning](#performance-tuning)
- [Security](#security)
- [License](#license)

---

## 🎯 Overview

Leviathan V2-Neural is a **fully autonomous bug bounty hunting system** that:

- **Discovers vulnerabilities** across GitHub, GitLab, Ethereum, npm, and web targets
- **Verifies findings** using a 3-stage LLM pipeline (Mistral → Mixtral → DeepSeek-R1)
- **Learns and adapts** via vector memory and LoRA fine-tuning
- **Maximizes hardware utilization** through intelligent workload rotation
- **Estimates bounties** and optimizes platform submission

### Key Metrics

- **20 specialized agents** covering all major vulnerability classes
- **3-stage verification** with >90% false positive filtering
- **85%+ hardware utilization** maintained via dynamic workload rotation
- **Self-learning** through trajectory recording and pattern extraction
- **Real-time monitoring** via FastAPI + Prometheus + Grafana

---

## 🏗️ Architecture


### Component Breakdown

1. **Orchestrator** (`orchestrator.py`)
   - Agent lifecycle management
   - Resource monitoring and rotation
   - Dynamic agent spawning/killing based on ROI

2. **Agent Swarm** (`agents.py`)
   - 20 specialized agents for different vulnerability types
   - Real API integrations (GitLab, GitHub, Ethereum, npm)
   - Rate-limited scanning with exponential backoff

3. **Verification Pipeline** (`verification_pipeline.py`)
   - Stage 1: Mistral 7B triage (filters 70% noise)
   - Stage 2: Mixtral 8x7B exploitability analysis
   - Stage 3: DeepSeek-R1 14B bounty worthiness
   - Consensus mechanism with weighted voting

4. **Learning Engine** (`learning_engine.py`)
   - ChromaDB vector memory (nomic-embed-text)
   - Trajectory recording and pattern extraction
   - MLX-based LoRA training on Apple Silicon
   - ROI-based agent reallocation

5. **Data Pipeline** (`data_pipeline.py`)
   - GitHub Security Advisory monitoring
   - Ethereum mempool tracking
   - Bug bounty platform integrations
   - Duplicate detection

6. **Dashboard** (`dashboard.py`)
   - FastAPI REST API + WebSocket
   - Prometheus metrics export
   - Rich terminal UI
   - Grafana dashboards

---

## ✨ Features

### Autonomous Operation
- **Zero human intervention** required for scanning and verification
- **Self-healing** agent swarm with automatic replacement
- **Adaptive learning** from successful patterns
- **24/7 operation** with systemd integration

### Intelligent Verification
- **3-stage LLM pipeline** eliminates false positives
- **Consensus mechanism** requires all stages to agree
- **Confidence scoring** from 0-100 per finding
- **Automated PoC generation** for verified vulnerabilities

### Hardware Optimization
- **>85% CPU utilization** via workload rotation
- **Strict memory budgets** for 24GB M4 Pro
- **Unified Memory Architecture** awareness
- **MLX native** for Apple Silicon acceleration

### Monetization Intelligence
- **Platform-specific bounty estimation** (HackerOne, Bugcrowd, etc.)
- **Duplicate detection** via fingerprinting
- **Submission readiness scoring**
- **Automated report generation**

### Observability
- **Real-time terminal dashboard** with Rich
- **Prometheus metrics** for all components
- **Grafana dashboards** for visualization
- **WebSocket live updates**
- **Health check endpoints**

---

## 🚀 Quick Start

### Prerequisites

- **Apple Silicon Mac** (M1/M2/M3/M4) with 24GB+ RAM
- **Docker** and **Docker Compose**
- **API Tokens**: GitLab, GitHub (required for full functionality)

### 1-Minute Setup

```bash
# Clone repository
git clone https://github.com/yourusername/leviathan-v2-neural.git
cd leviathan-v2-neural

# Setup (pulls models, builds containers, starts services)
chmod +x setup.sh
./setup.sh

# Access dashboards
# API:        http://localhost:8000
# Grafana:    http://localhost:3000 (admin/leviathan)
# Prometheus: http://localhost:9090
