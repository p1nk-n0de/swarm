# Leviathan V2-Neural Dockerfile
# Optimized for Apple Silicon M4 Pro

FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    git \
    curl \
    wget \
    vim \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY orchestrator.py .
COPY agents.py .
COPY verification_pipeline.py .
COPY learning_engine.py .
COPY data_pipeline.py .
COPY dashboard.py .
COPY main.py .

# Create data directories
RUN mkdir -p /app/data/chromadb /app/data/lora_adapters /app/logs

# Expose ports
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Run application
CMD ["python", "main.py", "--headless"]
