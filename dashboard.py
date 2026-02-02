import asyncio
import logging
import json
from fastapi import FastAPI
from fastapi.responses import JSONResponse
import uvicorn
import redis.asyncio as redis

# Configure logging
logger = logging.getLogger("DASHBOARD")

class Dashboard:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.app = FastAPI(title="Leviathan Dashboard API")
        self.setup_routes()

    def setup_routes(self):
        @self.app.get("/health")
        async def health():
            return {"status": "healthy", "system": "Leviathan V2-Neural"}

        @self.app.get("/stats")
        async def get_stats():
            try:
                # Fetch raw metrics from Redis
                total_bounty = await self.redis.get("stats:total_bounty_value") or 0
                verified_count = await self.redis.get("stats:verified_count") or 0
                active_agents = await self.redis.get("stats:active_agents") or 0
                queue_depth = await self.redis.llen("finding_queue") or 0
                
                return {
                    "total_bounty": int(total_bounty),
                    "verified_findings": int(verified_count),
                    "active_agents": int(active_agents),
                    "queue_depth": int(queue_depth)
                }
            except Exception as e:
                logger.error(f"Stats error: {e}")
                return {"error": str(e)}

        @self.app.get("/findings/recent")
        async def get_recent_findings():
            try:
                # Fetch last 10 verified findings
                findings = await self.redis.lrange("verified_findings", 0, 9)
                return [json.loads(f) for f in findings]
            except Exception as e:
                return []

    async def start(self, host="0.0.0.0", port=8000):
        """Starts the FastAPI server"""
        logger.info(f"Dashboard API starting on {host}:{port}")
        config = uvicorn.Config(self.app, host=host, port=port, log_level="error")
        server = uvicorn.Server(config)
        await server.serve()
