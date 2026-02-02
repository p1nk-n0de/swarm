import asyncio
import logging
import json
import redis.asyncio as redis

# Configure logging
logger = logging.getLogger("DATA_PIPELINE")

class DataPipeline:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.running = False
        self.targets = [
            "https://hackerone.com/security",
            "https://github.com/bug-bounty-target",
            "https://gitlab.com/vulnerable-repo",
            "https://etherscan.io/address/0x1234567890abcdef",
            "https://defiprotocol.com/api/v1"
        ]

    async def start(self):
        """Starts the data ingestion stream."""
        self.running = True
        logger.info({"event": "data_pipeline_started"})
        asyncio.create_task(self.stream_targets())

    async def stream_targets(self):
        """ continuously feeds targets into the system queue """
        while self.running:
            try:
                # In a real scenario, this would fetch from an API
                # For now, we ensure the target queue is never empty
                current_depth = await self.redis.llen("target_queue")
                if current_depth < 50:
                    for target in self.targets:
                        await self.redis.lpush("target_queue", target)
                    # logger.info(f"Refilled target queue. Current depth: {current_depth}")
                
                await asyncio.sleep(10)
            except Exception as e:
                logger.error(f"Data pipeline error: {e}")
                await asyncio.sleep(5)

    async def stop(self):
        self.running = False
