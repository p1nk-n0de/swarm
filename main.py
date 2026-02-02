import asyncio
import logging
import signal
import sys
import json
from typing import Dict, Any

from orchestrator import Orchestrator
from verification_pipeline import VerificationPipeline
from learning_engine import LearningEngine
from data_pipeline import DataPipeline
from dashboard import Dashboard

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='{"timestamp":"%(asctime)s","level":"%(levelname)s","component":"%(name)s","message":%(message)s}',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger("MAIN")

class LeviathanSystem:
    def __init__(self, config_path: str = "config.json"):
        self.config = self._load_config()
        self.running = False
        
        # Initialize components
        self.orchestrator = Orchestrator(self.config)
        
        # FIXED: Initialize pipeline with ONLY redis_client (Matches new definition)
        self.verification_pipeline = VerificationPipeline(self.orchestrator.redis)
        
        self.learning_engine = LearningEngine(self.orchestrator.redis)
        self.data_pipeline = DataPipeline(self.orchestrator.redis)
        self.dashboard = Dashboard(self.orchestrator.redis)

    def _load_config(self) -> Dict[str, Any]:
        return {
            "redis_host": "redis",
            "redis_port": 6379,
            "ollama_ports": [11434, 11435, 11436],
            "agent_count": 20,
            "verification_workers": 3, # Optimized for M4 Pro (3 workers + Main thread)
            "target_cpu_utilization": 90.0,
            "api_port": 8000
        }

    async def start(self):
        logger.info("Initializing Leviathan V2-Neural system...")
        self.running = True
        
        # 1. Start Orchestrator (Redis connection)
        await self.orchestrator.initialize()
        
        # 2. Start Data Pipelines (Feed the system)
        await self.data_pipeline.start()
        
        # 3. Start Verification Workers (The Money Makers)
        # FIXED: Calling the restored method
        self.verification_pipeline.run_workers(self.config['verification_workers'])
        
        # 4. Start Dashboard API
        # We run this as a background task
        asyncio.create_task(self.dashboard.start())
        
        logger.info("All systems GO. Hunting active.")
        
        # Main Loop: Monitor and Scale
        while self.running:
            try:
                # Log health and scale agents if CPU allows
                await self.orchestrator.monitor_and_scale()
                await asyncio.sleep(5)
            except Exception as e:
                logger.error(f"Main loop error: {e}")
                await asyncio.sleep(5)

    async def shutdown(self):
        logger.info("Shutting down...")
        self.running = False
        await self.verification_pipeline.close()
        await self.orchestrator.close()

async def main():
    system = LeviathanSystem()
    
    # Handle shutdown signals
    loop = asyncio.get_running_loop()
    stop = loop.create_future()
    loop.add_signal_handler(signal.SIGTERM, stop.set_result, None)
    
    try:
        await system.start()
        # Keep alive until signal
        await stop
    except Exception as e:
        logger.error(f"Fatal error: {e}")
    finally:
        await system.shutdown()

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
