import asyncio
import logging
import json
import psutil
import redis.asyncio as redis
from typing import Dict, List, Any
from agents import (
    GitLabHydraAgent, GitHubKrakenAgent, EVMSentinelAgent,
    XSSSpecialistAgent, SQLiSpecialistAgent, IDORHunterAgent,
    HuntrScannerAgent
)

# Configure logging
logger = logging.getLogger("ORCHESTRATOR")

class RedisManager:
    """Wrapper class to provide compatibility with existing pipelines."""
    def __init__(self, host, port):
        self.redis = redis.Redis(host=host, port=port, decode_responses=True)

    async def ping(self):
        return await self.redis.ping()

    async def set(self, key, value):
        return await self.redis.set(key, value)
    
    async def get(self, key):
        return await self.redis.get(key)

    async def incr(self, key, amount=1):
        return await self.redis.incr(key, amount)
    
    async def decr(self, key, amount=1):
        return await self.redis.decr(key, amount)

    async def lpush(self, key, value):
        return await self.redis.lpush(key, value)

    async def brpop(self, key, timeout=0):
        return await self.redis.brpop(key, timeout)

    async def llen(self, key):
        return await self.redis.llen(key)
    
    async def lrange(self, key, start, end):
        return await self.redis.lrange(key, start, end)

    async def close(self):
        await self.redis.close()

class Orchestrator:
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.redis = None
        self.agents = {}
        self.running = False
        
        # Agent Registry
        self.agent_classes = {
            "gitlab_hydra": GitLabHydraAgent,
            "github_kraken": GitHubKrakenAgent,
            "evm_sentinel": EVMSentinelAgent,
            "xss_specialist": XSSSpecialistAgent,
            "sqli_specialist": SQLiSpecialistAgent,
            "idor_hunter": IDORHunterAgent,
            "huntr_scanner": HuntrScannerAgent
        }

    async def initialize(self):
        """Connects to Redis and clears old state."""
        logger.info({"event": "orchestrator_init_start"})
        try:
            # Use the Wrapper Class
            self.redis = RedisManager(
                host=self.config["redis_host"],
                port=self.config["redis_port"]
            )
            await self.redis.ping()
            logger.info({"event": "redis_connected", "host": self.config["redis_host"]})
            
            # Reset active agent count
            await self.redis.set("stats:active_agents", 0)
            
            # Spawn initial fleet
            await self.spawn_agents(self.config["agent_count"])
            
            logger.info({"event": "orchestrator_init_complete"})
            self.running = True
            
        except Exception as e:
            logger.error(f"Orchestrator initialization failed: {e}")
            raise e

    async def spawn_agents(self, count: int):
        """Spawns agents until the target count is reached."""
        current_count = len(self.agents)
        to_spawn = count - current_count
        
        if to_spawn <= 0:
            return

        agent_types = list(self.agent_classes.keys())
        
        for i in range(to_spawn):
            # Round-robin selection of agent types
            agent_type = agent_types[i % len(agent_types)]
            agent_id = f"{agent_type}_{i}_{id(self)}"
            
            try:
                # Instantiate the agent
                agent_cls = self.agent_classes[agent_type]
                agent = agent_cls(agent_id, self.redis)
                
                # Start the agent loop
                task = asyncio.create_task(agent.run())
                self.agents[agent_id] = task
                
                logger.info({"event": "agent_spawned", "agent_id": agent_id, "type": agent_type})
                await self.redis.incr("stats:active_agents")
                
            except Exception as e:
                logger.error(f"Failed to spawn agent {agent_type}: {e}")

    async def monitor_and_scale(self):
        """Checks system health and scales agents based on CPU usage."""
        if not self.running:
            return

        # 1. Check Hardware
        cpu_percent = psutil.cpu_percent()
        ram_percent = psutil.virtual_memory().percent
        
        # Log metrics to Redis for Dashboard
        await self.redis.set("metrics:cpu_usage", cpu_percent)
        await self.redis.set("metrics:ram_usage", ram_percent)
        
        # 2. Auto-Scaling Logic (M4 Pro Optimization)
        target_cpu = self.config.get("target_cpu_utilization", 85.0)
        
        if cpu_percent < (target_cpu - 10):
            # We have headroom! Spawn more workers.
            logger.info(f"CPU is idle ({cpu_percent}%), spawning reinforcement agent...")
            await self.spawn_agents(len(self.agents) + 1)
            
        elif cpu_percent > 95:
            # We are redlining. Kill an agent to prevent crash.
            if self.agents:
                victim_id = list(self.agents.keys())[-1]
                self.agents[victim_id].cancel()
                del self.agents[victim_id]
                await self.redis.decr("stats:active_agents")
                logger.warning(f"CPU overload ({cpu_percent}%), killed agent {victim_id}")

    async def close(self):
        """Cleanup."""
        self.running = False
        for task in self.agents.values():
            task.cancel()
        if self.redis:
            await self.redis.close()
