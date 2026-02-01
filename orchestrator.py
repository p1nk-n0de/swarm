#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
LEVIATHAN V2-NEURAL: CORE ORCHESTRATOR
═══════════════════════════════════════════════════════════════════════════

Architecture:
┌─────────────────────────────────────────────────────────────────────────┐
│ RESOURCE MANAGER (24GB M4 Pro)                                          │
│  ├─ 10GB: LLM Models (Mistral 7B, Mixtral 8x7B, DeepSeek-R1)           │
│  ├─ 4GB: Context Buffers & Embeddings                                   │
│  ├─ 4GB: System & Redis                                                 │
│  ├─ 2GB: Safety Buffer                                                  │
│  └─ 4GB: Agent Workloads (Rotating)                                     │
└─────────────────────────────────────────────────────────────────────────┘

Workload Rotation Strategy:
  → When Agent A finishes: Start Agent B
  → When LLM inference completes: Start next verification
  → When scan completes: Start learning cycle
  → ALWAYS maintain >85% hardware utilization
"""

import asyncio
import time
import json
import os
import psutil
import hashlib
import logging
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from enum import Enum
import redis.asyncio as redis
from contextlib import asynccontextmanager
import signal
import sys

# Structured JSON logging
logging.basicConfig(
    level=logging.INFO,
    format='{"timestamp":"%(asctime)s","level":"%(levelname)s","component":"%(name)s","message":%(message)s}',
    handlers=[
        logging.FileHandler('leviathan.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("ORCHESTRATOR")

# ═══════════════════════════════════════════════════════════════════════════
# ENUMS & DATA STRUCTURES
# ═══════════════════════════════════════════════════════════════════════════

class AgentType(Enum):
    """Specialized agent types"""
    GITLAB_HYDRA = "gitlab_hydra"
    GITHUB_KRAKEN = "github_kraken"
    EVM_SENTINEL = "evm_sentinel"
    XSS_SPECIALIST = "xss_specialist"
    SQLI_SPECIALIST = "sqli_specialist"
    IDOR_HUNTER = "idor_hunter"
    SSRF_SCANNER = "ssrf_scanner"
    AUTH_BYPASS = "auth_bypass"
    RACE_CONDITION = "race_condition"
    HUNTR_SCANNER = "huntr_scanner"
    BUSINESS_LOGIC = "business_logic"
    API_FUZZER = "api_fuzzer"
    DESERIALIZATION = "deserialization"
    XXE_HUNTER = "xxe_hunter"
    CRYPTO_ANALYZER = "crypto_analyzer"
    LFI_RFI = "lfi_rfi"
    GRAPHQL_SCANNER = "graphql_scanner"
    WEBSOCKET_TESTER = "websocket_tester"
    JWT_ANALYZER = "jwt_analyzer"
    OAUTH_TESTER = "oauth_tester"

class VulnType(Enum):
    """Vulnerability classifications"""
    SECRET_LEAK = "SECRET_LEAK"
    SQLI = "SQLI"
    XSS = "XSS"
    SSRF = "SSRF"
    IDOR = "IDOR"
    RCE = "RCE"
    AUTH_BYPASS = "AUTH_BYPASS"
    XXE = "XXE"
    RACE_CONDITION = "RACE_CONDITION"
    CRYPTO_FLAW = "CRYPTO_FLAW"
    SMART_CONTRACT = "SMART_CONTRACT"
    BUSINESS_LOGIC = "BUSINESS_LOGIC"
    DESERIALIZATION = "DESERIALIZATION"
    LFI = "LFI"
    RFI = "RFI"
    GRAPHQL_INJECTION = "GRAPHQL_INJECTION"
    JWT_VULN = "JWT_VULN"
    OAUTH_FLAW = "OAUTH_FLAW"

class WorkloadState(Enum):
    """Workload states for rotation"""
    IDLE = "idle"
    SCANNING = "scanning"
    VERIFYING = "verifying"
    LEARNING = "learning"
    REPORTING = "reporting"

@dataclass
class Finding:
    """Structured finding data"""
    id: str
    agent_id: str
    agent_type: AgentType
    vuln_type: VulnType
    target: str
    payload: str
    evidence: Dict[str, Any]
    confidence: float
    severity: str
    timestamp: float
    verified: bool = False
    exploitable: bool = False
    bounty_estimate: int = 0
    submission_ready: float = 0.0
    platforms: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict:
        """Convert to dict for Redis storage"""
        data = asdict(self)
        data['agent_type'] = self.agent_type.value
        data['vuln_type'] = self.vuln_type.value
        return data
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'Finding':
        """Reconstruct from dict"""
        data['agent_type'] = AgentType(data['agent_type'])
        data['vuln_type'] = VulnType(data['vuln_type'])
        return cls(**data)

@dataclass
class AgentMetrics:
    """Performance metrics for each agent"""
    agent_id: str
    agent_type: AgentType
    findings_count: int = 0
    verified_count: int = 0
    bounty_total: int = 0
    cpu_usage: float = 0.0
    memory_usage: float = 0.0
    last_active: float = field(default_factory=time.time)
    roi_score: float = 0.0  # $/CPU_hour
    success_rate: float = 0.0
    
    def update_roi(self):
        """Calculate ROI based on bounty/resources"""
        if self.cpu_usage > 0:
            self.roi_score = self.bounty_total / (self.cpu_usage * 100)
        self.success_rate = self.verified_count / max(1, self.findings_count)

# ═══════════════════════════════════════════════════════════════════════════
# RESOURCE MONITOR & ROTATION MANAGER
# ═══════════════════════════════════════════════════════════════════════════

class ResourceManager:
    """
    Manages M4 Pro resources (24GB unified memory)
    Ensures ALWAYS >85% utilization via workload rotation
    """
    
    def __init__(self):
        self.total_memory = 24 * 1024  # 24GB in MB
        self.memory_budget = {
            'llm_models': 10 * 1024,      # 10GB for 3 LLMs
            'context_embeddings': 4 * 1024, # 4GB for ChromaDB
            'system_redis': 4 * 1024,      # 4GB for system
            'safety_buffer': 2 * 1024,     # 2GB safety
            'agent_workloads': 4 * 1024    # 4GB rotating agents
        }
        self.workload_queue: List[Tuple[str, callable]] = []
        self.active_workloads: Dict[str, WorkloadState] = {}
        self.target_cpu_utilization = 85.0
        self.target_memory_utilization = 85.0
        
    def get_current_utilization(self) -> Tuple[float, float]:
        """Returns (CPU%, Memory%)"""
        cpu = psutil.cpu_percent(interval=0.1)
        memory = psutil.virtual_memory().percent
        return cpu, memory
    
    def should_start_workload(self) -> bool:
        """Determine if we should start another workload"""
        cpu, memory = self.get_current_utilization()
        return cpu < self.target_cpu_utilization and memory < self.target_memory_utilization
    
    def rotate_workload(self, workload_id: str, new_state: WorkloadState):
        """Update workload state and trigger rotation if needed"""
        self.active_workloads[workload_id] = new_state
        
        if new_state == WorkloadState.IDLE and self.should_start_workload():
            # Start next queued workload
            if self.workload_queue:
                next_id, next_task = self.workload_queue.pop(0)
                self.active_workloads[next_id] = WorkloadState.SCANNING
                asyncio.create_task(next_task())
    
    def queue_workload(self, workload_id: str, task: callable):
        """Add workload to rotation queue"""
        self.workload_queue.append((workload_id, task))
        if self.should_start_workload():
            self.rotate_workload("trigger", WorkloadState.IDLE)
    
    def get_available_agent_memory(self) -> float:
        """Calculate available memory for agents (in MB)"""
        used = sum(psutil.Process().memory_info().rss / 1024 / 1024 
                   for _ in [0])  # Current process
        available = self.memory_budget['agent_workloads'] - (used % 1000)
        return max(0, available)

# ═══════════════════════════════════════════════════════════════════════════
# REDIS CONNECTION POOL
# ═══════════════════════════════════════════════════════════════════════════

class RedisManager:
    """Async Redis connection management"""
    
    def __init__(self, host: str = 'localhost', port: int = 6379, db: int = 0):
        self.host = host
        self.port = port
        self.db = db
        self.pool: Optional[redis.ConnectionPool] = None
        self.client: Optional[redis.Redis] = None
        
    async def connect(self):
        """Initialize connection pool"""
        self.pool = redis.ConnectionPool(
            host=self.host,
            port=self.port,
            db=self.db,
            decode_responses=True,
            max_connections=50
        )
        self.client = redis.Redis(connection_pool=self.pool)
        logger.info(json.dumps({"event": "redis_connected", "host": self.host, "port": self.port}))
    
    async def disconnect(self):
        """Close connections"""
        if self.client:
            await self.client.close()
        if self.pool:
            await self.pool.disconnect()
    
    async def push_finding(self, queue: str, finding: Finding):
        """Push finding to queue"""
        await self.client.lpush(queue, json.dumps(finding.to_dict()))
    
    async def pop_finding(self, queue: str, timeout: int = 1) -> Optional[Finding]:
        """Pop finding from queue with timeout"""
        result = await self.client.brpop(queue, timeout=timeout)
        if result:
            _, data = result
            return Finding.from_dict(json.loads(data))
        return None
    
    async def get_queue_size(self, queue: str) -> int:
        """Get queue length"""
        return await self.client.llen(queue)
    
    async def store_metric(self, key: str, value: Any, ttl: int = 3600):
        """Store metric with TTL"""
        await self.client.setex(key, ttl, json.dumps(value))
    
    async def get_metric(self, key: str) -> Optional[Any]:
        """Retrieve metric"""
        data = await self.client.get(key)
        return json.loads(data) if data else None

# ═══════════════════════════════════════════════════════════════════════════
# CORE ORCHESTRATOR
# ═══════════════════════════════════════════════════════════════════════════

class LeviathanOrchestrator:
    """
    Core orchestration engine
    Manages agent swarm, resource allocation, and workload rotation
    """
    
    def __init__(self, config: Optional[Dict] = None):
        self.config = config or self._load_config()
        self.redis = RedisManager(
            host=self.config.get('redis_host', 'localhost'),
            port=self.config.get('redis_port', 6379)
        )
        self.resource_manager = ResourceManager()
        self.agents: Dict[str, AgentMetrics] = {}
        self.findings_count = 0
        self.verified_count = 0
        self.running = False
        self.start_time = 0
        
        # Queue names
        self.queues = {
            'raw': 'leviathan:raw_findings',
            'verified': 'leviathan:verified_findings',
            'monetizable': 'leviathan:monetizable_findings',
            'learning': 'leviathan:learning_trajectories'
        }
        
    def _load_config(self) -> Dict:
        """Load configuration from environment"""
        return {
            'redis_host': os.getenv('REDIS_HOST', 'localhost'),
            'redis_port': int(os.getenv('REDIS_PORT', '6379')),
            'gitlab_token': os.getenv('GITLAB_TOKEN', ''),
            'github_token': os.getenv('GITHUB_TOKEN', ''),
            'huntr_api_key': os.getenv('HUNTR_API_KEY', ''),
            'ethereum_rpc': os.getenv('ETHEREUM_RPC', 'https://eth.llamarpc.com'),
            'ollama_ports': [11434, 11435, 11436],  # 3 separate instances
            'agent_count': int(os.getenv('AGENT_COUNT', '20')),
            'target_cpu_utilization': float(os.getenv('TARGET_CPU', '85.0')),
        }
    
    async def initialize(self):
        """Initialize all systems"""
        logger.info(json.dumps({"event": "orchestrator_init_start"}))
        await self.redis.connect()
        self.start_time = time.time()
        self.running = True
        logger.info(json.dumps({"event": "orchestrator_init_complete"}))
    
    async def spawn_agent(self, agent_type: AgentType) -> str:
        """Spawn new agent and return agent_id"""
        agent_id = f"{agent_type.value}_{hashlib.md5(str(time.time()).encode()).hexdigest()[:8]}"
        metrics = AgentMetrics(agent_id=agent_id, agent_type=agent_type)
        self.agents[agent_id] = metrics
        
        logger.info(json.dumps({
            "event": "agent_spawned",
            "agent_id": agent_id,
            "agent_type": agent_type.value
        }))
        
        return agent_id
    
    async def kill_agent(self, agent_id: str):
        """Terminate agent and clean up"""
        if agent_id in self.agents:
            agent = self.agents[agent_id]
            logger.info(json.dumps({
                "event": "agent_killed",
                "agent_id": agent_id,
                "roi_score": agent.roi_score,
                "findings": agent.findings_count
            }))
            del self.agents[agent_id]
    
    async def rebalance_agents(self):
        """
        Dynamically rebalance agent allocation based on ROI
        Kill low-performing agents, spawn high-ROI agent types
        """
        if len(self.agents) < 5:
            return
        
        # Calculate average ROI
        avg_roi = sum(a.roi_score for a in self.agents.values()) / len(self.agents)
        
        # Kill bottom 10% performers
        sorted_agents = sorted(self.agents.values(), key=lambda x: x.roi_score)
        to_kill = sorted_agents[:max(1, len(sorted_agents) // 10)]
        
        for agent in to_kill:
            if agent.roi_score < avg_roi * 0.5:  # <50% of average
                await self.kill_agent(agent.agent_id)
        
        # Spawn more of top performers
        top_performers = sorted_agents[-3:]
        for agent in top_performers:
            if agent.roi_score > avg_roi * 1.5:  # >150% of average
                await self.spawn_agent(agent.agent_type)
    
    async def monitor_loop(self):
        """
        Continuous monitoring and resource optimization
        Ensures hardware always at >85% utilization
        """
        while self.running:
            cpu, memory = self.resource_manager.get_current_utilization()
            
            # Store metrics
            await self.redis.store_metric('metrics:cpu', cpu, 60)
            await self.redis.store_metric('metrics:memory', memory, 60)
            
            # If utilization drops, start more workloads
            if cpu < 85.0:
                logger.info(json.dumps({
                    "event": "low_cpu_utilization",
                    "cpu": cpu,
                    "action": "starting_additional_workloads"
                }))
                # Trigger more scanning
                self.resource_manager.rotate_workload("boost", WorkloadState.IDLE)
            
            # Rebalance agents every 5 minutes
            if int(time.time()) % 300 == 0:
                await self.rebalance_agents()
            
            await asyncio.sleep(10)
    
    async def health_check(self) -> Dict:
        """System health check"""
        cpu, memory = self.resource_manager.get_current_utilization()
        return {
            'status': 'healthy' if self.running else 'stopped',
            'uptime': time.time() - self.start_time,
            'cpu_percent': cpu,
            'memory_percent': memory,
            'agents_active': len(self.agents),
            'findings_total': self.findings_count,
            'verified_total': self.verified_count,
            'queues': {
                name: await self.redis.get_queue_size(queue)
                for name, queue in self.queues.items()
            }
        }
    
    async def shutdown(self):
        """Graceful shutdown"""
        logger.info(json.dumps({"event": "shutdown_initiated"}))
        self.running = False
        
        # Kill all agents
        for agent_id in list(self.agents.keys()):
            await self.kill_agent(agent_id)
        
        await self.redis.disconnect()
        logger.info(json.dumps({"event": "shutdown_complete"}))
    
    async def run(self):
        """Main orchestration loop"""
        await self.initialize()
        
        # Signal handlers for graceful shutdown
        def signal_handler(sig, frame):
            asyncio.create_task(self.shutdown())
        
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
        
        # Start monitor loop
        monitor_task = asyncio.create_task(self.monitor_loop())
        
        logger.info(json.dumps({
            "event": "orchestrator_running",
            "config": {k: v for k, v in self.config.items() if 'token' not in k and 'key' not in k}
        }))
        
        try:
            # Import and start specialized agents (defined in PART 2)
            from agents import (
                start_gitlab_hydra, start_github_kraken, start_evm_sentinel,
                start_xss_specialist, start_sqli_specialist, start_idor_hunter,
                start_huntr_scanner
            )
            
            # Spawn initial agent swarm
            agents_to_spawn = [
                (AgentType.GITLAB_HYDRA, start_gitlab_hydra, 3),
                (AgentType.GITHUB_KRAKEN, start_github_kraken, 3),
                (AgentType.EVM_SENTINEL, start_evm_sentinel, 2),
                (AgentType.XSS_SPECIALIST, start_xss_specialist, 2),
                (AgentType.SQLI_SPECIALIST, start_sqli_specialist, 2),
                (AgentType.IDOR_HUNTER, start_idor_hunter, 2),
                (AgentType.HUNTR_SCANNER, start_huntr_scanner, 2),
            ]
            
            tasks = []
            for agent_type, start_func, count in agents_to_spawn:
                for i in range(count):
                    agent_id = await self.spawn_agent(agent_type)
                    task = asyncio.create_task(
                        start_func(agent_id, self.redis, self.config, self.resource_manager)
                    )
                    tasks.append(task)
            
            # Wait for all tasks
            await asyncio.gather(*tasks, monitor_task)
            
        except Exception as e:
            logger.error(json.dumps({"event": "orchestrator_error", "error": str(e)}))
            await self.shutdown()

# ═══════════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════

async def main():
    """Entry point"""
    print("""
╔═══════════════════════════════════════════════════════════════════════════╗
║                                                                           ║
║  ██╗     ███████╗██╗   ██╗██╗ █████╗ ████████╗██╗  ██╗ █████╗ ███╗   ██╗ ║
║  ██║     ██╔════╝██║   ██║██║██╔══██╗╚══██╔══╝██║  ██║██╔══██╗████╗  ██║ ║
║  ██║     █████╗  ██║   ██║██║███████║   ██║   ███████║███████║██╔██╗ ██║ ║
║  ██║     ██╔══╝  ╚██╗ ██╔╝██║██╔══██║   ██║   ██╔══██║██╔══██║██║╚██╗██║ ║
║  ███████╗███████╗ ╚████╔╝ ██║██║  ██║   ██║   ██║  ██║██║  ██║██║ ╚████║ ║
║  ╚══════╝╚══════╝  ╚═══╝  ╚═╝╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝ ║
║                                                                           ║
║                    V2-NEURAL: SOVEREIGN CYBER-CAPITAL ENGINE              ║
║                    Apple Silicon M4 Pro Optimized (24GB)                  ║
║                                                                           ║
╚═══════════════════════════════════════════════════════════════════════════╝
    """)
    
    orchestrator = LeviathanOrchestrator()
    await orchestrator.run()

if __name__ == "__main__":
    asyncio.run(main())
