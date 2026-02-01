#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
LEVIATHAN V2-NEURAL: MAIN ENTRY POINT
═══════════════════════════════════════════════════════════════════════════

Complete system integration and startup orchestration
"""

import asyncio
import signal
import sys
import os
import logging
from typing import Optional

from orchestrator import LeviathanOrchestrator
from verification_pipeline import VerificationPipeline
from learning_engine import LearningEngine
from data_pipeline import DataPipelineOrchestrator
from dashboard import LeviathanAPI, TerminalDashboard, metrics

logger = logging.getLogger("MAIN")

# ═══════════════════════════════════════════════════════════════════════════
# MAIN SYSTEM
# ═══════════════════════════════════════════════════════════════════════════

class LeviathanSystem:
    """
    Complete Leviathan V2-Neural system
    Orchestrates all components
    """
    
    def __init__(self, config_path: Optional[str] = None):
        self.config = self._load_config(config_path)
        self.orchestrator: Optional[LeviathanOrchestrator] = None
        self.verification_pipeline: Optional[VerificationPipeline] = None
        self.learning_engine: Optional[LearningEngine] = None
        self.data_pipeline: Optional[DataPipelineOrchestrator] = None
        self.api: Optional[LeviathanAPI] = None
        self.dashboard: Optional[TerminalDashboard] = None
        self.running = False
    
    def _load_config(self, config_path: Optional[str]) -> dict:
        """Load configuration from file or environment"""
        config = {
            # Redis
            'redis_host': os.getenv('REDIS_HOST', 'localhost'),
            'redis_port': int(os.getenv('REDIS_PORT', '6379')),
            
            # Ollama instances
            'ollama_ports': [
                int(os.getenv('OLLAMA_PORT_1', '11434')),
                int(os.getenv('OLLAMA_PORT_2', '11435')),
                int(os.getenv('OLLAMA_PORT_3', '11436'))
            ],
            
            # API tokens
            'gitlab_token': os.getenv('GITLAB_TOKEN', ''),
            'github_token': os.getenv('GITHUB_TOKEN', ''),
            'huntr_api_key': os.getenv('HUNTR_API_KEY', ''),
            
            # Ethereum
            'ethereum_rpc': os.getenv('ETHEREUM_RPC', 'https://eth.llamarpc.com'),
            
            # Bug bounty platforms
            'hackerone_api_key': os.getenv('HACKERONE_API_KEY', ''),
            'hackerone_username': os.getenv('HACKERONE_USERNAME', ''),
            'bugcrowd_api_key': os.getenv('BUGCROWD_API_KEY', ''),
            'intigriti_api_key': os.getenv('INTIGRITI_API_KEY', ''),
            
            # System
            'agent_count': int(os.getenv('AGENT_COUNT', '20')),
            'verification_workers': int(os.getenv('VERIFICATION_WORKERS', '4')),
            'target_cpu_utilization': float(os.getenv('TARGET_CPU', '85.0')),
            
            # API
            'api_host': os.getenv('API_HOST', '0.0.0.0'),
            'api_port': int(os.getenv('API_PORT', '8000')),
            
            # Mode
            'headless': os.getenv('HEADLESS', 'false').lower() == 'true',
        }
        
        # Load from file if provided
        if config_path and os.path.exists(config_path):
            import json
            with open(config_path, 'r') as f:
                file_config = json.load(f)
                config.update(file_config)
        
        return config
    
    async def initialize(self):
        """Initialize all system components"""
        logger.info("Initializing Leviathan V2-Neural system...")
        
        # Initialize orchestrator
        self.orchestrator = LeviathanOrchestrator(self.config)
        await self.orchestrator.initialize()
        
        # Initialize verification pipeline
        self.verification_pipeline = VerificationPipeline(
            self.orchestrator.redis)#
        # await self.verification_pipeline.initialize()
        
        # Initialize learning engine
        self.learning_engine = LearningEngine(self.orchestrator.redis)#
        # await self.learning_engine.initialize()
        
        # Initialize data pipeline
        self.data_pipeline = DataPipelineOrchestrator(
            self.config,
            self.orchestrator.redis
        )
        await self.data_pipeline.initialize()
        
        # Initialize API
        self.api = LeviathanAPI(self.orchestrator.redis)
        
        # Initialize dashboard (if not headless)
        if not self.config['headless']:
            self.dashboard = TerminalDashboard(self.orchestrator.redis)
        
        self.running = True
        logger.info("All systems initialized successfully")
    
    async def run(self):
        """Run complete system"""
        await self.initialize()
        
        # Setup signal handlers for graceful shutdown
        def signal_handler(sig, frame):
            logger.info("Shutdown signal received")
            asyncio.create_task(self.shutdown())
        
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
        
        # Start all components
        tasks = []
        
        # Orchestrator (agent swarm)
        tasks.append(asyncio.create_task(self.orchestrator.run()))
        
        # Verification pipeline
        tasks.append(asyncio.create_task(
            self.verification_pipeline.run_workers(self.config['verification_workers'])
        ))
        
        # Learning engine
        tasks.append(asyncio.create_task(self.learning_engine.learning_loop()))
        
        # Data pipeline
        tasks.append(asyncio.create_task(self.data_pipeline.run()))
        
        # API server (in background thread)
        import threading
        api_thread = threading.Thread(
            target=self.api.run,
            args=(self.config['api_host'], self.config['api_port']),
            daemon=True
        )
        api_thread.start()
        
        # Dashboard (if not headless)
        if self.dashboard:
            tasks.append(asyncio.create_task(self.dashboard.run()))
        
        # Wait for all tasks
        try:
            await asyncio.gather(*tasks)
        except Exception as e:
            logger.error(f"System error: {e}")
            await self.shutdown()
    
    async def shutdown(self):
        """Graceful shutdown"""
        if not self.running:
            return
        
        logger.info("Initiating graceful shutdown...")
        self.running = False
        
        # Shutdown components in reverse order
        if self.data_pipeline:
            await self.data_pipeline.shutdown()
        
        if self.learning_engine:
            await self.learning_engine.shutdown()
        
        if self.verification_pipeline:
            await self.verification_pipeline.shutdown()
        
        if self.orchestrator:
            await self.orchestrator.shutdown()
        
        logger.info("Shutdown complete")
        sys.exit(0)

# ═══════════════════════════════════════════════════════════════════════════
# CLI ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════

def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Leviathan V2-Neural Bug Bounty Swarm')
    parser.add_argument('--config', type=str, help='Path to config file')
    parser.add_argument('--headless', action='store_true', help='Run without terminal UI')
    args = parser.parse_args()
    
    # Set headless mode
    if args.headless:
        os.environ['HEADLESS'] = 'true'
    
    # ASCII banner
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
║                         Apple Silicon M4 Pro Edition                      ║
║                                                                           ║
╚═══════════════════════════════════════════════════════════════════════════╝

[*] Initializing autonomous bug bounty hunting swarm...
[*] 20 specialized agents ready for deployment
[*] 3-stage LLM verification pipeline active
[*] Learning engine with LoRA fine-tuning enabled
[*] Target: >85% hardware utilization via workload rotation

""")
    
    # Create and run system
    system = LeviathanSystem(config_path=args.config)
    
    try:
        asyncio.run(system.run())
    except KeyboardInterrupt:
        print("\n[*] Shutdown initiated...")

if __name__ == "__main__":
    main()
