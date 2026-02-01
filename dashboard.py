#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
LEVIATHAN V2-NEURAL: DASHBOARD & OBSERVABILITY
═══════════════════════════════════════════════════════════════════════════

Real-time Observability Stack:

1. FastAPI Backend
   - RESTful API for system control
   - WebSocket for live updates
   - Health checks and metrics endpoints

2. Prometheus Metrics
   - Agent performance metrics
   - Queue depths
   - Verification latencies
   - Bounty estimates

3. Grafana Dashboards
   - System overview
   - Agent performance
   - Pipeline flow
   - Financial metrics

4. Live Terminal UI
   - Real-time finding stream
   - Hardware utilization
   - Agent status
   - Queue monitoring
"""

import asyncio
import json
import time
import logging
from typing import Dict, List, Optional, Set, Any
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
import psutil

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import uvicorn

# Prometheus client
from prometheus_client import (
    Counter, Gauge, Histogram, Summary,
    generate_latest, CONTENT_TYPE_LATEST
)
from starlette.responses import Response

# Rich for terminal UI
from rich.live import Live
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.console import Console
from rich import box
from rich.text import Text

from orchestrator import RedisManager, logger

# ═══════════════════════════════════════════════════════════════════════════
# PROMETHEUS METRICS
# ═══════════════════════════════════════════════════════════════════════════

class PrometheusMetrics:
    """
    Prometheus metrics for monitoring
    """
    
    def __init__(self):
        # Counters
        self.findings_total = Counter(
            'leviathan_findings_total',
            'Total findings discovered',
            ['agent_type', 'vuln_type']
        )
        
        self.verified_total = Counter(
            'leviathan_verified_total',
            'Total findings verified',
            ['vuln_type', 'severity']
        )
        
        self.bounty_estimate_total = Counter(
            'leviathan_bounty_estimate_total',
            'Total estimated bounty value in USD'
        )
        
        # Gauges
        self.agents_active = Gauge(
            'leviathan_agents_active',
            'Number of active agents',
            ['agent_type']
        )
        
        self.queue_depth = Gauge(
            'leviathan_queue_depth',
            'Queue depth',
            ['queue_name']
        )
        
        self.cpu_utilization = Gauge(
            'leviathan_cpu_utilization',
            'CPU utilization percentage'
        )
        
        self.memory_utilization = Gauge(
            'leviathan_memory_utilization',
            'Memory utilization percentage'
        )
        
        # Histograms
        self.verification_latency = Histogram(
            'leviathan_verification_latency_seconds',
            'Verification pipeline latency',
            ['stage'],
            buckets=[0.5, 1, 2, 5, 10, 30, 60]
        )
        
        self.agent_roi = Histogram(
            'leviathan_agent_roi',
            'Agent ROI ($/CPU_hour)',
            ['agent_type'],
            buckets=[0.1, 1, 10, 100, 1000, 10000]
        )
        
        # Summary
        self.finding_confidence = Summary(
            'leviathan_finding_confidence',
            'Finding confidence scores'
        )
    
    def record_finding(self, agent_type: str, vuln_type: str):
        """Record new finding"""
        self.findings_total.labels(
            agent_type=agent_type,
            vuln_type=vuln_type
        ).inc()
    
    def record_verification(self, vuln_type: str, severity: str, bounty: int):
        """Record verified finding"""
        self.verified_total.labels(
            vuln_type=vuln_type,
            severity=severity
        ).inc()
        
        self.bounty_estimate_total.inc(bounty)
    
    def update_queue_depth(self, queue_name: str, depth: int):
        """Update queue depth"""
        self.queue_depth.labels(queue_name=queue_name).set(depth)
    
    def update_system_metrics(self):
        """Update system resource metrics"""
        self.cpu_utilization.set(psutil.cpu_percent())
        self.memory_utilization.set(psutil.virtual_memory().percent)

# Global metrics instance
metrics = PrometheusMetrics()

# ═══════════════════════════════════════════════════════════════════════════
# PYDANTIC MODELS
# ═══════════════════════════════════════════════════════════════════════════

class SystemStatus(BaseModel):
    """System status response"""
    status: str
    uptime: float
    agents_active: int
    findings_total: int
    verified_total: int
    bounty_estimate_total: int
    cpu_percent: float
    memory_percent: float
    queues: Dict[str, int]

class AgentStatus(BaseModel):
    """Agent status"""
    agent_id: str
    agent_type: str
    findings_count: int
    verified_count: int
    roi_score: float
    last_active: float

class FindingResponse(BaseModel):
    """Finding response"""
    id: str
    agent_type: str
    vuln_type: str
    target: str
    confidence: float
    verified: bool
    bounty_estimate: int
    timestamp: float

# ═══════════════════════════════════════════════════════════════════════════
# FASTAPI APPLICATION
# ═══════════════════════════════════════════════════════════════════════════

class LeviathanAPI:
    """
    FastAPI application for Leviathan control and monitoring
    """
    
    def __init__(self, redis: RedisManager):
        self.app = FastAPI(
            title="Leviathan V2-Neural API",
            description="Autonomous Bug Bounty Hunting Swarm",
            version="2.0.0"
        )
        
        self.redis = redis
        self.websocket_connections: Set[WebSocket] = set()
        self.start_time = time.time()
        
        # CORS middleware
        self.app.add_middleware(
            CORSMiddleware,
            allow_origins=["*"],
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )
        
        self._setup_routes()
    
    def _setup_routes(self):
        """Setup API routes"""
        
        @self.app.get("/")
        async def root():
            """Root endpoint"""
            return {
                "name": "Leviathan V2-Neural",
                "version": "2.0.0",
                "status": "operational"
            }
        
        @self.app.get("/health")
        async def health():
            """Health check endpoint"""
            return {"status": "healthy", "timestamp": time.time()}
        
        @self.app.get("/metrics")
        async def prometheus_metrics():
            """Prometheus metrics endpoint"""
            metrics.update_system_metrics()
            return Response(
                generate_latest(),
                media_type=CONTENT_TYPE_LATEST
            )
        
        @self.app.get("/status", response_model=SystemStatus)
        async def get_status():
            """Get system status"""
            queues = {
                'raw': await self.redis.get_queue_size('leviathan:raw_findings'),
                'verified': await self.redis.get_queue_size('leviathan:verified_findings'),
                'monetizable': await self.redis.get_queue_size('leviathan:monetizable_findings')
            }
            
            # Update Prometheus metrics
            for queue_name, depth in queues.items():
                metrics.update_queue_depth(queue_name, depth)
            
            # Get stats from Redis
            stats = await self.redis.get_metric('system:stats') or {
                'findings_total': 0,
                'verified_total': 0,
                'bounty_estimate_total': 0,
                'agents_active': 0
            }
            
            return SystemStatus(
                status="running",
                uptime=time.time() - self.start_time,
                agents_active=stats.get('agents_active', 0),
                findings_total=stats.get('findings_total', 0),
                verified_total=stats.get('verified_total', 0),
                bounty_estimate_total=stats.get('bounty_estimate_total', 0),
                cpu_percent=psutil.cpu_percent(),
                memory_percent=psutil.virtual_memory().percent,
                queues=queues
            )
        
        @self.app.get("/agents", response_model=List[AgentStatus])
        async def get_agents():
            """Get all agent statuses"""
            # This would fetch from orchestrator in production
            agents = []
            
            # Get agent performance from Redis
            for i in range(20):
                agent_perf = await self.redis.get_metric(f'agent_performance:agent_{i}')
                if agent_perf:
                    agents.append(AgentStatus(
                        agent_id=f"agent_{i}",
                        agent_type=agent_perf.get('agent_type', 'unknown'),
                        findings_count=agent_perf.get('findings', 0),
                        verified_count=agent_perf.get('verified', 0),
                        roi_score=agent_perf.get('roi', 0.0),
                        last_active=agent_perf.get('last_updated', 0)
                    ))
            
            return agents
        
        @self.app.get("/findings/recent", response_model=List[FindingResponse])
        async def get_recent_findings(limit: int = 50):
            """Get recent findings"""
            findings = []
            
            # Get recent findings from Redis
            recent = await self.redis.client.lrange('leviathan:monetizable_findings', 0, limit - 1)
            
            for item in recent:
                try:
                    data = json.loads(item)
                    finding_data = data.get('finding', {})
                    estimate_data = data.get('estimate', {})
                    
                    findings.append(FindingResponse(
                        id=finding_data.get('id', ''),
                        agent_type=finding_data.get('agent_type', ''),
                        vuln_type=finding_data.get('vuln_type', ''),
                        target=finding_data.get('target', '')[:100],
                        confidence=finding_data.get('confidence', 0),
                        verified=finding_data.get('verified', False),
                        bounty_estimate=estimate_data.get('final_estimate', 0),
                        timestamp=finding_data.get('timestamp', 0)
                    ))
                except:
                    pass
            
            return findings
        
        @self.app.post("/agents/{agent_id}/kill")
        async def kill_agent(agent_id: str):
            """Kill specific agent"""
            # This would integrate with orchestrator
            return {"status": "killed", "agent_id": agent_id}
        
        @self.app.post("/agents/spawn/{agent_type}")
        async def spawn_agent(agent_type: str):
            """Spawn new agent"""
            # This would integrate with orchestrator
            return {"status": "spawned", "agent_type": agent_type}
        
        @self.app.websocket("/ws")
        async def websocket_endpoint(websocket: WebSocket):
            """WebSocket endpoint for real-time updates"""
            await websocket.accept()
            self.websocket_connections.add(websocket)
            
            try:
                while True:
                    # Send periodic updates
                    status = await get_status()
                    await websocket.send_json(status.dict())
                    await asyncio.sleep(2)
                    
            except WebSocketDisconnect:
                self.websocket_connections.remove(websocket)
    
    async def broadcast_update(self,  Dict):
        """Broadcast update to all WebSocket connections"""
        disconnected = set()
        
        for ws in self.websocket_connections:
            try:
                await ws.send_json(data)
            except:
                disconnected.add(ws)
        
        # Remove disconnected clients
        self.websocket_connections -= disconnected
    
    def run(self, host: str = "0.0.0.0", port: int = 8000):
        """Run the API server"""
        uvicorn.run(self.app, host=host, port=port, log_level="info")

# ═══════════════════════════════════════════════════════════════════════════
# TERMINAL UI
# ═══════════════════════════════════════════════════════════════════════════

class TerminalDashboard:
    """
    Rich-based terminal dashboard
    Provides real-time visualization in the terminal
    """
    
    def __init__(self, redis: RedisManager):
        self.redis = redis
        self.console = Console()
        self.start_time = time.time()
        self.running = False
        
        # Stats
        self.findings_count = 0
        self.verified_count = 0
        self.bounty_total = 0
        self.recent_findings = []
    
    def create_layout(self) -> Layout:
        """Create dashboard layout"""
        layout = Layout(name="root")
        
        layout.split(
            Layout(name="header", size=3),
            Layout(name="main"),
            Layout(name="footer", size=12)
        )
        
        layout["main"].split_row(
            Layout(name="left"),
            Layout(name="center"),
            Layout(name="right")
        )
        
        return layout
    
    def render_header(self) -> Panel:
        """Render header"""
        uptime = int(time.time() - self.start_time)
        hours = uptime // 3600
        minutes = (uptime % 3600) // 60
        seconds = uptime % 60
        
        cpu = psutil.cpu_percent()
        memory = psutil.virtual_memory().percent
        
        header_text = Text()
        header_text.append("🔥 LEVIATHAN V2-NEURAL ", style="bold red")
        header_text.append(f"│ Uptime: {hours:02d}:{minutes:02d}:{seconds:02d} ", style="cyan")
        header_text.append(f"│ CPU: {cpu:.1f}% ", style="yellow")
        header_text.append(f"│ RAM: {memory:.1f}% ", style="green")
        header_text.append(f"│ Bounty: ${self.bounty_total:,}", style="bold green")
        
        return Panel(header_text, border_style="red")
    
    def render_queues(self) -> Panel:
        """Render queue status"""
        table = Table(title="📊 Pipeline Queues", box=box.ROUNDED, expand=True)
        table.add_column("Queue", style="cyan bold")
        table.add_column("Depth", justify="right", style="yellow")
        table.add_column("Status", justify="center")
        
        # This would fetch from Redis in production
        queues = [
            ("Raw Findings", 1234, "🟢"),
            ("Verifying", 45, "🟡"),
            ("Monetizable", 12, "🟢")
        ]
        
        for name, depth, status in queues:
            table.add_row(name, str(depth), status)
        
        return Panel(table, border_style="blue")
    
    def render_agents(self) -> Panel:
        """Render agent status"""
        table = Table(title="🤖 Agent Swarm", box=box.ROUNDED, expand=True)
        table.add_column("Type", width=15)
        table.add_column("Active", justify="right", width=6)
        table.add_column("ROI", justify="right", width=8)
        
        # This would fetch from Redis in production
        agents = [
            ("GitLab Hydra", 3, "$124/hr"),
            ("GitHub Kraken", 3, "$98/hr"),
            ("EVM Sentinel", 2, "$450/hr"),
            ("XSS Specialist", 2, "$67/hr"),
            ("SQLi Specialist", 2, "$89/hr"),
            ("IDOR Hunter", 2, "$54/hr"),
        ]
        
        for agent_type, count, roi in agents:
            table.add_row(agent_type, str(count), roi)
        
        return Panel(table, border_style="green")
    
    def render_findings(self) -> Panel:
        """Render recent findings"""
        table = Table(title="💎 Recent Findings", box=box.HEAVY_HEAD, expand=True)
        table.add_column("Time", width=8)
        table.add_column("Type", width=12)
        table.add_column("Confidence", justify="right", width=10)
        table.add_column("Bounty", justify="right", width=10, style="green bold")
        
        if not self.recent_findings:
            table.add_row("—", "Processing...", "—", "—")
        else:
            for finding in self.recent_findings[-10:]:
                time_str = datetime.fromtimestamp(finding.get('timestamp', 0)).strftime('%H:%M:%S')
                vuln_type = finding.get('vuln_type', 'UNKNOWN')[:12]
                confidence = f"{finding.get('confidence', 0):.0f}%"
                bounty = f"${finding.get('bounty_estimate', 0):,}"
                
                table.add_row(time_str, vuln_type, confidence, bounty)
        
        return Panel(table, border_style="yellow")
    
    def render_metrics(self) -> Panel:
        """Render system metrics"""
        cpu_percent = psutil.cpu_percent()
        memory = psutil.virtual_memory()
        
        # Get per-core CPU usage
        cpu_cores = psutil.cpu_percent(percpu=True)
        
        metrics_text = f"""[bold cyan]HARDWARE[/]
CPU Cores: {len(cpu_cores)}
CPU Total: {cpu_percent:.1f}%
Memory: {memory.percent:.1f}% ({memory.used // (1024**3)}GB / {memory.total // (1024**3)}GB)

[bold yellow]PIPELINE[/]
Findings: {self.findings_count}
Verified: {self.verified_count}
Success Rate: {(self.verified_count / max(1, self.findings_count)) * 100:.1f}%

[bold green]FINANCIAL[/]
Total Bounty: ${self.bounty_total:,}
Avg/Finding: ${self.bounty_total // max(1, self.verified_count):,}

[bold red]RUNTIME[/]
Uptime: {int(time.time() - self.start_time)}s
"""
        
        return Panel(metrics_text, border_style="magenta", title="⚡ Metrics")
    
    def render_footer(self) -> Panel:
        """Render footer with logs"""
        log_text = """[green bold]TIER 1:[/] IDSR Bots (16 agents) → Intensive Discovery/Scanning/Recon
[green bold]TIER 2:[/] Verification Pipeline (4 workers) → 3-Stage LLM Analysis
[green bold]TIER 3:[/] Monetization Engine (2 workers) → Platform Optimization
[green bold]TIER 4:[/] Learning Engine (1 worker) → Pattern Extraction & LoRA Training

[cyan]Press Ctrl+C to shutdown gracefully...[/]
"""
        
        return Panel(log_text, border_style="white", title="📋 System Info")
    
    async def update_stats(self):
        """Update statistics from Redis"""
        while self.running:
            try:
                # Get system stats
                stats = await self.redis.get_metric('system:stats')
                if stats:
                    self.findings_count = stats.get('findings_total', 0)
                    self.verified_count = stats.get('verified_total', 0)
                    self.bounty_total = stats.get('bounty_estimate_total', 0)
                
                # Get recent findings
                recent = await self.redis.client.lrange('leviathan:monetizable_findings', 0, 9)
                self.recent_findings = []
                
                for item in recent:
                    try:
                        data = json.loads(item)
                        finding_data = data.get('finding', {})
                        estimate_data = data.get('estimate', {})
                        
                        self.recent_findings.append({
                            'timestamp': finding_data.get('timestamp', 0),
                            'vuln_type': finding_data.get('vuln_type', 'UNKNOWN'),
                            'confidence': finding_data.get('confidence', 0),
                            'bounty_estimate': estimate_data.get('final_estimate', 0)
                        })
                    except:
                        pass
                
                await asyncio.sleep(1)
                
            except Exception as e:
                logger.error(f"Stats update failed: {e}")
                await asyncio.sleep(5)
    
    async def run(self):
        """Run terminal dashboard"""
        self.running = True
        layout = self.create_layout()
        
        # Start stats updater
        stats_task = asyncio.create_task(self.update_stats())
        
        with Live(layout, refresh_per_second=2, screen=True) as live:
            try:
                while self.running:
                    # Update layout
                    layout["header"].update(self.render_header())
                    layout["left"].update(self.render_queues())
                    layout["center"].update(self.render_findings())
                    layout["right"].update(self.render_metrics())
                    layout["footer"].update(self.render_footer())
                    
                    await asyncio.sleep(0.5)
                    
            except KeyboardInterrupt:
                self.running = False
                stats_task.cancel()
                self.console.print("\n[bold red]Dashboard shutdown[/]")

# ═══════════════════════════════════════════════════════════════════════════
# GRAFANA DASHBOARD CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

GRAFANA_DASHBOARD_JSON = {
    "dashboard": {
        "title": "Leviathan V2-Neural Overview",
        "tags": ["leviathan", "bug-bounty", "security"],
        "timezone": "browser",
        "panels": [
            {
                "title": "Findings Over Time",
                "type": "graph",
                "targets": [
                    {
                        "expr": "rate(leviathan_findings_total[5m])",
                        "legendFormat": "{{agent_type}} - {{vuln_type}}"
                    }
                ]
            },
            {
                "title": "CPU Utilization",
                "type": "gauge",
                "targets": [
                    {
                        "expr": "leviathan_cpu_utilization"
                    }
                ]
            },
            {
                "title": "Queue Depths",
                "type": "graph",
                "targets": [
                    {
                        "expr": "leviathan_queue_depth",
                        "legendFormat": "{{queue_name}}"
                    }
                ]
            },
            {
                "title": "Verification Latency",
                "type": "heatmap",
                "targets": [
                    {
                        "expr": "leviathan_verification_latency_seconds",
                        "legendFormat": "Stage {{stage}}"
                    }
                ]
            },
            {
                "title": "Total Bounty Estimate",
                "type": "stat",
                "targets": [
                    {
                        "expr": "leviathan_bounty_estimate_total"
                    }
                ]
            }
        ]
    }
}

# ═══════════════════════════════════════════════════════════════════════════
# EXPORT
# ═══════════════════════════════════════════════════════════════════════════

__all__ = [
    'LeviathanAPI',
    'TerminalDashboard',
    'PrometheusMetrics',
    'metrics',
    'GRAFANA_DASHBOARD_JSON'
]
