#!/usr/bin/env python3
"""
Health monitoring and alerting script
Run this separately to monitor the Leviathan system
"""

import asyncio
import aiohttp
import time
import sys
from datetime import datetime

async def check_health():
    """Check system health"""
    endpoints = {
        'API': 'http://localhost:8000/health',
        'Prometheus': 'http://localhost:9090/-/healthy',
        'Grafana': 'http://localhost:3000/api/health',
    }
    
    async with aiohttp.ClientSession() as session:
        while True:
            print(f"\n[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Health Check")
            print("=" * 60)
            
            all_healthy = True
            
            for name, url in endpoints.items():
                try:
                    async with session.get(url, timeout=5) as resp:
                        if resp.status == 200:
                            print(f"✓ {name:15} HEALTHY")
                        else:
                            print(f"✗ {name:15} UNHEALTHY (HTTP {resp.status})")
                            all_healthy = False
                except Exception as e:
                    print(f"✗ {name:15} UNREACHABLE ({str(e)[:30]})")
                    all_healthy = False
            
            # Check system status
            try:
                async with session.get('http://localhost:8000/status') as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        print(f"\nSystem Metrics:")
                        print(f"  Agents Active:    {data.get('agents_active', 0)}")
                        print(f"  Findings Total:   {data.get('findings_total', 0)}")
                        print(f"  Verified Total:   {data.get('verified_total', 0)}")
                        print(f"  Bounty Estimate:  ${data.get('bounty_estimate_total', 0):,}")
                        print(f"  CPU Usage:        {data.get('cpu_percent', 0):.1f}%")
                        print(f"  Memory Usage:     {data.get('memory_percent', 0):.1f}%")
            except:
                pass
            
            if not all_healthy:
                print("\n⚠️  WARNING: Some components are unhealthy!")
            
            await asyncio.sleep(30)

if __name__ == "__main__":
    try:
        asyncio.run(check_health())
    except KeyboardInterrupt:
        print("\n\nMonitoring stopped.")
        sys.exit(0)
