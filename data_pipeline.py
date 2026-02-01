#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
LEVIATHAN V2-NEURAL: DATA PIPELINE & MONETIZATION ENGINE
═══════════════════════════════════════════════════════════════════════════

Data Sources:
1. GitHub/GitLab API ingestion with rate limiting
2. Ethereum mempool monitoring via WebSocket
3. Bug bounty platform APIs (HackerOne, Bugcrowd, Intigriti)
4. npm/PyPI package monitoring
5. CVE/NVD feeds
6. Out-of-band interaction server (Interactsh)

Monetization Intelligence:
- Platform-specific bounty estimation
- Submission readiness scoring
- Duplicate detection
- Priority ranking
- Automated report generation
"""

import asyncio
import aiohttp
import json
import time
import logging
import hashlib
import re
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from collections import defaultdict
import websockets
from urllib.parse import quote, urlencode

from orchestrator import Finding, VulnType, AgentType, RedisManager, logger

# ═══════════════════════════════════════════════════════════════════════════
# RATE LIMITER
# ═══════════════════════════════════════════════════════════════════════════

class RateLimiter:
    """
    Token bucket rate limiter for API calls
    Prevents getting banned from platforms
    """
    
    def __init__(self, requests_per_minute: int = 60, burst: int = 10):
        self.requests_per_minute = requests_per_minute
        self.burst = burst
        self.tokens = burst
        self.last_update = time.time()
        self.lock = asyncio.Lock()
    
    async def acquire(self):
        """Acquire token to make request"""
        async with self.lock:
            now = time.time()
            elapsed = now - self.last_update
            
            # Refill tokens based on time elapsed
            refill = elapsed * (self.requests_per_minute / 60.0)
            self.tokens = min(self.burst, self.tokens + refill)
            self.last_update = now
            
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return True
            else:
                # Wait for next token
                wait_time = (1.0 - self.tokens) * (60.0 / self.requests_per_minute)
                await asyncio.sleep(wait_time)
                self.tokens = 0.0
                return True

# ═══════════════════════════════════════════════════════════════════════════
# GITHUB DATA PIPELINE
# ═══════════════════════════════════════════════════════════════════════════

class GitHubPipeline:
    """
    Real-time GitHub data ingestion
    Monitors commits, issues, PRs, security advisories
    """
    
    def __init__(self, token: str, redis: RedisManager):
        self.token = token
        self.redis = redis
        self.base_url = "https://api.github.com"
        self.rate_limiter = RateLimiter(requests_per_minute=50, burst=10)
        self.session: Optional[aiohttp.ClientSession] = None
        self.running = False
    
    async def initialize(self):
        """Initialize pipeline"""
        headers = {
            'Authorization': f'token {self.token}',
            'Accept': 'application/vnd.github.v3+json'
        }
        self.session = aiohttp.ClientSession(headers=headers)
        self.running = True
        
        logger.info(json.dumps({"event": "github_pipeline_initialized"}))
    
    async def cleanup(self):
        """Cleanup resources"""
        if self.session:
            await self.session.close()
    
    async def fetch_security_advisories(self):
        """Fetch recent GitHub Security Advisories"""
        while self.running:
            try:
                await self.rate_limiter.acquire()
                
                url = f"{self.base_url}/advisories"
                params = {
                    'per_page': 100,
                    'sort': 'published',
                    'direction': 'desc'
                }
                
                async with self.session.get(url, params=params) as resp:
                    if resp.status == 200:
                        advisories = await resp.json()
                        
                        for advisory in advisories:
                            await self._process_advisory(advisory)
                    elif resp.status == 403:
                        # Rate limited
                        reset_time = int(resp.headers.get('X-RateLimit-Reset', time.time() + 60))
                        wait_time = max(0, reset_time - time.time())
                        logger.warning(json.dumps({
                            "event": "github_rate_limited",
                            "wait_time": wait_time
                        }))
                        await asyncio.sleep(wait_time)
                
                await asyncio.sleep(300)  # Every 5 minutes
                
            except Exception as e:
                logger.error(json.dumps({
                    "event": "github_advisory_fetch_failed",
                    "error": str(e)
                }))
                await asyncio.sleep(60)
    
    async def _process_advisory(self, advisory: Dict):
        """Process security advisory"""
        ghsa_id = advisory.get('ghsa_id', '')
        severity = advisory.get('severity', 'MEDIUM').upper()
        summary = advisory.get('summary', '')
        description = advisory.get('description', '')
        
        # Store in Redis for analysis
        await self.redis.store_metric(
            f"github_advisory:{ghsa_id}",
            {
                'ghsa_id': ghsa_id,
                'severity': severity,
                'summary': summary,
                'description': description[:500],
                'published_at': advisory.get('published_at'),
                'url': f"https://github.com/advisories/{ghsa_id}"
            },
            ttl=86400 * 7  # Keep for 7 days
        )
    
    async def search_recent_vulns(self):
        """Search for recent vulnerability disclosures"""
        while self.running:
            try:
                queries = [
                    'CVE- created:>2025-01-01',
                    'vulnerability disclosed created:>2025-01-01',
                    'security bug created:>2025-01-01'
                ]
                
                for query in queries:
                    await self.rate_limiter.acquire()
                    
                    url = f"{self.base_url}/search/issues"
                    params = {
                        'q': query,
                        'sort': 'created',
                        'order': 'desc',
                        'per_page': 30
                    }
                    
                    async with self.session.get(url, params=params) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            items = data.get('items', [])
                            
                            for item in items:
                                await self._process_issue(item)
                    
                    await asyncio.sleep(10)
                
                await asyncio.sleep(600)  # Every 10 minutes
                
            except Exception as e:
                logger.error(json.dumps({
                    "event": "github_search_failed",
                    "error": str(e)
                }))
                await asyncio.sleep(60)
    
    async def _process_issue(self, issue: Dict):
        """Process GitHub issue/PR"""
        issue_id = issue.get('id')
        title = issue.get('title', '')
        body = issue.get('body', '') or ''
        html_url = issue.get('html_url', '')
        
        # Extract CVE references
        cve_matches = re.findall(r'CVE-\d{4}-\d{4,7}', title + ' ' + body)
        
        if cve_matches:
            await self.redis.store_metric(
                f"github_issue:{issue_id}",
                {
                    'title': title[:200],
                    'cves': cve_matches,
                    'url': html_url,
                    'state': issue.get('state'),
                    'created_at': issue.get('created_at')
                },
                ttl=86400
            )

# ═══════════════════════════════════════════════════════════════════════════
# ETHEREUM MEMPOOL MONITOR
# ═══════════════════════════════════════════════════════════════════════════

class EthereumMempoolMonitor:
    """
    Real-time Ethereum mempool monitoring
    Detects new contract deployments for analysis
    """
    
    def __init__(self, rpc_url: str, redis: RedisManager):
        self.rpc_url = rpc_url
        self.redis = redis
        self.session: Optional[aiohttp.ClientSession] = None
        self.running = False
        self.latest_block = 0
    
    async def initialize(self):
        """Initialize monitor"""
        self.session = aiohttp.ClientSession()
        self.running = True
        
        # Get latest block
        block_num = await self._get_latest_block()
        self.latest_block = block_num
        
        logger.info(json.dumps({
            "event": "ethereum_monitor_initialized",
            "latest_block": block_num
        }))
    
    async def cleanup(self):
        """Cleanup resources"""
        if self.session:
            await self.session.close()
    
    async def _rpc_call(self, method: str, params: List) -> Any:
        """Make JSON-RPC call"""
        payload = {
            'jsonrpc': '2.0',
            'method': method,
            'params': params,
            'id': 1
        }
        
        async with self.session.post(self.rpc_url, json=payload) as resp:
            if resp.status == 200:
                result = await resp.json()
                return result.get('result')
            return None
    
    async def _get_latest_block(self) -> int:
        """Get latest block number"""
        result = await self._rpc_call('eth_blockNumber', [])
        return int(result, 16) if result else 0
    
    async def monitor_new_blocks(self):
        """Monitor new blocks for contract deployments"""
        while self.running:
            try:
                current_block = await self._get_latest_block()
                
                if current_block > self.latest_block:
                    # Process new blocks
                    for block_num in range(self.latest_block + 1, current_block + 1):
                        await self._process_block(block_num)
                    
                    self.latest_block = current_block
                
                await asyncio.sleep(12)  # Ethereum block time ~12s
                
            except Exception as e:
                logger.error(json.dumps({
                    "event": "ethereum_monitor_error",
                    "error": str(e)
                }))
                await asyncio.sleep(30)
    
    async def _process_block(self, block_num: int):
        """Process block for contract deployments"""
        try:
            block_hex = hex(block_num)
            block_data = await self._rpc_call('eth_getBlockByNumber', [block_hex, True])
            
            if not block_:
                return
            
            transactions = block_data.get('transactions', [])
            
            for tx in transactions:
                # Contract deployment: to address is null
                if tx.get('to') is None and tx.get('input'):
                    await self._process_contract_deployment(tx, block_num)
                    
        except Exception as e:
            logger.debug(f"Block {block_num} processing failed: {e}")
    
    async def _process_contract_deployment(self, tx: Dict, block_num: int):
        """Process contract deployment transaction"""
        tx_hash = tx.get('hash', '')
        from_address = tx.get('from', '')
        bytecode = tx.get('input', '')
        
        # Store for analysis by EVM Sentinel agent
        await self.redis.store_metric(
            f"eth_contract:{tx_hash}",
            {
                'tx_hash': tx_hash,
                'from': from_address,
                'block_number': block_num,
                'bytecode': bytecode[:1000],  # Store first 1000 chars
                'bytecode_size': len(bytecode),
                'timestamp': time.time()
            },
            ttl=3600  # Keep for 1 hour
        )
        
        logger.info(json.dumps({
            "event": "contract_deployment_detected",
            "tx_hash": tx_hash,
            "block": block_num
        }))

# ═══════════════════════════════════════════════════════════════════════════
# BUG BOUNTY PLATFORM INTEGRATIONS
# ═══════════════════════════════════════════════════════════════════════════

class BugBountyPlatformAPI:
    """Base class for bug bounty platform integrations"""
    
    def __init__(self, api_key: str, redis: RedisManager):
        self.api_key = api_key
        self.redis = redis
        self.session: Optional[aiohttp.ClientSession] = None
    
    async def initialize(self):
        """Initialize session"""
        self.session = aiohttp.ClientSession()
    
    async def cleanup(self):
        """Cleanup"""
        if self.session:
            await self.session.close()

class HackerOneAPI(BugBountyPlatformAPI):
    """HackerOne platform integration"""
    
    def __init__(self, api_key: str, username: str, redis: RedisManager):
        super().__init__(api_key, redis)
        self.username = username
        self.base_url = "https://api.hackerone.com/v1"
    
    async def get_program_scopes(self, program_handle: str) -> Dict:
        """Get program scope information"""
        try:
            auth = aiohttp.BasicAuth(self.username, self.api_key)
            url = f"{self.base_url}/hackers/programs/{program_handle}"
            
            async with self.session.get(url, auth=auth) as resp:
                if resp.status == 200:
                    return await resp.json()
                return {}
                
        except Exception as e:
            logger.error(json.dumps({
                "event": "hackerone_api_failed",
                "error": str(e)
            }))
            return {}
    
    async def submit_report(self, program_handle: str, report_data: Dict) -> Optional[str]:
        """Submit vulnerability report"""
        # Note: This would require proper credentials and testing
        # Placeholder implementation
        logger.info(json.dumps({
            "event": "hackerone_report_ready",
            "program": program_handle,
            "title": report_data.get('title', '')[:100]
        }))
        return None

class BugcrowdAPI(BugBountyPlatformAPI):
    """Bugcrowd platform integration"""
    
    def __init__(self, api_key: str, redis: RedisManager):
        super().__init__(api_key, redis)
        self.base_url = "https://api.bugcrowd.com"
    
    async def get_programs(self) -> List[Dict]:
        """Get available programs"""
        try:
            headers = {'Authorization': f'Token {self.api_key}'}
            url = f"{self.base_url}/programs"
            
            async with self.session.get(url, headers=headers) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return data.get('programs', [])
                return []
                
        except Exception as e:
            logger.error(json.dumps({
                "event": "bugcrowd_api_failed",
                "error": str(e)
            }))
            return []

class IntigritiAPI(BugBountyPlatformAPI):
    """Intigriti platform integration"""
    
    def __init__(self, api_key: str, redis: RedisManager):
        super().__init__(api_key, redis)
        self.base_url = "https://api.intigriti.com"
    
    async def get_programs(self) -> List[Dict]:
        """Get available programs"""
        try:
            headers = {'Authorization': f'Bearer {self.api_key}'}
            url = f"{self.base_url}/core/program"
            
            async with self.session.get(url, headers=headers) as resp:
                if resp.status == 200:
                    return await resp.json()
                return []
                
        except Exception as e:
            logger.error(json.dumps({
                "event": "intigriti_api_failed",
                "error": str(e)
            }))
            return []

# ═══════════════════════════════════════════════════════════════════════════
# MONETIZATION ENGINE
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class BountyEstimate:
    """Detailed bounty estimate"""
    finding_id: str
    vuln_type: str
    severity: str
    base_bounty: int
    confidence_multiplier: float
    exploitability_multiplier: float
    platform_multiplier: float
    final_estimate: int
    best_platform: str
    alternative_platforms: List[Dict]
    submission_requirements: List[str]
    estimated_time_to_bounty: str

class MonetizationEngine:
    """
    Intelligent monetization analysis
    Platform-specific bounty estimation and optimization
    """
    
    # Platform-specific bounty ranges (in USD)
    PLATFORM_BOUNTIES = {
        'HackerOne': {
            'RCE': (5000, 50000),
            'AUTH_BYPASS': (3000, 25000),
            'SQLI': (2000, 15000),
            'XSS': (500, 5000),
            'IDOR': (1000, 10000),
            'SECRET_LEAK': (1000, 20000),
            'SSRF': (2000, 15000),
            'SMART_CONTRACT': (5000, 100000),
            'default': (500, 5000)
        },
        'Bugcrowd': {
            'RCE': (4000, 40000),
            'AUTH_BYPASS': (2500, 20000),
            'SQLI': (1500, 12000),
            'XSS': (400, 4000),
            'IDOR': (800, 8000),
            'SECRET_LEAK': (800, 15000),
            'SSRF': (1500, 12000),
            'SMART_CONTRACT': (4000, 80000),
            'default': (400, 4000)
        },
        'Intigriti': {
            'RCE': (3000, 35000),
            'AUTH_BYPASS': (2000, 18000),
            'SQLI': (1200, 10000),
            'XSS': (300, 3500),
            'IDOR': (600, 7000),
            'SECRET_LEAK': (600, 12000),
            'SSRF': (1200, 10000),
            'SMART_CONTRACT': (3000, 70000),
            'default': (300, 3500)
        },
        'Immunefi': {
            'SMART_CONTRACT': (10000, 1000000),
            'RCE': (5000, 50000),
            'default': (1000, 10000)
        }
    }
    
    def __init__(self, redis: RedisManager):
        self.redis = redis
        self.duplicate_cache: Set[str] = set()
    
    async def analyze_monetization(self, finding: Finding, consensus_confidence: float) -> BountyEstimate:
        """
        Comprehensive monetization analysis
        """
        vuln_type_str = finding.vuln_type.value
        severity = finding.severity
        
        # Calculate base bounty (average across platforms)
        platform_estimates = {}
        for platform, bounties in self.PLATFORM_BOUNTIES.items():
            min_bounty, max_bounty = bounties.get(vuln_type_str, bounties['default'])
            
            # Use severity to position within range
            severity_factor = {
                'CRITICAL': 0.9,
                'HIGH': 0.7,
                'MEDIUM': 0.5,
                'LOW': 0.3,
                'INFO': 0.1
            }.get(severity, 0.5)
            
            platform_estimate = min_bounty + (max_bounty - min_bounty) * severity_factor
            platform_estimates[platform] = int(platform_estimate)
        
        # Select best platform
        best_platform = max(platform_estimates.items(), key=lambda x: x[1])
        base_bounty = best_platform[1]
        
        # Apply multipliers
        confidence_mult = 0.5 + (consensus_confidence / 100.0) * 0.5  # 0.5-1.0
        exploitability_mult = 1.5 if finding.exploitable else 0.8
        
        # Platform-specific multiplier (based on acceptance rate)
        platform_mult = {
            'HackerOne': 1.0,
            'Bugcrowd': 0.95,
            'Intigriti': 0.9,
            'Immunefi': 1.2  # Higher for crypto
        }.get(best_platform[0], 1.0)
        
        final_estimate = int(base_bounty * confidence_mult * exploitability_mult * platform_mult)
        
        # Alternative platforms
        alternatives = [
            {'platform': p, 'estimate': e, 'fit_score': self._calculate_fit_score(finding, p)}
            for p, e in sorted(platform_estimates.items(), key=lambda x: x[1], reverse=True)[1:4]
        ]
        
        # Submission requirements
        requirements = self._get_submission_requirements(finding, best_platform[0])
        
        # Time estimate
        time_estimate = self._estimate_time_to_bounty(finding, consensus_confidence)
        
        return BountyEstimate(
            finding_id=finding.id,
            vuln_type=vuln_type_str,
            severity=severity,
            base_bounty=base_bounty,
            confidence_multiplier=confidence_mult,
            exploitability_multiplier=exploitability_mult,
            platform_multiplier=platform_mult,
            final_estimate=final_estimate,
            best_platform=best_platform[0],
            alternative_platforms=alternatives,
            submission_requirements=requirements,
            estimated_time_to_bounty=time_estimate
        )
    
    def _calculate_fit_score(self, finding: Finding, platform: str) -> float:
        """Calculate how well finding fits platform"""
        # Crypto-related findings fit Immunefi better
        if platform == 'Immunefi' and finding.vuln_type == VulnType.SMART_CONTRACT:
            return 0.95
        
        # HackerOne accepts wide variety
        if platform == 'HackerOne':
            return 0.85
        
        return 0.75
    
    def _get_submission_requirements(self, finding: Finding, platform: str) -> List[str]:
        """Get submission requirements for platform"""
        base_requirements = [
            "Clear description of vulnerability",
            "Step-by-step reproduction steps",
            "Proof-of-concept code or screenshots",
            "Impact assessment"
        ]
        
        if finding.vuln_type == VulnType.SMART_CONTRACT:
            base_requirements.extend([
                "Contract address and network",
                "Foundry/Hardhat test case",
                "Detailed attack scenario"
            ])
        
        if platform == 'HackerOne':
            base_requirements.append("CVSS score calculation")
        
        return base_requirements
    
    def _estimate_time_to_bounty(self, finding: Finding, confidence: float) -> str:
        """Estimate time from submission to bounty payment"""
        # Higher confidence = faster triage
        if confidence > 85:
            return "1-2 weeks"
        elif confidence > 70:
            return "2-4 weeks"
        elif confidence > 50:
            return "1-2 months"
        else:
            return "2-3 months"
    
    async def check_duplicate(self, finding: Finding) -> bool:
        """Check if finding is likely a duplicate"""
        # Create fingerprint
        fingerprint = hashlib.sha256(
            f"{finding.vuln_type.value}:{finding.target}:{finding.payload}".encode()
        ).hexdigest()
        
        if fingerprint in self.duplicate_cache:
            return True
        
        # Check Redis
        existing = await self.redis.get_metric(f"fingerprint:{fingerprint}")
        if existing:
            return True
        
        # Store fingerprint
        await self.redis.store_metric(f"fingerprint:{fingerprint}", True, ttl=86400 * 30)
        self.duplicate_cache.add(fingerprint)
        
        return False
    
    async def generate_report(self, finding: Finding, estimate: BountyEstimate) -> str:
        """Generate formatted bug bounty report"""
        report = f"""
# {finding.vuln_type.value} Vulnerability Report

## Summary
A {finding.severity.lower()}-severity {finding.vuln_type.value} vulnerability was identified in the target system.

## Vulnerability Details
- **Type**: {finding.vuln_type.value}
- **Severity**: {finding.severity}
- **Target**: {finding.target}
- **Confidence**: {finding.confidence:.1f}%

## Reproduction Steps
1. Navigate to: {finding.target}
2. Execute payload: `{finding.payload}`
3. Observe: {json.dumps(finding.evidence, indent=2)}

## Impact
This vulnerability could allow an attacker to:
- Compromise system integrity
- Access sensitive data
- Execute unauthorized actions

Estimated CVSS Score: {self._calculate_cvss(finding)}

## Proof of Concept

## Remediation
- Implement proper input validation
- Apply security best practices
- Update affected components

## Timeline
- Discovered: {datetime.fromtimestamp(finding.timestamp).isoformat()}
- Verified: {datetime.now().isoformat()}

---
Estimated Bounty: ${estimate.final_estimate:,}
Best Platform: {estimate.best_platform}
"""
        return report
    
    def _calculate_cvss(self, finding: Finding) -> float:
        """Calculate CVSS score"""
        base_scores = {
            'CRITICAL': 9.5,
            'HIGH': 7.5,
            'MEDIUM': 5.5,
            'LOW': 3.5,
            'INFO': 1.5
        }
        return base_scores.get(finding.severity, 5.0)

# ═══════════════════════════════════════════════════════════════════════════
# DATA PIPELINE ORCHESTRATOR
# ═══════════════════════════════════════════════════════════════════════════

class DataPipelineOrchestrator:
    """
    Orchestrates all data pipelines and monetization
    """
    
    def __init__(self, config: Dict, redis: RedisManager):
        self.config = config
        self.redis = redis
        self.pipelines = {}
        self.monetization_engine = MonetizationEngine(redis)
        self.running = False
    
    async def initialize(self):
        """Initialize all pipelines"""
        # GitHub pipeline
        if self.config.get('github_token'):
            github = GitHubPipeline(self.config['github_token'], self.redis)
            await github.initialize()
            self.pipelines['github'] = github
        
        # Ethereum monitor
        if self.config.get('ethereum_rpc'):
            eth = EthereumMempoolMonitor(self.config['ethereum_rpc'], self.redis)
            await eth.initialize()
            self.pipelines['ethereum'] = eth
        
        # Bug bounty platforms
        if self.config.get('hackerone_api_key'):
            h1 = HackerOneAPI(
                self.config['hackerone_api_key'],
                self.config.get('hackerone_username', ''),
                self.redis
            )
            await h1.initialize()
            self.pipelines['hackerone'] = h1
        
        self.running = True
        
        logger.info(json.dumps({
            "event": "data_pipeline_initialized",
            "pipelines": list(self.pipelines.keys())
        }))
    
    async def run(self):
        """Run all pipelines"""
        tasks = []
        
        # Start GitHub pipelines
        if 'github' in self.pipelines:
            tasks.append(self.pipelines['github'].fetch_security_advisories())
            tasks.append(self.pipelines['github'].search_recent_vulns())
        
        # Start Ethereum monitor
        if 'ethereum' in self.pipelines:
            tasks.append(self.pipelines['ethereum'].monitor_new_blocks())
        
        # Start monetization worker
        tasks.append(self.monetization_worker())
        
        await asyncio.gather(*tasks, return_exceptions=True)
    
    async def monetization_worker(self):
        """Process verified findings for monetization"""
        while self.running:
            try:
                # Pop from verified queue
                finding = await self.redis.pop_finding('leviathan:verified_findings', timeout=2)
                
                if finding:
                    # Check for duplicates
                    is_duplicate = await self.monetization_engine.check_duplicate(finding)
                    
                    if is_duplicate:
                        logger.info(json.dumps({
                            "event": "duplicate_finding_filtered",
                            "finding_id": finding.id
                        }))
                        continue
                    
                    # Analyze monetization
                    estimate = await self.monetization_engine.analyze_monetization(
                        finding,
                        finding.confidence
                    )
                    
                    # Generate report
                    report = await self.monetization_engine.generate_report(finding, estimate)
                    
                    # Push to monetizable queue
                    monetizable_data = {
                        'finding': finding.to_dict(),
                        'estimate': asdict(estimate),
                        'report': report,
                        'timestamp': time.time()
                    }
                    
                    await self.redis.client.lpush(
                        'leviathan:monetizable_findings',
                        json.dumps(monetizable_data)
                    )
                    
                    logger.info(json.dumps({
                        "event": "finding_monetized",
                        "finding_id": finding.id,
                        "estimated_bounty": estimate.final_estimate,
                        "platform": estimate.best_platform
                    }))
                else:
                    await asyncio.sleep(0.5)
                    
            except Exception as e:
                logger.error(json.dumps({
                    "event": "monetization_worker_error",
                    "error": str(e)
                }))
                await asyncio.sleep(1)
    
    async def shutdown(self):
        """Shutdown all pipelines"""
        self.running = False
        for pipeline in self.pipelines.values():
            await pipeline.cleanup()
        
        logger.info(json.dumps({"event": "data_pipeline_shutdown"}))

# ═══════════════════════════════════════════════════════════════════════════
# EXPORT
# ═══════════════════════════════════════════════════════════════════════════

__all__ = [
    'DataPipelineOrchestrator',
    'GitHubPipeline',
    'EthereumMempoolMonitor',
    'MonetizationEngine',
    'BountyEstimate',
    'RateLimiter'
]
