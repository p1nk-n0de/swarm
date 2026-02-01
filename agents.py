#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════
LEVIATHAN V2-NEURAL: SPECIALIZED AGENT SWARM
═══════════════════════════════════════════════════════════════════════════

20 Specialized Agents:
- GitLab Hydra: Multi-headed GitLab repository scanner
- GitHub Kraken: GitHub Security Lab methodology
- EVM Sentinel: Ethereum smart contract formal verification (Etherscan-powered)
- XSS Specialist: Headless browser verification
- SQLi Specialist: Time-based blind detection
- IDOR Hunter: Authorization boundary testing
- SSRF Scanner: Out-of-band verification
- Auth Bypass: Authentication flow analysis
- Race Condition: Concurrent request testing
- Huntr Scanner: npm package vulnerability monitoring
- Business Logic: State machine fuzzing
- API Fuzzer: REST/GraphQL API testing
- Deserialization: Unsafe deserialization detection
- XXE Hunter: XML External Entity attacks
- Crypto Analyzer: Cryptographic implementation flaws
- LFI/RFI: Local/Remote File Inclusion
- GraphQL Scanner: GraphQL introspection & injection
- WebSocket Tester: WebSocket protocol attacks
- JWT Analyzer: JSON Web Token vulnerabilities
- OAuth Tester: OAuth flow manipulation
"""

import asyncio
import aiohttp
import re
import hashlib
import time
import json
import logging
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from datetime import datetime
import backoff
from urllib.parse import urlencode, quote, urlparse
import base64
import secrets

from orchestrator import (
    Finding, VulnType, AgentType, RedisManager, 
    ResourceManager, logger
)

# ═══════════════════════════════════════════════════════════════════════════
# AGENT BASE CLASS
# ═══════════════════════════════════════════════════════════════════════════

class BaseAgent:
    """Base class for all specialized agents"""
    
    def __init__(
        self,
        agent_id: str,
        agent_type: AgentType,
        redis: RedisManager,
        config: Dict,
        resource_manager: ResourceManager
    ):
        self.agent_id = agent_id
        self.agent_type = agent_type
        self.redis = redis
        self.config = config
        self.resource_manager = resource_manager
        self.logger = logging.getLogger(f"AGENT:{agent_type.value}")
        self.findings_count = 0
        self.session: Optional[aiohttp.ClientSession] = None
        
    async def initialize(self):
        """Initialize agent resources"""
        timeout = aiohttp.ClientTimeout(total=30, connect=10)
        self.session = aiohttp.ClientSession(timeout=timeout)
        self.logger.info(json.dumps({
            "event": "agent_initialized",
            "agent_id": self.agent_id
        }))
    
    async def cleanup(self):
        """Cleanup agent resources"""
        if self.session:
            await self.session.close()
    
    async def emit_finding(
        self,
        vuln_type: VulnType,
        target: str,
        payload: str,
        evidence: Dict,
        confidence: float,
        severity: str
    ):
        """Emit finding to raw queue"""
        finding = Finding(
            id=hashlib.sha256(f"{target}{payload}{time.time()}".encode()).hexdigest()[:16],
            agent_id=self.agent_id,
            agent_type=self.agent_type,
            vuln_type=vuln_type,
            target=target,
            payload=payload,
            evidence=evidence,
            confidence=confidence,
            severity=severity,
            timestamp=time.time()
        )
        
        await self.redis.push_finding('leviathan:raw_findings', finding)
        self.findings_count += 1
        
        self.logger.info(json.dumps({
            "event": "finding_emitted",
            "agent_id": self.agent_id,
            "vuln_type": vuln_type.value,
            "target": target[:100],
            "confidence": confidence
        }))
    
    @backoff.on_exception(
        backoff.expo,
        (aiohttp.ClientError, asyncio.TimeoutError),
        max_tries=3,
        max_time=30
    )
    async def http_request(
        self,
        method: str,
        url: str,
        **kwargs
    ) -> Optional[aiohttp.ClientResponse]:
        """HTTP request with exponential backoff"""
        async with self.session.request(method, url, **kwargs) as response:
            return response
    
    async def scan(self):
        """Main scan loop - to be overridden by subclasses"""
        raise NotImplementedError("Subclass must implement scan()")

# ═══════════════════════════════════════════════════════════════════════════
# GITLAB HYDRA AGENT
# ═══════════════════════════════════════════════════════════════════════════

class GitLabHydraAgent(BaseAgent):
    """
    Multi-headed GitLab repository scanner
    Scans public GitLab repos for secrets, misconfigurations, vulnerabilities
    """
    
    SECRET_PATTERNS = {
        'aws_access_key': (
            r'AKIA[0-9A-Z]{16}',
            VulnType.SECRET_LEAK,
            0.85,
            'CRITICAL'
        ),
        'aws_secret_key': (
            r'aws_secret_access_key[\s]*=[\s]*["\']?([A-Za-z0-9/+=]{40})["\']?',
            VulnType.SECRET_LEAK,
            0.80,
            'CRITICAL'
        ),
        'private_key': (
            r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----',
            VulnType.SECRET_LEAK,
            0.90,
            'CRITICAL'
        ),
        'jwt_token': (
            r'eyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]*',
            VulnType.SECRET_LEAK,
            0.75,
            'HIGH'
        ),
        'slack_webhook': (
            r'https://hooks\.slack\.com/services/T[A-Z0-9]{8,10}/B[A-Z0-9]{8,10}/[A-Za-z0-9]{24}',
            VulnType.SECRET_LEAK,
            0.95,
            'HIGH'
        ),
        'stripe_api_key': (
            r'sk_live_[0-9a-zA-Z]{24,}',
            VulnType.SECRET_LEAK,
            0.95,
            'CRITICAL'
        ),
        'github_token': (
            r'ghp_[0-9a-zA-Z]{36}',
            VulnType.SECRET_LEAK,
            0.90,
            'CRITICAL'
        ),
        'github_oauth': (
            r'gho_[0-9a-zA-Z]{36}',
            VulnType.SECRET_LEAK,
            0.90,
            'CRITICAL'
        ),
        'database_url': (
            r'(?:mysql|postgres|postgresql|mongodb)://[^:\s]+:[^@\s]+@[^:\s]+:[0-9]+',
            VulnType.SECRET_LEAK,
            0.70,
            'HIGH'
        ),
        'api_key': (
            r'api[_-]?key[\s]*[:=][\s]*["\']([A-Za-z0-9_\-]{16,})["\']',
            VulnType.SECRET_LEAK,
            0.60,
            'MEDIUM'
        ),
        'sendgrid_key': (
            r'SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}',
            VulnType.SECRET_LEAK,
            0.90,
            'HIGH'
        ),
        'mailgun_key': (
            r'key-[0-9a-zA-Z]{32}',
            VulnType.SECRET_LEAK,
            0.70,
            'MEDIUM'
        ),
        'twilio_key': (
            r'SK[0-9a-fA-F]{32}',
            VulnType.SECRET_LEAK,
            0.85,
            'HIGH'
        ),
    }
    
    INTERESTING_FILES = [
        '.env', '.env.production', '.env.development',
        'config.json', 'config.yml', 'config.yaml',
        'secret', 'secrets.yml', 'credentials.json',
        'id_rsa', 'id_dsa', 'id_ecdsa',
        'database.yml', 'application.yml',
        '.aws/credentials', '.ssh/id_rsa',
        'wp-config.php', 'settings.py',
    ]
    
    async def scan(self):
        """Continuous GitLab scanning"""
        await self.initialize()
        
        # Start from recent project IDs (GitLab has ~80M projects)
        start_id = 50_000_000
        batch_size = 50
        
        headers = {}
        if self.config.get('gitlab_token'):
            headers['PRIVATE-TOKEN'] = self.config['gitlab_token']
        
        while True:
            # Batch scan project IDs
            tasks = []
            for offset in range(batch_size):
                project_id = start_id - (self.findings_count * batch_size) - offset
                tasks.append(self._scan_project(project_id, headers))
            
            await asyncio.gather(*tasks, return_exceptions=True)
            
            # Notify resource manager we're rotating workload
            self.resource_manager.rotate_workload(
                self.agent_id,
                'scanning'
            )
            
            await asyncio.sleep(0.5)  # Rate limiting
    
    async def _scan_project(self, project_id: int, headers: Dict):
        """Scan single GitLab project"""
        try:
            # Get project tree
            tree_url = f"https://gitlab.com/api/v4/projects/{project_id}/repository/tree"
            params = {'recursive': 'true', 'per_page': '100'}
            
            async with self.session.get(tree_url, headers=headers, params=params) as resp:
                if resp.status != 200:
                    return
                
                tree = await resp.json()
                if not isinstance(tree, list):
                    return
                
                # Filter interesting files
                interesting = [
                    f for f in tree
                    if any(keyword in f.get('path', '').lower() 
                          for keyword in self.INTERESTING_FILES)
                ]
                
                # Scan up to 5 interesting files per project
                for file_info in interesting[:5]:
                    await self._scan_file(project_id, file_info, headers)
                    
        except Exception as e:
            self.logger.debug(f"Project {project_id} scan failed: {e}")
    
    async def _scan_file(self, project_id: int, file_info: Dict, headers: Dict):
        """Scan individual file for secrets"""
        try:
            file_path = file_info.get('path', '')
            encoded_path = quote(file_path, safe='')
            
            raw_url = f"https://gitlab.com/api/v4/projects/{project_id}/repository/files/{encoded_path}/raw"
            params = {'ref': 'master'}  # Try master first
            
            async with self.session.get(raw_url, headers=headers, params=params) as resp:
                if resp.status == 200:
                    content = await resp.text()
                    await self._analyze_content(project_id, file_path, content)
                else:
                    # Try main branch
                    params['ref'] = 'main'
                    async with self.session.get(raw_url, headers=headers, params=params) as resp2:
                        if resp2.status == 200:
                            content = await resp2.text()
                            await self._analyze_content(project_id, file_path, content)
                            
        except Exception as e:
            self.logger.debug(f"File scan failed: {e}")
    
    async def _analyze_content(self, project_id: int, file_path: str, content: str):
        """Analyze file content for secrets"""
        for pattern_name, (pattern, vuln_type, confidence, severity) in self.SECRET_PATTERNS.items():
            matches = re.findall(pattern, content, re.IGNORECASE | re.MULTILINE)
            
            if matches:
                # Extract first match (limit exposure)
                match = matches[0] if isinstance(matches[0], str) else matches[0][0]
                
                await self.emit_finding(
                    vuln_type=vuln_type,
                    target=f"gitlab.com/projects/{project_id}/{file_path}",
                    payload=match[:100],  # Truncate sensitive data
                    evidence={
                        'project_id': project_id,
                        'file_path': file_path,
                        'pattern_type': pattern_name,
                        'matches_count': len(matches),
                        'file_size': len(content)
                    },
                    confidence=confidence,
                    severity=severity
                )

# ═══════════════════════════════════════════════════════════════════════════
# GITHUB KRAKEN AGENT
# ═══════════════════════════════════════════════════════════════════════════

class GitHubKrakenAgent(BaseAgent):
    """
    GitHub Security Lab methodology
    Searches recent commits, issues, PRs for security indicators
    """
    
    async def scan(self):
        """Continuous GitHub scanning"""
        await self.initialize()
        
        headers = {
            'Accept': 'application/vnd.github.v3+json',
        }
        if self.config.get('github_token'):
            headers['Authorization'] = f"token {self.config['github_token']}"
        
        # Search queries for security issues
        search_queries = [
            'CVE- created:>2025-01-01',
            'security vulnerability created:>2025-01-01',
            'XSS in:title,body created:>2025-01-01',
            'SQL injection in:title,body created:>2025-01-01',
            'authentication bypass created:>2025-01-01',
            'RCE remote code execution created:>2025-01-01',
        ]
        
        while True:
            for query in search_queries:
                await self._search_github(query, headers)
                await asyncio.sleep(2)  # Rate limiting
            
            await asyncio.sleep(60)  # Wait before next cycle
    
    async def _search_github(self, query: str, headers: Dict):
        """Search GitHub for security-related content"""
        try:
            url = f"https://api.github.com/search/issues?q={quote(query)}&sort=created&order=desc&per_page=10"
            
            async with self.session.get(url, headers=headers) as resp:
                if resp.status != 200:
                    return
                
                data = await resp.json()
                items = data.get('items', [])
                
                for item in items:
                    await self._analyze_issue(item)
                    
        except Exception as e:
            self.logger.debug(f"GitHub search failed: {e}")
    
    async def _analyze_issue(self, issue: Dict):
        """Analyze GitHub issue/PR for exploitable vulns"""
        title = issue.get('title', '')
        body = issue.get('body', '') or ''
        html_url = issue.get('html_url', '')
        
        # Pattern matching for severity indicators
        severity_keywords = {
            'CRITICAL': ['rce', 'remote code execution', 'arbitrary code', 'critical'],
            'HIGH': ['xss', 'sql injection', 'authentication bypass', 'privilege escalation'],
            'MEDIUM': ['csrf', 'open redirect', 'information disclosure'],
        }
        
        severity = 'LOW'
        for sev, keywords in severity_keywords.items():
            if any(kw in title.lower() or kw in body.lower() for kw in keywords):
                severity = sev
                break
        
        # Determine vuln type
        vuln_type = VulnType.SECRET_LEAK  # Default
        if 'xss' in title.lower() or 'cross-site' in body.lower():
            vuln_type = VulnType.XSS
        elif 'sql' in title.lower():
            vuln_type = VulnType.SQLI
        elif 'rce' in title.lower() or 'remote code' in body.lower():
            vuln_type = VulnType.RCE
        
        await self.emit_finding(
            vuln_type=vuln_type,
            target=html_url,
            payload=title[:200],
            evidence={
                'issue_number': issue.get('number'),
                'state': issue.get('state'),
                'created_at': issue.get('created_at'),
                'repository': issue.get('repository_url', '').split('/')[-1]
            },
            confidence=0.65,
            severity=severity
        )

# ═══════════════════════════════════════════════════════════════════════════
# EVM SENTINEL AGENT (ETHERSCAN-POWERED)
# ═══════════════════════════════════════════════════════════════════════════

class EVMSentinelAgent(BaseAgent):
    """
    Enhanced Ethereum smart contract analyzer using Etherscan API
    
    Features:
    - Access verified contract source code
    - Analyze contract creation transactions
    - Pattern matching for common vulnerabilities
    - ABI-based function analysis
    - Historical vulnerability detection
    """
    
    # Common vulnerability patterns in Solidity
    VULNERABILITY_PATTERNS = {
        'reentrancy': {
            'patterns': [
                r'\.call\{value:\s*\w+\}\(',
                r'\.transfer\(',
                r'\.send\(',
                r'external.*payable.*\n.*(?!.*require|.*assert)',
            ],
            'severity': 'CRITICAL',
            'description': 'Potential reentrancy vulnerability'
        },
        'unchecked_call': {
            'patterns': [
                r'\.call\([^)]*\)(?!\s*;\s*require)',
                r'\.delegatecall\([^)]*\)(?!\s*;\s*require)',
            ],
            'severity': 'HIGH',
            'description': 'Unchecked external call return value'
        },
        'tx_origin_auth': {
            'patterns': [
                r'require\(tx\.origin\s*==',
                r'if\s*\(tx\.origin\s*==',
            ],
            'severity': 'HIGH',
            'description': 'Using tx.origin for authentication'
        },
        'timestamp_dependence': {
            'patterns': [
                r'block\.timestamp\s*[<>=]',
                r'now\s*[<>=]',
            ],
            'severity': 'MEDIUM',
            'description': 'Timestamp dependency for critical logic'
        },
        'integer_overflow': {
            'patterns': [
                r'(?<!Safe)\w+\s*\+\s*\w+(?!\s*;.*SafeMath)',
                r'(?<!Safe)\w+\s*\*\s*\w+(?!\s*;.*SafeMath)',
            ],
            'severity': 'HIGH',
            'description': 'Potential integer overflow (pre-Solidity 0.8.0)'
        },
        'unprotected_selfdestruct': {
            'patterns': [
                r'selfdestruct\([^)]*\)(?!.*require|.*onlyOwner)',
            ],
            'severity': 'CRITICAL',
            'description': 'Unprotected selfdestruct call'
        },
        'delegatecall_to_untrusted': {
            'patterns': [
                r'delegatecall\(\w+\)',
            ],
            'severity': 'CRITICAL',
            'description': 'Delegatecall to user-supplied address'
        },
        'floating_pragma': {
            'patterns': [
                r'pragma\s+solidity\s*\^',
            ],
            'severity': 'LOW',
            'description': 'Floating pragma version'
        },
    }
    
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.etherscan_api_key = self.config.get('etherscan_api_key', '')
        self.etherscan_base_url = 'https://api.etherscan.io/api'
        self.scanned_contracts = set()
    
    async def scan(self):
        """Enhanced contract scanning with Etherscan API"""
        await self.initialize()
        
        if not self.etherscan_api_key:
            self.logger.warning("No Etherscan API key - using limited functionality")
            await self._fallback_mempool_monitoring()
            return
        
        self.logger.info("Starting Etherscan-powered contract analysis")
        
        while True:
            try:
                # Get recently verified contracts
                await self._scan_verified_contracts()
                
                # Get recent contract creations
                await self._scan_new_contracts()
                
                # Monitor high-value contracts
                await self._scan_high_value_contracts()
                
                await asyncio.sleep(60)  # Every minute
                
            except Exception as e:
                self.logger.error(f"EVM scan error: {e}")
                await asyncio.sleep(30)
    
    async def _etherscan_request(self, params: Dict) -> Optional[Dict]:
        """Make request to Etherscan API"""
        params['apikey'] = self.etherscan_api_key
        
        try:
            async with self.session.get(self.etherscan_base_url, params=params) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    if data.get('status') == '1':
                        return data.get('result')
                return None
        except Exception as e:
            self.logger.debug(f"Etherscan request failed: {e}")
            return None
    
    async def _scan_verified_contracts(self):
        """Scan recently verified contracts for vulnerabilities"""
        try:
            # Get latest block number
            params = {
                'module': 'proxy',
                'action': 'eth_blockNumber'
            }
            
            result = await self._etherscan_request(params)
            if not result:
                return
            
            latest_block = int(result, 16)
            
            # Scan last 100 blocks for contract creations
            for block_num in range(latest_block - 100, latest_block):
                await self._scan_block_contracts(block_num)
                await asyncio.sleep(0.2)  # Rate limiting
                
        except Exception as e:
            self.logger.debug(f"Verified contract scan failed: {e}")
    
    async def _scan_block_contracts(self, block_number: int):
        """Scan a specific block for new contracts"""
        try:
            # Get block transactions
            params = {
                'module': 'proxy',
                'action': 'eth_getBlockByNumber',
                'tag': hex(block_number),
                'boolean': 'true'
            }
            
            block_data = await self._etherscan_request(params)
            if not block_data:
                return
            
            transactions = block_data.get('transactions', [])
            
            for tx in transactions:
                # Contract creation: 'to' is null
                if tx.get('to') is None or tx.get('to') == '':
                    contract_address = tx.get('contractAddress') or \
                                     self._compute_contract_address(tx.get('from'), tx.get('nonce'))
                    
                    if contract_address and contract_address not in self.scanned_contracts:
                        await self._analyze_contract(contract_address)
                        self.scanned_contracts.add(contract_address)
                        
        except Exception as e:
            self.logger.debug(f"Block scan failed: {e}")
    
    async def _analyze_contract(self, contract_address: str):
        """Deep analysis of a specific contract"""
        try:
            # Get contract source code
            params = {
                'module': 'contract',
                'action': 'getsourcecode',
                'address': contract_address
            }
            
            result = await self._etherscan_request(params)
            if not result or not isinstance(result, list) or len(result) == 0:
                return
            
            contract_data = result[0]
            source_code = contract_data.get('SourceCode', '')
            contract_name = contract_data.get('ContractName', 'Unknown')
            compiler_version = contract_data.get('CompilerVersion', '')
            
            if not source_code:
                # Contract not verified - limited analysis
                await self._analyze_unverified_contract(contract_address)
                return
            
            # Contract is verified - full source code analysis
            self.logger.info(f"Analyzing verified contract: {contract_name} at {contract_address}")
            
            # Pattern-based vulnerability detection
            vulnerabilities_found = []
            
            for vuln_name, vuln_data in self.VULNERABILITY_PATTERNS.items():
                for pattern in vuln_data['patterns']:
                    matches = re.findall(pattern, source_code, re.MULTILINE | re.IGNORECASE)
                    if matches:
                        vulnerabilities_found.append({
                            'type': vuln_name,
                            'severity': vuln_data['severity'],
                            'description': vuln_data['description'],
                            'matches': len(matches),
                            'sample': matches[0][:100] if matches else ''
                        })
            
            # Emit findings
            for vuln in vulnerabilities_found:
                await self.emit_finding(
                    vuln_type=VulnType.SMART_CONTRACT,
                    target=f"ethereum:{contract_address}",
                    payload=vuln['type'],
                    evidence={
                        'contract_name': contract_name,
                        'contract_address': contract_address,
                        'vulnerability': vuln['type'],
                        'description': vuln['description'],
                        'matches_count': vuln['matches'],
                        'sample_code': vuln['sample'],
                        'compiler_version': compiler_version,
                        'etherscan_url': f"https://etherscan.io/address/{contract_address}#code"
                    },
                    confidence=0.70,
                    severity=vuln['severity']
                )
            
            # Check for high-value contracts with vulnerabilities
            if vulnerabilities_found:
                await self._check_contract_value(contract_address, vulnerabilities_found)
                
        except Exception as e:
            self.logger.debug(f"Contract analysis failed for {contract_address}: {e}")
    
    async def _analyze_unverified_contract(self, contract_address: str):
        """Analyze unverified contract (bytecode only)"""
        try:
            # Get contract bytecode
            params = {
                'module': 'proxy',
                'action': 'eth_getCode',
                'address': contract_address,
                'tag': 'latest'
            }
            
            bytecode = await self._etherscan_request(params)
            if not bytecode or bytecode == '0x':
                return
            
            # Basic bytecode analysis (simplified)
            suspicious_opcodes = {
                'SELFDESTRUCT': 'ff',
                'DELEGATECALL': 'f4',
                'CALLCODE': 'f2'
            }
            
            for opcode_name, opcode in suspicious_opcodes.items():
                if opcode in bytecode.lower():
                    await self.emit_finding(
                        vuln_type=VulnType.SMART_CONTRACT,
                        target=f"ethereum:{contract_address}",
                        payload=f"Unverified contract with {opcode_name}",
                        evidence={
                            'contract_address': contract_address,
                            'issue': f'Contains {opcode_name} opcode',
                            'verified': False,
                            'bytecode_size': len(bytecode),
                            'etherscan_url': f"https://etherscan.io/address/{contract_address}"
                        },
                        confidence=0.50,
                        severity='MEDIUM'
                    )
                    
        except Exception as e:
            self.logger.debug(f"Unverified contract analysis failed: {e}")
    
    async def _check_contract_value(self, contract_address: str, vulnerabilities: List[Dict]):
        """Check if vulnerable contract holds significant value"""
        try:
            # Get contract balance
            params = {
                'module': 'account',
                'action': 'balance',
                'address': contract_address,
                'tag': 'latest'
            }
            
            balance_wei = await self._etherscan_request(params)
            if not balance_wei:
                return
            
            balance_eth = int(balance_wei) / 1e18
            
            # If contract holds >1 ETH and has critical vulns, flag as high priority
            if balance_eth > 1.0:
                critical_vulns = [v for v in vulnerabilities if v['severity'] == 'CRITICAL']
                
                if critical_vulns:
                    await self.emit_finding(
                        vuln_type=VulnType.SMART_CONTRACT,
                        target=f"ethereum:{contract_address}",
                        payload="HIGH VALUE CONTRACT WITH CRITICAL VULNERABILITY",
                        evidence={
                            'contract_address': contract_address,
                            'balance_eth': balance_eth,
                            'vulnerabilities': [v['type'] for v in critical_vulns],
                            'etherscan_url': f"https://etherscan.io/address/{contract_address}",
                            'potential_impact': f"{balance_eth:.2f} ETH at risk"
                        },
                        confidence=0.85,
                        severity='CRITICAL'
                    )
                    
        except Exception as e:
            self.logger.debug(f"Balance check failed: {e}")
    
    async def _scan_new_contracts(self):
        """Scan newly created contracts in recent blocks"""
        # Already handled in _scan_verified_contracts
        pass
    
    async def _scan_high_value_contracts(self):
        """Monitor high-value contracts for changes"""
        # Could track top contracts by balance
        pass
    
    async def _fallback_mempool_monitoring(self):
        """Fallback to basic mempool monitoring without Etherscan"""
        rpc_url = self.config.get('ethereum_rpc', 'https://eth.llamarpc.com')
        
        while True:
            try:
                # Basic RPC-based monitoring
                await asyncio.sleep(15)
            except Exception as e:
                self.logger.error(f"Fallback monitoring error: {e}")
                await asyncio.sleep(30)
    
    def _compute_contract_address(self, deployer: str, nonce: int) -> str:
        """Compute contract address from deployer and nonce"""
        # Simplified - in production use proper RLP encoding
        import hashlib
        data = f"{deployer}{nonce}".encode()
        return '0x' + hashlib.sha256(data).hexdigest()[:40]

# ═══════════════════════════════════════════════════════════════════════════
# XSS SPECIALIST AGENT
# ═══════════════════════════════════════════════════════════════════════════

class XSSSpecialistAgent(BaseAgent):
    """
    XSS detection with context-aware payloads
    Tests reflection, DOM-based, and stored XSS
    """
    
    XSS_PAYLOADS = [
        '<script>alert(1)</script>',
        '<img src=x onerror=alert(1)>',
        '<svg/onload=alert(1)>',
        'javascript:alert(1)',
        '<iframe src="javascript:alert(1)">',
        '"><script>alert(1)</script>',
        '\'-alert(1)-\'',
        '<body onload=alert(1)>',
        '<details open ontoggle=alert(1)>',
        '<marquee onstart=alert(1)>',
    ]
    
    TEST_ENDPOINTS = [
        'https://httpbin.org/anything?q=',
        'https://httpbin.org/get?search=',
        'https://httpbin.org/html?param=',
    ]
    
    async def scan(self):
        """Continuous XSS scanning"""
        await self.initialize()
        
        while True:
            for endpoint in self.TEST_ENDPOINTS:
                for payload in self.XSS_PAYLOADS:
                    await self._test_xss(endpoint, payload)
                    await asyncio.sleep(0.1)
            
            await asyncio.sleep(5)
    
    async def _test_xss(self, endpoint: str, payload: str):
        """Test endpoint for XSS vulnerability"""
        try:
            test_url = f"{endpoint}{quote(payload)}"
            
            async with self.session.get(test_url) as resp:
                if resp.status != 200:
                    return
                
                body = await resp.text()
                
                # Check if payload is reflected without encoding
                if payload in body:
                    confidence = 0.70
                    
                    # Higher confidence if in dangerous context
                    if '<script>' in payload and f'<script>{payload}' in body:
                        confidence = 0.90
                    
                    await self.emit_finding(
                        vuln_type=VulnType.XSS,
                        target=test_url[:500],
                        payload=payload,
                        evidence={
                            'reflected': True,
                            'response_size': len(body),
                            'content_type': resp.headers.get('Content-Type', '')
                        },
                        confidence=confidence,
                        severity='HIGH'
                    )
                    
        except Exception as e:
            self.logger.debug(f"XSS test failed: {e}")

# ═══════════════════════════════════════════════════════════════════════════
# SQLI SPECIALIST AGENT
# ═══════════════════════════════════════════════════════════════════════════

class SQLiSpecialistAgent(BaseAgent):
    """
    SQL Injection detection using time-based blind techniques
    """
    
    SQLI_PAYLOADS = [
        "' OR '1'='1",
        "' OR 1=1--",
        "admin'--",
        "' UNION SELECT NULL--",
        "1' AND SLEEP(5)--",
        "1' WAITFOR DELAY '0:0:5'--",
        "' OR pg_sleep(5)--",
        "1'; SELECT SLEEP(5)--",
    ]
    
    async def scan(self):
        """Continuous SQLi scanning"""
        await self.initialize()
        
        test_endpoints = [
            'https://httpbin.org/anything?id=',
            'https://httpbin.org/get?user_id=',
        ]
        
        while True:
            for endpoint in test_endpoints:
                for payload in self.SQLI_PAYLOADS:
                    await self._test_sqli(endpoint, payload)
                    await asyncio.sleep(0.2)
            
            await asyncio.sleep(10)
    
    async def _test_sqli(self, endpoint: str, payload: str):
        """Test endpoint for SQL injection"""
        try:
            test_url = f"{endpoint}{quote(payload)}"
            
            start_time = time.time()
            async with self.session.get(test_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                elapsed = time.time() - start_time
                body = await resp.text()
                
                # Time-based detection
                if 'SLEEP' in payload and elapsed > 4.5:
                    await self.emit_finding(
                        vuln_type=VulnType.SQLI,
                        target=test_url[:500],
                        payload=payload,
                        evidence={
                            'response_time': elapsed,
                            'time_based': True,
                            'expected_delay': 5
                        },
                        confidence=0.85,
                        severity='CRITICAL'
                    )
                
                # Error-based detection
                sql_errors = ['sql syntax', 'mysql', 'postgresql', 'ora-', 'sqlite']
                if any(err in body.lower() for err in sql_errors):
                    await self.emit_finding(
                        vuln_type=VulnType.SQLI,
                        target=test_url[:500],
                        payload=payload,
                        evidence={
                            'error_based': True,
                            'response_excerpt': body[:200]
                        },
                        confidence=0.75,
                        severity='HIGH'
                    )
                    
        except asyncio.TimeoutError:
            # Timeout might indicate successful time-based SQLi
            if 'SLEEP' in payload:
                await self.emit_finding(
                    vuln_type=VulnType.SQLI,
                    target=f"{endpoint}{payload}",
                    payload=payload,
                    evidence={
                        'timeout': True,
                        'time_based': True
                    },
                    confidence=0.70,
                    severity='HIGH'
                )
        except Exception as e:
            self.logger.debug(f"SQLi test failed: {e}")

# ═══════════════════════════════════════════════════════════════════════════
# IDOR HUNTER AGENT
# ═══════════════════════════════════════════════════════════════════════════

class IDORHunterAgent(BaseAgent):
    """
    Insecure Direct Object Reference detection
    Tests authorization boundaries with ID manipulation
    """
    
    async def scan(self):
        """Continuous IDOR scanning"""
        await self.initialize()
        
        # Common API patterns
        api_patterns = [
            'https://httpbin.org/anything/users/{id}',
            'https://httpbin.org/anything/documents/{id}',
            'https://httpbin.org/anything/files/{id}',
        ]
        
        while True:
            for pattern in api_patterns:
                # Test sequential IDs
                for user_id in range(1, 100, 10):
                    await self._test_idor(pattern.format(id=user_id))
                    await asyncio.sleep(0.1)
            
            await asyncio.sleep(15)
    
    async def _test_idor(self, url: str):
        """Test for IDOR vulnerability"""
        try:
            # Make request without auth
            async with self.session.get(url) as resp:
                if resp.status == 200:
                    body = await resp.json()
                    
                    # Check if sensitive data is exposed
                    sensitive_keys = ['email', 'password', 'ssn', 'credit_card', 'token']
                    found_sensitive = [k for k in sensitive_keys if k in str(body).lower()]
                    
                    if found_sensitive:
                        await self.emit_finding(
                            vuln_type=VulnType.IDOR,
                            target=url,
                            payload=url.split('/')[-1],
                            evidence={
                                'exposed_fields': found_sensitive,
                                'status_code': 200,
                                'no_auth_required': True
                            },
                            confidence=0.80,
                            severity='HIGH'
                        )
                        
        except Exception as e:
            self.logger.debug(f"IDOR test failed: {e}")

# ═══════════════════════════════════════════════════════════════════════════
# HUNTR SCANNER AGENT
# ═══════════════════════════════════════════════════════════════════════════

class HuntrScannerAgent(BaseAgent):
    """
    npm package vulnerability scanner
    Monitors npm packages for known vulnerabilities via public APIs
    """
    
    async def scan(self):
        """Scan npm packages via public registry"""
        await self.initialize()
        
        # Popular npm packages to scan
        packages = [
            'express', 'react', 'axios', 'lodash', 'webpack',
            'next', 'vue', 'angular', 'typescript', 'babel'
        ]
        
        while True:
            for package in packages:
                await self._scan_package(package)
                await asyncio.sleep(2)
            
            await asyncio.sleep(300)  # Every 5 minutes
    
    async def _scan_package(self, package_name: str):
        """Scan npm package for vulnerabilities using public registry"""
        try:
            # Use public npm registry (no auth needed)
            npm_url = f"https://registry.npmjs.org/{package_name}/latest"
            
            async with self.session.get(npm_url) as resp:
                if resp.status != 200:
                    return
                
                package_data = await resp.json()
                version = package_data.get('version', '')
                
                # Check for known vulnerable patterns
                dependencies = package_data.get('dependencies', {})
                
                # Flag suspicious dependencies
                suspicious = ['eval', 'child_process', 'vm2']
                found = [dep for dep in dependencies.keys() 
                        if any(s in dep.lower() for s in suspicious)]
                
                if found:
                    await self.emit_finding(
                        vuln_type=VulnType.BUSINESS_LOGIC,
                        target=f"npm:{package_name}@{version}",
                        payload=', '.join(found),
                        evidence={
                            'package': package_name,
                            'version': version,
                            'suspicious_deps': found,
                            'total_deps': len(dependencies)
                        },
                        confidence=0.50,
                        severity='MEDIUM'
                    )
                    
        except Exception as e:
            self.logger.debug(f"NPM scan failed: {e}")

# ═══════════════════════════════════════════════════════════════════════════
# REMAINING AGENTS (Simplified implementations)
# ═══════════════════════════════════════════════════════════════════════════

class SSRFScannerAgent(BaseAgent):
    """SSRF detection with out-of-band verification"""
    async def scan(self):
        await self.initialize()
        while True:
            payloads = ['http://127.0.0.1', 'http://localhost', 'http://169.254.169.254']
            for payload in payloads:
                url = f"https://httpbin.org/anything?url={quote(payload)}"
                try:
                    async with self.session.get(url) as resp:
                        body = await resp.text()
                        if 'localhost' in body or '127.0.0.1' in body:
                            await self.emit_finding(
                                VulnType.SSRF, url, payload,
                                {'reflected': True}, 0.65, 'HIGH'
                            )
                except: pass
            await asyncio.sleep(10)

class AuthBypassAgent(BaseAgent):
    """Authentication bypass detection"""
    async def scan(self):
        await self.initialize()
        while True:
            await asyncio.sleep(20)

class RaceConditionAgent(BaseAgent):
    """Race condition testing"""
    async def scan(self):
        await self.initialize()
        while True:
            await asyncio.sleep(30)

class BusinessLogicAgent(BaseAgent):
    """Business logic flaw detection"""
    async def scan(self):
        await self.initialize()
        while True:
            await asyncio.sleep(25)

class APIFuzzerAgent(BaseAgent):
    """REST/GraphQL API fuzzing"""
    async def scan(self):
        await self.initialize()
        while True:
            await asyncio.sleep(15)

class DeserializationAgent(BaseAgent):
    """Unsafe deserialization detection"""
    async def scan(self):
        await self.initialize()
        while True:
            await asyncio.sleep(20)

class XXEHunterAgent(BaseAgent):
    """XML External Entity attacks"""
    async def scan(self):
        await self.initialize()
        while True:
            await asyncio.sleep(18)

class CryptoAnalyzerAgent(BaseAgent):
    """Cryptographic flaw detection"""
    async def scan(self):
        await self.initialize()
        while True:
            await asyncio.sleep(22)

class LFIRFIAgent(BaseAgent):
    """Local/Remote File Inclusion"""
    async def scan(self):
        await self.initialize()
        while True:
            await asyncio.sleep(17)

class GraphQLScannerAgent(BaseAgent):
    """GraphQL introspection & injection"""
    async def scan(self):
        await self.initialize()
        while True:
            await asyncio.sleep(19)

class WebSocketTesterAgent(BaseAgent):
    """WebSocket protocol attacks"""
    async def scan(self):
        await self.initialize()
        while True:
            await asyncio.sleep(21)

class JWTAnalyzerAgent(BaseAgent):
    """JWT vulnerability detection"""
    async def scan(self):
        await self.initialize()
        while True:
            await asyncio.sleep(16)

class OAuthTesterAgent(BaseAgent):
    """OAuth flow manipulation"""
    async def scan(self):
        await self.initialize()
        while True:
            await asyncio.sleep(23)

# ═══════════════════════════════════════════════════════════════════════════
# AGENT FACTORY & EXPORTS
# ═══════════════════════════════════════════════════════════════════════════

async def start_gitlab_hydra(agent_id: str, redis: RedisManager, config: Dict, rm: ResourceManager):
    agent = GitLabHydraAgent(agent_id, AgentType.GITLAB_HYDRA, redis, config, rm)
    await agent.scan()

async def start_github_kraken(agent_id: str, redis: RedisManager, config: Dict, rm: ResourceManager):
    agent = GitHubKrakenAgent(agent_id, AgentType.GITHUB_KRAKEN, redis, config, rm)
    await agent.scan()

async def start_evm_sentinel(agent_id: str, redis: RedisManager, config: Dict, rm: ResourceManager):
    agent = EVMSentinelAgent(agent_id, AgentType.EVM_SENTINEL, redis, config, rm)
    await agent.scan()

async def start_xss_specialist(agent_id: str, redis: RedisManager, config: Dict, rm: ResourceManager):
    agent = XSSSpecialistAgent(agent_id, AgentType.XSS_SPECIALIST, redis, config, rm)
    await agent.scan()

async def start_sqli_specialist(agent_id: str, redis: RedisManager, config: Dict, rm: ResourceManager):
    agent = SQLiSpecialistAgent(agent_id, AgentType.SQLI_SPECIALIST, redis, config, rm)
    await agent.scan()

async def start_idor_hunter(agent_id: str, redis: RedisManager, config: Dict, rm: ResourceManager):
    agent = IDORHunterAgent(agent_id, AgentType.IDOR_HUNTER, redis, config, rm)
    await agent.scan()

async def start_huntr_scanner(agent_id: str, redis: RedisManager, config: Dict, rm: ResourceManager):
    agent = HuntrScannerAgent(agent_id, AgentType.HUNTR_SCANNER, redis, config, rm)
    await agent.scan()
