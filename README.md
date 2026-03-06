# AI-Powered Smart Contract Security Auditor

A comprehensive, production-grade smart contract security auditing platform that combines static analysis, AI-powered deep inspection (Claude claude-opus-4-6), attack simulation, and compliance reporting.

## Features

### Security Analysis
- **100+ Vulnerability Detectors** across all severity levels (Critical → Informational)
- **AI Analysis Engine** using Claude claude-opus-4-6 for deep semantic analysis, exploit scenario generation, and secure code suggestions
- **Attack Simulation Engine** simulating flash loans, reentrancy, sandwich attacks, governance takeovers, bridge exploits, and more

### Multi-Chain Support
| Chain | Language | Support |
|-------|----------|---------|
| Ethereum | Solidity, Vyper | ✅ Full |
| BNB Chain | Solidity | ✅ Full |
| Polygon | Solidity | ✅ Full |
| Arbitrum | Solidity | ✅ Full |
| Optimism | Solidity | ✅ Full |
| Avalanche | Solidity | ✅ Full |
| Solana | Rust | ✅ Full |
| Aptos/Sui | Move | ✅ Full |
| Cosmos | Go | ✅ Full |
| Hyperledger | Go | ✅ Full |

### Contract Types
- ERC20, ERC721, ERC1155, ERC777, ERC4626 tokens
- DeFi: Lending, DEX/AMM, Yield Farming
- DAO Governance
- NFT Marketplaces
- Cross-Chain Bridges *(highest risk category)*
- Stablecoins
- Upgradeable Proxies
- Smart Wallets
- Gaming/GameFi
- Insurance protocols

### Vulnerability Detection
| Category | Checks |
|----------|--------|
| Reentrancy | Single-function, cross-function, read-only |
| Access Control | Missing modifiers, role bypass, tx.origin |
| Arithmetic | Overflow/underflow, unchecked blocks |
| Flash Loans | Spot price manipulation, unprotected oracles |
| Oracle | Staleness, centralization, manipulation |
| Governance | Flash loan voting, missing timelock, quorum bypass |
| Bridges | Replay attacks, weak validation, liquidity theft |
| Proxies | Storage collision, unprotected upgrade, initializer |
| Signatures | Replay, missing nonce/chainId/expiry |
| Gas | Unbounded loops, expensive storage reads |
| Economic | Sandwich, MEV, reward sniping, stablecoin depeg |
| ... | 100+ total detectors |

### Reports
- **Security Report** (JSON, Markdown, HTML)
- **Compliance Report** (OWASP SC Top 10, SWC Registry, Web3 guidelines)
- **Dashboard** with risk scores, charts, and audit history

### Integrations
- REST API (FastAPI)
- CLI tool (`sc-audit`)
- GitHub repository scanning
- GitHub PR webhook (CI/CD)
- Hardhat/Foundry compatible

---

## Quick Start

### Installation

```bash
git clone https://github.com/your-org/smart-contract-auditor
cd smart-contract-auditor
pip install -e .
cp .env.example .env
# Edit .env and add your ANTHROPIC_API_KEY
```

### CLI Usage

```bash
# Audit a single contract
sc-audit audit contracts/MyToken.sol

# Audit with specific chain
sc-audit audit contracts/MyDEX.sol --chain polygon

# Scan an entire directory
sc-audit scan ./contracts/

# Disable AI analysis (faster, no API key needed)
sc-audit audit MyToken.sol --no-ai

# Generate only JSON report
sc-audit audit MyToken.sol --format json
```

### API Server

```bash
# Start the REST API
sc-audit serve --port 8000

# Or with uvicorn directly
uvicorn auditor.api.server:app --host 0.0.0.0 --port 8000 --reload
```

Then open:
- API Docs: http://localhost:8000/docs
- Dashboard: http://localhost:8000/dashboard
- Health: http://localhost:8000/health

### Python SDK

```python
import asyncio
from auditor.core import SmartContractAuditor
from auditor.models import ContractInput, Chain, Language

async def main():
    auditor = SmartContractAuditor()

    contract = ContractInput(
        name="MyToken",
        source_code=open("MyToken.sol").read(),
        chain=Chain.ETHEREUM,
        language=Language.SOLIDITY,
    )

    report = await auditor.audit(contract)
    auditor.report_generator.print_summary(report)

    # Generate reports
    paths = auditor.report_generator.generate_all(report)
    print(f"HTML report: {paths['html']}")

asyncio.run(main())
```

### REST API

```bash
# Audit a contract
curl -X POST http://localhost:8000/audit \
  -H "Content-Type: application/json" \
  -d '{
    "name": "MyToken",
    "source_code": "pragma solidity ^0.8.0; contract T {}",
    "chain": "ethereum",
    "enable_ai": true
  }'

# Get the report
curl http://localhost:8000/reports/{report_id}

# View HTML report
curl http://localhost:8000/reports/{report_id}/html
```

---

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `ANTHROPIC_API_KEY` | For AI analysis | Claude API key |
| `APP_HOST` | No | Server bind host (default: 0.0.0.0) |
| `APP_PORT` | No | Server port (default: 8000) |
| `REPORT_OUTPUT_DIR` | No | Report directory (default: ./reports) |
| `ETH_RPC_URL` | No | Ethereum RPC for on-chain analysis |
| `GITHUB_TOKEN` | For GitHub integration | GitHub personal access token |
| `AI_MODEL` | No | Claude model (default: claude-opus-4-6) |

---

## Architecture

```
src/auditor/
├── core.py              # Main orchestrator
├── models.py            # Pydantic data models
├── config.py            # Settings management
├── cli.py               # Typer CLI interface
├── analyzers/
│   ├── registry.py      # Analyzer registry
│   ├── solidity.py      # 25+ Solidity analyzers
│   ├── vyper.py         # Vyper analyzers
│   ├── rust.py          # Solana/Rust analyzers
│   ├── move.py          # Aptos/Sui Move analyzers
│   ├── crosschain.py    # Bridge vulnerability analyzers
│   └── economic.py      # Economic attack analyzers
├── ai/
│   └── engine.py        # Claude AI analysis engine
├── simulation/
│   └── engine.py        # Attack simulation engine
├── chains/
│   └── detector.py      # Auto-detection of chain/language/type
├── report/
│   └── generator.py     # JSON/Markdown/HTML/Compliance reports
├── api/
│   └── server.py        # FastAPI REST server
├── dashboard/
│   └── app.py           # Dashboard routes
└── integrations/
    └── github.py        # GitHub PR/repo scanning
```

---

## Running Tests

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run all tests
pytest

# Run with coverage
pytest --cov=auditor --cov-report=html

# Run specific test file
pytest tests/test_analyzers.py -v
```

---

## Vulnerability Coverage

The platform detects vulnerabilities from:
- **SWC Registry** (Smart Contract Weakness Classification)
- **OWASP Smart Contract Top 10**
- **Known DeFi exploit patterns** (from real hacks)
- **Ethereum Security Community best practices**

Critical vulnerabilities detected include SWC-101 through SWC-136 and DeFi-specific patterns like flash loan attacks, oracle manipulation, governance attacks, and bridge exploits.

---

## License

MIT License - see LICENSE file for details.
