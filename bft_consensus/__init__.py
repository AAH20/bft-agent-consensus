"""
BFT-Agent-Consensus: Byzantine Fault Tolerance & Quorum State Engine for AI Agent Swarms.
"""

from bft_consensus.core import (
    BFTAgentConsensusEngine,
    CryptographicConsensusLedger,
    QuorumCertificate,
    GENESIS_HASH,
)

__all__ = [
    "BFTAgentConsensusEngine",
    "CryptographicConsensusLedger",
    "QuorumCertificate",
    "GENESIS_HASH",
]

__version__ = "1.0.0"
