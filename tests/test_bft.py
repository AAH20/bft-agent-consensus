import unittest
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from bft_consensus.core import BFTAgentConsensusEngine, GENESIS_HASH


class TestBFTAgentConsensus(unittest.TestCase):
    def setUp(self):
        # 4 Nodes (n=4, f=1, Quorum=3)
        self.nodes = ['agent_researcher', 'agent_coder', 'agent_auditor', 'agent_verifier']
        self.engine = BFTAgentConsensusEngine(agent_nodes=self.nodes)

    def test_successful_quorum_with_one_byzantine_fault(self):
        # Evaluators where 3 agents approve, 1 agent is Byzantine/hallucinating (rejects)
        evaluators = {
            'agent_researcher': lambda act, p: True,
            'agent_coder': lambda act, p: True,
            'agent_auditor': lambda act, p: True,
            'agent_verifier': lambda act, p: False,  # Faulty/Byzantine node
        }

        reached, cert, faulty = self.engine.propose_and_reach_consensus(
            proposal_id='prop_deploy_k8s_01',
            action_name='scale_deployment',
            payload={'replicas': 5, 'cluster': 'prod-us-east-1'},
            agent_evaluators=evaluators,
        )

        self.assertTrue(reached)
        self.assertIsNotNone(cert)
        self.assertEqual(cert.quorum_size, 3)
        self.assertEqual(faulty, ['agent_verifier'])

        # Verify cryptographic certificate chain
        valid, err = self.engine.ledger.verify_chain_integrity()
        self.assertTrue(valid, f'Consensus chain broken: {err}')

    def test_consensus_rejection_when_too_many_faults(self):
        # 2 nodes fail (exceeds f=1 for n=4) -> Consensus must be blocked
        evaluators = {
            'agent_researcher': lambda act, p: True,
            'agent_coder': lambda act, p: True,
            'agent_auditor': lambda act, p: False,   # Faulty 1
            'agent_verifier': lambda act, p: False,  # Faulty 2
        }

        reached, cert, faulty = self.engine.propose_and_reach_consensus(
            proposal_id='prop_drop_db',
            action_name='drop_database',
            payload={'database': 'users'},
            agent_evaluators=evaluators,
        )

        self.assertFalse(reached)
        self.assertIsNone(cert)
        self.assertEqual(len(faulty), 2)


if __name__ == '__main__':
    unittest.main()
