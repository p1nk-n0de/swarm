import logging
import json
import chromadb
from chromadb.config import Settings
from chromadb.utils import embedding_functions
from typing import Dict, Any, List

# Disable ChromaDB Telemetry to stop crashes
import os
os.environ["ANONYMIZED_TELEMETRY"] = "False"

logger = logging.getLogger("LEARNING")

class LearningEngine:
    def __init__(self, redis_client):
        self.redis = redis_client
        
        # Use Persistent Client with Telemetry Disabled
        self.chroma_client = chromadb.PersistentClient(
            path="/app/data/chromadb",
            settings=Settings(anonymized_telemetry=False)
        )
        
        # Use standard Sentence Transformer (CPU compatible)
        # This replaces the specific 'nomic' code that required remote code trust
        self.embedding_fn = embedding_functions.SentenceTransformerEmbeddingFunction(
            model_name="all-mpnet-base-v2"
        )
        
        self.collection = self.chroma_client.get_or_create_collection(
            name="skill_graph",
            embedding_function=self.embedding_fn
        )
        
        logger.info("Learning Engine Initialized (CPU Mode)")

    async def record_trajectory(self, trajectory: Dict[str, Any]):
        """
        Records a successful agent action sequence to vector memory.
        This forms the basis of the 'Self-Improvement' loop.
        """
        try:
            # We serialize the complex object to text for embedding
            text_representation = json.dumps(trajectory, sort_keys=True)
            
            self.collection.add(
                documents=[text_representation],
                metadatas=[{"type": "trajectory", "agent": trajectory.get("agent_id")}],
                ids=[f"traj_{trajectory.get('id', 'unknown')}"]
            )
            logger.info(f"Learned new pattern from {trajectory.get('agent_id')}")
        except Exception as e:
            logger.error(f"Failed to record trajectory: {e}")

    async def find_similar_strategies(self, context: str, n_results=3) -> List[Dict]:
        """Retrieves past successful strategies relevant to the current context"""
        try:
            results = self.collection.query(
                query_texts=[context],
                n_results=n_results
            )
            return results
        except Exception as e:
            logger.error(f"Memory retrieval failed: {e}")
            return []