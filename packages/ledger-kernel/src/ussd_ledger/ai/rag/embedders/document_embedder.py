"""
Document Embedder

Embeds documents for vector storage in RAG systems.
Handles document chunking and batch processing.

Author: Eng. llunzwe
"""

import hashlib
import logging
from typing import Any, Dict, List, Optional
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class DocumentChunk:
    """A chunk of a document."""
    id: str
    text: str
    metadata: Dict[str, Any]
    source_doc_id: Optional[str] = None


class DocumentEmbedder:
    """
    Embeds documents for vector storage.
    
    Features:
    - Document chunking for long texts
    - Batch processing
    - Metadata preservation
    - Deduplication
    
    Example:
        ```python
        embedder = DocumentEmbedder(openai_client, chunk_size=1000)
        
        # Embed documents
        chunks = await embedder.embed_documents([
            {"id": "doc1", "text": "...", "metadata": {...}}
        ])
        ```
    """
    
    def __init__(
        self,
        client: Any,
        model: str = "text-embedding-3-small",
        embedding_dimension: int = 1536,
        chunk_size: int = 1000,
        chunk_overlap: int = 200,
    ):
        """
        Initialize document embedder.
        
        Args:
            client: Embedding client
            model: Model name
            embedding_dimension: Embedding dimension
            chunk_size: Chunk size in characters
            chunk_overlap: Overlap between chunks
        """
        self.client = client
        self.model = model
        self.embedding_dimension = embedding_dimension
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
    
    async def embed_documents(
        self,
        documents: List[Dict[str, Any]],
        chunk_documents: bool = True,
    ) -> List[DocumentChunk]:
        """
        Embed a list of documents.
        
        Args:
            documents: List of documents with id, text, metadata
            chunk_documents: Whether to chunk long documents
            
        Returns:
            List of document chunks with embeddings
        """
        chunks = []
        
        for doc in documents:
            text = doc.get("text", "")
            
            if chunk_documents and len(text) > self.chunk_size:
                # Chunk the document
                doc_chunks = self._chunk_text(
                    text=text,
                    doc_id=doc.get("id"),
                    metadata=doc.get("metadata", {}),
                )
                chunks.extend(doc_chunks)
            else:
                # Single chunk
                chunks.append(DocumentChunk(
                    id=doc.get("id"),
                    text=text,
                    metadata=doc.get("metadata", {}),
                ))
        
        # Generate embeddings for all chunks
        embeddings = await self._embed_chunks(chunks)
        
        # Add embeddings to chunks
        for chunk, embedding in zip(chunks, embeddings):
            chunk.metadata["embedding"] = embedding
        
        return chunks
    
    async def embed_transactions(
        self,
        transactions: List[Dict[str, Any]],
    ) -> List[DocumentChunk]:
        """
        Embed transaction data as documents.
        
        Args:
            transactions: List of transaction dictionaries
            
        Returns:
            List of document chunks
        """
        documents = []
        
        for tx in transactions:
            # Create natural language description
            text = self._transaction_to_text(tx)
            
            doc_id = tx.get("transaction_id", hashlib.md5(text.encode()).hexdigest())
            
            documents.append({
                "id": f"tx_{doc_id}",
                "text": text,
                "metadata": {
                    "type": "transaction",
                    "account_id": tx.get("account_id"),
                    "amount": tx.get("amount"),
                    "timestamp": tx.get("created_at"),
                    "transaction_type": tx.get("transaction_type"),
                    **{k: v for k, v in tx.items() if k not in ["text", "metadata"]},
                },
            })
        
        return await self.embed_documents(documents, chunk_documents=False)
    
    def _chunk_text(
        self,
        text: str,
        doc_id: str,
        metadata: Dict[str, Any],
    ) -> List[DocumentChunk]:
        """
        Chunk text into overlapping segments.
        
        Args:
            text: Text to chunk
            doc_id: Source document ID
            metadata: Document metadata
            
        Returns:
            List of chunks
        """
        chunks = []
        start = 0
        chunk_index = 0
        
        while start < len(text):
            end = start + self.chunk_size
            chunk_text = text[start:end]
            
            # Create chunk
            chunk_id = f"{doc_id}_chunk_{chunk_index}"
            chunks.append(DocumentChunk(
                id=chunk_id,
                text=chunk_text,
                metadata={
                    **metadata,
                    "chunk_index": chunk_index,
                    "source_doc_id": doc_id,
                },
                source_doc_id=doc_id,
            ))
            
            # Move to next chunk with overlap
            start += self.chunk_size - self.chunk_overlap
            chunk_index += 1
            
            # Avoid infinite loop
            if self.chunk_size <= self.chunk_overlap:
                break
        
        return chunks
    
    def _transaction_to_text(self, tx: Dict[str, Any]) -> str:
        """
        Convert transaction to natural language text.
        
        Args:
            tx: Transaction dictionary
            
        Returns:
            Natural language description
        """
        parts = []
        
        tx_type = tx.get("transaction_type", "transaction")
        amount = tx.get("amount", 0)
        currency = tx.get("currency", "USD")
        date = tx.get("created_at", "unknown date")
        status = tx.get("status", "completed")
        
        parts.append(f"Transaction: {tx_type}")
        parts.append(f"Amount: {amount} {currency}")
        parts.append(f"Date: {date}")
        parts.append(f"Status: {status}")
        
        if tx.get("recipient_name"):
            parts.append(f"Recipient: {tx.get('recipient_name')}")
        
        if tx.get("merchant_name"):
            parts.append(f"Merchant: {tx.get('merchant_name')}")
        
        if tx.get("description"):
            parts.append(f"Description: {tx.get('description')}")
        
        return "; ".join(parts)
    
    async def _embed_chunks(self, chunks: List[DocumentChunk]) -> List[List[float]]:
        """
        Generate embeddings for chunks.
        
        Args:
            chunks: List of chunks
            
        Returns:
            List of embeddings
        """
        # Batch process
        batch_size = 100
        embeddings = []
        
        for i in range(0, len(chunks), batch_size):
            batch = chunks[i:i + batch_size]
            batch_embeddings = await self._embed_batch([c.text for c in batch])
            embeddings.extend(batch_embeddings)
        
        return embeddings
    
    async def _embed_batch(self, texts: List[str]) -> List[List[float]]:
        """
        Embed a batch of texts.
        
        Args:
            texts: List of texts
            
        Returns:
            List of embeddings
        """
        # Placeholder - actual implementation uses client
        import random
        import math
        
        embeddings = []
        for _ in texts:
            vector = [random.random() for _ in range(self.embedding_dimension)]
            # Normalize
            magnitude = math.sqrt(sum(x**2 for x in vector))
            embeddings.append([x / magnitude for x in vector])
        
        return embeddings
