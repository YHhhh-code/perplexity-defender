from dataclasses import dataclass
from typing import Optional, List, Dict, Any

@dataclass
class ScanResult:
    prompt: str
    is_malicious: bool
    confidence: float
    perplexity_score: float
    threshold_used: float
    reason: Optional[str] = None
    tokens_flagged: Optional[List[int]] = None
    latency_ms: float = 0.0
    extra_info: Optional[Dict[str, Any]] = None  # 新增：存储多维度分析结果